package router

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/amneziawg"
	"ewwonet/internal/protocols/masque"
	"ewwonet/internal/protocols/manager"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
)

const routerTestWSGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func readRouterTestWSFrame(r *bufio.Reader) (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode = hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	n := int64(hdr[1] & 0x7F)
	switch n {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int64(binary.BigEndian.Uint64(ext[:]))
	}
	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(r, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, n)
	if n > 0 {
		if _, err = io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return opcode, payload, nil
}

func writeRouterTestWSFrame(w io.Writer, opcode byte, payload []byte) error {
	hdr := make([]byte, 0, 10)
	hdr = append(hdr, 0x80|(opcode&0x0F))
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 65535:
		hdr = append(hdr, 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		hdr = append(hdr, ext[:]...)
	default:
		hdr = append(hdr, 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, ext[:]...)
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func acceptRouterTestWS(w http.ResponseWriter, r *http.Request) (net.Conn, *bufio.ReadWriter, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "missing upgrade", http.StatusBadRequest)
		return nil, nil, errors.New("missing upgrade")
	}
	sum := sha1.Sum([]byte(strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) + routerTestWSGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("no hijacker")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n" +
		"Sec-WebSocket-Protocol: binary\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, rw, nil
}

func generateRouterTestCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand.Int: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, pool
}

func TestRouter_TGWSRelayEndToEndAndFailover(t *testing.T) {
	setupIsolatedRouterConfig(t)

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, socksHits, stopSOCKS := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSOCKS()

	var wsReject atomic.Bool
	var wsConns atomic.Int32
	wsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wsReject.Load() {
			http.Error(w, "ws unavailable", http.StatusServiceUnavailable)
			return
		}
		conn, rw, err := acceptRouterTestWS(w, r)
		if err != nil {
			return
		}
		defer conn.Close()
		wsConns.Add(1)
		for {
			op, payload, err := readRouterTestWSFrame(rw.Reader)
			if err != nil {
				return
			}
			if op == 0x8 {
				_ = writeRouterTestWSFrame(conn, 0x8, nil)
				return
			}
			if len(payload) > 0 {
				if err := writeRouterTestWSFrame(conn, 0x2, payload); err != nil {
					return
				}
			}
		}
	}))
	defer wsSrv.Close()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "socks5_de_tier0",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "DE",
			IsAlive:     true,
			E2EVerified: true,
			SpeedMbps:   40.0,
			UploadMbps:  40.0,
			PingMs:      45,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, t.TempDir())
	wsPool := x509.NewCertPool()
	wsPool.AddCert(wsSrv.Certificate())
	wssURL := "wss://" + strings.TrimPrefix(wsSrv.URL, "https://") + "/apiws"
	rtr.TGWS().SetRootCAsForTest(wsPool)
	rtr.TGWS().SetCustomProbeURLForTest(wssURL)
	rtr.TGWS().SetEndpointsForTest(map[int][]string{
		2: {wssURL},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Probe TransportTools marks TGWS ready and activates ToolTGWS on ChannelTelegram.
	_, err := rtr.TGWS().Probe(ctx)
	if err != nil {
		t.Fatalf("TGWS Probe failed: %v", err)
	}
	snap := rtr.GetTransportToolsSnapshot()
	if !snap.TGWSReady {
		t.Fatalf("expected TGWSReady=true in snapshot, got %+v", snap)
	}
	var tgActive TransportTool
	for _, cs := range snap.ChannelTools {
		if cs.Channel == ChannelTelegram {
			tgActive = cs.ActiveTool
			break
		}
	}
	if tgActive != ToolTGWS {
		t.Fatalf("expected ChannelTelegram active_tool=tgws, got %s", tgActive)
	}

	// 1. Dial Telegram DC2 IP through HandleTunTargetForApp -> routes via tgws WSS binary tunnel.
	c1, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "149.154.167.50", "Telegram.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp Telegram via tgws: %v", err)
	}
	msg := []byte("MTProto-Obf2-Telegram-Payload")
	if _, err := c1.Write(msg); err != nil {
		_ = c1.Close()
		t.Fatalf("write c1: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c1, got); err != nil {
		_ = c1.Close()
		t.Fatalf("read c1: %v", err)
	}
	_ = c1.Close()
	if !bytes.Equal(got, msg) {
		t.Fatalf("unexpected tgws echo: got %q want %q", got, msg)
	}
	if wsConns.Load() < 2 { // 1 probe + >=1 data conn
		t.Fatalf("expected wss data connection on tgws server, got wsConns=%d", wsConns.Load())
	}
	if socksHits.Load() != 0 {
		t.Fatalf("expected 0 SOCKS5 fallback hits while tgws is healthy, got %d", socksHits.Load())
	}

	// 2. Break WSS relay -> ChannelSelector places tgws into cooldown and fails over transparently to Tier0 SOCKS5.
	wsReject.Store(true)
	c2, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "149.154.167.50", "Telegram.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp failover when tgws unavailable: %v", err)
	}
	msg2 := []byte("Telegram-Fallback-SOCKS5")
	if _, err := c2.Write(msg2); err != nil {
		_ = c2.Close()
		t.Fatalf("write c2: %v", err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(c2, got2); err != nil {
		_ = c2.Close()
		t.Fatalf("read c2: %v", err)
	}
	_ = c2.Close()
	if !bytes.Equal(got2, msg2) {
		t.Fatalf("unexpected failover echo: got %q want %q", got2, msg2)
	}
	if socksHits.Load() != 1 {
		t.Fatalf("expected transparent failover to Tier0 SOCKS5 once, got socksHits=%d", socksHits.Load())
	}
}

func TestRouter_MASQUEUDPFallbackAndStrictAIIsolation(t *testing.T) {
	setupIsolatedRouterConfig(t)

	const testSNI = "consumer-masque.cloudflareclient.com"
	cert, rootCAs := generateRouterTestCert(t, testSNI)
	serverTLS := http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", serverTLS, &quic.Config{
		EnableDatagrams: true,
		Allow0RTT:       true,
		MaxIdleTimeout:  15 * time.Second,
	})
	if err != nil {
		t.Fatalf("quic.ListenAddrEarly: %v", err)
	}

	var masqueHits atomic.Int32
	var h3WG sync.WaitGroup
	h3Srv := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto != "connect-udp" ||
				!strings.HasPrefix(r.URL.Path, "/.well-known/masque/udp/") ||
				r.Header.Get("Capsule-Protocol") != "?1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			masqueHits.Add(1)
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			str, sErr := w.(http3.HTTPStreamer).HTTPStream()
			if sErr != nil {
				return
			}
			h3WG.Add(1)
			defer h3WG.Done()
			defer str.Close()
			for {
				dg, rErr := str.ReceiveDatagram(r.Context())
				if rErr != nil {
					return
				}
				ctxID, n, parseErr := quicvarint.Parse(dg)
				if parseErr != nil || ctxID != 0 {
					continue
				}
				echo := append([]byte{0x00, 'M', ':'}, dg[n:]...)
				if err := str.SendDatagram(echo); err != nil {
					return
				}
			}
		}),
	}
	srvDone := make(chan error, 1)
	go func() { srvDone <- h3Srv.ServeListener(ln) }()
	defer func() {
		_ = ln.Close()
		_ = h3Srv.Close()
		h3WG.Wait()
		select {
		case <-srvDone:
		case <-time.After(2 * time.Second):
		}
	}()

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, _, stopSOCKS := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSOCKS()

	// Seed PM with TCP-only SOCKS5 node (UDP unsupported -> DialOverseasUDPForTarget fails).
	// For general/YouTube UDP, Router must seamlessly fall back to built-in HTTP/3 MASQUE.
	// For Antigravity/AI/Google, Router MUST remain strictly isolated (never touch MASQUE).
	udpFalse := false
	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:           "socks5_de_tcp_only",
			Protocol:     "socks5",
			Host:         "127.0.0.1",
			Port:         socksPort,
			CountryCode:  "DE",
			IsAlive:      true,
			E2EVerified:  true,
			UDPSupported: &udpFalse,
			SpeedMbps:    35.0,
			UploadMbps:   35.0,
			PingMs:       40,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, t.TempDir())
	rtr.MASQUE().SetEndpointsForTest(ln.Addr().String(), "", testSNI, rootCAs)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := rtr.MASQUE().Probe(ctx); err != nil {
		t.Fatalf("MASQUE Probe failed: %v", err)
	}
	snap := rtr.GetTransportToolsSnapshot()
	if !snap.MASQUEReady {
		t.Fatalf("expected MASQUEReady=true in snapshot, got %+v", snap)
	}

	// 1. YouTube QUIC UDP (:443) falls back cleanly to HTTP/3 MASQUE when UDP proxy nodes are absent.
	hitsAfterProbe := masqueHits.Load()
	pc, err := rtr.TunDialUDPTargetForApp(ctx, "172.217.16.14:443", "www.youtube.com", "chrome.exe")
	if err != nil {
		t.Fatalf("TunDialUDPTargetForApp YouTube MASQUE fallback failed: %v", err)
	}
	if _, err := pc.WriteTo([]byte("yt-quic"), nil); err != nil {
		_ = pc.Close()
		t.Fatalf("MASQUE UDP WriteTo: %v", err)
	}
	buf := make([]byte, 64)
	n, _, err := pc.ReadFrom(buf)
	_ = pc.Close()
	if err != nil || string(buf[:n]) != "M:yt-quic" {
		t.Fatalf("expected MASQUE UDP echo M:yt-quic, got %q err=%v", string(buf[:n]), err)
	}
	if masqueHits.Load() != hitsAfterProbe+1 {
		t.Fatalf("expected +1 MASQUE connect-udp hit for YouTube, got before=%d after=%d", hitsAfterProbe, masqueHits.Load())
	}

	// 2. Strict AI & Antigravity & Google targets must NEVER use MASQUE/WARP even when UDP fails.
	hitsBeforeIsolated := masqueHits.Load()
	isolatedChecks := []struct {
		addr string
		host string
		app  string
	}{
		{"142.250.1.100:443", "daily-cloudcode-pa.googleapis.com", "Antigravity.exe"},
		{"104.18.1.1:443", "claude.ai", "chrome.exe"},
		{"104.18.2.2:443", "chatgpt.com", "ChatGPT.exe"},
		{"142.250.2.2:443", "gemini.google.com", "chrome.exe"},
		{"142.250.3.3:443", "accounts.google.com", "chrome.exe"},
	}
	for _, tc := range isolatedChecks {
		if isoPC, isoErr := rtr.TunDialUDPTargetForApp(ctx, tc.addr, tc.host, tc.app); isoErr == nil {
			_ = isoPC.Close()
			t.Fatalf("expected UDP failure when UDP proxy unavailable for isolated %s (%s)", tc.host, tc.app)
		}
		if rtr.MASQUE() != nil {
			if c, err := rtr.MASQUE().DialConnectUDP(ctx, tc.host, tc.app, tc.addr); !errors.Is(err, masque.ErrWARPIsolatedDomain) {
				if c != nil {
					_ = c.Close()
				}
				t.Fatalf("expected ErrWARPIsolatedDomain for (%s, %s), got %v", tc.host, tc.app, err)
			}
		}
	}
	if masqueHits.Load() != hitsBeforeIsolated {
		t.Fatalf("SECURITY VIOLATION: isolated AI/Google hosts hit MASQUE server %d times", masqueHits.Load()-hitsBeforeIsolated)
	}
}

func TestRouter_ChannelSelectorProactiveMASQUEAndSOCKS5Fallback(t *testing.T) {
	setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.OverseasEnabled = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	const testSNI = "consumer-masque.cloudflareclient.com"
	cert, rootCAs := generateRouterTestCert(t, testSNI)
	leafParsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	spkiB64 := base64.StdEncoding.EncodeToString(leafParsed.RawSubjectPublicKeyInfo)

	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"cf-router-test","token":"tok-router-test","config":{"peers":[{"public_key":"`+spkiB64+`","endpoint":{"v4":"127.0.0.1:443","ports":[443]}}],"interface":{"addresses":{"v4":"172.16.0.77"}}}}`)
	}))
	defer regSrv.Close()

	srvTLS := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequestClientCert,
	})
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", srvTLS, &quic.Config{
		EnableDatagrams: true,
		Allow0RTT:       true,
		MaxIdleTimeout:  15 * time.Second,
	})
	if err != nil {
		t.Fatalf("quic.ListenAddrEarly: %v", err)
	}

	const connectIPMTU = 1280
	const connectIPPktOff = 16
	var connectIPHits atomic.Int32
	var h3WG sync.WaitGroup
	h3Srv := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto != "connect-ip" || r.Header.Get("Capsule-Protocol") != "?1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tunSrv, tnetSrv, sErr := amneziawg.CreateNetTUN(
				[]netip.Addr{netip.MustParseAddr("198.51.100.20")},
				[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
				connectIPMTU,
			)
			if sErr != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			echoLn, lErr := tnetSrv.ListenTCPAddrPort(netip.MustParseAddrPort("198.51.100.20:8443"))
			if lErr != nil {
				_ = tunSrv.Close()
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			connectIPHits.Add(1)
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			str, stErr := w.(http3.HTTPStreamer).HTTPStream()
			if stErr != nil {
				_ = echoLn.Close()
				_ = tunSrv.Close()
				return
			}
			_, _ = str.Write(masque.BuildAddressAssignCapsule(0, netip.MustParsePrefix("172.16.0.9/32")))

			h3WG.Add(1)
			defer h3WG.Done()
			defer func() {
				_ = echoLn.Close()
				_ = tunSrv.Close()
				_ = str.Close()
			}()
			go func() {
				for {
					c, aErr := echoLn.Accept()
					if aErr != nil {
						return
					}
					go func(cn net.Conn) {
						defer cn.Close()
						_, _ = io.Copy(cn, cn)
					}(c)
				}
			}()
			go func() {
				buf := make([]byte, connectIPPktOff+connectIPMTU+256)
				sizes := make([]int, 1)
				for {
					n, rErr := tunSrv.Read([][]byte{buf}, sizes, connectIPPktOff)
					if rErr != nil {
						return
					}
					if n < 1 || sizes[0] <= 0 {
						continue
					}
					dg := make([]byte, 1+sizes[0])
					dg[0] = 0x00
					copy(dg[1:], buf[connectIPPktOff:connectIPPktOff+sizes[0]])
					if sErr := str.SendDatagram(dg); sErr != nil {
						return
					}
				}
			}()
			writeBuf := make([]byte, connectIPPktOff+65536)
			for {
				dg, rErr := str.ReceiveDatagram(r.Context())
				if rErr != nil {
					return
				}
				ctxID, off, pErr := quicvarint.Parse(dg)
				if pErr != nil || ctxID != 0 {
					continue
				}
				ipPkt := dg[off:]
				copy(writeBuf[connectIPPktOff:], ipPkt)
				_, _ = tunSrv.Write([][]byte{writeBuf[:connectIPPktOff+len(ipPkt)]}, connectIPPktOff)
			}
		}),
	}
	srvDone := make(chan error, 1)
	go func() { srvDone <- h3Srv.ServeListener(ln) }()
	cleanupSrv := func() {
		_ = ln.Close()
		_ = h3Srv.Close()
		h3WG.Wait()
		select {
		case <-srvDone:
		case <-time.After(2 * time.Second):
		}
	}
	defer cleanupSrv()

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, socksHits, stopSOCKS := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSOCKS()

	loopbackDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host != "127.0.0.1" && host != "::1" && host != "localhost" {
			return nil, errors.New("offline loopback test dialer blocked external IP: " + addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	pm := manager.NewManager(loopbackDial)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "socks5_de_tier0",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "DE",
			IsAlive:     true,
			E2EVerified: true,
			SpeedMbps:   25.0,
			UploadMbps:  20.0,
			PingMs:      180,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, t.TempDir())
	regPool := x509.NewCertPool()
	regPool.AddCert(regSrv.Certificate())
	rtr.MASQUE().SetEndpointsForTest(ln.Addr().String(), regSrv.URL+"/v0a2158/reg", testSNI, rootCAs)
	rtr.MASQUE().SetHTTPClient(&http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: regPool},
		},
	})
	rtr.MASQUE().SetPhysicalBinders(
		loopbackDial,
		func(ctx context.Context, network string) (net.PacketConn, error) {
			return net.ListenPacket(network, "127.0.0.1:0")
		},
		nil,
		nil,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	if _, err := rtr.MASQUE().Probe(ctx); err != nil {
		t.Fatalf("MASQUE Probe failed: %v", err)
	}
	if st := rtr.MASQUE().Status(); !st.Ready || st.Mode != masque.ModeUsqueH3ConnectIP {
		t.Fatalf("expected ModeUsqueH3ConnectIP ready, got %+v", st)
	}

	// Teach ChannelToolSelector that ToolMASQUE outperforms ToolTier0Proxy for ChannelGeneral.
	rtr.ChannelSelector().RecordSuccess(ChannelGeneral, ToolMASQUE, 12, 120.0, 90.0)
	rtr.ChannelSelector().RecordSuccess(ChannelGeneral, ToolTier0Proxy, 220, 18.0, 15.0)
	if ranked := rtr.ChannelSelector().RankedTools(ChannelGeneral, "example.com", "chrome.exe", rtr.toolAvailability()); len(ranked) == 0 || ranked[0] != ToolMASQUE {
		t.Fatalf("expected ToolMASQUE ranked #1 for ChannelGeneral, got %+v", ranked)
	}

	// 1. dialOverseasForTarget must proactively route via ToolMASQUE FIRST (zero SOCKS5 hits).
	c1, node1, err := rtr.dialOverseasForTarget(ctx, "198.51.100.20:8443", "example.com", "chrome.exe")
	if err != nil {
		t.Fatalf("proactive ToolMASQUE dialOverseasForTarget failed: %v", err)
	}
	if node1 == nil || node1.ID != "warp_plus_masque" {
		_ = c1.Close()
		t.Fatalf("expected node1 ID warp_plus_masque, got %+v", node1)
	}
	want1 := []byte("PROACTIVE-MASQUE-FIRST-OK")
	_ = c1.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c1.Write(want1); err != nil {
		_ = c1.Close()
		t.Fatalf("write c1: %v", err)
	}
	got1 := make([]byte, len(want1))
	if _, err := io.ReadFull(c1, got1); err != nil {
		_ = c1.Close()
		t.Fatalf("read c1: %v", err)
	}
	_ = c1.Close()
	if !bytes.Equal(got1, want1) {
		t.Fatalf("unexpected MASQUE echo: got %q want %q", got1, want1)
	}
	if socksHits.Load() != 0 || connectIPHits.Load() == 0 {
		t.Fatalf("expected SOCKS5 untouched (0) and CONNECT-IP used (>0), got socks=%d connectIP=%d", socksHits.Load(), connectIPHits.Load())
	}

	// 2. Break CONNECT-IP server while keeping offline physical binders -> proactive MASQUE fails quickly and falls back to Tier0 SOCKS5.
	cleanupSrv()
	rtr.MASQUE().SetPhysicalBinders(
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("offline masque tcp dial")
		},
		func(ctx context.Context, network string) (net.PacketConn, error) {
			return nil, errors.New("offline masque udp bind")
		},
		nil,
		nil,
	)

	c2, node2, err := rtr.dialOverseasForTarget(ctx, echoAddr, "example.com", "chrome.exe")
	if err != nil {
		t.Fatalf("dialOverseasForTarget fallback to SOCKS5 failed: %v", err)
	}
	if node2 == nil || node2.ID != "socks5_de_tier0" {
		_ = c2.Close()
		t.Fatalf("expected fallback node socks5_de_tier0, got %+v", node2)
	}
	want2 := []byte("FALLBACK-SOCKS5-AFTER-MASQUE-OK")
	_ = c2.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c2.Write(want2); err != nil {
		_ = c2.Close()
		t.Fatalf("write c2: %v", err)
	}
	got2 := make([]byte, len(want2))
	if _, err := io.ReadFull(c2, got2); err != nil {
		_ = c2.Close()
		t.Fatalf("read c2: %v", err)
	}
	_ = c2.Close()
	if !bytes.Equal(got2, want2) || socksHits.Load() != 1 {
		t.Fatalf("expected clean SOCKS5 fallback echo & 1 SOCKS5 hit, got %q socksHits=%d", got2, socksHits.Load())
	}
	if err := rtr.MASQUE().Close(); err != nil {
		t.Fatalf("MASQUE Close: %v", err)
	}
}

func TestRouter_ChannelSelectorBypassDesyncInTunAndZeroGoroutineLeak(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.OverseasEnabled = true
		c.YouTubeDesync = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, socksHits, stopSOCKS := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSOCKS()

	loopbackDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host != "127.0.0.1" && host != "::1" && host != "localhost" {
			return nil, errors.New("offline test dial blocked")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	pm := manager.NewManager(loopbackDial)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "socks5_de_tier0",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "DE",
			IsAlive:     true,
			E2EVerified: true,
			SpeedMbps:   55.0,
			UploadMbps:  45.0,
			PingMs:      15,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")

	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	startCtx, cancel := context.WithCancel(context.Background())
	if err := rtr.Start(startCtx); err != nil {
		cancel()
		t.Fatalf("rtr.Start: %v", err)
	}

	// Penalize ToolDesync and promote ToolTier0Proxy for ChannelYouTube.
	rtr.ChannelSelector().RecordSuccess(ChannelYouTube, ToolTier0Proxy, 15, 95.0, 70.0)
	rtr.ChannelSelector().RecordFailure(ChannelYouTube, ToolDesync, errors.New("tspu desync throttled"))
	rtr.ChannelSelector().RecordFailure(ChannelYouTube, ToolDesync, errors.New("tspu desync reset"))
	if ranked := rtr.ChannelSelector().RankedTools(ChannelYouTube, "www.youtube.com", "chrome.exe", rtr.toolAvailability()); len(ranked) == 0 || ranked[0] != ToolTier0Proxy {
		cancel()
		_ = rtr.Stop()
		t.Fatalf("expected ToolTier0Proxy ranked #1 for ChannelYouTube, got %+v", ranked)
	}

	// Verify HandleTunTargetForApp (laneDesync for www.youtube.com) bypasses ToolDesync directly to Tier0 SOCKS5.
	callCtx, callCancel := context.WithTimeout(startCtx, 4*time.Second)
	defer callCancel()
	c, err := rtr.HandleTunTargetForApp(callCtx, echoAddr, "www.youtube.com", "chrome.exe")
	if err != nil {
		cancel()
		_ = rtr.Stop()
		t.Fatalf("HandleTunTargetForApp YouTube bypass failed: %v", err)
	}
	if socksHits.Load() != 1 {
		_ = c.Close()
		cancel()
		_ = rtr.Stop()
		t.Fatalf("expected immediate TUN bypass to Tier0 SOCKS5 (1 hit), got socksHits=%d", socksHits.Load())
	}
	payload := bytes.Repeat([]byte("Y"), 70*1024)
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	writeErrCh := make(chan error, 1)
	go func() {
		_, wErr := c.Write(payload)
		writeErrCh <- wErr
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		_ = c.Close()
		cancel()
		_ = rtr.Stop()
		t.Fatalf("read echoed TUN YouTube payload: %v", err)
	}
	if wErr := <-writeErrCh; wErr != nil {
		_ = c.Close()
		cancel()
		_ = rtr.Stop()
		t.Fatalf("write TUN YouTube payload: %v", wErr)
	}
	time.Sleep(25 * time.Millisecond)
	_ = c.Close()
	if !bytes.Equal(got, payload) {
		cancel()
		_ = rtr.Stop()
		t.Fatalf("echoed TUN payload mismatch")
	}

	cancel()
	if err := rtr.Stop(); err != nil {
		t.Fatalf("rtr.Stop: %v", err)
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+1 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after Router.Stop: base=%d after=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestRouter_ZeroByteAndMidTLSStallDemotesMASQUEInChannelSelector(t *testing.T) {
	dir := t.TempDir()
	origCfg := config.Get()
	defer func() {
		_ = config.Update(func(c *config.AppConfig) {
			*c = origCfg
		})
	}()
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.YouTubeDesync = true
		c.SmartAutoDetect = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	const testSNI = "consumer-masque.cloudflareclient.com"
	cert, rootCAs := generateRouterTestCert(t, testSNI)
	leafParsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	spkiB64 := base64.StdEncoding.EncodeToString(leafParsed.RawSubjectPublicKeyInfo)

	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"cf-router-stall","token":"tok-router-stall","config":{"peers":[{"public_key":"`+spkiB64+`","endpoint":{"v4":"127.0.0.1:443","ports":[443]}}],"interface":{"addresses":{"v4":"172.16.0.77"}}}}`)
	}))
	defer regSrv.Close()

	srvTLS := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequestClientCert,
	})
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", srvTLS, &quic.Config{
		EnableDatagrams: true,
		Allow0RTT:       true,
		MaxIdleTimeout:  20 * time.Second,
	})
	if err != nil {
		t.Fatalf("quic.ListenAddrEarly: %v", err)
	}

	const connectIPMTU = 1280
	const connectIPPktOff = 16
	var postFinishedGets atomic.Int32
	var h3WG sync.WaitGroup
	stallDone := make(chan struct{})
	h3Srv := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto != "connect-ip" || r.Header.Get("Capsule-Protocol") != "?1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tunSrv, tnetSrv, sErr := amneziawg.CreateNetTUN(
				[]netip.Addr{netip.MustParseAddr("198.51.100.50")},
				[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
				connectIPMTU,
			)
			if sErr != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			tlsLn, lErr := tnetSrv.ListenTCPAddrPort(netip.MustParseAddrPort("198.51.100.50:443"))
			if lErr != nil {
				_ = tunSrv.Close()
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			str, stErr := w.(http3.HTTPStreamer).HTTPStream()
			if stErr != nil {
				_ = tlsLn.Close()
				_ = tunSrv.Close()
				return
			}
			_, _ = str.Write(masque.BuildAddressAssignCapsule(0, netip.MustParsePrefix("172.16.0.9/32")))

			h3WG.Add(1)
			defer h3WG.Done()
			defer func() {
				_ = tlsLn.Close()
				_ = tunSrv.Close()
				_ = str.Close()
			}()

			// TSPU mid-TLS stall server: completes SYN-ACK -> reads ClientHello -> replies ServerHello ->
			// reads Client Finished + GET -> stalls indefinitely with 0 post-handshake application bytes.
			go func() {
				for {
					c, aErr := tlsLn.Accept()
					if aErr != nil {
						return
					}
					go func(cn net.Conn) {
						defer cn.Close()
						buf := make([]byte, 512)
						_ = cn.SetReadDeadline(time.Now().Add(4 * time.Second))
						n, rErr := cn.Read(buf)
						if rErr != nil || n == 0 {
							return
						}
						// ServerHello record (satisfies overseasFirstWriteConn.readDone && bytesDown > 0).
						serverHello := []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00}
						if _, wErr := cn.Write(serverHello); wErr != nil {
							return
						}
						_ = cn.SetReadDeadline(time.Now().Add(4 * time.Second))
						n2, r2Err := cn.Read(buf)
						if r2Err != nil || n2 == 0 {
							return
						}
						postFinishedGets.Add(1)
						// Stall silently (0 app bytes returned) until overseasPostHandshakeReadTimeout fires.
						select {
						case <-stallDone:
						case <-r.Context().Done():
						case <-time.After(10 * time.Second):
						}
					}(c)
				}
			}()

			go func() {
				buf := make([]byte, connectIPPktOff+connectIPMTU+256)
				sizes := make([]int, 1)
				for {
					n, rErr := tunSrv.Read([][]byte{buf}, sizes, connectIPPktOff)
					if rErr != nil {
						return
					}
					if n < 1 || sizes[0] <= 0 {
						continue
					}
					dg := make([]byte, 1+sizes[0])
					dg[0] = 0x00
					copy(dg[1:], buf[connectIPPktOff:connectIPPktOff+sizes[0]])
					if sErr := str.SendDatagram(dg); sErr != nil {
						return
					}
				}
			}()
			writeBuf := make([]byte, connectIPPktOff+65536)
			for {
				dg, rErr := str.ReceiveDatagram(r.Context())
				if rErr != nil {
					return
				}
				ctxID, off, pErr := quicvarint.Parse(dg)
				if pErr != nil || ctxID != 0 {
					continue
				}
				ipPkt := dg[off:]
				copy(writeBuf[connectIPPktOff:], ipPkt)
				_, _ = tunSrv.Write([][]byte{writeBuf[:connectIPPktOff+len(ipPkt)]}, connectIPPktOff)
			}
		}),
	}
	srvDone := make(chan error, 1)
	go func() { srvDone <- h3Srv.ServeListener(ln) }()
	cleanupSrv := func() {
		close(stallDone)
		_ = ln.Close()
		_ = h3Srv.Close()
		h3WG.Wait()
		select {
		case <-srvDone:
		case <-time.After(2 * time.Second):
		}
	}
	defer cleanupSrv()

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, socksHits, stopSOCKS := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSOCKS()

	loopbackDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host != "127.0.0.1" && host != "::1" && host != "localhost" {
			return nil, errors.New("offline loopback test dialer blocked external IP: " + addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	pm := manager.NewManager(loopbackDial)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "socks5_de_tier0",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "DE",
			IsAlive:     true,
			E2EVerified: true,
			SpeedMbps:   25.0,
			UploadMbps:  20.0,
			PingMs:      150,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	regPool := x509.NewCertPool()
	regPool.AddCert(regSrv.Certificate())
	rtr.MASQUE().SetEndpointsForTest(ln.Addr().String(), regSrv.URL+"/v0a2158/reg", testSNI, rootCAs)
	rtr.MASQUE().SetHTTPClient(&http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: regPool},
		},
	})
	rtr.MASQUE().SetPhysicalBinders(
		loopbackDial,
		func(ctx context.Context, network string) (net.PacketConn, error) {
			return net.ListenPacket(network, "127.0.0.1:0")
		},
		func(ctx context.Context, host string) ([]net.IP, error) {
			if strings.Contains(strings.ToLower(host), "youtube") {
				return []net.IP{net.ParseIP("198.51.100.50")}, nil
			}
			return nil, errors.New("offline dns test")
		},
		nil,
	)

	probeCtx, probeCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer probeCancel()
	if _, err := rtr.MASQUE().Probe(probeCtx); err != nil {
		t.Fatalf("MASQUE Probe failed: %v", err)
	}

	// 1. Verify dialViaMASQUEOrWarpPlusTCP does NOT prematurely credit ToolMASQUE Successes on TCP Dial.
	cDialOnly, _, err := rtr.dialViaMASQUEOrWarpPlusTCP(probeCtx, ChannelYouTube, "www.youtube.com", "chrome.exe", "198.51.100.50:443")
	if err != nil {
		t.Fatalf("dialViaMASQUEOrWarpPlusTCP failed: %v", err)
	}
	_ = cDialOnly.Close()
	for _, snap := range rtr.ChannelSelector().Snapshot(rtr.toolAvailability()) {
		if snap.Channel == ChannelYouTube {
			for _, st := range snap.RankedTools {
				if st.Tool == ToolMASQUE && st.Successes != 0 {
					t.Fatalf("expected ToolMASQUE Successes=0 immediately after TCP Dial, got %d", st.Successes)
				}
			}
		}
	}

	// 2. Seed ChannelYouTube with ToolDesync in failure cooldown and ToolMASQUE ahead of ToolTier0Proxy, then start Router.
	rtr.ChannelSelector().RecordFailure(ChannelYouTube, ToolDesync, errors.New("desync unavailable"))
	rtr.ChannelSelector().RecordSuccess(ChannelYouTube, ToolMASQUE, 10, 80.0, 80.0)
	rtr.ChannelSelector().RecordSuccess(ChannelYouTube, ToolTier0Proxy, 150, 25.0, 20.0)

	startCtx, cancel := context.WithCancel(context.Background())
	if err := rtr.Start(startCtx); err != nil {
		cancel()
		t.Fatalf("rtr.Start: %v", err)
	}
	defer func() {
		cancel()
		_ = rtr.Stop()
	}()

	// Stream 1: CONNECT www.youtube.com:443 -> ClientHello -> ServerHello (bytesDown>0) ->
	// Client Finished + GET -> server stalls -> router 6s timeout aborts and penalizes ToolMASQUE.
	rtr.mu.Lock()
	proxyAddr := rtr.ln.Addr().String()
	rtr.mu.Unlock()
	pConn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial router proxy: %v", err)
	}
	_ = pConn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(pConn, "CONNECT www.youtube.com:443 HTTP/1.1\r\nHost: www.youtube.com:443\r\n\r\n")
	if err != nil {
		_ = pConn.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(pConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		_ = pConn.Close()
		t.Fatalf("expected 200 CONNECT response, got %q err=%v", statusLine, err)
	}
	for {
		hl, hErr := br.ReadString('\n')
		if hErr != nil {
			_ = pConn.Close()
			t.Fatalf("read CONNECT headers: %v", hErr)
		}
		if hl == "\r\n" || hl == "\n" {
			break
		}
	}

	clientHello := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}
	if _, err := pConn.Write(clientHello); err != nil {
		_ = pConn.Close()
		t.Fatalf("write ClientHello: %v", err)
	}
	serverHello := make([]byte, 10)
	if _, err := io.ReadFull(br, serverHello); err != nil {
		_ = pConn.Close()
		t.Fatalf("read ServerHello: %v", err)
	}
	if serverHello[0] != 0x16 || serverHello[5] != 0x02 {
		_ = pConn.Close()
		t.Fatalf("unexpected ServerHello bytes: %x", serverHello)
	}

	// Send post-handshake Client Finished + GET; server stalls silently, so Router must time out at ~6s.
	if _, err := io.WriteString(pConn, "CLIENT_FINISHED_AND_HTTP_GET"); err != nil {
		_ = pConn.Close()
		t.Fatalf("write post-handshake GET: %v", err)
	}
	waitStart := time.Now()
	_ = pConn.SetReadDeadline(time.Now().Add(9 * time.Second))
	tmp := make([]byte, 64)
	nPost, postErr := br.Read(tmp)
	waitDur := time.Since(waitStart)
	_ = pConn.Close()

	if nPost != 0 || postErr == nil {
		t.Fatalf("expected post-handshake stalled stream termination (n=0, err!=nil), got n=%d err=%v", nPost, postErr)
	}
	if ne, ok := postErr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("client read timed out at %v before Router's 6s post-handshake timeout fired", waitDur)
	}
	if postFinishedGets.Load() == 0 {
		t.Fatalf("expected server to receive post-handshake GET before stalling")
	}

	// Verify ChannelToolSelector demoted ToolMASQUE (Failures>=1, InCooldown=true, Successes unchanged at 1)
	// and rotated ChannelYouTube ActiveTool to ToolTier0Proxy.
	var ytSnap *ChannelToolSnapshot
	snapDeadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(snapDeadline) {
		for _, s := range rtr.ChannelSelector().Snapshot(rtr.toolAvailability()) {
			if s.Channel == ChannelYouTube {
				cp := s
				if cp.ActiveTool == ToolTier0Proxy {
					ytSnap = &cp
				}
			}
		}
		if ytSnap != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if ytSnap == nil {
		t.Fatalf("expected ChannelYouTube ActiveTool to rotate to ToolTier0Proxy after mid-TLS stall; snaps=%+v", rtr.ChannelSelector().Snapshot(rtr.toolAvailability()))
	}
	var foundMASQUE *ChannelToolStats
	for i := range ytSnap.RankedTools {
		if ytSnap.RankedTools[i].Tool == ToolMASQUE {
			cp := ytSnap.RankedTools[i]
			foundMASQUE = &cp
		}
	}
	if foundMASQUE == nil || foundMASQUE.Failures < 1 || !foundMASQUE.InCooldown || foundMASQUE.Successes != 1 {
		t.Fatalf("expected ToolMASQUE penalized (Failures>=1, InCooldown=true, Successes==1), got %+v (full=%+v)", foundMASQUE, ytSnap)
	}

	// Stream 2: Immediate retry routes cleanly via Tier0 SOCKS5 fallback instead of broken MASQUE.
	pConn2, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy after rotation: %v", err)
	}
	defer pConn2.Close()
	_ = pConn2.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(pConn2, "CONNECT www.youtube.com:443 HTTP/1.1\r\nHost: www.youtube.com:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT 2: %v", err)
	}
	br2 := bufio.NewReader(pConn2)
	sl2, err := br2.ReadString('\n')
	if err != nil || !strings.Contains(sl2, "200") {
		t.Fatalf("expected 200 CONNECT response 2, got %q err=%v", sl2, err)
	}
	for {
		hl, hErr := br2.ReadString('\n')
		if hErr != nil {
			t.Fatalf("read CONNECT headers 2: %v", hErr)
		}
		if hl == "\r\n" || hl == "\n" {
			break
		}
	}
	want2 := append([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}, []byte("SOCKS5-AFTER-MASQUE-STALL")...)
	if _, err := pConn2.Write(want2); err != nil {
		t.Fatalf("write failover payload: %v", err)
	}
	got2 := make([]byte, len(want2))
	if _, err := io.ReadFull(br2, got2); err != nil {
		t.Fatalf("read failover echo: %v", err)
	}
	if !bytes.Equal(got2, want2) || socksHits.Load() < 1 {
		t.Fatalf("expected Tier0 SOCKS5 echo failover success, socksHits=%d got=%q want=%q", socksHits.Load(), got2, want2)
	}
}

func TestTGWSHttpsProtectionAndExternalAIIsolation(t *testing.T) {
	if !isTelegramHTTPSWebDomain("api.telegram.org") || !isTelegramHTTPSWebDomain("t.me") || !isTelegramHTTPSWebDomain("telegram.org") {
		t.Fatal("expected Telegram HTTPS web domains detected")
	}
	if isTelegramHTTPSWebDomain("149.154.167.50") {
		t.Fatal("raw Telegram DC IP must not be classified as HTTPS web domain")
	}
	if !isNonMTProtoHTTPClientApp(`C:\Program Files\Google\Chrome\Application\chrome.exe`) ||
		!isNonMTProtoHTTPClientApp("curl.exe") ||
		!isNonMTProtoHTTPClientApp("msedge.exe") {
		t.Fatal("expected browser/CLI executables classified as non-MTProto HTTP clients")
	}
	if isNonMTProtoHTTPClientApp("Telegram.exe") || isNonMTProtoHTTPClientApp("ledger.exe") || isNonMTProtoHTTPClientApp("digital_wallet.exe") {
		t.Fatal("exact basename matching must not falsely match Telegram.exe, ledger.exe, or digital_wallet.exe")
	}
	if !isExternalThirdPartyAIHost("chatgpt.com") || !isExternalThirdPartyAIHost("api.openai.com") || !isExternalThirdPartyAIHost("claude.ai") {
		t.Fatal("expected third-party AI hosts isolated under external-ai")
	}
	if isExternalThirdPartyAIHost("daily-cloudcode-pa.googleapis.com") || isExternalThirdPartyAIHost("accounts.google.com") {
		t.Fatal("Google/Antigravity hosts must NOT be classified as external-ai")
	}
}
