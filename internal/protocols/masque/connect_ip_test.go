package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/protocols/amneziawg"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"golang.org/x/net/http2"
)

func TestConnectIP_AutoRegisterRFC9484AndGVisorEcho(t *testing.T) {
	const testSNI = "consumer-masque.cloudflareclient.com"
	cert, rootCAs := generateTestCertAndPool(t, testSNI)
	leafParsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	leafSPKIDigest := sha256.Sum256(leafParsed.RawSubjectPublicKeyInfo)
	leafSPKIHex := hex.EncodeToString(leafSPKIDigest[:])
	leafSPKIB64 := base64.StdEncoding.EncodeToString(leafParsed.RawSubjectPublicKeyInfo)

	// 1. Start mock Cloudflare WARP Registration API enforcing valid client pubkey & issuing mTLS + endpoint SPKI.
	var regCalls atomic.Int32
	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		regCalls.Add(1)
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		var req cfRegRequest
		_ = json.Unmarshal(body, &req)
		if req.Key == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, wgPub := generateTestX25519B64(t)
		_ = wgPub
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "cf-warp-dev-9484",
			"token": "tok-9484",
			"config": map[string]any{
				"peers": []map[string]any{
					{
						"public_key": leafSPKIB64,
						"endpoint": map[string]any{
							"v4":    "162.159.198.1:443",
							"ports": []int{443, 2408},
						},
					},
				},
				"interface": map[string]any{
					"addresses": map[string]any{
						"v4": "172.16.0.77",
					},
				},
			},
		})
	}))
	defer regSrv.Close()

	// 2. Start RFC 9484 CONNECT-IP HTTP/3 Server backed by server-side gVisor stack (172.16.0.1:8443 TCP echo).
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

	var connectIPCount atomic.Int32
	var clientCertSeen atomic.Int32
	var srvWG sync.WaitGroup

	h3Srv := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto != "connect-ip" || r.Header.Get("Capsule-Protocol") != "?1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				clientCertSeen.Add(1)
			}
			connectIPCount.Add(1)

			// Create server-side gVisor stack for TEST-NET-2 public IP 198.51.100.10 with TCP echo listener.
			tunSrv, tnetSrv, sErr := amneziawg.CreateNetTUN(
				[]netip.Addr{netip.MustParseAddr("198.51.100.10")},
				[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
				connectIPMTU,
			)
			if sErr != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			echoLn, lErr := tnetSrv.ListenTCPAddrPort(netip.MustParseAddrPort("198.51.100.10:8443"))
			if lErr != nil {
				_ = tunSrv.Close()
				w.WriteHeader(http.StatusInternalServerError)
				return
			}

			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)

			str, stErr := w.(http3.HTTPStreamer).HTTPStream()
			if stErr != nil {
				_ = echoLn.Close()
				_ = tunSrv.Close()
				return
			}

			// Send RFC 9484 ADDRESS_ASSIGN capsule assigning 172.16.0.9/32 to client.
			capFrame := BuildAddressAssignCapsule(0, netip.MustParsePrefix("172.16.0.9/32"))
			_, _ = str.Write(capFrame)

			srvWG.Add(1)
			defer srvWG.Done()
			defer func() {
				_ = echoLn.Close()
				_ = tunSrv.Close()
				_ = str.Close()
			}()

			// Accept echo TCP conns inside server-side gVisor stack.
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

			// Pump TX packets from server gVisor -> HTTP/3 Context ID 0x00 datagrams.
			go func() {
				buf := make([]byte, connectIPPacketOffset+connectIPMTU+256)
				sizes := make([]int, 1)
				for {
					n, rErr := tunSrv.Read([][]byte{buf}, sizes, connectIPPacketOffset)
					if rErr != nil {
						return
					}
					if n < 1 || sizes[0] <= 0 {
						continue
					}
					dg := make([]byte, 1+sizes[0])
					dg[0] = 0x00
					copy(dg[1:], buf[connectIPPacketOffset:connectIPPacketOffset+sizes[0]])
					if sErr := str.SendDatagram(dg); sErr != nil {
						return
					}
				}
			}()

			// Pump RX datagrams from HTTP/3 -> server gVisor stack.
			writeBuf := make([]byte, connectIPPacketOffset+65536)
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
				copy(writeBuf[connectIPPacketOffset:], ipPkt)
				_, _ = tunSrv.Write([][]byte{writeBuf[:connectIPPacketOffset+len(ipPkt)]}, connectIPPacketOffset)
			}
		}),
	}

	srvErrCh := make(chan error, 1)
	go func() { srvErrCh <- h3Srv.ServeListener(ln) }()
	defer func() {
		_ = ln.Close()
		_ = h3Srv.Close()
		srvWG.Wait()
		select {
		case <-srvErrCh:
		case <-time.After(2 * time.Second):
		}
	}()

	// 3. Configure Manager WITHOUT passing rootCAs to buildMASQUETLSConfig so it exercises SPKI pinning + mTLS.
	credPath := filepath.Join(t.TempDir(), "warp_credentials.json")
	mgr := NewManager(credPath)
	regPool := x509.NewCertPool()
	regPool.AddCert(regSrv.Certificate())
	mgr.SetEndpointsForTest(ln.Addr().String(), regSrv.URL+"/v0a2158/reg", testSNI, nil)
	mgr.SetHTTPClient(&http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: regPool},
		},
	})
	mgr.SetPinnedSPKIsForTest([]string{leafSPKIHex})
	_ = rootCAs

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// Probe must auto-register WARP identity -> persist warp_credentials.json -> establish CONNECT-IP with mTLS.
	rttMs, err := mgr.Probe(ctx)
	if err != nil {
		t.Fatalf("Manager.Probe (CONNECT-IP auto-register) failed: %v", err)
	}
	if rttMs < 1 {
		t.Fatalf("expected RTT >= 1ms, got %d", rttMs)
	}
	if regCalls.Load() != 1 {
		t.Fatalf("expected Probe to auto-register credentials once, got %d", regCalls.Load())
	}
	if _, statErr := os.Stat(credPath); statErr != nil {
		t.Fatalf("expected warp_credentials.json persisted at %s: %v", credPath, statErr)
	}
	if st := mgr.Status(); !st.Ready || st.Mode != ModeUsqueH3ConnectIP {
		t.Fatalf("expected Status Ready=true Mode=%s, got %+v", ModeUsqueH3ConnectIP, st)
	}
	if clientCertSeen.Load() == 0 {
		t.Fatalf("expected enrolled ECDSA mTLS certificate sent during CONNECT-IP handshake")
	}

	// Settle baseline goroutine count before Dial + Close leak verification.
	time.Sleep(40 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	// 4. Strict AI/Google isolation blocks BEFORE touching CONNECT-IP session.
	beforeIsolated := connectIPCount.Load()
	if _, err := mgr.Dial(ctx, "claude.ai", "Claude.exe", "198.51.100.10:8443"); !errors.Is(err, ErrWARPIsolatedDomain) {
		t.Fatalf("expected ErrWARPIsolatedDomain for claude.ai, got %v", err)
	}
	if connectIPCount.Load() != beforeIsolated {
		t.Fatalf("isolated AI host triggered CONNECT-IP")
	}

	// 5. Dial TCP over RFC 9484 CONNECT-IP gVisor stack -> TCP echo roundtrip.
	conn, err := mgr.Dial(ctx, "example.com", "chrome.exe", "198.51.100.10:8443")
	if err != nil {
		t.Fatalf("Manager.Dial over RFC 9484 CONNECT-IP failed: %v", err)
	}
	want := []byte("RFC9484-CONNECT-IP-ECHO-OK")
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write(want); err != nil {
		_ = conn.Close()
		t.Fatalf("CONNECT-IP TCP write: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		_ = conn.Close()
		t.Fatalf("CONNECT-IP TCP read: %v", err)
	}
	_ = conn.Close()
	if string(got) != string(want) {
		t.Fatalf("CONNECT-IP TCP echo mismatch: got %q want %q", got, want)
	}

	if err := mgr.Close(); err != nil {
		t.Fatalf("Manager.Close: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+1 {
			break
		}
		runtime.Gosched()
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+2 {
		t.Fatalf("goroutine leak after CONNECT-IP Close(): before=%d after=%d", baseGoroutines, after)
	}
}

func TestPhysicalBinders_DoHResolutionAndProxyFallback(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	var dnsQueries atomic.Int32
	var physicalDialCalls atomic.Int32
	var fallbackCalls atomic.Int32

	mgr := NewManager("")
	mgr.SetPhysicalBinders(
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			physicalDialCalls.Add(1)
			return nil, errors.New("simulated ISP TCP block on direct physical NIC")
		},
		func(ctx context.Context, network string) (net.PacketConn, error) {
			return net.ListenPacket("udp4", "127.0.0.1:0")
		},
		func(ctx context.Context, host string) ([]net.IP, error) {
			dnsQueries.Add(1)
			return []net.IP{net.ParseIP("198.51.100.88")}, nil
		},
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			fallbackCalls.Add(1)
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, echoLn.Addr().String())
		},
	)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	c, err := mgr.dialWARPAPIConnection(ctx, "tcp", "api.cloudflareclient.com:443")
	if err != nil {
		t.Fatalf("dialWARPAPIConnection fallback failed: %v", err)
	}
	_ = c.Close()
	if dnsQueries.Load() != 1 || physicalDialCalls.Load() != 2 || fallbackCalls.Load() != 1 {
		t.Fatalf("unexpected call counts: dns=%d physical=%d fallback=%d",
			dnsQueries.Load(), physicalDialCalls.Load(), fallbackCalls.Load())
	}
}

func TestConnectIP_H2FallbackAndGVisorEcho(t *testing.T) {
	const testSNI = "consumer-masque.cloudflareclient.com"
	cert, rootCAs := generateTestCertAndPool(t, testSNI)
	leafParsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	leafSPKIDigest := sha256.Sum256(leafParsed.RawSubjectPublicKeyInfo)
	leafSPKIHex := hex.EncodeToString(leafSPKIDigest[:])

	var h2Hits atomic.Int32
	var srvWG sync.WaitGroup
	h2Mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Header.Get("cf-connect-proto") != "cf-connect-ip" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		h2Hits.Add(1)
		tunSrv, tnetSrv, sErr := amneziawg.CreateNetTUN(
			[]netip.Addr{netip.MustParseAddr("198.51.100.30")},
			[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
			connectIPMTU,
		)
		if sErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		echoLn, lErr := tnetSrv.ListenTCPAddrPort(netip.MustParseAddrPort("198.51.100.30:8443"))
		if lErr != nil {
			_ = tunSrv.Close()
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}

		srvWG.Add(1)
		defer srvWG.Done()
		defer func() {
			_ = echoLn.Close()
			_ = tunSrv.Close()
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
			buf := make([]byte, connectIPPacketOffset+connectIPMTU+256)
			sizes := make([]int, 1)
			for {
				n, rErr := tunSrv.Read([][]byte{buf}, sizes, connectIPPacketOffset)
				if rErr != nil || n < 1 || sizes[0] <= 0 {
					return
				}
				pkt := buf[connectIPPacketOffset : connectIPPacketOffset+sizes[0]]
				frame := quicvarint.Append(nil, 0)
				frame = quicvarint.Append(frame, uint64(len(pkt)))
				frame = append(frame, pkt...)
				if _, wErr := w.Write(frame); wErr != nil {
					return
				}
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
			}
		}()

		qr := quicvarint.NewReader(r.Body)
		writeBuf := make([]byte, connectIPPacketOffset+65536)
		for {
			cType, cErr := quicvarint.Read(qr)
			if cErr != nil {
				return
			}
			cLen, lErr := quicvarint.Read(qr)
			if lErr != nil || cLen > 65536 {
				return
			}
			cb := make([]byte, cLen)
			if _, rErr := io.ReadFull(r.Body, cb); rErr != nil {
				return
			}
			if cType == 0 && len(cb) > 0 {
				copy(writeBuf[connectIPPacketOffset:], cb)
				_, _ = tunSrv.Write([][]byte{writeBuf[:connectIPPacketOffset+len(cb)]}, connectIPPacketOffset)
			}
		}
	})

	tlsSrv := &http2.Server{}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(cn net.Conn) {
				if tc, ok := cn.(*tls.Conn); ok {
					if hsErr := tc.Handshake(); hsErr != nil {
						_ = cn.Close()
						return
					}
				}
				tlsSrv.ServeConn(cn, &http2.ServeConnOpts{Handler: h2Mux})
			}(c)
		}
	}()
	defer func() {
		_ = ln.Close()
		srvWG.Wait()
	}()
	_ = rootCAs

	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	credPath := filepath.Join(t.TempDir(), "warp_credentials.json")
	clientEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecDER, _ := x509.MarshalECPrivateKey(clientEC)
	spkiDER, _ := x509.MarshalPKIXPublicKey(&clientEC.PublicKey)
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))
	spkiB64 := base64.StdEncoding.EncodeToString(spkiDER)
	wgPriv, wgPub := generateTestX25519B64(t)
	if err := SaveCredentials(credPath, Credentials{
		DeviceID:            "cf-h2-dev",
		PrivateKeyPEM:       privPEM,
		PublicKey:           spkiB64,
		WGPrivateKey:        wgPriv,
		WGPublicKey:         wgPub,
		PeerPublicKey:       wgPub,
		MASQUEPeerPublicKey: "-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(leafParsed.RawSubjectPublicKeyInfo) + "\n-----END PUBLIC KEY-----\n",
		MASQUEEnrolled:      true,
		EndpointV4:          "162.159.198.2",
		EndpointPort:        443,
		ClientIPv4:          "172.16.0.99",
		CreatedAt:           time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("SaveCredentials: %v", err)
	}

	mgr := NewManager(credPath)
	mgr.SetEndpointsForTest(ln.Addr().String(), "", testSNI, nil)
	_ = leafSPKIHex

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// HTTP/3 UDP is not listening on ln (TCP only), so Manager must seamlessly fall back to HTTP/2 CONNECT-IP!
	rttMs, err := mgr.Probe(ctx)
	if err != nil {
		t.Fatalf("Manager.Probe H2 fallback failed: %v", err)
	}
	if rttMs < 1 || h2Hits.Load() == 0 {
		t.Fatalf("expected valid RTT & H2 hit, got rtt=%d hits=%d", rttMs, h2Hits.Load())
	}
	if st := mgr.Status(); !st.Ready || st.Mode != ModeUsqueH2ConnectIP {
		t.Fatalf("expected Status Ready=true Mode=%s, got %+v", ModeUsqueH2ConnectIP, st)
	}

	conn, err := mgr.Dial(ctx, "example.com", "chrome.exe", "198.51.100.30:8443")
	if err != nil {
		t.Fatalf("Manager.Dial H2 CONNECT-IP failed: %v", err)
	}
	want := []byte("CF-H2-CONNECT-IP-ECHO-OK")
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write(want); err != nil {
		_ = conn.Close()
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		_ = conn.Close()
		t.Fatalf("read: %v", err)
	}
	_ = conn.Close()
	if string(got) != string(want) {
		t.Fatalf("H2 CONNECT-IP echo mismatch: got %q want %q", got, want)
	}
	if err := mgr.Close(); err != nil {
		t.Fatalf("mgr.Close: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		runtime.Gosched()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after H2 CONNECT-IP Close: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
}
