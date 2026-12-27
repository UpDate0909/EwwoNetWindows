package hysteria2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"golang.org/x/crypto/blake2b"

	"ewwonet/internal/protocols"
)

func generateHy2TestCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

type hy2TestServerOpts struct {
	authSecret    string
	udpEnabled    bool
	tcpFailMsg    string
	stallTCPResp  time.Duration
	salamanderPSK []byte
	onClientHello func(*tls.ClientHelloInfo)
	onAuthReq     func(*http.Request)
}

type hy2TestServer struct {
	port    int
	cert    tls.Certificate
	udpSock *net.UDPConn
	qTr     *quic.Transport
	qLn     *quic.EarlyListener
	h3Srv   *http3.Server
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func startHy2TestServer(t *testing.T, opts hy2TestServerOpts) *hy2TestServer {
	t.Helper()
	cert := generateHy2TestCert(t, "hy2.test.local")

	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}

	var pktConn net.PacketConn = udpSock
	if len(opts.salamanderPSK) > 0 {
		pktConn = newSalamanderPacketConn(udpSock, opts.salamanderPSK)
	}

	qTr := &quic.Transport{Conn: pktConn}
	tlsCfg := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if opts.onClientHello != nil {
		baseCert := cert
		tlsCfg.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			opts.onClientHello(chi)
			return &tls.Config{
				Certificates: []tls.Certificate{baseCert},
				NextProtos:   []string{http3.NextProtoH3},
			}, nil
		}
	}

	qLn, err := qTr.ListenEarly(tlsCfg, &quic.Config{
		EnableDatagrams: true,
		MaxIdleTimeout:  15 * time.Second,
	})
	if err != nil {
		_ = qTr.Close()
		_ = udpSock.Close()
		t.Fatalf("ListenEarly: %v", err)
	}

	h3Srv := &http3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if opts.onAuthReq != nil {
				opts.onAuthReq(r)
			}
			if r.Method != http.MethodPost || r.URL.Path != "/auth" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.Header.Get("Hysteria-Auth") != opts.authSecret {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if opts.udpEnabled {
				w.Header().Set("Hysteria-UDP", "true")
			} else {
				w.Header().Set("Hysteria-UDP", "false")
			}
			w.Header().Set("Hysteria-CC-RX", "auto")
			w.Header().Set("Hysteria-Padding", "server-padding-0123456789")
			w.WriteHeader(hy2StatusAuthOK)
		}),
		StreamDispatcher: func(ft http3.FrameType, str *quic.Stream, err error) (bool, error) {
			if err != nil || ft != hy2FrameTypeTCPRequest {
				return false, err
			}
			go handleHy2TCPStream(str, opts.tcpFailMsg, opts.stallTCPResp)
			return true, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := &hy2TestServer{
		port:    udpSock.LocalAddr().(*net.UDPAddr).Port,
		cert:    cert,
		udpSock: udpSock,
		qTr:     qTr,
		qLn:     qLn,
		h3Srv:   h3Srv,
		cancel:  cancel,
	}

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			qc, err := qLn.Accept(ctx)
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func(conn *quic.Conn) {
				defer srv.wg.Done()
				srv.wg.Add(1)
				go func() {
					defer srv.wg.Done()
					serveHy2UDPDatagrams(ctx, conn)
				}()
				_ = h3Srv.ServeQUICConn(conn)
			}(qc)
		}
	}()

	return srv
}

func (s *hy2TestServer) close() {
	s.cancel()
	_ = s.h3Srv.Close()
	_ = s.qLn.Close()
	_ = s.qTr.Close()
	_ = s.udpSock.Close()
	s.wg.Wait()
}

func handleHy2TCPStream(str *quic.Stream, failMsg string, stall time.Duration) {
	defer str.Close()
	vr := quicvarint.NewReader(str)
	ft, err := quicvarint.Read(vr)
	if err != nil || ft != hy2FrameTypeTCPRequest {
		return
	}
	addrLen, err := quicvarint.Read(vr)
	if err != nil || addrLen == 0 || addrLen > hy2MaxMessageLength {
		return
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(str, addrBuf); err != nil {
		return
	}
	padLen, err := quicvarint.Read(vr)
	if err != nil || padLen > hy2MaxPaddingLength {
		return
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, str, int64(padLen)); err != nil {
			return
		}
	}

	if stall > 0 {
		select {
		case <-time.After(stall):
		case <-str.Context().Done():
			return
		}
	}

	var resp []byte
	if failMsg != "" {
		resp = append(resp, 0x01)
		resp = quicvarint.Append(resp, uint64(len(failMsg)))
		resp = append(resp, failMsg...)
	} else {
		resp = append(resp, 0x00)
		resp = quicvarint.Append(resp, 0)
	}
	pad := []byte("srvpad")
	resp = quicvarint.Append(resp, uint64(len(pad)))
	resp = append(resp, pad...)
	if _, err := str.Write(resp); err != nil {
		return
	}
	if failMsg != "" {
		return
	}

	// Bidirectional echo until client closes write side.
	_, _ = io.Copy(str, str)
}

func serveHy2UDPDatagrams(ctx context.Context, conn *quic.Conn) {
	type fragState struct {
		addr      string
		fragCount uint8
		frags     [][]byte
		received  uint8
		totalLen  int
	}
	frags := make(map[uint16]*fragState)

	for {
		raw, err := conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		sid, pktID, fragID, fragCount, addr, data, ok := parseUDPMessage(raw)
		if !ok || fragCount == 0 {
			continue
		}
		if fragCount == 1 {
			if addr == "ooo.frag.test:53" && len(data) >= 9 {
				// Split into 3 fragments and send out of order: frag 2, frag 0, frag 1.
				c1 := len(data) / 3
				c2 := 2 * len(data) / 3
				_ = conn.SendDatagram(serializeUDPMessage(sid, 4242, 2, 3, addr, data[c2:]))
				_ = conn.SendDatagram(serializeUDPMessage(sid, 4242, 0, 3, addr, data[:c1]))
				_ = conn.SendDatagram(serializeUDPMessage(sid, 4242, 1, 3, addr, data[c1:c2]))
				continue
			}
			_ = conn.SendDatagram(serializeUDPMessage(sid, pktID, 0, 1, addr, data))
			continue
		}
		if fragID >= fragCount {
			continue
		}
		fg, exists := frags[pktID]
		if !exists || fg.fragCount != fragCount {
			fg = &fragState{
				addr:      addr,
				fragCount: fragCount,
				frags:     make([][]byte, fragCount),
			}
			frags[pktID] = fg
		}
		if fg.frags[fragID] == nil {
			fg.frags[fragID] = data
			fg.received++
			fg.totalLen += len(data)
		}
		if fg.received == fg.fragCount {
			assembled := make([]byte, 0, fg.totalLen)
			for _, part := range fg.frags {
				assembled = append(assembled, part...)
			}
			delete(frags, pktID)
			// Echo back using single datagram if fits, else split in 2 fragments.
			pkt := serializeUDPMessage(sid, pktID, 0, 1, fg.addr, assembled)
			if err := conn.SendDatagram(pkt); err != nil {
				var tooLarge *quic.DatagramTooLargeError
				if errors.As(err, &tooLarge) {
					hdrLen := 8 + quicvarint.Len(uint64(len(fg.addr))) + len(fg.addr)
					maxP := int(tooLarge.MaxDatagramPayloadSize) - hdrLen
					if maxP > 0 {
						fc := uint8((len(assembled) + maxP - 1) / maxP)
						off := 0
						for fid := uint8(0); fid < fc; fid++ {
							end := off + maxP
							if end > len(assembled) {
								end = len(assembled)
							}
							_ = conn.SendDatagram(serializeUDPMessage(sid, pktID, fid, fc, fg.addr, assembled[off:end]))
							off = end
						}
					}
				}
			}
		}
	}
}

func TestParsePinSHA256(t *testing.T) {
	var raw [32]byte
	for i := range raw {
		raw[i] = byte(i * 7)
	}
	hexUpper := strings.ToUpper(hex.EncodeToString(raw[:]))
	var colonParts []string
	for i := 0; i < len(hexUpper); i += 2 {
		colonParts = append(colonParts, hexUpper[i:i+2])
	}
	colonHex := strings.Join(colonParts, ":")
	dashHex := strings.Join(colonParts, "-")
	stdB64 := base64.StdEncoding.EncodeToString(raw[:])
	rawStdB64 := base64.RawStdEncoding.EncodeToString(raw[:])
	urlB64 := base64.URLEncoding.EncodeToString(raw[:])
	rawURLB64 := base64.RawURLEncoding.EncodeToString(raw[:])

	pin, has, err := parsePinSHA256("   ")
	if err != nil || has || pin != ([32]byte{}) {
		t.Fatalf("empty pin expected (zero, false, nil), got (%x, %v, %v)", pin, has, err)
	}

	validCases := []string{
		hexUpper,
		strings.ToLower(hexUpper),
		colonHex,
		dashHex,
		"sha256/" + colonHex,
		"SHA256:" + dashHex,
		"sha256/" + stdB64,
		"sha256:" + rawStdB64,
		"sha256/" + urlB64,
		rawURLB64,
		"  sha256/ " + stdB64 + " ",
	}
	for _, in := range validCases {
		got, hasPin, err := parsePinSHA256(in)
		if err != nil || !hasPin || got != raw {
			t.Fatalf("parsePinSHA256(%q) = (%x, %v, %v), want %x", in, got, hasPin, err, raw)
		}
	}

	invalidCases := []string{
		"sha256/",
		"sha256:",
		"not-a-pin",
		hexUpper[:62],
		rawStdB64 + "====",
		rawStdB64[:40],
	}
	for _, in := range invalidCases {
		if _, _, err := parsePinSHA256(in); err == nil {
			t.Fatalf("parsePinSHA256(%q) expected error, got nil", in)
		}
	}
}

func TestHysteria2HTTP3AuthAndTCPEcho(t *testing.T) {
	var seenAuth, seenCCRX, seenPad string
	var authCalls atomic.Int32

	srv := startHy2TestServer(t, hy2TestServerOpts{
		authSecret: "super-secret-hy2",
		udpEnabled: true,
		onAuthReq: func(r *http.Request) {
			authCalls.Add(1)
			seenAuth = r.Header.Get("Hysteria-Auth")
			seenCCRX = r.Header.Get("Hysteria-CC-RX")
			seenPad = r.Header.Get("Hysteria-Padding")
		},
	})
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Valid auth + multi-KB bidirectional TCP stream echo.
	conn, err := DialHysteria2(ctx, protocols.Endpoint{
		Protocol: "hysteria2",
		Host:     "127.0.0.1",
		Port:     srv.port,
		Secret:   "super-secret-hy2",
		SNI:      "hy2.test.local",
		Insecure: true,
	}, "example.com:443")
	if err != nil {
		t.Fatalf("DialHysteria2: %v", err)
	}

	if authCalls.Load() != 1 {
		t.Fatalf("expected 1 /auth call, got %d", authCalls.Load())
	}
	if seenAuth != "super-secret-hy2" || seenCCRX != "0" || len(seenPad) < 64 || len(seenPad) > 512 {
		t.Fatalf("unexpected /auth headers: auth=%q ccrx=%q padLen=%d", seenAuth, seenCCRX, len(seenPad))
	}
	for i := 0; i < len(seenPad); i++ {
		if !strings.ContainsRune(hy2PaddingCharset, rune(seenPad[i])) {
			t.Fatalf("padding byte %q outside charset", seenPad[i])
		}
	}

	payload := bytes.Repeat([]byte("hysteria2-tcp-stream-echo-"), 900)
	if n, err := conn.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write: (%d, %v)", n, err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("TCP echo mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
	_ = conn.Close()

	// 2. Auth failure (403) must fail cleanly without leaking QUIC connection.
	if _, err := DialHysteria2(ctx, protocols.Endpoint{
		Protocol: "hysteria2",
		Host:     "127.0.0.1",
		Port:     srv.port,
		Secret:   "wrong-secret",
		SNI:      "hy2.test.local",
		Insecure: true,
	}, "example.com:443"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 auth failure, got %v", err)
	}
}

func TestHysteria2RemoteTCPErrorAndDeadlines(t *testing.T) {
	srv := startHy2TestServer(t, hy2TestServerOpts{
		authSecret: "sec",
		tcpFailMsg: "connection refused by upstream",
	})
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := Dial(ctx, protocols.Endpoint{
		Protocol: "hysteria2",
		Host:     "127.0.0.1",
		Port:     srv.port,
		Secret:   "sec",
		SNI:      "hy2.test.local",
		Insecure: true,
	}, "127.0.0.1:9")
	if err == nil || !strings.Contains(err.Error(), "connection refused by upstream") {
		t.Fatalf("expected remote dial error message, got %v", err)
	}
}

func TestHysteria2UDPDatagramAndMultiFragment(t *testing.T) {
	srv := startHy2TestServer(t, hy2TestServerOpts{
		authSecret: "udp-sec",
		udpEnabled: true,
	})
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pc, err := DialPacket(ctx, protocols.Endpoint{
		Protocol: "hysteria2",
		Host:     "127.0.0.1",
		Port:     srv.port,
		Secret:   "udp-sec",
		SNI:      "hy2.test.local",
		Insecure: true,
	}, "8.8.8.8:53")
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer pc.Close()

	// 1. Small single-datagram roundtrip.
	small := []byte("hy2-single-dgram")
	if n, err := pc.WriteTo(small, protocols.TargetAddr("1.1.1.1:53")); err != nil || n != len(small) {
		t.Fatalf("WriteTo(small): (%d, %v)", n, err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], small) || addr.String() != "1.1.1.1:53" {
		t.Fatalf("ReadFrom(small): (%d, %v, %v) data=%q", n, addr, err, buf[:n])
	}

	// 2. Large payload triggering client-side multi-fragment WriteTo + server reassembly + multi-fragment echo!
	large := bytes.Repeat([]byte("FRAGMENTED-HY2-UDP-"), 110) // > 2000 bytes (> QUIC max datagram ~1200)
	if n, err := pc.WriteTo(large, nil); err != nil || n != len(large) {
		t.Fatalf("WriteTo(large): (%d, %v)", n, err)
	}
	n, addr, err = pc.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], large) || addr.String() != "8.8.8.8:53" {
		t.Fatalf("ReadFrom(large): (%d, %v, %v)", n, addr, err)
	}

	// 2.5. Server-to-client 3-fragment out-of-order reassembly over real QUIC datagrams.
	oooPayload := []byte("alpha-part|beta-part|gamma-part")
	if n, err := pc.WriteTo(oooPayload, protocols.TargetAddr("ooo.frag.test:53")); err != nil || n != len(oooPayload) {
		t.Fatalf("WriteTo(ooo): (%d, %v)", n, err)
	}
	n, addr, err = pc.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], oooPayload) || addr.String() != "ooo.frag.test:53" {
		t.Fatalf("ReadFrom(ooo): (%d, %v, %v) data=%q", n, addr, err, buf[:n])
	}

	// 3. Short buffer returns io.ErrShortBuffer.
	if _, err := pc.WriteTo([]byte("short-buf-check"), protocols.TargetAddr("9.9.9.9:53")); err != nil {
		t.Fatalf("WriteTo(short): %v", err)
	}
	tiny := make([]byte, 4)
	n, addr, err = pc.ReadFrom(tiny)
	if !errors.Is(err, io.ErrShortBuffer) || n != 4 || addr.String() != "9.9.9.9:53" {
		t.Fatalf("expected io.ErrShortBuffer, got (%d, %v, %v)", n, addr, err)
	}

	// 4. Past ReadDeadline & WriteDeadline errors.
	_ = pc.SetReadDeadline(time.Now().Add(-time.Second))
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded on ReadFrom, got %v", err)
	}
	_ = pc.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := pc.WriteTo([]byte("x"), nil); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded on WriteTo, got %v", err)
	}

	// 5. Close returns net.ErrClosed on subsequent ReadFrom/WriteTo.
	_ = pc.Close()
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after Close on ReadFrom, got %v", err)
	}
	if _, err := pc.WriteTo([]byte("x"), nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after Close on WriteTo, got %v", err)
	}

	// 6. Hysteria-UDP disabled must return protocols.ErrUDPNotSupported cleanly.
	noUDPSrv := startHy2TestServer(t, hy2TestServerOpts{
		authSecret: "udp-off",
		udpEnabled: false,
	})
	defer noUDPSrv.close()
	if _, err := DialPacket(ctx, protocols.Endpoint{
		Protocol: "hysteria2",
		Host:     "127.0.0.1",
		Port:     noUDPSrv.port,
		Secret:   "udp-off",
		SNI:      "hy2.test.local",
		Insecure: true,
	}, "1.1.1.1:53"); !errors.Is(err, protocols.ErrUDPNotSupported) {
		t.Fatalf("expected protocols.ErrUDPNotSupported, got %v", err)
	}

	// 7. Concurrent TCP streams + concurrent UDP packet stress.
	var tcpWG sync.WaitGroup
	tcpErrs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		tcpWG.Add(1)
		go func(id int) {
			defer tcpWG.Done()
			c, err := DialHysteria2(ctx, protocols.Endpoint{
				Protocol: "hysteria2",
				Host:     "127.0.0.1",
				Port:     srv.port,
				Secret:   "udp-sec",
				SNI:      "hy2.test.local",
				Insecure: true,
			}, "stress.example.com:443")
			if err != nil {
				tcpErrs <- err
				return
			}
			defer c.Close()
			msg := fmt.Appendf(nil, "hy2-concurrent-tcp-%d", id)
			if _, err := c.Write(msg); err != nil {
				tcpErrs <- err
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil {
				tcpErrs <- err
				return
			}
			if !bytes.Equal(got, msg) {
				tcpErrs <- fmt.Errorf("mismatch: %q != %q", got, msg)
			}
		}(i)
	}
	tcpWG.Wait()
	close(tcpErrs)
	for err := range tcpErrs {
		if err != nil {
			t.Fatalf("concurrent TCP error: %v", err)
		}
	}
}

func TestHysteria2EmptyFragmentReassembly(t *testing.T) {
	// Regression test for duplicate empty fragment handling when parseUDPMessage returns slice data.
	pc := &hy2PacketConn{
		sessionID: 1,
		recvCh:    make(chan hy2ReceivedPacket, 8),
		done:      make(chan struct{}),
	}
	frags := make(map[uint16]*hy2FragGroup)
	pkt0 := serializeUDPMessage(1, 5, 0, 2, "1.1.1.1:53", nil)
	pkt1 := serializeUDPMessage(1, 5, 1, 2, "1.1.1.1:53", []byte("tail"))

	feed := func(raw []byte) {
		sid, pktID, fragID, fragCount, addr, data, ok := parseUDPMessage(raw)
		if !ok || sid != pc.sessionID || fragCount != 2 {
			t.Fatalf("parseUDPMessage unexpected: ok=%v sid=%d fragCount=%d", ok, sid, fragCount)
		}
		g, exists := frags[pktID]
		if !exists || g.fragCount != fragCount || g.addr != addr {
			g = &hy2FragGroup{addr: addr, fragCount: fragCount, frags: make([][]byte, fragCount)}
			frags[pktID] = g
		}
		if g.frags[fragID] == nil {
			g.frags[fragID] = data
			g.received++
			g.totalLen += len(data)
		}
		if g.received == g.fragCount {
			out := make([]byte, 0, g.totalLen)
			for _, part := range g.frags {
				out = append(out, part...)
			}
			pc.enqueuePacket(hy2ReceivedPacket{addr: g.addr, data: out})
		}
	}

	// Send duplicate empty fragment 0 twice; must NOT prematurely complete before fragment 1 arrives!
	feed(pkt0)
	feed(pkt0)
	select {
	case p := <-pc.recvCh:
		t.Fatalf("prematurely assembled packet from duplicate empty fragment: %+v", p)
	default:
	}
	feed(pkt1)
	select {
	case p := <-pc.recvCh:
		if string(p.data) != "tail" || p.addr != "1.1.1.1:53" {
			t.Fatalf("unexpected assembled packet: %+v", p)
		}
	default:
		t.Fatal("expected assembled packet after fragment 1")
	}
}

func TestHysteria2PinSHA256AndSNILeakGuard(t *testing.T) {
	var seenSNIs []string
	var sniMu sync.Mutex

	srv := startHy2TestServer(t, hy2TestServerOpts{
		authSecret: "pin-sec",
		udpEnabled: true,
		onClientHello: func(chi *tls.ClientHelloInfo) {
			sniMu.Lock()
			seenSNIs = append(seenSNIs, chi.ServerName)
			sniMu.Unlock()
		},
	})
	defer srv.close()

	pinSum := sha256.Sum256(srv.cert.Certificate[0])
	pinHex := hex.EncodeToString(pinSum[:])
	pinB64 := base64.StdEncoding.EncodeToString(pinSum[:])
	badPin := base64.StdEncoding.EncodeToString(make([]byte, 32))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Mismatch pinSHA256 must fail even when Host/Auth match.
	if _, err := DialHysteria2(ctx, protocols.Endpoint{
		Protocol:   "hysteria2",
		Host:       "127.0.0.1",
		Port:       srv.port,
		Secret:     "pin-sec",
		SNI:        "hy2.test.local",
		HostHeader: "sha256/" + badPin,
	}, "1.1.1.1:443"); err == nil {
		t.Fatal("expected pinSHA256 mismatch error")
	}

	// 2. Valid pinSHA256 (hex) with empty SNI: must succeed AND must NOT send pin hash as TLS SNI!
	conn, err := DialHysteria2(ctx, protocols.Endpoint{
		Protocol:   "hysteria2",
		Host:       "127.0.0.1",
		Port:       srv.port,
		Secret:     "pin-sec",
		HostHeader: "sha256:" + pinHex,
	}, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("DialHysteria2 valid hex pin: %v", err)
	}
	if _, err := conn.Write([]byte("pin-ok")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, 6)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "pin-ok" {
		t.Fatalf("ReadFull: (%q, %v)", got, err)
	}
	_ = conn.Close()

	// 3. Valid pinSHA256 (base64) over UDP.
	pc, err := DialPacket(ctx, protocols.Endpoint{
		Protocol:   "hysteria2",
		Host:       "127.0.0.1",
		Port:       srv.port,
		Secret:     "pin-sec",
		SNI:        "hy2.test.local",
		HostHeader: "sha256/" + pinB64,
	}, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacket valid b64 pin: %v", err)
	}
	_ = pc.Close()

	sniMu.Lock()
	defer sniMu.Unlock()
	for _, sni := range seenSNIs {
		if strings.Contains(sni, "sha256") || strings.Contains(sni, pinHex) {
			t.Fatalf("TLS SNI leaked pinSHA256: %q", sni)
		}
	}
}

func TestHysteria2SalamanderRoundtripAndPacketConn(t *testing.T) {
	psk := []byte("salamander-test-obfs-key")
	srv := startHy2TestServer(t, hy2TestServerOpts{
		authSecret:    "sal-auth",
		udpEnabled:    true,
		salamanderPSK: psk,
	})
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// TCP over Salamander + QUIC + HTTP/3.
	conn, err := DialHysteria2(ctx, protocols.Endpoint{
		Protocol:  "hysteria2",
		Host:      "127.0.0.1",
		Port:      srv.port,
		Secret:    "sal-auth",
		SNI:       "hy2.test.local",
		Method:    "salamander",
		PublicKey: string(psk),
		Insecure:  true,
	}, "example.com:443")
	if err != nil {
		t.Fatalf("DialHysteria2 salamander: %v", err)
	}
	if _, err := conn.Write([]byte("sal-tcp-echo")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	tcpGot := make([]byte, 12)
	if _, err := io.ReadFull(conn, tcpGot); err != nil || string(tcpGot) != "sal-tcp-echo" {
		t.Fatalf("ReadFull: (%q, %v)", tcpGot, err)
	}
	_ = conn.Close()

	// UDP over Salamander + QUIC + HTTP/3.
	pc, err := DialPacket(ctx, protocols.Endpoint{
		Protocol:  "hysteria2",
		Host:      "127.0.0.1",
		Port:      srv.port,
		Secret:    "sal-auth",
		SNI:       "hy2.test.local",
		Method:    "salamander",
		PublicKey: string(psk),
		Insecure:  true,
	}, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacket salamander: %v", err)
	}
	if _, err := pc.WriteTo([]byte("sal-udp-echo"), nil); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	udpGot := make([]byte, 64)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := pc.ReadFrom(udpGot)
	if err != nil || string(udpGot[:n]) != "sal-udp-echo" {
		t.Fatalf("ReadFrom: (%q, %v)", udpGot[:n], err)
	}
	_ = pc.Close()

	// Direct salamanderPacketConn loopback verification (wire format, short packet drop, unique salts).
	rawA, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket A: %v", err)
	}
	defer rawA.Close()
	rawB, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket B: %v", err)
	}
	defer rawB.Close()

	salA := newSalamanderPacketConn(rawA, psk)
	salB := newSalamanderPacketConn(rawB, psk)

	// Send malformed short packet (<= 8 bytes) first; salB must ignore it and read next valid packet.
	_, _ = rawA.WriteTo([]byte{1, 2, 3, 4, 5, 6, 7, 8}, rawB.LocalAddr())
	if _, err := salA.WriteTo([]byte("obfs-msg"), rawB.LocalAddr()); err != nil {
		t.Fatalf("salA.WriteTo: %v", err)
	}
	_ = salB.SetReadDeadline(time.Now().Add(2 * time.Second))
	out := make([]byte, 64)
	n, _, err = salB.ReadFrom(out)
	if err != nil || string(out[:n]) != "obfs-msg" {
		t.Fatalf("salB.ReadFrom: (%q, %v)", out[:n], err)
	}

	// Verify wire bytes use 8-byte random salt + BLAKE2b-256 XOR.
	_, _ = salA.WriteTo([]byte("wire-check"), rawB.LocalAddr())
	rawBuf := make([]byte, 64)
	_ = rawB.SetReadDeadline(time.Now().Add(2 * time.Second))
	rn, _, err := rawB.ReadFrom(rawBuf)
	if err != nil || rn != 8+len("wire-check") {
		t.Fatalf("rawB.ReadFrom: (%d, %v)", rn, err)
	}
	h, _ := blake2b.New256(nil)
	_, _ = h.Write(psk)
	_, _ = h.Write(rawBuf[:8])
	key := h.Sum(nil)
	decoded := make([]byte, rn-8)
	for i := range decoded {
		decoded[i] = rawBuf[8+i] ^ key[i%len(key)]
	}
	if string(decoded) != "wire-check" {
		t.Fatalf("wire decode mismatch: got %q", decoded)
	}

	// Validation guards for obfs.
	if _, err := DialHysteria2(ctx, protocols.Endpoint{
		Host: "127.0.0.1", Port: srv.port, Method: "salamander", PublicKey: "",
	}, "1.1.1.1:443"); err == nil {
		t.Fatal("expected error for salamander without obfs-password")
	}
	if _, err := DialHysteria2(ctx, protocols.Endpoint{
		Host: "127.0.0.1", Port: srv.port, Method: "unknown-obfs",
	}, "1.1.1.1:443"); err == nil {
		t.Fatal("expected error for unsupported obfs method")
	}
}

func TestHysteria2NilCtxCancelledAndCleanCloseLeakCheck(t *testing.T) {
	srv := startHy2TestServer(t, hy2TestServerOpts{
		authSecret: "ctx-sec",
		udpEnabled: true,
	})
	defer srv.close()

	ep := protocols.Endpoint{
		Protocol: "hysteria2",
		Host:     "127.0.0.1",
		Port:     srv.port,
		Secret:   "ctx-sec",
		SNI:      "hy2.test.local",
		Insecure: true,
	}

	// Settle baseline goroutine count.
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	// Exercise all 8 nil-context entry points cleanly against the real server.
	c1, err := Dial(nil, ep, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("Dial(nil): %v", err)
	}
	_ = c1.Close()

	c2, err := DialHysteria2(nil, ep, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("DialHysteria2(nil): %v", err)
	}
	_ = c2.Close()

	c3, err := DialHysteria2WithListener(nil, protocols.DefaultPacketListener, ep, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("DialHysteria2WithListener(nil): %v", err)
	}
	_ = c3.Close()

	c4, err := DialHysteria2WithDialerAndListener(nil, protocols.DefaultDialer, protocols.DefaultPacketListener, ep, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("DialHysteria2WithDialerAndListener(nil): %v", err)
	}
	_ = c4.Close()

	p1, err := DialPacket(nil, ep, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacket(nil): %v", err)
	}
	_ = p1.Close()

	p2, err := DialPacketWithDialer(nil, ep, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacketWithDialer(nil): %v", err)
	}
	_ = p2.Close()

	p3, err := DialPacketWithListener(nil, protocols.DefaultPacketListener, ep, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacketWithListener(nil): %v", err)
	}
	_ = p3.Close()

	p4, err := DialPacketWithDialerAndListener(nil, protocols.DefaultDialer, protocols.DefaultPacketListener, ep, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacketWithDialerAndListener(nil): %v", err)
	}
	_ = p4.Close()

	// Pre-cancelled context must abort immediately.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DialHysteria2(cancelledCtx, ep, "1.1.1.1:443"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from DialHysteria2, got %v", err)
	}
	if _, err := DialPacket(cancelledCtx, ep, "1.1.1.1:53"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from DialPacket, got %v", err)
	}

	// Auth failure cleanup.
	badEp := ep
	badEp.Secret = "wrong"
	if _, err := DialHysteria2(context.Background(), badEp, "1.1.1.1:443"); err == nil {
		t.Fatal("expected auth failure")
	}

	// Verify cancelling context mid-TCP-stream-handshake aborts promptly instead of waiting 30s idle timeout.
	stallSrv := startHy2TestServer(t, hy2TestServerOpts{
		authSecret:   "stall-sec",
		stallTCPResp: 5 * time.Second,
	})
	var stallCloseOnce sync.Once
	closeStallSrv := func() { stallCloseOnce.Do(stallSrv.close) }
	defer closeStallSrv()

	midCtx, midCancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		midCancel()
	}()
	start := time.Now()
	_, err = DialHysteria2(midCtx, protocols.Endpoint{
		Protocol: "hysteria2",
		Host:     "127.0.0.1",
		Port:     stallSrv.port,
		Secret:   "stall-sec",
		SNI:      "hy2.test.local",
		Insecure: true,
	}, "1.1.1.1:443")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on mid-stream cancel, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("mid-stream cancel took too long: %v", elapsed)
	}
	// Close stallSrv (started after baseGoroutines was sampled) before verifying no client goroutines leaked.
	closeStallSrv()

	// Check goroutine count does not grow continuously after close & failures.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+6 {
		buf := make([]byte, 32*1024)
		n := runtime.Stack(buf, true)
		t.Fatalf("goroutine leak detected: before=%d after=%d\n%s", baseGoroutines, after, fmt.Sprintf("%s", buf[:n]))
	}
}
