package tuic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"ewwonet/internal/protocols"
)

func generateTestCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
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

type testTUICServer struct {
	addr         string
	port         int
	udpSock      *net.UDPConn
	tr           *quic.Transport
	ln           *quic.Listener
	expectedUUID [16]byte
	uuidCanon    string
	password     string

	authSuccesses   atomic.Int32
	authFailures    atomic.Int32
	dissociateCount atomic.Int32
	negotiatedALPN  atomic.Value

	mu             sync.Mutex
	connectTargets []string
	udpTargets     []string

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func startTestTUICServer(t *testing.T, cert tls.Certificate, uuidStr, password string, alpn []string, enableDatagrams bool) *testTUICServer {
	t.Helper()
	uuidBytes, canon, err := ParseUUID(uuidStr)
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}

	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	tr := &quic.Transport{Conn: udpSock}

	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   alpn,
	}
	quicCfg := &quic.Config{
		MaxIdleTimeout:  15 * time.Second,
		EnableDatagrams: enableDatagrams,
	}
	ln, err := tr.Listen(tlsCfg, quicCfg)
	if err != nil {
		_ = tr.Close()
		_ = udpSock.Close()
		t.Fatalf("quic Listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &testTUICServer{
		addr:         udpSock.LocalAddr().String(),
		port:         udpSock.LocalAddr().(*net.UDPAddr).Port,
		udpSock:      udpSock,
		tr:           tr,
		ln:           ln,
		expectedUUID: uuidBytes,
		uuidCanon:    canon,
		password:     password,
		cancel:       cancel,
	}

	s.wg.Add(1)
	go s.acceptLoop(ctx, enableDatagrams)

	t.Cleanup(func() {
		s.Close()
	})
	return s
}

func (s *testTUICServer) Close() {
	s.cancel()
	_ = s.ln.Close()
	_ = s.tr.Close()
	_ = s.udpSock.Close()
	s.wg.Wait()
}

func (s *testTUICServer) acceptLoop(ctx context.Context, enableDatagrams bool) {
	defer s.wg.Done()
	for {
		qc, err := s.ln.Accept(ctx)
		if err != nil {
			return
		}
		s.negotiatedALPN.Store(qc.ConnectionState().TLS.NegotiatedProtocol)
		s.wg.Add(1)
		go func(conn *quic.Conn) {
			defer s.wg.Done()
			s.serveConn(ctx, conn, enableDatagrams)
		}(qc)
	}
}

func (s *testTUICServer) serveConn(ctx context.Context, qc *quic.Conn, enableDatagrams bool) {
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	authReady := make(chan struct{})
	var authOnce sync.Once
	var authOK atomic.Bool

	// Server-side fragment reassembly shared across datagram & native UDP handlers.
	var fragMu sync.Mutex
	frags := make(map[uint16]*tuicFragGroup)

	reassemble := func(pktID uint16, fragTotal, fragID uint8, addr string, payload []byte) (string, []byte, bool) {
		if fragTotal == 0 || fragID >= fragTotal {
			return "", nil, false
		}
		if fragTotal == 1 {
			return addr, payload, true
		}
		fragMu.Lock()
		defer fragMu.Unlock()
		g, ok := frags[pktID]
		if !ok || g.fragTotal != fragTotal {
			g = &tuicFragGroup{
				addr:      addr,
				fragTotal: fragTotal,
				frags:     make([][]byte, fragTotal),
				createdAt: time.Now(),
			}
			frags[pktID] = g
		}
		if g.addr == "" && addr != "" {
			g.addr = addr
		}
		if g.frags[fragID] == nil {
			g.frags[fragID] = payload
			g.received++
			g.totalLen += len(payload)
		}
		if g.received == g.fragTotal {
			out := make([]byte, 0, g.totalLen)
			for _, p := range g.frags {
				out = append(out, p...)
			}
			outAddr := g.addr
			delete(frags, pktID)
			return outAddr, out, true
		}
		return "", nil, false
	}

	waitAuth := func() bool {
		select {
		case <-authReady:
			return authOK.Load()
		case <-qc.Context().Done():
			return false
		case <-connCtx.Done():
			return false
		}
	}

	var connWG sync.WaitGroup

	// 1. Accept unidirectional streams: Authenticate, Native Packet, Dissociate.
	connWG.Add(1)
	go func() {
		defer connWG.Done()
		for {
			rs, err := qc.AcceptUniStream(connCtx)
			if err != nil {
				return
			}
			connWG.Add(1)
			go func(stream *quic.ReceiveStream) {
				defer connWG.Done()
				var head [2]byte
				if _, err := io.ReadFull(stream, head[:]); err != nil {
					return
				}
				if head[0] != tuicVersion {
					_ = qc.CloseWithError(0x400, "bad version")
					return
				}
				switch head[1] {
				case cmdAuthenticate:
					var payload [48]byte
					if _, err := io.ReadFull(stream, payload[:]); err != nil {
						s.authFailures.Add(1)
						_ = qc.CloseWithError(0x401, "truncated auth")
						return
					}
					cs := qc.ConnectionState()
					expectedToken, err := cs.TLS.ExportKeyingMaterial(s.uuidCanon, []byte(s.password), 32)
					if err != nil || !bytes.Equal(payload[:16], s.expectedUUID[:]) || !ConstantTimeTokenEqual(payload[16:48], expectedToken) {
						s.authFailures.Add(1)
						authOnce.Do(func() { close(authReady) })
						_ = qc.CloseWithError(0x401, "auth failed")
						return
					}
					s.authSuccesses.Add(1)
					authOK.Store(true)
					authOnce.Do(func() { close(authReady) })

				case cmdPacket:
					if !waitAuth() {
						return
					}
					var pktHdr [8]byte
					if _, err := io.ReadFull(stream, pktHdr[:]); err != nil {
						return
					}
					assocID := binary.BigEndian.Uint16(pktHdr[0:2])
					pktID := binary.BigEndian.Uint16(pktHdr[2:4])
					fragTotal := pktHdr[4]
					fragID := pktHdr[5]
					size := int(binary.BigEndian.Uint16(pktHdr[6:8]))
					addr, err := ReadTUICAddr(stream)
					if err != nil {
						return
					}
					data := make([]byte, size)
					if size > 0 {
						if _, err := io.ReadFull(stream, data); err != nil {
							return
						}
					}
					fullAddr, fullData, complete := reassemble(pktID, fragTotal, fragID, addr, data)
					if !complete {
						return
					}
					s.mu.Lock()
					s.udpTargets = append(s.udpTargets, fullAddr)
					s.mu.Unlock()

					s.sendNativeEcho(connCtx, qc, assocID, fullAddr, fullData)

				case cmdDissociate:
					var assocBuf [2]byte
					if _, err := io.ReadFull(stream, assocBuf[:]); err == nil {
						s.dissociateCount.Add(1)
					}
				}
			}(rs)
		}
	}()

	// 2. Accept bidirectional streams: CmdConnect.
	connWG.Add(1)
	go func() {
		defer connWG.Done()
		for {
			st, err := qc.AcceptStream(connCtx)
			if err != nil {
				return
			}
			connWG.Add(1)
			go func(stream *quic.Stream) {
				defer connWG.Done()
				if !waitAuth() {
					stream.CancelRead(0x401)
					stream.CancelWrite(0x401)
					return
				}
				var head [2]byte
				if _, err := io.ReadFull(stream, head[:]); err != nil || head[0] != tuicVersion || head[1] != cmdConnect {
					stream.CancelRead(0x400)
					stream.CancelWrite(0x400)
					return
				}
				target, err := ReadTUICAddr(stream)
				if err != nil {
					stream.CancelRead(0x400)
					stream.CancelWrite(0x400)
					return
				}
				s.mu.Lock()
				s.connectTargets = append(s.connectTargets, target)
				s.mu.Unlock()

				_, _ = io.Copy(stream, stream)
				_ = stream.Close()
			}(st)
		}
	}()

	// 3. Receive QUIC Datagrams: CmdPacket.
	if enableDatagrams {
		connWG.Add(1)
		go func() {
			defer connWG.Done()
			for {
				raw, err := qc.ReceiveDatagram(connCtx)
				if err != nil {
					return
				}
				if !waitAuth() {
					return
				}
				assocID, pktID, fragTotal, fragID, addr, payload, ok := parseDatagramPacket(raw)
				if !ok {
					continue
				}
				fullAddr, fullData, complete := reassemble(pktID, fragTotal, fragID, addr, payload)
				if !complete {
					continue
				}
				s.mu.Lock()
				s.udpTargets = append(s.udpTargets, fullAddr)
				s.mu.Unlock()

				s.sendDatagramEcho(qc, assocID, fullAddr, fullData)
			}
		}()
	}

	<-qc.Context().Done()
	cancel()
	connWG.Wait()
}

func (s *testTUICServer) sendDatagramEcho(qc *quic.Conn, assocID uint16, addr string, data []byte) {
	addrBytes, err := EncodeTUICAddr(addr)
	if err != nil {
		return
	}
	if string(data) == "TRIGGER-FRAG-OOO" {
		// Send 2 fragments out-of-order: fragID=1 with ATYP=0xff (None) first, then fragID=0 with real addr.
		p1 := serializePacket(assocID, 9001, 2, 1, []byte{atypNone}, []byte("-part2"))
		p0 := serializePacket(assocID, 9001, 2, 0, addrBytes, []byte("part1"))
		_ = qc.SendDatagram(p1)
		_ = qc.SendDatagram(p0)
		return
	}
	pkt := serializePacket(assocID, 1, 1, 0, addrBytes, data)
	if err := qc.SendDatagram(pkt); err != nil {
		var tooLarge *quic.DatagramTooLargeError
		if errors.As(err, &tooLarge) {
			maxPayload := int(tooLarge.MaxDatagramPayloadSize) - tuicPacketHeaderLen - len(addrBytes)
			if maxPayload > 0 {
				fragTotal := (len(data) + maxPayload - 1) / maxPayload
				for i := 0; i < fragTotal; i++ {
					start := i * maxPayload
					end := start + maxPayload
					if end > len(data) {
						end = len(data)
					}
					ab := addrBytes
					if i > 0 {
						ab = []byte{atypNone}
					}
					_ = qc.SendDatagram(serializePacket(assocID, 9002, uint8(fragTotal), uint8(i), ab, data[start:end]))
				}
			}
		}
	}
}

func (s *testTUICServer) sendNativeEcho(ctx context.Context, qc *quic.Conn, assocID uint16, addr string, data []byte) {
	addrBytes, err := EncodeTUICAddr(addr)
	if err != nil {
		return
	}
	if string(data) == "NATIVE-FRAG-OOO" {
		// Send 2 uni streams out-of-order: fragID=1 (with ATYP=0xff) before fragID=0 (with full addr).
		for _, frag := range []struct {
			id   uint8
			ab   []byte
			part []byte
		}{
			{1, []byte{atypNone}, []byte("-native2")},
			{0, addrBytes, []byte("native1")},
		} {
			st, err := qc.OpenUniStreamSync(ctx)
			if err != nil {
				return
			}
			_ = writeFull(st, serializePacket(assocID, 777, 2, frag.id, frag.ab, frag.part))
			_ = st.Close()
		}
		return
	}

	st, err := qc.OpenUniStreamSync(ctx)
	if err != nil {
		return
	}
	_ = writeFull(st, serializePacket(assocID, 1, 1, 0, addrBytes, data))
	_ = st.Close()
}

func TestTUICAddrEncodeDecode(t *testing.T) {
	cases := []struct {
		name     string
		target   string
		wantATYP byte
		wantAddr string
	}{
		{name: "Domain", target: "example.com:443", wantATYP: atypDomain, wantAddr: "example.com:443"},
		{name: "IPv4", target: "1.1.1.1:53", wantATYP: atypIPv4, wantAddr: "1.1.1.1:53"},
		{name: "IPv6", target: "[2001:db8::1]:8443", wantATYP: atypIPv6, wantAddr: "[2001:db8::1]:8443"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := EncodeTUICAddr(tc.target)
			if err != nil {
				t.Fatalf("EncodeTUICAddr(%q): %v", tc.target, err)
			}
			if enc[0] != tc.wantATYP {
				t.Fatalf("ATYP mismatch: got 0x%02x want 0x%02x", enc[0], tc.wantATYP)
			}
			got, n, err := DecodeTUICAddr(enc)
			if err != nil {
				t.Fatalf("DecodeTUICAddr: %v", err)
			}
			if n != len(enc) || got != tc.wantAddr {
				t.Fatalf("DecodeTUICAddr mismatch: got (%q, %d) want (%q, %d)", got, n, tc.wantAddr, len(enc))
			}

			gotStream, err := ReadTUICAddr(bytes.NewReader(enc))
			if err != nil || gotStream != tc.wantAddr {
				t.Fatalf("ReadTUICAddr mismatch: got %q err=%v", gotStream, err)
			}
		})
	}

	// ATYP None (0xff)
	noneAddr, n, err := DecodeTUICAddr([]byte{atypNone})
	if err != nil || n != 1 || noneAddr != "" {
		t.Fatalf("DecodeTUICAddr(None) unexpected: (%q, %d, %v)", noneAddr, n, err)
	}
	if _, err := EncodeTUICAddr("not-a-host-port"); err == nil {
		t.Fatal("expected EncodeTUICAddr error for invalid target")
	}
	if _, _, err := DecodeTUICAddr([]byte{0x05, 0x01}); err == nil {
		t.Fatal("expected DecodeTUICAddr error for unsupported ATYP")
	}
}

func TestTUICValidationAndTLSConfig(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// Invalid host/port
	if _, err := Dial(ctx, protocols.Endpoint{Host: "", Port: 443, Secret: "550e8400-e29b-41d4-a716-446655440000"}, "1.1.1.1:443"); err == nil {
		t.Fatal("expected error for empty host")
	}
	// Invalid UUID
	if _, err := Dial(ctx, protocols.Endpoint{Host: "127.0.0.1", Port: 443, Secret: "not-a-uuid"}, "1.1.1.1:443"); err == nil {
		t.Fatal("expected error for invalid UUID")
	}
	// Invalid UDP mode
	if _, err := DialPacket(ctx, protocols.Endpoint{Host: "127.0.0.1", Port: 443, Secret: "550e8400-e29b-41d4-a716-446655440000", Mode: "bogus"}, "1.1.1.1:53"); err == nil {
		t.Fatal("expected error for unsupported mode")
	}

	// Verify InsecureSkipVerify is NOT hardcoded to true: self-signed cert must fail when ep.Insecure == false.
	cert := generateTestCert(t, "tuic.local")
	const testUUID = "550e8400-e29b-41d4-a716-446655440000"
	srv := startTestTUICServer(t, cert, testUUID, "tuic-pass", []string{"h3", "tuic"}, true)

	if _, err := Dial(ctx, protocols.Endpoint{
		Protocol: "tuic",
		Host:     "127.0.0.1",
		Port:     srv.port,
		Secret:   testUUID,
		Password: "tuic-pass",
		SNI:      "tuic.local",
		Insecure: false,
	}, "1.1.1.1:443"); err == nil {
		t.Fatal("expected TLS verification failure when ep.Insecure=false against untrusted self-signed cert")
	}

	// Verify custom ALPN, custom DialFunc host resolution, and ListenPacketFunc are honored.
	var listenerCalled atomic.Bool
	var dialerCalled atomic.Bool
	conn, err := DialWithDialerAndListener(ctx, func(dCtx context.Context, network, addr string) (net.Conn, error) {
		dialerCalled.Store(true)
		return (&net.Dialer{}).DialContext(dCtx, network, net.JoinHostPort("127.0.0.1", strings.TrimPrefix(addr, "tuic-custom-host.invalid:")))
	}, func(lCtx context.Context, network string) (net.PacketConn, error) {
		listenerCalled.Store(true)
		return protocols.DefaultPacketListener(lCtx, network)
	}, protocols.Endpoint{
		Protocol: "tuic",
		Host:     "tuic-custom-host.invalid",
		Port:     srv.port,
		Secret:   testUUID,
		Password: "tuic-pass",
		SNI:      "tuic.local",
		ALPN:     []string{"tuic"},
		Insecure: true,
	}, "example.com:443")
	if err != nil {
		t.Fatalf("DialWithDialerAndListener failed: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("alpn-check")); err != nil {
		_ = conn.Close()
		t.Fatalf("Write after DialWithDialerAndListener failed: %v", err)
	}
	echoBuf := make([]byte, len("alpn-check"))
	if _, err := io.ReadFull(conn, echoBuf); err != nil {
		_ = conn.Close()
		t.Fatalf("ReadFull after DialWithDialerAndListener failed: %v", err)
	}
	_ = conn.Close()
	if !dialerCalled.Load() {
		t.Fatal("expected custom DialFunc to be called for domain resolution")
	}
	if !listenerCalled.Load() {
		t.Fatal("expected custom ListenPacketFunc to be called")
	}
	if gotALPN, _ := srv.negotiatedALPN.Load().(string); gotALPN != "tuic" {
		t.Fatalf("expected negotiated ALPN %q, got %q", "tuic", gotALPN)
	}
}

func TestTUICv5_AuthGoodAndBadPasswordAndTCPStream(t *testing.T) {
	cert := generateTestCert(t, "tuic.local")
	const testUUID = "550E8400-E29B-41D4-A716-446655440000"
	const goodPass = "correct-tuic-password"
	srv := startTestTUICServer(t, cert, testUUID, goodPass, nil, true)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// 1. Good password + Domain, IPv4, IPv6 targets over CmdConnect.
	for _, target := range []string{"example.org:443", "93.184.216.34:80", "[2001:db8::42]:8443"} {
		t.Run("GoodAuth_"+target, func(t *testing.T) {
			ep := protocols.Endpoint{
				Protocol: "tuic",
				Host:     "127.0.0.1",
				Port:     srv.port,
				Username: testUUID, // also verify Username fallback when Secret is empty
				Password: goodPass,
				SNI:      "tuic.local",
				Insecure: true,
			}
			conn, err := Dial(ctx, ep, target)
			if err != nil {
				t.Fatalf("Dial(%s) failed: %v", target, err)
			}
			defer conn.Close()

			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			msg := []byte("tuic-v5-tcp-payload-" + target)
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("Write failed: %v", err)
			}
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				if err := cw.CloseWrite(); err != nil {
					t.Fatalf("CloseWrite failed: %v", err)
				}
			}
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("ReadAll after CloseWrite failed: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("echo mismatch: got %q want %q", got, msg)
			}
		})
	}

	if srv.authSuccesses.Load() != 3 {
		t.Fatalf("expected 3 server auth successes, got %d", srv.authSuccesses.Load())
	}

	srv.mu.Lock()
	gotTargets := append([]string(nil), srv.connectTargets...)
	srv.mu.Unlock()
	if len(gotTargets) != 3 {
		t.Fatalf("expected 3 CmdConnect targets recorded, got %v", gotTargets)
	}

	// 2. Bad password must fail ExportKeyingMaterial verification on server and reject stream.
	badConn, err := Dial(ctx, protocols.Endpoint{
		Protocol: "tuic",
		Host:     "127.0.0.1",
		Port:     srv.port,
		Secret:   testUUID,
		Password: "wrong-password",
		SNI:      "tuic.local",
		Insecure: true,
	}, "example.com:443")
	if err == nil {
		defer badConn.Close()
		_ = badConn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = badConn.Write([]byte("should-fail"))
		buf := make([]byte, 32)
		if n, rErr := badConn.Read(buf); rErr == nil || n > 0 {
			t.Fatalf("expected auth failure on bad password, but read (%d, %q, %v)", n, buf[:n], rErr)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for srv.authFailures.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.authFailures.Load() == 0 {
		t.Fatal("expected server to record ExportKeyingMaterial auth failure for wrong password")
	}
}

func TestTUICv5_UDPRelay_QUICDatagramAndFragmentReassembly(t *testing.T) {
	cert := generateTestCert(t, "tuic.local")
	const testUUID = "11111111-2222-3333-4444-555555555555"
	const pass = "tuic-udp-quic-secret"
	srv := startTestTUICServer(t, cert, testUUID, pass, nil, true)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	var listenerCalled atomic.Bool
	pc, err := DialPacketWithListener(ctx, func(lCtx context.Context, network string) (net.PacketConn, error) {
		listenerCalled.Store(true)
		return protocols.DefaultPacketListener(lCtx, network)
	}, protocols.Endpoint{
		Protocol: "tuic",
		Host:     "127.0.0.1",
		Port:     srv.port,
		Secret:   testUUID,
		Password: pass,
		SNI:      "tuic.local",
		Mode:     "quic",
		Insecure: true,
	}, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacket(quic) failed: %v", err)
	}
	defer pc.Close()

	if !listenerCalled.Load() {
		t.Fatal("expected custom ListenPacketFunc to be called for DialPacketWithListener")
	}

	_ = pc.SetDeadline(time.Now().Add(3 * time.Second))

	// 1. Single-packet roundtrip
	p1 := []byte("tuic-quic-datagram-ping")
	if n, err := pc.WriteTo(p1, protocols.TargetAddr("1.1.1.1:53")); err != nil || n != len(p1) {
		t.Fatalf("WriteTo single failed: (%d, %v)", n, err)
	}
	buf := make([]byte, 4096)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], p1) || addr.String() != "1.1.1.1:53" {
		t.Fatalf("ReadFrom single mismatch: (%d, %v, %v) data=%q", n, addr, err, buf[:n])
	}

	// 2. Out-of-order multi-fragment reassembly (fragID=1 with ATYP=0xff before fragID=0)
	if _, err := pc.WriteTo([]byte("TRIGGER-FRAG-OOO"), protocols.TargetAddr("8.8.8.8:53")); err != nil {
		t.Fatalf("WriteTo trigger frag failed: %v", err)
	}
	n, addr, err = pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "part1-part2" || addr.String() != "8.8.8.8:53" {
		t.Fatalf("ReadFrom reassembled mismatch: (%d, %v, %v) data=%q", n, addr, err, buf[:n])
	}

	// 3. Oversized client payload triggering DatagramTooLargeError -> client fragmentation -> server reassembly -> fragmented echo
	bigPayload := bytes.Repeat([]byte("A"), 2400)
	if n, err := pc.WriteTo(bigPayload, protocols.TargetAddr("dns.quad9.net:53")); err != nil || n != len(bigPayload) {
		t.Fatalf("WriteTo oversized failed: (%d, %v)", n, err)
	}
	n, addr, err = pc.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], bigPayload) || addr.String() != "dns.quad9.net:53" {
		t.Fatalf("ReadFrom oversized mismatch: (%d, %v, %v)", n, addr, err)
	}

	// 4. Short buffer returns io.ErrShortBuffer cleanly
	if _, err := pc.WriteTo([]byte("short-buf-payload"), protocols.TargetAddr("1.1.1.1:53")); err != nil {
		t.Fatalf("WriteTo short-buf failed: %v", err)
	}
	tiny := make([]byte, 4)
	if n, _, err := pc.ReadFrom(tiny); !errors.Is(err, io.ErrShortBuffer) || n != 4 {
		t.Fatalf("expected (4, io.ErrShortBuffer), got (%d, %v)", n, err)
	}

	// 5. WriteDeadline enforcement
	_ = pc.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := pc.WriteTo([]byte("expired"), protocols.TargetAddr("1.1.1.1:53")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded on expired write deadline, got %v", err)
	}
	_ = pc.SetWriteDeadline(time.Time{})

	// 6. Close tears down session cleanly and rejects subsequent ReadFrom/WriteTo with net.ErrClosed.
	if err := pc.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on ReadFrom after Close, got %v", err)
	}
	if _, err := pc.WriteTo([]byte("after-close"), protocols.TargetAddr("1.1.1.1:53")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on WriteTo after Close, got %v", err)
	}
}

func TestTUICv5_UDPRelay_NativeUniStream(t *testing.T) {
	cert := generateTestCert(t, "tuic.local")
	const testUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	const pass = "tuic-udp-native-secret"
	// Even with datagrams disabled on server, native unidirectional stream UDP relay works!
	srv := startTestTUICServer(t, cert, testUUID, pass, nil, false)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// Ensure QUIC datagram mode returns ErrUDPNotSupported when peer disables datagrams.
	if _, err := DialPacket(ctx, protocols.Endpoint{
		Protocol: "tuic",
		Host:     "127.0.0.1",
		Port:     srv.port,
		Secret:   testUUID,
		Password: pass,
		SNI:      "tuic.local",
		Mode:     "quic",
		Insecure: true,
	}, "1.1.1.1:53"); !errors.Is(err, protocols.ErrUDPNotSupported) {
		t.Fatalf("expected ErrUDPNotSupported when peer disables datagrams in quic mode, got %v", err)
	}

	pc, err := DialPacket(ctx, protocols.Endpoint{
		Protocol: "tuic",
		Host:     "127.0.0.1",
		Port:     srv.port,
		Secret:   testUUID,
		Password: pass,
		SNI:      "tuic.local",
		Mode:     "native",
		Insecure: true,
	}, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacket(native) failed: %v", err)
	}
	defer pc.Close()

	_ = pc.SetDeadline(time.Now().Add(3 * time.Second))

	// 1. Single packet roundtrip over unidirectional stream (including 4KB payload without QUIC datagram MTU limit)
	largeNative := bytes.Repeat([]byte("N"), 4096)
	if n, err := pc.WriteTo(largeNative, protocols.TargetAddr("9.9.9.9:53")); err != nil || n != len(largeNative) {
		t.Fatalf("native WriteTo failed: (%d, %v)", n, err)
	}
	buf := make([]byte, 8192)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], largeNative) || addr.String() != "9.9.9.9:53" {
		t.Fatalf("native ReadFrom mismatch: (%d, %v, %v)", n, addr, err)
	}

	// 2. Native multi-fragment out-of-order reassembly over separate uni-streams
	if _, err := pc.WriteTo([]byte("NATIVE-FRAG-OOO"), protocols.TargetAddr("[2001:4860:4860::8888]:53")); err != nil {
		t.Fatalf("native frag trigger WriteTo failed: %v", err)
	}
	n, addr, err = pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "native1-native2" || !strings.Contains(addr.String(), "2001:4860:4860::8888") {
		t.Fatalf("native reassembled ReadFrom mismatch: (%d, %v, %v) data=%q", n, addr, err, buf[:n])
	}

	// 3. Past ReadDeadline returns os.ErrDeadlineExceeded cleanly
	_ = pc.SetReadDeadline(time.Now().Add(-time.Second))
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded on expired read deadline, got %v", err)
	}
	_ = pc.SetReadDeadline(time.Time{})

	if err := pc.Close(); err != nil {
		t.Fatalf("native Close failed: %v", err)
	}
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after Close, got %v", err)
	}
	if _, err := pc.WriteTo([]byte("after-close"), nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on WriteTo after Close, got %v", err)
	}

	if pc.LocalAddr() == nil {
		t.Fatal("expected non-nil LocalAddr on PacketConn")
	}
	if rc, ok := pc.(interface{ RemoteAddr() net.Addr }); !ok || rc.RemoteAddr() == nil {
		t.Fatal("expected non-nil RemoteAddr on tuicPacketConn")
	}
}
