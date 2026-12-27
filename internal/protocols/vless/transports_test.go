package vless

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/net/http2"

	"ewwonet/internal/protocols"
)

func generateTestTLSCert(t *testing.T, dnsNames ...string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "vless-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func readAndVerifyVLESSHeader(r io.Reader, wantUUID [16]byte, wantCmd byte, wantTarget string) error {
	var head [18]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return fmt.Errorf("read vless header prefix: %w", err)
	}
	if head[0] != 0x00 {
		return fmt.Errorf("unexpected vless version 0x%02x", head[0])
	}
	if !bytes.Equal(head[1:17], wantUUID[:]) {
		return fmt.Errorf("vless uuid mismatch: got %x, want %x", head[1:17], wantUUID[:])
	}
	addonsLen := int(head[17])
	if addonsLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(addonsLen)); err != nil {
			return fmt.Errorf("read addons: %w", err)
		}
	}
	var cmdPortAtyp [4]byte
	if _, err := io.ReadFull(r, cmdPortAtyp[:]); err != nil {
		return fmt.Errorf("read cmd/port/atyp: %w", err)
	}
	if cmdPortAtyp[0] != wantCmd {
		return fmt.Errorf("vless cmd mismatch: got 0x%02x, want 0x%02x", cmdPortAtyp[0], wantCmd)
	}
	port := binary.BigEndian.Uint16(cmdPortAtyp[1:3])
	var host string
	switch cmdPortAtyp[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(r, ip4[:]); err != nil {
			return err
		}
		host = net.IP(ip4[:]).String()
	case 0x02:
		var dl [1]byte
		if _, err := io.ReadFull(r, dl[:]); err != nil {
			return err
		}
		db := make([]byte, dl[0])
		if _, err := io.ReadFull(r, db); err != nil {
			return err
		}
		host = string(db)
	case 0x03:
		var ip16 [16]byte
		if _, err := io.ReadFull(r, ip16[:]); err != nil {
			return err
		}
		host = net.IP(ip16[:]).String()
	default:
		return fmt.Errorf("unexpected vless atyp 0x%02x", cmdPortAtyp[3])
	}
	gotTarget := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if gotTarget != wantTarget {
		return fmt.Errorf("vless target mismatch: got %q, want %q", gotTarget, wantTarget)
	}
	return nil
}

func isExpectedStreamCloseErr(err error) bool {
	if err == nil ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.Errno(10053)) || // Windows WSAECONNABORTED
		errors.Is(err, syscall.Errno(10054)) {  // Windows WSAECONNRESET
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "CANCEL") || strings.Contains(msg, "closed")
}

func echoVLESSUDPPayloads(r io.Reader, w io.Writer, flush func()) error {
	for {
		var lenBuf [2]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			if isExpectedStreamCloseErr(err) {
				return nil
			}
			return err
		}
		pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		pkt := make([]byte, pktLen)
		if pktLen > 0 {
			if _, err := io.ReadFull(r, pkt); err != nil {
				if isExpectedStreamCloseErr(err) {
					return nil
				}
				return err
			}
		}
		frame := append(lenBuf[:], pkt...)
		if _, err := w.Write(frame); err != nil {
			if isExpectedStreamCloseErr(err) {
				return nil
			}
			return err
		}
		if flush != nil {
			flush()
		}
	}
}

func echoVLESSTCPPayloads(r io.Reader, w io.Writer, flush func()) error {
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				if isExpectedStreamCloseErr(wErr) {
					return nil
				}
				return wErr
			}
			if flush != nil {
				flush()
			}
		}
		if err != nil {
			if isExpectedStreamCloseErr(err) {
				return nil
			}
			return err
		}
	}
}

func verifyUDPRoundTrip(t *testing.T, pc net.PacketConn, target string) {
	t.Helper()

	// Packet 1 checks short buffer handling and stream resync.
	p1 := []byte("vless-udp-packet-alpha-12345")
	if n, err := pc.WriteTo(p1, protocols.TargetAddr(target)); err != nil || n != len(p1) {
		t.Fatalf("WriteTo(p1) = (%d, %v)", n, err)
	}
	small := make([]byte, 7)
	n, addr, err := pc.ReadFrom(small)
	if !errors.Is(err, io.ErrShortBuffer) || n != 7 || addr.String() != target {
		t.Fatalf("expected ErrShortBuffer(7, %s), got (%d, %v, %v)", target, n, addr, err)
	}

	// Packet 2 & 3 verify intact subsequent packet framing.
	for _, pkt := range [][]byte{
		[]byte("vless-udp-packet-beta"),
		bytes.Repeat([]byte("UDP-CHUNK-"), 150),
	} {
		if n, err := pc.WriteTo(pkt, nil); err != nil || n != len(pkt) {
			t.Fatalf("WriteTo = (%d, %v)", n, err)
		}
		buf := make([]byte, len(pkt)+64)
		rn, rAddr, rErr := pc.ReadFrom(buf)
		if rErr != nil || rn != len(pkt) || !bytes.Equal(buf[:rn], pkt) || rAddr.String() != target {
			t.Fatalf("ReadFrom = (%d, %v, %v) mismatch (want %d bytes)", rn, rAddr, rErr, len(pkt))
		}
	}
}

func verifyTCPRoundTrip(t *testing.T, conn net.Conn, payloads ...[]byte) {
	t.Helper()
	for idx, p := range payloads {
		if _, err := conn.Write(p); err != nil {
			t.Fatalf("payload %d write: %v", idx, err)
		}
		got := make([]byte, len(p))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("payload %d read: %v", idx, err)
		}
		if !bytes.Equal(got, p) {
			t.Fatalf("payload %d echo mismatch: got len=%d want len=%d", idx, len(got), len(p))
		}
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func TestVLESSHTTPUpgradeLoopbackTCPAndUDP(t *testing.T) {
	const uuidStr = "11223344-5566-7788-99aa-bbccddeeff00"
	uuid, err := ParseUUID(uuidStr)
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	cert := generateTestTLSCert(t, "upgrade.local")

	startServer := func(t *testing.T, wantCmd byte, wantTarget string, preBuffered string, rejectStatus int) (int, chan error) {
		t.Helper()
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		srvErrCh := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				srvErrCh <- err
				return
			}
			defer c.Close()

			br := bufio.NewReader(c)
			req, err := http.ReadRequest(br)
			if err != nil {
				srvErrCh <- fmt.Errorf("ReadRequest: %w", err)
				return
			}
			if rejectStatus != 0 {
				_, _ = fmt.Fprintf(c, "HTTP/1.1 %d Forbidden\r\nContent-Length: 0\r\n\r\n", rejectStatus)
				srvErrCh <- nil
				return
			}
			if req.Method != http.MethodGet || req.URL.RequestURI() != "/hu-tunnel" {
				srvErrCh <- fmt.Errorf("unexpected method/path: %s %s", req.Method, req.URL.RequestURI())
				return
			}
			if req.Host != "upgrade.local" {
				srvErrCh <- fmt.Errorf("unexpected Host header: %q", req.Host)
				return
			}
			if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || !strings.Contains(strings.ToLower(req.Header.Get("Connection")), "upgrade") {
				srvErrCh <- fmt.Errorf("missing upgrade headers: %+v", req.Header)
				return
			}

			// Send 101 Switching Protocols AND VLESS response header (+ optional preBuffered bytes)
			// in the same write to ensure bufferedConn drains bufio.Reader before reading conn.
			respWire := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n" +
				"\x00\x00" + preBuffered
			if _, err := io.WriteString(c, respWire); err != nil {
				srvErrCh <- err
				return
			}

			r := io.MultiReader(br, c)
			if err := readAndVerifyVLESSHeader(r, uuid, wantCmd, wantTarget); err != nil {
				srvErrCh <- err
				return
			}
			if wantCmd == CmdUDP {
				srvErrCh <- echoVLESSUDPPayloads(r, c, nil)
				return
			}
			srvErrCh <- echoVLESSTCPPayloads(r, c, nil)
		}()
		return ln.Addr().(*net.TCPAddr).Port, srvErrCh
	}

	t.Run("CmdTCP_WithPreBufferedBytes", func(t *testing.T) {
		const preBuffered = "PREBUFFERED-HELLO:"
		port, srvErrCh := startServer(t, CmdTCP, "example.com:443", preBuffered, 0)

		var dialCalls atomic.Int32
		customDialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalls.Add(1)
			return protocols.DefaultDialer(ctx, network, addr)
		}

		ep := protocols.Endpoint{
			Protocol:   "vless",
			Host:       "127.0.0.1",
			Port:       port,
			Secret:     uuidStr,
			Transport:  "httpupgrade",
			Path:       "hu-tunnel", // also tests leading-slash normalization
			HostHeader: "upgrade.local",
			SNI:        "upgrade.local",
			Security:   "tls",
			Insecure:   true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := DialWithDialer(ctx, ep, "example.com:443", customDialer)
		if err != nil {
			t.Fatalf("DialWithDialer(httpupgrade) failed: %v", err)
		}
		defer conn.Close()

		if dialCalls.Load() != 1 {
			t.Fatalf("expected customDialer to be called once, got %d", dialCalls.Load())
		}

		pre := make([]byte, len(preBuffered))
		if _, err := io.ReadFull(conn, pre); err != nil {
			t.Fatalf("read prebuffered: %v", err)
		}
		if string(pre) != preBuffered {
			t.Fatalf("prebuffered mismatch: got %q, want %q", pre, preBuffered)
		}

		verifyTCPRoundTrip(t, conn, []byte("httpupgrade-tcp-echo"), bytes.Repeat([]byte("HU-DATA-"), 1024))
		_ = conn.Close()
		if sErr := <-srvErrCh; sErr != nil {
			t.Fatalf("server error: %v", sErr)
		}
	})

	t.Run("CmdUDP_PacketEcho", func(t *testing.T) {
		port, srvErrCh := startServer(t, CmdUDP, "1.1.1.1:53", "", 0)
		ep := protocols.Endpoint{
			Protocol:   "vless",
			Host:       "127.0.0.1",
			Port:       port,
			Secret:     uuidStr,
			Transport:  "httpupgrade",
			Path:       "/hu-tunnel",
			HostHeader: "upgrade.local",
			SNI:        "upgrade.local",
			Security:   "tls",
			Insecure:   true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		pc, err := DialPacketWithDialer(ctx, protocols.DefaultDialer, ep, "1.1.1.1:53")
		if err != nil {
			t.Fatalf("DialPacketWithDialer(httpupgrade) failed: %v", err)
		}
		defer pc.Close()

		verifyUDPRoundTrip(t, pc, "1.1.1.1:53")
		_ = pc.Close()
		if sErr := <-srvErrCh; sErr != nil {
			t.Fatalf("server error: %v", sErr)
		}
	})

	t.Run("Non101Rejected", func(t *testing.T) {
		port, srvErrCh := startServer(t, CmdTCP, "example.com:443", "", http.StatusForbidden)
		ep := protocols.Endpoint{
			Protocol:   "vless",
			Host:       "127.0.0.1",
			Port:       port,
			Secret:     uuidStr,
			Transport:  "httpupgrade",
			Path:       "/hu-tunnel",
			HostHeader: "upgrade.local",
			SNI:        "upgrade.local",
			Security:   "tls",
			Insecure:   true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if _, err := DialWithDialer(ctx, ep, "example.com:443", protocols.DefaultDialer); err == nil || !strings.Contains(err.Error(), "403") {
			t.Fatalf("expected HTTP 403 error, got %v", err)
		}
		if sErr := <-srvErrCh; sErr != nil {
			t.Fatalf("server error: %v", sErr)
		}
	})

	t.Run("InsecureFalseRejectsSelfSignedCert", func(t *testing.T) {
		port, _ := startServer(t, CmdTCP, "example.com:443", "", 0)
		ep := protocols.Endpoint{
			Protocol:   "vless",
			Host:       "127.0.0.1",
			Port:       port,
			Secret:     uuidStr,
			Transport:  "httpupgrade",
			Path:       "/hu-tunnel",
			HostHeader: "upgrade.local",
			SNI:        "upgrade.local",
			Security:   "tls",
			Insecure:   false,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if _, err := DialWithDialer(ctx, ep, "example.com:443", protocols.DefaultDialer); err == nil {
			t.Fatal("expected TLS certificate verification failure when Insecure=false")
		}
	})

	t.Run("Plaintext_CmdTCP", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				srvErrCh <- err
				return
			}
			defer c.Close()

			br := bufio.NewReader(c)
			req, err := http.ReadRequest(br)
			if err != nil {
				srvErrCh <- err
				return
			}
			if req.URL.RequestURI() != "/" || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
				srvErrCh <- fmt.Errorf("unexpected plaintext upgrade req: %s %+v", req.URL.RequestURI(), req.Header)
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x00\x00")
			r := io.MultiReader(br, c)
			if err := readAndVerifyVLESSHeader(r, uuid, CmdTCP, "example.com:80"); err != nil {
				srvErrCh <- err
				return
			}
			srvErrCh <- echoVLESSTCPPayloads(r, c, nil)
		}()

		ep := protocols.Endpoint{
			Protocol:  "vless",
			Host:      "127.0.0.1",
			Port:      ln.Addr().(*net.TCPAddr).Port,
			Secret:    uuidStr,
			Transport: "httpupgrade",
			Security:  "none",
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := DialWithDialer(ctx, ep, "example.com:80", protocols.DefaultDialer)
		if err != nil {
			t.Fatalf("DialWithDialer(httpupgrade none) failed: %v", err)
		}
		verifyTCPRoundTrip(t, conn, []byte("plaintext-httpupgrade"))
		_ = conn.Close()
		if sErr := <-srvErrCh; sErr != nil {
			t.Fatalf("server error: %v", sErr)
		}
	})
}

type grpcFrameReader struct {
	r   io.Reader
	buf []byte
}

func (g *grpcFrameReader) Read(p []byte) (int, error) {
	for len(g.buf) == 0 {
		chunk, err := readGRPCDataFrame(g.r)
		if len(chunk) > 0 {
			g.buf = chunk
			break
		}
		if err != nil {
			return 0, err
		}
	}
	n := copy(p, g.buf)
	g.buf = g.buf[n:]
	return n, nil
}

type grpcFrameWriter struct {
	w     io.Writer
	flush func()
}

func (g *grpcFrameWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	frame := encodeGRPCFrame(p)
	if _, err := g.w.Write(frame); err != nil {
		return 0, err
	}
	if g.flush != nil {
		g.flush()
	}
	return len(p), nil
}

func startTestGRPCServer(
	t *testing.T,
	cert tls.Certificate,
	useTLS bool,
	wantPath string,
	wantAuthority string,
	wantUUID [16]byte,
	wantCmd byte,
	wantTarget string,
	readBeforeWriteHeader bool,
) (int, chan error) {
	t.Helper()

	srvErrCh := make(chan error, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodPost {
			http.Error(w, "bad proto/method", http.StatusBadRequest)
			srvErrCh <- fmt.Errorf("unexpected proto=%s method=%s", r.Proto, r.Method)
			return
		}
		if r.URL.Path != wantPath {
			http.Error(w, "bad path", http.StatusNotFound)
			srvErrCh <- fmt.Errorf("unexpected gRPC path: got %q, want %q", r.URL.Path, wantPath)
			return
		}
		if wantAuthority != "" && r.Host != wantAuthority {
			http.Error(w, "bad authority", http.StatusBadRequest)
			srvErrCh <- fmt.Errorf("unexpected authority: got %q, want %q", r.Host, wantAuthority)
			return
		}
		if r.Header.Get("Content-Type") != "application/grpc" || !strings.EqualFold(r.Header.Get("TE"), "trailers") {
			http.Error(w, "bad grpc headers", http.StatusBadRequest)
			srvErrCh <- fmt.Errorf("unexpected gRPC headers: %+v", r.Header)
			return
		}

		flusher, _ := w.(http.Flusher)
		flushFn := func() {
			if flusher != nil {
				flusher.Flush()
			}
		}

		gr := &grpcFrameReader{r: r.Body}
		gw := &grpcFrameWriter{w: w, flush: flushFn}

		if !readBeforeWriteHeader {
			w.Header().Set("Content-Type", "application/grpc")
			w.WriteHeader(http.StatusOK)
			flushFn()
		}

		if err := readAndVerifyVLESSHeader(gr, wantUUID, wantCmd, wantTarget); err != nil {
			srvErrCh <- err
			return
		}

		if readBeforeWriteHeader {
			w.Header().Set("Content-Type", "application/grpc")
			w.WriteHeader(http.StatusOK)
			flushFn()
		}

		// Send VLESS response header with 2-byte addon to verify addon stripping over gRPC.
		if _, err := gw.Write([]byte{0x00, 0x02, 0xCA, 0xFE}); err != nil {
			srvErrCh <- err
			return
		}

		if wantCmd == CmdUDP {
			srvErrCh <- echoVLESSUDPPayloads(gr, gw, nil)
			return
		}
		srvErrCh <- echoVLESSTCPPayloads(gr, gw, nil)
	})

	var ln net.Listener
	var err error
	if useTLS {
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
		}
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	h2s := &http2.Server{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				if tc, ok := conn.(*tls.Conn); ok {
					if hErr := tc.Handshake(); hErr != nil {
						_ = conn.Close()
						return
					}
				}
				h2s.ServeConn(conn, &http2.ServeConnOpts{Handler: handler})
			}(c)
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port, srvErrCh
}

func TestVLESSGRPCLoopbackTCPAndUDP(t *testing.T) {
	const uuidStr = "11223344-5566-7788-99aa-bbccddeeff00"
	uuid, err := ParseUUID(uuidStr)
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	cert := generateTestTLSCert(t, "grpc.local")

	t.Run("TLS_CmdTCP_CustomServiceNameAndLargePayload", func(t *testing.T) {
		port, srvErrCh := startTestGRPCServer(t, cert, true, "/MyGRPC/Tun", "grpc.local", uuid, CmdTCP, "example.com:443", false)
		ep := protocols.Endpoint{
			Protocol:    "vless",
			Host:        "127.0.0.1",
			Port:        port,
			Secret:      uuidStr,
			Transport:   "grpc",
			ServiceName: "/MyGRPC/",
			HostHeader:  "grpc.local",
			SNI:         "grpc.local",
			Security:    "tls",
			Insecure:    true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := DialWithDialer(ctx, ep, "example.com:443", protocols.DefaultDialer)
		if err != nil {
			t.Fatalf("DialWithDialer(grpc) failed: %v", err)
		}
		defer conn.Close()

		verifyTCPRoundTrip(t, conn,
			[]byte("grpc-small-msg"),
			bytes.Repeat([]byte("GRPC-BIG-CHUNK-0123456789ABCDEF-"), 12000), // ~384 KiB > grpcMaxWriteChunk
		)
		_ = conn.Close()
		if sErr := <-srvErrCh; sErr != nil {
			t.Fatalf("server error: %v", sErr)
		}
	})

	t.Run("TLS_CmdUDP_DefaultServiceNameAndPathFallback", func(t *testing.T) {
		cases := []struct {
			name        string
			serviceName string
			path        string
			wantPath    string
		}{
			{name: "DefaultTunService", serviceName: "", path: "", wantPath: "/TunService/Tun"},
			{name: "PathFallback", serviceName: "", path: "/PathSvc/", wantPath: "/PathSvc/Tun"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				port, srvErrCh := startTestGRPCServer(t, cert, true, tc.wantPath, "grpc.local", uuid, CmdUDP, "8.8.8.8:53", false)
				ep := protocols.Endpoint{
					Protocol:    "vless",
					Host:        "127.0.0.1",
					Port:        port,
					Secret:      uuidStr,
					Transport:   "grpc",
					ServiceName: tc.serviceName,
					Path:        tc.path,
					SNI:         "grpc.local",
					Security:    "tls",
					Insecure:    true,
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()

				pc, err := DialPacketWithDialer(ctx, protocols.DefaultDialer, ep, "8.8.8.8:53")
				if err != nil {
					t.Fatalf("DialPacketWithDialer(grpc) failed: %v", err)
				}
				defer pc.Close()

				verifyUDPRoundTrip(t, pc, "8.8.8.8:53")
				_ = pc.Close()
				if sErr := <-srvErrCh; sErr != nil {
					t.Fatalf("server error: %v", sErr)
				}
			})
		}
	})

	t.Run("TLS_ServerReadsHeaderBeforeFlushingResponseHeaders", func(t *testing.T) {
		port, srvErrCh := startTestGRPCServer(t, cert, true, "/TunService/Tun", "grpc.local", uuid, CmdTCP, "example.org:443", true)
		ep := protocols.Endpoint{
			Protocol: "vless",
			Host:     "127.0.0.1",
			Port:     port,
			Secret:   uuidStr,
			Transport: "grpc",
			SNI:      "grpc.local",
			Security: "tls",
			Insecure: true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := DialWithDialer(ctx, ep, "example.org:443", protocols.DefaultDialer)
		if err != nil {
			t.Fatalf("DialWithDialer(grpc) failed: %v", err)
		}
		defer conn.Close()

		verifyTCPRoundTrip(t, conn, []byte("no-deadlock-bidirectional-grpc"))
		_ = conn.Close()
		if sErr := <-srvErrCh; sErr != nil {
			t.Fatalf("server error: %v", sErr)
		}
	})

	t.Run("CleartextH2C_TCPAndUDP", func(t *testing.T) {
		portTCP, srvErrTCP := startTestGRPCServer(t, cert, false, "/H2CSvc/Tun", "", uuid, CmdTCP, "example.net:80", false)
		epTCP := protocols.Endpoint{
			Protocol:    "vless",
			Host:        "127.0.0.1",
			Port:        portTCP,
			Secret:      uuidStr,
			Transport:   "grpc",
			ServiceName: "H2CSvc",
			Security:    "none",
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := DialWithDialer(ctx, epTCP, "example.net:80", protocols.DefaultDialer)
		if err != nil {
			t.Fatalf("DialWithDialer(grpc h2c) failed: %v", err)
		}
		verifyTCPRoundTrip(t, conn, []byte("grpc-h2c-tcp"))
		_ = conn.Close()
		if sErr := <-srvErrTCP; sErr != nil {
			t.Fatalf("h2c TCP server error: %v", sErr)
		}

		portUDP, srvErrUDP := startTestGRPCServer(t, cert, false, "/H2CSvc/Tun", "", uuid, CmdUDP, "1.1.1.1:53", false)
		epUDP := epTCP
		epUDP.Port = portUDP
		pc, err := DialPacketWithDialer(ctx, protocols.DefaultDialer, epUDP, "1.1.1.1:53")
		if err != nil {
			t.Fatalf("DialPacketWithDialer(grpc h2c) failed: %v", err)
		}
		verifyUDPRoundTrip(t, pc, "1.1.1.1:53")
		_ = pc.Close()
		if sErr := <-srvErrUDP; sErr != nil {
			t.Fatalf("h2c UDP server error: %v", sErr)
		}
	})

	t.Run("InsecureFalseRejectsSelfSignedCert", func(t *testing.T) {
		port, _ := startTestGRPCServer(t, cert, true, "/TunService/Tun", "grpc.local", uuid, CmdTCP, "example.com:443", false)
		ep := protocols.Endpoint{
			Protocol:  "vless",
			Host:      "127.0.0.1",
			Port:      port,
			Secret:    uuidStr,
			Transport: "grpc",
			SNI:       "grpc.local",
			Security:  "tls",
			Insecure:  false,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if _, err := DialWithDialer(ctx, ep, "example.com:443", protocols.DefaultDialer); err == nil {
			t.Fatal("expected TLS certificate verification failure when Insecure=false")
		}
	})
}

func extractALPNFromClientHello(helloRaw []byte) ([]string, error) {
	pos := 38
	if pos >= len(helloRaw) {
		return nil, io.ErrUnexpectedEOF
	}
	sidLen := int(helloRaw[pos])
	pos += 1 + sidLen
	if pos+2 > len(helloRaw) {
		return nil, io.ErrUnexpectedEOF
	}
	csLen := int(binary.BigEndian.Uint16(helloRaw[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(helloRaw) {
		return nil, io.ErrUnexpectedEOF
	}
	compLen := int(helloRaw[pos])
	pos += 1 + compLen
	if pos+2 > len(helloRaw) {
		return nil, io.ErrUnexpectedEOF
	}
	extsLen := int(binary.BigEndian.Uint16(helloRaw[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd > len(helloRaw) {
		return nil, io.ErrUnexpectedEOF
	}
	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(helloRaw[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(helloRaw[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extsEnd {
			return nil, io.ErrUnexpectedEOF
		}
		if extType == 0x0010 { // application_layer_protocol_negotiation
			if extLen < 2 {
				return nil, io.ErrUnexpectedEOF
			}
			listLen := int(binary.BigEndian.Uint16(helloRaw[pos : pos+2]))
			p := pos + 2
			end := p + listLen
			if end > pos+extLen {
				return nil, io.ErrUnexpectedEOF
			}
			var protos []string
			for p < end {
				l := int(helloRaw[p])
				p++
				if p+l > end {
					return nil, io.ErrUnexpectedEOF
				}
				protos = append(protos, string(helloRaw[p:p+l]))
				p += l
			}
			return protos, nil
		}
		pos += extLen
	}
	return nil, errors.New("missing ALPN extension")
}

func TestVLESSRealityTransportALPNWireVerification(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate server X25519 key: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(serverPriv.PublicKey().Bytes())
	shortIDHex := "0102030405060708"
	wantSID, _ := hex.DecodeString(shortIDHex)

	const uuidStr = "11223344-5566-7788-99aa-bbccddeeff00"

	cases := []struct {
		name      string
		transport string
		wantALPN  []string
	}{
		{name: "gRPC_ALPN_h2", transport: "grpc", wantALPN: []string{"h2"}},
		{name: "XHTTP_ALPN_h2_http11", transport: "xhttp", wantALPN: []string{"h2", "http/1.1"}},
		{name: "HTTPUpgrade_ALPN_http11", transport: "httpupgrade", wantALPN: []string{"http/1.1"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, fp := range []string{"chrome", "firefox", "ios", "random"} {
				t.Run(fp, func(t *testing.T) {
					ln, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatalf("listen: %v", err)
					}
					defer ln.Close()

					srvErrCh := make(chan error, 1)
					alpnCh := make(chan []string, 1)

					go func() {
						raw, err := ln.Accept()
						if err != nil {
							srvErrCh <- err
							return
						}
						defer raw.Close()

						var recHdr [5]byte
						if _, err := io.ReadFull(raw, recHdr[:]); err != nil {
							srvErrCh <- err
							return
						}
						recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
						helloRaw := make([]byte, recLen)
						if _, err := io.ReadFull(raw, helloRaw); err != nil {
							srvErrCh <- err
							return
						}

						clientRandom := append([]byte(nil), helloRaw[6:38]...)
						sealedSID := append([]byte(nil), helloRaw[39:71]...)
						aad := append([]byte(nil), helloRaw...)
						clear(aad[39:71])

						alpn, err := extractALPNFromClientHello(helloRaw)
						if err != nil {
							srvErrCh <- err
							return
						}

						clientPubBytes, err := extractX25519KeyShareFromClientHello(helloRaw)
						if err != nil {
							srvErrCh <- err
							return
						}
						clientPub, err := ecdh.X25519().NewPublicKey(clientPubBytes)
						if err != nil {
							srvErrCh <- err
							return
						}
						shared, err := serverPriv.ECDH(clientPub)
						if err != nil {
							srvErrCh <- err
							return
						}
						authKey := make([]byte, 32)
						if _, err := io.ReadFull(hkdf.New(sha256.New, shared, clientRandom[:20], []byte("REALITY")), authKey); err != nil {
							srvErrCh <- err
							return
						}
						block, _ := aes.NewCipher(authKey)
						gcm, _ := cipher.NewGCM(block)
						plain, err := gcm.Open(nil, clientRandom[20:32], sealedSID, aad)
						if err != nil {
							srvErrCh <- err
							return
						}
						if !bytes.Equal(plain[8:16], wantSID) {
							srvErrCh <- fmt.Errorf("shortID mismatch: %x", plain[8:16])
							return
						}
						srvErrCh <- nil
						alpnCh <- alpn
					}()

					ep := protocols.Endpoint{
						Protocol:    "vless",
						Host:        "127.0.0.1",
						Port:        ln.Addr().(*net.TCPAddr).Port,
						Secret:      uuidStr,
						Transport:   tc.transport,
						ServiceName: "RealitySvc",
						Security:    "reality",
						SNI:         "www.microsoft.com",
						PublicKey:   pubB64,
						ShortID:     shortIDHex,
						Fingerprint: fp,
					}
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()

					// Server closes right after verifying the Reality ClientHello + ALPN extension.
					if _, dialErr := DialWithDialer(ctx, ep, "example.com:443", protocols.DefaultDialer); dialErr == nil {
						t.Fatal("expected handshake EOF after test listener closed")
					}
					if sErr := <-srvErrCh; sErr != nil {
						t.Fatalf("server verification failed (%s/%s): %v", tc.name, fp, sErr)
					}
					gotALPN := <-alpnCh
					if !slices.Equal(gotALPN, tc.wantALPN) {
						t.Fatalf("ALPN mismatch (%s/%s): got %v, want %v", tc.name, fp, gotALPN, tc.wantALPN)
					}
				})
			}
		})
	}
}

func startTestXHTTPStreamOneServer(
	t *testing.T,
	cert tls.Certificate,
	useH2 bool,
	wantPath string,
	wantUUID [16]byte,
	wantCmd byte,
	wantTarget string,
) (int, chan error) {
	t.Helper()

	nextProtos := []string{"http/1.1"}
	if useH2 {
		nextProtos = []string{"h2", "http/1.1"}
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   nextProtos,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srvErrCh := make(chan error, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if useH2 && r.ProtoMajor != 2 {
			http.Error(w, "expected h2", http.StatusBadRequest)
			srvErrCh <- fmt.Errorf("expected HTTP/2, got %s", r.Proto)
			return
		}
		if !useH2 && r.ProtoMajor != 1 {
			http.Error(w, "expected http/1.1", http.StatusBadRequest)
			srvErrCh <- fmt.Errorf("expected HTTP/1.1, got %s", r.Proto)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != wantPath {
			http.Error(w, "bad method/path", http.StatusNotFound)
			srvErrCh <- fmt.Errorf("unexpected method/path: %s %s", r.Method, r.URL.Path)
			return
		}
		pad := r.Header.Get("X-Padding")
		if len(pad) < 100 || len(pad) > 300 {
			http.Error(w, "invalid X-Padding", http.StatusBadRequest)
			srvErrCh <- fmt.Errorf("invalid X-Padding length %d", len(pad))
			return
		}

		if !useH2 {
			_ = http.NewResponseController(w).EnableFullDuplex()
		}
		flusher, _ := w.(http.Flusher)
		flushFn := func() {
			if flusher != nil {
				flusher.Flush()
			}
		}

		w.WriteHeader(http.StatusOK)
		flushFn()

		if err := readAndVerifyVLESSHeader(r.Body, wantUUID, wantCmd, wantTarget); err != nil {
			srvErrCh <- err
			return
		}
		if _, err := w.Write([]byte{0x00, 0x00}); err != nil {
			srvErrCh <- err
			return
		}
		flushFn()

		if wantCmd == CmdUDP {
			srvErrCh <- echoVLESSUDPPayloads(r.Body, w, flushFn)
			return
		}
		srvErrCh <- echoVLESSTCPPayloads(r.Body, w, flushFn)
	})

	srv := &http.Server{
		Handler:  handler,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if !useH2 {
		srv.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	return ln.Addr().(*net.TCPAddr).Port, srvErrCh
}

func TestVLESSXHTTPStreamOneLoopbackTCPAndUDP(t *testing.T) {
	const uuidStr = "11223344-5566-7788-99aa-bbccddeeff00"
	uuid, _ := ParseUUID(uuidStr)
	cert := generateTestTLSCert(t, "xhttp.local")

	for _, tc := range []struct {
		name      string
		transport string
		mode      string
		useH2     bool
	}{
		{name: "H2_DefaultMode", transport: "xhttp", mode: "", useH2: true},
		{name: "H2_AutoMode", transport: "xhttp", mode: "auto", useH2: true},
		{name: "H2_StreamOne_SplitHTTPAlias", transport: "splithttp", mode: "stream-one", useH2: true},
		{name: "HTTP11_Fallback", transport: "xhttp", mode: "stream-one", useH2: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			portTCP, errTCP := startTestXHTTPStreamOneServer(t, cert, tc.useH2, "/xhttp", uuid, CmdTCP, "example.com:443")
			epTCP := protocols.Endpoint{
				Protocol:   "vless",
				Host:       "127.0.0.1",
				Port:       portTCP,
				Secret:     uuidStr,
				Transport:  tc.transport,
				Mode:       tc.mode,
				Path:       "/xhttp",
				HostHeader: "xhttp.local",
				SNI:        "xhttp.local",
				Security:   "tls",
				Insecure:   true,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := DialWithDialer(ctx, epTCP, "example.com:443", protocols.DefaultDialer)
			if err != nil {
				t.Fatalf("DialWithDialer(%s) failed: %v", tc.name, err)
			}
			verifyTCPRoundTrip(t, conn, []byte("xhttp-stream-one-"+tc.name), bytes.Repeat([]byte("XHTTP-"), 2048))
			select {
			case sErr := <-errTCP:
				_ = conn.Close()
				if sErr != nil {
					t.Fatalf("TCP server error: %v", sErr)
				}
			case <-ctx.Done():
				_ = conn.Close()
				t.Fatalf("timed out waiting for TCP server EOF after CloseWrite: %v", ctx.Err())
			}

			portUDP, errUDP := startTestXHTTPStreamOneServer(t, cert, tc.useH2, "/xhttp", uuid, CmdUDP, "1.1.1.1:53")
			epUDP := epTCP
			epUDP.Port = portUDP
			pc, err := DialPacketWithDialer(ctx, protocols.DefaultDialer, epUDP, "1.1.1.1:53")
			if err != nil {
				t.Fatalf("DialPacketWithDialer(%s) failed: %v", tc.name, err)
			}
			verifyUDPRoundTrip(t, pc, "1.1.1.1:53")
			_ = pc.Close()
			if sErr := <-errUDP; sErr != nil {
				t.Fatalf("UDP server error: %v", sErr)
			}
		})
	}

	t.Run("InsecureFalseRejectsSelfSignedCert", func(t *testing.T) {
		port, _ := startTestXHTTPStreamOneServer(t, cert, true, "/xhttp", uuid, CmdTCP, "example.com:443")
		ep := protocols.Endpoint{
			Protocol:  "vless",
			Host:      "127.0.0.1",
			Port:      port,
			Secret:    uuidStr,
			Transport: "xhttp",
			Path:      "/xhttp",
			SNI:       "xhttp.local",
			Security:  "tls",
			Insecure:  false,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if _, err := DialWithDialer(ctx, ep, "example.com:443", protocols.DefaultDialer); err == nil {
			t.Fatal("expected TLS verification failure when Insecure=false")
		}
	})
}

type xhttpPacketSession struct {
	pr       *io.PipeReader
	pw       *io.PipeWriter
	mu       sync.Mutex
	nextSeq  uint64
	doneOnce sync.Once
}

func isValidUUIDv4Hex(s string) bool {
	if len(s) != 32 {
		return false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return false
	}
	// Version nibble == 4 (index 12) and RFC 4122 variant (index 16 in [8,9,a,b]).
	if s[12] != '4' {
		return false
	}
	switch s[16] {
	case '8', '9', 'a', 'b', 'A', 'B':
		return true
	default:
		return false
	}
}

func startTestXHTTPPacketUpServer(
	t *testing.T,
	cert tls.Certificate,
	useH2 bool,
	basePath string,
	wantUUID [16]byte,
	wantCmd byte,
	wantTarget string,
	rejectAll bool,
) (int, chan error, *atomic.Uint64) {
	t.Helper()

	nextProtos := []string{"http/1.1"}
	if useH2 {
		nextProtos = []string{"h2", "http/1.1"}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   nextProtos,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srvErrCh := make(chan error, 1)
	var postCount atomic.Uint64
	var sessions sync.Map

	getOrCreateSession := func(sid string) *xhttpPacketSession {
		if v, ok := sessions.Load(sid); ok {
			return v.(*xhttpPacketSession)
		}
		pr, pw := io.Pipe()
		ns := &xhttpPacketSession{pr: pr, pw: pw}
		actual, _ := sessions.LoadOrStore(sid, ns)
		if actual != ns {
			_ = pr.Close()
			_ = pw.Close()
		}
		return actual.(*xhttpPacketSession)
	}

	prefix := strings.TrimRight(basePath, "/") + "/"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rejectAll {
			http.Error(w, "rejected", http.StatusNotFound)
			return
		}
		pad := r.Header.Get("X-Padding")
		if len(pad) < 100 || len(pad) > 300 {
			http.Error(w, "invalid padding", http.StatusBadRequest)
			srvErrCh <- fmt.Errorf("invalid X-Padding length %d on %s", len(pad), r.Method)
			return
		}
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.Error(w, "bad prefix", http.StatusNotFound)
			srvErrCh <- fmt.Errorf("unexpected path %q (want prefix %q)", r.URL.Path, prefix)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, prefix)
		parts := strings.Split(rest, "/")

		switch r.Method {
		case http.MethodGet:
			if len(parts) != 1 || !isValidUUIDv4Hex(parts[0]) {
				http.Error(w, "bad session id", http.StatusBadRequest)
				srvErrCh <- fmt.Errorf("invalid GET session id path %q", r.URL.Path)
				return
			}
			sess := getOrCreateSession(parts[0])
			stopClose := context.AfterFunc(r.Context(), func() {
				_ = sess.pw.Close()
			})
			defer stopClose()

			flusher, _ := w.(http.Flusher)
			flushFn := func() {
				if flusher != nil {
					flusher.Flush()
				}
			}
			w.WriteHeader(http.StatusOK)
			flushFn()

			if err := readAndVerifyVLESSHeader(sess.pr, wantUUID, wantCmd, wantTarget); err != nil {
				srvErrCh <- err
				return
			}
			if _, err := w.Write([]byte{0x00, 0x00}); err != nil {
				srvErrCh <- err
				return
			}
			flushFn()

			if wantCmd == CmdUDP {
				srvErrCh <- echoVLESSUDPPayloads(sess.pr, w, flushFn)
				return
			}
			srvErrCh <- echoVLESSTCPPayloads(sess.pr, w, flushFn)

		case http.MethodPost:
			if len(parts) != 2 || !isValidUUIDv4Hex(parts[0]) {
				http.Error(w, "bad post path", http.StatusBadRequest)
				srvErrCh <- fmt.Errorf("invalid POST path %q", r.URL.Path)
				return
			}
			seq, pErr := strconv.ParseUint(parts[1], 10, 64)
			if pErr != nil {
				http.Error(w, "bad seq", http.StatusBadRequest)
				srvErrCh <- fmt.Errorf("invalid POST seq in %q: %w", r.URL.Path, pErr)
				return
			}
			body, rErr := io.ReadAll(r.Body)
			if rErr != nil {
				http.Error(w, "read body failed", http.StatusBadRequest)
				srvErrCh <- rErr
				return
			}
			sess := getOrCreateSession(parts[0])
			sess.mu.Lock()
			if seq != sess.nextSeq {
				gotNext := sess.nextSeq
				sess.mu.Unlock()
				http.Error(w, "out of order seq", http.StatusBadRequest)
				srvErrCh <- fmt.Errorf("out-of-order POST seq: got %d, want %d", seq, gotNext)
				return
			}
			sess.nextSeq++
			_, wErr := sess.pw.Write(body)
			sess.mu.Unlock()
			if wErr != nil {
				http.Error(w, "session closed", http.StatusGone)
				return
			}
			postCount.Add(1)
			w.WriteHeader(http.StatusOK)

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	srv := &http.Server{
		Handler:  handler,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if !useH2 {
		srv.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		sessions.Range(func(_, v any) bool {
			s := v.(*xhttpPacketSession)
			_ = s.pw.Close()
			_ = s.pr.Close()
			return true
		})
		_ = srv.Close()
	})

	return ln.Addr().(*net.TCPAddr).Port, srvErrCh, &postCount
}

func TestVLESSXHTTPPacketUpLoopbackTCPAndUDP(t *testing.T) {
	const uuidStr = "11223344-5566-7788-99aa-bbccddeeff00"
	uuid, _ := ParseUUID(uuidStr)
	cert := generateTestTLSCert(t, "packetup.local")

	for _, tc := range []struct {
		name      string
		transport string
		mode      string
		useH2     bool
		path      string
	}{
		{name: "H2_PacketUp", transport: "xhttp", mode: "packet-up", useH2: true, path: "/xhttp"},
		{name: "H2_StreamUp_SplitHTTPAlias", transport: "splithttp", mode: "stream-up", useH2: true, path: "/"},
		{name: "HTTP11_PacketUp_Fallback", transport: "xhttp", mode: "packet-up", useH2: false, path: "/xhttp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			portTCP, errTCP, postCntTCP := startTestXHTTPPacketUpServer(t, cert, tc.useH2, tc.path, uuid, CmdTCP, "example.com:443", false)
			epTCP := protocols.Endpoint{
				Protocol:   "vless",
				Host:       "127.0.0.1",
				Port:       portTCP,
				Secret:     uuidStr,
				Transport:  tc.transport,
				Mode:       tc.mode,
				Path:       tc.path,
				HostHeader: "packetup.local",
				SNI:        "packetup.local",
				Security:   "tls",
				Insecure:   true,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := DialWithDialer(ctx, epTCP, "example.com:443", protocols.DefaultDialer)
			if err != nil {
				t.Fatalf("DialWithDialer(%s) failed: %v", tc.name, err)
			}
			verifyTCPRoundTrip(t, conn,
				[]byte("packet-up-msg-1"),
				[]byte("packet-up-msg-2"),
				bytes.Repeat([]byte("PKTUP-"), 1500),
			)
			if postCntTCP.Load() < 4 { // 1 header POST + 3 payload POSTs
				t.Fatalf("expected >=4 sequential POST requests, got %d", postCntTCP.Load())
			}
			_ = conn.Close()
			if sErr := <-errTCP; sErr != nil {
				t.Fatalf("TCP server error: %v", sErr)
			}

			portUDP, errUDP, postCntUDP := startTestXHTTPPacketUpServer(t, cert, tc.useH2, tc.path, uuid, CmdUDP, "1.1.1.1:53", false)
			epUDP := epTCP
			epUDP.Port = portUDP
			pc, err := DialPacketWithDialer(ctx, protocols.DefaultDialer, epUDP, "1.1.1.1:53")
			if err != nil {
				t.Fatalf("DialPacketWithDialer(%s) failed: %v", tc.name, err)
			}
			verifyUDPRoundTrip(t, pc, "1.1.1.1:53")
			if postCntUDP.Load() < 4 {
				t.Fatalf("expected >=4 sequential POST requests for UDP, got %d", postCntUDP.Load())
			}
			_ = pc.Close()
			if sErr := <-errUDP; sErr != nil {
				t.Fatalf("UDP server error: %v", sErr)
			}
		})
	}

	t.Run("Post404FailsDial", func(t *testing.T) {
		port, _, _ := startTestXHTTPPacketUpServer(t, cert, true, "/xhttp", uuid, CmdTCP, "example.com:443", true)
		ep := protocols.Endpoint{
			Protocol:  "vless",
			Host:      "127.0.0.1",
			Port:      port,
			Secret:    uuidStr,
			Transport: "xhttp",
			Mode:      "packet-up",
			Path:      "/xhttp",
			SNI:       "packetup.local",
			Security:  "tls",
			Insecure:  true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if _, err := DialWithDialer(ctx, ep, "example.com:443", protocols.DefaultDialer); err == nil || !strings.Contains(err.Error(), "404") {
			t.Fatalf("expected 404 failure from packet-up POST, got %v", err)
		}
	})

	t.Run("InsecureFalseRejectsSelfSignedCert", func(t *testing.T) {
		port, _, _ := startTestXHTTPPacketUpServer(t, cert, true, "/xhttp", uuid, CmdTCP, "example.com:443", false)
		ep := protocols.Endpoint{
			Protocol:  "vless",
			Host:      "127.0.0.1",
			Port:      port,
			Secret:    uuidStr,
			Transport: "xhttp",
			Mode:      "packet-up",
			Path:      "/xhttp",
			SNI:       "packetup.local",
			Security:  "tls",
			Insecure:  false,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if _, err := DialWithDialer(ctx, ep, "example.com:443", protocols.DefaultDialer); err == nil {
			t.Fatal("expected TLS verification failure when Insecure=false")
		}
	})
}

func TestVLESSTransportHelpersAndDeadlines(t *testing.T) {
	if got, err := normalizeHTTPPath(""); err != nil || got != "/" {
		t.Fatalf("normalizeHTTPPath('') = (%q, %v)", got, err)
	}
	if got, err := normalizeHTTPPath("ws/path?ed=2048"); err != nil || got != "/ws/path?ed=2048" {
		t.Fatalf("normalizeHTTPPath('ws/path?ed=2048') = (%q, %v)", got, err)
	}
	if _, err := normalizeHTTPPath("/bad\r\npath"); err == nil {
		t.Fatal("expected CRLF path rejection")
	}

	if got, err := normalizeGRPCServicePath(protocols.Endpoint{}); err != nil || got != "/TunService/Tun" {
		t.Fatalf("normalizeGRPCServicePath(empty) = (%q, %v)", got, err)
	}
	if got, err := normalizeGRPCServicePath(protocols.Endpoint{ServiceName: "/Custom/"}); err != nil || got != "/Custom/Tun" {
		t.Fatalf("normalizeGRPCServicePath('/Custom/') = (%q, %v)", got, err)
	}
	if got, err := normalizeGRPCServicePath(protocols.Endpoint{Path: "/FromPath/"}); err != nil || got != "/FromPath/Tun" {
		t.Fatalf("normalizeGRPCServicePath(Path='/FromPath/') = (%q, %v)", got, err)
	}

	getP, postFn := buildXHTTPPacketPaths("/?ed=256", "abc")
	if getP != "/abc?ed=256" || postFn(7) != "/abc/7?ed=256" {
		t.Fatalf("unexpected root query packet-up paths: get=%q post7=%q", getP, postFn(7))
	}

	sid, err := generateXHTTPSessionID()
	if err != nil || !isValidUUIDv4Hex(sid) {
		t.Fatalf("invalid UUIDv4 hex session id %q err=%v", sid, err)
	}
	pad, err := generateXPadding()
	if err != nil || len(pad) < 100 || len(pad) > 300 {
		t.Fatalf("invalid X-Padding len=%d err=%v", len(pad), err)
	}

	// Verify gRPC Hunk encoding/decoding, unknown protobuf field skip, and compressed flag rejection.
	payload := []byte("hello-grpc-protobuf-hunk")
	frame := encodeGRPCFrame(payload)
	if frame[0] != 0x00 || frame[5] != 0x0A {
		t.Fatalf("unexpected gRPC frame header bytes: %x", frame[:7])
	}
	decoded, err := readGRPCDataFrame(bytes.NewReader(frame))
	if err != nil || !bytes.Equal(decoded, payload) {
		t.Fatalf("readGRPCDataFrame mismatch: got %q err=%v", decoded, err)
	}
	compressed := append([]byte(nil), frame...)
	compressed[0] = 0x01
	if _, err := readGRPCDataFrame(bytes.NewReader(compressed)); err == nil {
		t.Fatal("expected error for compressed gRPC frame")
	}

	// Verify bodyStreamReader SetReadDeadline returns timeout error without closing stream.
	r := newBodyStreamReader()
	defer r.Close()
	r.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	buf := make([]byte, 16)
	if _, err := r.Read(buf); !errors.Is(err, context.DeadlineExceeded) && !isTimeoutErr(err) {
		t.Fatalf("expected timeout error from bodyStreamReader.Read, got %v", err)
	}
	r.SetReadDeadline(time.Time{})
	r.push([]byte("AFTER-TIMEOUT"), nil)
	n, err := r.Read(buf)
	if err != nil || string(buf[:n]) != "AFTER-TIMEOUT" {
		t.Fatalf("expected AFTER-TIMEOUT after clearing deadline, got n=%d %q err=%v", n, buf[:n], err)
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
