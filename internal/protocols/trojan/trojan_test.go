package trojan_test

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
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"ewwonet/internal/protocols"
	"ewwonet/internal/protocols/trojan"
)

type trackedConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.Conn.Close()
}

func newTrackedDialer(opened, closed *atomic.Int64) protocols.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := protocols.DefaultDialer(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		opened.Add(1)
		return &trackedConn{
			Conn: conn,
			onClose: func() {
				closed.Add(1)
			},
		}, nil
	}
}

func generateSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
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

func readSOCKS5Target(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	var host string
	switch atyp[0] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		if l[0] == 0 {
			return "", errors.New("empty domain")
		}
		buf := make([]byte, l[0])
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = string(buf)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", errors.New("unsupported atyp")
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:])))), nil
}

func readTrojanRequestHeader(r io.Reader) (pwHash string, cmd byte, target string, err error) {
	var hashAndCRLF [58]byte
	if _, err := io.ReadFull(r, hashAndCRLF[:]); err != nil {
		return "", 0, "", err
	}
	if hashAndCRLF[56] != '\r' || hashAndCRLF[57] != '\n' {
		return "", 0, "", errors.New("missing CRLF after password hash")
	}
	var cmdBuf [1]byte
	if _, err := io.ReadFull(r, cmdBuf[:]); err != nil {
		return "", 0, "", err
	}
	target, err = readSOCKS5Target(r)
	if err != nil {
		return "", 0, "", err
	}
	var tailCRLF [2]byte
	if _, err := io.ReadFull(r, tailCRLF[:]); err != nil {
		return "", 0, "", err
	}
	if tailCRLF[0] != '\r' || tailCRLF[1] != '\n' {
		return "", 0, "", errors.New("missing trailing CRLF after target address")
	}
	return string(hashAndCRLF[:56]), cmdBuf[0], target, nil
}

func TestHashPasswordAndEncodeHeader(t *testing.T) {
	// NIST SHA-224 test vectors.
	if got, want := trojan.HashPassword(""), "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"; got != want {
		t.Fatalf("HashPassword(\"\") = %q, want %q", got, want)
	}
	if got, want := trojan.HashPassword("abc"), "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"; got != want {
		t.Fatalf("HashPassword(\"abc\") = %q, want %q", got, want)
	}
	h := trojan.HashPassword("SuperSecretPassword!")
	if len(h) != 56 {
		t.Fatalf("HashPassword len = %d, want 56", len(h))
	}
	for i := 0; i < len(h); i++ {
		if !((h[i] >= '0' && h[i] <= '9') || (h[i] >= 'a' && h[i] <= 'f')) {
			t.Fatalf("non-lowercase-hex char %q in %q", h[i], h)
		}
	}

	targets := []struct {
		addr     string
		wantATYP byte
	}{
		{addr: "1.1.1.1:443", wantATYP: 0x01},
		{addr: "example.com:8443", wantATYP: 0x03},
		{addr: "[2001:db8::1]:443", wantATYP: 0x04},
	}
	for _, tc := range targets {
		hdr, err := trojan.EncodeHeader("pw-123", tc.addr)
		if err != nil {
			t.Fatalf("EncodeHeader(%s): %v", tc.addr, err)
		}
		gotHash, gotCmd, gotTarget, err := readTrojanRequestHeader(bytes.NewReader(hdr))
		if err != nil {
			t.Fatalf("parse EncodeHeader(%s): %v", tc.addr, err)
		}
		if gotHash != trojan.HashPassword("pw-123") || gotCmd != trojan.CmdTCP || gotTarget != tc.addr {
			t.Fatalf("parsed (%q, 0x%02x, %q), want (%q, 0x01, %q)", gotHash, gotCmd, gotTarget, trojan.HashPassword("pw-123"), tc.addr)
		}
		if hdr[58] != trojan.CmdTCP || hdr[59] != tc.wantATYP {
			t.Fatalf("cmd/atyp bytes = (0x%02x, 0x%02x)", hdr[58], hdr[59])
		}

		udpHdr, err := trojan.EncodeHeaderWithCmd("pw-123", trojan.CmdUDP, tc.addr)
		if err != nil {
			t.Fatalf("EncodeHeaderWithCmd(%s): %v", tc.addr, err)
		}
		if udpHdr[58] != trojan.CmdUDP {
			t.Fatalf("UDP cmd byte = 0x%02x, want 0x03", udpHdr[58])
		}
	}

	if _, err := trojan.EncodeHeader("pw", ":443"); err == nil {
		t.Fatal("expected error for empty host target")
	}
	if _, err := trojan.EncodeHeader("pw", "example.com:0"); err == nil {
		t.Fatal("expected error for port 0")
	}
	if _, err := trojan.EncodeHeader("pw", strings.Repeat("a", 256)+":443"); err == nil {
		t.Fatal("expected error for >255-byte domain")
	}

	if id := trojan.ClientHelloID("firefox"); id != utls.HelloFirefox_Auto {
		t.Fatalf("ClientHelloID(firefox) = %v, want HelloFirefox_Auto", id)
	}
	if id := trojan.ClientHelloID("chrome"); id != utls.HelloChrome_120 {
		t.Fatalf("ClientHelloID(chrome) = %v, want HelloChrome_120", id)
	}
}

func TestDialLoopbackTLSAuthRejectionAndEcho(t *testing.T) {
	cert := generateSelfSignedCert(t, "trojan.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	const validSecret = "correct-horse-battery-staple"
	wantHash := trojan.HashPassword(validSecret)
	const wantTarget = "api.example.org:443"

	t.Run("valid-password-tcp-echo-and-crlf-boundary", func(t *testing.T) {
		srvErr := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			defer c.Close()

			pwHash, cmd, target, err := readTrojanRequestHeader(c)
			if err != nil {
				srvErr <- err
				return
			}
			if pwHash != wantHash || cmd != trojan.CmdTCP || target != wantTarget {
				srvErr <- errors.New("header mismatch")
				return
			}
			srvErr <- nil
			_, _ = io.Copy(c, c)
		}()

		var opened, closed atomic.Int64
		ep := protocols.Endpoint{
			Protocol: "trojan",
			Host:     "127.0.0.1",
			Port:     ln.Addr().(*net.TCPAddr).Port,
			Secret:   validSecret,
			SNI:      "trojan.local",
			Security: "tls",
			Insecure: true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := trojan.DialWithDialer(ctx, ep, wantTarget, newTrackedDialer(&opened, &closed))
		if err != nil {
			t.Fatalf("DialWithDialer failed: %v", err)
		}
		if err := <-srvErr; err != nil {
			_ = conn.Close()
			t.Fatalf("server header check failed: %v", err)
		}

		// Write payload immediately after header to prove trailing CRLF cleanly separates header from body.
		payload := bytes.Repeat([]byte("trojan-stream-data-"), 200)
		if _, err := conn.Write(payload); err != nil {
			_ = conn.Close()
			t.Fatalf("Write: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			_ = conn.Close()
			t.Fatalf("ReadFull: %v", err)
		}
		if !bytes.Equal(got, payload) {
			_ = conn.Close()
			t.Fatalf("echo mismatch (len=%d)", len(got))
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_ = conn.Close()
		if opened.Load() != 1 || closed.Load() != 1 {
			t.Fatalf("conn tracking mismatch: opened=%d closed=%d", opened.Load(), closed.Load())
		}
	})

	t.Run("invalid-password-rejected-by-server", func(t *testing.T) {
		rejected := make(chan struct{})
		go func() {
			defer close(rejected)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			pwHash, _, _, err := readTrojanRequestHeader(c)
			if err == nil && pwHash == wantHash {
				_, _ = io.Copy(c, c)
			}
			// Invalid password: server closes connection immediately without relaying.
		}()

		ep := protocols.Endpoint{
			Protocol: "trojan",
			Host:     "127.0.0.1",
			Port:     ln.Addr().(*net.TCPAddr).Port,
			Secret:   "wrong-password",
			SNI:      "trojan.local",
			Security: "tls",
			Insecure: true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := trojan.Dial(ctx, ep, wantTarget)
		if err != nil {
			t.Fatalf("trojan.Dial unexpected dial error: %v", err)
		}
		defer conn.Close()

		<-rejected
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 32)
		n, readErr := conn.Read(buf)
		if readErr == nil || n != 0 {
			t.Fatalf("expected EOF/error on invalid password read, got (%d, %v)", n, readErr)
		}
	})
}

func TestDialWebSocketPlaintextMode(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	const secret = "ws-plain-secret"
	wantHash := trojan.HashPassword(secret)
	srvErr := make(chan error, 1)

	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer c.Close()

		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			srvErr <- err
			return
		}
		if req.URL.Path != "/trojan-ws" {
			srvErr <- errors.New("unexpected ws path: " + req.URL.Path)
			return
		}
		key := req.Header.Get("Sec-WebSocket-Key")
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")

		// Echo raw masked WebSocket frames back? Wait: client writes masked frames and reads unmasked server frames.
		// Unmask incoming frame, verify Trojan header, then echo application frame back unmasked!
		readFrame := func() ([]byte, error) {
			var hdr [2]byte
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return nil, err
			}
			l := int(hdr[1] & 0x7F)
			if l == 126 {
				var ext [2]byte
				if _, err := io.ReadFull(br, ext[:]); err != nil {
					return nil, err
				}
				l = int(binary.BigEndian.Uint16(ext[:]))
			}
			var mask [4]byte
			if (hdr[1] & 0x80) != 0 {
				if _, err := io.ReadFull(br, mask[:]); err != nil {
					return nil, err
				}
			}
			payload := make([]byte, l)
			if _, err := io.ReadFull(br, payload); err != nil {
				return nil, err
			}
			if (hdr[1] & 0x80) != 0 {
				for i := range payload {
					payload[i] ^= mask[i%4]
				}
			}
			return payload, nil
		}

		hdrFrame, err := readFrame()
		if err != nil {
			srvErr <- err
			return
		}
		pwHash, cmd, target, err := readTrojanRequestHeader(bytes.NewReader(hdrFrame))
		if err != nil || pwHash != wantHash || cmd != trojan.CmdTCP || target != "1.1.1.1:443" {
			srvErr <- errors.New("trojan ws header mismatch")
			return
		}
		srvErr <- nil

		dataFrame, err := readFrame()
		if err != nil {
			return
		}
		resp := make([]byte, 2+len(dataFrame))
		resp[0] = 0x82
		resp[1] = byte(len(dataFrame))
		copy(resp[2:], dataFrame)
		_, _ = c.Write(resp)
	}()

	ep := protocols.Endpoint{
		Protocol:  "trojan",
		Host:      "127.0.0.1",
		Port:      ln.Addr().(*net.TCPAddr).Port,
		Secret:    secret,
		Security:  "none",
		Transport: "ws",
		Path:      "/trojan-ws",
		HostHeader: "cdn.example.com",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := trojan.Dial(ctx, ep, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("Dial ws plaintext failed: %v", err)
	}
	defer conn.Close()
	if err := <-srvErr; err != nil {
		t.Fatalf("server error: %v", err)
	}

	msg := []byte("trojan-ws-echo")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

func TestDialPacketUDPRelayAndEdgeCases(t *testing.T) {
	cert := generateSelfSignedCert(t, "trojan.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	const password = "trojan-udp-secret"
	wantHash := trojan.HashPassword(password)

	t.Run("udp-roundtrip-multi-atyp-shortbuf-and-zero-len", func(t *testing.T) {
		srvErr := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			defer c.Close()

			pwHash, cmd, initTarget, err := readTrojanRequestHeader(c)
			if err != nil || pwHash != wantHash || cmd != trojan.CmdUDP || initTarget != "1.1.1.1:53" {
				srvErr <- errors.New("trojan UDP header mismatch")
				return
			}
			srvErr <- nil

			for {
				dst, err := readSOCKS5Target(c)
				if err != nil {
					return
				}
				var meta [4]byte
				if _, err := io.ReadFull(c, meta[:]); err != nil || meta[2] != '\r' || meta[3] != '\n' {
					return
				}
				pktLen := int(binary.BigEndian.Uint16(meta[:2]))
				payload := make([]byte, pktLen)
				if pktLen > 0 {
					if _, err := io.ReadFull(c, payload); err != nil {
						return
					}
				}
				addrBytes, err := protocols.EncodeSOCKS5Addr(dst)
				if err != nil {
					return
				}
				frame := make([]byte, 0, len(addrBytes)+4+len(payload))
				frame = append(frame, addrBytes...)
				frame = append(frame, meta[0], meta[1], '\r', '\n')
				frame = append(frame, payload...)
				if _, err := c.Write(frame); err != nil {
					return
				}
			}
		}()

		ep := protocols.Endpoint{
			Protocol: "trojan",
			Host:     "127.0.0.1",
			Port:     ln.Addr().(*net.TCPAddr).Port,
			Secret:   password,
			SNI:      "trojan.local",
			Security: "tls",
			Insecure: true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		pc, err := trojan.DialPacket(ctx, ep, "1.1.1.1:53")
		if err != nil {
			t.Fatalf("DialPacket failed: %v", err)
		}
		defer pc.Close()
		if err := <-srvErr; err != nil {
			t.Fatalf("server handshake failed: %v", err)
		}

		// Oversized payload > 65535 and invalid target addr must be rejected cleanly.
		if _, err := pc.WriteTo(make([]byte, 65536), nil); err == nil {
			t.Fatal("expected error for >65535 byte Trojan UDP payload")
		}
		if _, err := pc.WriteTo([]byte("x"), protocols.TargetAddr("bad-target")); err == nil {
			t.Fatal("expected error for invalid target addr in WriteTo")
		}
		if pc.LocalAddr() == nil {
			t.Fatal("expected non-nil LocalAddr on trojanPacketConn")
		}
		_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
		_ = pc.SetDeadline(time.Time{})

		// Roundtrip IPv4 (nil addr -> defaultTarget), domain, IPv6, and 0-byte payload.
		roundtrips := []struct {
			addr    net.Addr
			wantSrc string
			payload []byte
		}{
			{addr: nil, wantSrc: "1.1.1.1:53", payload: []byte("ipv4-default")},
			{addr: protocols.TargetAddr("dns.google:53"), wantSrc: "dns.google:53", payload: []byte("domain-payload")},
			{addr: protocols.TargetAddr("[2001:4860:4860::8888]:53"), wantSrc: "[2001:4860:4860::8888]:53", payload: []byte("ipv6-payload")},
			{addr: protocols.TargetAddr("8.8.4.4:53"), wantSrc: "8.8.4.4:53", payload: nil},
		}

		buf := make([]byte, 256)
		for _, rt := range roundtrips {
			n, err := pc.WriteTo(rt.payload, rt.addr)
			if err != nil || n != len(rt.payload) {
				t.Fatalf("WriteTo(%v): (%d, %v)", rt.addr, n, err)
			}
			rn, gotAddr, err := pc.ReadFrom(buf)
			if err != nil || rn != len(rt.payload) || !bytes.Equal(buf[:rn], rt.payload) || gotAddr.String() != rt.wantSrc {
				t.Fatalf("ReadFrom(%s) = (%d, %v, %v) data=%q", rt.wantSrc, rn, gotAddr, err, buf[:rn])
			}
		}

		// Short buffer check preserves framing for subsequent packet.
		longPayload := []byte("trojan-short-buffer-discard-check")
		if _, err := pc.WriteTo(longPayload, protocols.TargetAddr("9.9.9.9:53")); err != nil {
			t.Fatalf("WriteTo(long): %v", err)
		}
		small := make([]byte, 7)
		rn, gotAddr, err := pc.ReadFrom(small)
		if !errors.Is(err, io.ErrShortBuffer) || rn != 7 || gotAddr.String() != "9.9.9.9:53" {
			t.Fatalf("short ReadFrom = (%d, %v, %v)", rn, gotAddr, err)
		}
		nextPayload := []byte("synced-next")
		if _, err := pc.WriteTo(nextPayload, nil); err != nil {
			t.Fatalf("WriteTo(next): %v", err)
		}
		rn, gotAddr, err = pc.ReadFrom(buf)
		if err != nil || rn != len(nextPayload) || !bytes.Equal(buf[:rn], nextPayload) || gotAddr.String() != "1.1.1.1:53" {
			t.Fatalf("synced ReadFrom = (%d, %v, %v) data=%q", rn, gotAddr, err, buf[:rn])
		}
	})

	t.Run("bad-udp-crlf-and-unsupported-atyp", func(t *testing.T) {
		badCases := []struct {
			name     string
			packet   []byte
			wantText string
		}{
			{
				name:     "invalid-crlf",
				packet:   []byte{0x01, 1, 1, 1, 1, 0x00, 0x35, 0x00, 0x02, 'X', 'Y', 'O', 'K'},
				wantText: "invalid UDP packet CRLF",
			},
			{
				name:     "unsupported-atyp",
				packet:   []byte{0x09, 0x00, 0x00},
				wantText: "unsupported UDP ATYP",
			},
		}

		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				go func() {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					defer c.Close()
					_, _, _, err = readTrojanRequestHeader(c)
					if err != nil {
						return
					}
					_, _ = c.Write(tc.packet)
				}()

				ep := protocols.Endpoint{
					Protocol: "trojan",
					Host:     "127.0.0.1",
					Port:     ln.Addr().(*net.TCPAddr).Port,
					Secret:   password,
					SNI:      "trojan.local",
					Security: "tls",
					Insecure: true,
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				pc, err := trojan.DialPacket(ctx, ep, "1.1.1.1:53")
				if err != nil {
					t.Fatalf("DialPacket: %v", err)
				}
				defer pc.Close()

				buf := make([]byte, 64)
				if _, _, err := pc.ReadFrom(buf); err == nil || !strings.Contains(err.Error(), tc.wantText) {
					t.Fatalf("expected %q, got %v", tc.wantText, err)
				}
			})
		}
	})
}

func TestNilContextValidationAndCancellation(t *testing.T) {
	cert := generateSelfSignedCert(t, "trojan.local")
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer tlsLn.Close()

	const secret = "nil-ctx-secret"
	ep := protocols.Endpoint{
		Protocol: "trojan",
		Host:     "127.0.0.1",
		Port:     tlsLn.Addr().(*net.TCPAddr).Port,
		Secret:   secret,
		SNI:      "trojan.local",
		Security: "tls",
		Insecure: true,
	}

	// 1) Dial(nil, ...) and DialPacket(nil, ...) work without panicking.
	doneTCP := make(chan struct{})
	go func() {
		defer close(doneTCP)
		c, err := tlsLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _, _ = readTrojanRequestHeader(c)
		_, _ = io.Copy(c, c)
	}()

	conn, err := trojan.Dial(nil, ep, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("Dial(nil) failed: %v", err)
	}
	if _, err := conn.Write([]byte("hi")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var b [2]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = conn.Close()
	<-doneTCP

	doneUDP := make(chan struct{})
	go func() {
		defer close(doneUDP)
		c, err := tlsLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _, _ = readTrojanRequestHeader(c)
		var sink [16]byte
		_, _ = c.Read(sink[:])
	}()

	pc, err := trojan.DialPacket(nil, ep, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacket(nil) failed: %v", err)
	}
	_ = pc.Close()
	<-doneUDP

	// 2) Pre-cancelled context aborts before dialing.
	cancelledCtx, cancelPre := context.WithCancel(context.Background())
	cancelPre()
	var opened, closed atomic.Int64
	if _, err := trojan.DialWithDialer(cancelledCtx, ep, "1.1.1.1:443", newTrackedDialer(&opened, &closed)); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if opened.Load() != 0 {
		t.Fatalf("dialer invoked on cancelled context: opened=%d", opened.Load())
	}

	// 3) Mid-handshake cancellation on stalled raw TCP listener aborts TLS handshake and closes socket.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer rawLn.Close()

	stalledAccepted := make(chan struct{})
	stalledDone := make(chan struct{})
	go func() {
		defer close(stalledDone)
		c, err := rawLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		close(stalledAccepted)
		var sink [128]byte
		for {
			if _, err := c.Read(sink[:]); err != nil {
				return
			}
		}
	}()

	stalledEp := ep
	stalledEp.Port = rawLn.Addr().(*net.TCPAddr).Port
	ctxCancel, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := trojan.DialWithDialer(ctxCancel, stalledEp, "1.1.1.1:443", newTrackedDialer(&opened, &closed))
		errCh <- err
	}()

	<-stalledAccepted
	time.Sleep(25 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on stalled TLS handshake, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("trojan.DialWithDialer hung after context cancellation")
	}
	<-stalledDone
	if opened.Load() != 1 || closed.Load() != 1 {
		t.Fatalf("socket leak after cancel: opened=%d closed=%d", opened.Load(), closed.Load())
	}

	// 4) Validation errors.
	badEndpoints := []protocols.Endpoint{
		{Host: "", Port: 443, Secret: "pw"},
		{Host: "127.0.0.1", Port: 0, Secret: "pw"},
		{Host: "127.0.0.1", Port: 70000, Secret: "pw"},
		{Host: "127.0.0.1", Port: 443, Secret: "pw", Security: "reality"},
		{Host: "127.0.0.1", Port: 443, Secret: "pw", Transport: "grpc"},
	}
	for _, bep := range badEndpoints {
		if _, err := trojan.Dial(context.Background(), bep, "1.1.1.1:443"); err == nil {
			t.Fatalf("expected validation error for endpoint %+v", bep)
		}
	}
}

func TestTrojanConcurrentStress(t *testing.T) {
	cert := generateSelfSignedCert(t, "trojan.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	const secret = "trojan-stress-secret"
	wantHash := trojan.HashPassword(secret)

	var srvWG sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(conn net.Conn) {
				defer srvWG.Done()
				defer conn.Close()
				pwHash, cmd, _, err := readTrojanRequestHeader(conn)
				if err != nil || pwHash != wantHash || cmd != trojan.CmdTCP {
					return
				}
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ep := protocols.Endpoint{
		Protocol: "trojan",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		Secret:   secret,
		SNI:      "trojan.local",
		Security: "tls",
		Insecure: true,
	}

	const clients = 16
	var wg sync.WaitGroup
	wg.Add(clients)
	for i := 0; i < clients; i++ {
		go func(id int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := trojan.Dial(ctx, ep, "echo.local:443")
			if err != nil {
				t.Errorf("client %d Dial: %v", id, err)
				return
			}
			defer c.Close()

			msg := []byte("trojan-stress-payload")
			if _, err := c.Write(msg); err != nil {
				t.Errorf("client %d Write: %v", id, err)
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Errorf("client %d ReadFull: %v", id, err)
				return
			}
			if !bytes.Equal(got, msg) {
				t.Errorf("client %d echo mismatch", id)
			}
		}(i)
	}
	wg.Wait()
	_ = ln.Close()
	srvWG.Wait()
}
