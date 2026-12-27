package httpproxy_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/protocols"
	"ewwonet/internal/protocols/httpproxy"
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

func TestDialAndBasicAuthLoopbackEcho(t *testing.T) {
	cases := []struct {
		name         string
		ep           protocols.Endpoint
		target       string
		statusLine   string
		wantAuthHdr  string
	}{
		{
			name:       "no-auth-200",
			ep:         protocols.Endpoint{Protocol: "http"},
			target:     "example.com:443",
			statusLine: "HTTP/1.1 200 Connection Established\r\n\r\n",
		},
		{
			name:        "secret-auth-200",
			ep:          protocols.Endpoint{Protocol: "http", Secret: "alice:s3cr3t"},
			target:      "93.184.216.34:80",
			statusLine:  "HTTP/1.1 200 OK\r\n\r\n",
			wantAuthHdr: "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t")),
		},
		{
			name:        "user-pass-overrides-secret-201",
			ep:          protocols.Endpoint{Protocol: "http", Secret: "ignored", Username: "u:1", Password: "p:2"},
			target:      "[2001:db8::1]:8443",
			statusLine:  "HTTP/1.1 201 Created\r\n\r\n",
			wantAuthHdr: "Basic " + base64.StdEncoding.EncodeToString([]byte("u:1:p:2")),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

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
				if req.Method != http.MethodConnect {
					srvErr <- errors.New("unexpected method: " + req.Method)
					_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
					return
				}
				if req.RequestURI != tc.target || req.Host != tc.target {
					srvErr <- errors.New("target mismatch: " + req.RequestURI + " / " + req.Host)
					_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
					return
				}
				if gotAuth := req.Header.Get("Proxy-Authorization"); gotAuth != tc.wantAuthHdr {
					srvErr <- errors.New("auth mismatch: got " + gotAuth + ", want " + tc.wantAuthHdr)
					_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}

				if _, err := io.WriteString(c, tc.statusLine); err != nil {
					srvErr <- err
					return
				}
				srvErr <- nil
				_, _ = io.Copy(c, c)
			}()

			var opened, closed atomic.Int64
			ep := tc.ep
			ep.Host = "127.0.0.1"
			ep.Port = ln.Addr().(*net.TCPAddr).Port

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := httpproxy.DialWithDialer(ctx, ep, tc.target, newTrackedDialer(&opened, &closed))
			if err != nil {
				t.Fatalf("DialWithDialer failed: %v", err)
			}

			if err := <-srvErr; err != nil {
				_ = conn.Close()
				t.Fatalf("server check failed: %v", err)
			}

			payload := []byte("echo-httpproxy-" + tc.name)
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
				t.Fatalf("echo = %q, want %q", got, payload)
			}

			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				if err := cw.CloseWrite(); err != nil {
					_ = conn.Close()
					t.Fatalf("CloseWrite: %v", err)
				}
			} else {
				_ = conn.Close()
				t.Fatal("expected conn to implement CloseWrite")
			}

			if err := conn.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if opened.Load() != 1 || closed.Load() != 1 {
				t.Fatalf("conn tracking mismatch: opened=%d closed=%d", opened.Load(), closed.Load())
			}
		})
	}
}

func TestDialHTTPSProxyTLS(t *testing.T) {
	cert := generateSelfSignedCert(t, "proxy.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.Copy(c, c)
	}()

	ep := protocols.Endpoint{
		Protocol: "https",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		SNI:      "proxy.local",
		Security: "tls",
		Insecure: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := httpproxy.Dial(ctx, ep, "api.example.org:443")
	if err != nil {
		t.Fatalf("Dial https proxy failed: %v", err)
	}
	defer conn.Close()

	msg := []byte("https-connect-tunnel-payload")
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

func TestBufferedConnTrailingBytesPartialReads(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	trailing := "TRAILING-HEADER-COALESCED-BYTES-0123456789"
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		// Write HTTP 200 headers + trailing tunnel bytes in a single write so bufio.Reader buffers trailing bytes.
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\nX-Proxy: ewwo\r\n\r\n"+trailing)
		_, _ = io.Copy(c, c)
	}()

	ep := protocols.Endpoint{
		Protocol: "http",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := httpproxy.Dial(ctx, ep, "target.local:443")
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	// Zero-length read must not panic or lose buffered data.
	if n, err := conn.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero-len Read = (%d, %v), want (0, nil)", n, err)
	}

	// Read trailing bytes in tiny partial chunks across multiple Read calls.
	var gotTrailing bytes.Buffer
	chunk := make([]byte, 5)
	for gotTrailing.Len() < len(trailing) {
		need := len(trailing) - gotTrailing.Len()
		if need > len(chunk) {
			need = len(chunk)
		}
		n, err := conn.Read(chunk[:need])
		if n > 0 {
			gotTrailing.Write(chunk[:n])
		}
		if err != nil {
			t.Fatalf("partial Read failed after %d bytes: %v", gotTrailing.Len(), err)
		}
	}
	if gotTrailing.String() != trailing {
		t.Fatalf("trailing = %q, want %q", gotTrailing.String(), trailing)
	}

	// Verify transition to unbuffered conn.Read works for subsequent writes/echoes.
	after := []byte("POST-BUFFER-ECHO-PAYLOAD")
	if _, err := conn.Write(after); err != nil {
		t.Fatalf("Write after buffer drain: %v", err)
	}
	gotAfter := make([]byte, len(after))
	if _, err := io.ReadFull(conn, gotAfter); err != nil {
		t.Fatalf("ReadFull after buffer drain: %v", err)
	}
	if !bytes.Equal(gotAfter, after) {
		t.Fatalf("after echo = %q, want %q", gotAfter, after)
	}
}

func TestErrorRejectionsNoConnectionLeak(t *testing.T) {
	statusTests := []struct {
		name     string
		response string
		wantText string
	}{
		{
			name:     "407-auth-required",
			response: "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ewwo\"\r\nContent-Length: 13\r\n\r\nauth required",
			wantText: "407",
		},
		{
			name:     "502-bad-gateway",
			response: "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\n\r\nbad gateway",
			wantText: "502",
		},
		{
			name:     "403-forbidden",
			response: "HTTP/1.1 403 Forbidden\r\n\r\n",
			wantText: "403",
		},
		{
			name:     "malformed-http-response",
			response: "NOT_AN_HTTP_RESPONSE\r\n\r\n",
			wantText: "read CONNECT response",
		},
		{
			name:     "immediate-eof",
			response: "",
			wantText: "read CONNECT response",
		},
	}

	for _, tc := range statusTests {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				_, _ = http.ReadRequest(br)
				if tc.response != "" {
					_, _ = io.WriteString(c, tc.response)
				}
			}()

			var opened, closed atomic.Int64
			ep := protocols.Endpoint{
				Protocol: "http",
				Host:     "127.0.0.1",
				Port:     ln.Addr().(*net.TCPAddr).Port,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := httpproxy.DialWithDialer(ctx, ep, "example.com:443", newTrackedDialer(&opened, &closed))
			if err == nil {
				_ = conn.Close()
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("error %q missing %q", err.Error(), tc.wantText)
			}
			<-srvDone
			if opened.Load() != 1 || closed.Load() != 1 {
				t.Fatalf("socket leak on %s: opened=%d closed=%d", tc.name, opened.Load(), closed.Load())
			}
		})
	}

	// Validation rejections before dialing.
	invalidCases := []struct {
		name   string
		ep     protocols.Endpoint
		target string
	}{
		{name: "empty-host", ep: protocols.Endpoint{Port: 8080}, target: "example.com:443"},
		{name: "port-zero", ep: protocols.Endpoint{Host: "127.0.0.1", Port: 0}, target: "example.com:443"},
		{name: "port-overflow", ep: protocols.Endpoint{Host: "127.0.0.1", Port: 65536}, target: "example.com:443"},
		{name: "crlf-target", ep: protocols.Endpoint{Host: "127.0.0.1", Port: 8080}, target: "evil.com:443\r\nX-Test: 1"},
		{name: "space-target", ep: protocols.Endpoint{Host: "127.0.0.1", Port: 8080}, target: "evil.com HTTP/1.1:443"},
		{name: "empty-target-host", ep: protocols.Endpoint{Host: "127.0.0.1", Port: 8080}, target: ":443"},
		{name: "invalid-target-port", ep: protocols.Endpoint{Host: "127.0.0.1", Port: 8080}, target: "example.com:0"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			var opened, closed atomic.Int64
			if _, err := httpproxy.DialWithDialer(context.Background(), tc.ep, tc.target, newTrackedDialer(&opened, &closed)); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
			if opened.Load() != 0 {
				t.Fatalf("dialer should not be invoked for invalid input %s", tc.name)
			}
		})
	}
}

func TestDialPacketUnsupported(t *testing.T) {
	ep := protocols.Endpoint{Protocol: "http", Host: "127.0.0.1", Port: 8080}
	pc, err := httpproxy.DialPacket(context.Background(), ep, "1.1.1.1:53")
	if !errors.Is(err, protocols.ErrUDPNotSupported) || pc != nil {
		t.Fatalf("DialPacket = (%v, %v), want (nil, ErrUDPNotSupported)", pc, err)
	}
	// Nil context must not panic.
	pc, err = httpproxy.DialPacket(nil, ep, "1.1.1.1:53")
	if !errors.Is(err, protocols.ErrUDPNotSupported) || pc != nil {
		t.Fatalf("DialPacket(nil) = (%v, %v), want (nil, ErrUDPNotSupported)", pc, err)
	}
}

func TestNilContextAndCancellation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	ep := protocols.Endpoint{Protocol: "http", Host: "127.0.0.1", Port: port}

	// 1) nil context succeeds without panicking via Dial and DialWithDialer.
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		_, _ = http.ReadRequest(br)
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.Copy(c, c)
	}()

	conn, err := httpproxy.Dial(nil, ep, "example.com:443")
	if err != nil {
		t.Fatalf("Dial(nil) failed: %v", err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = conn.Close()
	<-done1

	// 2) Pre-cancelled context aborts before dialing.
	cancelledCtx, cancelPre := context.WithCancel(context.Background())
	cancelPre()
	var opened, closed atomic.Int64
	if _, err := httpproxy.DialWithDialer(cancelledCtx, ep, "example.com:443", newTrackedDialer(&opened, &closed)); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-cancelled ctx, got %v", err)
	}
	if opened.Load() != 0 {
		t.Fatalf("dialer invoked on pre-cancelled context: opened=%d", opened.Load())
	}

	// 3) Context cancelled while proxy stalls before sending CONNECT response.
	stalledAccepted := make(chan struct{})
	stalledDone := make(chan struct{})
	go func() {
		defer close(stalledDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		close(stalledAccepted)
		// Hold connection open without responding until client closes it.
		var sink [256]byte
		for {
			if _, err := c.Read(sink[:]); err != nil {
				return
			}
		}
	}()

	ctxCancel, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := httpproxy.DialWithDialer(ctxCancel, ep, "stalled.example:443", newTrackedDialer(&opened, &closed))
		errCh <- err
	}()

	<-stalledAccepted
	time.Sleep(25 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on stalled proxy abort, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DialWithDialer hung after context cancellation on stalled proxy")
	}
	<-stalledDone
	if opened.Load() != 1 || closed.Load() != 1 {
		t.Fatalf("socket leak after cancel: opened=%d closed=%d", opened.Load(), closed.Load())
	}
}

func TestHTTPProxyConcurrentStress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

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
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ep := protocols.Endpoint{
		Protocol: "http",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		Secret:   "stress:pw",
	}

	const clients = 20
	var wg sync.WaitGroup
	wg.Add(clients)
	for i := 0; i < clients; i++ {
		go func(id int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := httpproxy.Dial(ctx, ep, "echo.local:443")
			if err != nil {
				t.Errorf("client %d Dial: %v", id, err)
				return
			}
			defer conn.Close()

			msg := []byte("stress-payload-1234567890")
			if _, err := conn.Write(msg); err != nil {
				t.Errorf("client %d Write: %v", id, err)
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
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
