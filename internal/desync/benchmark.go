package desync

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type benchRootCAsKey struct{}

// WithBenchmarkRootCAs attaches a custom RootCAs pool to ctx (intended for TLS test servers).
func WithBenchmarkRootCAs(ctx context.Context, roots *x509.CertPool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, benchRootCAsKey{}, roots)
}

type firstWriteDesyncConn struct {
	net.Conn
	mu            sync.Mutex
	firstDone     bool
	strat         Strategy
	isolatedProbe bool
	cleanupFn     func()
}

func (c *firstWriteDesyncConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	first := !c.firstDone
	if first {
		c.firstDone = true
	}
	c.mu.Unlock()
	if first && IsTLSClientHello(p) {
		if c.isolatedProbe {
			cleanup, err := ApplyStrategyIsolated(c.Conn, p, c.strat)
			c.mu.Lock()
			c.cleanupFn = cleanup
			c.mu.Unlock()
			if err != nil {
				return 0, err
			}
			return len(p), nil
		}
		if err := ApplyStrategy(c.Conn, p, c.strat); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *firstWriteDesyncConn) Close() error {
	err := c.Conn.Close()
	c.mu.Lock()
	fn := c.cleanupFn
	c.cleanupFn = nil
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
	return err
}

// DialFunc dials network/addr using a physical-interface-bound dialer.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// BenchmarkStrategy probes a real TCP+TLS ServerHello handshake against targetHost:targetPort
// using strat, returning measured handshake latency in milliseconds.
func BenchmarkStrategy(ctx context.Context, targetHost string, targetPort int, strat Strategy) (int64, error) {
	return BenchmarkStrategyWithSNI(ctx, targetHost, targetPort, targetHost, strat)
}

// BenchmarkStrategyWithSNI probes a real TCP+TLS handshake with an explicit SNI hostname.
func BenchmarkStrategyWithSNI(ctx context.Context, targetHost string, targetPort int, sni string, strat Strategy) (int64, error) {
	return BenchmarkStrategyWithSNIDialer(ctx, targetHost, targetPort, sni, strat, nil)
}

// BenchmarkStrategyWithSNIDialer probes a real TCP+TLS handshake using dial (or net.Dialer when nil).
func BenchmarkStrategyWithSNIDialer(ctx context.Context, targetHost string, targetPort int, sni string, strat Strategy, dial DialFunc) (int64, error) {
	return benchmarkClientHelloWithSNIDialer(ctx, targetHost, targetPort, sni, strat, dial, GenerateFakeClientHello)
}

// BenchmarkStrategyTLS12WithSNIDialer probes a compact TLS 1.2 ClientHello (Windows Schannel / curl.exe profile)
// so strategies that only slip TLS 1.3 ClientHellos past DPI are caught and excluded.
func BenchmarkStrategyTLS12WithSNIDialer(ctx context.Context, targetHost string, targetPort int, sni string, strat Strategy, dial DialFunc) (int64, error) {
	return benchmarkClientHelloWithSNIDialer(ctx, targetHost, targetPort, sni, strat, dial, GenerateTLS12ClientHello)
}

func benchmarkClientHelloWithSNIDialer(ctx context.Context, targetHost string, targetPort int, sni string, strat Strategy, dial DialFunc, buildHello func(string) []byte) (int64, error) {
	if targetHost == "" || targetPort <= 0 || targetPort > 65535 {
		return 0, fmt.Errorf("invalid benchmark target %s:%d", targetHost, targetPort)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}

	addr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))

	start := time.Now()
	var (
		conn net.Conn
		err  error
	)
	if dial != nil {
		conn, err = dial(ctx, "tcp", addr)
	} else {
		dialer := &net.Dialer{Timeout: 4 * time.Second}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return 0, fmt.Errorf("dial %s: %w", addr, err)
	}
	var probeCleanup func()
	defer func() {
		_ = conn.Close()
		if probeCleanup != nil {
			probeCleanup()
		}
	}()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	}

	if sni == "" {
		sni = targetHost
	}
	hello := buildHello(sni)
	var appErr error
	probeCleanup, appErr = ApplyStrategyIsolated(conn, hello, strat)
	if appErr != nil {
		return 0, fmt.Errorf("apply desync strategy %s: %w", strat.Name, appErr)
	}

	// Read at least the TLS record header (5B) + handshake header (1B) to verify ServerHello.
	hdr := make([]byte, 6)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return 0, fmt.Errorf("read TLS ServerHello header: %w", err)
	}
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		return 0, fmt.Errorf("unexpected TLS record response: 0x%02x 0x%02x", hdr[0], hdr[1])
	}
	if hdr[5] != 0x02 {
		return 0, errors.New("server did not respond with TLS ServerHello")
	}

	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

// BenchmarkVideoHTTPSWithDialer performs a full TLS handshake (applying strat via firstWriteDesyncConn)
// followed by an encrypted HTTP GET /generate_204 request against targetHost:targetPort,
// requiring both TLS completion and an HTTP status < 500 so TSPU-throttled/corrupted strategies fail cleanly.
func BenchmarkVideoHTTPSWithDialer(ctx context.Context, targetHost string, targetPort int, sni string, strat Strategy, dial DialFunc) (int64, error) {
	if targetHost == "" || targetPort <= 0 || targetPort > 65535 {
		return 0, fmt.Errorf("invalid HTTPS benchmark target %s:%d", targetHost, targetPort)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}

	addr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	if strings.TrimSpace(sni) == "" {
		sni = targetHost
	}

	start := time.Now()
	var (
		conn net.Conn
		err  error
	)
	if dial != nil {
		conn, err = dial(ctx, "tcp", addr)
	} else {
		dialer := &net.Dialer{Timeout: 4 * time.Second}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return 0, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer conn.Close()

	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	}

	rootCAs, _ := ctx.Value(benchRootCAsKey{}).(*x509.CertPool)
	wrapped := &firstWriteDesyncConn{
		Conn:          conn,
		strat:         strat,
		isolatedProbe: true,
	}
	defer wrapped.Close()
	tlsConn := tls.Client(wrapped, &tls.Config{
		ServerName: sni,
		RootCAs:    rootCAs,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return 0, fmt.Errorf("tls handshake %s (%s): %w", sni, strat.Name, err)
	}
	defer tlsConn.Close()

	reqStr := fmt.Sprintf(
		"GET /generate_204 HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n",
		sni,
	)
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		return 0, fmt.Errorf("write HTTPS probe request %s: %w", sni, err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return 0, fmt.Errorf("read HTTPS probe response %s: %w", sni, err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return 0, fmt.Errorf("unexpected HTTPS probe status %d from %s", resp.StatusCode, sni)
	}

	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

// SelectBestStrategy benchmarks candidate strategies sequentially against targetHost:targetPort
// and returns the fastest working strategy and its measured latency.
func SelectBestStrategy(ctx context.Context, targetHost string, targetPort int, candidates []Strategy) (Strategy, int64, error) {
	return SelectBestStrategyWithDialer(ctx, targetHost, targetPort, candidates, nil)
}

// SelectBestStrategyWithDialer benchmarks candidate strategies sequentially against targetHost:targetPort
// using dial (such as tun.DialPhysical so traffic never loops through TUN) and returns the fastest working strategy.
func SelectBestStrategyWithDialer(ctx context.Context, targetHost string, targetPort int, candidates []Strategy, dial DialFunc) (Strategy, int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(candidates) == 0 {
		candidates = DefaultStrategies()
	}

	var best Strategy
	var bestLatency int64
	var lastErr error

	for _, s := range candidates {
		if ctx.Err() != nil {
			break
		}
		ms, err := BenchmarkStrategyWithSNIDialer(ctx, targetHost, targetPort, targetHost, s, dial)
		if err != nil {
			lastErr = err
			continue
		}
		if bestLatency == 0 || ms < bestLatency {
			best = s
			bestLatency = ms
		}
	}

	if bestLatency == 0 {
		if lastErr == nil {
			lastErr = errors.New("no desync strategy succeeded")
		}
		return Strategy{}, 0, lastErr
	}
	return best, bestLatency, nil
}
