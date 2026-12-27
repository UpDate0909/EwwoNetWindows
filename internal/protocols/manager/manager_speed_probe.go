package manager

import (
	"bytes"
	"context"
	"errors"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// BenchmarkNodeSpeed performs a real timed HTTP download through node and returns
// measured throughput in Mbps, or 0 if unreachable/failed (never random/mocked values).
// When using the default Cloudflare benchmark URL, falls back automatically to non-Cloudflare
// CDN targets if the egress proxy cannot reach speed.cloudflare.com (orange-to-orange / blocks).
func (m *ProtocolManager) BenchmarkNodeSpeed(ctx context.Context, node harvester.ProxyNode) float64 {
	if strings.TrimSpace(node.Host) == "" || node.Port <= 0 || node.Port > 65535 {
		return 0
	}

	m.mu.RLock()
	benchURL := m.benchmarkURL
	m.mu.RUnlock()
	if benchURL == "" {
		return 0
	}

	benchCtx, cancel := withAttemptTimeout(ctx, defaultBenchmarkTimeout)
	defer cancel()

	targets := []string{benchURL}
	if benchURL == defaultBenchmarkURL {
		targets = append(targets, defaultFallbackBenchmarkURLs...)
	}

	for idx, rawURL := range targets {
		if benchCtx.Err() != nil {
			break
		}
		perTargetTimeout := 7500 * time.Millisecond
		if idx == 0 && len(targets) > 1 {
			perTargetTimeout = 7500 * time.Millisecond
		} else if len(targets) == 1 {
			perTargetTimeout = defaultBenchmarkTimeout
		}
		attCtx, attCancel := withAttemptTimeout(benchCtx, perTargetTimeout)
		mbps := m.benchmarkNodeSingleURL(attCtx, node, rawURL)
		attCancel()
		if mbps > 0 {
			m.updateNodeSpeed(nodeID(normalizeNode(node)), mbps)
			return mbps
		}
	}
	return 0
}

func (m *ProtocolManager) benchmarkNodeSingleURL(ctx context.Context, node harvester.ProxyNode, benchURL string) float64 {
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
			return m.DialNode(dCtx, node, addr)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   defaultBenchmarkTimeout,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, benchURL, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "EwwoNet/"+config.Version)
	if strings.Contains(benchURL, "dl.google.com/") {
		req.Header.Set("Range", "bytes=0-2097151")
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0
	}

	start := time.Now()
	readLimit := int64(maxBenchmarkReadBytes)
	if strings.Contains(benchURL, "dl.google.com/") {
		readLimit = 2 * 1024 * 1024
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, readLimit))
	elapsed := time.Since(start)
	// Accept measurable partial HTTP 2xx downloads (>= 64 KB) even if deadline/stream-close interrupts before EOF.
	if n <= 0 || (err != nil && !errors.Is(err, io.EOF) && n < 65536) {
		return 0
	}
	secs := elapsed.Seconds()
	if secs <= 0 {
		secs = 0.001
	}
	mbps := (float64(n) * 8.0) / secs / 1_000_000.0
	if mbps <= 0 {
		return 0
	}
	return mbps
}

func isLoopbackHTTPURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func shouldSkipDefaultExternalUpload(dlURL, upURL string) bool {
	return strings.TrimSpace(upURL) == "https://speed.cloudflare.com/__up" && isLoopbackHTTPURL(dlURL)
}

type countingUploadReader struct {
	r         io.Reader
	startOnce sync.Once
	startedAt time.Time
	bytesRead atomic.Int64
}

func (c *countingUploadReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.startOnce.Do(func() {
			c.startedAt = time.Now()
		})
		c.bytesRead.Add(int64(n))
	}
	return n, err
}

// BenchmarkNodeUploadSpeed performs a real timed 1MB HTTP POST upload through node
// on a keep-alive HTTP/1.1 connection after 4KB tunnel warmup and RTT calibration
// using a deterministic non-random payload (<= 9s timeout, HTTP 2xx required),
// returning pure wire upload throughput in Mbps, or 0 if unreachable/failed.
func (m *ProtocolManager) BenchmarkNodeUploadSpeed(ctx context.Context, node harvester.ProxyNode) float64 {
	if m == nil || strings.TrimSpace(node.Host) == "" || node.Port <= 0 || node.Port > 65535 {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.RLock()
	upURL := m.uploadBenchmarkURL
	m.mu.RUnlock()
	if strings.TrimSpace(upURL) == "" {
		return 0
	}

	benchCtx, cancel := withAttemptTimeout(ctx, defaultUploadBenchmarkTimeout)
	defer cancel()

	targets := []string{upURL}
	if upURL == defaultUploadBenchmarkURL {
		targets = append(targets, defaultFallbackUploadURLs...)
	}

	for idx, rawURL := range targets {
		if benchCtx.Err() != nil {
			break
		}
		perTargetTimeout := defaultUploadBenchmarkTimeout
		if len(targets) > 1 {
			if idx == 0 {
				perTargetTimeout = 5 * time.Second
			} else {
				perTargetTimeout = 4 * time.Second
			}
		}
		attCtx, attCancel := withAttemptTimeout(benchCtx, perTargetTimeout)
		mbps := m.benchmarkNodeSingleUploadURL(attCtx, node, rawURL)
		attCancel()
		if mbps > 0 {
			m.updateNodeBidirectionalSpeed(nodeID(normalizeNode(node)), 0, mbps)
			return mbps
		}
	}
	return 0
}

func sendUploadBenchmarkPost(ctx context.Context, client *http.Client, upURL string, payload []byte) (elapsed time.Duration, sentBytes int64, ok bool) {
	bodyReader := &countingUploadReader{
		r: bytes.NewReader(payload),
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upURL, bodyReader)
	if err != nil {
		return 0, 0, false
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "EwwoNet/"+config.Version)

	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, 0, false
	}
	uploaded := bodyReader.bytesRead.Load()
	if uploaded < int64(len(payload)) || bodyReader.startedAt.IsZero() {
		return 0, 0, false
	}
	return time.Since(bodyReader.startedAt), uploaded, true
}

func (m *ProtocolManager) benchmarkNodeSingleUploadURL(ctx context.Context, node harvester.ProxyNode, upURL string) float64 {
	tr := &http.Transport{
		DisableKeepAlives:   false,
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		ForceAttemptHTTP2:   false,
		DialContext: func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
			return m.DialNode(dCtx, node, addr)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   defaultUploadBenchmarkTimeout,
	}

	// Step 1: 4KB connection warmup establishes TCP + proxy tunnel + TLS + initial CWND.
	if _, _, ok := sendUploadBenchmarkPost(ctx, client, upURL, deterministicWarmupPayload); !ok {
		return 0
	}
	// Step 2: 4KB keep-alive calibration measures pure warm POST RTT on the established tunnel.
	warmRTT, _, ok := sendUploadBenchmarkPost(ctx, client, upURL, deterministicWarmupPayload)
	if !ok {
		return 0
	}
	// Step 3: 1MB timed deterministic upload; subtract bounded warm RTT so high-latency Tier 0 links (<=500ms) aren't distorted to ~8 Mbps.
	largeElapsed, uploaded, ok := sendUploadBenchmarkPost(ctx, client, upURL, deterministicUploadPayload)
	if !ok {
		return 0
	}
	wireElapsed := largeElapsed
	if warmRTT > 0 && warmRTT < largeElapsed {
		subRTT := warmRTT
		if subRTT > 500*time.Millisecond {
			subRTT = 500 * time.Millisecond
		}
		adj := largeElapsed - subRTT
		minFloor := time.Duration(float64(largeElapsed) * 0.40)
		if adj < minFloor {
			adj = minFloor
		}
		wireElapsed = adj
	}
	secs := wireElapsed.Seconds()
	if secs <= 0 {
		secs = 0.001
	}
	mbps := (float64(uploaded) * 8.0) / secs / 1_000_000.0
	if mbps <= 0 {
		return 0
	}
	return mbps
}

// BenchmarkNodeBidirectional measures real download throughput and, when download >= 1.5 Mbps,
// also measures upload throughput via BenchmarkNodeUploadSpeed. If the upload endpoint is unreachable,
// upMbps returns 0 cleanly without failing or clearing downMbps.
func (m *ProtocolManager) BenchmarkNodeBidirectional(ctx context.Context, node harvester.ProxyNode) (downMbps, upMbps float64) {
	if m == nil || strings.TrimSpace(node.Host) == "" || node.Port <= 0 || node.Port > 65535 {
		return 0, 0
	}
	if ctx == nil {
		ctx = context.Background()
	}

	downMbps = m.BenchmarkNodeSpeed(ctx, node)
	if downMbps < config.EmergencyMinSpeedMbps || ctx.Err() != nil {
		return downMbps, 0
	}

	m.mu.RLock()
	dlURL := m.benchmarkURL
	upURL := m.uploadBenchmarkURL
	m.mu.RUnlock()
	if shouldSkipDefaultExternalUpload(dlURL, upURL) {
		return downMbps, 0
	}

	upMbps = m.BenchmarkNodeUploadSpeed(ctx, node)
	return downMbps, upMbps
}
