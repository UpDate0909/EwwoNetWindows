// Package tgws implements an Ewwo MTProto-over-WSS (tg-ws-proxy) relay
// over pure-Go RFC 6455 WebSocket connections with uTLS fingerprinting.
package tgws

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"ewwonet/internal/protocols"
)

const (
	// TagAbridged identifies Telegram MTProto abridged transport inside obfuscated2.
	TagAbridged uint32 = 0xefefefef
	// TagIntermediate identifies Telegram MTProto intermediate transport inside obfuscated2.
	TagIntermediate uint32 = 0xeeeeeeee
	// TagPaddedIntermediate identifies Telegram MTProto padded-intermediate transport inside obfuscated2.
	TagPaddedIntermediate uint32 = 0xdddddddd

	wsGUID           = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	defaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	maxWSFrameBytes  = 64 << 20
	defaultProbeWait = 10 * time.Second
	closeFrameWait   = 100 * time.Millisecond
)

// DialFunc dials a physical underlying network connection with context.
type DialFunc = protocols.DialFunc

// Status reports live telemetry for a Relay instance.
type Status struct {
	Ready       bool
	ActiveConns int64
	LastPingMs  int
	BytesUp     int64
	BytesDown   int64
	LastError   string
}

// Relay routes Telegram MTProto TCP streams over HTTPS/WSS WebSocket tunnels.
type Relay struct {
	dial        DialFunc
	activeConns atomic.Int64
	bytesUp     atomic.Int64
	bytesDown   atomic.Int64

	mu         sync.RWMutex
	rootCAs    *x509.CertPool
	endpoints  map[int][]string
	probeURL   string
	resolveFn  func(ctx context.Context, host string) ([]net.IP, error)
	ready      bool
	lastPingMs int
	lastError  string
}

var defaultWSDCEdgeIPs = map[string][]string{
	"kws2.web.telegram.org":   {"149.154.167.220"},
	"kws2-1.web.telegram.org": {"149.154.167.220"},
	"kws4.web.telegram.org":   {"149.154.167.220"},
	"kws4-1.web.telegram.org": {"149.154.167.220"},
}

// SetDNSResolver configures an optional anti-poisoning DNS resolver (such as DoH)
// used for Telegram WebSocket hostnames when direct edge IPs are unavailable.
func (r *Relay) SetDNSResolver(fn func(ctx context.Context, host string) ([]net.IP, error)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.resolveFn = fn
	r.mu.Unlock()
}

// NewRelay constructs a Relay that opens underlying TCP connections via dial.
// If dial is nil, protocols.DefaultDialer is used.
func NewRelay(dial DialFunc) *Relay {
	if dial == nil {
		dial = protocols.DefaultDialer
	}
	return &Relay{
		dial: dial,
	}
}

// SetRootCAsForTest configures an optional custom root CA pool for local TLS test servers.
// When nil (default), Relay performs uTLS handshakes with HelloChrome_Auto.
func (r *Relay) SetRootCAsForTest(pool *x509.CertPool) {
	r.mu.Lock()
	r.rootCAs = pool
	r.mu.Unlock()
}

// SetEndpointsForTest overrides per-DC WSS endpoint URLs for offline testing.
func (r *Relay) SetEndpointsForTest(endpoints map[int][]string) {
	var cloned map[int][]string
	if endpoints != nil {
		cloned = make(map[int][]string, len(endpoints))
		for dc, urls := range endpoints {
			if len(urls) > 0 {
				cp := make([]string, len(urls))
				copy(cp, urls)
				cloned[dc] = cp
			}
		}
	}
	r.mu.Lock()
	r.endpoints = cloned
	r.mu.Unlock()
}

// SetEndpointMapForTest is an alias for SetEndpointsForTest.
func (r *Relay) SetEndpointMapForTest(endpoints map[int][]string) {
	r.SetEndpointsForTest(endpoints)
}

// SetCustomProbeURLForTest overrides the WSS endpoint URL targeted by Probe.
func (r *Relay) SetCustomProbeURLForTest(rawURL string) {
	r.mu.Lock()
	r.probeURL = strings.TrimSpace(rawURL)
	r.mu.Unlock()
}

// Status returns a snapshot of the relay's readiness, connection count, latency, and byte counters.
func (r *Relay) Status() Status {
	r.mu.RLock()
	ready := r.ready
	lastPingMs := r.lastPingMs
	lastError := r.lastError
	r.mu.RUnlock()

	return Status{
		Ready:       ready,
		ActiveConns: r.activeConns.Load(),
		LastPingMs:  lastPingMs,
		BytesUp:     r.bytesUp.Load(),
		BytesDown:   r.bytesDown.Load(),
		LastError:   lastError,
	}
}

func (r *Relay) setLastError(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	r.lastError = err.Error()
	r.mu.Unlock()
}

func (r *Relay) clearLastError() {
	r.mu.Lock()
	r.lastError = ""
	r.mu.Unlock()
}

// ExtractDCFromInitPacket inspects a >=64-byte MTProto obfuscated2 handshake packet,
// derives its AES-256-CTR stream (key = pkt[8:40], iv = pkt[40:56]), validates the
// decrypted protocol tag at [56:60], and extracts the signed DC ID at [60:62].
func ExtractDCFromInitPacket(pkt []byte) (dc int, isMedia bool, rewritten []byte, ok bool) {
	if len(pkt) < 64 {
		return 0, false, nil, false
	}

	key := pkt[8:40]
	iv := pkt[40:56]
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, false, nil, false
	}

	var dec [64]byte
	cipher.NewCTR(block, iv).XORKeyStream(dec[:], pkt[:64])

	tagLE := binary.LittleEndian.Uint32(dec[56:60])
	tagBE := binary.BigEndian.Uint32(dec[56:60])
	if !isValidProtocolTag(tagLE) && !isValidProtocolTag(tagBE) {
		return 0, false, nil, false
	}

	dcSigned := int16(binary.LittleEndian.Uint16(dec[60:62]))
	if dcSigned == 0 {
		return 0, false, nil, false
	}

	absDC := int(dcSigned)
	if absDC < 0 {
		isMedia = true
		absDC = -absDC
	}
	if absDC < 1 || absDC > 5 {
		return 0, false, nil, false
	}

	return absDC, isMedia, pkt, true
}

func isValidProtocolTag(tag uint32) bool {
	return tag == TagAbridged || tag == TagIntermediate || tag == TagPaddedIntermediate
}

// BuildTestObfuscated2Init builds a 64-byte MTProto obfuscated2 handshake packet
// encoding dc and protocol tag for unit tests.
func BuildTestObfuscated2Init(dc int16, tag uint32) []byte {
	plain := make([]byte, 64)
	if _, err := io.ReadFull(rand.Reader, plain); err != nil {
		panic(fmt.Sprintf("tgws: crypto/rand failed: %v", err))
	}

	for hasForbiddenObfuscated2Prefix(plain[:8]) {
		if _, err := io.ReadFull(rand.Reader, plain[:8]); err != nil {
			panic(fmt.Sprintf("tgws: crypto/rand failed: %v", err))
		}
	}

	binary.LittleEndian.PutUint32(plain[56:60], tag)
	binary.LittleEndian.PutUint16(plain[60:62], uint16(dc))

	block, err := aes.NewCipher(plain[8:40])
	if err != nil {
		panic(fmt.Sprintf("tgws: aes.NewCipher failed: %v", err))
	}
	var enc [64]byte
	cipher.NewCTR(block, plain[40:56]).XORKeyStream(enc[:], plain)

	pkt := make([]byte, 64)
	copy(pkt[:56], plain[:56])
	copy(pkt[56:64], enc[56:64])
	return pkt
}

func hasForbiddenObfuscated2Prefix(prefix []byte) bool {
	if len(prefix) < 8 {
		return true
	}
	if prefix[0] == 0xef {
		return true
	}
	if prefix[4] == 0 && prefix[5] == 0 && prefix[6] == 0 && prefix[7] == 0 {
		return true
	}
	first4 := binary.LittleEndian.Uint32(prefix[:4])
	switch first4 {
	case 0x44414548, // HEAD
		0x54534f50, // POST
		0x20544547, // GET
		0x4954504f, // OPTI
		0x02010316, // TLS ClientHello
		TagIntermediate,
		TagPaddedIntermediate,
		0x00000000:
		return true
	}
	return false
}

// MapTelegramHostToDC maps Telegram web DC hostnames and IPv4/IPv6 DC ranges to DC 1..5.
// Returns 0 when hostOrIP does not match a known Telegram DC host or address.
func MapTelegramHostToDC(hostOrIP string) int {
	host := normalizeTargetHost(hostOrIP)
	if host == "" {
		return 0
	}

	if dc := mapTelegramHostnameToDC(host); dc != 0 {
		return dc
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return 0
	}
	if ip4 := ip.To4(); ip4 != nil {
		return mapTelegramIPv4ToDC(ip4)
	}
	if ip16 := ip.To16(); ip16 != nil {
		return mapTelegramIPv6ToDC(ip16)
	}
	return 0
}

func normalizeTargetHost(hostOrIP string) string {
	s := strings.TrimSpace(hostOrIP)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	s = strings.TrimSuffix(s, ".")
	return strings.ToLower(strings.TrimSpace(s))
}

func mapTelegramHostnameToDC(host string) int {
	firstLabel, _, _ := strings.Cut(host, ".")
	switch {
	case firstLabel == "pluto" || strings.HasPrefix(firstLabel, "pluto-") ||
		firstLabel == "kws1" || strings.HasPrefix(firstLabel, "kws1-"):
		return 1
	case firstLabel == "venus" || strings.HasPrefix(firstLabel, "venus-") ||
		firstLabel == "kws2" || strings.HasPrefix(firstLabel, "kws2-"):
		return 2
	case firstLabel == "aurora" || strings.HasPrefix(firstLabel, "aurora-") ||
		firstLabel == "kws3" || strings.HasPrefix(firstLabel, "kws3-"):
		return 3
	case firstLabel == "vesta" || strings.HasPrefix(firstLabel, "vesta-") ||
		firstLabel == "kws4" || strings.HasPrefix(firstLabel, "kws4-"):
		return 4
	case firstLabel == "flora" || strings.HasPrefix(firstLabel, "flora-") ||
		firstLabel == "kws5" || strings.HasPrefix(firstLabel, "kws5-"):
		return 5
	default:
		return 0
	}
}

func mapTelegramIPv4ToDC(ip4 net.IP) int {
	a, b, c, d := ip4[0], ip4[1], ip4[2], ip4[3]

	if a == 149 && b == 154 {
		switch {
		case c == 175 && d >= 50 && d <= 60:
			return 1
		case c == 175 && d >= 100 && d <= 110:
			return 3
		case c == 167 && d >= 40 && d <= 79:
			return 2
		case c == 167 && d >= 80 && d <= 99:
			return 4
		case c == 171:
			return 5
		case c >= 164 && c <= 167: // 149.154.164.0/22
			return 2
		case c >= 160 && c <= 175: // 149.154.160.0/20 fallback
			return 2
		}
	}

	if a == 91 && b == 108 {
		switch {
		case c >= 56 && c <= 59: // 91.108.56.0/22
			return 5
		case c >= 4 && c <= 7: // 91.108.4.0/22
			return 2
		case c >= 8 && c <= 11: // 91.108.8.0/22
			return 2
		case c >= 12 && c <= 15: // 91.108.12.0/22
			return 2
		case c >= 16 && c <= 19: // 91.108.16.0/22
			return 4
		case c >= 20 && c <= 23: // 91.108.20.0/22
			return 4
		}
	}

	if a == 91 && b == 105 && (c == 192 || c == 193) { // 91.105.192.0/23
		return 2
	}
	if a == 185 && b == 76 && c == 151 { // 185.76.151.0/24
		return 2
	}
	if a == 95 && b == 161 && c >= 64 && c <= 79 { // 95.161.64.0/20
		return 2
	}

	return 0
}

func mapTelegramIPv6ToDC(ip16 net.IP) int {
	// Telegram IPv6 DC prefixes: 2001:b28:f23d::/48, 2001:b28:f23f::/48, 2001:67c:4e8::/48
	isB28 := ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x0b && ip16[3] == 0x28 &&
		ip16[4] == 0xf2 && (ip16[5] == 0x3d || ip16[5] == 0x3f)
	is67C := ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x06 && ip16[3] == 0x7c &&
		ip16[4] == 0x04 && ip16[5] == 0xe8
	if !isB28 && !is67C {
		return 0
	}
	seg := binary.BigEndian.Uint16(ip16[6:8])
	if seg >= 0xf001 && seg <= 0xf005 {
		return int(seg - 0xf000)
	}
	return 2
}

// WSEndpointsForDC returns official Telegram WSS URLs for dc (1..5),
// prioritizing the media endpoint (-1) when isMedia is true.
func WSEndpointsForDC(dc int, isMedia bool) []string {
	if dc < 1 || dc > 5 {
		return nil
	}
	primary := fmt.Sprintf("wss://kws%d.web.telegram.org/apiws", dc)
	media := fmt.Sprintf("wss://kws%d-1.web.telegram.org/apiws", dc)
	if isMedia {
		return []string{media, primary}
	}
	return []string{primary, media}
}

func (r *Relay) endpointsForDC(dc int, isMedia bool) ([]string, error) {
	r.mu.RLock()
	custom := r.endpoints
	var out []string
	if custom != nil {
		if urls := custom[dc]; len(urls) > 0 {
			out = make([]string, len(urls))
			copy(out, urls)
		}
	}
	r.mu.RUnlock()

	if custom != nil {
		if len(out) == 0 {
			return nil, fmt.Errorf("tgws: no configured test endpoints for DC %d", dc)
		}
		return out, nil
	}

	urls := WSEndpointsForDC(dc, isMedia)
	if len(urls) == 0 {
		return nil, fmt.Errorf("tgws: invalid Telegram DC %d", dc)
	}
	return urls, nil
}

func (r *Relay) probeEndpoints() ([]string, error) {
	r.mu.RLock()
	probeURL := r.probeURL
	custom := r.endpoints
	r.mu.RUnlock()

	if probeURL != "" {
		return []string{probeURL}, nil
	}
	if custom != nil {
		if urls := custom[2]; len(urls) > 0 {
			out := make([]string, len(urls))
			copy(out, urls)
			return out, nil
		}
		dcs := make([]int, 0, len(custom))
		for dc, urls := range custom {
			if len(urls) > 0 {
				dcs = append(dcs, dc)
			}
		}
		sort.Ints(dcs)
		if len(dcs) > 0 {
			urls := custom[dcs[0]]
			out := make([]string, len(urls))
			copy(out, urls)
			return out, nil
		}
		return nil, errors.New("tgws: no probe endpoints configured")
	}

	return WSEndpointsForDC(2, false), nil
}

// Probe performs a real TLS/uTLS + RFC 6455 WebSocket handshake against DC2
// (or the configured test endpoint) and updates Ready, LastPingMs, and LastError.
func (r *Relay) Probe(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultProbeWait)
		defer cancel()
	}

	urls, err := r.probeEndpoints()
	if err != nil {
		r.mu.Lock()
		r.ready = false
		r.lastPingMs = 0
		r.lastError = err.Error()
		r.mu.Unlock()
		return 0, err
	}

	var lastErr error
	for _, rawURL := range urls {
		if ctxErr := ctx.Err(); ctxErr != nil {
			lastErr = ctxErr
			break
		}
		start := time.Now()
		wsConn, dialErr := r.dialWSS(ctx, rawURL, false)
		if dialErr == nil {
			ms := int(time.Since(start).Milliseconds())
			if ms < 1 {
				ms = 1
			}
			_ = wsConn.Close()

			r.mu.Lock()
			r.ready = true
			r.lastPingMs = ms
			r.lastError = ""
			r.mu.Unlock()
			return ms, nil
		}
		lastErr = dialErr
	}

	if lastErr == nil {
		lastErr = errors.New("tgws: probe failed with no endpoints")
	}
	r.mu.Lock()
	r.ready = false
	r.lastPingMs = 0
	r.lastError = lastErr.Error()
	r.mu.Unlock()
	return 0, lastErr
}

// Dial determines the Telegram DC from initialHello (or falls back to targetAddr),
// opens a WSS binary tunnel, writes initialHello if non-empty, and returns a net.Conn.
func (r *Relay) Dial(ctx context.Context, targetAddr string, initialHello []byte) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	dc, isMedia, payload, ok := ExtractDCFromInitPacket(initialHello)
	if !ok {
		dc = MapTelegramHostToDC(targetAddr)
		payload = initialHello
	}
	if dc < 1 || dc > 5 {
		err := fmt.Errorf("tgws: unable to identify Telegram DC for target %q", targetAddr)
		r.setLastError(err)
		return nil, err
	}

	urls, err := r.endpointsForDC(dc, isMedia)
	if err != nil {
		r.setLastError(err)
		return nil, err
	}

	var lastErr error
	for _, rawURL := range urls {
		if ctxErr := ctx.Err(); ctxErr != nil {
			lastErr = ctxErr
			break
		}
		wsConn, dialErr := r.dialWSS(ctx, rawURL, true)
		if dialErr != nil {
			lastErr = dialErr
			continue
		}

		if len(payload) > 0 {
			if _, wErr := wsConn.Write(payload); wErr != nil {
				_ = wsConn.Close()
				lastErr = fmt.Errorf("tgws: write initial hello: %w", wErr)
				continue
			}
		}
		r.clearLastError()
		return wsConn, nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("tgws: no WSS endpoints succeeded for DC %d", dc)
	}
	r.setLastError(lastErr)
	return nil, lastErr
}

// HandleRelayConn bridges clientConn bidirectionally over a Telegram WSS tunnel
// with guaranteed cleanup and zero goroutine leaks on close or cancellation.
func (r *Relay) HandleRelayConn(ctx context.Context, clientConn net.Conn, targetAddr string, initial []byte) error {
	if clientConn == nil {
		return errors.New("tgws: nil client connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	defer clientConn.Close()

	if len(initial) == 0 && MapTelegramHostToDC(targetAddr) == 0 {
		buf := make([]byte, 64)
		stopRead := context.AfterFunc(ctx, func() {
			_ = clientConn.SetReadDeadline(time.Now())
		})
		_, err := io.ReadFull(clientConn, buf)
		wasStopped := stopRead()
		_ = clientConn.SetReadDeadline(time.Time{})
		if !wasStopped && ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return fmt.Errorf("tgws: read initial packet: %w", err)
		}
		initial = buf
	}

	wsConn, err := r.Dial(ctx, targetAddr, initial)
	if err != nil {
		return err
	}
	defer wsConn.Close()

	var (
		shuttingDown atomic.Bool
		shutdownOnce sync.Once
		errOnce      sync.Once
		firstErr     error
		wg           sync.WaitGroup
	)
	recordErr := func(e error) {
		if e == nil || errors.Is(e, io.EOF) || shuttingDown.Load() {
			return
		}
		errOnce.Do(func() {
			firstErr = e
		})
	}
	shutdown := func() {
		shuttingDown.Store(true)
		shutdownOnce.Do(func() {
			_ = wsConn.Close()
			_ = clientConn.Close()
		})
	}

	doneCh := make(chan struct{})
	watcherDone := make(chan struct{})
	if ctx.Done() != nil {
		go func() {
			defer close(watcherDone)
			select {
			case <-ctx.Done():
				shutdown()
			case <-doneCh:
			}
		}()
	} else {
		close(watcherDone)
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, copyErr := io.CopyBuffer(wsConn, clientConn, buf)
		recordErr(copyErr)
		shutdown()
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, copyErr := io.CopyBuffer(clientConn, wsConn, buf)
		recordErr(copyErr)
		shutdown()
	}()

	wg.Wait()
	close(doneCh)
	<-watcherDone

	if firstErr != nil {
		return firstErr
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return nil
}

func (r *Relay) dialWSS(ctx context.Context, rawURL string, track bool) (*wsBinaryConn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("tgws: invalid WSS URL %q: %w", rawURL, err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "wss" && scheme != "https" {
		return nil, fmt.Errorf("tgws: unsupported URL scheme %q", u.Scheme)
	}

	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("tgws: missing hostname in URL %q", rawURL)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}

	hostHeader := formatHTTPHostHeader(host)
	if p := u.Port(); p != "" && p != "443" {
		hostHeader = net.JoinHostPort(hostHeader, p)
	}
	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/apiws"
	}

	dialTargets := r.dialCandidateAddrs(ctx, host, port)
	var lastDialErr error
	var wsConn *wsBinaryConn
	for _, dialAddr := range dialTargets {
		if ctx.Err() != nil {
			lastDialErr = ctx.Err()
			break
		}
		rawConn, dErr := r.dial(ctx, "tcp", dialAddr)
		if dErr != nil {
			lastDialErr = fmt.Errorf("tgws: dial %s: %w", dialAddr, dErr)
			continue
		}

		tlsConn, tErr := r.dialTLS(ctx, rawConn, host)
		if tErr != nil {
			_ = rawConn.Close()
			lastDialErr = fmt.Errorf("tgws: tls handshake %s (%s): %w", host, dialAddr, tErr)
			continue
		}

		var activePtr, upPtr, downPtr *atomic.Int64
		if track {
			activePtr = &r.activeConns
			upPtr = &r.bytesUp
			downPtr = &r.bytesDown
		}

		ws, uErr := upgradeWS(ctx, tlsConn, hostHeader, reqURI, activePtr, upPtr, downPtr)
		if uErr != nil {
			_ = tlsConn.Close()
			lastDialErr = uErr
			continue
		}
		wsConn = ws
		lastDialErr = nil
		break
	}
	if wsConn == nil {
		if lastDialErr == nil {
			lastDialErr = fmt.Errorf("tgws: dial %s:%s failed", host, port)
		}
		return nil, lastDialErr
	}
	return wsConn, nil
}

func (r *Relay) dialCandidateAddrs(ctx context.Context, host, port string) []string {
	lowerHost := strings.ToLower(strings.TrimSpace(host))
	r.mu.RLock()
	hasCustomRoot := r.rootCAs != nil
	resolveFn := r.resolveFn
	r.mu.RUnlock()

	fallback := net.JoinHostPort(host, port)
	if hasCustomRoot || net.ParseIP(strings.Trim(lowerHost, "[]")) != nil {
		return []string{fallback}
	}

	seen := make(map[string]struct{}, 6)
	out := make([]string, 0, 6)
	addAddr := func(ipOrHost string) {
		addr := net.JoinHostPort(ipOrHost, port)
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}

	for _, edgeIP := range defaultWSDCEdgeIPs[lowerHost] {
		addAddr(edgeIP)
	}
	if resolveFn != nil {
		resCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		ips, resErr := resolveFn(resCtx, host)
		cancel()
		if resErr == nil {
			for _, ip := range ips {
				if ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
					addAddr(ip.String())
				}
			}
		}
	}
	addAddr(host)
	return out
}

func (r *Relay) dialTLS(ctx context.Context, rawConn net.Conn, host string) (net.Conn, error) {
	r.mu.RLock()
	rootCAs := r.rootCAs
	r.mu.RUnlock()

	if rootCAs != nil {
		hsCtx := ctx
		if _, hasDeadline := hsCtx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			hsCtx, cancel = context.WithTimeout(hsCtx, 15*time.Second)
			defer cancel()
		}
		cfg := &tls.Config{
			ServerName: host,
			RootCAs:    rootCAs,
			NextProtos: []string{"http/1.1"},
			MinVersion: tls.VersionTLS12,
		}
		tlsConn := tls.Client(rawConn, cfg)
		if err := tlsConn.HandshakeContext(hsCtx); err != nil {
			return nil, err
		}
		return tlsConn, nil
	}

	return protocols.DialUTLS(ctx, rawConn, host, false, []string{"http/1.1"}, utls.HelloChrome_Auto)
}

func formatHTTPHostHeader(host string) string {
	h := strings.TrimSpace(host)
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil && ip.To4() == nil {
		return "[" + ip.String() + "]"
	}
	return h
}

func upgradeWS(
	ctx context.Context,
	conn net.Conn,
	hostHeader, reqURI string,
	activeConns, bytesUp, bytesDown *atomic.Int64,
) (*wsBinaryConn, error) {
	if conn == nil {
		return nil, errors.New("tgws: nil TLS connection")
	}
	if strings.ContainsAny(hostHeader, "\r\n") || strings.ContainsAny(reqURI, "\r\n") {
		return nil, errors.New("tgws: invalid CRLF in upgrade request")
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		_ = stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}()

	var nonce [16]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("tgws: generate Sec-WebSocket-Key: %w", err)
	}
	secKey := base64.StdEncoding.EncodeToString(nonce[:])

	var req strings.Builder
	req.WriteString("GET ")
	req.WriteString(reqURI)
	req.WriteString(" HTTP/1.1\r\n")
	req.WriteString("Host: ")
	req.WriteString(hostHeader)
	req.WriteString("\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("User-Agent: ")
	req.WriteString(defaultUserAgent)
	req.WriteString("\r\n")
	req.WriteString("Sec-WebSocket-Key: ")
	req.WriteString(secKey)
	req.WriteString("\r\n")
	req.WriteString("Sec-WebSocket-Protocol: binary\r\n")
	req.WriteString("Sec-WebSocket-Version: 13\r\n\r\n")

	if _, err := io.WriteString(conn, req.String()); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("tgws: write upgrade request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("tgws: read upgrade response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("tgws: unexpected WebSocket upgrade HTTP status %d", resp.StatusCode)
	}

	sum := sha1.Sum([]byte(secKey + wsGUID))
	expectedAccept := base64.StdEncoding.EncodeToString(sum[:])
	if got := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")); got != expectedAccept {
		return nil, fmt.Errorf("tgws: invalid Sec-WebSocket-Accept: got %q, want %q", got, expectedAccept)
	}
	if proto := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Protocol")); proto != "" && !strings.EqualFold(proto, "binary") {
		return nil, fmt.Errorf("tgws: unexpected Sec-WebSocket-Protocol %q", proto)
	}

	if activeConns != nil {
		activeConns.Add(1)
	}
	return &wsBinaryConn{
		conn:        conn,
		br:          br,
		activeConns: activeConns,
		bytesUp:     bytesUp,
		bytesDown:   bytesDown,
	}, nil
}

type wsBinaryConn struct {
	conn        net.Conn
	br          *bufio.Reader
	activeConns *atomic.Int64
	bytesUp     *atomic.Int64
	bytesDown   *atomic.Int64

	readMu     sync.Mutex
	writeMu    sync.Mutex
	closeOnce  sync.Once
	closed     atomic.Bool
	peerClosed atomic.Bool

	frameRemaining int64
	frameMasked    bool
	frameMaskKey   [4]byte
	frameMaskPos   int
}

func (w *wsBinaryConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	w.readMu.Lock()
	defer w.readMu.Unlock()

	for w.frameRemaining == 0 {
		if w.closed.Load() {
			return 0, net.ErrClosed
		}
		if w.peerClosed.Load() {
			return 0, io.EOF
		}
		var hdr [2]byte
		if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
			return 0, err
		}

		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		payloadLen := int64(hdr[1] & 0x7F)

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			payloadLen = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			uLen := binary.BigEndian.Uint64(ext[:])
			if uLen>>63 != 0 || uLen > maxWSFrameBytes {
				return 0, fmt.Errorf("tgws: invalid ws frame length %d", uLen)
			}
			payloadLen = int64(uLen)
		}

		if opcode >= 0x08 && payloadLen > 125 {
			return 0, fmt.Errorf("tgws: ws control frame 0x%02x exceeds 125 bytes (%d)", opcode, payloadLen)
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, maskKey[:]); err != nil {
				return 0, err
			}
		}

		switch opcode {
		case 0x08: // Close
			w.peerClosed.Store(true)
			closePayload := make([]byte, payloadLen)
			if payloadLen > 0 {
				_, _ = io.ReadFull(w.br, closePayload)
				if masked {
					for i := range closePayload {
						closePayload[i] ^= maskKey[i%4]
					}
				}
			}
			if !w.closed.Load() && w.writeMu.TryLock() {
				var reply []byte
				if len(closePayload) >= 2 {
					reply = closePayload[:2]
				} else {
					reply = []byte{0x03, 0xe8}
				}
				_ = w.conn.SetWriteDeadline(time.Now().Add(closeFrameWait))
				_ = w.writeFrameLocked(0x08, reply)
				_ = w.conn.SetWriteDeadline(time.Time{})
				w.writeMu.Unlock()
			}
			return 0, io.EOF

		case 0x09: // Ping -> reply masked Pong (0x0A) with same payload
			pingData := make([]byte, payloadLen)
			if payloadLen > 0 {
				if _, err := io.ReadFull(w.br, pingData); err != nil {
					return 0, err
				}
				if masked {
					for i := range pingData {
						pingData[i] ^= maskKey[i%4]
					}
				}
			}
			if !w.closed.Load() {
				_ = w.writeFrame(0x0A, pingData)
			}
			continue

		case 0x0A: // Pong -> drain
			if payloadLen > 0 {
				if _, err := io.CopyN(io.Discard, w.br, payloadLen); err != nil {
					return 0, err
				}
			}
			continue

		case 0x00, 0x01, 0x02:
			w.frameRemaining = payloadLen
			w.frameMasked = masked
			w.frameMaskKey = maskKey
			w.frameMaskPos = 0

		default:
			return 0, fmt.Errorf("tgws: unsupported ws opcode 0x%02x", opcode)
		}
	}

	toRead := len(p)
	if int64(toRead) > w.frameRemaining {
		toRead = int(w.frameRemaining)
	}
	n, err := w.br.Read(p[:toRead])
	if n > 0 {
		if w.frameMasked {
			for i := 0; i < n; i++ {
				p[i] ^= w.frameMaskKey[(w.frameMaskPos+i)%4]
			}
			w.frameMaskPos = (w.frameMaskPos + n) % 4
		}
		w.frameRemaining -= int64(n)
		if w.bytesDown != nil {
			w.bytesDown.Add(int64(n))
		}
	}
	return n, err
}

func (w *wsBinaryConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w.closed.Load() {
		return 0, net.ErrClosed
	}
	if err := w.writeFrame(0x02, p); err != nil {
		return 0, err
	}
	if w.bytesUp != nil {
		w.bytesUp.Add(int64(len(p)))
	}
	return len(p), nil
}

func (w *wsBinaryConn) writeFrame(opcode byte, payload []byte) error {
	if opcode >= 0x08 && len(payload) > 125 {
		return fmt.Errorf("tgws: control frame payload exceeds 125 bytes (%d)", len(payload))
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closed.Load() && opcode != 0x08 {
		return net.ErrClosed
	}
	return w.writeFrameLocked(opcode, payload)
}

func (w *wsBinaryConn) writeFrameLocked(opcode byte, payload []byte) error {
	var maskKey [4]byte
	if _, err := io.ReadFull(rand.Reader, maskKey[:]); err != nil {
		return err
	}

	n := len(payload)
	header := make([]byte, 0, 14)
	header = append(header, 0x80|opcode) // FIN=1

	switch {
	case n < 126:
		header = append(header, 0x80|byte(n))
	case n <= 65535:
		header = append(header, 0x80|126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		header = append(header, ext[:]...)
	default:
		header = append(header, 0x80|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, ext[:]...)
	}
	header = append(header, maskKey[:]...)

	frame := make([]byte, len(header)+n)
	copy(frame, header)
	for i := 0; i < n; i++ {
		frame[len(header)+i] = payload[i] ^ maskKey[i%4]
	}

	_, err := w.conn.Write(frame)
	return err
}

func (w *wsBinaryConn) Close() error {
	var err error
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		if w.writeMu.TryLock() {
			_ = w.conn.SetWriteDeadline(time.Now().Add(closeFrameWait))
			_ = w.writeFrameLocked(0x08, []byte{0x03, 0xe8})
			_ = w.conn.SetWriteDeadline(time.Time{})
			w.writeMu.Unlock()
		}
		err = w.conn.Close()
		if w.activeConns != nil {
			w.activeConns.Add(-1)
		}
	})
	return err
}

func (w *wsBinaryConn) LocalAddr() net.Addr {
	if w.conn == nil {
		return nil
	}
	return w.conn.LocalAddr()
}

func (w *wsBinaryConn) RemoteAddr() net.Addr {
	if w.conn == nil {
		return nil
	}
	return w.conn.RemoteAddr()
}

func (w *wsBinaryConn) SetDeadline(t time.Time) error {
	if w.conn == nil {
		return net.ErrClosed
	}
	return w.conn.SetDeadline(t)
}

func (w *wsBinaryConn) SetReadDeadline(t time.Time) error {
	if w.conn == nil {
		return net.ErrClosed
	}
	return w.conn.SetReadDeadline(t)
}

func (w *wsBinaryConn) SetWriteDeadline(t time.Time) error {
	if w.conn == nil {
		return net.ErrClosed
	}
	return w.conn.SetWriteDeadline(t)
}
