package manager

import (
	"bytes"
	"context"
	"errors"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols"
	"ewwonet/internal/protocols/amneziawg"
	"ewwonet/internal/protocols/anytls"
	"ewwonet/internal/protocols/httpproxy"
	"ewwonet/internal/protocols/hysteria2"
	"ewwonet/internal/protocols/shadowsocks"
	"ewwonet/internal/protocols/socks5"
	"ewwonet/internal/protocols/trojan"
	"ewwonet/internal/protocols/tuic"
	"ewwonet/internal/protocols/vless"
	"ewwonet/internal/protocols/vmess"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultDialAttemptTimeout      = 2500 * time.Millisecond
	defaultUDPProbeTimeout         = 4 * time.Second
	defaultCFCleanProbeTimeout     = 9 * time.Second
	defaultGoogleCleanProbeTimeout = 9 * time.Second
	defaultClaudeCleanProbeTimeout = 9 * time.Second
	defaultOpenAICleanProbeTimeout = 9 * time.Second
	defaultGeminiCleanProbeTimeout = 9 * time.Second
	defaultEgressProbeTimeout      = 8 * time.Second
	defaultBenchmarkTimeout        = 14 * time.Second
	defaultUploadBenchmarkTimeout  = 9 * time.Second
	uploadWarmupPayloadBytes       = 4 * 1024
	uploadBenchmarkPayloadBytes    = 1 * 1024 * 1024
	defaultEgressCacheTTL          = 5 * time.Minute
	baseFailureCooldown            = 2 * time.Minute
	maxFailureCooldown             = 5 * time.Minute
	defaultSpeedFailCooldown       = 10 * time.Minute
	tombstoneFailureThreshold      = 3
	maxBenchmarkReadBytes          = 4 * 1024 * 1024
	maxDialOverseasRotations       = 8
)

var (
	// ErrServiceCountryRestricted is returned when strict country-restricted AI services
	// (Antigravity, Gemini, Claude, OpenAI) have no eligible overseas nodes outside
	// restricted jurisdictions; DialOverseasForHost fails closed instead of falling back
	// to an unapproved country node such as HK/MO/RU/CN.
	ErrServiceCountryRestricted = errors.New("manager: no country-allowed AI proxy nodes available")

	defaultEgressProbeURLs       = append([]string(nil), checker.DefaultGeoIPURLs...)
	defaultBenchmarkURL          = "https://speed.cloudflare.com/__down?bytes=1048576"
	defaultFallbackBenchmarkURLs = []string{
		"https://cachefly.cachefly.net/1mb.test",
		"https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb",
	}
	defaultUploadBenchmarkURL = "https://speed.cloudflare.com/__up"
	defaultFallbackUploadURLs = []string{
		"https://httpbin.org/post",
	}
	deterministicWarmupPayload = bytes.Repeat([]byte("EWWOWARM"), uploadWarmupPayloadBytes/8)
	deterministicUploadPayload = bytes.Repeat([]byte("EWWO1MB_"), uploadBenchmarkPayloadBytes/8)
	fastTLSProxyDesyncStrategy = desync.Strategy{
		ID:           201,
		Name:         "TLSRec-SNI1B+Split-2-d1ms",
		Type:         6,
		SplitPos:     2,
		SplitDelayMs: 1,
		TLSRecPos:    -201,
	}
)

// ProtocolManager manages outbound proxy pools, country-priority node election,
// automatic failover rotation, protocol dispatching, and real egress/speed probing.
type ProtocolManager struct {
	mu             sync.RWMutex
	rotateMu       sync.Mutex
	baseDialer     protocols.DialFunc
	packetListener protocols.ListenPacketFunc

	nodes             []harvester.ProxyNode
	customIDs         map[string]struct{}
	cfClean           map[string]bool
	googleClean       map[string]bool
	claudeClean       map[string]bool
	openaiClean       map[string]bool
	geminiClean       map[string]bool
	speedMap          map[string]float64
	uploadMap         map[string]float64
	entryCountryMap   map[string]string
	egressASNMap      map[string]string
	aiGeoBlockedMap   map[string]bool
	speedFailCooldown map[string]time.Time
	activeNode        *harvester.ProxyNode

	antigravityActive      *harvester.ProxyNode
	antigravitySpares      []*harvester.ProxyNode
	antigravityReplenishFn func()
	agOAuthPinKey          string
	agOAuthPinUntil        time.Time

	failures          map[string]int
	cooldowns         map[string]time.Time
	endpointFailures  map[string]int
	endpointCooldowns map[string]time.Time
	softCooldowns     map[string]time.Time
	softStrikes       map[string]int
	aiFailStreak      map[string]int
	softLastHiccup    map[string]time.Time
	agProbeStrikes    map[string]int
	tlsDesyncHosts    map[string]time.Time

	probeURLs          []string
	skipAutoGeo        bool
	benchmarkURL       string
	uploadBenchmarkURL string
	e2eTargets         []checker.E2EProbeTarget

	egressMu      sync.RWMutex
	egressNodeID  string
	egressIP      string
	egressCountry string
	egressFlag    string
	egressAt      time.Time
}

// NewManager creates a ProtocolManager using baseDialer (or protocols.DefaultDialer if nil).
func NewManager(baseDialer protocols.DialFunc) *ProtocolManager {
	if baseDialer == nil {
		baseDialer = protocols.DefaultDialer
	}
	return &ProtocolManager{
		baseDialer:         baseDialer,
		packetListener:     protocols.DefaultPacketListener,
		nodes:              []harvester.ProxyNode{},
		customIDs:          make(map[string]struct{}),
		cfClean:            make(map[string]bool),
		googleClean:        make(map[string]bool),
		claudeClean:        make(map[string]bool),
		openaiClean:        make(map[string]bool),
		geminiClean:        make(map[string]bool),
		speedMap:           make(map[string]float64),
		uploadMap:          make(map[string]float64),
		entryCountryMap:    make(map[string]string),
		egressASNMap:       make(map[string]string),
		aiGeoBlockedMap:    make(map[string]bool),
		speedFailCooldown:  make(map[string]time.Time),
		failures:           make(map[string]int),
		cooldowns:          make(map[string]time.Time),
		endpointFailures:   make(map[string]int),
		endpointCooldowns:  make(map[string]time.Time),
		softCooldowns:      make(map[string]time.Time),
		softStrikes:        make(map[string]int),
		aiFailStreak:       make(map[string]int),
		softLastHiccup:     make(map[string]time.Time),
		agProbeStrikes:     make(map[string]int),
		tlsDesyncHosts:     make(map[string]time.Time),
		probeURLs:          append([]string(nil), defaultEgressProbeURLs...),
		benchmarkURL:       defaultBenchmarkURL,
		uploadBenchmarkURL: defaultUploadBenchmarkURL,
	}
}

// SetBaseDialer hot-swaps the underlying network dialer used by TCP-based protocols.
func (m *ProtocolManager) SetBaseDialer(d protocols.DialFunc) {
	if d == nil {
		d = protocols.DefaultDialer
	}
	m.mu.Lock()
	m.baseDialer = d
	m.mu.Unlock()
}

// GetBaseDialer returns the currently configured base dialer.
func (m *ProtocolManager) GetBaseDialer() protocols.DialFunc {
	m.mu.RLock()
	d := m.baseDialer
	m.mu.RUnlock()
	if d == nil {
		return protocols.DefaultDialer
	}
	return d
}

// SetPacketListener hot-swaps the underlying UDP PacketConn listener used by UDP-capable protocols.
func (m *ProtocolManager) SetPacketListener(fn protocols.ListenPacketFunc) {
	if fn == nil {
		fn = protocols.DefaultPacketListener
	}
	m.mu.Lock()
	m.packetListener = fn
	m.mu.Unlock()
}

// GetPacketListener returns the currently configured UDP PacketConn listener.
func (m *ProtocolManager) GetPacketListener() protocols.ListenPacketFunc {
	m.mu.RLock()
	fn := m.packetListener
	m.mu.RUnlock()
	if fn == nil {
		return protocols.DefaultPacketListener
	}
	return fn
}

// SetEgressProbeURLs overrides the HTTP(S) IP echo endpoints used by ProbeEgressIP.
func (m *ProtocolManager) SetEgressProbeURLs(urls []string) {
	cleaned := make([]string, 0, len(urls))
	for _, u := range urls {
		if trimmed := strings.TrimSpace(u); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	m.mu.Lock()
	if len(cleaned) > 0 {
		m.probeURLs = cleaned
	} else {
		m.probeURLs = append([]string(nil), defaultEgressProbeURLs...)
	}
	m.mu.Unlock()
}

// SetAutoGeoIPOnE2E toggles real exit GeoIP lookup during ProbeNodesE2E (enabled by default).
func (m *ProtocolManager) SetAutoGeoIPOnE2E(enabled bool) {
	m.mu.Lock()
	m.skipAutoGeo = !enabled
	m.mu.Unlock()
}

// SetBenchmarkURL overrides the download URL used by BenchmarkNodeSpeed.
func (m *ProtocolManager) SetBenchmarkURL(rawURL string) {
	m.mu.Lock()
	if trimmed := strings.TrimSpace(rawURL); trimmed != "" {
		m.benchmarkURL = trimmed
	} else {
		m.benchmarkURL = defaultBenchmarkURL
	}
	m.mu.Unlock()
}

// SetUploadBenchmarkURL overrides the upload URL used by BenchmarkNodeUploadSpeed.
func (m *ProtocolManager) SetUploadBenchmarkURL(rawURL string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if trimmed := strings.TrimSpace(rawURL); trimmed != "" {
		m.uploadBenchmarkURL = trimmed
	} else {
		m.uploadBenchmarkURL = defaultUploadBenchmarkURL
	}
	m.mu.Unlock()
}

// SetE2EProbeTargets overrides the HTTPS endpoints used by ProbeNodesE2E.
func (m *ProtocolManager) SetE2EProbeTargets(targets []checker.E2EProbeTarget) {
	m.mu.Lock()
	if len(targets) > 0 {
		m.e2eTargets = append([]checker.E2EProbeTarget(nil), targets...)
	} else {
		m.e2eTargets = nil
	}
	m.mu.Unlock()
}

// HasCustomE2EProbeTargets reports whether custom E2E probe targets were configured.
func (m *ProtocolManager) HasCustomE2EProbeTargets() bool {
	m.mu.RLock()
	has := len(m.e2eTargets) > 0
	m.mu.RUnlock()
	return has
}

// ProbeNodesE2E verifies real end-to-end TLS + HTTP 200/204 connectivity and real GeoIP
// exit country through ProtocolManager.DialNode, rejecting open-TCP traps and blacklisted exits.
func (m *ProtocolManager) ProbeNodesE2E(ctx context.Context, nodes []harvester.ProxyNode, concurrency int, timeout time.Duration) []harvester.ProxyNode {
	verified, _ := m.ProbeNodesE2ETracked(ctx, nodes, concurrency, timeout)
	return verified
}

func (m *ProtocolManager) e2eTargetsAndGeoURLs() ([]checker.E2EProbeTarget, []string) {
	m.mu.RLock()
	targets := append([]checker.E2EProbeTarget(nil), m.e2eTargets...)
	var geoURLs []string
	if !m.skipAutoGeo {
		geoURLs = append([]string(nil), m.probeURLs...)
	}
	m.mu.RUnlock()
	return targets, geoURLs
}

// ProbeNodesE2ETracked runs E2E probes + optional GeoIP lookup and also returns the set of
// node keys/IDs that were actually probed.
func (m *ProtocolManager) ProbeNodesE2ETracked(ctx context.Context, nodes []harvester.ProxyNode, concurrency int, timeout time.Duration) ([]harvester.ProxyNode, map[string]struct{}) {
	targets, geoURLs := m.e2eTargetsAndGeoURLs()
	return checker.VerifyNodesE2EWithGeoTracked(ctx, nodes, m.DialNode, targets, geoURLs, concurrency, timeout)
}

// ProbeNodesE2ELayeredTracked runs layered 2-tier E2E + GeoIP probes, preserving Layer-1
// HTTPS-verified nodes in browserOnly when GeoIP fails transiently while keeping verified strict.
func (m *ProtocolManager) ProbeNodesE2ELayeredTracked(ctx context.Context, nodes []harvester.ProxyNode, concurrency int, timeout time.Duration) (verified []harvester.ProxyNode, browserOnly []harvester.ProxyNode, attempted map[string]struct{}) {
	targets, geoURLs := m.e2eTargetsAndGeoURLs()
	return checker.VerifyNodesLayeredWithGeoTracked(ctx, nodes, m.DialNode, targets, geoURLs, concurrency, timeout)
}

// ToEndpoint maps a harvester.ProxyNode into a protocols.Endpoint.
func (m *ProtocolManager) ToEndpoint(n harvester.ProxyNode) protocols.Endpoint {
	proto := strings.ToLower(strings.TrimSpace(n.Protocol))

	var secret string
	switch proto {
	case "socks5", "socks", "http", "https":
		if n.Username != "" || n.Password != "" {
			secret = n.Username + ":" + n.Password
		} else if n.UUID != "" {
			secret = n.UUID
		}
	case "tuic":
		if strings.TrimSpace(n.UUID) != "" {
			secret = n.UUID
		} else {
			secret = n.Username
		}
	case "anytls":
		if n.Password != "" {
			secret = n.Password
		} else {
			secret = n.UUID
		}
	case "trojan", "shadowsocks", "ss", "hysteria2", "hy2":
		if n.Password != "" {
			secret = n.Password
		} else {
			secret = n.UUID
		}
	case "amneziawg", "awg", "wireguard", "wg":
		if n.PrivateKey != "" {
			secret = n.PrivateKey
		} else {
			secret = n.UUID
		}
	default:
		if n.UUID != "" {
			secret = n.UUID
		} else {
			secret = n.Password
		}
	}

	ep := protocols.Endpoint{
		Protocol:    proto,
		Host:        strings.TrimSpace(n.Host),
		Port:        n.Port,
		Secret:      secret,
		Username:    strings.TrimSpace(n.Username),
		Password:    n.Password,
		Plugin:      strings.TrimSpace(n.Plugin),
		Flow:        strings.TrimSpace(n.Flow),
		Transport:   strings.ToLower(strings.TrimSpace(n.Transport)),
		Path:        strings.TrimSpace(n.Path),
		HostHeader:  strings.TrimSpace(n.HostHeader),
		SNI:         strings.TrimSpace(n.SNI),
		Security:    strings.ToLower(strings.TrimSpace(n.Security)),
		PublicKey:   strings.TrimSpace(n.PublicKey),
		PrivateKey:  strings.TrimSpace(n.PrivateKey),
		ShortID:     strings.TrimSpace(n.ShortID),
		Fingerprint: strings.TrimSpace(n.Fingerprint),
		Method:      strings.TrimSpace(n.Method),
		Mode:        strings.ToLower(strings.TrimSpace(n.Mode)),
		ServiceName: strings.TrimSpace(n.ServiceName),
		AWGJc:       n.AWGJc,
		AWGJmin:     n.AWGJmin,
		AWGJmax:     n.AWGJmax,
		AWGH1:       n.AWGH1,
		AWGH2:       n.AWGH2,
		AWGH3:       n.AWGH3,
		AWGH4:       n.AWGH4,
		AWGS1:       n.AWGS1,
		AWGS2:       n.AWGS2,
		AWGS3:       n.AWGS3,
		AWGS4:       n.AWGS4,
		AWGI1:       strings.TrimSpace(n.AWGI1),
		AWGI2:       strings.TrimSpace(n.AWGI2),
		AWGI3:       strings.TrimSpace(n.AWGI3),
		AWGI4:       strings.TrimSpace(n.AWGI4),
		AWGI5:       strings.TrimSpace(n.AWGI5),
	}

	if raw := strings.TrimSpace(n.RawURL); raw != "" {
		if u, err := url.Parse(raw); err == nil {
			q := u.Query()
			if v := strings.ToLower(strings.TrimSpace(q.Get("insecure"))); v == "1" || v == "true" {
				ep.Insecure = true
			}
			if v := strings.ToLower(strings.TrimSpace(q.Get("allowInsecure"))); v == "1" || v == "true" {
				ep.Insecure = true
			}
			if v := strings.ToLower(strings.TrimSpace(q.Get("allow_insecure"))); v == "1" || v == "true" {
				ep.Insecure = true
			}
			if alpnRaw := strings.TrimSpace(q.Get("alpn")); alpnRaw != "" {
				parts := strings.Split(alpnRaw, ",")
				for _, p := range parts {
					if trimmed := strings.TrimSpace(p); trimmed != "" {
						ep.ALPN = append(ep.ALPN, trimmed)
					}
				}
			}
		}
	}

	return ep
}

// DialNode connects to targetAddr through the specified proxy node after enforcing
// blacklist, tombstone, and plaintext-HTTP safety policies.
func (m *ProtocolManager) DialNode(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
	if strings.TrimSpace(node.Host) == "" || node.Port <= 0 || node.Port > 65535 {
		return nil, fmt.Errorf("manager: invalid node endpoint %s:%d", node.Host, node.Port)
	}

	norm := normalizeNode(node)
	m.hydrateNodeCapabilities(&norm)
	cfg := config.Get()
	if isNodePolicyBanned(norm, cfg) {
		return nil, fmt.Errorf("manager: node %s (%s) rejected by country blacklist or broken-host policy", norm.Host, norm.CountryCode)
	}

	id := nodeID(norm)
	if checker.Tombstones.IsTombstoned(norm.Host) || checker.Tombstones.IsTombstoned(id) {
		return nil, fmt.Errorf("manager: node %s is tombstoned", norm.Host)
	}

	ep := m.ToEndpoint(norm)
	if isPlainHTTP(norm) && !m.isCustomNode(norm, cfg) {
		return nil, fmt.Errorf("manager: plaintext http proxy %s:%d rejected (not custom-added)", norm.Host, norm.Port)
	}

	dialer := m.GetBaseDialer()
	var (
		conn net.Conn
		err  error
	)

	if needsTLSClientHelloDesync(ep) {
		addrKey := strings.ToLower(strings.TrimSpace(ep.Address()))
		if m.isTLSDesyncHostPreferred(addrKey) {
			desyncDialer := wrapTLSDesyncDialer(dialer)
			attemptCtx := ctx
			var cancelAttempt context.CancelFunc
			if dl, ok := ctx.Deadline(); ok {
				rem := time.Until(dl)
				if rem > 1600*time.Millisecond {
					budget := rem / 2
					if budget < 900*time.Millisecond {
						budget = 900 * time.Millisecond
					}
					if budget > 1700*time.Millisecond {
						budget = 1700 * time.Millisecond
					}
					attemptCtx, cancelAttempt = context.WithTimeout(ctx, budget)
				}
			}
			conn, err = dialEndpointWithDialer(attemptCtx, ep, targetAddr, desyncDialer, m.GetPacketListener())
			if cancelAttempt != nil {
				cancelAttempt()
			}
			if err != nil && ctx.Err() == nil && hasRemainingBudget(ctx, 700*time.Millisecond) {
				if plainConn, plainErr := dialEndpointWithDialer(ctx, ep, targetAddr, dialer, m.GetPacketListener()); plainErr == nil {
					m.clearTLSDesyncHostPreferred(addrKey)
					conn = plainConn
					err = nil
				}
			}
		} else {
			// Plain-First: try clean uTLS handshake first so normal TLS/CDN proxy frontends are never broken
			// or timed out by ClientHello splitting; fall back to desync only when ISP drops plain TLS.
			attemptCtx := ctx
			var cancelPlain context.CancelFunc
			if dl, ok := ctx.Deadline(); ok {
				rem := time.Until(dl)
				if rem > 2200*time.Millisecond {
					budget := (rem * 2) / 3
					if budget < 1400*time.Millisecond {
						budget = 1400 * time.Millisecond
					}
					maxPlain := rem - 850*time.Millisecond
					if budget > maxPlain {
						budget = maxPlain
					}
					if budget > 0 && budget < rem {
						attemptCtx, cancelPlain = context.WithTimeout(ctx, budget)
					}
				}
			}
			conn, err = dialEndpointWithDialer(attemptCtx, ep, targetAddr, dialer, m.GetPacketListener())
			if cancelPlain != nil {
				cancelPlain()
			}
			if err != nil && ctx.Err() == nil && hasRemainingBudget(ctx, 800*time.Millisecond) {
				desyncDialer := wrapTLSDesyncDialer(dialer)
				if desyncConn, desyncErr := dialEndpointWithDialer(ctx, ep, targetAddr, desyncDialer, m.GetPacketListener()); desyncErr == nil {
					m.markTLSDesyncHostPreferred(addrKey)
					conn = desyncConn
					err = nil
				}
			}
		}
	} else {
		conn, err = dialEndpointWithDialer(ctx, ep, targetAddr, dialer, m.GetPacketListener())
	}

	if err != nil {
		return nil, err
	}
	if !isDeferredConnectProtocol(ep.Protocol) {
		m.recordSuccessNode(id, norm)
	}
	return conn, nil
}

func waitGroupWithContext(ctx context.Context, wg *sync.WaitGroup, grace time.Duration) bool {
	if wg == nil {
		return true
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	if ctx == nil {
		<-done
		return true
	}
	select {
	case <-done:
		return true
	case <-ctx.Done():
		if grace <= 0 {
			grace = time.Second
		}
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-done:
			return true
		case <-timer.C:
			return false
		}
	}
}

func dialAmneziaWGWithContext(ctx context.Context, cfg amneziawg.AwgNodeConfig, targetHost string, targetPort int, dTimeout time.Duration) (net.Conn, error) {
	type awgRes struct {
		conn net.Conn
		err  error
	}
	ch := make(chan awgRes, 1)
	go func() {
		c, err := amneziawg.DialNodeConfig(cfg, targetHost, targetPort, dTimeout)
		ch <- awgRes{conn: c, err: err}
	}()
	if ctx == nil {
		r := <-ch
		return r.conn, r.err
	}
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func dialEndpointWithDialer(
	ctx context.Context,
	ep protocols.Endpoint,
	targetAddr string,
	dialer protocols.DialFunc,
	packetListener protocols.ListenPacketFunc,
) (net.Conn, error) {
	switch ep.Protocol {
	case "vless":
		return vless.DialWithDialer(ctx, ep, targetAddr, dialer)
	case "vmess":
		return vmess.DialWithDialer(ctx, ep, targetAddr, dialer)
	case "trojan":
		return trojan.DialWithDialer(ctx, ep, targetAddr, dialer)
	case "shadowsocks", "ss":
		return shadowsocks.DialWithDialer(ctx, ep, targetAddr, dialer)
	case "socks5", "socks":
		return socks5.DialWithDialer(ctx, ep, targetAddr, dialer)
	case "http", "https":
		return httpproxy.DialWithDialer(ctx, ep, targetAddr, dialer)
	case "hysteria2", "hy2":
		// Hysteria2 establishes a direct QUIC/UDP session bound to physical NIC when available.
		return hysteria2.DialHysteria2WithDialerAndListener(ctx, dialer, packetListener, ep, targetAddr)
	case "tuic":
		// TUIC v5 establishes an authenticated QUIC/UDP session bound to physical NIC when available.
		return tuic.DialWithDialerAndListener(ctx, dialer, packetListener, ep, targetAddr)
	case "anytls":
		return anytls.DialWithDialer(ctx, ep, targetAddr, dialer)
	case "amneziawg", "awg", "wireguard", "wg":
		tHost, tPort, dTimeout, pErr := parseTargetHostPortAndTimeout(ctx, targetAddr, defaultDialAttemptTimeout)
		if pErr != nil {
			return nil, pErr
		}
		return dialAmneziaWGWithContext(ctx, buildAwgNodeConfig(ep), tHost, tPort, dTimeout)
	default:
		return nil, fmt.Errorf("manager: unsupported protocol %q", ep.Protocol)
	}
}

func needsTLSClientHelloDesync(ep protocols.Endpoint) bool {
	if isLoopbackHost(ep.Host) {
		return false
	}
	sec := strings.ToLower(strings.TrimSpace(ep.Security))
	switch ep.Protocol {
	case "vless", "vmess":
		return sec == "tls"
	case "trojan":
		return sec == "" || sec == "tls"
	case "https":
		return true
	case "http":
		return sec == "tls"
	case "anytls":
		return true
	default:
		return false
	}
}

func hasRemainingBudget(ctx context.Context, minBudget time.Duration) bool {
	if ctx == nil {
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	dl, ok := ctx.Deadline()
	if !ok {
		return true
	}
	return time.Until(dl) >= minBudget
}

type tlsDesyncFirstWriteConn struct {
	net.Conn
	mu        sync.Mutex
	done      bool
	strat     desync.Strategy
	cleanupFn func()
}

func (c *tlsDesyncFirstWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	alreadyDone := c.done
	if !alreadyDone {
		c.done = true
	}
	c.mu.Unlock()

	if !alreadyDone && desync.IsTLSClientHello(p) {
		cleanup, err := desync.ApplyStrategyIsolated(c.Conn, p, c.strat)
		c.mu.Lock()
		old := c.cleanupFn
		c.cleanupFn = cleanup
		c.mu.Unlock()
		if old != nil {
			old()
		}
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *tlsDesyncFirstWriteConn) Close() error {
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

func (m *ProtocolManager) isTLSDesyncHostPreferred(addrKey string) bool {
	if m == nil || addrKey == "" {
		return false
	}
	now := time.Now()
	m.mu.RLock()
	exp, ok := m.tlsDesyncHosts[addrKey]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	if now.After(exp) {
		m.clearTLSDesyncHostPreferred(addrKey)
		return false
	}
	return true
}

func (m *ProtocolManager) markTLSDesyncHostPreferred(addrKey string) {
	if m == nil || addrKey == "" {
		return
	}
	now := time.Now()
	m.mu.Lock()
	if m.tlsDesyncHosts == nil {
		m.tlsDesyncHosts = make(map[string]time.Time)
	}
	if len(m.tlsDesyncHosts) >= 512 {
		for k, exp := range m.tlsDesyncHosts {
			if now.After(exp) || len(m.tlsDesyncHosts) >= 512 {
				delete(m.tlsDesyncHosts, k)
				if len(m.tlsDesyncHosts) < 384 {
					break
				}
			}
		}
	}
	m.tlsDesyncHosts[addrKey] = now.Add(10 * time.Minute)
	m.mu.Unlock()
}

func (m *ProtocolManager) clearTLSDesyncHostPreferred(addrKey string) {
	if m == nil || addrKey == "" {
		return
	}
	m.mu.Lock()
	delete(m.tlsDesyncHosts, addrKey)
	m.mu.Unlock()
}

func wrapTLSDesyncDialer(base protocols.DialFunc) protocols.DialFunc {
	if base == nil {
		base = protocols.DefaultDialer
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := base(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(network)), "tcp") {
			return &tlsDesyncFirstWriteConn{
				Conn:  conn,
				strat: fastTLSProxyDesyncStrategy,
			}, nil
		}
		return conn, nil
	}
}

func buildAwgNodeConfig(ep protocols.Endpoint) amneziawg.AwgNodeConfig {
	priv := strings.TrimSpace(ep.PrivateKey)
	if priv == "" {
		priv = strings.TrimSpace(ep.Secret)
	}
	return amneziawg.AwgNodeConfig{
		Endpoint:      ep.Address(),
		PrivateKey:    priv,
		PeerPublicKey: strings.TrimSpace(ep.PublicKey),
		Jc:            ep.AWGJc,
		Jmin:          ep.AWGJmin,
		Jmax:          ep.AWGJmax,
		H1:            ep.AWGH1,
		H2:            ep.AWGH2,
		H3:            ep.AWGH3,
		H4:            ep.AWGH4,
		S1:            ep.AWGS1,
		S2:            ep.AWGS2,
		S3:            ep.AWGS3,
		S4:            ep.AWGS4,
		I1:            ep.AWGI1,
		I2:            ep.AWGI2,
		I3:            ep.AWGI3,
		I4:            ep.AWGI4,
		I5:            ep.AWGI5,
	}
}

func parseTargetHostPortAndTimeout(ctx context.Context, targetAddr string, defaultTimeout time.Duration) (string, int, time.Duration, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(targetAddr))
	if err != nil {
		return "", 0, 0, fmt.Errorf("manager: invalid target address %q: %w", targetAddr, err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, 0, fmt.Errorf("manager: invalid target port %q", portStr)
	}
	timeout := defaultTimeout
	if ctx != nil {
		if deadline, ok := ctx.Deadline(); ok {
			if rem := time.Until(deadline); rem > 0 && rem < timeout {
				timeout = rem
			}
		}
	}
	return strings.Trim(strings.TrimSpace(host), "[]"), port, timeout, nil
}
