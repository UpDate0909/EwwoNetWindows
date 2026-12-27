package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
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

	"ewwonet/internal/config"
	"ewwonet/internal/perf"
)

const (
	probeTimeout          = 4 * time.Second
	probeConcurrency      = 4
	healthRefreshInterval = 15 * time.Minute
	healthInitialDelay    = 2 * time.Second
	maxDNSSourceBytes       = 256 * 1024
	maxDNSSourceEntries     = 64
	probeTestDomain         = "one.one.one.one"
	probeSinkholeTestDomain = "mc.yandex.ru"
)

// DNSEndpointStatus describes the latest real wire-DNS probe result for a DoH or SmartDNS resolver.
type DNSEndpointStatus struct {
	URL         string `json:"url"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Alive       bool   `json:"alive"`
	LatencyMs   int64  `json:"latency_ms"`
	LastChecked string `json:"last_checked"`
	LastError   string `json:"last_error,omitempty"`
	Custom      bool   `json:"custom,omitempty"`
}

// DNSHealthSummary summarizes the active DoH/SmartDNS selection and per-endpoint probe telemetry.
type DNSHealthSummary struct {
	ActiveDoHURL       string              `json:"active_doh_url"`
	ActiveDoHMs        int64               `json:"active_doh_ms"`
	ActiveSmartDNS     string              `json:"active_smart_dns"`
	ActiveSmartDNSMs   int64               `json:"active_smart_dns_ms"`
	AliveDoHCount      int                 `json:"alive_doh_count"`
	AliveSmartDNSCount int                 `json:"alive_smart_dns_count"`
	Endpoints          []DNSEndpointStatus `json:"endpoints"`
}

// DNSSeedEntry defines a DoH or SmartDNS resolver candidate in the health catalog.
type DNSSeedEntry struct {
	URL    string `json:"url"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Custom bool   `json:"custom,omitempty"`
}

// TrustedDoHSeeds lists built-in non-blacklisted public unfiltered DoH resolvers.
var TrustedDoHSeeds = []DNSSeedEntry{
	{URL: "https://1.1.1.1/dns-query", Name: "Cloudflare 1.1.1.1", Kind: "doh"},
	{URL: "https://1.0.0.1/dns-query", Name: "Cloudflare 1.0.0.1", Kind: "doh"},
	{URL: "https://8.8.8.8/dns-query", Name: "Google 8.8.8.8", Kind: "doh"},
	{URL: "https://8.8.4.4/dns-query", Name: "Google 8.8.4.4", Kind: "doh"},
	{URL: "https://9.9.9.10/dns-query", Name: "Quad9 Unfiltered", Kind: "doh"},
	{URL: "https://149.112.112.10/dns-query", Name: "Quad9 Unfiltered Secondary", Kind: "doh"},
	{URL: "https://94.140.14.140/dns-query", Name: "AdGuard Unfiltered", Kind: "doh"},
	{URL: "https://94.140.14.141/dns-query", Name: "AdGuard Unfiltered Secondary", Kind: "doh"},
	{URL: "https://freedns.controld.com/p0", Name: "ControlD Free", Kind: "doh"},
	{URL: "https://freedns.controld.com/uncensored", Name: "ControlD Uncensored", Kind: "doh"},
}

// TrustedSmartDNSSeeds lists built-in non-blacklisted public SmartDNS DoH resolvers.
var TrustedSmartDNSSeeds = []DNSSeedEntry{}

// DNSHealthManager probes DoH and SmartDNS endpoints with real wire-format DNS A queries,
// ranks alive endpoints by measured latency, and updates DoHClient and SmartDNS selection.
type DNSHealthManager struct {
	probeMu    sync.Mutex
	discoverMu sync.Mutex
	mu         sync.RWMutex
	lifeMu     sync.Mutex

	dohClient           *DoHClient
	httpClient          *http.Client
	builtinDoHSeeds     []DNSSeedEntry
	builtinSmartSeeds   []DNSSeedEntry
	sourceSeeds         []DNSSeedEntry
	discoverySources    []string
	discoverySourcesSet bool
	poolPath            string
	poolLoaded          bool
	lastDiscoveryAt     time.Time
	initialDelay        time.Duration
	refreshInterval     time.Duration
	discoverCooldown    time.Duration
	summary             DNSHealthSummary
	onSmartDNSChanged   func(url string, latencyMs int64)
	lastSmartDNSURL     string

	txSeq atomic.Uint32

	running bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewDNSHealthManager constructs a DNSHealthManager using forwardDialer (or net.Dialer if nil)
// wrapped with physical IP-bootstrap resolution and a strict 4-second timeout per probe.
func NewDNSHealthManager(dohClient *DoHClient, forwardDialer func(ctx context.Context, network, addr string) (net.Conn, error)) *DNSHealthManager {
	dialFn := NewPhysicalBootstrapDialer(forwardDialer)
	transport := &http.Transport{
		DialContext:           dialFn,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   probeTimeout,
		ResponseHeaderTimeout: probeTimeout,
		ForceAttemptHTTP2:     true,
	}

	return &DNSHealthManager{
		dohClient: dohClient,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   probeTimeout,
		},
		builtinDoHSeeds:   append([]DNSSeedEntry(nil), TrustedDoHSeeds...),
		builtinSmartSeeds: append([]DNSSeedEntry(nil), TrustedSmartDNSSeeds...),
		initialDelay:      healthInitialDelay,
		refreshInterval:   healthRefreshInterval,
		discoverCooldown:  defaultDiscoverCooldown,
		summary: DNSHealthSummary{
			Endpoints: []DNSEndpointStatus{},
		},
	}
}

func canonicalDNSURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return strings.ToLower(trimmed)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String()
}

func canonicalEndpointKey(kind, rawURL string) string {
	return strings.ToLower(strings.TrimSpace(kind)) + "|" + canonicalDNSURL(rawURL)
}

// SetCustomSeedsForTest overrides the built-in DoH and SmartDNS seed lists for deterministic unit testing.
func (m *DNSHealthManager) SetCustomSeedsForTest(dohSeeds, smartSeeds []DNSSeedEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.builtinDoHSeeds = append([]DNSSeedEntry(nil), dohSeeds...)
	m.builtinSmartSeeds = append([]DNSSeedEntry(nil), smartSeeds...)
}

// SetHTTPClientForTest overrides the HTTP client used for probes and source refreshes in tests.
func (m *DNSHealthManager) SetHTTPClientForTest(client *http.Client) {
	if client == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.httpClient = client
}

// SetOnSmartDNSChanged registers a callback invoked whenever the active SmartDNS URL changes.
func (m *DNSHealthManager) SetOnSmartDNSChanged(fn func(url string, latencyMs int64)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onSmartDNSChanged = fn
}

// Summary returns a thread-safe snapshot of the latest DNS health measurements.
// Unmeasured or dead latencies are always reported as 0.
func (m *DNSHealthManager) Summary() DNSHealthSummary {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := m.summary
	if len(m.summary.Endpoints) == 0 {
		out.Endpoints = []DNSEndpointStatus{}
	} else {
		out.Endpoints = make([]DNSEndpointStatus, len(m.summary.Endpoints))
		copy(out.Endpoints, m.summary.Endpoints)
	}
	return out
}

func selectSmartDNSFromEndpoints(endpoints []DNSEndpointStatus, manualURL string, autoSmartDNS bool) (string, int64) {
	manual := strings.TrimSpace(manualURL)
	if manual != "" {
		manualCanon := canonicalDNSURL(manual)
		for _, st := range endpoints {
			if canonicalDNSURL(st.URL) == manualCanon {
				if st.Alive {
					return st.URL, st.LatencyMs
				}
				// Already probed and dead: fall back to fastest alive SmartDNS if AutoSmartDNS is enabled.
				if st.LastChecked != "" {
					if autoSmartDNS {
						break
					}
					return "", 0
				}
				return st.URL, 0
			}
		}
		// Unprobed manual SmartDNS URL (e.g. just selected before ProbeAll runs).
		return manual, 0
	}
	if !autoSmartDNS {
		return "", 0
	}
	var bestURL string
	var bestMs int64
	for _, st := range endpoints {
		if !st.Alive || st.Kind != "smartdns" {
			continue
		}
		if bestURL == "" || st.LatencyMs < bestMs || (st.LatencyMs == bestMs && st.URL < bestURL) {
			bestURL = st.URL
			bestMs = st.LatencyMs
		}
	}
	return bestURL, bestMs
}

// SyncConfiguredSmartDNS immediately updates summary.ActiveSmartDNS and summary.ActiveSmartDNSMs
// when manual SmartDNSURL is set, or recomputes from fastest alive SmartDNS in summary.Endpoints
// if AutoSmartDNS is enabled (or clears to ""/0 when disabled).
func (m *DNSHealthManager) SyncConfiguredSmartDNS(manualURL string) {
	autoEnabled := config.Get().AutoSmartDNS
	var (
		cb         func(url string, latencyMs int64)
		changed    bool
		activeURL  string
		activeMs   int64
	)

	m.mu.Lock()
	activeURL, activeMs = selectSmartDNSFromEndpoints(m.summary.Endpoints, manualURL, autoEnabled)
	m.summary.ActiveSmartDNS = activeURL
	m.summary.ActiveSmartDNSMs = activeMs
	if activeURL != m.lastSmartDNSURL {
		m.lastSmartDNSURL = activeURL
		cb = m.onSmartDNSChanged
		changed = cb != nil
	}
	m.mu.Unlock()

	if changed {
		cb(activeURL, activeMs)
	}
}

// RefreshConfiguredEndpointsFromConfig immediately reconciles summary.Endpoints against
// current config.Get().CustomDNSURLs and SmartDNSURL (adding new custom URLs, removing deleted
// custom URLs, and preserving probe telemetry for unchanged URLs).
func (m *DNSHealthManager) RefreshConfiguredEndpointsFromConfig() {
	cfg := config.Get()
	pool := m.buildProbePool(cfg)

	var (
		cb        func(url string, latencyMs int64)
		changed   bool
		activeURL string
		activeMs  int64
	)

	m.mu.Lock()
	existingByKey := make(map[string]DNSEndpointStatus, len(m.summary.Endpoints))
	for _, st := range m.summary.Endpoints {
		existingByKey[canonicalEndpointKey(st.Kind, st.URL)] = st
	}

	nextEndpoints := make([]DNSEndpointStatus, 0, len(pool))
	aliveDoH := make([]DNSEndpointStatus, 0)
	aliveSmartCount := 0

	for _, seed := range pool {
		key := canonicalEndpointKey(seed.Kind, seed.URL)
		if prev, ok := existingByKey[key]; ok {
			prev.Custom = seed.Custom
			if strings.TrimSpace(prev.Name) == "" {
				prev.Name = seed.Name
			}
			nextEndpoints = append(nextEndpoints, prev)
			if prev.Alive {
				if prev.Kind == "doh" {
					aliveDoH = append(aliveDoH, prev)
				} else if prev.Kind == "smartdns" {
					aliveSmartCount++
				}
			}
		} else {
			nextEndpoints = append(nextEndpoints, DNSEndpointStatus{
				URL:    seed.URL,
				Name:   seed.Name,
				Kind:   seed.Kind,
				Custom: seed.Custom,
			})
		}
	}

	sort.SliceStable(aliveDoH, func(i, j int) bool {
		if aliveDoH[i].LatencyMs != aliveDoH[j].LatencyMs {
			return aliveDoH[i].LatencyMs < aliveDoH[j].LatencyMs
		}
		return aliveDoH[i].URL < aliveDoH[j].URL
	})

	var activeDoHURL string
	var activeDoHMs int64
	if len(aliveDoH) > 0 {
		activeDoHURL = aliveDoH[0].URL
		activeDoHMs = aliveDoH[0].LatencyMs
		if m.dohClient != nil {
			urls := make([]string, len(aliveDoH))
			for i, st := range aliveDoH {
				urls[i] = st.URL
			}
			m.dohClient.SetEndpoints(urls)
		}
	}

	activeURL, activeMs = selectSmartDNSFromEndpoints(nextEndpoints, cfg.SmartDNSURL, cfg.AutoSmartDNS)

	m.summary = DNSHealthSummary{
		ActiveDoHURL:       activeDoHURL,
		ActiveDoHMs:        activeDoHMs,
		ActiveSmartDNS:     activeURL,
		ActiveSmartDNSMs:   activeMs,
		AliveDoHCount:      len(aliveDoH),
		AliveSmartDNSCount: aliveSmartCount,
		Endpoints:          nextEndpoints,
	}
	if activeURL != m.lastSmartDNSURL {
		m.lastSmartDNSURL = activeURL
		cb = m.onSmartDNSChanged
		changed = cb != nil
	}
	m.mu.Unlock()

	if changed {
		cb(activeURL, activeMs)
	}
}

// ProbeAll concurrently probes all configured, built-in, and source-fetched DoH/SmartDNS endpoints
// using real DNS wire A queries, updates DoHClient endpoints fastest-first, and selects active SmartDNS.
func (m *DNSHealthManager) ProbeAll(ctx context.Context) DNSHealthSummary {
	if ctx == nil {
		ctx = context.Background()
	}

	m.probeMu.Lock()
	defer m.probeMu.Unlock()

	cfg := config.Get()
	pool := m.buildProbePool(cfg)

	results := make([]DNSEndpointStatus, len(pool))
	workers := perf.Global().DNSHealthConcurrency()
	if workers < probeConcurrency {
		workers = probeConcurrency
	}
	if len(pool) > 0 && workers > len(pool) {
		workers = len(pool)
	}
	if workers <= 0 {
		workers = probeConcurrency
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	for i, seed := range pool {
		wg.Add(1)
		go func(idx int, entry DNSSeedEntry) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[idx] = DNSEndpointStatus{
					URL:         entry.URL,
					Name:        entry.Name,
					Kind:        entry.Kind,
					Alive:       false,
					LatencyMs:   0,
					LastChecked: time.Now().UTC().Format(time.RFC3339),
					LastError:   ctx.Err().Error(),
					Custom:      entry.Custom,
				}
				return
			}
			defer func() { <-sem }()

			results[idx] = m.probeEndpoint(ctx, entry)
		}(i, seed)
	}
	wg.Wait()

	// Sort endpoints: alive first, then lowest latency, then kind/name/URL for stability.
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Alive != results[j].Alive {
			return results[i].Alive
		}
		if results[i].Alive && results[i].LatencyMs != results[j].LatencyMs {
			return results[i].LatencyMs < results[j].LatencyMs
		}
		if results[i].Kind != results[j].Kind {
			return results[i].Kind < results[j].Kind
		}
		return results[i].URL < results[j].URL
	})

	var aliveDoH []DNSEndpointStatus
	var aliveSmartDNS []DNSEndpointStatus
	for _, st := range results {
		if !st.Alive {
			continue
		}
		switch st.Kind {
		case "doh":
			aliveDoH = append(aliveDoH, st)
		case "smartdns":
			aliveSmartDNS = append(aliveSmartDNS, st)
		}
	}
	perf.Global().RecordBatch(len(pool), len(aliveDoH)+len(aliveSmartDNS), true)

	sort.SliceStable(aliveDoH, func(i, j int) bool {
		if aliveDoH[i].LatencyMs != aliveDoH[j].LatencyMs {
			return aliveDoH[i].LatencyMs < aliveDoH[j].LatencyMs
		}
		return aliveDoH[i].URL < aliveDoH[j].URL
	})
	sort.SliceStable(aliveSmartDNS, func(i, j int) bool {
		if aliveSmartDNS[i].LatencyMs != aliveSmartDNS[j].LatencyMs {
			return aliveSmartDNS[i].LatencyMs < aliveSmartDNS[j].LatencyMs
		}
		return aliveSmartDNS[i].URL < aliveSmartDNS[j].URL
	})

	var activeDoHURL string
	var activeDoHMs int64
	if len(aliveDoH) > 0 {
		urls := make([]string, len(aliveDoH))
		for i, st := range aliveDoH {
			urls[i] = st.URL
		}
		if m.dohClient != nil {
			m.dohClient.SetEndpoints(urls)
		}
		activeDoHURL = aliveDoH[0].URL
		activeDoHMs = aliveDoH[0].LatencyMs
	} else if m.dohClient != nil {
		m.dohClient.SetEndpoints(DefaultDoHEndpoints)
	}

	activeSmartDNS, activeSmartDNSMs := selectSmartDNSFromEndpoints(results, cfg.SmartDNSURL, cfg.AutoSmartDNS)

	summary := DNSHealthSummary{
		ActiveDoHURL:       activeDoHURL,
		ActiveDoHMs:        activeDoHMs,
		ActiveSmartDNS:     activeSmartDNS,
		ActiveSmartDNSMs:   activeSmartDNSMs,
		AliveDoHCount:      len(aliveDoH),
		AliveSmartDNSCount: len(aliveSmartDNS),
		Endpoints:          results,
	}

	var cb func(url string, latencyMs int64)
	var changed bool

	m.mu.Lock()
	m.summary = summary
	if len(aliveDoH)+len(aliveSmartDNS) > 0 && len(m.sourceSeeds) > 0 {
		aliveKeys := make(map[string]struct{}, len(aliveDoH)+len(aliveSmartDNS))
		for _, st := range aliveDoH {
			aliveKeys[canonicalEndpointKey(st.Kind, st.URL)] = struct{}{}
		}
		for _, st := range aliveSmartDNS {
			aliveKeys[canonicalEndpointKey(st.Kind, st.URL)] = struct{}{}
		}
		pruned := make([]DNSSeedEntry, 0, len(m.sourceSeeds))
		for _, s := range m.sourceSeeds {
			if _, ok := aliveKeys[canonicalEndpointKey(s.Kind, s.URL)]; ok {
				pruned = append(pruned, s)
			}
		}
		m.sourceSeeds = pruned
	}
	if activeSmartDNS != m.lastSmartDNSURL {
		m.lastSmartDNSURL = activeSmartDNS
		cb = m.onSmartDNSChanged
		changed = cb != nil
	}
	m.mu.Unlock()

	if changed {
		cb(activeSmartDNS, activeSmartDNSMs)
	}
	if len(aliveDoH)+len(aliveSmartDNS) > 0 {
		_ = m.saveAlivePoolToDisk(results)
	}

	return m.Summary()
}

func (m *DNSHealthManager) buildProbePool(cfg config.AppConfig) []DNSSeedEntry {
	m.mu.RLock()
	dohSeeds := append([]DNSSeedEntry(nil), m.builtinDoHSeeds...)
	smartSeeds := append([]DNSSeedEntry(nil), m.builtinSmartSeeds...)
	srcSeeds := append([]DNSSeedEntry(nil), m.sourceSeeds...)
	m.mu.RUnlock()

	pool := make([]DNSSeedEntry, 0, len(dohSeeds)+len(smartSeeds)+len(srcSeeds)+len(cfg.CustomDNSURLs)+1)
	indexByKey := make(map[string]int)

	addSeed := func(entry DNSSeedEntry) {
		kind := strings.ToLower(strings.TrimSpace(entry.Kind))
		if kind != "doh" && kind != "smartdns" {
			return
		}
		rawURL := strings.TrimSpace(entry.URL)
		if rawURL == "" {
			return
		}
		u, err := url.Parse(rawURL)
		if err != nil || strings.TrimSpace(u.Host) == "" || strings.TrimSpace(u.Hostname()) == "" {
			return
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && !(scheme == "http" && isLoopbackHost(u.Hostname())) {
			return
		}
		if cfg.IsBlacklistedDNSHost(u.Hostname()) {
			return
		}
		if isFilteringDNSResolverEntry(rawURL, u.Hostname(), entry.Name, "") {
			return
		}

		name := strings.TrimSpace(entry.Name)
		if name == "" {
			name = u.Hostname()
		}

		key := canonicalEndpointKey(kind, rawURL)
		if existingIdx, ok := indexByKey[key]; ok {
			if entry.Custom {
				pool[existingIdx].Custom = true
			}
			return
		}
		indexByKey[key] = len(pool)
		pool = append(pool, DNSSeedEntry{
			URL:    rawURL,
			Name:   name,
			Kind:   kind,
			Custom: entry.Custom,
		})
	}

	for _, s := range dohSeeds {
		addSeed(s)
	}
	for _, s := range smartSeeds {
		addSeed(s)
	}
	for _, s := range srcSeeds {
		addSeed(s)
	}
	for _, raw := range cfg.CustomDNSURLs {
		kind, cleanURL, err := config.NormalizeCustomDNSEntry(raw)
		if err != nil {
			continue
		}
		addSeed(DNSSeedEntry{
			URL:    cleanURL,
			Kind:   kind,
			Custom: true,
		})
	}
	if manual := strings.TrimSpace(cfg.SmartDNSURL); manual != "" {
		if cleanURL, err := config.ValidateSmartDNSURL(manual); err == nil && cleanURL != "" {
			addSeed(DNSSeedEntry{
				URL:    cleanURL,
				Kind:   "smartdns",
				Custom: true,
			})
		}
	}

	return pool
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isValidPublicProbeIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4.IsUnspecified() || ip4.IsLoopback() || ip4.IsPrivate() || ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() || ip4.IsMulticast() {
		return false
	}
	if ip4[0] >= 240 {
		return false
	}
	if cgnatNet.Contains(ip4) || tunBenchNet.Contains(ip4) {
		return false
	}
	return true
}

func (m *DNSHealthManager) queryProbeDomain(ctx context.Context, client *http.Client, seedURL, domain string) (int64, []net.IP, error) {
	txid := uint16(m.txSeq.Add(1))
	if txid == 0 {
		txid = uint16(m.txSeq.Add(1))
	}
	wireQuery := BuildDNSQuery(txid, domain, TypeA)

	pCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(pCtx, http.MethodPost, seedURL, bytes.NewReader(wireQuery))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSResponseBytes))
	if err != nil {
		return 0, nil, err
	}
	if len(body) < 12 {
		return 0, nil, fmt.Errorf("short DNS response (%d bytes)", len(body))
	}
	if binary.BigEndian.Uint16(body[0:2]) != txid {
		return 0, nil, errors.New("DNS transaction ID mismatch")
	}
	if binary.BigEndian.Uint16(body[2:4])&0x8000 == 0 {
		return 0, nil, errors.New("invalid DNS response (QR=0)")
	}
	if rcode := ExtractRCode(body); rcode != RCodeNoError {
		return 0, nil, fmt.Errorf("DNS RCODE %d", rcode)
	}
	ips, _ := ExtractAnswerIPs(body)
	if len(ips) == 0 {
		return 0, nil, errors.New("no valid public IPv4 A record answer")
	}
	for _, ip := range ips {
		if !isValidPublicProbeIPv4(ip) {
			return 0, nil, fmt.Errorf("invalid or sinkholed IPv4 answer %s", ip.String())
		}
	}

	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, ips, nil
}

func shouldRunSinkholeProbe(seedURL string) bool {
	if probeSinkholeTestDomain == "" {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(seedURL))
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "https") && !isLoopbackHost(u.Hostname())
}

func (m *DNSHealthManager) probeEndpoint(ctx context.Context, seed DNSSeedEntry) DNSEndpointStatus {
	checkedAt := time.Now().UTC().Format(time.RFC3339)
	status := DNSEndpointStatus{
		URL:         seed.URL,
		Name:        seed.Name,
		Kind:        seed.Kind,
		Alive:       false,
		LatencyMs:   0,
		LastChecked: checkedAt,
		Custom:      seed.Custom,
	}

	m.mu.RLock()
	client := m.httpClient
	m.mu.RUnlock()

	ms, _, err := m.queryProbeDomain(ctx, client, seed.URL, probeTestDomain)
	if err != nil {
		status.LastError = err.Error()
		return status
	}

	if shouldRunSinkholeProbe(seed.URL) {
		if _, _, sinkErr := m.queryProbeDomain(ctx, client, seed.URL, probeSinkholeTestDomain); sinkErr != nil {
			status.LastError = fmt.Sprintf("sinkhole check (%s): %v", probeSinkholeTestDomain, sinkErr)
			return status
		}
	}

	status.Alive = true
	status.LatencyMs = ms
	status.LastChecked = time.Now().UTC().Format(time.RFC3339)
	return status
}

// RefreshFromSources fetches remote HTTPS DNS catalogs (JSON arrays or newline-separated URLs),
// enforces size/entry limits (256 KB / 64 entries) and rejects RU/BY/CN/IR/KP hosts.
func (m *DNSHealthManager) RefreshFromSources(ctx context.Context, sourceURLs []string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(sourceURLs) == 0 {
		m.mu.Lock()
		m.sourceSeeds = nil
		m.mu.Unlock()
		return nil
	}

	m.mu.RLock()
	client := m.httpClient
	m.mu.RUnlock()

	collected := make([]DNSSeedEntry, 0, maxDNSSourceEntries)
	seen := make(map[string]struct{})
	var errs []string
	succeeded := 0

	for _, rawSrc := range sourceURLs {
		srcURL, err := config.ValidateSmartDNSURL(rawSrc)
		if err != nil || srcURL == "" {
			errs = append(errs, fmt.Sprintf("invalid source URL %q", rawSrc))
			continue
		}
		u, err := url.Parse(srcURL)
		if err != nil || config.IsBlacklistedDNSHost(u.Hostname()) {
			errs = append(errs, fmt.Sprintf("rejected blacklisted source URL %q", rawSrc))
			continue
		}

		fCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		req, err := http.NewRequestWithContext(fCtx, http.MethodGet, srcURL, nil)
		if err != nil {
			cancel()
			errs = append(errs, fmt.Sprintf("%s: %v", srcURL, err))
			continue
		}
		req.Header.Set("User-Agent", "EwwoNet/"+config.Version)

		resp, err := client.Do(req)
		if err != nil {
			cancel()
			errs = append(errs, fmt.Sprintf("%s: %v", srcURL, err))
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			cancel()
			errs = append(errs, fmt.Sprintf("%s: HTTP %d", srcURL, resp.StatusCode))
			continue
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSSourceBytes))
		_ = resp.Body.Close()
		cancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", srcURL, err))
			continue
		}

		succeeded++
		entries := parseDNSSourceBody(body)
		for _, entry := range entries {
			if len(collected) >= maxDNSSourceEntries {
				break
			}
			key := canonicalEndpointKey(entry.Kind, entry.URL)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			collected = append(collected, entry)
		}
		if len(collected) >= maxDNSSourceEntries {
			break
		}
	}

	if succeeded == 0 && len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}

	m.mu.Lock()
	m.sourceSeeds = collected
	m.mu.Unlock()
	return nil
}

func parseDNSSourceBody(body []byte) []DNSSeedEntry {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil
	}

	var out []DNSSeedEntry
	addEntry := func(kind, rawURL, name string) {
		if len(out) >= maxDNSSourceEntries {
			return
		}
		var candidate string
		if kind != "" {
			candidate = strings.ToLower(strings.TrimSpace(kind)) + "|" + strings.TrimSpace(rawURL)
		} else {
			candidate = strings.TrimSpace(rawURL)
		}
		normKind, cleanURL, err := config.NormalizeCustomDNSEntry(candidate)
		if err != nil {
			return
		}
		if u, parseErr := url.Parse(cleanURL); parseErr != nil || isFilteringDNSResolverEntry(cleanURL, u.Hostname(), name, "") {
			return
		}
		displayName := strings.TrimSpace(name)
		if displayName == "" {
			if u, parseErr := url.Parse(cleanURL); parseErr == nil {
				displayName = u.Hostname()
			}
		}
		out = append(out, DNSSeedEntry{
			URL:  cleanURL,
			Name: displayName,
			Kind: normKind,
		})
	}

	if strings.HasPrefix(trimmed, "[") {
		var rawItems []json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &rawItems); err == nil {
			for _, item := range rawItems {
				if len(out) >= maxDNSSourceEntries {
					break
				}
				var strItem string
				if err := json.Unmarshal(item, &strItem); err == nil {
					addEntry("", strItem, "")
					continue
				}
				var objItem DNSSeedEntry
				if err := json.Unmarshal(item, &objItem); err == nil {
					addEntry(objItem.Kind, objItem.URL, objItem.Name)
				}
			}
			return out
		}
	}

	for _, line := range strings.Split(trimmed, "\n") {
		if len(out) >= maxDNSSourceEntries {
			break
		}
		l := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") {
			continue
		}
		addEntry("", l, "")
	}
	return out
}

// Start launches the non-blocking periodic DNS health probe loop (2s initial delay, 15m interval).
func (m *DNSHealthManager) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.RLock()
	needLoad := m.poolPath != "" && !m.poolLoaded
	initDelay := m.initialDelay
	refInterval := m.refreshInterval
	m.mu.RUnlock()
	if needLoad {
		m.loadPoolFromDisk()
	}
	if initDelay <= 0 {
		initDelay = healthInitialDelay
	}
	if refInterval <= 0 {
		refInterval = healthRefreshInterval
	}

	m.lifeMu.Lock()
	if m.running {
		m.lifeMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.running = true
	m.wg.Add(1)
	m.lifeMu.Unlock()

	go func() {
		defer m.wg.Done()
		timer := time.NewTimer(initDelay)
		select {
		case <-runCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		m.refreshAndProbe(runCtx)

		ticker := time.NewTicker(refInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				m.refreshAndProbe(runCtx)
			}
		}
	}()
}

func (m *DNSHealthManager) refreshAndProbe(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	cfg := config.Get()
	if len(cfg.DNSSourceURLs) > 0 {
		_ = m.RefreshFromSources(ctx, cfg.DNSSourceURLs)
	}
	if ctx.Err() != nil {
		return
	}
	summary := m.ProbeAll(ctx)
	if ctx.Err() != nil {
		return
	}
	if summary.AliveDoHCount >= config.TargetDoHNodes && summary.AliveSmartDNSCount >= config.TargetSmartDNSNodes {
		return
	}

	m.mu.RLock()
	lastDisc := m.lastDiscoveryAt
	cooldown := m.discoverCooldown
	m.mu.RUnlock()
	if cooldown <= 0 {
		cooldown = defaultDiscoverCooldown
	}
	if !lastDisc.IsZero() && time.Since(lastDisc) < cooldown {
		return
	}
	_ = m.DiscoverSourcesNow(ctx)
}

// Stop cancels the periodic probe loop and waits for all background goroutines to exit cleanly.
func (m *DNSHealthManager) Stop() {
	m.lifeMu.Lock()
	if !m.running {
		m.lifeMu.Unlock()
		return
	}
	cancel := m.cancel
	m.cancel = nil
	m.running = false
	m.lifeMu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.wg.Wait()

	m.mu.RLock()
	client := m.httpClient
	m.mu.RUnlock()
	if client != nil {
		client.CloseIdleConnections()
	}
}
