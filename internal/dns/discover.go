package dns

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/perf"
)

const (
	defaultGitHubDNSSearchURL = "https://api.github.com/search/repositories?q=dns-over-https+OR+doh+resolvers+stars:%3E5&sort=updated&order=desc&per_page=8"
	discoverConcurrency       = 3
	maxDiscoveryCandidates    = 32
	defaultDiscoverCooldown   = 10 * time.Minute
	maxDiscoveryCatalogBytes  = 512 * 1024
	discoveryFetchTimeout     = 6 * time.Second
)

var (
	githubDNSDiscoveryURL    = defaultGitHubDNSSearchURL
	githubDNSContentsBaseURL = "https://api.github.com"
)

// PublicDNSSourceURLs returns curated resilient raw lists and wikis of public DoH and SmartDNS resolvers.
func PublicDNSSourceURLs() []string {
	return []string{
		"https://raw.githubusercontent.com/wiki/curl/curl/DNS-over-HTTPS.md",
		"https://cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers@master/v3/public-resolvers.md",
		"https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md",
	}
}

// SetPoolPath configures the disk persistence path (e.g. data/working_dns_pool.json) for discovered
// DoH and SmartDNS entries and immediately loads any valid cached entries from disk.
func (m *DNSHealthManager) SetPoolPath(path string) {
	trimmed := strings.TrimSpace(path)
	m.mu.Lock()
	m.poolPath = trimmed
	m.poolLoaded = false
	m.mu.Unlock()
	if trimmed != "" {
		m.loadPoolFromDisk()
	}
}

// SetDiscoverySourcesForTest overrides the curated discovery catalog URLs for deterministic testing.
func (m *DNSHealthManager) SetDiscoverySourcesForTest(urls []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.discoverySources = append([]string(nil), urls...)
	m.discoverySourcesSet = true
}

// SetIntervalsForTest overrides periodic probe and discovery cooldown intervals for unit testing.
func (m *DNSHealthManager) SetIntervalsForTest(initialDelay, refreshInterval, discoverCooldown time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if initialDelay > 0 {
		m.initialDelay = initialDelay
	}
	if refreshInterval > 0 {
		m.refreshInterval = refreshInterval
	}
	if discoverCooldown > 0 {
		m.discoverCooldown = discoverCooldown
	}
}

func (m *DNSHealthManager) loadPoolFromDisk() {
	m.mu.RLock()
	path := m.poolPath
	m.mu.RUnlock()
	if path == "" {
		return
	}

	data, err := os.ReadFile(path)
	if err != nil {
		m.mu.Lock()
		m.poolLoaded = true
		m.mu.Unlock()
		return
	}

	var entries []DNSSeedEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		m.mu.Lock()
		m.poolLoaded = true
		m.mu.Unlock()
		return
	}

	cfg := config.Get()
	valid := make([]DNSSeedEntry, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		kind := strings.ToLower(strings.TrimSpace(entry.Kind))
		if kind != "doh" && kind != "smartdns" {
			continue
		}
		rawURL := strings.TrimSpace(entry.URL)
		u, parseErr := url.Parse(rawURL)
		if parseErr != nil || strings.TrimSpace(u.Hostname()) == "" {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && !(scheme == "http" && isLoopbackHost(u.Hostname())) {
			continue
		}
		if cfg.IsBlacklistedDNSHost(u.Hostname()) || IsRussianDomain(u.Hostname()) {
			continue
		}
		if isBannedDNSProviderEntry(rawURL, u.Hostname(), entry.Name, "", "") ||
			isFilteringDNSResolverEntry(rawURL, u.Hostname(), entry.Name, "") {
			continue
		}
		if ip := net.ParseIP(strings.Trim(u.Hostname(), "[]")); ip != nil && !ip.IsLoopback() && !isValidPublicProbeIPv4(ip) {
			continue
		}
		key := canonicalEndpointKey(kind, rawURL)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		urlKey := canonicalDNSURL(rawURL)
		if _, dupURL := seen[urlKey]; dupURL {
			continue
		}
		seen[urlKey] = struct{}{}
		name := strings.TrimSpace(entry.Name)
		if name == "" {
			name = u.Hostname()
		}
		valid = append(valid, DNSSeedEntry{
			URL:    rawURL,
			Name:   name,
			Kind:   kind,
			Custom: entry.Custom,
		})
	}

	m.mu.Lock()
	existing := make(map[string]struct{}, len(m.sourceSeeds))
	for _, s := range m.sourceSeeds {
		existing[canonicalEndpointKey(s.Kind, s.URL)] = struct{}{}
	}
	for _, s := range valid {
		k := canonicalEndpointKey(s.Kind, s.URL)
		if _, ok := existing[k]; !ok {
			existing[k] = struct{}{}
			m.sourceSeeds = append(m.sourceSeeds, s)
		}
	}
	m.poolLoaded = true
	m.mu.Unlock()
}

func (m *DNSHealthManager) saveAlivePoolToDisk(endpoints []DNSEndpointStatus) error {
	m.mu.RLock()
	path := m.poolPath
	m.mu.RUnlock()
	if path == "" {
		return nil
	}

	alive := make([]DNSSeedEntry, 0, len(endpoints))
	seen := make(map[string]struct{}, len(endpoints))
	for _, st := range endpoints {
		if !st.Alive || st.Custom {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(st.Kind))
		if kind != "doh" && kind != "smartdns" {
			continue
		}
		if u, pErr := url.Parse(st.URL); pErr != nil || cfgIsBannedDNSSeed(u.Hostname(), st.URL, st.Name) {
			continue
		}
		key := canonicalEndpointKey(kind, st.URL)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		urlKey := canonicalDNSURL(st.URL)
		if _, dupURL := seen[urlKey]; dupURL {
			continue
		}
		seen[urlKey] = struct{}{}
		alive = append(alive, DNSSeedEntry{
			URL:  st.URL,
			Name: st.Name,
			Kind: kind,
		})
	}
	if len(alive) == 0 {
		return nil
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create dns pool dir %s: %w", dir, err)
	}
	payload, err := json.MarshalIndent(alive, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal dns pool: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".working_dns_pool_*.tmp")
	if err != nil {
		return fmt.Errorf("create temp dns pool: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// DiscoverSourcesNow fetches curated public DoH/SmartDNS lists and GitHub Search API fallback,
// extracts non-blacklisted public endpoints (capped <= 32 candidates, concurrency = 3),
// verifies each with real wire DNS A-record probes (rejecting poison/bogon answers),
// merges live discoveries into the active pool, and persists surviving entries to SetPoolPath.
func (m *DNSHealthManager) DiscoverSourcesNow(ctx context.Context) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return 0
	}

	m.discoverMu.Lock()
	defer m.discoverMu.Unlock()

	m.mu.Lock()
	m.lastDiscoveryAt = time.Now()
	client := m.httpClient
	srcURLs := append([]string(nil), m.discoverySources...)
	srcSet := m.discoverySourcesSet
	curSummary := m.summary
	m.mu.Unlock()

	if !srcSet {
		srcURLs = PublicDNSSourceURLs()
	}

	cfg := config.Get()
	curPool := m.buildProbePool(cfg)
	known := make(map[string]struct{}, len(curPool))
	for _, s := range curPool {
		known[canonicalEndpointKey(s.Kind, s.URL)] = struct{}{}
	}

	probeBatch := func(cands []DNSSeedEntry) ([]DNSSeedEntry, []DNSEndpointStatus) {
		if len(cands) == 0 || ctx.Err() != nil {
			return nil, nil
		}
		probed := make([]DNSEndpointStatus, len(cands))
		workers := perf.Global().DNSDiscoverConcurrency()
		if workers < discoverConcurrency {
			workers = discoverConcurrency
		}
		if workers > len(cands) {
			workers = len(cands)
		}
		sem := make(chan struct{}, workers)
		var wg sync.WaitGroup
		for i, entry := range cands {
			wg.Add(1)
			go func(idx int, seed DNSSeedEntry) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				probed[idx] = m.probeEndpoint(ctx, seed)
			}(i, entry)
		}
		wg.Wait()

		var entries []DNSSeedEntry
		var statuses []DNSEndpointStatus
		for _, st := range probed {
			if st.Alive {
				statuses = append(statuses, st)
				entries = append(entries, DNSSeedEntry{
					URL:  st.URL,
					Name: st.Name,
					Kind: st.Kind,
				})
			}
		}
		return entries, statuses
	}

	collectFrom := func(fetchFn func(func(DNSSeedEntry))) ([]DNSSeedEntry, []DNSSeedEntry) {
		var (
			candMu     sync.Mutex
			dohCands   []DNSSeedEntry
			smartCands []DNSSeedEntry
			seenCands  = make(map[string]struct{})
		)
		addCandidate := func(entry DNSSeedEntry) {
			key := canonicalEndpointKey(entry.Kind, entry.URL)
			if _, exists := known[key]; exists {
				return
			}
			candMu.Lock()
			defer candMu.Unlock()
			if _, seen := seenCands[key]; seen {
				return
			}
			seenCands[key] = struct{}{}
			if entry.Kind == "smartdns" {
				smartCands = append(smartCands, entry)
			} else if entry.Kind == "doh" {
				dohCands = append(dohCands, entry)
			}
		}
		fetchFn(addCandidate)
		candMu.Lock()
		defer candMu.Unlock()
		return dohCands, smartCands
	}

	totalAdded := 0
	probedCount := 0

	// 1. Fetch curated public DoH/SmartDNS lists with low concurrency (conc = 3) and probe up to cap.
	needDoH := curSummary.AliveDoHCount < config.TargetDoHNodes
	needSmart := curSummary.AliveSmartDNSCount < config.TargetSmartDNSNodes
	dohCands, smartCands := collectFrom(func(emit func(DNSSeedEntry)) {
		m.fetchCatalogURLs(ctx, client, srcURLs, cfg, emit)
	})
	curatedBatch := selectDiscoveryCandidates(dohCands, smartCands, needDoH, needSmart, maxDiscoveryCandidates)
	for _, c := range curatedBatch {
		known[canonicalEndpointKey(c.Kind, c.URL)] = struct{}{}
	}
	probedCount += len(curatedBatch)
	if entries, statuses := probeBatch(curatedBatch); len(entries) > 0 {
		totalAdded += m.mergeDiscoveredResults(cfg, entries, statuses)
	}

	// 2. GitHub Search API fallback only if quotas are still unmet after curated probe.
	afterCurated := m.Summary()
	needDoH = afterCurated.AliveDoHCount < config.TargetDoHNodes
	needSmart = afterCurated.AliveSmartDNSCount < config.TargetSmartDNSNodes
	remainingBudget := maxDiscoveryCandidates - probedCount
	if ctx.Err() == nil && remainingBudget > 0 && (needDoH || needSmart) {
		ghDoH, ghSmart := collectFrom(func(emit func(DNSSeedEntry)) {
			m.discoverFromGitHubSearch(ctx, client, cfg, emit)
		})
		ghBatch := selectDiscoveryCandidates(ghDoH, ghSmart, needDoH, needSmart, remainingBudget)
		if entries, statuses := probeBatch(ghBatch); len(entries) > 0 {
			totalAdded += m.mergeDiscoveredResults(cfg, entries, statuses)
		}
	}

	if totalAdded > 0 {
		_ = m.saveAlivePoolToDisk(m.Summary().Endpoints)
	}
	return totalAdded
}

func selectDiscoveryCandidates(dohCands, smartCands []DNSSeedEntry, needDoH, needSmart bool, capLimit int) []DNSSeedEntry {
	if capLimit <= 0 {
		return nil
	}
	out := make([]DNSSeedEntry, 0, capLimit)
	if needSmart && !needDoH {
		for _, c := range smartCands {
			if len(out) >= capLimit {
				return out
			}
			out = append(out, c)
		}
		for _, c := range dohCands {
			if len(out) >= capLimit {
				return out
			}
			out = append(out, c)
		}
		return out
	}

	// Interleave SmartDNS and DoH so a large DoH markdown file never crowds out SmartDNS candidates.
	i, j := 0, 0
	for len(out) < capLimit && (i < len(smartCands) || j < len(dohCands)) {
		if i < len(smartCands) {
			out = append(out, smartCands[i])
			i++
			if len(out) >= capLimit {
				break
			}
		}
		if j < len(dohCands) {
			out = append(out, dohCands[j])
			j++
		}
	}
	return out
}

func (m *DNSHealthManager) mergeDiscoveredResults(cfg config.AppConfig, aliveEntries []DNSSeedEntry, aliveStatuses []DNSEndpointStatus) int {
	var (
		cb        func(url string, latencyMs int64)
		changed   bool
		activeURL string
		activeMs  int64
		added     int
	)

	m.mu.Lock()
	seedKeys := make(map[string]struct{}, len(m.sourceSeeds))
	for _, s := range m.sourceSeeds {
		seedKeys[canonicalEndpointKey(s.Kind, s.URL)] = struct{}{}
	}
	for _, s := range aliveEntries {
		k := canonicalEndpointKey(s.Kind, s.URL)
		if _, exists := seedKeys[k]; !exists {
			seedKeys[k] = struct{}{}
			m.sourceSeeds = append(m.sourceSeeds, s)
			added++
		}
	}

	byKey := make(map[string]DNSEndpointStatus, len(m.summary.Endpoints)+len(aliveStatuses))
	order := make([]string, 0, len(m.summary.Endpoints)+len(aliveStatuses))
	for _, st := range m.summary.Endpoints {
		k := canonicalEndpointKey(st.Kind, st.URL)
		if _, ok := byKey[k]; !ok {
			order = append(order, k)
		}
		byKey[k] = st
	}
	for _, st := range aliveStatuses {
		k := canonicalEndpointKey(st.Kind, st.URL)
		if _, ok := byKey[k]; !ok {
			order = append(order, k)
		}
		byKey[k] = st
	}

	merged := make([]DNSEndpointStatus, 0, len(order))
	for _, k := range order {
		merged = append(merged, byKey[k])
	}
	sort.SliceStable(merged, func(i, j int) bool {
		if merged[i].Alive != merged[j].Alive {
			return merged[i].Alive
		}
		if merged[i].Alive && merged[i].LatencyMs != merged[j].LatencyMs {
			return merged[i].LatencyMs < merged[j].LatencyMs
		}
		if merged[i].Kind != merged[j].Kind {
			return merged[i].Kind < merged[j].Kind
		}
		return merged[i].URL < merged[j].URL
	})

	var aliveDoH []DNSEndpointStatus
	aliveSmartCount := 0
	for _, st := range merged {
		if !st.Alive {
			continue
		}
		switch st.Kind {
		case "doh":
			aliveDoH = append(aliveDoH, st)
		case "smartdns":
			aliveSmartCount++
		}
	}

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
	}

	activeURL, activeMs = selectSmartDNSFromEndpoints(merged, cfg.SmartDNSURL, cfg.AutoSmartDNS)
	m.summary = DNSHealthSummary{
		ActiveDoHURL:       activeDoHURL,
		ActiveDoHMs:        activeDoHMs,
		ActiveSmartDNS:     activeURL,
		ActiveSmartDNSMs:   activeMs,
		AliveDoHCount:      len(aliveDoH),
		AliveSmartDNSCount: aliveSmartCount,
		Endpoints:          merged,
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
	return added
}

func (m *DNSHealthManager) fetchCatalogURLs(ctx context.Context, client *http.Client, urls []string, cfg config.AppConfig, emit func(DNSSeedEntry)) {
	if len(urls) == 0 || client == nil {
		return
	}
	sem := make(chan struct{}, discoverConcurrency)
	var wg sync.WaitGroup

	for _, rawURL := range urls {
		srcURL := strings.TrimSpace(rawURL)
		if srcURL == "" {
			continue
		}
		u, err := url.Parse(srcURL)
		if err != nil || strings.TrimSpace(u.Hostname()) == "" {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && !(scheme == "http" && isLoopbackHost(u.Hostname())) {
			continue
		}
		if cfg.IsBlacklistedDNSHost(u.Hostname()) {
			continue
		}

		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			body, err := fetchCatalogBody(ctx, client, target, "")
			if err != nil || len(body) == 0 {
				return
			}
			for _, entry := range parseDiscoveredDNSCatalog(body, cfg) {
				emit(entry)
			}
		}(srcURL)
	}
	wg.Wait()
}

func fetchCatalogBody(ctx context.Context, client *http.Client, targetURL, acceptHeader string) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, discoveryFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "EwwoNet/"+config.Version)
	if acceptHeader != "" {
		req.Header.Set("Accept", acceptHeader)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryCatalogBytes))
}

type ghDNSRepoSearchResp struct {
	Items []struct {
		FullName      string `json:"full_name"`
		DefaultBranch string `json:"default_branch"`
	} `json:"items"`
}

type ghDNSContentItem struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Type        string `json:"type"`
	DownloadURL string `json:"download_url"`
}

func resolveGitHubDNSContentsBase(searchURL, explicitBase string) string {
	if explicitBase != "https://api.github.com" {
		return strings.TrimRight(explicitBase, "/")
	}
	if searchURL != defaultGitHubDNSSearchURL {
		if u, err := url.Parse(searchURL); err == nil && u.Scheme != "" && u.Host != "" && isLoopbackHost(u.Hostname()) {
			return u.Scheme + "://" + u.Host
		}
	}
	return strings.TrimRight(explicitBase, "/")
}

func (m *DNSHealthManager) discoverFromGitHubSearch(ctx context.Context, client *http.Client, cfg config.AppConfig, emit func(DNSSeedEntry)) {
	searchURL := strings.TrimSpace(githubDNSDiscoveryURL)
	if searchURL == "" || client == nil {
		return
	}
	u, err := url.Parse(searchURL)
	if err != nil || strings.TrimSpace(u.Hostname()) == "" {
		return
	}
	if cfg.IsBlacklistedDNSHost(u.Hostname()) {
		return
	}

	body, err := fetchCatalogBody(ctx, client, searchURL, "application/vnd.github+json")
	if err != nil || len(body) == 0 {
		return
	}

	var searchResp ghDNSRepoSearchResp
	if err := json.Unmarshal(body, &searchResp); err != nil || len(searchResp.Items) == 0 {
		// Support plain/JSON list response if a mirror/test serves catalog entries directly.
		for _, entry := range parseDiscoveredDNSCatalog(body, cfg) {
			emit(entry)
		}
		return
	}

	contentsBase := resolveGitHubDNSContentsBase(searchURL, githubDNSContentsBaseURL)
	limitRepos := len(searchResp.Items)
	if limitRepos > 5 {
		limitRepos = 5
	}

	var fileURLs []string
	var urlMu sync.Mutex
	sem := make(chan struct{}, discoverConcurrency)
	var wg sync.WaitGroup

	for _, repo := range searchResp.Items[:limitRepos] {
		full := strings.TrimSpace(repo.FullName)
		if full == "" {
			continue
		}
		wg.Add(1)
		go func(repoFull string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			apiURL := contentsBase + "/repos/" + repoFull + "/contents"
			cBody, cErr := fetchCatalogBody(ctx, client, apiURL, "application/vnd.github+json")
			if cErr != nil || len(cBody) == 0 {
				return
			}
			var items []ghDNSContentItem
			if json.Unmarshal(cBody, &items) != nil {
				return
			}
			for _, item := range items {
				if item.Type != "file" || strings.TrimSpace(item.DownloadURL) == "" {
					continue
				}
				lowerName := strings.ToLower(item.Name)
				if strings.Contains(lowerName, "license") || strings.Contains(lowerName, "changelog") {
					continue
				}
				if strings.HasSuffix(lowerName, ".md") || strings.HasSuffix(lowerName, ".txt") || strings.HasSuffix(lowerName, ".json") {
					dl := strings.TrimSpace(item.DownloadURL)
					if parsed, pErr := url.Parse(dl); pErr == nil && !cfg.IsBlacklistedDNSHost(parsed.Hostname()) {
						urlMu.Lock()
						fileURLs = append(fileURLs, dl)
						urlMu.Unlock()
					}
				}
			}
		}(full)
	}
	wg.Wait()

	if len(fileURLs) > 0 && ctx.Err() == nil {
		if len(fileURLs) > 12 {
			fileURLs = fileURLs[:12]
		}
		m.fetchCatalogURLs(ctx, client, fileURLs, cfg, emit)
	}
}

var bannedDNSProviderTokens = []string{
	"alidns", "aliyun", "alibaba", "dnspod", "tencent", "baidu", "bytedns", "bytedance",
	"qihoo", "360dns", "114dns", "rubyfish", "tsinghua", "cnnic",
	"yandex", "rambler", "skydns", "rostelecom", "beltelecom", "byfly",
	"shecan", "403.online", "begzar", "electrotm", "radargame", "shatel",
}

var bannedDNSIPPrefixes = []string{
	"223.5.5.", "223.6.6.", "119.29.29.", "114.114.114.", "180.76.76.",
	"123.184.198.", "8.129.", "139.129.", "39.103.", "120.55.", "182.40.",
	"77.88.8.", "178.22.122.", "185.51.200.",
}

func isBannedDNSCountryMeta(country string) bool {
	c := strings.TrimSpace(country)
	if c == "" {
		return false
	}
	upper := strings.ToUpper(c)
	if config.IsCountryBanned(upper) {
		return true
	}
	lower := strings.ToLower(c)
	for _, kw := range []string{"china", "russia", "russian", "belarus", "iran", "north korea", "dprk"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isBannedDNSProviderEntry(rawURL, host, name, contextLine, country string) bool {
	if isBannedDNSCountryMeta(country) {
		return true
	}
	h := cleanHost(host)
	for _, pfx := range bannedDNSIPPrefixes {
		if strings.HasPrefix(h, pfx) {
			return true
		}
	}
	combined := strings.ToLower(rawURL + " " + h + " " + name + " " + contextLine)
	for _, tok := range bannedDNSProviderTokens {
		if strings.Contains(combined, tok) {
			return true
		}
	}
	return false
}

func cfgIsBannedDNSSeed(host, rawURL, name string) bool {
	cfg := config.Get()
	if cfg.IsBlacklistedDNSHost(host) || IsRussianDomain(host) || (!isLoopbackHost(host) && IsLocalOrLAN(host)) {
		return true
	}
	if isBannedDNSProviderEntry(rawURL, host, name, "", "") {
		return true
	}
	return isFilteringDNSResolverEntry(rawURL, host, name, "")
}

var filteringDNSIPs = map[string]struct{}{
	"94.140.14.14":         {}, // AdGuard Default (ad/tracker blocking)
	"94.140.15.15":         {}, // AdGuard Default Secondary (ad/tracker blocking)
	"94.140.14.15":         {}, // AdGuard Family
	"94.140.15.16":         {}, // AdGuard Family Secondary
	"2a10:50c0::ad1:ff":    {}, // AdGuard Default IPv6
	"2a10:50c0::ad2:ff":    {}, // AdGuard Default IPv6
	"2a10:50c0::bad1:ff":   {}, // AdGuard Family IPv6
	"2a10:50c0::bad2:ff":   {}, // AdGuard Family IPv6
	"1.1.1.2":              {}, // Cloudflare Malware Blocking
	"1.0.0.2":              {}, // Cloudflare Malware Blocking
	"1.1.1.3":              {}, // Cloudflare Family
	"1.0.0.3":              {}, // Cloudflare Family
	"2606:4700:4700::1112": {},
	"2606:4700:4700::1002": {},
	"2606:4700:4700::1113": {},
	"2606:4700:4700::1003": {},
}

var unfilteredAdGuardHosts = map[string]struct{}{
	"94.140.14.140":              {},
	"94.140.14.141":              {},
	"2a10:50c0::1:ff":            {},
	"2a10:50c0::2:ff":            {},
	"unfiltered.adguard-dns.com": {},
	"dns-unfiltered.adguard.com": {},
}

var filteringDNSPathSegments = map[string]struct{}{
	"p1": {}, "p2": {}, "p3": {},
	"family": {}, "security": {}, "adblock": {}, "ad-block": {}, "adblocks": {},
	"adfilter": {}, "ads": {}, "noads": {}, "malware": {}, "parental": {},
	"child": {}, "children": {}, "kids": {}, "safe": {}, "safesearch": {},
	"protect": {}, "protected": {}, "tracking": {}, "tracker": {}, "trackers": {},
	"antivirus": {}, "phishing": {}, "adult": {}, "social": {}, "gambling": {},
	"base": {}, "extended": {},
}

func isFilteringDNSResolverEntry(rawURL, host, name, contextLine string) bool {
	h := cleanHost(host)
	urlPath := ""
	if parsed, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
		if h == "" {
			h = cleanHost(parsed.Hostname())
		}
		urlPath = strings.ToLower(parsed.Path)
	}

	if ip := net.ParseIP(h); ip != nil {
		if _, bannedIP := filteringDNSIPs[strings.ToLower(ip.String())]; bannedIP {
			return true
		}
	}

	_, isUnfilteredAdGuard := unfilteredAdGuardHosts[h]
	if strings.Contains(h, "adguard") && !isUnfilteredAdGuard {
		return true
	}
	if h == "adfilter.net" || strings.HasSuffix(h, ".adfilter.net") ||
		h == "canadianshield.cira.ca" || strings.HasSuffix(h, ".canadianshield.cira.ca") ||
		h == "cleanbrowsing.org" || strings.HasSuffix(h, ".cleanbrowsing.org") ||
		h == "nextdns.io" || strings.HasSuffix(h, ".nextdns.io") ||
		h == "security.cloudflare-dns.com" || h == "family.cloudflare-dns.com" ||
		strings.HasPrefix(h, "security.") || strings.Contains(h, ".security.") {
		return true
	}
	if (h == "mullvad.net" || strings.HasSuffix(h, ".mullvad.net")) &&
		h != "dns.mullvad.net" && h != "doh.mullvad.net" {
		return true
	}
	if strings.HasSuffix(h, ".joindns4.eu") && h != "unfiltered.joindns4.eu" {
		return true
	}

	for _, tok := range []string{
		"adblock", "adfilter", "family", "parental", "malware",
		"cleanbrowsing", "nextdns", "ahadns", "rethinkdns", "dnsforge",
	} {
		if strings.Contains(h, tok) {
			return true
		}
	}

	if urlPath != "" {
		for _, seg := range strings.Split(urlPath, "/") {
			if seg == "" {
				continue
			}
			if _, bannedSeg := filteringDNSPathSegments[seg]; bannedSeg {
				return true
			}
			if seg == "all" && strings.Contains(h, "mullvad") {
				return true
			}
		}
		if strings.Contains(h, "controld.com") {
			trimmedPath := strings.TrimSuffix(urlPath, "/")
			if trimmedPath != "/p0" && trimmedPath != "/uncensored" && trimmedPath != "/dns-query" {
				return true
			}
		}
		cleanPath := strings.ReplaceAll(urlPath, "unfiltered", "")
		for _, tok := range []string{"adblock", "adfilter", "family", "parental", "malware", "security", "cleanbrowsing", "nextdns", "adguard"} {
			if strings.Contains(cleanPath, tok) {
				return true
			}
		}
	}

	meta := strings.ToLower(name + " " + contextLine)
	for _, safePhrase := range []string{
		"non-filtering", "non filtering", "no filtering", "no-filtering", "not filtering", "without filtering",
		"no adblock", "no ad-block", "no ad blocking", "no ad-blocking", "no adblocking",
		"no ads", "no-ads", "without ads", "no malware", "no-malware", "without malware",
		"no tracking", "no trackers", "no parental", "no family",
		"unfiltered",
	} {
		meta = strings.ReplaceAll(meta, safePhrase, " ")
	}
	if !isUnfilteredAdGuard && strings.Contains(meta, "adguard") {
		return true
	}
	for _, tok := range []string{
		"adblock", "ad-block", "ad block", "adblocking", "ad-blocking", "ad blocking",
		"adfilter", "ad-filter", "blocks ads", "block ads", "block-ads",
		"ad/tracker", "ads/trackers", "ad and tracker", "ads and trackers",
		"blocks malware", "block malware", "block-malware", "anti-malware", "malware",
		"family", "parental", "cleanbrowsing", "nextdns", "canadianshield",
		"cira-protected", "cira-family", "cira-private",
		"tracker blocking", "tracker-blocking", "blocks trackers",
		"mullvad-adblock", "mullvad-base", "mullvad-extended", "mullvad-family", "mullvad-all",
		"child-safe", "safe search", "safesearch", "security filter",
	} {
		if strings.Contains(meta, tok) {
			return true
		}
	}
	return false
}

func isValidDiscoveredDNSHost(host string, cfg config.AppConfig) bool {
	h := cleanHost(host)
	if h == "" {
		return false
	}
	if cfg.IsBlacklistedDNSHost(h) || IsRussianDomain(h) || IsLocalOrLAN(h) {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		if !isValidPublicProbeIPv4(ip) {
			// Also reject non-IPv4 unspecified/loopback/private/link-local/multicast.
			if ip.To4() != nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				return false
			}
		}
	}
	return true
}

func isKnownUnmarkedDNSPath(rawPath string) bool {
	p := strings.ToLower(strings.TrimSpace(rawPath))
	if p == "" || p == "/" {
		return false
	}
	knownExact := []string{
		"/dns-query", "/doh", "/query", "/resolve",
		"/p0",
		"/uncensored", "/unfiltered",
	}
	for _, k := range knownExact {
		if p == k || p == k+"/" || strings.HasPrefix(p, k+"/") {
			return true
		}
	}
	return strings.Contains(p, "/dns-query")
}

func isSmartDNSHintText(rawURL, contextLine string) bool {
	combined := strings.ToLower(rawURL + " " + contextLine)
	if strings.Contains(combined, "family") || strings.Contains(combined, "child") {
		return false
	}
	// Do not auto-promote plain free DoH filters (e.g. ControlD /p0 or AdGuard /unfiltered)
	// unless the catalog entry explicitly declares SmartDNS or geo-unblocking support.
	for _, kw := range []string{"smartdns", "smart-dns", "comss", "unblock"} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

var nonResolverDocHosts = map[string]struct{}{
	"github.com":                {},
	"raw.githubusercontent.com": {},
	"cdn.jsdelivr.net":          {},
	"ietf.org":                  {},
	"www.ietf.org":              {},
	"datatracker.ietf.org":      {},
	"rfc-editor.org":            {},
	"www.rfc-editor.org":        {},
	"wikipedia.org":             {},
	"en.wikipedia.org":          {},
	"curl.se":                   {},
}

func cleanDiscoveredURLToken(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "`\"'<>()[]{}")
	if idx := strings.IndexByte(s, '{'); idx > 0 {
		s = s[:idx]
	}
	s = strings.TrimRight(s, ".,;:!?\"'`)]}>")
	return strings.TrimSpace(s)
}

func parseDiscoveredDNSCatalog(body []byte, cfg config.AppConfig) []DNSSeedEntry {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil
	}

	var out []DNSSeedEntry
	seen := make(map[string]struct{})
	addCandidate := func(explicitKind, rawURL, name, contextLine string) {
		if len(out) >= maxDNSSourceEntries {
			return
		}
		cleanURL := cleanDiscoveredURLToken(rawURL)
		if cleanURL == "" {
			return
		}
		u, err := url.Parse(cleanURL)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" {
			return
		}
		host := cleanHost(u.Hostname())
		if !isValidDiscoveredDNSHost(host, cfg) {
			return
		}
		if isBannedDNSProviderEntry(cleanURL, host, name, contextLine, "") ||
			isFilteringDNSResolverEntry(cleanURL, host, name, contextLine) {
			return
		}

		kind := strings.ToLower(strings.TrimSpace(explicitKind))
		if kind == "" {
			if _, isDoc := nonResolverDocHosts[host]; isDoc {
				return
			}
			if !isKnownUnmarkedDNSPath(u.Path) {
				return
			}
			if isSmartDNSHintText(cleanURL, contextLine) {
				kind = "smartdns"
			} else {
				kind = "doh"
			}
		} else if kind != "doh" && kind != "smartdns" {
			return
		}

		canon := canonicalDNSURL(cleanURL)
		key := canonicalEndpointKey(kind, canon)
		if _, ok := seen[key]; ok {
			return
		}
		if _, dupURL := seen[canon]; dupURL {
			return
		}
		seen[key] = struct{}{}
		seen[canon] = struct{}{}

		displayName := strings.TrimSpace(name)
		if displayName == "" {
			displayName = host
		}
		out = append(out, DNSSeedEntry{
			URL:  cleanURL,
			Name: displayName,
			Kind: kind,
		})
	}

	parseEntryString := func(raw, contextLine string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		if idx := strings.IndexByte(s, '|'); idx > 0 {
			prefix := strings.ToLower(strings.TrimSpace(s[:idx]))
			if prefix == "doh" || prefix == "smartdns" {
				addCandidate(prefix, s[idx+1:], "", contextLine)
				return
			}
		}
		addCandidate("", s, "", contextLine)
	}

	// 1. JSON array or object wrapper.
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		if entries, ok := tryParseJSONDNSCatalog([]byte(trimmed)); ok {
			for _, e := range entries {
				if e.Kind != "" {
					addCandidate(e.Kind, e.URL, e.Name, e.Name)
				} else {
					parseEntryString(e.URL, e.Name)
				}
			}
			return out
		}
	}

	// 2. TXT, Markdown tables, Markdown links, and DNSCrypt sdns:// stamps.
	currentHeading := ""
	for _, rawLine := range strings.Split(trimmed, "\n") {
		if len(out) >= maxDNSSourceEntries {
			break
		}
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if !strings.Contains(line, "https://") {
				currentHeading = strings.TrimSpace(strings.TrimLeft(line, "#"))
				continue
			}
		}

		rowName := currentHeading
		if strings.Contains(line, "|") {
			cols := strings.Split(line, "|")
			for _, col := range cols {
				c := strings.TrimSpace(col)
				if c == "" || strings.HasPrefix(c, "-") || strings.HasPrefix(c, ":") || strings.Contains(c, "https://") {
					continue
				}
				c = strings.Trim(c, "*_`[]")
				if c != "" && !strings.EqualFold(c, "doh") && !strings.EqualFold(c, "smartdns") {
					rowName = c
					break
				}
			}
		}

		// Handle explicit "doh|https://..." or "smartdns|https://..." lines cleanly.
		if strings.HasPrefix(strings.ToLower(line), "doh|") || strings.HasPrefix(strings.ToLower(line), "smartdns|") {
			parseEntryString(line, line)
			continue
		}

		// Decode DNSCrypt DoH sdns:// stamps if present.
		if idx := strings.Index(line, "sdns://"); idx >= 0 {
			token := extractDelimitedToken(line[idx:])
			if stampURL, ok := parseSDNSDoHStamp(token); ok {
				addCandidate("", stampURL, rowName, line+" "+rowName)
			}
		}

		// Scan all https:// URLs on the line (handles Markdown tables, [text](url), bare URLs).
		rest := line
		for {
			idx := strings.Index(strings.ToLower(rest), "https://")
			if idx < 0 {
				break
			}
			token := extractDelimitedToken(rest[idx:])
			addCandidate("", token, rowName, line+" "+rowName)
			advance := idx + len("https://")
			if len(token) > len("https://") {
				advance = idx + len(token)
			}
			if advance >= len(rest) {
				break
			}
			rest = rest[advance:]
		}
	}
	return out
}

func tryParseJSONDNSCatalog(data []byte) ([]DNSSeedEntry, bool) {
	var rawItems []json.RawMessage
	if err := json.Unmarshal(data, &rawItems); err == nil {
		return parseJSONSeedItems(rawItems), true
	}
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return nil, false
	}
	var collected []DNSSeedEntry
	matchedKey := false
	for _, key := range []string{"endpoints", "resolvers", "doh", "smartdns", "servers", "items"} {
		rawVal, ok := wrapper[key]
		if !ok {
			continue
		}
		var items []json.RawMessage
		if json.Unmarshal(rawVal, &items) != nil {
			continue
		}
		matchedKey = true
		defaultKind := ""
		if key == "doh" || key == "smartdns" {
			defaultKind = key
		}
		for _, item := range parseJSONSeedItems(items) {
			if item.Kind == "" {
				item.Kind = defaultKind
			}
			collected = append(collected, item)
		}
	}
	return collected, matchedKey
}

func parseJSONSeedItems(rawItems []json.RawMessage) []DNSSeedEntry {
	out := make([]DNSSeedEntry, 0, len(rawItems))
	for _, item := range rawItems {
		var strItem string
		if json.Unmarshal(item, &strItem) == nil && strings.TrimSpace(strItem) != "" {
			out = append(out, DNSSeedEntry{URL: strItem})
			continue
		}
		var obj struct {
			URL         string `json:"url"`
			Endpoint    string `json:"endpoint"`
			Server      string `json:"server"`
			Name        string `json:"name"`
			Kind        string `json:"kind"`
			Country     string `json:"country"`
			CountryCode string `json:"country_code"`
			CC          string `json:"cc"`
			Location    string `json:"location"`
		}
		if json.Unmarshal(item, &obj) == nil {
			u := strings.TrimSpace(obj.URL)
			if u == "" {
				u = strings.TrimSpace(obj.Endpoint)
			}
			if u == "" {
				u = strings.TrimSpace(obj.Server)
			}
			if isBannedDNSCountryMeta(obj.Country) || isBannedDNSCountryMeta(obj.CountryCode) ||
				isBannedDNSCountryMeta(obj.CC) || isBannedDNSCountryMeta(obj.Location) {
				continue
			}
			if u != "" {
				out = append(out, DNSSeedEntry{
					URL:  u,
					Name: strings.TrimSpace(obj.Name),
					Kind: strings.TrimSpace(obj.Kind),
				})
			}
		}
	}
	return out
}

func extractDelimitedToken(s string) string {
	end := len(s)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n', '|', ')', ']', '>', '`', '"', '\'', '<':
			end = i
			return s[:end]
		}
	}
	return s[:end]
}

// parseSDNSDoHStamp decodes a DNSCrypt v2 DNS Stamp with protocol byte 0x02 (DoH).
func parseSDNSDoHStamp(stamp string) (string, bool) {
	if !strings.HasPrefix(stamp, "sdns://") {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(stamp, "sdns://"))
	if err != nil || len(raw) < 12 || raw[0] != 0x02 {
		return "", false
	}
	pos := 9 // 1B proto + 8B properties

	// LP(addr)
	if pos >= len(raw) {
		return "", false
	}
	addrLen := int(raw[pos])
	pos += 1 + addrLen
	if pos > len(raw) {
		return "", false
	}

	// VLP(hashes)
	for {
		if pos >= len(raw) {
			return "", false
		}
		b := int(raw[pos])
		hashLen := b & 0x7f
		pos += 1 + hashLen
		if pos > len(raw) {
			return "", false
		}
		if b&0x80 == 0 {
			break
		}
	}

	// LP(hostname)
	if pos >= len(raw) {
		return "", false
	}
	hostLen := int(raw[pos])
	pos++
	if pos+hostLen > len(raw) {
		return "", false
	}
	host := strings.TrimSpace(string(raw[pos : pos+hostLen]))
	pos += hostLen

	// LP(path)
	if pos >= len(raw) {
		return "", false
	}
	pathLen := int(raw[pos])
	pos++
	if pos+pathLen > len(raw) {
		return "", false
	}
	path := strings.TrimSpace(string(raw[pos : pos+pathLen]))
	if host == "" {
		return "", false
	}
	if path == "" {
		path = "/dns-query"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return "https://" + host + path, true
}
