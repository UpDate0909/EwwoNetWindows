package manager

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
)

// SetNodeAIVerified updates the cached AIVerified flag for node id across activeNode, Antigravity pool, and pool.
func (m *ProtocolManager) SetNodeAIVerified(id string, verified bool) {
	id = strings.TrimSpace(id)
	if id == "" || m == nil {
		return
	}
	m.mu.Lock()
	m.setNodeAIVerifiedLocked(id, verified)
	m.mu.Unlock()
}

func (m *ProtocolManager) setNodeAIVerifiedLocked(id string, verified bool) {
	id = strings.TrimSpace(id)
	if id == "" || m == nil {
		return
	}
	if m.activeNode != nil && (nodeID(*m.activeNode) == id || nodeID(normalizeNode(*m.activeNode)) == id) {
		m.activeNode.AIVerified = verified
	}
	if m.antigravityActive != nil && (nodeID(*m.antigravityActive) == id || nodeID(normalizeNode(*m.antigravityActive)) == id) {
		m.antigravityActive.AIVerified = verified
	}
	for _, sp := range m.antigravitySpares {
		if sp != nil && (nodeID(*sp) == id || nodeID(normalizeNode(*sp)) == id) {
			sp.AIVerified = verified
		}
	}
	for i := range m.nodes {
		if nodeID(m.nodes[i]) == id || nodeID(normalizeNode(m.nodes[i])) == id {
			m.nodes[i].AIVerified = verified
		}
	}
}

func (m *ProtocolManager) setNodeCleanFlag(
	ensureMap func() map[string]bool,
	setField func(n *harvester.ProxyNode, v *bool),
	id string,
	ok bool,
) {
	id = strings.TrimSpace(id)
	if id == "" || m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureCapabilityMapsLocked()
	targetMap := ensureMap()
	targetMap[id] = ok
	m.forEachMatchingNodeLocked(id, func(n *harvester.ProxyNode) {
		v := ok
		setField(n, &v)
		targetMap[nodeID(*n)] = ok
	})
}

// SetNodeCFClean updates the cached CFClean flag for node id across cfClean map, activeNode, and pool.
func (m *ProtocolManager) SetNodeCFClean(id string, ok bool) {
	m.setNodeCleanFlag(
		func() map[string]bool { return m.cfClean },
		func(n *harvester.ProxyNode, v *bool) { n.CFClean = v },
		id,
		ok,
	)
}

func (m *ProtocolManager) forEachMatchingNodeLocked(id string, fn func(n *harvester.ProxyNode)) {
	matches := func(n *harvester.ProxyNode) bool {
		return n != nil && (nodeID(*n) == id || nodeID(normalizeNode(*n)) == id)
	}
	if matches(m.activeNode) {
		fn(m.activeNode)
	}
	if matches(m.antigravityActive) {
		fn(m.antigravityActive)
	}
	for _, sp := range m.antigravitySpares {
		if matches(sp) {
			fn(sp)
		}
	}
	for i := range m.nodes {
		if matches(&m.nodes[i]) {
			fn(&m.nodes[i])
		}
	}
}

// SetNodeAIGeoBlocked updates the cached AIGeoBlocked flag for node id across aiGeoBlockedMap,
// activeNode, Antigravity pool, and pool.
func (m *ProtocolManager) SetNodeAIGeoBlocked(id string, blocked bool) {
	id = strings.TrimSpace(id)
	if id == "" || m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureCapabilityMapsLocked()
	m.aiGeoBlockedMap[id] = blocked
	m.forEachMatchingNodeLocked(id, func(n *harvester.ProxyNode) {
		v := blocked
		n.AIGeoBlocked = &v
		m.aiGeoBlockedMap[nodeID(*n)] = blocked
	})
}

// SetNodeGoogleClean updates the cached GoogleClean flag for node id across googleClean map, activeNode, and pool.
func (m *ProtocolManager) SetNodeGoogleClean(id string, ok bool) {
	m.setNodeCleanFlag(
		func() map[string]bool { return m.googleClean },
		func(n *harvester.ProxyNode, v *bool) { n.GoogleClean = v },
		id,
		ok,
	)
}

// SetNodeClaudeClean updates the cached ClaudeClean flag for node id across claudeClean map, activeNode, and pool.
func (m *ProtocolManager) SetNodeClaudeClean(id string, ok bool) {
	m.setNodeCleanFlag(
		func() map[string]bool { return m.claudeClean },
		func(n *harvester.ProxyNode, v *bool) { n.ClaudeClean = v },
		id,
		ok,
	)
}

// SetNodeOpenAIClean updates the cached OpenAIClean flag for node id across openaiClean map, activeNode, and pool.
func (m *ProtocolManager) SetNodeOpenAIClean(id string, ok bool) {
	m.setNodeCleanFlag(
		func() map[string]bool { return m.openaiClean },
		func(n *harvester.ProxyNode, v *bool) { n.OpenAIClean = v },
		id,
		ok,
	)
}

// SetNodeGeminiClean updates the cached GeminiClean flag for node id across geminiClean map, activeNode, and pool.
func (m *ProtocolManager) SetNodeGeminiClean(id string, ok bool) {
	m.setNodeCleanFlag(
		func() map[string]bool { return m.geminiClean },
		func(n *harvester.ProxyNode, v *bool) { n.GeminiClean = v },
		id,
		ok,
	)
}

// CapabilitySummary returns real measured capability counts across active alive nodes in the pool:
// udpVerified (UDPSupported == true), cfClean (CFClean == true), and aiClean
// (Antigravity/Gemini-allowed nodes where AIVerified is true AND CFClean/GoogleClean are nil or true).
func (m *ProtocolManager) CapabilitySummary() (udpVerified int, cfClean int, aiClean int) {
	if m == nil {
		return 0, 0, 0
	}
	cfg := config.Get()
	m.mu.RLock()
	defer m.mu.RUnlock()

	seenIDs := make(map[string]struct{}, len(m.nodes))
	for _, raw := range m.nodes {
		n := normalizeNode(raw)
		m.hydrateNodeCapabilitiesLocked(&n)
		if !n.IsAlive || strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if isNodePolicyBanned(n, cfg) {
			continue
		}
		id := nodeID(n)
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(id) {
			continue
		}
		if isPlainHTTP(n) && !m.isCustomNodeLocked(n, cfg) {
			continue
		}
		if _, dup := seenIDs[id]; dup {
			continue
		}
		seenIDs[id] = struct{}{}

		if n.UDPSupported != nil && *n.UDPSupported {
			udpVerified++
		}
		if n.CFClean != nil && *n.CFClean {
			cfClean++
		}
		if isAntigravityCountryAllowed(n.CountryCode) && !isHTTPProxyProtocol(n.Protocol) && !isPlainHTTP(n) && !isAIGeoBlockedNode(n) && n.AIVerified && (n.CFClean == nil || *n.CFClean) && (n.GoogleClean == nil || *n.GoogleClean) {
			aiClean++
		}
	}
	return udpVerified, cfClean, aiClean
}

// ProbePoolCloudflareClean probes candidates with CFClean == nil (up to maxNodes, concurrency <= 6)
// using checker.ProbeNodeCloudflareClean, storing *bool on candidates and manager pool via SetNodeCFClean.
func (m *ProtocolManager) ProbePoolCloudflareClean(ctx context.Context, candidates []harvester.ProxyNode, maxNodes, concurrency int) int {
	return m.ProbePoolCloudflareCleanWithFn(ctx, candidates, maxNodes, concurrency, checker.ProbeNodeCloudflareClean)
}

// ProbePoolCloudflareCleanWithFn probes candidates with CFClean == nil using probeFn (up to maxNodes, concurrency <= 6)
// and updates both candidates and manager pool without discarding valid proxies.
func (m *ProtocolManager) ProbePoolCloudflareCleanWithFn(
	ctx context.Context,
	candidates []harvester.ProxyNode,
	maxNodes, concurrency int,
	probeFn func(context.Context, harvester.ProxyNode, checker.E2EDialFunc, time.Duration) error,
) int {
	return m.probePoolCleanFlagWithFn(
		ctx,
		candidates,
		maxNodes,
		concurrency,
		probeFn,
		checker.ProbeNodeCloudflareClean,
		defaultCFCleanProbeTimeout,
		func(n *harvester.ProxyNode) *bool { return n.CFClean },
		func(n *harvester.ProxyNode, ok bool) {
			v := ok
			n.CFClean = &v
		},
		m.SetNodeCFClean,
	)
}

// ProbePoolGoogleClean probes candidates with GoogleClean == nil (up to maxNodes, concurrency <= 6)
// using checker.ProbeNodeGoogleSearchClean + checker.ProbeNodeGoogleGeoCountry, storing *bool on candidates and manager pool via SetNodeGoogleClean.
func (m *ProtocolManager) ProbePoolGoogleClean(ctx context.Context, candidates []harvester.ProxyNode, maxNodes, concurrency int) int {
	return m.ProbePoolGoogleCleanWithFn(ctx, candidates, maxNodes, concurrency, probeGoogleSearchAndGeoCountry)
}

func probeGoogleSearchAndGeoCountry(ctx context.Context, node harvester.ProxyNode, dialFn checker.E2EDialFunc, timeout time.Duration) error {
	if err := checker.ProbeNodeGoogleGeoCountry(ctx, node, dialFn, timeout); err != nil {
		return err
	}
	return checker.ProbeNodeGoogleSearchClean(ctx, node, dialFn, timeout)
}

// ProbePoolGoogleCleanWithFn probes candidates with GoogleClean == nil using probeFn (up to maxNodes, concurrency <= 6)
// and updates both candidates and manager pool without discarding valid proxies.
func (m *ProtocolManager) ProbePoolGoogleCleanWithFn(
	ctx context.Context,
	candidates []harvester.ProxyNode,
	maxNodes, concurrency int,
	probeFn func(context.Context, harvester.ProxyNode, checker.E2EDialFunc, time.Duration) error,
) int {
	return m.probePoolCleanFlagWithFn(
		ctx,
		candidates,
		maxNodes,
		concurrency,
		probeFn,
		checker.ProbeNodeGoogleSearchClean,
		defaultGoogleCleanProbeTimeout,
		func(n *harvester.ProxyNode) *bool { return n.GoogleClean },
		func(n *harvester.ProxyNode, ok bool) {
			v := ok
			n.GoogleClean = &v
		},
		m.SetNodeGoogleClean,
	)
}

// ProbePoolClaudeClean probes candidates with ClaudeClean == nil (up to maxNodes, concurrency <= 6)
// using checker.ProbeNodeClaudeClean, storing *bool on candidates and manager pool via SetNodeClaudeClean.
func (m *ProtocolManager) ProbePoolClaudeClean(ctx context.Context, candidates []harvester.ProxyNode, maxNodes, concurrency int) int {
	return m.ProbePoolClaudeCleanWithFn(ctx, candidates, maxNodes, concurrency, checker.ProbeNodeClaudeClean)
}

// ProbePoolClaudeCleanWithFn probes candidates with ClaudeClean == nil using probeFn (up to maxNodes, concurrency <= 6).
func (m *ProtocolManager) ProbePoolClaudeCleanWithFn(
	ctx context.Context,
	candidates []harvester.ProxyNode,
	maxNodes, concurrency int,
	probeFn func(context.Context, harvester.ProxyNode, checker.E2EDialFunc, time.Duration) error,
) int {
	return m.probePoolCleanFlagWithFn(
		ctx,
		candidates,
		maxNodes,
		concurrency,
		probeFn,
		checker.ProbeNodeClaudeClean,
		defaultClaudeCleanProbeTimeout,
		func(n *harvester.ProxyNode) *bool { return n.ClaudeClean },
		func(n *harvester.ProxyNode, ok bool) {
			v := ok
			n.ClaudeClean = &v
		},
		m.SetNodeClaudeClean,
	)
}

// ProbePoolOpenAIClean probes candidates with OpenAIClean == nil (up to maxNodes, concurrency <= 6)
// using checker.ProbeNodeOpenAIClean, storing *bool on candidates and manager pool via SetNodeOpenAIClean.
func (m *ProtocolManager) ProbePoolOpenAIClean(ctx context.Context, candidates []harvester.ProxyNode, maxNodes, concurrency int) int {
	return m.ProbePoolOpenAICleanWithFn(ctx, candidates, maxNodes, concurrency, checker.ProbeNodeOpenAIClean)
}

// ProbePoolOpenAICleanWithFn probes candidates with OpenAIClean == nil using probeFn (up to maxNodes, concurrency <= 6).
func (m *ProtocolManager) ProbePoolOpenAICleanWithFn(
	ctx context.Context,
	candidates []harvester.ProxyNode,
	maxNodes, concurrency int,
	probeFn func(context.Context, harvester.ProxyNode, checker.E2EDialFunc, time.Duration) error,
) int {
	return m.probePoolCleanFlagWithFn(
		ctx,
		candidates,
		maxNodes,
		concurrency,
		probeFn,
		checker.ProbeNodeOpenAIClean,
		defaultOpenAICleanProbeTimeout,
		func(n *harvester.ProxyNode) *bool { return n.OpenAIClean },
		func(n *harvester.ProxyNode, ok bool) {
			v := ok
			n.OpenAIClean = &v
		},
		m.SetNodeOpenAIClean,
	)
}

// ProbePoolGeminiClean probes candidates with GeminiClean == nil (up to maxNodes, concurrency <= 6)
// using checker.ProbeNodeGeminiClean, storing *bool on candidates and manager pool via SetNodeGeminiClean.
func (m *ProtocolManager) ProbePoolGeminiClean(ctx context.Context, candidates []harvester.ProxyNode, maxNodes, concurrency int) int {
	return m.ProbePoolGeminiCleanWithFn(ctx, candidates, maxNodes, concurrency, checker.ProbeNodeGeminiClean)
}

// ProbePoolGeminiCleanWithFn probes candidates with GeminiClean == nil using probeFn (up to maxNodes, concurrency <= 6).
func (m *ProtocolManager) ProbePoolGeminiCleanWithFn(
	ctx context.Context,
	candidates []harvester.ProxyNode,
	maxNodes, concurrency int,
	probeFn func(context.Context, harvester.ProxyNode, checker.E2EDialFunc, time.Duration) error,
) int {
	return m.probePoolCleanFlagWithFn(
		ctx,
		candidates,
		maxNodes,
		concurrency,
		probeFn,
		checker.ProbeNodeGeminiClean,
		defaultGeminiCleanProbeTimeout,
		func(n *harvester.ProxyNode) *bool { return n.GeminiClean },
		func(n *harvester.ProxyNode, ok bool) {
			v := ok
			n.GeminiClean = &v
		},
		m.SetNodeGeminiClean,
	)
}

func (m *ProtocolManager) probePoolCleanFlagWithFn(
	ctx context.Context,
	candidates []harvester.ProxyNode,
	maxNodes, concurrency int,
	probeFn func(context.Context, harvester.ProxyNode, checker.E2EDialFunc, time.Duration) error,
	defaultProbeFn func(context.Context, harvester.ProxyNode, checker.E2EDialFunc, time.Duration) error,
	timeout time.Duration,
	getFlag func(*harvester.ProxyNode) *bool,
	setCandidateFlag func(*harvester.ProxyNode, bool),
	setManagerFlag func(string, bool),
) int {
	if len(candidates) == 0 {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if probeFn == nil {
		probeFn = defaultProbeFn
	}
	if maxNodes <= 0 || maxNodes > len(candidates) {
		maxNodes = len(candidates)
	}
	if concurrency <= 0 || concurrency > 6 {
		concurrency = 6
	}

	cfg := config.Get()
	type cleanJob struct {
		origIdx int
		node    harvester.ProxyNode
	}
	var jobs []cleanJob

	for i := range candidates {
		norm := normalizeNode(candidates[i])
		id := nodeID(norm)
		if cur := getFlag(&candidates[i]); cur != nil {
			setManagerFlag(id, *cur)
			continue
		}
		if !norm.IsAlive || strings.TrimSpace(norm.Host) == "" || norm.Port <= 0 || norm.Port > 65535 {
			continue
		}
		if isNodePolicyBanned(norm, cfg) {
			continue
		}
		if checker.Tombstones.IsTombstoned(norm.Host) || checker.Tombstones.IsTombstoned(id) {
			continue
		}
		if isPlainHTTP(norm) && !m.isCustomNode(norm, cfg) {
			continue
		}
		jobs = append(jobs, cleanJob{
			origIdx: i,
			node:    norm,
		})
	}

	if len(jobs) > 0 && ctx.Err() == nil {
		speedFailed := m.snapshotSpeedFailed(time.Now())
		sort.SliceStable(jobs, func(i, j int) bool {
			a, b := jobs[i].node, jobs[j].node
			if sfA, sfB := speedFailed[nodeID(a)], speedFailed[nodeID(b)]; sfA != sfB {
				return !sfA
			}
			if a.E2EVerified != b.E2EVerified {
				return a.E2EVerified
			}
			if a.AIVerified != b.AIVerified {
				return a.AIVerified
			}
			agA := isAntigravityCountryAllowed(a.CountryCode)
			agB := isAntigravityCountryAllowed(b.CountryCode)
			if agA != agB {
				return agA
			}
			ri := cfg.GetCountryPriorityRank(a.CountryCode)
			rj := cfg.GetCountryPriorityRank(b.CountryCode)
			if ri != rj {
				return ri < rj
			}
			return compareNodesByLatency(a, b)
		})
		if len(jobs) > maxNodes {
			jobs = jobs[:maxNodes]
		}
		if concurrency > len(jobs) {
			concurrency = len(jobs)
		}

		var (
			resMu     sync.Mutex
			wg        sync.WaitGroup
			results   = make([]bool, len(jobs))
			probed    = make([]bool, len(jobs))
			geoBanned = make([]bool, len(jobs))
		)
		sem := make(chan struct{}, concurrency)
		dialFn := func(dCtx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
			return m.DialNode(dCtx, node, targetAddr)
		}

		for idx, job := range jobs {
			wg.Add(1)
			go func(jIdx int, n harvester.ProxyNode) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				if ctx.Err() != nil {
					return
				}

				pCtx, pCancel := withAttemptTimeout(ctx, timeout)
				err := probeFn(pCtx, n, dialFn, timeout)
				pCancel()
				if err != nil && ctx.Err() != nil {
					return
				}
				isGeoBan := errors.Is(err, checker.ErrGoogleGeoBanned) || errors.Is(err, checker.ErrGeminiGeoBlocked)
				resMu.Lock()
				probed[jIdx] = true
				results[jIdx] = (err == nil)
				geoBanned[jIdx] = isGeoBan
				resMu.Unlock()
			}(idx, job.node)
		}
		waitGroupWithContext(ctx, &wg, 2*time.Second)

		resMu.Lock()
		probedSnap := append([]bool(nil), probed...)
		resultsSnap := append([]bool(nil), results...)
		geoSnap := append([]bool(nil), geoBanned...)
		resMu.Unlock()

		for jIdx, job := range jobs {
			if !probedSnap[jIdx] {
				continue
			}
			ok := resultsSnap[jIdx]
			setCandidateFlag(&candidates[job.origIdx], ok)
			setManagerFlag(nodeID(job.node), ok)
			if geoSnap[jIdx] {
				blocked := true
				candidates[job.origIdx].AIGeoBlocked = &blocked
				m.SetNodeAIGeoBlocked(nodeID(job.node), true)
			}
		}
	}

	cleanCount := 0
	for i := range candidates {
		if cur := getFlag(&candidates[i]); cur != nil && *cur {
			cleanCount++
		}
	}
	return cleanCount
}

// AntigravityAllowedSummary returns the count of alive, non-blacklisted, Antigravity-allowed
// nodes and distinct Antigravity-allowed countries currently in the pool.
func (m *ProtocolManager) AntigravityAllowedSummary() (nodeCount int, countryCount int) {
	cfg := config.Get()
	m.mu.RLock()
	defer m.mu.RUnlock()

	seenIDs := make(map[string]struct{}, len(m.nodes))
	countries := make(map[string]struct{})
	for _, raw := range m.nodes {
		n := normalizeNode(raw)
		m.hydrateNodeCapabilitiesLocked(&n)
		if !n.IsAlive || strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if isNodePolicyBanned(n, cfg) {
			continue
		}
		if !isAntigravityCountryAllowed(n.CountryCode) || isAIGeoBlockedNode(n) {
			continue
		}
		id := nodeID(n)
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(id) {
			continue
		}
		if isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) {
			continue
		}
		if n.BrowserVerified && !n.E2EVerified && !m.isCustomNodeLocked(n, cfg) {
			continue
		}
		if _, dup := seenIDs[id]; dup {
			continue
		}
		seenIDs[id] = struct{}{}
		nodeCount++
		countries[n.CountryCode] = struct{}{}
	}
	return nodeCount, len(countries)
}

// FastLatencyCount returns the count of alive, E2EVerified, non-banned, non-tombstoned nodes
// in the pool whose measured PingMs is > 0 and <= maxPingMs.
func (m *ProtocolManager) FastLatencyCount(maxPingMs int) int {
	if m == nil || maxPingMs <= 0 {
		return 0
	}
	cfg := config.Get()
	m.mu.RLock()
	defer m.mu.RUnlock()

	seenIDs := make(map[string]struct{}, len(m.nodes))
	count := 0
	for _, raw := range m.nodes {
		n := normalizeNode(raw)
		if !n.IsAlive || !n.E2EVerified || strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if isNodePolicyBanned(n, cfg) {
			continue
		}
		id := nodeID(n)
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(id) {
			continue
		}
		if isPlainHTTP(n) && !m.isCustomNodeLocked(n, cfg) {
			continue
		}
		if _, dup := seenIDs[id]; dup {
			continue
		}
		seenIDs[id] = struct{}{}
		if n.PingMs > 0 && n.PingMs <= maxPingMs {
			count++
		}
	}
	return count
}

// ResetEgressCache clears any cached external egress IP and country detection result.
func (m *ProtocolManager) ResetEgressCache() {
	m.egressMu.Lock()
	m.egressNodeID = ""
	m.egressIP = ""
	m.egressCountry = ""
	m.egressFlag = ""
	m.egressAt = time.Time{}
	m.egressMu.Unlock()
}

// ProbeEgressIP queries a real IP echo endpoint through the active proxy node and caches
// the actual external IP and country code. Returns an error on failure (never fake values).
func (m *ProtocolManager) ProbeEgressIP(ctx context.Context) (ip, countryCode, flag string, err error) {
	active := m.GetActiveNode()
	if active == nil {
		active = m.SelectBestNode(config.Get().SelectedCountry)
	}
	if active == nil {
		return "", "", "", errors.New("manager: no active proxy node for egress probe")
	}

	activeID := nodeID(*active)

	m.egressMu.RLock()
	if m.egressNodeID == activeID && m.egressIP != "" && time.Since(m.egressAt) < defaultEgressCacheTTL {
		ip, countryCode, flag = m.egressIP, m.egressCountry, m.egressFlag
		m.egressMu.RUnlock()
		return ip, countryCode, flag, nil
	}
	m.egressMu.RUnlock()

	m.mu.RLock()
	urls := append([]string(nil), m.probeURLs...)
	m.mu.RUnlock()

	probeCtx, cancel := withAttemptTimeout(ctx, defaultEgressProbeTimeout)
	defer cancel()

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
			return m.DialNode(dCtx, *active, addr)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   defaultEgressProbeTimeout,
	}

	var lastErr error
	for _, rawURL := range urls {
		req, reqErr := http.NewRequestWithContext(probeCtx, http.MethodGet, rawURL, nil)
		if reqErr != nil {
			lastErr = reqErr
			continue
		}
		req.Header.Set("User-Agent", "EwwoNet/"+config.Version)
		req.Header.Set("Accept", "application/json")

		resp, doErr := client.Do(req)
		if doErr != nil {
			lastErr = doErr
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("egress probe %s returned HTTP %d", rawURL, resp.StatusCode)
			continue
		}

		parsedIP, parsedCC, parseErr := parseEgressResponse(body)
		if parseErr != nil {
			lastErr = parseErr
			continue
		}
		parsedCC = strings.ToUpper(strings.TrimSpace(parsedCC))
		if parsedCC == "UK" {
			parsedCC = "GB"
		}
		if parsedCC == "" {
			lastErr = fmt.Errorf("egress probe %s omitted country code", rawURL)
			continue
		}
		if config.IsCountryBanned(parsedCC) {
			m.updateNodeEgress(activeID, parsedIP, parsedCC, checker.CountryCodeToFlag(parsedCC))
			m.RotateNode(activeID)
			return "", "", "", fmt.Errorf("manager: proxy exit country %s is blacklisted", parsedCC)
		}

		resolvedFlag := checker.CountryCodeToFlag(parsedCC)
		m.updateNodeEgress(activeID, parsedIP, parsedCC, resolvedFlag)

		cur := m.GetActiveNode()
		if cur == nil || nodeID(*cur) != activeID {
			return parsedIP, parsedCC, resolvedFlag, nil
		}

		m.egressMu.Lock()
		m.egressNodeID = activeID
		m.egressIP = parsedIP
		m.egressCountry = parsedCC
		m.egressFlag = resolvedFlag
		m.egressAt = time.Now()
		m.egressMu.Unlock()

		return parsedIP, parsedCC, resolvedFlag, nil
	}

	if lastErr == nil {
		lastErr = errors.New("manager: egress probe failed with no available endpoints")
	}
	return "", "", "", lastErr
}

func parseEgressResponse(body []byte) (string, string, error) {
	ip, cc, err := checker.ParseGeoIPJSON(body)
	if err != nil {
		return "", "", fmt.Errorf("manager: %w", err)
	}
	return ip, cc, nil
}

func (m *ProtocolManager) updateNodeEgress(id, ip, cc, flag string) {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if cc == "UK" {
		cc = "GB"
	}
	banned := cc != "" && config.IsCountryBanned(cc)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeNode != nil && nodeID(*m.activeNode) == id {
		m.activeNode.EgressIP = ip
		if banned {
			m.activeNode.CountryCode = cc
			m.activeNode.IsAlive = false
			m.activeNode.E2EVerified = false
		} else if cc != "" {
			// Real GeoIP detection always supersedes guessed remark/URL country metadata.
			m.activeNode.CountryCode = cc
			m.activeNode.CountryName = checker.GetCountryName(cc)
			m.activeNode.Flag = flag
		}
	}
	for i := range m.nodes {
		if nodeID(m.nodes[i]) == id {
			m.nodes[i].EgressIP = ip
			if banned {
				m.nodes[i].CountryCode = cc
				m.nodes[i].IsAlive = false
				m.nodes[i].E2EVerified = false
			} else if cc != "" {
				m.nodes[i].CountryCode = cc
				m.nodes[i].CountryName = checker.GetCountryName(cc)
				m.nodes[i].Flag = flag
			}
		}
	}
}
