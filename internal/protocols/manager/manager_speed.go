package manager

import (
	"context"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"sort"
	"strings"
	"sync"
	"time"
)

func (m *ProtocolManager) updateNodeSpeed(id string, mbps float64) {
	if m == nil {
		return
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	if mbps > 0 {
		m.updateNodeBidirectionalSpeed(id, mbps, 0)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forEachMatchingNodeLocked(id, func(n *harvester.ProxyNode) {
		n.SpeedMbps = mbps
	})
}

func (m *ProtocolManager) updateNodeBidirectionalSpeed(id string, downMbps, upMbps float64) {
	if m == nil {
		return
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	cfg := config.Get()
	sel := normalizeSelectedCountry(cfg)
	now := time.Now()
	promoteToTier0 := false

	m.mu.Lock()
	if m.speedMap == nil {
		m.speedMap = make(map[string]float64)
	}
	if m.uploadMap == nil {
		m.uploadMap = make(map[string]float64)
	}
	if downMbps > 0 {
		m.speedMap[id] = downMbps
		delete(m.speedFailCooldown, id)
	}
	if upMbps > 0 {
		m.uploadMap[id] = upMbps
	}
	activeWasNonTier0 := m.activeNode != nil && !isBidirectionalTier0Node(*m.activeNode)
	activeComfortSticky := m.activeNode != nil && sel == "AUTO" && IsComfortNode(*m.activeNode) && !m.isNodeInCooldownLocked(*m.activeNode, now)
	m.forEachMatchingNodeLocked(id, func(n *harvester.ProxyNode) {
		if downMbps > 0 {
			n.SpeedMbps = downMbps
			m.speedMap[nodeID(*n)] = downMbps
		}
		if upMbps > 0 {
			n.UploadMbps = upMbps
			m.uploadMap[nodeID(*n)] = upMbps
		}
		if activeWasNonTier0 && isBidirectionalTier0Node(*n) && n.IsAlive && n.E2EVerified &&
			!isNodePolicyBanned(*n, cfg) && !m.isInCooldownLocked(nodeID(*n), now) &&
			(sel == "AUTO" || strings.EqualFold(n.CountryCode, sel)) &&
			(!activeComfortSticky || n.PingMs <= config.TargetMaxPingMs) {
			promoteToTier0 = true
		}
	})
	m.mu.Unlock()

	if promoteToTier0 {
		m.SelectBestNode(sel)
	}
}

func (m *ProtocolManager) recordNodeSpeedFailure(id string, now time.Time) {
	if m == nil || strings.TrimSpace(id) == "" {
		return
	}
	m.mu.Lock()
	m.recordNodeSpeedFailureLocked(id, now)
	m.mu.Unlock()
}

func (m *ProtocolManager) recordNodeSpeedFailureLocked(id string, now time.Time) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	if m.speedFailCooldown == nil {
		m.speedFailCooldown = make(map[string]time.Time)
	}
	m.speedFailCooldown[id] = now
	if len(m.speedFailCooldown) > 1000 {
		for k, ts := range m.speedFailCooldown {
			if now.Sub(ts) >= defaultSpeedFailCooldown {
				delete(m.speedFailCooldown, k)
			}
		}
	}
}

// IsNodeSpeedFailed reports whether node id is currently in the 10-minute speed-probe failure cooldown.
func (m *ProtocolManager) IsNodeSpeedFailed(id string) bool {
	if m == nil {
		return false
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isNodeSpeedFailedLocked(id, now)
}

func (m *ProtocolManager) isNodeSpeedFailedLocked(id string, now time.Time) bool {
	if len(m.speedFailCooldown) == 0 || id == "" {
		return false
	}
	failedAt, ok := m.speedFailCooldown[id]
	if !ok {
		return false
	}
	if now.Sub(failedAt) >= defaultSpeedFailCooldown {
		delete(m.speedFailCooldown, id)
		return false
	}
	return true
}

func (m *ProtocolManager) snapshotSpeedFailedLocked(now time.Time) map[string]bool {
	if len(m.speedFailCooldown) == 0 {
		return nil
	}
	out := make(map[string]bool, len(m.speedFailCooldown))
	for id, failedAt := range m.speedFailCooldown {
		if now.Sub(failedAt) >= defaultSpeedFailCooldown {
			delete(m.speedFailCooldown, id)
			continue
		}
		out[id] = true
	}
	return out
}

func (m *ProtocolManager) snapshotSpeedFailed(now time.Time) map[string]bool {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	out := m.snapshotSpeedFailedLocked(now)
	m.mu.Unlock()
	return out
}

// SpeedSummary returns counts of alive non-blacklisted nodes meeting TargetMinSpeedMbps (>= 15 Mbps)
// and nodes with any measured SpeedMbps > 0.
func (m *ProtocolManager) SpeedSummary() (fast15Count int, measuredCount int) {
	if m == nil {
		return 0, 0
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
		if _, dup := seenIDs[id]; dup {
			continue
		}
		seenIDs[id] = struct{}{}
		if n.SpeedMbps > 0 {
			measuredCount++
			if n.SpeedMbps >= config.TargetMinSpeedMbps {
				fast15Count++
			}
		}
	}
	return fast15Count, measuredCount
}

// BidirectionalSpeedSummary returns counts of alive non-blacklisted nodes meeting Strict Tier 0
// (>=15 Mbps down & >=15 Mbps up, PingMs 1..500ms), non-Tier-0 usable emergency nodes (>=1.5 Mbps),
// and total nodes with any measured throughput.
func (m *ProtocolManager) BidirectionalSpeedSummary() (tier0Count, emergencyCount, measuredCount int) {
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
		if _, dup := seenIDs[id]; dup {
			continue
		}
		seenIDs[id] = struct{}{}
		if n.SpeedMbps > 0 || n.UploadMbps > 0 {
			measuredCount++
			if isBidirectionalTier0Node(n) {
				tier0Count++
			} else if !isMeasuredSlowTurtle(n) && n.SpeedMbps >= config.EmergencyMinSpeedMbps && (n.UploadMbps <= 0 || n.UploadMbps >= config.EmergencyMinSpeedMbps) {
				emergencyCount++
			}
		}
	}
	return tier0Count, emergencyCount, measuredCount
}

// ComfortSpeedSummary returns counts of unique alive, non-banned, non-tombstoned, non-cooldown
// nodes across Tier-0 (isBidirectionalTier0Node), Comfort (non-Tier0 IsComfortNode), and Emergency
// (non-Tier0, non-Comfort, hasUsableMeasuredSpeed && !isMeasuredSlowTurtle).
func (m *ProtocolManager) ComfortSpeedSummary() (tier0Count, comfortCount, emergencyCount int) {
	if m == nil {
		return 0, 0, 0
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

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
		if m.isNodeInCooldownLocked(n, now) {
			continue
		}
		if _, dup := seenIDs[id]; dup {
			continue
		}
		seenIDs[id] = struct{}{}
		switch {
		case isBidirectionalTier0Node(n):
			tier0Count++
		case IsComfortNode(n):
			comfortCount++
		case hasUsableMeasuredSpeed(n) && !isMeasuredSlowTurtle(n):
			emergencyCount++
		}
	}
	return tier0Count, comfortCount, emergencyCount
}

// ProbePoolSpeed measures real bidirectional throughput (Mbps) for unmeasured candidates (SpeedMbps <= 0)
// and missing UploadMbps on existing >=15 Mbps fast-download nodes up to maxNodes with capped concurrency (<= 3),
// updating both candidates and the manager pool. Sub-15 Mbps nodes are preserved as emergency backups.
func (m *ProtocolManager) ProbePoolSpeed(ctx context.Context, candidates []harvester.ProxyNode, maxNodes, concurrency int) int {
	return m.ProbePoolSpeedWithFn(ctx, candidates, maxNodes, concurrency, nil)
}

// ProbePoolSpeedWithFn is the testable speed-probing implementation accepting a custom benchmark callback.
func (m *ProtocolManager) ProbePoolSpeedWithFn(
	ctx context.Context,
	candidates []harvester.ProxyNode,
	maxNodes, concurrency int,
	benchFn func(context.Context, harvester.ProxyNode) float64,
) int {
	if len(candidates) == 0 {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	customBench := benchFn != nil
	if maxNodes <= 0 || maxNodes > len(candidates) {
		maxNodes = len(candidates)
	}
	if concurrency <= 0 || concurrency > 3 {
		concurrency = 3
	}

	type speedJob struct {
		origIdx    int
		node       harvester.ProxyNode
		uploadOnly bool
	}

	cfg := config.Get()
	now := time.Now()
	m.mu.RLock()
	dlURL := m.benchmarkURL
	upURL := m.uploadBenchmarkURL
	m.mu.RUnlock()
	skipUploadOnlyForLoopback := !customBench && shouldSkipDefaultExternalUpload(dlURL, upURL)

	var jobs []speedJob
	for i := range candidates {
		norm := normalizeNode(candidates[i])
		if !norm.IsAlive || strings.TrimSpace(norm.Host) == "" || norm.Port <= 0 || norm.Port > 65535 {
			continue
		}
		if isNodePolicyBanned(norm, cfg) {
			continue
		}
		if isPlainHTTP(norm) && !m.isCustomNode(norm, cfg) {
			continue
		}
		id := nodeID(norm)
		if checker.Tombstones.IsTombstoned(norm.Host) || checker.Tombstones.IsTombstoned(id) {
			continue
		}
		if m.isNodeInCooldown(norm, now) || m.IsNodeSpeedFailed(id) {
			continue
		}
		needsUploadBackfill := !customBench && !skipUploadOnlyForLoopback && norm.SpeedMbps >= config.TargetMinSpeedMbps && norm.UploadMbps <= 0
		if norm.SpeedMbps > 0 && !needsUploadBackfill {
			continue
		}
		jobs = append(jobs, speedJob{
			origIdx:    i,
			node:       norm,
			uploadOnly: needsUploadBackfill,
		})
	}

	if len(jobs) > 0 && ctx.Err() == nil {
		isDeprioritizedSpeedQUIC := func(n harvester.ProxyNode) bool {
			if !isQUICProxyProtocol(n.Protocol) {
				return false
			}
			cfOK := n.CFClean != nil && *n.CFClean
			pingOK := n.PingMs > 0 && n.PingMs <= config.TargetMaxPingMs
			return !(cfOK && pingOK)
		}
		sort.SliceStable(jobs, func(i, j int) bool {
			if jobs[i].uploadOnly != jobs[j].uploadOnly {
				return jobs[i].uploadOnly
			}
			a, b := jobs[i].node, jobs[j].node
			if a.E2EVerified != b.E2EVerified {
				return a.E2EVerified
			}
			if dqA, dqB := isDeprioritizedSpeedQUIC(a), isDeprioritizedSpeedQUIC(b); dqA != dqB {
				return !dqA
			}
			// Prioritize <= Tier0MaxPingMs (500ms) candidates so bidirectional Tier 0 benchmarking
			// never spends limited startup budget on >2000ms nodes ahead of low-ping gateways.
			pTierA := a.PingMs > 0 && a.PingMs <= config.Tier0MaxPingMs
			pTierB := b.PingMs > 0 && b.PingMs <= config.Tier0MaxPingMs
			if pTierA != pTierB {
				return pTierA
			}
			if cfA, cfB := cfCleanTier(a), cfCleanTier(b); cfA != cfB {
				return cfA < cfB
			}
			if gA, gB := googleCleanTier(a), googleCleanTier(b); gA != gB {
				return gA < gB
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
			resMu      sync.Mutex
			wg         sync.WaitGroup
			downSpeeds = make([]float64, len(jobs))
			upSpeeds   = make([]float64, len(jobs))
			probed     = make([]bool, len(jobs))
		)
		sem := make(chan struct{}, concurrency)

		for idx, job := range jobs {
			wg.Add(1)
			go func(jIdx int, n harvester.ProxyNode, uploadOnly bool) {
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
				perJobTimeout := defaultBenchmarkTimeout
				if uploadOnly {
					perJobTimeout = defaultUploadBenchmarkTimeout
				} else if !customBench {
					perJobTimeout = defaultBenchmarkTimeout + defaultUploadBenchmarkTimeout
				}
				sCtx, sCancel := withAttemptTimeout(ctx, perJobTimeout)
				if customBench {
					mbps := benchFn(sCtx, n)
					sCancel()
					if ctx.Err() != nil && mbps <= 0 {
						return
					}
					resMu.Lock()
					probed[jIdx] = true
					if mbps > 0 {
						downSpeeds[jIdx] = mbps
					}
					resMu.Unlock()
					return
				}
				if uploadOnly {
					up := m.BenchmarkNodeUploadSpeed(sCtx, n)
					sCancel()
					if ctx.Err() != nil && up <= 0 {
						return
					}
					resMu.Lock()
					probed[jIdx] = true
					if up > 0 {
						upSpeeds[jIdx] = up
					}
					resMu.Unlock()
					return
				}
				down, up := m.BenchmarkNodeBidirectional(sCtx, n)
				sCancel()
				if ctx.Err() != nil && down <= 0 {
					return
				}
				resMu.Lock()
				probed[jIdx] = true
				if down > 0 {
					downSpeeds[jIdx] = down
				}
				if up > 0 {
					upSpeeds[jIdx] = up
				}
				resMu.Unlock()
			}(idx, job.node, job.uploadOnly)
		}
		waitGroupWithContext(ctx, &wg, 2*time.Second)

		resMu.Lock()
		probedSnap := append([]bool(nil), probed...)
		downSnap := append([]float64(nil), downSpeeds...)
		upSnap := append([]float64(nil), upSpeeds...)
		resMu.Unlock()

		failNow := time.Now()
		for jIdx, job := range jobs {
			if !probedSnap[jIdx] {
				continue
			}
			id := nodeID(job.node)
			if job.uploadOnly {
				if upSnap[jIdx] > 0 {
					candidates[job.origIdx].UploadMbps = upSnap[jIdx]
					m.updateNodeBidirectionalSpeed(id, 0, upSnap[jIdx])
				}
				continue
			}
			if downSnap[jIdx] <= 0 {
				if customBench || m.canApplyRealSpeedCooldown(id) {
					m.recordNodeSpeedFailure(id, failNow)
				}
				continue
			}
			candidates[job.origIdx].SpeedMbps = downSnap[jIdx]
			if upSnap[jIdx] > 0 {
				candidates[job.origIdx].UploadMbps = upSnap[jIdx]
			}
			m.updateNodeBidirectionalSpeed(id, downSnap[jIdx], upSnap[jIdx])
		}
	}

	fastCount := 0
	for i := range candidates {
		if candidates[i].SpeedMbps >= config.TargetMinSpeedMbps {
			fastCount++
		}
	}
	return fastCount
}

func (m *ProtocolManager) canApplyRealSpeedCooldown(targetID string) bool {
	if m == nil || strings.TrimSpace(targetID) == "" {
		return false
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	remainingHealthy := 0
	for _, raw := range m.nodes {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok {
			continue
		}
		id := nodeID(n)
		if id == targetID || m.isNodeSpeedFailedLocked(id, now) {
			continue
		}
		if n.E2EVerified || n.BrowserVerified || m.isCustomNodeLocked(n, cfg) {
			remainingHealthy++
			if remainingHealthy >= 3 {
				return true
			}
		}
	}
	return false
}
