package manager

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
)

// IsCallerContextError reports whether parentCtx or err reflects caller cancellation
// rather than a proxy node fault.
func IsCallerContextError(parentCtx context.Context, err error) bool {
	if errors.Is(err, context.Canceled) {
		return true
	}
	if parentCtx != nil && errors.Is(parentCtx.Err(), context.Canceled) {
		return true
	}
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "context canceled") {
			return true
		}
		if (parentCtx == nil || parentCtx.Err() == nil || errors.Is(parentCtx.Err(), context.Canceled)) &&
			strings.Contains(msg, "operation was canceled") {
			return true
		}
	}
	return false
}

// IsTargetUnreachableViaProxyError reports whether a connected overseas proxy cleanly
// reported a target-side DNS failure or target host/port rejection rather than the proxy failing.
func IsTargetUnreachableViaProxyError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "socks5: request rejected:") {
		if strings.Contains(msg, "host unreachable") ||
			strings.Contains(msg, "code 0x04") ||
			strings.Contains(msg, "connection refused") ||
			strings.Contains(msg, "code 0x05") ||
			strings.Contains(msg, "network unreachable") ||
			strings.Contains(msg, "code 0x03") {
			return true
		}
	}
	if strings.Contains(msg, "remote dial error:") || strings.Contains(msg, "resolve error:") {
		if strings.Contains(msg, "no such host") ||
			strings.Contains(msg, "connection refused") ||
			strings.Contains(msg, "network is unreachable") ||
			strings.Contains(msg, "host is unreachable") {
			return true
		}
	}
	return false
}

// IsNonProxyTargetOrCallerError returns true when failure should NOT penalize,
// cooldown, or rotate away from the proxy node.
func IsNonProxyTargetOrCallerError(parentCtx context.Context, err error) bool {
	return IsCallerContextError(parentCtx, err) || IsTargetUnreachableViaProxyError(err)
}

// ShouldReturnTargetUnreachableImmediately reports whether a proxy-reported target error
// came from an explicit upstream DNS failure or a proven measured-speed proxy, so
// callers should return the target error directly instead of hunting fallback proxies.
func ShouldReturnTargetUnreachableImmediately(candidate harvester.ProxyNode, err error) bool {
	if !IsTargetUnreachableViaProxyError(err) {
		return false
	}
	if strings.Contains(strings.ToLower(err.Error()), "no such host") {
		return true
	}
	return hasUsableMeasuredSpeed(candidate)
}

func (m *ProtocolManager) recordDialFailure(id, host string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	now := time.Now()
	m.mu.Lock()

	var epKey string
	if node, ok := m.findNodeByIDLocked(id); ok {
		if host == "" {
			host = node.Host
		}
		epKey = endpointCooldownKey(node)
	}
	count, clearedActive := m.recordCooldownFailureLocked(id, epKey, now)
	if count >= tombstoneFailureThreshold {
		checker.Tombstones.Add(id, "consecutive dial failures", maxFailureCooldown)
		if host != "" && !isLoopbackHost(host) {
			checker.Tombstones.Add(host, "consecutive dial failures", maxFailureCooldown)
		}
	}
	m.pruneExpiredCooldownsLocked(now)
	m.mu.Unlock()
	if clearedActive {
		m.ResetEgressCache()
		m.SelectBestNode(config.Get().SelectedCountry)
	}
}

// RecordNodeUpstreamSuccess clears failure, endpoint, and speed-fail cooldowns for node
// when real upstream response bytes are received through it.
func (m *ProtocolManager) RecordNodeUpstreamSuccess(node *harvester.ProxyNode) {
	if m == nil || node == nil {
		return
	}
	norm := normalizeNode(*node)
	id := nodeID(norm)
	if id == "" {
		return
	}
	m.recordSuccessInternal(id, &norm)
}

// RecordDialFailure records a dial or upstream failure cooldown for node and clears it from activeNode.
func (m *ProtocolManager) RecordDialFailure(node *harvester.ProxyNode) {
	if m == nil || node == nil {
		return
	}
	norm := normalizeNode(*node)
	id := nodeID(norm)
	if id == "" {
		return
	}
	now := time.Now()
	m.mu.Lock()
	wasActive := m.activeNode != nil && (nodeID(*m.activeNode) == id || (endpointCooldownKey(norm) != "" && endpointCooldownKey(*m.activeNode) == endpointCooldownKey(norm)))
	epKey := endpointCooldownKey(norm)
	if epKey == "" {
		if found, ok := m.findNodeByIDLocked(id); ok {
			epKey = endpointCooldownKey(found)
		}
	}
	count, clearedActive := m.recordCooldownFailureLocked(id, epKey, now)
	if count >= tombstoneFailureThreshold {
		checker.Tombstones.Add(id, "consecutive dial failures", maxFailureCooldown)
		if norm.Host != "" && !isLoopbackHost(norm.Host) {
			otherHealthyOnHost := false
			for i := range m.nodes {
				n := m.nodes[i]
				if !n.IsAlive || !strings.EqualFold(strings.TrimSpace(n.Host), strings.TrimSpace(norm.Host)) {
					continue
				}
				otherID := nodeID(n)
				if otherID == id {
					continue
				}
				if m.failures[otherID] < tombstoneFailureThreshold && !m.isInCooldownLocked(otherID, now) && !m.isEndpointInCooldownLocked(n, now) {
					otherHealthyOnHost = true
					break
				}
			}
			if !otherHealthyOnHost {
				checker.Tombstones.Add(norm.Host, "consecutive dial failures", maxFailureCooldown)
			}
		}
	}
	m.pruneExpiredCooldownsLocked(now)
	m.mu.Unlock()
	if wasActive || clearedActive {
		m.ResetEgressCache()
		m.SelectBestNode(config.Get().SelectedCountry)
	}
}

func (m *ProtocolManager) recordSuccess(id string) {
	m.recordSuccessInternal(id, nil)
}

func (m *ProtocolManager) recordSuccessNode(id string, node harvester.ProxyNode) {
	m.recordSuccessInternal(id, &node)
}

func (m *ProtocolManager) recordSuccessInternal(id string, explicitNode *harvester.ProxyNode) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	m.mu.Lock()
	delete(m.failures, id)
	delete(m.cooldowns, id)
	delete(m.speedFailCooldown, id)
	delete(m.softCooldowns, id)
	delete(m.softStrikes, id)
	delete(m.aiFailStreak, id)
	delete(m.softLastHiccup, id)
	delete(m.agProbeStrikes, id)
	if explicitNode != nil {
		if normID := nodeID(normalizeNode(*explicitNode)); normID != "" {
			delete(m.failures, normID)
			delete(m.cooldowns, normID)
			delete(m.speedFailCooldown, normID)
			delete(m.softCooldowns, normID)
			delete(m.softStrikes, normID)
			delete(m.aiFailStreak, normID)
			delete(m.softLastHiccup, normID)
			delete(m.agProbeStrikes, normID)
		}
		if epKey := endpointCooldownKey(*explicitNode); epKey != "" {
			delete(m.endpointFailures, epKey)
			delete(m.endpointCooldowns, epKey)
		}
	}
	if node, ok := m.findNodeByIDLocked(id); ok {
		if epKey := endpointCooldownKey(node); epKey != "" {
			delete(m.endpointFailures, epKey)
			delete(m.endpointCooldowns, epKey)
		}
	}
	m.mu.Unlock()
}

const (
	softHiccupStrike1Cooldown = 25 * time.Second
	softHiccupStrike2Cooldown = 60 * time.Second
)

// RecordTransientRoundtripHiccup handles post-connect upstream roundtrip failures with a
// transient-hiccup circuit breaker:
//   - hardFatal == true (e.g. HTTP 400/403 geo/auth block): immediately demotes AIVerified (when isAIOrAG)
//     and records a hard failure cooldown, re-electing activeNode without leaving nil if backups exist.
//   - hardFatal == false (transient timeout/EOF): uses softCooldowns (25s strike 1, 60s strike 2,
//     escalate to hard failure on strike >= 3), never sets speedFailCooldown on strike 1-2,
//     and only demotes AIVerified when aiFailStreak >= 2. Rotates activeNode gently without
//     clearing activeNode to nil if no non-soft-cooled replacement exists.
func (m *ProtocolManager) RecordTransientRoundtripHiccup(node *harvester.ProxyNode, isAIOrAG, hardFatal bool) (demotedAI bool, rotatedActive bool) {
	if m == nil || node == nil {
		return false, false
	}
	norm := normalizeNode(*node)
	id := nodeID(norm)
	if id == "" {
		return false, false
	}

	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	m.ensureCooldownMapsLocked()

	epKey := endpointCooldownKey(norm)
	host := norm.Host
	if epKey == "" || host == "" {
		if found, ok := m.findNodeByIDLocked(id); ok {
			if epKey == "" {
				epKey = endpointCooldownKey(found)
			}
			if host == "" {
				host = found.Host
			}
		}
	}
	prevActiveID := ""
	if m.activeNode != nil {
		prevActiveID = nodeID(*m.activeNode)
	}
	matchesActive := m.activeNode != nil && (prevActiveID == id || nodeID(normalizeNode(*m.activeNode)) == id || (epKey != "" && endpointCooldownKey(*m.activeNode) == epKey))

	if hardFatal {
		if isAIOrAG {
			m.setNodeAIVerifiedLocked(id, false)
			demotedAI = true
		}
		delete(m.softCooldowns, id)
		delete(m.softStrikes, id)
		delete(m.softLastHiccup, id)
		delete(m.aiFailStreak, id)
		delete(m.agProbeStrikes, id)
		count, clearedActive := m.recordCooldownFailureLocked(id, epKey, now)
		if count >= tombstoneFailureThreshold {
			m.recordTombstoneIfHostExhaustedLocked(id, host, now)
		}
		m.pruneExpiredCooldownsLocked(now)
		if matchesActive || clearedActive {
			next, changed := m.selectBestNodeLocked(cfg, cfg.SelectedCountry, now)
			rotatedActive = (next != nil && nodeID(*next) != prevActiveID) || m.activeNode == nil || changed
		}
		m.mu.Unlock()
		if rotatedActive {
			m.ResetEgressCache()
		}
		return demotedAI, rotatedActive
	}

	m.softStrikes[id]++
	strike := m.softStrikes[id]
	m.softLastHiccup[id] = now
	switch {
	case strike == 1:
		m.softCooldowns[id] = now.Add(softHiccupStrike1Cooldown)
	case strike == 2:
		m.softCooldowns[id] = now.Add(softHiccupStrike2Cooldown)
	default:
		delete(m.softCooldowns, id)
	}

	if isAIOrAG {
		m.aiFailStreak[id]++
		if m.aiFailStreak[id] >= 2 {
			m.setNodeAIVerifiedLocked(id, false)
			demotedAI = true
		}
	}

	if strike >= 3 {
		count, clearedActive := m.recordCooldownFailureLocked(id, epKey, now)
		if count >= tombstoneFailureThreshold {
			m.recordTombstoneIfHostExhaustedLocked(id, host, now)
		}
		m.pruneExpiredCooldownsLocked(now)
		if matchesActive || clearedActive {
			next, changed := m.selectBestNodeLocked(cfg, cfg.SelectedCountry, now)
			rotatedActive = (next != nil && nodeID(*next) != prevActiveID) || m.activeNode == nil || changed
		}
		m.mu.Unlock()
		if rotatedActive {
			m.ResetEgressCache()
		}
		return demotedAI, rotatedActive
	}

	m.pruneExpiredCooldownsLocked(now)
	if matchesActive {
		if m.hasOtherEligibleLocked(id, cfg, now, false) {
			next, changed := m.selectBestNodeLocked(cfg, cfg.SelectedCountry, now)
			if next != nil && nodeID(*next) != prevActiveID {
				rotatedActive = true
			} else if changed && m.activeNode != nil && nodeID(*m.activeNode) != prevActiveID {
				rotatedActive = true
			}
		} else if strike >= 2 && m.hasOtherEligibleLocked(id, cfg, now, true) {
			next, _ := m.selectBestNodeLocked(cfg, cfg.SelectedCountry, now)
			if next != nil && nodeID(*next) != prevActiveID {
				rotatedActive = true
			}
		}
	}
	m.mu.Unlock()
	if rotatedActive {
		m.ResetEgressCache()
	}
	return demotedAI, rotatedActive
}

// MarkSoftProbeRecoverable clears transient soft/hard circuit-breaker cooldowns and strikes for node
// after a half-open recovery probe confirms connectivity.
func (m *ProtocolManager) MarkSoftProbeRecoverable(node *harvester.ProxyNode) {
	if m == nil || node == nil {
		return
	}
	norm := normalizeNode(*node)
	id := nodeID(norm)
	if id == "" {
		return
	}
	m.mu.Lock()
	m.ensureCooldownMapsLocked()
	clearForID := func(targetID string) {
		if targetID == "" {
			return
		}
		delete(m.softCooldowns, targetID)
		delete(m.softStrikes, targetID)
		delete(m.aiFailStreak, targetID)
		delete(m.softLastHiccup, targetID)
		delete(m.agProbeStrikes, targetID)
		delete(m.cooldowns, targetID)
		delete(m.failures, targetID)
	}
	clearForID(id)
	if rawID := strings.TrimSpace(node.ID); rawID != "" && rawID != id {
		clearForID(rawID)
	}
	if epKey := endpointCooldownKey(norm); epKey != "" {
		delete(m.endpointCooldowns, epKey)
		delete(m.endpointFailures, epKey)
	}
	if found, ok := m.findNodeByIDLocked(id); ok {
		if epKey := endpointCooldownKey(found); epKey != "" {
			delete(m.endpointCooldowns, epKey)
			delete(m.endpointFailures, epKey)
		}
	}
	m.mu.Unlock()
}

// ListRecoveryProbeCandidates returns up to max E2EVerified/alive non-banned nodes whose
// softCooldown or cooldown has elapsed for half-open verification or that recently hit soft strike 1-2.
func (m *ProtocolManager) ListRecoveryProbeCandidates(max int) []harvester.ProxyNode {
	if m == nil {
		return nil
	}
	if max <= 0 {
		max = 10
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	type candidateItem struct {
		node       harvester.ProxyNode
		ready      bool
		strikes    int
		softExpiry time.Time
	}
	items := make([]candidateItem, 0, len(m.nodes))
	seen := make(map[string]struct{}, len(m.nodes))
	for _, raw := range m.nodes {
		n := normalizeNode(raw)
		m.hydrateNodeCapabilitiesLocked(&n)
		if !n.IsAlive || !n.E2EVerified || strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if isNodePolicyBanned(n, cfg) {
			continue
		}
		if isPlainHTTP(n) && !m.isCustomNodeLocked(n, cfg) {
			continue
		}
		id := nodeID(n)
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(id) {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}

		// Skip nodes still locked inside an active hard/endpoint cooldown.
		if hardExp, hasHard := m.cooldowns[id]; hasHard && !now.After(hardExp) {
			continue
		}
		epKey := endpointCooldownKey(n)
		if epKey != "" {
			if epExp, hasEp := m.endpointCooldowns[epKey]; hasEp && !now.After(epExp) {
				continue
			}
		}

		hardReady := false
		if hardExp, hasHard := m.cooldowns[id]; hasHard && now.After(hardExp) {
			hardReady = true
		}
		softExp, hasSoft := m.softCooldowns[id]
		softReady := hasSoft && !now.Before(softExp)
		softActive := hasSoft && now.Before(softExp)
		strikes := m.softStrikes[id]
		agStrikes := m.agProbeStrikes[id]
		recentStrike := strikes >= 1 && strikes <= 2

		if !hardReady && !softReady && !recentStrike && agStrikes < 1 {
			continue
		}
		seen[id] = struct{}{}
		ready := hardReady || softReady || (!softActive && (recentStrike || agStrikes >= 1))
		items = append(items, candidateItem{
			node:       n,
			ready:      ready,
			strikes:    strikes,
			softExpiry: softExp,
		})
	}

	sort.SliceStable(items, func(i, j int) bool {
		if items[i].ready != items[j].ready {
			return items[i].ready
		}
		if items[i].strikes != items[j].strikes {
			return items[i].strikes < items[j].strikes
		}
		if !items[i].softExpiry.Equal(items[j].softExpiry) {
			if items[i].softExpiry.IsZero() {
				return true
			}
			if items[j].softExpiry.IsZero() {
				return false
			}
			return items[i].softExpiry.Before(items[j].softExpiry)
		}
		ri := cfg.GetCountryPriorityRank(items[i].node.CountryCode)
		rj := cfg.GetCountryPriorityRank(items[j].node.CountryCode)
		if ri != rj {
			return ri < rj
		}
		return compareNodesByLatency(items[i].node, items[j].node)
	})

	if len(items) > max {
		items = items[:max]
	}
	out := make([]harvester.ProxyNode, len(items))
	for i := range items {
		out[i] = items[i].node
	}
	return out
}

func (m *ProtocolManager) ensureCooldownMapsLocked() {
	if m.failures == nil {
		m.failures = make(map[string]int)
	}
	if m.cooldowns == nil {
		m.cooldowns = make(map[string]time.Time)
	}
	if m.endpointFailures == nil {
		m.endpointFailures = make(map[string]int)
	}
	if m.endpointCooldowns == nil {
		m.endpointCooldowns = make(map[string]time.Time)
	}
	if m.softCooldowns == nil {
		m.softCooldowns = make(map[string]time.Time)
	}
	if m.softStrikes == nil {
		m.softStrikes = make(map[string]int)
	}
	if m.aiFailStreak == nil {
		m.aiFailStreak = make(map[string]int)
	}
	if m.softLastHiccup == nil {
		m.softLastHiccup = make(map[string]time.Time)
	}
	if m.agProbeStrikes == nil {
		m.agProbeStrikes = make(map[string]int)
	}
}

func cooldownForFailures(count int) time.Duration {
	if count <= 0 {
		return baseFailureCooldown
	}
	cd := baseFailureCooldown * time.Duration(count)
	if cd > maxFailureCooldown {
		return maxFailureCooldown
	}
	return cd
}

func (m *ProtocolManager) findNodeByIDLocked(id string) (harvester.ProxyNode, bool) {
	if id == "" {
		return harvester.ProxyNode{}, false
	}
	for i := range m.nodes {
		if nodeID(m.nodes[i]) == id || nodeID(normalizeNode(m.nodes[i])) == id {
			return normalizeNode(m.nodes[i]), true
		}
	}
	if m.activeNode != nil && (nodeID(*m.activeNode) == id || nodeID(normalizeNode(*m.activeNode)) == id) {
		return normalizeNode(*m.activeNode), true
	}
	return harvester.ProxyNode{}, false
}

func (m *ProtocolManager) recordTombstoneIfHostExhaustedLocked(id, host string, now time.Time) {
	checker.Tombstones.Add(id, "consecutive dial failures", maxFailureCooldown)
	if host == "" || isLoopbackHost(host) {
		return
	}
	otherHealthyOnHost := false
	for i := range m.nodes {
		n := m.nodes[i]
		if !n.IsAlive || !strings.EqualFold(strings.TrimSpace(n.Host), strings.TrimSpace(host)) {
			continue
		}
		otherID := nodeID(n)
		if otherID == id {
			continue
		}
		if m.failures[otherID] < tombstoneFailureThreshold && !m.isInCooldownLocked(otherID, now) && !m.isEndpointInCooldownLocked(n, now) {
			otherHealthyOnHost = true
			break
		}
	}
	if !otherHealthyOnHost {
		checker.Tombstones.Add(host, "consecutive dial failures", maxFailureCooldown)
	}
}

func (m *ProtocolManager) clearNodeSpeedLocked(id string) {
	if m == nil {
		return
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	delete(m.speedMap, id)
	delete(m.uploadMap, id)
	m.forEachMatchingNodeLocked(id, func(n *harvester.ProxyNode) {
		n.SpeedMbps = 0
		n.UploadMbps = 0
		nid := nodeID(*n)
		if nid != "" {
			delete(m.speedMap, nid)
			delete(m.uploadMap, nid)
		}
	})
}

func (m *ProtocolManager) recordCooldownFailureLocked(id, epKey string, now time.Time) (int, bool) {
	m.ensureCooldownMapsLocked()
	m.failures[id]++
	count := m.failures[id]
	m.cooldowns[id] = now.Add(cooldownForFailures(count))
	m.recordNodeSpeedFailureLocked(id, now)
	if count >= 2 {
		m.clearNodeSpeedLocked(id)
	}

	if epKey != "" {
		m.endpointFailures[epKey]++
		epCount := m.endpointFailures[epKey]
		m.endpointCooldowns[epKey] = now.Add(cooldownForFailures(epCount))
	}

	clearedActive := false
	if m.activeNode != nil && (nodeID(*m.activeNode) == id || nodeID(normalizeNode(*m.activeNode)) == id || (epKey != "" && endpointCooldownKey(*m.activeNode) == epKey)) {
		if activeID := nodeID(*m.activeNode); activeID != "" && activeID != id {
			m.recordNodeSpeedFailureLocked(activeID, now)
			if count >= 2 {
				m.clearNodeSpeedLocked(activeID)
			}
		}
		m.activeNode = nil
		clearedActive = true
	}
	return count, clearedActive
}

// DemoteUnhealthyNodes clears cached throughput, E2E verification, and marks dial failure cooldown
// for nodes confirmed unreachable during live pool health re-checks so dead nodes cannot masquerade
// as fast >=10 Mbps media gateways.
func (m *ProtocolManager) DemoteUnhealthyNodes(ids []string) int {
	if m == nil || len(ids) == 0 {
		return 0
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureCooldownMapsLocked()
	demoted := 0
	seen := make(map[string]struct{}, len(ids))
	for _, rawID := range ids {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		epKey := ""
		if n, ok := m.findNodeByIDLocked(id); ok {
			epKey = endpointCooldownKey(n)
		}
		m.recordCooldownFailureLocked(id, epKey, now)
		m.clearNodeSpeedLocked(id)
		m.forEachMatchingNodeLocked(id, func(n *harvester.ProxyNode) {
			n.E2EVerified = false
			n.BrowserVerified = false
		})
		demoted++
	}
	return demoted
}

// HealthyPoolSummary returns real counts of currently alive, non-banned, non-tombstoned,
// non-cooldown E2E-verified nodes, distinct country count, <=TargetMaxPingMs fast count,
// and >=minMediaMbps fast media count.
func (m *ProtocolManager) HealthyPoolSummary(minMediaMbps float64) (e2eCount, countryCount, fastPingCount, fastMediaCount int) {
	if m == nil {
		return 0, 0, 0, 0
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	seen := make(map[string]struct{}, len(m.nodes))
	countries := make(map[string]struct{})
	for _, raw := range m.nodes {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok || !n.E2EVerified {
			continue
		}
		id := nodeID(n)
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		e2eCount++
		if cc := normalizeCountryTag(n.CountryCode); cc != "" {
			countries[cc] = struct{}{}
		}
		if n.PingMs > 0 && n.PingMs <= config.TargetMaxPingMs {
			fastPingCount++
		}
		if minMediaMbps > 0 && !m.isNodeSpeedFailedLocked(id, now) && isResponsiveMediaPing(n.PingMs) && n.SpeedMbps >= minMediaMbps {
			fastMediaCount++
		}
	}
	return e2eCount, len(countries), fastPingCount, fastMediaCount
}

func (m *ProtocolManager) pruneExpiredCooldownsLocked(now time.Time) {
	if len(m.cooldowns) > 1000 {
		for k, exp := range m.cooldowns {
			if now.After(exp) {
				delete(m.cooldowns, k)
				delete(m.failures, k)
			}
		}
	}
	if len(m.endpointCooldowns) > 1000 {
		for k, exp := range m.endpointCooldowns {
			if now.After(exp) {
				delete(m.endpointCooldowns, k)
				delete(m.endpointFailures, k)
			}
		}
	}
	for k, exp := range m.softCooldowns {
		if now.After(exp) {
			delete(m.softCooldowns, k)
		}
	}
	for k, ts := range m.softLastHiccup {
		if _, active := m.softCooldowns[k]; active {
			continue
		}
		if now.Sub(ts) > maxFailureCooldown || len(m.softStrikes) > 1000 {
			delete(m.softStrikes, k)
			delete(m.aiFailStreak, k)
			delete(m.softLastHiccup, k)
			delete(m.agProbeStrikes, k)
		}
	}
	if len(m.softStrikes) > 1000 {
		for k := range m.softStrikes {
			if _, active := m.softCooldowns[k]; !active {
				if _, hasTs := m.softLastHiccup[k]; !hasTs {
					delete(m.softStrikes, k)
					delete(m.aiFailStreak, k)
				}
			}
		}
	}
	if len(m.aiFailStreak) > 1000 {
		for k := range m.aiFailStreak {
			if _, active := m.softCooldowns[k]; !active {
				if _, hasTs := m.softLastHiccup[k]; !hasTs {
					delete(m.aiFailStreak, k)
				}
			}
		}
	}
}

func (m *ProtocolManager) isInCooldownLocked(id string, now time.Time) bool {
	if len(m.cooldowns) == 0 {
		return false
	}
	exp, ok := m.cooldowns[id]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(m.cooldowns, id)
		delete(m.failures, id)
		return false
	}
	return true
}

func (m *ProtocolManager) isEndpointInCooldownLocked(n harvester.ProxyNode, now time.Time) bool {
	if len(m.endpointCooldowns) == 0 {
		return false
	}
	epKey := endpointCooldownKey(n)
	if epKey == "" {
		return false
	}
	exp, ok := m.endpointCooldowns[epKey]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(m.endpointCooldowns, epKey)
		delete(m.endpointFailures, epKey)
		return false
	}
	return true
}

func (m *ProtocolManager) isInSoftCooldownLocked(id string, now time.Time) bool {
	if len(m.softCooldowns) == 0 || id == "" {
		return false
	}
	exp, ok := m.softCooldowns[id]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(m.softCooldowns, id)
		return false
	}
	return true
}

func (m *ProtocolManager) softCooldownExpiryLocked(n harvester.ProxyNode, now time.Time) time.Time {
	if len(m.softCooldowns) == 0 {
		return time.Time{}
	}
	id := nodeID(n)
	exp, ok := m.softCooldowns[id]
	if !ok {
		return time.Time{}
	}
	if now.After(exp) {
		delete(m.softCooldowns, id)
		return time.Time{}
	}
	return exp
}

func (m *ProtocolManager) isNodeInHardCooldownLocked(n harvester.ProxyNode, now time.Time) bool {
	return m.isInCooldownLocked(nodeID(n), now) || m.isEndpointInCooldownLocked(n, now)
}

func (m *ProtocolManager) isNodeInHardCooldown(n harvester.ProxyNode, now time.Time) bool {
	m.mu.Lock()
	inCooldown := m.isNodeInHardCooldownLocked(n, now)
	m.mu.Unlock()
	return inCooldown
}

func (m *ProtocolManager) isNodeInSoftCooldown(n harvester.ProxyNode, now time.Time) bool {
	m.mu.Lock()
	inSoft := m.isInSoftCooldownLocked(nodeID(n), now)
	m.mu.Unlock()
	return inSoft
}

func (m *ProtocolManager) isNodeInCooldownLocked(n harvester.ProxyNode, now time.Time) bool {
	return m.isNodeInHardCooldownLocked(n, now) || m.isInSoftCooldownLocked(nodeID(n), now)
}

func (m *ProtocolManager) isNodeInCooldown(n harvester.ProxyNode, now time.Time) bool {
	m.mu.Lock()
	inCooldown := m.isNodeInCooldownLocked(n, now)
	m.mu.Unlock()
	return inCooldown
}

func (m *ProtocolManager) hasAnyNonSoftCooledEligible() bool {
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, raw := range m.nodes {
		if _, ok := m.isEligibleGenericNodeLocked(raw, cfg, now); ok {
			return true
		}
	}
	return false
}

func (m *ProtocolManager) hasOtherEligibleLocked(excludeID string, cfg config.AppConfig, now time.Time, allowSoft bool) bool {
	activeBlocked := m.activeNode != nil && isAIGeoBlockedNode(*m.activeNode)
	for _, raw := range m.nodes {
		var (
			n  harvester.ProxyNode
			ok bool
		)
		if allowSoft {
			n, ok = m.isEligibleGenericNodeAllowSoftLocked(raw, cfg, now)
		} else {
			n, ok = m.isEligibleGenericNodeLocked(raw, cfg, now)
		}
		if !ok || nodeID(n) == excludeID {
			continue
		}
		if !activeBlocked && isAIGeoBlockedNode(n) {
			continue
		}
		return true
	}
	return false
}

func (m *ProtocolManager) snapshotSoftExpiriesLocked(nodes []harvester.ProxyNode, now time.Time) map[string]time.Time {
	softExpiries := make(map[string]time.Time, len(nodes))
	for _, c := range nodes {
		if exp := m.softCooldownExpiryLocked(c, now); !exp.IsZero() {
			softExpiries[nodeID(c)] = exp
		}
	}
	return softExpiries
}

func compareSoftCooldownExpiry(a, b harvester.ProxyNode, softExpiries map[string]time.Time) (bool, bool) {
	expA, hasA := softExpiries[nodeID(a)]
	expB, hasB := softExpiries[nodeID(b)]
	if hasA != hasB {
		return !hasA, true
	}
	if hasA && hasB && !expA.Equal(expB) {
		return expA.Before(expB), true
	}
	return false, false
}
