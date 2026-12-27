package manager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/harvester"
)

// AddCustomNodes merges user-provided custom nodes into the pool and marks them as custom-trusted.
func (m *ProtocolManager) AddCustomNodes(nodes []harvester.ProxyNode) {
	cfg := config.Get()
	cleaned := sanitizeNodes(nodes, cfg)
	if len(cleaned) == 0 {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureCapabilityMapsLocked()

	prevNodes := make(map[string]harvester.ProxyNode, len(m.nodes))
	indexByID := make(map[string]int, len(m.nodes))
	for i := range m.nodes {
		id := nodeID(m.nodes[i])
		indexByID[id] = i
		prevNodes[id] = m.nodes[i]
	}

	for _, n := range cleaned {
		if strings.TrimSpace(n.SourceURL) == "" {
			n.SourceURL = "custom"
		}
		id := nodeID(n)
		m.customIDs[id] = struct{}{}
		m.customIDs[hostPortKey(n.Host, n.Port)] = struct{}{}
		m.mergeNodeCapabilitiesLocked(&n, prevNodes)

		if idx, exists := indexByID[id]; exists {
			m.nodes[idx] = n
		} else {
			indexByID[id] = len(m.nodes)
			m.nodes = append(m.nodes, n)
		}
	}
}

func normalizeProtoScheme(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "hy2":
		return "hysteria2"
	case "ss":
		return "shadowsocks"
	case "socks":
		return "socks5"
	default:
		return strings.ToLower(strings.TrimSpace(p))
	}
}

func canonicalCustomKey(keyOrURL string) (rawTarget, protoHPTarget string) {
	rawTarget = strings.TrimSpace(keyOrURL)
	if rawTarget == "" {
		return "", ""
	}
	if strings.Contains(rawTarget, "://") {
		if u, err := url.Parse(rawTarget); err == nil {
			proto := normalizeProtoScheme(u.Scheme)
			h := strings.TrimSpace(u.Hostname())
			p := u.Port()
			if p == "" {
				switch proto {
				case "http":
					p = "80"
				case "socks5":
					p = "1080"
				default:
					p = "443"
				}
			}
			if proto != "" && h != "" && p != "" {
				return rawTarget, proto + "_" + strings.ToLower(h) + ":" + p
			}
		}
		return rawTarget, ""
	}
	if proto, hp, ok := strings.Cut(rawTarget, "_"); ok && strings.Contains(hp, ":") {
		if h, p, err := net.SplitHostPort(hp); err == nil {
			return rawTarget, normalizeProtoScheme(proto) + "_" + strings.ToLower(strings.TrimSpace(h)) + ":" + strings.TrimSpace(p)
		}
	}
	return rawTarget, ""
}

// RemoveCustomNode removes matching custom nodes by raw URL, node ID, or normalized proto_host:port key,
// cleans active state/cooldowns, resets egress cache, and re-elects if the active node was removed.
func (m *ProtocolManager) RemoveCustomNode(keyOrURL string) bool {
	rawTarget, protoHPTarget := canonicalCustomKey(keyOrURL)
	if rawTarget == "" {
		return false
	}

	matchesNode := func(n harvester.ProxyNode) bool {
		if raw := strings.TrimSpace(n.RawURL); raw != "" && raw == rawTarget {
			return true
		}
		id := nodeID(n)
		if id == rawTarget {
			return true
		}
		nodeProtoHP := normalizeProtoScheme(n.Protocol) + "_" + hostPortKey(n.Host, n.Port)
		if protoHPTarget != "" && nodeProtoHP == protoHPTarget {
			return true
		}
		return false
	}

	m.mu.Lock()
	kept := make([]harvester.ProxyNode, 0, len(m.nodes))
	removedIDs := make([]string, 0, 2)
	removedHPs := make(map[string]struct{})
	keptHPs := make(map[string]struct{})
	for _, n := range m.nodes {
		hp := hostPortKey(n.Host, n.Port)
		if matchesNode(n) {
			id := nodeID(n)
			removedIDs = append(removedIDs, id)
			removedHPs[hp] = struct{}{}
			delete(m.customIDs, id)
			delete(m.cfClean, id)
			delete(m.googleClean, id)
			delete(m.claudeClean, id)
			delete(m.openaiClean, id)
			delete(m.geminiClean, id)
			delete(m.speedMap, id)
			delete(m.uploadMap, id)
			delete(m.entryCountryMap, id)
			delete(m.egressASNMap, id)
			delete(m.aiGeoBlockedMap, id)
			delete(m.speedFailCooldown, id)
			delete(m.failures, id)
			delete(m.cooldowns, id)
			delete(m.softCooldowns, id)
			delete(m.softStrikes, id)
			delete(m.aiFailStreak, id)
			delete(m.softLastHiccup, id)
			delete(m.agProbeStrikes, id)
			continue
		}
		if _, isCust := m.customIDs[nodeID(n)]; isCust || strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom") {
			keptHPs[hp] = struct{}{}
		}
		kept = append(kept, n)
	}
	for hp := range removedHPs {
		if _, stillUsed := keptHPs[hp]; !stillUsed {
			delete(m.customIDs, hp)
		}
	}
	delete(m.customIDs, rawTarget)

	removed := len(removedIDs) > 0
	activeRemoved := false
	if m.activeNode != nil && matchesNode(*m.activeNode) {
		m.activeNode = nil
		activeRemoved = true
		removed = true
	}
	m.nodes = kept
	m.mu.Unlock()

	if activeRemoved {
		m.ResetEgressCache()
		m.SelectBestNode(config.Get().SelectedCountry)
	} else if removed {
		m.ResetEgressCache()
	}
	return removed
}

// GetTopCountries summarizes alive non-blacklisted countries ordered by priority rank and ping.
func (m *ProtocolManager) GetTopCountries() []checker.CountrySummary {
	return checker.SelectTopCountries(m.GetNodes())
}

// SelectBestNode elects and activates the highest-ranked healthy node according to:
// 1. Strict Blacklist rejection (RU, BY, CN, IR, KP never allowed).
// 2. Explicit selectedCountry match if non-AUTO and alive nodes exist for it.
// 3. Priority countries (DE, NL, FR, SE, US, GB, AT, PL, JP, FI) ranked by GetCountryPriorityRank + lowest PingMs.
// 4. Zero-Whitelist fallback to any other non-blacklisted country worldwide if priority countries have no alive nodes.
func (m *ProtocolManager) SelectBestNode(selectedCountry string) *harvester.ProxyNode {
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	selected, changed := m.selectBestNodeLocked(cfg, selectedCountry, now)
	m.mu.Unlock()
	if changed {
		m.ResetEgressCache()
	}
	return selected
}

func (m *ProtocolManager) selectBestNodeLocked(cfg config.AppConfig, selectedCountry string, now time.Time) (*harvester.ProxyNode, bool) {
	sel := normalizeSelectedCountry(cfg)
	if s := strings.ToUpper(strings.TrimSpace(selectedCountry)); s != "" && s != "AUTO" && !cfg.IsCountryBanned(s) {
		sel = s
	} else if s == "" || s == "AUTO" || cfg.IsCountryBanned(s) {
		sel = "AUTO"
	}

	candidates := make([]harvester.ProxyNode, 0, len(m.nodes))
	for _, raw := range m.nodes {
		if n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now); ok {
			candidates = append(candidates, n)
		}
	}

	usedSoftFallback := false
	var softExpiries map[string]time.Time
	if len(candidates) == 0 {
		for _, raw := range m.nodes {
			if n, ok := m.isEligibleGenericNodeAllowSoftLocked(raw, cfg, now); ok {
				candidates = append(candidates, n)
			}
		}
		if len(candidates) > 0 {
			usedSoftFallback = true
			softExpiries = m.snapshotSoftExpiriesLocked(candidates, now)
		}
	}

	if len(candidates) == 0 {
		hadActive := m.activeNode != nil
		m.activeNode = nil
		return nil, hadActive
	}

	// Never choose plaintext http/https or AI-geo-blocked nodes when any alive encrypted non-blocked node exists.
	hasEncryptedNonBlocked := false
	for _, c := range candidates {
		if isEncryptedNonBlockedNode(c) {
			hasEncryptedNonBlocked = true
			break
		}
	}
	if hasEncryptedNonBlocked {
		preferred := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if !isHTTPProxyProtocol(c.Protocol) && !isPlainHTTP(c) && !isAIGeoBlockedNode(c) {
				preferred = append(preferred, c)
			}
		}
		if len(preferred) > 0 {
			candidates = preferred
		}
	}

	// Strictly prefer E2EVerified nodes over !E2EVerified (browserOnly/unverified) whenever any exist.
	e2eOnly := make([]harvester.ProxyNode, 0, len(candidates))
	for _, c := range candidates {
		if c.E2EVerified {
			e2eOnly = append(e2eOnly, c)
		}
	}
	if len(e2eOnly) > 0 {
		candidates = e2eOnly
	}

	if sel != "AUTO" {
		matched := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if strings.EqualFold(c.CountryCode, sel) {
				matched = append(matched, c)
			}
		}
		if len(matched) > 0 {
			candidates = matched
		}
	}

	speedFailed := m.snapshotSpeedFailedLocked(now)

	// Strict Tier 0 primary gate: when eligible non-banned non-cooldown E2E nodes include
	// at least one Strict Tier 0 node (>=15/15 Mbps, <=500ms), elect strictly from Tier 0;
	// slower Comfort (>=8/4 <=350ms) and >=1.5 emergency nodes remain in m.nodes in memory as automatic backup.
	if !usedSoftFallback {
		tier0Only := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if c.E2EVerified && isBidirectionalTier0Node(c) && !speedFailed[nodeID(c)] {
				tier0Only = append(tier0Only, c)
			}
		}
		if len(tier0Only) > 0 {
			candidates = tier0Only
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if usedSoftFallback {
			if less, decided := compareSoftCooldownExpiry(a, b, softExpiries); decided {
				return less
			}
		}
		if va, vb := nodeVerificationTier(a), nodeVerificationTier(b); va != vb {
			return va < vb
		}
		httpA, httpB := isHTTPProxyProtocol(a.Protocol) || isPlainHTTP(a), isHTTPProxyProtocol(b.Protocol) || isPlainHTTP(b)
		if httpA != httpB {
			return !httpA
		}
		blkA, blkB := isAIGeoBlockedNode(a), isAIGeoBlockedNode(b)
		if blkA != blkB {
			return !blkA
		}
		if sfA, sfB := speedFailed[nodeID(a)], speedFailed[nodeID(b)]; sfA != sfB {
			return !sfA
		}
		if slowA, slowB := isMeasuredSlowTurtle(a), isMeasuredSlowTurtle(b); slowA != slowB {
			return !slowA
		}
		msA, msB := hasFastResponsiveMeasuredSpeed(a), hasFastResponsiveMeasuredSpeed(b)
		if msA != msB {
			return msA
		}
		if protoA, protoB := selectProtocolSecurityTier(a), selectProtocolSecurityTier(b); protoA != protoB {
			return protoA < protoB
		}
		if cdnA, cdnB := isCDNOrCloudflareRelayNode(a), isCDNOrCloudflareRelayNode(b); cdnA != cdnB {
			return !cdnA
		}
		if msA && msB {
			if bsA, bsB := managerBidirectionalSpeedTier(a), managerBidirectionalSpeedTier(b); bsA != bsB {
				return bsA < bsB
			}
		}

		ti, tj := managerLatencyTier(a.PingMs), managerLatencyTier(b.PingMs)
		if ti != tj {
			return ti < tj
		}

		if flagA, flagB := isFlaggedCleanNode(a), isFlaggedCleanNode(b); flagA != flagB {
			return !flagA
		}

		ri := cfg.GetCountryPriorityRank(a.CountryCode)
		rj := cfg.GetCountryPriorityRank(b.CountryCode)
		if ri != rj {
			return ri < rj
		}

		if aiA, aiB := isAICleanNode(a), isAICleanNode(b); aiA != aiB {
			return aiA
		}
		if cfA, cfB := cfCleanTier(a), cfCleanTier(b); cfA != cfB {
			return cfA < cfB
		}
		if gA, gB := googleCleanTier(a), googleCleanTier(b); gA != gB {
			return gA < gB
		}

		return compareNodesByLatency(a, b)
	})

	best := candidates[0]
	prevID := ""
	if m.activeNode != nil {
		prevID = nodeID(*m.activeNode)
	}
	bestCopy := best
	m.activeNode = &bestCopy
	newID := nodeID(best)

	out := best
	return &out, prevID != newID
}

// ReadinessCounts returns real measured counts of dialable, non-banned, non-tombstoned,
// non-cooldown alive nodes suitable for browser traffic (browserCount) and AI neural nets (aiCount).
func (m *ProtocolManager) ReadinessCounts() (browserCount int, aiCount int) {
	if m == nil {
		return 0, 0
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	seen := make(map[string]struct{}, len(m.nodes))
	for _, raw := range m.nodes {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok {
			continue
		}
		id := nodeID(n)
		if m.isNodeSpeedFailedLocked(id, now) {
			continue
		}
		isActive := m.activeNode != nil && nodeID(*m.activeNode) == id
		if !n.E2EVerified && !n.BrowserVerified && !m.isCustomNodeLocked(n, cfg) && !isActive {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		browserCount++
		if n.E2EVerified && !isHTTPProxyProtocol(n.Protocol) && !isPlainHTTP(n) && !isAIGeoBlockedNode(n) && ((n.CFClean != nil && *n.CFClean) || n.AIVerified) {
			aiCount++
		}
	}
	return browserCount, aiCount
}

func (m *ProtocolManager) hasEligibleE2EVerifiedNodeLocked(cfg config.AppConfig, now time.Time) bool {
	for _, raw := range m.nodes {
		if n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now); ok && n.E2EVerified {
			return true
		}
	}
	return false
}

func (m *ProtocolManager) hasEligibleEncryptedNonBlockedNodeLocked(cfg config.AppConfig, now time.Time) bool {
	for _, raw := range m.nodes {
		if n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now); ok && isEncryptedNonBlockedNode(n) {
			return true
		}
	}
	return false
}

func (m *ProtocolManager) isHealthyActiveForRotationLocked(raw harvester.ProxyNode, cfg config.AppConfig, now time.Time) (harvester.ProxyNode, bool) {
	act, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
	if !ok {
		return act, false
	}
	id := nodeID(act)
	if m.isNodeSpeedFailedLocked(id, now) {
		return act, false
	}
	if !act.E2EVerified && m.hasEligibleE2EVerifiedNodeLocked(cfg, now) {
		return act, false
	}
	if (isHTTPProxyProtocol(act.Protocol) || isPlainHTTP(act) || isAIGeoBlockedNode(act)) && m.hasEligibleEncryptedNonBlockedNodeLocked(cfg, now) {
		return act, false
	}
	return act, true
}

// RotateNode marks failedID with cooldown (and tombstones after consecutive failures)
// and switches the active node to the next best healthy node.
// Concurrent/repeated calls on an already-cooled-down failedID return the already-rotated
// healthy active node without triggering cascading rotations or log spam.
func (m *ProtocolManager) RotateNode(failedID string) *harvester.ProxyNode {
	if m == nil {
		return nil
	}
	m.rotateMu.Lock()
	defer m.rotateMu.Unlock()

	var (
		failedHost          string
		wasTargetInCooldown bool
		reusedActive        *harvester.ProxyNode
	)
	cfg := config.Get()
	now := time.Now()

	m.mu.Lock()
	targetID := strings.TrimSpace(failedID)
	if targetID == "" && m.activeNode != nil {
		targetID = nodeID(*m.activeNode)
	}

	if targetID != "" {
		wasTargetInCooldown = m.isInCooldownLocked(targetID, now)
		var epKey string
		if failedNode, ok := m.findNodeByIDLocked(targetID); ok {
			failedHost = failedNode.Host
			epKey = endpointCooldownKey(failedNode)
			if !wasTargetInCooldown && epKey != "" {
				wasTargetInCooldown = m.isEndpointInCooldownLocked(failedNode, now)
			}
		}
		count, _ := m.recordCooldownFailureLocked(targetID, epKey, now)

		if count >= tombstoneFailureThreshold {
			checker.Tombstones.Add(targetID, "consecutive dial failures", maxFailureCooldown)
			if failedHost != "" && !isLoopbackHost(failedHost) {
				otherHealthyOnHost := false
				for i := range m.nodes {
					n := m.nodes[i]
					if !n.IsAlive || !strings.EqualFold(strings.TrimSpace(n.Host), strings.TrimSpace(failedHost)) {
						continue
					}
					otherID := nodeID(n)
					if otherID == targetID {
						continue
					}
					if m.failures[otherID] < tombstoneFailureThreshold && !m.isInCooldownLocked(otherID, now) && !m.isEndpointInCooldownLocked(n, now) {
						otherHealthyOnHost = true
						break
					}
				}
				if !otherHealthyOnHost && m.activeNode != nil && m.activeNode.IsAlive &&
					strings.EqualFold(strings.TrimSpace(m.activeNode.Host), strings.TrimSpace(failedHost)) &&
					nodeID(*m.activeNode) != targetID &&
					m.failures[nodeID(*m.activeNode)] < tombstoneFailureThreshold &&
					!m.isNodeInCooldownLocked(*m.activeNode, now) {
					otherHealthyOnHost = true
				}
				if !otherHealthyOnHost {
					checker.Tombstones.Add(failedHost, "consecutive dial failures", maxFailureCooldown)
				}
			}
		}

		m.pruneExpiredCooldownsLocked(now)

		if wasTargetInCooldown && m.activeNode != nil && nodeID(*m.activeNode) != targetID {
			if act, ok := m.isHealthyActiveForRotationLocked(*m.activeNode, cfg, now); ok {
				reusedActive = cloneProxyNodePtr(&act)
			}
		}
	}
	m.mu.Unlock()

	if reusedActive != nil {
		return reusedActive
	}

	m.ResetEgressCache()
	next := m.SelectBestNode(cfg.SelectedCountry)
	if next != nil {
		diag.Log("PROTO", "rotated from %s to %s (%s:%d, %s)", targetID, nodeID(*next), next.Host, next.Port, next.CountryCode)
	} else {
		diag.Log("PROTO", "rotation from %s found no healthy replacement node", targetID)
	}
	return next
}

// DialOverseas dials targetAddr via the active node, rotating through up to 8 fallback
// candidates with a short per-attempt timeout if dialing fails.
func (m *ProtocolManager) DialOverseas(ctx context.Context, targetAddr string) (net.Conn, *harvester.ProxyNode, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	candidate := m.GetActiveNode()
	if candidate != nil {
		nowCheck := time.Now()
		if m.isNodeInHardCooldown(*candidate, nowCheck) || m.IsNodeSpeedFailed(nodeID(*candidate)) {
			candidate = nil
		} else if m.isNodeInSoftCooldown(*candidate, nowCheck) && m.hasAnyNonSoftCooledEligible() {
			candidate = nil
		}
	}
	if candidate == nil {
		candidate = m.SelectBestNode(config.Get().SelectedCountry)
	}
	if candidate == nil {
		return nil, nil, errors.New("manager: no healthy overseas proxy nodes available")
	}

	tried := make(map[string]struct{}, maxDialOverseasRotations+1)
	var lastErr error

	for attempt := 0; attempt <= maxDialOverseasRotations; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, nil, fmt.Errorf("%w (last dial error: %v)", err, lastErr)
			}
			return nil, nil, err
		}

		nowAttempt := time.Now()
		if m.isNodeInHardCooldown(*candidate, nowAttempt) || (m.isNodeInSoftCooldown(*candidate, nowAttempt) && m.hasAnyNonSoftCooledEligible()) {
			next := m.SelectBestNode(config.Get().SelectedCountry)
			if next == nil || m.isNodeInHardCooldown(*next, nowAttempt) || (m.isNodeInSoftCooldown(*next, nowAttempt) && m.hasAnyNonSoftCooledEligible()) {
				break
			}
			candidate = next
		}

		id := nodeID(*candidate)
		if _, seen := tried[id]; seen {
			break
		}
		tried[id] = struct{}{}

		attemptCtx, cancel := withAttemptTimeout(ctx, m.attemptTimeoutForOverseasDial(*candidate))
		conn, err := m.DialNode(attemptCtx, *candidate, targetAddr)
		cancel()

		if err == nil {
			m.SetActiveNode(candidate)
			cp := *candidate
			return conn, &cp, nil
		}

		lastErr = err
		if IsCallerContextError(ctx, err) {
			return nil, nil, err
		}
		if IsTargetUnreachableViaProxyError(err) {
			diag.Log("PROTO", "dial overseas attempt %d via %s target-side rejection (keeping node unpenalized): %v", attempt+1, id, err)
			if ShouldReturnTargetUnreachableImmediately(*candidate, err) {
				break
			}
			excluded := make(map[string]bool, len(tried))
			for k := range tried {
				excluded[k] = true
			}
			cands := m.ListCandidateNodesDiverse(maxDialOverseasRotations+2, excluded)
			if len(cands) == 0 {
				break
			}
			nextCand := cands[0]
			candidate = &nextCand
			continue
		}
		diag.Log("PROTO", "dial overseas attempt %d via %s failed: %v", attempt+1, id, err)

		if attempt == maxDialOverseasRotations {
			m.recordOverseasDialFailure(*candidate, err, tried)
			break
		}

		next := m.recordOverseasDialFailure(*candidate, err, tried)
		if next == nil {
			break
		}
		candidate = next
	}

	if lastErr == nil {
		lastErr = errors.New("manager: no candidate overseas proxy nodes succeeded")
	}
	return nil, nil, lastErr
}

// recordOverseasDialFailure softens single attempt timeouts on E2E-verified nodes into softCooldowns
// so transient Wi-Fi congestion does not hard-cool an entire small pool simultaneously.
func (m *ProtocolManager) recordOverseasDialFailure(candidate harvester.ProxyNode, err error, tried map[string]struct{}) *harvester.ProxyNode {
	id := nodeID(candidate)
	if candidate.E2EVerified && isTransientDialTimeoutErr(err) {
		m.RecordTransientRoundtripHiccup(&candidate, false, false)
		excluded := make(map[string]bool, len(tried)+1)
		for k := range tried {
			excluded[k] = true
		}
		excluded[id] = true
		cands := m.ListCandidateNodesDiverse(maxDialOverseasRotations+2, excluded)
		if len(cands) > 0 {
			next := cands[0]
			return &next
		}
		if best := m.SelectBestNode(config.Get().SelectedCountry); best != nil && !excluded[nodeID(*best)] {
			return best
		}
		return nil
	}
	return m.RotateNode(id)
}

// NodeKey returns the stable canonical identifier for node.
func NodeKey(node harvester.ProxyNode) string {
	return nodeID(normalizeNode(node))
}

// GetNodeByKey returns a cloned node matching key if it is present in the pool,
// alive, non-blacklisted, non-tombstoned, and not in failure cooldown.
func (m *ProtocolManager) GetNodeByKey(key string) (*harvester.ProxyNode, bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, false
	}

	cfg := config.Get()
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, raw := range m.nodes {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok || nodeID(n) != key {
			continue
		}
		cp := n
		return &cp, true
	}
	return nil, false
}

func (m *ProtocolManager) isCustomNode(n harvester.ProxyNode, cfg config.AppConfig) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.isCustomNodeLocked(n, cfg)
}

func (m *ProtocolManager) isCustomNodeLocked(n harvester.ProxyNode, cfg config.AppConfig) bool {
	if strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom") {
		return true
	}
	if _, ok := m.customIDs[nodeID(n)]; ok {
		return true
	}
	if _, ok := m.customIDs[hostPortKey(n.Host, n.Port)]; ok {
		return true
	}
	raw := strings.TrimSpace(n.RawURL)
	hp := net.JoinHostPort(strings.TrimSpace(n.Host), fmt.Sprintf("%d", n.Port))
	for _, entry := range cfg.CustomProxies {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if raw != "" && trimmed == raw {
			return true
		}
		if u, err := url.Parse(trimmed); err == nil && strings.EqualFold(u.Host, hp) {
			return true
		}
	}
	return false
}
