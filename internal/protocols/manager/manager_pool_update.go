package manager

import (
	"strings"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/harvester"
)

// SetNodes replaces the managed proxy pool with nodes, filtering out blacklisted or broken hosts.
func (m *ProtocolManager) SetNodes(nodes []harvester.ProxyNode) {
	cfg := config.Get()
	cleaned := sanitizeNodes(nodes, cfg)
	cfMap := make(map[string]bool)
	gMap := make(map[string]bool)
	claudeMap := make(map[string]bool)
	openaiMap := make(map[string]bool)
	geminiMap := make(map[string]bool)
	spMap := make(map[string]float64)
	upMap := make(map[string]float64)
	ecMap := make(map[string]string)
	asnMap := make(map[string]string)
	aiGeoMap := make(map[string]bool)
	hasE2E := false
	hasEncryptedNonBlocked := false
	for _, n := range cleaned {
		if n.E2EVerified {
			hasE2E = true
		}
		if n.IsAlive && isEncryptedNonBlockedNode(n) {
			hasEncryptedNonBlocked = true
		}
		id := nodeID(n)
		if n.CFClean != nil {
			cfMap[id] = *n.CFClean
		}
		if n.GoogleClean != nil {
			gMap[id] = *n.GoogleClean
		}
		if n.ClaudeClean != nil {
			claudeMap[id] = *n.ClaudeClean
		}
		if n.OpenAIClean != nil {
			openaiMap[id] = *n.OpenAIClean
		}
		if n.GeminiClean != nil {
			geminiMap[id] = *n.GeminiClean
		}
		if n.SpeedMbps > 0 {
			spMap[id] = n.SpeedMbps
		}
		if n.UploadMbps > 0 {
			upMap[id] = n.UploadMbps
		}
		if n.EntryCountry != "" {
			ecMap[id] = n.EntryCountry
		}
		if n.EgressASN != "" {
			asnMap[id] = n.EgressASN
		}
		if n.AIGeoBlocked != nil {
			aiGeoMap[id] = *n.AIGeoBlocked
		} else if checker.IsAIGeoBlockedASN(n.EgressASN) {
			aiGeoMap[id] = true
		}
	}

	m.mu.Lock()
	m.nodes = cleaned
	m.cfClean = cfMap
	m.googleClean = gMap
	m.claudeClean = claudeMap
	m.openaiClean = openaiMap
	m.geminiClean = geminiMap
	m.speedMap = spMap
	m.uploadMap = upMap
	m.entryCountryMap = ecMap
	m.egressASNMap = asnMap
	m.aiGeoBlockedMap = aiGeoMap
	for id := range spMap {
		delete(m.speedFailCooldown, id)
	}
	clearEgress := false
	if m.activeNode != nil {
		act := normalizeNode(*m.activeNode)
		m.hydrateNodeCapabilitiesLocked(&act)
		if isNodePolicyBanned(act, cfg) ||
			checker.Tombstones.IsTombstoned(act.Host) ||
			checker.Tombstones.IsTombstoned(nodeID(act)) ||
			(hasE2E && !act.E2EVerified) ||
			(hasEncryptedNonBlocked && (isHTTPProxyProtocol(act.Protocol) || isPlainHTTP(act) || isAIGeoBlockedNode(act))) {
			m.activeNode = nil
			clearEgress = true
		}
	}
	m.mu.Unlock()
	if clearEgress {
		m.ResetEgressCache()
	}
}

func normalizeSelectedCountry(cfg config.AppConfig) string {
	sel := strings.ToUpper(strings.TrimSpace(cfg.SelectedCountry))
	if sel == "" || sel == "AUTO" || cfg.IsCountryBanned(sel) {
		return "AUTO"
	}
	return sel
}

func (m *ProtocolManager) ensureCapabilityMapsLocked() {
	if m.cfClean == nil {
		m.cfClean = make(map[string]bool)
	}
	if m.googleClean == nil {
		m.googleClean = make(map[string]bool)
	}
	if m.claudeClean == nil {
		m.claudeClean = make(map[string]bool)
	}
	if m.openaiClean == nil {
		m.openaiClean = make(map[string]bool)
	}
	if m.geminiClean == nil {
		m.geminiClean = make(map[string]bool)
	}
	if m.speedMap == nil {
		m.speedMap = make(map[string]float64)
	}
	if m.uploadMap == nil {
		m.uploadMap = make(map[string]float64)
	}
	if m.entryCountryMap == nil {
		m.entryCountryMap = make(map[string]string)
	}
	if m.egressASNMap == nil {
		m.egressASNMap = make(map[string]string)
	}
	if m.aiGeoBlockedMap == nil {
		m.aiGeoBlockedMap = make(map[string]bool)
	}
}

func mergeRetainedNodeMetadata(dst, src *harvester.ProxyNode) {
	if dst == nil || src == nil {
		return
	}
	if src.AIVerified {
		dst.AIVerified = true
	}
	if dst.UDPSupported == nil && src.UDPSupported != nil {
		v := *src.UDPSupported
		dst.UDPSupported = &v
	}
	if dst.CFClean == nil && src.CFClean != nil {
		v := *src.CFClean
		dst.CFClean = &v
	}
	if dst.GoogleClean == nil && src.GoogleClean != nil {
		v := *src.GoogleClean
		dst.GoogleClean = &v
	}
	if dst.ClaudeClean == nil && src.ClaudeClean != nil {
		v := *src.ClaudeClean
		dst.ClaudeClean = &v
	}
	if dst.OpenAIClean == nil && src.OpenAIClean != nil {
		v := *src.OpenAIClean
		dst.OpenAIClean = &v
	}
	if dst.GeminiClean == nil && src.GeminiClean != nil {
		v := *src.GeminiClean
		dst.GeminiClean = &v
	}
	if dst.SpeedMbps <= 0 && src.SpeedMbps > 0 {
		dst.SpeedMbps = src.SpeedMbps
	}
	if dst.UploadMbps <= 0 && src.UploadMbps > 0 {
		dst.UploadMbps = src.UploadMbps
	}
	if strings.TrimSpace(dst.EntryCountry) == "" && strings.TrimSpace(src.EntryCountry) != "" {
		dst.EntryCountry = normalizeCountryTag(src.EntryCountry)
	}
	if strings.TrimSpace(dst.EgressASN) == "" && strings.TrimSpace(src.EgressASN) != "" {
		dst.EgressASN = strings.TrimSpace(src.EgressASN)
	}
	asnChangedToClean := strings.TrimSpace(dst.EgressASN) != "" &&
		strings.TrimSpace(src.EgressASN) != "" &&
		!strings.EqualFold(strings.TrimSpace(dst.EgressASN), strings.TrimSpace(src.EgressASN)) &&
		!checker.IsAIGeoBlockedASN(dst.EgressASN)
	if dst.AIGeoBlocked == nil && src.AIGeoBlocked != nil && !asnChangedToClean {
		v := *src.AIGeoBlocked
		dst.AIGeoBlocked = &v
	} else if src.AIGeoBlocked != nil && *src.AIGeoBlocked && !asnChangedToClean && (dst.AIGeoBlocked == nil || !*dst.AIGeoBlocked) {
		v := true
		dst.AIGeoBlocked = &v
	}
}

func (m *ProtocolManager) mergeNodeCapabilitiesLocked(n *harvester.ProxyNode, prevNodes map[string]harvester.ProxyNode) {
	m.ensureCapabilityMapsLocked()
	n.EntryCountry = normalizeCountryTag(n.EntryCountry)
	n.EgressASN = strings.TrimSpace(n.EgressASN)
	id := nodeID(*n)
	asnChangedToClean := false
	if prev, ok := prevNodes[id]; ok {
		if strings.TrimSpace(n.EgressASN) != "" &&
			strings.TrimSpace(prev.EgressASN) != "" &&
			!strings.EqualFold(strings.TrimSpace(n.EgressASN), strings.TrimSpace(prev.EgressASN)) &&
			!checker.IsAIGeoBlockedASN(n.EgressASN) {
			asnChangedToClean = true
		}
		mergeRetainedNodeMetadata(n, &prev)
	}
	if n.CFClean == nil {
		if v, ok := m.cfClean[id]; ok {
			cv := v
			n.CFClean = &cv
		}
	}
	if n.CFClean != nil {
		m.cfClean[id] = *n.CFClean
	}
	if n.GoogleClean == nil {
		if v, ok := m.googleClean[id]; ok {
			gv := v
			n.GoogleClean = &gv
		}
	}
	if n.GoogleClean != nil {
		m.googleClean[id] = *n.GoogleClean
	}
	if n.ClaudeClean == nil {
		if v, ok := m.claudeClean[id]; ok {
			cv := v
			n.ClaudeClean = &cv
		}
	}
	if n.ClaudeClean != nil {
		m.claudeClean[id] = *n.ClaudeClean
	}
	if n.OpenAIClean == nil {
		if v, ok := m.openaiClean[id]; ok {
			ov := v
			n.OpenAIClean = &ov
		}
	}
	if n.OpenAIClean != nil {
		m.openaiClean[id] = *n.OpenAIClean
	}
	if n.GeminiClean == nil {
		if v, ok := m.geminiClean[id]; ok {
			gv := v
			n.GeminiClean = &gv
		}
	}
	if n.GeminiClean != nil {
		m.geminiClean[id] = *n.GeminiClean
	}
	if n.SpeedMbps <= 0 {
		if sp, ok := m.speedMap[id]; ok && sp > 0 {
			n.SpeedMbps = sp
		}
	}
	if n.SpeedMbps > 0 {
		m.speedMap[id] = n.SpeedMbps
	}
	if n.UploadMbps <= 0 {
		if up, ok := m.uploadMap[id]; ok && up > 0 {
			n.UploadMbps = up
		}
	}
	if n.UploadMbps > 0 {
		m.uploadMap[id] = n.UploadMbps
	}
	if n.EntryCountry == "" {
		if ec, ok := m.entryCountryMap[id]; ok && ec != "" {
			n.EntryCountry = ec
		}
	}
	if n.EntryCountry != "" {
		m.entryCountryMap[id] = n.EntryCountry
	}
	if n.EgressASN == "" {
		if asn, ok := m.egressASNMap[id]; ok && asn != "" {
			n.EgressASN = asn
		}
	}
	if n.EgressASN != "" {
		m.egressASNMap[id] = n.EgressASN
	}
	if n.AIGeoBlocked == nil && !asnChangedToClean {
		if v, ok := m.aiGeoBlockedMap[id]; ok {
			av := v
			n.AIGeoBlocked = &av
		}
	}
	if n.AIGeoBlocked == nil && checker.IsAIGeoBlockedASN(n.EgressASN) {
		v := true
		n.AIGeoBlocked = &v
	}
	if n.AIGeoBlocked != nil {
		m.aiGeoBlockedMap[id] = *n.AIGeoBlocked
	} else if asnChangedToClean {
		delete(m.aiGeoBlockedMap, id)
	}
}

func (m *ProtocolManager) isUsableVerifiedOrCustomLocked(n harvester.ProxyNode, cfg config.AppConfig, now time.Time) bool {
	if _, ok := m.isEligibleGenericNodeLocked(n, cfg, now); !ok {
		return false
	}
	return n.E2EVerified || n.BrowserVerified || m.isCustomNodeLocked(n, cfg)
}

func (m *ProtocolManager) finalizeActiveAfterPoolUpdateLocked(cfg config.AppConfig, sel, prevActiveID string, now time.Time) bool {
	hasE2EVerified := false
	hasBrowserVerified := false
	hasEncryptedNonBlocked := false
	hasSelectedCountryE2E := false
	hasSelectedCountryAny := false
	hasTier0 := false
	hasSelectedCountryTier0 := false
	hasFastTier0 := false
	hasSelectedCountryFastTier0 := false
	for _, raw := range m.nodes {
		n := normalizeNode(raw)
		m.hydrateNodeCapabilitiesLocked(&n)
		id := nodeID(n)
		if !n.IsAlive || isNodePolicyBanned(n, cfg) || m.isNodeInCooldownLocked(n, now) || checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(id) {
			continue
		}
		if isPlainHTTP(n) && !m.isCustomNodeLocked(n, cfg) {
			continue
		}
		if isEncryptedNonBlockedNode(n) {
			hasEncryptedNonBlocked = true
		}
		if n.E2EVerified {
			hasE2EVerified = true
		}
		if n.BrowserVerified {
			hasBrowserVerified = true
		}
		isNodeTier0 := n.E2EVerified &&
			isBidirectionalTier0Node(n) &&
			!m.isNodeSpeedFailedLocked(id, now) &&
			!isHTTPProxyProtocol(n.Protocol) &&
			!isPlainHTTP(n) &&
			!isAIGeoBlockedNode(n)
		if isNodeTier0 {
			hasTier0 = true
			if n.PingMs <= config.TargetMaxPingMs {
				hasFastTier0 = true
			}
		}
		if sel != "AUTO" && strings.EqualFold(n.CountryCode, sel) {
			if hasEncryptedNonBlocked && (isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) || isAIGeoBlockedNode(n)) {
				continue
			}
			hasSelectedCountryAny = true
			if n.E2EVerified {
				hasSelectedCountryE2E = true
			}
			if isNodeTier0 {
				hasSelectedCountryTier0 = true
				if n.PingMs <= config.TargetMaxPingMs {
					hasSelectedCountryFastTier0 = true
				}
			}
		}
	}
	hasSelectedCountry := hasSelectedCountryE2E || (!hasE2EVerified && hasSelectedCountryAny)
	effectiveHasTier0 := hasTier0
	effectiveHasFastTier0 := hasFastTier0
	if hasSelectedCountry {
		effectiveHasTier0 = hasSelectedCountryTier0
		effectiveHasFastTier0 = hasSelectedCountryFastTier0
	}

	stillValid := false
	if prevActiveID != "" {
		for _, raw := range m.nodes {
			n := normalizeNode(raw)
			m.hydrateNodeCapabilitiesLocked(&n)
			if nodeID(n) == prevActiveID && n.IsAlive && !isNodePolicyBanned(n, cfg) && !m.isNodeInCooldownLocked(n, now) {
				if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(prevActiveID) {
					break
				}
				if m.isNodeSpeedFailedLocked(prevActiveID, now) {
					break
				}
				if isPlainHTTP(n) && !m.isCustomNodeLocked(n, cfg) {
					break
				}
				if hasEncryptedNonBlocked && (isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) || isAIGeoBlockedNode(n)) {
					break
				}
				if hasSelectedCountry && !strings.EqualFold(n.CountryCode, sel) {
					break
				}
				if !n.E2EVerified && hasE2EVerified {
					break
				}
				if !n.E2EVerified && !n.BrowserVerified && hasBrowserVerified {
					break
				}
				isComfortSticky := sel == "AUTO" &&
					n.E2EVerified &&
					IsComfortNode(n) &&
					!isHTTPProxyProtocol(n.Protocol) &&
					!isPlainHTTP(n) &&
					!isAIGeoBlockedNode(n) &&
					!isFlaggedCleanNode(n) &&
					(isEncryptedProxyProtocol(n.Protocol) || !hasEncryptedNonBlocked) &&
					!effectiveHasFastTier0
				if effectiveHasTier0 && !(n.E2EVerified && isBidirectionalTier0Node(n)) && !isComfortSticky {
					break
				}
				cp := n
				m.activeNode = &cp
				stillValid = true
				break
			}
		}
	}
	if !stillValid {
		m.activeNode = nil
	}
	return stillValid
}

func (m *ProtocolManager) safeMergePoolLocked(cleaned []harvester.ProxyNode, cfg config.AppConfig, prevNodes map[string]harvester.ProxyNode) {
	merged := make([]harvester.ProxyNode, 0, len(m.nodes)+len(cleaned))
	idxByID := make(map[string]int, len(m.nodes)+len(cleaned))

	for _, existing := range m.nodes {
		norm := normalizeNode(existing)
		if !norm.IsAlive || strings.TrimSpace(norm.Host) == "" || norm.Port <= 0 || norm.Port > 65535 {
			continue
		}
		m.mergeNodeCapabilitiesLocked(&norm, prevNodes)
		if isNodePolicyBanned(norm, cfg) {
			continue
		}
		id := nodeID(norm)
		if _, dup := idxByID[id]; dup {
			continue
		}
		idxByID[id] = len(merged)
		merged = append(merged, norm)
	}

	for _, inc := range cleaned {
		if !inc.IsAlive {
			continue
		}
		m.mergeNodeCapabilitiesLocked(&inc, prevNodes)
		if isNodePolicyBanned(inc, cfg) {
			continue
		}
		id := nodeID(inc)
		if idx, exists := idxByID[id]; exists {
			cur := merged[idx]
			if nodeVerificationTier(inc) <= nodeVerificationTier(cur) {
				mergeRetainedNodeMetadata(&inc, &cur)
				if cur.BrowserVerified {
					inc.BrowserVerified = true
				}
				if cur.E2EVerified && !inc.E2EVerified {
					inc.E2EVerified = true
				}
				merged[idx] = inc
			} else {
				mergeRetainedNodeMetadata(&cur, &inc)
				if inc.BrowserVerified {
					cur.BrowserVerified = true
				}
				merged[idx] = cur
			}
			continue
		}
		idxByID[id] = len(merged)
		merged = append(merged, inc)
	}

	m.nodes = merged
}

// SafeMergePool safely merges incoming verified or alive nodes into the active pool without
// wiping or downgrading existing higher-tier verified nodes, re-electing activeNode if needed.
func (m *ProtocolManager) SafeMergePool(nodes []harvester.ProxyNode) {
	if m == nil {
		return
	}
	cfg := config.Get()
	cleaned := sanitizeNodes(nodes, cfg)
	sel := normalizeSelectedCountry(cfg)

	m.mu.Lock()
	prevActiveID := ""
	prevNodes := make(map[string]harvester.ProxyNode, len(m.nodes)+1)
	for _, existing := range m.nodes {
		prevNodes[nodeID(normalizeNode(existing))] = existing
	}
	if m.activeNode != nil {
		prevActiveID = nodeID(*m.activeNode)
		if _, exists := prevNodes[prevActiveID]; !exists {
			prevNodes[prevActiveID] = *m.activeNode
		}
	}

	now := time.Now()
	m.safeMergePoolLocked(cleaned, cfg, prevNodes)
	stillValid := m.finalizeActiveAfterPoolUpdateLocked(cfg, sel, prevActiveID, now)
	resetEgress := false
	if !stillValid {
		selected, _ := m.selectBestNodeLocked(cfg, cfg.SelectedCountry, now)
		newID := ""
		if selected != nil {
			newID = nodeID(*selected)
		}
		if newID != prevActiveID {
			resetEgress = true
		}
	}
	m.mu.Unlock()

	if resetEgress {
		m.ResetEgressCache()
	}
}

// SwitchPool atomically replaces the pool, re-electing an active node if needed and
// resetting the egress IP cache when the active node changes.
// Non-wipe guard: if incoming nodes contain ZERO alive usable (E2EVerified, BrowserVerified, or custom)
// nodes while the live pool already holds >= 1 healthy E2EVerified/BrowserVerified/custom node,
// existing healthy nodes are preserved via SafeMergePool semantics instead of wiping the pool.
func (m *ProtocolManager) SwitchPool(nodes []harvester.ProxyNode) {
	cfg := config.Get()
	cleaned := sanitizeNodes(nodes, cfg)
	sel := normalizeSelectedCountry(cfg)

	m.mu.Lock()
	prevActiveID := ""
	prevNodes := make(map[string]harvester.ProxyNode, len(m.nodes)+1)
	for _, existing := range m.nodes {
		prevNodes[nodeID(normalizeNode(existing))] = existing
	}
	if m.activeNode != nil {
		prevActiveID = nodeID(*m.activeNode)
		if _, exists := prevNodes[prevActiveID]; !exists {
			prevNodes[prevActiveID] = *m.activeNode
		}
	}

	now := time.Now()
	incomingUsable := 0
	for _, n := range cleaned {
		if m.isUsableVerifiedOrCustomLocked(n, cfg, now) {
			incomingUsable++
		}
	}
	existingUsable := 0
	for _, existing := range m.nodes {
		if n, ok := m.isEligibleGenericNodeAllowSoftLocked(normalizeNode(existing), cfg, now); ok && (n.E2EVerified || n.BrowserVerified || m.isCustomNodeLocked(n, cfg)) {
			existingUsable++
		}
	}

	if incomingUsable == 0 && existingUsable > 0 {
		m.safeMergePoolLocked(cleaned, cfg, prevNodes)
	} else {
		for i := range cleaned {
			m.mergeNodeCapabilitiesLocked(&cleaned[i], prevNodes)
		}

		// Preserve active user-custom nodes that are not already in the incoming pool snapshot.
		seenIDs := make(map[string]struct{}, len(cleaned))
		for _, n := range cleaned {
			seenIDs[nodeID(n)] = struct{}{}
		}
		for _, existing := range m.nodes {
			norm := normalizeNode(existing)
			id := nodeID(norm)
			if _, exists := seenIDs[id]; exists {
				continue
			}
			m.hydrateNodeCapabilitiesLocked(&norm)
			if m.isCustomNodeLocked(norm, cfg) && !isNodePolicyBanned(norm, cfg) {
				cleaned = append(cleaned, norm)
				seenIDs[id] = struct{}{}
			}
		}
		m.nodes = cleaned
	}

	stillValid := m.finalizeActiveAfterPoolUpdateLocked(cfg, sel, prevActiveID, now)
	resetEgress := false
	if !stillValid {
		selected, _ := m.selectBestNodeLocked(cfg, cfg.SelectedCountry, now)
		newID := ""
		if selected != nil {
			newID = nodeID(*selected)
		}
		if newID != prevActiveID {
			resetEgress = true
		}
	}
	m.mu.Unlock()

	if resetEgress {
		m.ResetEgressCache()
	}
}

// GetNodes returns a snapshot copy of all nodes in the pool.
func (m *ProtocolManager) GetNodes() []harvester.ProxyNode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]harvester.ProxyNode, len(m.nodes))
	copy(out, m.nodes)
	return out
}

// GetActiveNode returns a copy of the currently active node, or nil if none is active.
func (m *ProtocolManager) GetActiveNode() *harvester.ProxyNode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.activeNode == nil {
		return nil
	}
	cp := *m.activeNode
	return &cp
}

// SetActiveNode sets the active proxy node (ignoring banned or tombstoned nodes) and resets
// the egress cache if the active node changed.
func (m *ProtocolManager) SetActiveNode(node *harvester.ProxyNode) {
	if node == nil {
		m.mu.Lock()
		hadActive := m.activeNode != nil
		m.activeNode = nil
		m.mu.Unlock()
		if hadActive {
			m.ResetEgressCache()
		}
		return
	}

	norm := normalizeNode(*node)
	cfg := config.Get()
	id := nodeID(norm)
	if isNodePolicyBanned(norm, cfg) ||
		checker.Tombstones.IsTombstoned(norm.Host) ||
		checker.Tombstones.IsTombstoned(id) {
		diag.Log("PROTO", "rejected SetActiveNode for banned/tombstoned node %s (%s)", norm.Host, norm.CountryCode)
		return
	}

	m.mu.Lock()
	prevID := ""
	if m.activeNode != nil {
		prevID = nodeID(*m.activeNode)
	}
	cp := norm
	m.activeNode = &cp
	m.mu.Unlock()

	if prevID != id {
		m.ResetEgressCache()
	}
}
