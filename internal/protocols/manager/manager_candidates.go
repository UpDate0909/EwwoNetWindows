package manager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
)

// ListCandidateNodesDiverse selects alive, non-blacklisted, non-tombstoned, non-cooldown,
// non-plain-HTTP (unless custom) nodes whose NodeKey is not in excluded, grouped by CountryCode,
// sorted within each country by verification tier + latency/speed, ordered across countries by priority rank + best ping,
// and interleaved round-robin up to limit (defaulting to 6 if limit <= 0).
func (m *ProtocolManager) ListCandidateNodesDiverse(limit int, excluded map[string]bool) []harvester.ProxyNode {
	if limit <= 0 {
		limit = 6
	}

	cfg := config.Get()
	now := time.Now()

	m.mu.Lock()
	speedFailed := m.snapshotSpeedFailedLocked(now)
	tier0Nodes := make([]harvester.ProxyNode, 0, len(m.nodes))
	emergencyNodes := make([]harvester.ProxyNode, 0, len(m.nodes))
	seen := make(map[string]struct{}, len(m.nodes))
	for _, raw := range m.nodes {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok {
			continue
		}
		id := nodeID(n)
		if excluded[id] {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if n.E2EVerified && isBidirectionalTier0Node(n) && !speedFailed[id] {
			tier0Nodes = append(tier0Nodes, n)
		} else {
			emergencyNodes = append(emergencyNodes, n)
		}
	}
	var softFallback []harvester.ProxyNode
	var softExpiries map[string]time.Time
	if len(tier0Nodes) == 0 && len(emergencyNodes) == 0 {
		softSeen := make(map[string]struct{}, len(m.nodes))
		softExpiries = make(map[string]time.Time, len(m.nodes))
		for _, raw := range m.nodes {
			n, ok := m.isEligibleGenericNodeAllowSoftLocked(raw, cfg, now)
			if !ok {
				continue
			}
			id := nodeID(n)
			if excluded[id] {
				continue
			}
			if _, dup := softSeen[id]; dup {
				continue
			}
			softSeen[id] = struct{}{}
			if exp := m.softCooldownExpiryLocked(n, now); !exp.IsZero() {
				softExpiries[id] = exp
			}
			softFallback = append(softFallback, n)
		}
	}
	m.mu.Unlock()

	if len(tier0Nodes) == 0 && len(emergencyNodes) == 0 {
		if len(softFallback) == 0 {
			return []harvester.ProxyNode{}
		}
		sort.SliceStable(softFallback, func(i, j int) bool {
			a, b := softFallback[i], softFallback[j]
			if less, decided := compareSoftCooldownExpiry(a, b, softExpiries); decided {
				return less
			}
			return compareNodesByLatency(a, b)
		})
		if len(softFallback) > limit {
			softFallback = softFallback[:limit]
		}
		return softFallback
	}

	interleaveDiverse := func(pool []harvester.ProxyNode, maxOut int) []harvester.ProxyNode {
		if len(pool) == 0 || maxOut <= 0 {
			return nil
		}
		byCountry := make(map[string][]harvester.ProxyNode)
		for _, n := range pool {
			byCountry[n.CountryCode] = append(byCountry[n.CountryCode], n)
		}

		type countryBucket struct {
			cc    string
			rank  int
			nodes []harvester.ProxyNode
		}

		buckets := make([]countryBucket, 0, len(byCountry))
		for cc, nodes := range byCountry {
			sort.Slice(nodes, func(i, j int) bool {
				a, b := nodes[i], nodes[j]
				if vi, vj := nodeVerificationTier(a), nodeVerificationTier(b); vi != vj {
					return vi < vj
				}
				if sfA, sfB := speedFailed[nodeID(a)], speedFailed[nodeID(b)]; sfA != sfB {
					return !sfA
				}
				if slowA, slowB := isMeasuredSlowTurtle(a), isMeasuredSlowTurtle(b); slowA != slowB {
					return !slowA
				}
				udpI := a.UDPSupported != nil && *a.UDPSupported
				udpJ := b.UDPSupported != nil && *b.UDPSupported
				if udpI != udpJ {
					return udpI
				}
				if cfI, cfJ := cfCleanTier(a), cfCleanTier(b); cfI != cfJ {
					return cfI < cfJ
				}
				msA, msB := hasFastResponsiveMeasuredSpeed(a), hasFastResponsiveMeasuredSpeed(b)
				if msA != msB {
					return msA
				}
				if msA && msB {
					if bsA, bsB := managerBidirectionalSpeedTier(a), managerBidirectionalSpeedTier(b); bsA != bsB {
						return bsA < bsB
					}
				}
				return compareNodesByLatency(a, b)
			})
			buckets = append(buckets, countryBucket{
				cc:    cc,
				rank:  cfg.GetCountryPriorityRank(cc),
				nodes: nodes,
			})
		}

		sort.Slice(buckets, func(i, j int) bool {
			a, b := buckets[i].nodes[0], buckets[j].nodes[0]
			if vi, vj := nodeVerificationTier(a), nodeVerificationTier(b); vi != vj {
				return vi < vj
			}
			if sfA, sfB := speedFailed[nodeID(a)], speedFailed[nodeID(b)]; sfA != sfB {
				return !sfA
			}
			if slowA, slowB := isMeasuredSlowTurtle(a), isMeasuredSlowTurtle(b); slowA != slowB {
				return !slowA
			}
			udpI := a.UDPSupported != nil && *a.UDPSupported
			udpJ := b.UDPSupported != nil && *b.UDPSupported
			if udpI != udpJ {
				return udpI
			}
			if buckets[i].rank != buckets[j].rank {
				return buckets[i].rank < buckets[j].rank
			}
			if a.PingMs != b.PingMs || a.SpeedMbps != b.SpeedMbps || a.UploadMbps != b.UploadMbps {
				return compareNodesByLatency(a, b)
			}
			return buckets[i].cc < buckets[j].cc
		})

		res := make([]harvester.ProxyNode, 0, maxOut)
		for depth := 0; len(res) < maxOut; depth++ {
			added := false
			for _, b := range buckets {
				if depth < len(b.nodes) {
					res = append(res, b.nodes[depth])
					added = true
					if len(res) >= maxOut {
						break
					}
				}
			}
			if !added {
				break
			}
		}
		return res
	}

	out := make([]harvester.ProxyNode, 0, limit)
	if len(tier0Nodes) > 0 {
		out = append(out, interleaveDiverse(tier0Nodes, limit)...)
	}
	if len(out) < limit && len(emergencyNodes) > 0 {
		out = append(out, interleaveDiverse(emergencyNodes, limit-len(out))...)
	}
	return out
}

func isResponsiveMediaPing(pingMs int) bool {
	return pingMs <= 0 || pingMs <= 800
}

func hasFastResponsiveMeasuredSpeed(n harvester.ProxyNode) bool {
	return hasUsableMeasuredSpeed(n) && isResponsiveMediaPing(n.PingMs)
}

func fastMediaSpeedTier(n harvester.ProxyNode) int {
	if isMeasuredSlowTurtle(n) {
		return 7
	}
	if !isResponsiveMediaPing(n.PingMs) {
		if isBidirectionalTier0Node(n) {
			return 0
		}
		if n.PingMs <= config.SoftMaxFallbackPingMs && n.E2EVerified && hasEncryptedProxyTransport(n) {
			return 5
		}
		return 6
	}
	if isBidirectionalTier0Node(n) {
		return 0
	}
	if n.SpeedMbps >= config.TargetMinSpeedMbps && (n.UploadMbps <= 0 || n.UploadMbps >= config.TargetMinUploadMbps) {
		return 1
	}
	if n.SpeedMbps > 0 {
		eff := n.SpeedMbps
		if n.UploadMbps > 0 && n.UploadMbps < eff {
			eff = n.UploadMbps
		}
		switch {
		case eff >= 10.0:
			return 2
		case eff >= 5.0:
			return 3
		case eff >= config.EmergencyMinSpeedMbps:
			return 4
		default:
			return 7
		}
	}
	if n.E2EVerified && hasEncryptedProxyTransport(n) && (n.PingMs <= 600 || isQUICProxyProtocol(n.Protocol)) {
		return 5
	}
	return 6
}

// youtubeRUOverlapCountryRank gives a soft preference (never a whitelist!) on YouTube
// overseas fallback to non-blacklisted countries with high RU/EU catalog overlap so both
// RU/CIS-licensed and Western videos stay playable. DE is ranked first due to broad free-pool
// availability and catalog overlap. All other non-blacklisted countries remain eligible at rank 2.
func youtubeRUOverlapCountryRank(cc string) int {
	switch strings.ToUpper(strings.TrimSpace(cc)) {
	case "DE":
		return 0
	case "CZ", "LV", "LT", "EE", "IL", "AM", "GE", "KZ":
		return 1
	default:
		return 2
	}
}

func (m *ProtocolManager) listFastMediaCandidates(limit int, excluded map[string]bool) []harvester.ProxyNode {
	if limit <= 0 {
		limit = 6
	}
	cfg := config.Get()
	now := time.Now()

	m.mu.Lock()
	var activeID string
	if m.activeNode != nil {
		activeID = nodeID(*m.activeNode)
	}
	speedFailed := m.snapshotSpeedFailedLocked(now)
	cands := make([]harvester.ProxyNode, 0, len(m.nodes))
	fallbackSpeedFailed := make([]harvester.ProxyNode, 0, 8)
	seen := make(map[string]struct{}, len(m.nodes))
	for _, raw := range m.nodes {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok {
			continue
		}
		m.hydrateNodeCapabilitiesLocked(&n)
		id := nodeID(n)
		if excluded[id] {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if speedFailed[id] {
			fallbackSpeedFailed = append(fallbackSpeedFailed, n)
			continue
		}
		cands = append(cands, n)
	}
	if len(cands) == 0 && len(fallbackSpeedFailed) > 0 {
		cands = fallbackSpeedFailed
	}
	var softExpiries map[string]time.Time
	usedSoftFallback := false
	if len(cands) == 0 {
		softSeen := make(map[string]struct{}, len(m.nodes))
		softExpiries = make(map[string]time.Time, len(m.nodes))
		for _, raw := range m.nodes {
			n, ok := m.isEligibleGenericNodeAllowSoftLocked(raw, cfg, now)
			if !ok {
				continue
			}
			m.hydrateNodeCapabilitiesLocked(&n)
			id := nodeID(n)
			if excluded[id] {
				continue
			}
			if _, dup := softSeen[id]; dup {
				continue
			}
			softSeen[id] = struct{}{}
			if exp := m.softCooldownExpiryLocked(n, now); !exp.IsZero() {
				softExpiries[id] = exp
			}
			cands = append(cands, n)
		}
		usedSoftFallback = len(cands) > 0
	}
	m.mu.Unlock()

	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if usedSoftFallback {
			if less, decided := compareSoftCooldownExpiry(a, b, softExpiries); decided {
				return less
			}
		}
		if fi, fj := fastMediaSpeedTier(a), fastMediaSpeedTier(b); fi != fj {
			return fi < fj
		}
		// Never put deferred-connect unmeasured TCP proxies ahead of an active working QUIC/tunnel gateway.
		if activeID != "" {
			actA, actB := nodeID(a) == activeID, nodeID(b) == activeID
			if actA != actB && a.SpeedMbps <= 0 && b.SpeedMbps <= 0 {
				return actA
			}
		}
		if vi, vj := nodeVerificationTier(a), nodeVerificationTier(b); vi != vj {
			return vi < vj
		}
		if defA, defB := isDeferredConnectProtocol(a.Protocol), isDeferredConnectProtocol(b.Protocol); defA != defB && a.SpeedMbps <= 0 && b.SpeedMbps <= 0 {
			return !defA
		}
		if a.SpeedMbps <= 0 && b.SpeedMbps <= 0 {
			if encA, encB := hasEncryptedProxyTransport(a), hasEncryptedProxyTransport(b); encA != encB {
				return encA
			}
			quicA, quicB := isQUICProxyProtocol(a.Protocol), isQUICProxyProtocol(b.Protocol)
			if quicA != quicB {
				return !quicA
			}
		}
		// Within the same speed tier and safety/encryption class, softly prefer DE and
		// RU/EU-overlap countries for YouTube overseas fallback without excluding any
		// non-blacklisted country worldwide.
		if ra, rb := youtubeRUOverlapCountryRank(a.CountryCode), youtubeRUOverlapCountryRank(b.CountryCode); ra != rb {
			return ra < rb
		}
		if a.SpeedMbps != b.SpeedMbps {
			return a.SpeedMbps > b.SpeedMbps
		}
		if a.UploadMbps != b.UploadMbps {
			return a.UploadMbps > b.UploadMbps
		}
		return compareNodesByLatency(a, b)
	})
	if len(cands) > limit {
		cands = cands[:limit]
	}
	return cands
}

// HasFastMediaNodes returns true iff at least 1 alive, non-banned, non-cooldown,
// non-tombstoned, non-speed-failed node in m.nodes has SpeedMbps >= minMbps.
func (m *ProtocolManager) HasFastMediaNodes(minMbps float64) bool {
	if m == nil {
		return false
	}
	cfg := config.Get()
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, raw := range m.nodes {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok {
			continue
		}
		if m.isNodeSpeedFailedLocked(nodeID(n), now) || !isResponsiveMediaPing(n.PingMs) {
			continue
		}
		if n.SpeedMbps > 0 && n.SpeedMbps >= minMbps {
			return true
		}
	}
	return false
}

func managerLatencyTier(pingMs int) int {
	switch {
	case pingMs > 0 && pingMs <= config.TargetMaxPingMs:
		return 0
	case pingMs > config.TargetMaxPingMs && pingMs <= 600:
		return 1
	case pingMs > 600 && pingMs <= config.SoftMaxFallbackPingMs:
		return 2
	default:
		return 3
	}
}

func managerBidirectionalSpeedTier(n harvester.ProxyNode) int {
	if isMeasuredSlowTurtle(n) {
		return 6
	}
	if isBidirectionalTier0Node(n) {
		return 0
	}
	if IsComfortNode(n) {
		return 1
	}
	if n.SpeedMbps <= 0 {
		return 5
	}
	eff := n.SpeedMbps
	if n.UploadMbps > 0 && n.UploadMbps < eff {
		eff = n.UploadMbps
	}
	if n.SpeedMbps >= config.TargetMinSpeedMbps &&
		(n.UploadMbps <= 0 || n.UploadMbps >= config.TargetMinUploadMbps) &&
		n.PingMs >= 0 && n.PingMs <= config.SoftMaxFallbackPingMs {
		return 2
	}
	if !isResponsiveMediaPing(n.PingMs) {
		if eff >= config.EmergencyMinSpeedMbps {
			return 5
		}
		return 6
	}
	switch {
	case eff >= 5.0:
		return 3
	case eff >= config.EmergencyMinSpeedMbps:
		return 4
	default:
		return 6
	}
}

func compareNodesByLatency(a, b harvester.ProxyNode) bool {
	if sa, sb := managerBidirectionalSpeedTier(a), managerBidirectionalSpeedTier(b); sa != sb {
		return sa < sb
	}
	if a.PingMs != b.PingMs {
		if a.PingMs <= 0 {
			return false
		}
		if b.PingMs <= 0 {
			return true
		}
		return a.PingMs < b.PingMs
	}
	if a.SpeedMbps != b.SpeedMbps {
		return a.SpeedMbps > b.SpeedMbps
	}
	if a.UploadMbps != b.UploadMbps {
		return a.UploadMbps > b.UploadMbps
	}
	return nodeID(a) < nodeID(b)
}

func nodeVerificationTier(n harvester.ProxyNode) int {
	if n.E2EVerified {
		return 0
	}
	if n.BrowserVerified {
		return 1
	}
	return 2
}

func normalizeCountryTag(cc string) string {
	code := strings.ToUpper(strings.TrimSpace(cc))
	if code == "UK" {
		return "GB"
	}
	return code
}

func isNodePolicyBanned(n harvester.ProxyNode, cfg config.AppConfig) bool {
	if config.IsCountryBanned(n.CountryCode) || cfg.IsCountryBanned(n.CountryCode) ||
		config.IsCountryBanned(n.EntryCountry) || cfg.IsCountryBanned(n.EntryCountry) ||
		checker.IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
		return true
	}
	if n.EgressIP != "" && checker.IsBannedNode("", n.EgressIP, "") {
		return true
	}
	if !n.E2EVerified && n.EgressIP == "" {
		inferred, _, _ := checker.InferCountry(n.Remark, n.Host, n.RawURL)
		if config.IsCountryBanned(inferred) || cfg.IsCountryBanned(inferred) ||
			checker.IsBannedNode("", n.Host, n.Remark) ||
			checker.HasBannedCountrySignal(n.Remark, n.Host, n.RawURL) {
			return true
		}
	}
	return false
}

// isAIGeoBlockedNode reports whether a node has been flagged as AI-geo-blocked
// (by Gemini geo probe or Chinese-owned cloud egress ASN). Kept globally under Zero-Whitelist,
// excluded from AI/Antigravity pools/dials, and demoted behind clean encrypted nodes elsewhere.
func isAIGeoBlockedNode(n harvester.ProxyNode) bool {
	return (n.AIGeoBlocked != nil && *n.AIGeoBlocked) || checker.IsAIGeoBlockedASN(n.EgressASN)
}

func isHTTPProxyProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "http", "https":
		return true
	default:
		return false
	}
}

func isEncryptedNonBlockedNode(n harvester.ProxyNode) bool {
	return isEncryptedProxyProtocol(n.Protocol) && !isAIGeoBlockedNode(n)
}

func (m *ProtocolManager) isEligibleGenericNodeAllowSoftLocked(raw harvester.ProxyNode, cfg config.AppConfig, now time.Time) (harvester.ProxyNode, bool) {
	n := normalizeNode(raw)
	m.hydrateNodeCapabilitiesLocked(&n)
	if !n.IsAlive || strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
		return n, false
	}
	if isNodePolicyBanned(n, cfg) {
		return n, false
	}
	id := nodeID(n)
	if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(id) {
		return n, false
	}
	if m.isNodeInHardCooldownLocked(n, now) {
		return n, false
	}
	if isPlainHTTP(n) && !m.isCustomNodeLocked(n, cfg) {
		return n, false
	}
	return n, true
}

func (m *ProtocolManager) isEligibleGenericNodeLocked(raw harvester.ProxyNode, cfg config.AppConfig, now time.Time) (harvester.ProxyNode, bool) {
	n, ok := m.isEligibleGenericNodeAllowSoftLocked(raw, cfg, now)
	if !ok {
		return n, false
	}
	if m.isInSoftCooldownLocked(nodeID(n), now) {
		return n, false
	}
	return n, true
}

func sanitizeNodes(nodes []harvester.ProxyNode, cfg config.AppConfig) []harvester.ProxyNode {
	if len(nodes) == 0 {
		return []harvester.ProxyNode{}
	}
	out := make([]harvester.ProxyNode, 0, len(nodes))
	seen := make(map[string]struct{}, len(nodes))
	for _, raw := range nodes {
		n := normalizeNode(raw)
		if strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if isNodePolicyBanned(n, cfg) {
			continue
		}
		id := nodeID(n)
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, n)
	}
	return out
}

func normalizeNode(n harvester.ProxyNode) harvester.ProxyNode {
	n.Protocol = strings.ToLower(strings.TrimSpace(n.Protocol))
	n.Host = strings.TrimSpace(n.Host)
	n.CountryCode = normalizeCountryTag(n.CountryCode)
	n.EntryCountry = normalizeCountryTag(n.EntryCountry)
	n.EgressASN = strings.TrimSpace(n.EgressASN)
	if n.CountryCode == "" {
		c, name, flag := checker.InferCountry(n.Remark, n.Host, n.RawURL)
		n.CountryCode = c
		if n.CountryName == "" {
			n.CountryName = name
		}
		if n.Flag == "" {
			n.Flag = flag
		}
	}
	if n.CountryName == "" && n.CountryCode != "" {
		n.CountryName = checker.GetCountryName(n.CountryCode)
	}
	if n.Flag == "" {
		n.Flag = checker.CountryCodeToFlag(n.CountryCode)
	}
	if strings.TrimSpace(n.ID) == "" && n.Host != "" && n.Port > 0 {
		n.ID = nodeID(n)
	}
	return n
}

func nodeID(n harvester.ProxyNode) string {
	if id := strings.TrimSpace(n.ID); id != "" {
		return id
	}
	return fmt.Sprintf("%s_%s_%d", strings.ToLower(strings.TrimSpace(n.Protocol)), strings.ToLower(strings.TrimSpace(n.Host)), n.Port)
}

func hostPortKey(host string, port int) string {
	return fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(host)), port)
}

func endpointCooldownKey(n harvester.ProxyNode) string {
	host := strings.ToLower(strings.TrimSpace(n.Host))
	if host == "" || n.Port <= 0 {
		return ""
	}
	return fmt.Sprintf("%s:%s:%d", normalizeProtoScheme(n.Protocol), host, n.Port)
}

func isPlainHTTP(n harvester.ProxyNode) bool {
	proto := strings.ToLower(strings.TrimSpace(n.Protocol))
	sec := strings.ToLower(strings.TrimSpace(n.Security))
	return proto == "http" && sec != "tls"
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func withAttemptTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return context.WithCancel(ctx)
	}
	if dl, ok := ctx.Deadline(); ok {
		if time.Until(dl) <= d {
			return context.WithCancel(ctx)
		}
	}
	return context.WithTimeout(ctx, d)
}

const defaultQUICDialAttemptTimeout = 2200 * time.Millisecond

func isQUICProxyProtocol(proto string) bool {
	p := strings.ToLower(strings.TrimSpace(proto))
	return p == "hysteria2" || p == "hy2" || p == "tuic"
}

func isEncryptedProxyProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "", "http", "https", "socks", "socks4", "socks4a", "socks5", "socks5h":
		return false
	case "vless", "vmess", "trojan", "shadowsocks", "ss", "hysteria", "hysteria2", "hy2", "tuic", "anytls", "wireguard", "wg", "amneziawg", "awg", "ssh", "naive", "juicity", "mieru":
		return true
	default:
		return false
	}
}

func attemptTimeoutForNode(n harvester.ProxyNode) time.Duration {
	if isQUICProxyProtocol(n.Protocol) {
		if n.E2EVerified && n.PingMs >= 1800 {
			d := time.Duration(n.PingMs)*time.Millisecond + 2500*time.Millisecond
			if d > 7*time.Second {
				return 7 * time.Second
			}
			return d
		}
		return defaultQUICDialAttemptTimeout
	}
	if n.E2EVerified && n.PingMs >= 450 {
		d := time.Duration(n.PingMs)*2*time.Millisecond + 1800*time.Millisecond
		if d > 5*time.Second {
			return 5 * time.Second
		}
		if d > defaultDialAttemptTimeout {
			return d
		}
	}
	return defaultDialAttemptTimeout
}

func (m *ProtocolManager) isSmallVerifiedPool() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	verified := 0
	for i := range m.nodes {
		if m.nodes[i].IsAlive && m.nodes[i].E2EVerified {
			verified++
			if verified > 12 {
				return false
			}
		}
	}
	return verified > 0 && verified <= 12
}

// attemptTimeoutForOverseasDial gives verified encrypted proxies and small pools realistic TLS/TCP
// handshake headroom so mobile burst load does not prematurely kill working nodes at 2.5s.
func (m *ProtocolManager) attemptTimeoutForOverseasDial(n harvester.ProxyNode) time.Duration {
	d := attemptTimeoutForNode(n)
	if !n.E2EVerified || isQUICProxyProtocol(n.Protocol) {
		return d
	}
	smallPool := m.isSmallVerifiedPool()
	minDur := d
	if isEncryptedProxyProtocol(n.Protocol) && minDur < 3500*time.Millisecond {
		minDur = 3500 * time.Millisecond
	}
	if smallPool && minDur < 4000*time.Millisecond {
		minDur = 4000 * time.Millisecond
	}
	if n.PingMs > 0 {
		scaled := time.Duration(n.PingMs)*2*time.Millisecond + 2500*time.Millisecond
		maxScaled := 6500 * time.Millisecond
		if smallPool {
			maxScaled = 7500 * time.Millisecond
		}
		if scaled > maxScaled {
			scaled = maxScaled
		}
		if scaled > minDur {
			minDur = scaled
		}
	}
	return minDur
}

// IsTransientDialTimeoutError reports whether err is a transient attempt dial deadline/timeout
// rather than an immediate connection refusal, TLS alert, or caller cancellation.
func IsTransientDialTimeoutError(err error) bool {
	return isTransientDialTimeoutErr(err)
}

func isTransientDialTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "i/o timeout") || strings.Contains(lower, "context deadline exceeded")
}

func isDeferredConnectProtocol(proto string) bool {
	p := strings.ToLower(strings.TrimSpace(proto))
	return p == "shadowsocks" || p == "ss"
}

func isMeasuredSlowTurtle(n harvester.ProxyNode) bool {
	return (n.SpeedMbps > 0 && n.SpeedMbps < config.EmergencyMinSpeedMbps) ||
		(n.UploadMbps > 0 && n.UploadMbps < config.EmergencyMinSpeedMbps)
}

// IsComfortNode reports whether node meets the Comfort bidirectional speed and latency tier
// (>= 8.0 Mbps download, >= 4.0 Mbps upload, PingMs 1..350ms, and not a slow turtle).
func IsComfortNode(n harvester.ProxyNode) bool {
	return n.SpeedMbps >= config.ComfortMinSpeedMbps &&
		n.UploadMbps >= config.ComfortMinUploadMbps &&
		n.PingMs > 0 &&
		n.PingMs <= config.ComfortMaxPingMs &&
		!isMeasuredSlowTurtle(n)
}

func isBidirectionalTier0Node(n harvester.ProxyNode) bool {
	return n.SpeedMbps >= config.TargetMinSpeedMbps &&
		n.UploadMbps >= config.TargetMinUploadMbps &&
		n.PingMs > 0 &&
		n.PingMs <= config.Tier0MaxPingMs
}

func hasUsableMeasuredSpeed(n harvester.ProxyNode) bool {
	return n.SpeedMbps >= config.EmergencyMinSpeedMbps &&
		(n.UploadMbps <= 0 || n.UploadMbps >= config.EmergencyMinSpeedMbps) &&
		n.PingMs >= 0 &&
		n.PingMs <= config.SoftMaxFallbackPingMs
}

func isFlaggedCleanNode(n harvester.ProxyNode) bool {
	return (n.CFClean != nil && !*n.CFClean) || (n.GoogleClean != nil && !*n.GoogleClean)
}

func isPlaintextUnencryptedTransport(n harvester.ProxyNode) bool {
	proto := normalizeProtoScheme(n.Protocol)
	sec := strings.ToLower(strings.TrimSpace(n.Security))
	if isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) {
		return true
	}
	if (proto == "vless" || proto == "vmess") && (sec == "none" || (sec == "" && n.Port == 80)) {
		return true
	}
	return false
}

func hasEncryptedProxyTransport(n harvester.ProxyNode) bool {
	return isEncryptedProxyProtocol(n.Protocol) && !isPlaintextUnencryptedTransport(n)
}

func selectProtocolSecurityTier(n harvester.ProxyNode) int {
	if hasEncryptedProxyTransport(n) {
		return 0
	}
	probedPlain := n.SpeedMbps > 0 || n.CFClean != nil || n.GoogleClean != nil ||
		n.ClaudeClean != nil || n.OpenAIClean != nil || n.GeminiClean != nil || n.AIVerified
	if probedPlain {
		return 1
	}
	return 0
}

// selectCleanProtocolTier provides a strict weak order combining protocol encryption and clean status:
// Tier 0: clean encrypted (or unprobed unit mock), Tier 1: flagged encrypted,
// Tier 2: probed plaintext SOCKS, Tier 3: flagged plaintext SOCKS.
func selectCleanProtocolTier(n harvester.ProxyNode) int {
	enc := hasEncryptedProxyTransport(n)
	flagged := isFlaggedCleanNode(n)
	if enc {
		if flagged {
			return 1
		}
		return 0
	}
	if flagged {
		return 3
	}
	probedPlain := n.SpeedMbps > 0 || n.CFClean != nil || n.GoogleClean != nil ||
		n.ClaudeClean != nil || n.OpenAIClean != nil || n.GeminiClean != nil || n.AIVerified
	if probedPlain {
		return 2
	}
	return 0
}

func cfCleanTier(n harvester.ProxyNode) int {
	if n.CFClean != nil {
		if *n.CFClean {
			return 0
		}
		return 2
	}
	return 1
}

func googleCleanTier(n harvester.ProxyNode) int {
	if n.GoogleClean != nil {
		if *n.GoogleClean {
			return 0
		}
		return 2
	}
	return 1
}

func isAICleanNode(n harvester.ProxyNode) bool {
	return n.AIVerified && n.CFClean != nil && *n.CFClean && (n.GoogleClean == nil || *n.GoogleClean)
}

func isFastGoogleCFCleanNode(n harvester.ProxyNode) bool {
	return n.GoogleClean != nil && *n.GoogleClean &&
		n.CFClean != nil && *n.CFClean &&
		n.SpeedMbps >= config.TargetMinSpeedMbps &&
		(n.UploadMbps <= 0 || n.UploadMbps >= config.TargetMinUploadMbps) &&
		n.PingMs >= 0 && n.PingMs <= config.SoftMaxFallbackPingMs
}

func compareAICandidateNodes(a, b harvester.ProxyNode, cfg config.AppConfig, speedFailed map[string]bool, prioritizeFastClean, compareUDP bool) bool {
	return compareAICandidateNodesForService(a, b, cfg, speedFailed, prioritizeFastClean, compareUDP, "")
}

func cleanNormalizedHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if splitHost, _, err := net.SplitHostPort(h); err == nil {
		h = splitHost
	}
	return strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), "."), "[]")
}
