package manager

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols"
)

const (
	// AntigravityPoolMaxSpares is the number of hot verified spare nodes maintained alongside the active node.
	AntigravityPoolMaxSpares = 10
	// AntigravityPoolTargetTotal is the total 1+10 Antigravity pool target (1 active + 10 verified spares).
	AntigravityPoolTargetTotal = 11

	defaultAGAIProbeTimeout = 8 * time.Second
)

var (
	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		return m.ProbeNodeUDP(ctx, node)
	}
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return checker.ProbeNodeAIEndpoint(ctx, node, m.DialNode, defaultAGAIProbeTimeout)
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return checker.ProbeNodeGoogleGeoCountry(ctx, node, m.DialNode, defaultAGAIProbeTimeout)
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return checker.ProbeNodeGeminiClean(ctx, node, m.DialNode, defaultAGAIProbeTimeout)
	}
	agDialTCPFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		return m.DialNode(ctx, node, targetAddr)
	}
	agDialPacketFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode, targetAddr string) (net.PacketConn, error) {
		return m.DialNodePacket(ctx, node, targetAddr)
	}
)

var (
	antigravityTier0Countries = map[string]struct{}{
		"DE": {}, "NL": {}, "FR": {}, "SE": {}, "US": {},
		"GB": {}, "AT": {}, "PL": {}, "JP": {}, "FI": {},
		"CH": {}, "CA": {}, "AU": {}, "IE": {}, "NO": {},
		"DK": {}, "BE": {},
	}
	antigravityTier1Countries = map[string]struct{}{
		"SG": {}, "KR": {}, "TW": {}, "CZ": {}, "ES": {},
		"IT": {}, "PT": {}, "EE": {}, "LV": {}, "LT": {},
		"LU": {}, "SK": {}, "SI": {}, "HU": {}, "GR": {},
		"RO": {}, "BG": {}, "HR": {}, "NZ": {}, "IL": {},
	}
)

func isNodeUDPBroken(n harvester.ProxyNode) bool {
	return n.UDPSupported != nil && !*n.UDPSupported
}

// antigravityCountryTier classifies Antigravity-allowed countries by CloudCode/Gemini reliability:
// Tier 0 = core AI hubs, Tier 1 = standard European/APAC regions, Tier 2 = marginal/regional fallback.
func antigravityCountryTier(cc string) int {
	code := strings.ToUpper(strings.TrimSpace(cc))
	if code == "UK" {
		code = "GB"
	}
	if _, ok := antigravityTier0Countries[code]; ok {
		return 0
	}
	if _, ok := antigravityTier1Countries[code]; ok {
		return 1
	}
	return 2
}

func antigravityCountryTierWithConfig(cc string, cfg config.AppConfig) int {
	code := strings.ToUpper(strings.TrimSpace(cc))
	if code == "UK" {
		code = "GB"
	}
	if cfg.IsCountryPriority(code) && cfg.IsAntigravityCountryAllowed(code) {
		return 0
	}
	return antigravityCountryTier(code)
}

func cloneProxyNodePtr(n *harvester.ProxyNode) *harvester.ProxyNode {
	if n == nil {
		return nil
	}
	cp := *n
	if n.AIGeoBlocked != nil {
		v := *n.AIGeoBlocked
		cp.AIGeoBlocked = &v
	}
	if n.CFClean != nil {
		v := *n.CFClean
		cp.CFClean = &v
	}
	if n.GoogleClean != nil {
		v := *n.GoogleClean
		cp.GoogleClean = &v
	}
	if n.ClaudeClean != nil {
		v := *n.ClaudeClean
		cp.ClaudeClean = &v
	}
	if n.OpenAIClean != nil {
		v := *n.OpenAIClean
		cp.OpenAIClean = &v
	}
	if n.GeminiClean != nil {
		v := *n.GeminiClean
		cp.GeminiClean = &v
	}
	if n.UDPSupported != nil {
		v := *n.UDPSupported
		cp.UDPSupported = &v
	}
	return &cp
}

func (m *ProtocolManager) hydrateNodeCapabilities(n *harvester.ProxyNode) {
	if m == nil || n == nil {
		return
	}
	m.mu.RLock()
	m.hydrateNodeCapabilitiesLocked(n)
	m.mu.RUnlock()
}

func (m *ProtocolManager) isAntigravityPoolEligible(raw harvester.ProxyNode, cfg config.AppConfig, now time.Time) (harvester.ProxyNode, bool) {
	n := normalizeNode(raw)
	if m != nil {
		m.hydrateNodeCapabilities(&n)
	}
	if !n.IsAlive || strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
		return n, false
	}
	if !n.E2EVerified && (n.BrowserVerified || m == nil || !m.isCustomNode(n, cfg)) {
		return n, false
	}
	if isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) {
		return n, false
	}
	if !hasEncryptedProxyTransport(n) && (m == nil || !m.isCustomNode(n, cfg)) {
		return n, false
	}
	if isNodePolicyBanned(n, cfg) || isAIGeoBlockedNode(n) {
		return n, false
	}
	if !isAntigravityCountryAllowed(n.CountryCode) {
		return n, false
	}
	id := nodeID(n)
	if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(id) {
		return n, false
	}
	if m != nil && m.isNodeInHardCooldown(n, now) {
		return n, false
	}
	if n.PingMs < 0 || n.PingMs > config.SoftMaxFallbackPingMs {
		return n, false
	}
	if n.PingMs == 0 && (m == nil || !m.isCustomNode(n, cfg)) {
		return n, false
	}
	return n, true
}

func sortAntigravityPoolNodes(nodes []harvester.ProxyNode, cfg config.AppConfig) {
	sortAntigravityPoolNodesWithSpeedFailed(nodes, cfg, nil)
}

func sortAntigravityPoolNodesWithSpeedFailed(nodes []harvester.ProxyNode, cfg config.AppConfig, speedFailed map[string]bool) {
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if a.E2EVerified != b.E2EVerified {
			return a.E2EVerified
		}
		if encA, encB := hasEncryptedProxyTransport(a), hasEncryptedProxyTransport(b); encA != encB {
			return encA
		}
		if blkA, blkB := isAIGeoBlockedNode(a), isAIGeoBlockedNode(b); blkA != blkB {
			return !blkA
		}
		flaggedA := isFlaggedCleanNode(a) || isGeminiDirtyNode(a)
		flaggedB := isFlaggedCleanNode(b) || isGeminiDirtyNode(b)
		if flaggedA != flaggedB {
			return !flaggedA
		}
		if cdnA, cdnB := isCDNOrCloudflareRelayNode(a), isCDNOrCloudflareRelayNode(b); cdnA != cdnB {
			return !cdnA
		}
		if len(speedFailed) > 0 {
			if sfA, sfB := speedFailed[nodeID(a)], speedFailed[nodeID(b)]; sfA != sfB {
				return !sfA
			}
		}
		if ta, tb := antigravityCountryTierWithConfig(a.CountryCode, cfg), antigravityCountryTierWithConfig(b.CountryCode, cfg); ta != tb {
			return ta < tb
		}
		if fcA, fcB := isFastGoogleCFCleanNode(a), isFastGoogleCFCleanNode(b); fcA != fcB {
			return fcA
		}
		if aiA, aiB := isAICleanNode(a), isAICleanNode(b); aiA != aiB {
			return aiA
		}
		if a.AIVerified != b.AIVerified {
			return a.AIVerified
		}
		if gmA, gmB := geminiCleanTier(a), geminiCleanTier(b); gmA != gmB {
			return gmA < gmB
		}
		if cfA, cfB := cfCleanTier(a), cfCleanTier(b); cfA != cfB {
			return cfA < cfB
		}
		if gA, gB := googleCleanTier(a), googleCleanTier(b); gA != gB {
			return gA < gB
		}
		if slowA, slowB := isMeasuredSlowTurtle(a), isMeasuredSlowTurtle(b); slowA != slowB {
			return !slowA
		}
		if t0A, t0B := isBidirectionalTier0Node(a), isBidirectionalTier0Node(b); t0A != t0B {
			return t0A
		}
		if msA, msB := hasUsableMeasuredSpeed(a), hasUsableMeasuredSpeed(b); msA != msB {
			return msA
		}
		la, lb := managerLatencyTier(a.PingMs), managerLatencyTier(b.PingMs)
		if la != lb {
			return la < lb
		}
		sa, sb := managerBidirectionalSpeedTier(a), managerBidirectionalSpeedTier(b)
		if sa != sb {
			return sa < sb
		}
		pa, pb := cfg.IsCountryPriority(a.CountryCode), cfg.IsCountryPriority(b.CountryCode)
		if pa != pb {
			return pa
		}
		udpA := a.UDPSupported != nil && *a.UDPSupported
		udpB := b.UDPSupported != nil && *b.UDPSupported
		if udpA != udpB {
			return udpA
		}
		if a.PingMs > 0 && b.PingMs > 0 && a.PingMs != b.PingMs {
			return a.PingMs < b.PingMs
		}
		ra, rb := cfg.GetCountryPriorityRank(a.CountryCode), cfg.GetCountryPriorityRank(b.CountryCode)
		if ra != rb {
			return ra < rb
		}
		return compareNodesByLatency(a, b)
	})
}

func isExplicitAntigravityBlockError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, checker.ErrGoogleGeoBanned) || errors.Is(err, checker.ErrGeminiGeoBlocked) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"http 400", "http 403", "http 451",
		"status 400", "status 403", "status 451",
		"status=400", "status=403", "status=451",
		"status code 400", "status code 403", "status code 451",
		"400 bad request", "403 forbidden",
		"region-blocked", "geo-blocked", "geo blocked", "geoblocked",
		"geo-banned", "geo banned", "geo-ip", "geoip",
		"location_not_eligible", "not eligible", "failed_precondition",
		"permission_denied", "country is not supported", "unsupported region",
		"unsupported country", "blocked", "banned", "forbidden",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func isTransientDialError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, hardMarker := range []string{
		"banned", "tombstoned", "blacklist", "country",
		"http 400", "http 403", "http 451", "forbidden", "geo",
		"authentication", "auth failed", "bad password", "certificate", "x509",
		"connection refused", "no such host", "network is unreachable", "host is unreachable",
		"active tcp failed",
	} {
		if strings.Contains(msg, hardMarker) {
			return false
		}
	}
	for _, transientMarker := range []string{
		"i/o timeout", "deadline exceeded", "timed out", "timeout",
		"eof", "connection reset", "broken pipe", "temporary", "transient",
	} {
		if strings.Contains(msg, transientMarker) {
			return true
		}
	}
	return false
}

func (m *ProtocolManager) verifyAntigravityPoolNode(ctx context.Context, node *harvester.ProxyNode, cfg config.AppConfig) bool {
	if m == nil || node == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	norm, ok := m.isAntigravityPoolEligible(*node, cfg, time.Now())
	if !ok {
		return false
	}
	wasAIVerified := norm.AIVerified
	*node = norm

	if err := agProbeAIEndpointFn(ctx, m, *node); err != nil {
		if ctx != nil && ctx.Err() != nil {
			return false
		}
		id := nodeID(*node)
		if !wasAIVerified || isExplicitAntigravityBlockError(err) {
			m.SetNodeAIVerified(id, false)
			node.AIVerified = false
			if errors.Is(err, checker.ErrGoogleGeoBanned) || errors.Is(err, checker.ErrGeminiGeoBlocked) {
				v := true
				node.AIGeoBlocked = &v
				m.SetNodeAIGeoBlocked(id, true)
			}
			return false
		}

		m.mu.Lock()
		m.ensureCooldownMapsLocked()
		m.agProbeStrikes[id]++
		strikes := m.agProbeStrikes[id]
		if strikes < 2 {
			nowSoft := time.Now()
			m.softLastHiccup[id] = nowSoft
			m.softCooldowns[id] = nowSoft.Add(softHiccupStrike1Cooldown)
			m.mu.Unlock()
			return true
		}
		m.mu.Unlock()
		m.SetNodeAIVerified(id, false)
		node.AIVerified = false
		return false
	}
	idSuccess := nodeID(*node)
	m.mu.Lock()
	m.ensureCooldownMapsLocked()
	delete(m.agProbeStrikes, idSuccess)
	delete(m.softCooldowns, idSuccess)
	m.mu.Unlock()
	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	isCDNNode := checker.IsAICDNFrontedOrWorkerNode(*node)
	countryTier := antigravityCountryTierWithConfig(node.CountryCode, cfg)
	if node.GeminiClean != nil && !*node.GeminiClean && (countryTier > 0 || isCDNNode) {
		node.AIVerified = false
		m.SetNodeAIVerified(idSuccess, false)
		return false
	}

	needGeo := agProbeGoogleGeoFn != nil
	needGemini := (node.GeminiClean == nil || countryTier >= 2 || isCDNNode) && agProbeGeminiCleanFn != nil
	needUDP := node.UDPSupported == nil

	var (
		geoErr    error
		geoRan    bool
		geminiErr error
		geminiRan bool
		udpErr    error
		udpRan    bool
		probeWG   sync.WaitGroup
	)
	probeCtx, probeCancel := context.WithCancel(baseCtx)
	if needGeo {
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			geoCtx, cancel := withAttemptTimeout(probeCtx, defaultAGAIProbeTimeout)
			defer cancel()
			geoErr = agProbeGoogleGeoFn(geoCtx, m, *node)
			geoRan = true
			if errors.Is(geoErr, checker.ErrGoogleGeoBanned) || (geoErr != nil && isCDNNode) {
				probeCancel()
			}
		}()
	}
	if needGemini {
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			gemCtx, cancel := withAttemptTimeout(probeCtx, defaultAGAIProbeTimeout)
			defer cancel()
			geminiErr = agProbeGeminiCleanFn(gemCtx, m, *node)
			geminiRan = true
			if errors.Is(geminiErr, checker.ErrGeminiGeoBlocked) || (geminiErr != nil && (countryTier > 0 || isCDNNode)) {
				probeCancel()
			}
		}()
	}
	if needUDP {
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			udpCtx, cancel := withAttemptTimeout(probeCtx, 2*time.Second)
			defer cancel()
			udpErr = agProbeUDPFn(udpCtx, m, node)
			udpRan = true
		}()
	}
	probeWG.Wait()
	probeCancel()

	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if geoRan {
		if errors.Is(geoErr, checker.ErrGoogleGeoBanned) {
			v := true
			node.AIGeoBlocked = &v
			m.SetNodeAIGeoBlocked(idSuccess, true)
			gf := false
			node.GoogleClean = &gf
			m.SetNodeGoogleClean(idSuccess, false)
			node.AIVerified = false
			m.SetNodeAIVerified(idSuccess, false)
			return false
		}
		if geoErr != nil && isCDNNode {
			node.AIVerified = false
			m.SetNodeAIVerified(idSuccess, false)
			return false
		}
	}
	if geminiRan {
		if geminiErr == nil {
			v := true
			node.GeminiClean = &v
			m.SetNodeGeminiClean(idSuccess, true)
		} else {
			if errors.Is(geminiErr, checker.ErrGeminiGeoBlocked) {
				v := true
				node.AIGeoBlocked = &v
				m.SetNodeAIGeoBlocked(idSuccess, true)
				gf := false
				node.GeminiClean = &gf
				m.SetNodeGeminiClean(idSuccess, false)
				node.AIVerified = false
				m.SetNodeAIVerified(idSuccess, false)
				return false
			}
			// Direct Tier-0 nodes already verified by ProbeNodeAIEndpoint are not falsely evicted on /sorry/ or transient Gemini errors.
			if countryTier > 0 || isCDNNode {
				node.AIVerified = false
				m.SetNodeAIVerified(idSuccess, false)
				return false
			}
		}
	}
	if udpRan && udpErr != nil && errors.Is(udpErr, protocols.ErrUDPNotSupported) && node.UDPSupported == nil {
		v := false
		node.UDPSupported = &v
		m.SetNodeUDPSupported(idSuccess, false)
	}

	// Re-check strict country & eligibility in case GeoIP/country metadata updated during probe.
	rechecked, ok := m.isAntigravityPoolEligible(*node, cfg, time.Now())
	if !ok {
		node.AIVerified = false
		m.SetNodeAIVerified(idSuccess, false)
		return false
	}
	rechecked.AIVerified = true
	m.SetNodeAIVerified(nodeID(rechecked), true)
	*node = rechecked
	return true
}

func (m *ProtocolManager) invokeAntigravityReplenish(requestReplenish func()) {
	fn := requestReplenish
	if fn == nil && m != nil {
		m.mu.RLock()
		fn = m.antigravityReplenishFn
		m.mu.RUnlock()
	}
	if fn == nil {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				diag.Log("PROTO", "Recovered panic in Antigravity replenish callback: %v", r)
			}
		}()
		fn()
	}()
}

func (m *ProtocolManager) hydrateNodeCapabilitiesLocked(n *harvester.ProxyNode) {
	if m == nil || n == nil {
		return
	}
	id := nodeID(*n)
	if id == "" {
		return
	}
	if strings.TrimSpace(n.EntryCountry) == "" {
		if ec, ok := m.entryCountryMap[id]; ok && ec != "" {
			n.EntryCountry = ec
		}
	}
	if strings.TrimSpace(n.EgressASN) == "" {
		if asn, ok := m.egressASNMap[id]; ok && asn != "" {
			n.EgressASN = asn
		}
	}
	if v, ok := m.aiGeoBlockedMap[id]; ok && (n.AIGeoBlocked == nil || v) {
		av := v
		n.AIGeoBlocked = &av
	}
	if v, ok := m.cfClean[id]; ok && (n.CFClean == nil || !v) {
		cv := v
		n.CFClean = &cv
	}
	if v, ok := m.googleClean[id]; ok && (n.GoogleClean == nil || !v) {
		gv := v
		n.GoogleClean = &gv
	}
	if v, ok := m.claudeClean[id]; ok && (n.ClaudeClean == nil || !v) {
		cv := v
		n.ClaudeClean = &cv
	}
	if v, ok := m.openaiClean[id]; ok && (n.OpenAIClean == nil || !v) {
		ov := v
		n.OpenAIClean = &ov
	}
	if v, ok := m.geminiClean[id]; ok && (n.GeminiClean == nil || !v) {
		gv := v
		n.GeminiClean = &gv
	}
	if n.SpeedMbps <= 0 {
		if sp, ok := m.speedMap[id]; ok && sp > 0 {
			n.SpeedMbps = sp
		}
	}
	if n.UploadMbps <= 0 {
		if up, ok := m.uploadMap[id]; ok && up > 0 {
			n.UploadMbps = up
		}
	}
}

func isGoogleDirtyNode(n harvester.ProxyNode) bool {
	return n.GoogleClean != nil && !*n.GoogleClean
}

func isGeminiDirtyNode(n harvester.ProxyNode) bool {
	return n.GeminiClean != nil && !*n.GeminiClean
}

func geminiCleanTier(n harvester.ProxyNode) int {
	if n.GeminiClean != nil {
		if *n.GeminiClean {
			return 0
		}
		return 2
	}
	return 1
}

func (m *ProtocolManager) verifyEligibleAntigravityBatch(
	ctx context.Context,
	pool []harvester.ProxyNode,
	cfg config.AppConfig,
	speedFailed map[string]bool,
	seen map[string]struct{},
	maxNeed int,
) []harvester.ProxyNode {
	if len(pool) == 0 || maxNeed <= 0 || ctx.Err() != nil {
		return nil
	}
	sortAntigravityPoolNodesWithSpeedFailed(pool, cfg, speedFailed)
	batchSize := maxNeed * 3
	if batchSize < 12 {
		batchSize = 12
	}
	var verified []harvester.ProxyNode
	for start := 0; start < len(pool) && len(verified) < maxNeed && ctx.Err() == nil; start += batchSize {
		end := start + batchSize
		if end > len(pool) {
			end = len(pool)
		}
		batch := pool[start:end]
		okFlags := make([]bool, len(batch))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 10)
		for i := range batch {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				okFlags[idx] = m.verifyAntigravityPoolNode(ctx, &batch[idx], cfg)
			}(i)
		}
		wg.Wait()

		var winners []harvester.ProxyNode
		for i, ok := range okFlags {
			if ok {
				winners = append(winners, batch[i])
			}
		}
		sortAntigravityPoolNodesWithSpeedFailed(winners, cfg, speedFailed)
		for _, w := range winners {
			id := nodeID(w)
			if id == "" {
				continue
			}
			if _, exists := seen[id]; exists {
				continue
			}
			seen[id] = struct{}{}
			verified = append(verified, w)
			if len(verified) >= maxNeed {
				break
			}
		}
	}
	return verified
}

// MaintainAntigravityPool maintains a dedicated 1+10 Antigravity pool (1 active + up to 10 verified spares),
// enforcing the official 222-country Antigravity allowlist, encrypted tunnel protocols (excluding plaintext HTTP/SOCKS
// unless custom), real HTTP/2 CloudCode AI reachability (checker.ProbeNodeAIEndpoint), optional UDP metadata,
// and v2.10.171 latency/speed tiers.
// Nodes with GoogleClean == false are excluded from the primary pool whenever clean or unprobed nodes exist,
// while preserving zero-outage fallback if no GoogleClean != false nodes can be verified.
func (m *ProtocolManager) MaintainAntigravityPool(ctx context.Context, candidates []harvester.ProxyNode, requestReplenish func()) {
	if m == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	cfg := config.Get()
	candByID := make(map[string]harvester.ProxyNode, len(candidates))
	for _, raw := range candidates {
		norm := normalizeNode(raw)
		if id := nodeID(norm); id != "" {
			candByID[id] = norm
		}
	}

	m.mu.Lock()
	if requestReplenish != nil {
		m.antigravityReplenishFn = requestReplenish
	}
	existing := make([]harvester.ProxyNode, 0, 1+len(m.antigravitySpares))
	appendExistingAGNode := func(ptr *harvester.ProxyNode) {
		if ptr == nil {
			return
		}
		cp := *cloneProxyNodePtr(ptr)
		m.hydrateNodeCapabilitiesLocked(&cp)
		if fresh, ok := candByID[nodeID(cp)]; ok {
			if !fresh.IsAlive {
				cp.IsAlive = false
			}
			if !fresh.E2EVerified {
				cp.E2EVerified = false
			}
			if fresh.EgressIP != "" {
				cp.EgressIP = fresh.EgressIP
			}
			if fresh.CountryCode != "" {
				cp.CountryCode = fresh.CountryCode
			}
			if fresh.EntryCountry != "" {
				cp.EntryCountry = fresh.EntryCountry
			}
			if fresh.EgressASN != "" {
				cp.EgressASN = fresh.EgressASN
			}
			if fresh.AIGeoBlocked != nil {
				v := *fresh.AIGeoBlocked
				cp.AIGeoBlocked = &v
			}
			if fresh.GoogleClean != nil {
				v := *fresh.GoogleClean
				cp.GoogleClean = &v
			}
			if fresh.ClaudeClean != nil {
				v := *fresh.ClaudeClean
				cp.ClaudeClean = &v
			}
			if fresh.OpenAIClean != nil {
				v := *fresh.OpenAIClean
				cp.OpenAIClean = &v
			}
			if fresh.GeminiClean != nil {
				v := *fresh.GeminiClean
				cp.GeminiClean = &v
			}
			if fresh.CFClean != nil {
				v := *fresh.CFClean
				cp.CFClean = &v
			}
			if fresh.UDPSupported != nil {
				v := *fresh.UDPSupported
				cp.UDPSupported = &v
			}
			if fresh.SpeedMbps > 0 {
				cp.SpeedMbps = fresh.SpeedMbps
			}
			if fresh.UploadMbps > 0 {
				cp.UploadMbps = fresh.UploadMbps
			}
		}
		existing = append(existing, cp)
	}
	appendExistingAGNode(m.antigravityActive)
	for _, sp := range m.antigravitySpares {
		appendExistingAGNode(sp)
	}
	hydratedCandidates := make([]harvester.ProxyNode, len(candidates))
	for i, raw := range candidates {
		cp := *cloneProxyNodePtr(&raw)
		m.hydrateNodeCapabilitiesLocked(&cp)
		hydratedCandidates[i] = cp
	}
	m.mu.Unlock()

	now := time.Now()
	allPreFiltered := make([]harvester.ProxyNode, 0, len(existing)+len(hydratedCandidates))
	hasEncrypted := false
	seen := make(map[string]struct{}, len(existing)+len(hydratedCandidates))
	isExisting := make(map[string]bool, len(existing))
	collectEligible := func(items []harvester.ProxyNode, fromExisting bool) {
		for _, raw := range items {
			norm, ok := m.isAntigravityPoolEligible(raw, cfg, now)
			if !ok {
				continue
			}
			id := nodeID(norm)
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			if fromExisting {
				isExisting[id] = true
			}
			if isEncryptedProxyProtocol(norm.Protocol) {
				hasEncrypted = true
			}
			allPreFiltered = append(allPreFiltered, norm)
		}
	}
	collectEligible(existing, true)
	collectEligible(hydratedCandidates, false)

	var (
		existingTier0    []harvester.ProxyNode
		tier0Candidates  []harvester.ProxyNode
		existingTier1    []harvester.ProxyNode
		tier1Candidates  []harvester.ProxyNode
		existingMarginal []harvester.ProxyNode
		marginalEligible []harvester.ProxyNode
		existingCDN      []harvester.ProxyNode
		cdnEligible      []harvester.ProxyNode
		existingDirty    []harvester.ProxyNode
		dirtyEligible    []harvester.ProxyNode
	)
	for _, norm := range allPreFiltered {
		if hasEncrypted && !isEncryptedProxyProtocol(norm.Protocol) {
			continue
		}
		id := nodeID(norm)
		fromExisting := isExisting[id]
		switch {
		case isGoogleDirtyNode(norm) || isGeminiDirtyNode(norm):
			if fromExisting {
				existingDirty = append(existingDirty, norm)
			} else {
				dirtyEligible = append(dirtyEligible, norm)
			}
		case checker.IsAICDNFrontedOrWorkerNode(norm):
			if fromExisting {
				existingCDN = append(existingCDN, norm)
			} else {
				cdnEligible = append(cdnEligible, norm)
			}
		case antigravityCountryTierWithConfig(norm.CountryCode, cfg) >= 2:
			if fromExisting {
				existingMarginal = append(existingMarginal, norm)
			} else {
				marginalEligible = append(marginalEligible, norm)
			}
		case antigravityCountryTierWithConfig(norm.CountryCode, cfg) == 0:
			if fromExisting {
				existingTier0 = append(existingTier0, norm)
			} else {
				tier0Candidates = append(tier0Candidates, norm)
			}
		default:
			if fromExisting {
				existingTier1 = append(existingTier1, norm)
			} else {
				tier1Candidates = append(tier1Candidates, norm)
			}
		}
	}

	verifySlice := func(items []harvester.ProxyNode) []harvester.ProxyNode {
		if len(items) == 0 || ctx.Err() != nil {
			return nil
		}
		okFlags := make([]bool, len(items))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 6)
		for i := range items {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				okFlags[idx] = m.verifyAntigravityPoolNode(ctx, &items[idx], cfg)
			}(i)
		}
		wg.Wait()
		var passed []harvester.ProxyNode
		for i, ok := range okFlags {
			if ok {
				passed = append(passed, items[i])
			}
		}
		return passed
	}

	speedFailed := m.snapshotSpeedFailed(now)
	verifyBucket := func(existingItems, candItems []harvester.ProxyNode) []harvester.ProxyNode {
		verified := verifySlice(existingItems)
		vSeen := make(map[string]struct{}, AntigravityPoolTargetTotal)
		for _, n := range verified {
			vSeen[nodeID(n)] = struct{}{}
		}
		if len(verified) < AntigravityPoolTargetTotal && len(candItems) > 0 && ctx.Err() == nil {
			more := m.verifyEligibleAntigravityBatch(ctx, candItems, cfg, speedFailed, vSeen, AntigravityPoolTargetTotal-len(verified))
			verified = append(verified, more...)
		}
		return verified
	}

	// Strictly prioritize Tier-0 clean encrypted nodes before filling any remaining slots with Tier-1.
	cleanVerified := verifyBucket(existingTier0, tier0Candidates)
	if len(cleanVerified) < AntigravityPoolTargetTotal && ctx.Err() == nil {
		tier1Verified := verifyBucket(existingTier1, tier1Candidates)
		if len(tier1Verified) > 0 {
			seenTier := make(map[string]struct{}, len(cleanVerified)+len(tier1Verified))
			for _, n := range cleanVerified {
				seenTier[nodeID(n)] = struct{}{}
			}
			for _, n := range tier1Verified {
				id := nodeID(n)
				if _, dup := seenTier[id]; dup {
					continue
				}
				seenTier[id] = struct{}{}
				cleanVerified = append(cleanVerified, n)
				if len(cleanVerified) >= AntigravityPoolTargetTotal {
					break
				}
			}
		}
	}

	var chosen []harvester.ProxyNode
	hasClean := len(cleanVerified) > 0
	if hasClean {
		chosen = cleanVerified
	} else if ctx.Err() == nil {
		// Emergency fallback only when ZERO clean direct Tier-0/Tier-1 nodes survived:
		// try marginal Tier-2 direct clean nodes first, then CDN/Worker nodes, and GoogleClean=false only as last resort.
		marginalVerified := verifyBucket(existingMarginal, marginalEligible)
		if len(marginalVerified) > 0 {
			chosen = marginalVerified
		} else if ctx.Err() == nil {
			cdnVerified := verifyBucket(existingCDN, cdnEligible)
			if len(cdnVerified) > 0 {
				chosen = cdnVerified
			} else if ctx.Err() == nil {
				chosen = verifyBucket(existingDirty, dirtyEligible)
			}
		}
	}

	if ctx.Err() != nil && len(chosen) == 0 {
		return
	}

	sortAntigravityPoolNodesWithSpeedFailed(chosen, cfg, m.snapshotSpeedFailed(time.Now()))
	nowCommit := time.Now()
	m.mu.Lock()
	softPausedMap := make(map[string]bool, len(chosen))
	anySoftPaused := false
	for _, n := range chosen {
		id := nodeID(n)
		if m.agProbeStrikes[id] > 0 || m.isInSoftCooldownLocked(id, nowCommit) {
			softPausedMap[id] = true
			anySoftPaused = true
		}
	}
	m.mu.Unlock()
	if anySoftPaused {
		sort.SliceStable(chosen, func(i, j int) bool {
			si := softPausedMap[nodeID(chosen[i])]
			sj := softPausedMap[nodeID(chosen[j])]
			if si != sj {
				return !si
			}
			return false
		})
	}
	var newActive *harvester.ProxyNode
	var newSpares []harvester.ProxyNode
	if len(chosen) > 0 {
		newActive = cloneProxyNodePtr(&chosen[0])
		if len(chosen) > 1 {
			limit := len(chosen)
			if limit > AntigravityPoolTargetTotal {
				limit = AntigravityPoolTargetTotal
			}
			newSpares = append(newSpares, chosen[1:limit]...)
		}
	}

	sparePtrs := make([]*harvester.ProxyNode, len(newSpares))
	for i := range newSpares {
		sparePtrs[i] = cloneProxyNodePtr(&newSpares[i])
	}

	m.mu.Lock()
	m.antigravityActive = cloneProxyNodePtr(newActive)
	m.antigravitySpares = sparePtrs
	m.mu.Unlock()

	if newActive == nil || len(sparePtrs) < AntigravityPoolMaxSpares || !hasClean || anySoftPaused {
		m.invokeAntigravityReplenish(requestReplenish)
	}
}

func (m *ProtocolManager) snapshotAntigravityAttempts() []*harvester.ProxyNode {
	if m == nil {
		return nil
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	activeID := ""
	if m.antigravityActive != nil {
		activeID = nodeID(normalizeNode(*m.antigravityActive))
	}
	var hydrated []*harvester.ProxyNode
	appendCandidate := func(src *harvester.ProxyNode) {
		if src == nil {
			return
		}
		cp := cloneProxyNodePtr(src)
		m.hydrateNodeCapabilitiesLocked(cp)
		norm := normalizeNode(*cp)
		if !norm.IsAlive || strings.TrimSpace(norm.Host) == "" || norm.Port <= 0 || norm.Port > 65535 {
			return
		}
		if isHTTPProxyProtocol(norm.Protocol) || isPlainHTTP(norm) {
			return
		}
		if !isEncryptedProxyProtocol(norm.Protocol) && !m.isCustomNodeLocked(norm, cfg) {
			return
		}
		if norm.BrowserVerified && !norm.E2EVerified {
			return
		}
		if isNodePolicyBanned(norm, cfg) || isAIGeoBlockedNode(norm) || !isAntigravityCountryAllowed(norm.CountryCode) {
			return
		}
		id := nodeID(norm)
		if checker.Tombstones.IsTombstoned(norm.Host) || checker.Tombstones.IsTombstoned(id) {
			return
		}
		if m.isNodeInHardCooldownLocked(norm, now) {
			return
		}
		hydrated = append(hydrated, &norm)
	}
	appendCandidate(m.antigravityActive)
	for _, s := range m.antigravitySpares {
		appendCandidate(s)
	}
	hasEncryptedInNodes := false
	for _, rawNode := range m.nodes {
		n, ok := m.isEligibleGenericNodeLocked(rawNode, cfg, now)
		if !ok || isAIGeoBlockedNode(n) || !isAntigravityCountryAllowed(n.CountryCode) {
			continue
		}
		if n.BrowserVerified && !n.E2EVerified {
			continue
		}
		if isEncryptedProxyProtocol(n.Protocol) {
			hasEncryptedInNodes = true
			break
		}
	}
	speedFailed := m.snapshotSpeedFailedLocked(now)
	softExpiries := make(map[string]time.Time, len(hydrated))
	softPaused := make(map[string]bool, len(hydrated))
	for _, c := range hydrated {
		cid := nodeID(*c)
		if exp := m.softCooldownExpiryLocked(*c, now); !exp.IsZero() {
			softExpiries[cid] = exp
			softPaused[cid] = true
		} else if m.agProbeStrikes[cid] > 0 {
			softPaused[cid] = true
		}
	}
	m.mu.Unlock()

	raw := make([]harvester.ProxyNode, 0, len(hydrated))
	seen := make(map[string]struct{}, len(hydrated))
	hasE2E := false
	hasEncrypted := hasEncryptedInNodes
	for _, c := range hydrated {
		id := nodeID(*c)
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if c.E2EVerified {
			hasE2E = true
		}
		if isEncryptedProxyProtocol(c.Protocol) {
			hasEncrypted = true
		}
		raw = append(raw, *c)
	}
	if hasE2E {
		e2eRaw := make([]harvester.ProxyNode, 0, len(raw))
		for _, item := range raw {
			if item.E2EVerified {
				e2eRaw = append(e2eRaw, item)
			}
		}
		raw = e2eRaw
	}
	if hasEncrypted {
		encRaw := make([]harvester.ProxyNode, 0, len(raw))
		for _, item := range raw {
			if isEncryptedProxyProtocol(item.Protocol) {
				encRaw = append(encRaw, item)
			}
		}
		raw = encRaw
	}
	raw = filterNonCDNWhenAvailable(raw)

	nonSoft := make([]harvester.ProxyNode, 0, len(raw))
	for _, item := range raw {
		if !softPaused[nodeID(item)] {
			nonSoft = append(nonSoft, item)
		}
	}
	usedSoftFallback := false
	if len(nonSoft) > 0 {
		raw = nonSoft
	} else if len(raw) > 0 {
		usedSoftFallback = true
	}

	if usedSoftFallback {
		sort.SliceStable(raw, func(i, j int) bool {
			if less, decided := compareSoftCooldownExpiry(raw[i], raw[j], softExpiries); decided {
				return less
			}
			return compareNodesByLatency(raw[i], raw[j])
		})
	} else {
		sortAntigravityPoolNodesWithSpeedFailed(raw, cfg, speedFailed)
	}
	if !usedSoftFallback && activeID != "" && len(raw) > 1 {
		topTier := antigravityCountryTierWithConfig(raw[0].CountryCode, cfg)
		topFlagged := isFlaggedCleanNode(raw[0]) || isGeminiDirtyNode(raw[0])
		topSpeedFail := speedFailed[nodeID(raw[0])]
		topUDPBroken := isNodeUDPBroken(raw[0])
		for i := 1; i < len(raw); i++ {
			if nodeID(raw[i]) != activeID {
				continue
			}
			// Keep healthy activeNode sticky at slot 0 only when it matches the best available tier/cleanliness.
			if (isFlaggedCleanNode(raw[i]) || isGeminiDirtyNode(raw[i])) == topFlagged &&
				geminiCleanTier(raw[i]) <= geminiCleanTier(raw[0]) &&
				speedFailed[activeID] == topSpeedFail &&
				antigravityCountryTierWithConfig(raw[i].CountryCode, cfg) <= topTier &&
				(!isNodeUDPBroken(raw[i]) || topUDPBroken) {
				activeNode := raw[i]
				copy(raw[1:i+1], raw[0:i])
				raw[0] = activeNode
			}
			break
		}
	}

	out := make([]*harvester.ProxyNode, len(raw))
	for i := range raw {
		out[i] = cloneProxyNodePtr(&raw[i])
	}
	return out
}

func (m *ProtocolManager) isAntigravityActiveSuboptimal(winner harvester.ProxyNode, excluded map[string]bool) bool {
	if m == nil {
		return false
	}
	cfg := config.Get()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.antigravityActive == nil {
		return true
	}
	cp := *cloneProxyNodePtr(m.antigravityActive)
	m.hydrateNodeCapabilitiesLocked(&cp)
	actID := nodeID(cp)
	if len(excluded) > 0 && excluded[actID] {
		return false
	}
	if isFlaggedCleanNode(cp) || isGeminiDirtyNode(cp) || isAIGeoBlockedNode(cp) {
		return true
	}
	if checker.IsAICDNFrontedOrWorkerNode(cp) && !checker.IsAICDNFrontedOrWorkerNode(winner) {
		return true
	}
	if m.isNodeSpeedFailedLocked(actID, time.Now()) || m.isInSoftCooldownLocked(actID, time.Now()) || m.agProbeStrikes[actID] > 0 || m.softStrikes[actID] > 0 {
		return true
	}
	winTier := antigravityCountryTierWithConfig(winner.CountryCode, cfg)
	actTier := antigravityCountryTierWithConfig(cp.CountryCode, cfg)
	if winTier != actTier {
		return winTier < actTier
	}
	return !isNodeUDPBroken(winner) && isNodeUDPBroken(cp)
}

func (m *ProtocolManager) promoteAntigravityWinner(winner harvester.ProxyNode, failedKeys map[string]struct{}) {
	winnerID := nodeID(winner)
	m.mu.Lock()
	m.antigravityActive = cloneProxyNodePtr(&winner)
	kept := make([]*harvester.ProxyNode, 0, len(m.antigravitySpares))
	for _, sp := range m.antigravitySpares {
		if sp == nil {
			continue
		}
		id := nodeID(*sp)
		if id == winnerID {
			continue
		}
		if _, failed := failedKeys[id]; failed {
			continue
		}
		kept = append(kept, cloneProxyNodePtr(sp))
	}
	m.antigravitySpares = kept
	m.mu.Unlock()
	m.invokeAntigravityReplenish(nil)
}

func (m *ProtocolManager) recordAntigravitySoftDialHiccup(id, host string) bool {
	id = strings.TrimSpace(id)
	if id == "" || m == nil {
		return false
	}
	now := time.Now()
	m.mu.Lock()
	m.ensureCooldownMapsLocked()
	m.softStrikes[id]++
	strike := m.softStrikes[id]
	m.softLastHiccup[id] = now
	switch {
	case strike == 1:
		m.softCooldowns[id] = now.Add(softHiccupStrike1Cooldown)
		m.pruneExpiredCooldownsLocked(now)
		m.mu.Unlock()
		return false
	case strike == 2:
		m.softCooldowns[id] = now.Add(softHiccupStrike2Cooldown)
		m.pruneExpiredCooldownsLocked(now)
		m.mu.Unlock()
		return false
	default:
		delete(m.softCooldowns, id)
		var epKey string
		if node, ok := m.findNodeByIDLocked(id); ok {
			if host == "" {
				host = node.Host
			}
			epKey = endpointCooldownKey(node)
		}
		count, clearedActive := m.recordCooldownFailureLocked(id, epKey, now)
		if count >= tombstoneFailureThreshold {
			m.recordTombstoneIfHostExhaustedLocked(id, host, now)
		}
		m.pruneExpiredCooldownsLocked(now)
		m.mu.Unlock()
		if clearedActive {
			m.ResetEgressCache()
			m.SelectBestNode(config.Get().SelectedCountry)
		}
		return true
	}
}

func (m *ProtocolManager) purgeFailedAntigravityPool(failedKeys map[string]struct{}) {
	m.purgeFailedAntigravityPoolWithHard(failedKeys, nil)
}

func (m *ProtocolManager) purgeFailedAntigravityPoolWithHard(failedKeys, hardFailedKeys map[string]struct{}) {
	m.mu.Lock()
	shouldPurge := func(id string) bool {
		if _, failed := failedKeys[id]; !failed {
			return false
		}
		if _, hard := hardFailedKeys[id]; hard {
			return true
		}
		if m.failures[id] >= 2 || m.softStrikes[id] >= 2 {
			return true
		}
		if m.failures[id] >= 1 && m.softStrikes[id] == 0 {
			return true
		}
		if hardFailedKeys == nil && m.softStrikes[id] == 0 {
			return true
		}
		return false
	}

	var nonFailed []*harvester.ProxyNode
	var softPaused []*harvester.ProxyNode
	classify := func(ptr *harvester.ProxyNode) {
		if ptr == nil {
			return
		}
		id := nodeID(*ptr)
		if shouldPurge(id) {
			return
		}
		if _, failed := failedKeys[id]; failed {
			softPaused = append(softPaused, cloneProxyNodePtr(ptr))
			return
		}
		nonFailed = append(nonFailed, cloneProxyNodePtr(ptr))
	}

	classify(m.antigravityActive)
	for _, sp := range m.antigravitySpares {
		classify(sp)
	}

	if len(nonFailed) > 0 {
		m.antigravityActive = nonFailed[0]
		kept := make([]*harvester.ProxyNode, 0, len(nonFailed)-1+len(softPaused))
		kept = append(kept, nonFailed[1:]...)
		kept = append(kept, softPaused...)
		m.antigravitySpares = kept
	} else {
		m.antigravityActive = nil
		m.antigravitySpares = softPaused
	}
	m.mu.Unlock()
	m.invokeAntigravityReplenish(nil)
}

// DialAntigravityPool dials a TCP stream to targetAddr through the 1+10 Antigravity pool,
// promoting working spares on active failure and triggering replenishment.
func (m *ProtocolManager) DialAntigravityPool(ctx context.Context, targetAddr string) (net.Conn, *harvester.ProxyNode, error) {
	return m.DialAntigravityPoolExcluding(ctx, targetAddr, nil)
}

func (m *ProtocolManager) hasAntigravityPoolForCountry(cc string) bool {
	if m == nil {
		return false
	}
	targetCC := normalizeCountryTag(cc)
	if targetCC == "" {
		return m.hasAntigravityPool()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.antigravityActive != nil && strings.EqualFold(normalizeCountryTag(m.antigravityActive.CountryCode), targetCC) {
		return true
	}
	for _, sp := range m.antigravitySpares {
		if sp != nil && strings.EqualFold(normalizeCountryTag(sp.CountryCode), targetCC) {
			return true
		}
	}
	return false
}

// DialAntigravityPoolExcluding dials targetAddr through the 1+10 Antigravity pool while
// skipping any node IDs in excluded (promoting working spares and triggering replenishment).
func (m *ProtocolManager) DialAntigravityPoolExcluding(ctx context.Context, targetAddr string, excluded map[string]bool) (net.Conn, *harvester.ProxyNode, error) {
	return m.dialAntigravityPoolExcludingCountry(ctx, targetAddr, "", excluded)
}

func (m *ProtocolManager) dialAntigravityPoolExcludingCountry(ctx context.Context, targetAddr, selectedCountry string, excluded map[string]bool) (net.Conn, *harvester.ProxyNode, error) {
	if m == nil {
		return nil, nil, errors.New("manager: nil ProtocolManager")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	targetCC := normalizeCountryTag(selectedCountry)
	rawAttempts := m.snapshotAntigravityAttempts()
	attempts := make([]*harvester.ProxyNode, 0, len(rawAttempts))
	for _, cand := range rawAttempts {
		if cand == nil {
			continue
		}
		if len(excluded) > 0 && excluded[nodeID(*cand)] {
			continue
		}
		if targetCC != "" && !strings.EqualFold(normalizeCountryTag(cand.CountryCode), targetCC) {
			continue
		}
		attempts = append(attempts, cand)
	}
	if len(attempts) == 0 {
		if targetCC == "" {
			m.invokeAntigravityReplenish(nil)
		}
		return nil, nil, fmt.Errorf("manager: antigravity 1+10 pool is empty for %s", targetAddr)
	}

	var lastErr error
	failedKeys := make(map[string]struct{})
	hardFailedKeys := make(map[string]struct{})
	for idx, cand := range attempts {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, nil, fmt.Errorf("%w (last dial error: %v)", err, lastErr)
			}
			return nil, nil, err
		}

		attemptCtx, cancel := withAttemptTimeout(ctx, defaultDialAttemptTimeout)
		conn, err := agDialTCPFn(attemptCtx, m, *cand, targetAddr)
		cancel()

		if err == nil && conn != nil {
			winner := *cand
			if !isDeferredConnectProtocol(winner.Protocol) {
				m.recordSuccessNode(nodeID(winner), winner)
			}
			if idx > 0 || len(failedKeys) > 0 || m.isAntigravityActiveSuboptimal(winner, excluded) {
				m.promoteAntigravityWinner(winner, failedKeys)
			}
			if m.GetActiveNode() == nil {
				cfg := config.Get()
				if antigravityCountryTierWithConfig(winner.CountryCode, cfg) < 2 {
					m.ensureActiveIfNil(winner)
				}
				if m.GetActiveNode() == nil {
					m.SelectBestNode(cfg.SelectedCountry)
				}
			}
			return conn, cloneProxyNodePtr(&winner), nil
		}

		lastErr = err
		id := nodeID(*cand)
		failedKeys[id] = struct{}{}
		if ctx.Err() == nil {
			if isTransientDialError(err) {
				if m.recordAntigravitySoftDialHiccup(id, cand.Host) {
					hardFailedKeys[id] = struct{}{}
				}
			} else {
				hardFailedKeys[id] = struct{}{}
				m.recordDialFailure(id, cand.Host)
			}
		}
	}

	m.purgeFailedAntigravityPoolWithHard(failedKeys, hardFailedKeys)
	if lastErr == nil {
		lastErr = fmt.Errorf("manager: all antigravity 1+10 nodes failed for %s", targetAddr)
	}
	return nil, nil, lastErr
}

// DialAntigravityPoolPacket dials a UDP PacketConn to targetAddr through the 1+10 Antigravity pool,
// promoting working spares on failure and triggering replenishment.
func (m *ProtocolManager) DialAntigravityPoolPacket(ctx context.Context, targetAddr string) (net.PacketConn, *harvester.ProxyNode, error) {
	if m == nil {
		return nil, nil, errors.New("manager: nil ProtocolManager")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	rawAttempts := m.snapshotAntigravityAttempts()
	attempts := make([]*harvester.ProxyNode, 0, len(rawAttempts))
	for _, cand := range rawAttempts {
		if cand == nil {
			continue
		}
		if cand.UDPSupported != nil && !*cand.UDPSupported {
			continue
		}
		attempts = append(attempts, cand)
	}
	if len(attempts) == 0 {
		m.invokeAntigravityReplenish(nil)
		return nil, nil, fmt.Errorf("manager: antigravity 1+10 UDP pool is empty for %s", targetAddr)
	}

	var lastErr error
	failedKeys := make(map[string]struct{})
	hardFailedKeys := make(map[string]struct{})
	for idx, cand := range attempts {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, nil, fmt.Errorf("%w (last UDP dial error: %v)", err, lastErr)
			}
			return nil, nil, err
		}

		attemptCtx, cancel := withAttemptTimeout(ctx, defaultDialAttemptTimeout)
		pktConn, err := agDialPacketFn(attemptCtx, m, *cand, targetAddr)
		cancel()

		if err == nil && pktConn != nil {
			winner := *cand
			if idx > 0 || len(failedKeys) > 0 {
				m.promoteAntigravityWinner(winner, failedKeys)
			}
			return pktConn, cloneProxyNodePtr(&winner), nil
		}

		lastErr = err
		id := nodeID(*cand)
		if errors.Is(err, protocols.ErrUDPNotSupported) {
			m.SetNodeUDPSupported(id, false)
		} else {
			failedKeys[id] = struct{}{}
			if ctx.Err() == nil {
				if isTransientDialError(err) {
					if m.recordAntigravitySoftDialHiccup(id, cand.Host) {
						hardFailedKeys[id] = struct{}{}
					}
				} else {
					hardFailedKeys[id] = struct{}{}
					m.recordDialFailure(id, cand.Host)
				}
			}
		}
	}

	if len(failedKeys) > 0 {
		m.purgeFailedAntigravityPoolWithHard(failedKeys, hardFailedKeys)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("manager: all antigravity 1+10 UDP nodes failed for %s", targetAddr)
	}
	return nil, nil, lastErr
}

// DialAntigravityPoolUDP is a convenience alias for DialAntigravityPoolPacket.
func (m *ProtocolManager) DialAntigravityPoolUDP(ctx context.Context, targetAddr string) (net.PacketConn, *harvester.ProxyNode, error) {
	return m.DialAntigravityPoolPacket(ctx, targetAddr)
}

// GetAntigravityPoolSnapshot returns cloned copies of the active node, spare nodes (up to 10), and targetTotal (11).
func (m *ProtocolManager) GetAntigravityPoolSnapshot() (active *harvester.ProxyNode, spares []*harvester.ProxyNode, targetTotal int) {
	if m == nil {
		return nil, nil, AntigravityPoolTargetTotal
	}
	m.mu.RLock()
	active = cloneProxyNodePtr(m.antigravityActive)
	if len(m.antigravitySpares) > 0 {
		spares = make([]*harvester.ProxyNode, 0, len(m.antigravitySpares))
		for _, sp := range m.antigravitySpares {
			if sp != nil {
				spares = append(spares, cloneProxyNodePtr(sp))
			}
		}
	}
	m.mu.RUnlock()
	return active, spares, AntigravityPoolTargetTotal
}

// AntigravityPoolStats returns real measured state for the 1+10 Antigravity pool.
func (m *ProtocolManager) AntigravityPoolStats() (activePresent bool, sparesCount int, targetTotal int, udpVerified bool) {
	active, spares, target := m.GetAntigravityPoolSnapshot()
	activePresent = active != nil
	sparesCount = len(spares)
	targetTotal = target
	udpVerified = active != nil && active.UDPSupported != nil && *active.UDPSupported
	return activePresent, sparesCount, targetTotal, udpVerified
}
