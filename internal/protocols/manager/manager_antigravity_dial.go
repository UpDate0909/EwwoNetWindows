package manager

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
)

// HasReadyAntigravityNodes reports whether the 1+10 Antigravity pool or node pool
// has at least one alive, non-banned, non-geo-blocked, uncooled (neither hard nor soft cooldown,
// nor tombstoned) Antigravity-allowed node with AIVerified == true.
func (m *ProtocolManager) HasReadyAntigravityNodes() bool {
	if m == nil {
		return false
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	isReady := func(raw harvester.ProxyNode) bool {
		n := normalizeNode(raw)
		m.hydrateNodeCapabilitiesLocked(&n)
		if !n.IsAlive || !n.AIVerified {
			return false
		}
		if n.BrowserVerified && !n.E2EVerified {
			return false
		}
		if isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) || isNodePolicyBanned(n, cfg) || isAIGeoBlockedNode(n) || isPublicPlaintextAGRejected(n) {
			return false
		}
		if !isAntigravityCountryAllowed(n.CountryCode) {
			return false
		}
		id := nodeID(n)
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(id) {
			return false
		}
		return !m.isNodeInCooldownLocked(n, now)
	}
	if m.antigravityActive != nil && isReady(*m.antigravityActive) {
		return true
	}
	for _, sp := range m.antigravitySpares {
		if sp != nil && isReady(*sp) {
			return true
		}
	}
	if m.activeNode != nil && isReady(*m.activeNode) {
		return true
	}
	for _, raw := range m.nodes {
		if isReady(raw) {
			return true
		}
	}
	return false
}

func (m *ProtocolManager) hasAntigravityPoolVerifiedForSelection(sel string, selAllowed bool, excluded map[string]bool) bool {
	if m == nil || !m.hasAntigravityPool() {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	checkPoolNode := func(ptr *harvester.ProxyNode) bool {
		if ptr == nil {
			return false
		}
		cp := *cloneProxyNodePtr(ptr)
		m.hydrateNodeCapabilitiesLocked(&cp)
		if !cp.IsAlive || !cp.AIVerified || isAIGeoBlockedNode(cp) {
			return false
		}
		if excluded[nodeID(cp)] {
			return false
		}
		if selAllowed && !strings.EqualFold(normalizeCountryTag(cp.CountryCode), sel) {
			return false
		}
		return true
	}
	if checkPoolNode(m.antigravityActive) {
		return true
	}
	for _, sp := range m.antigravitySpares {
		if checkPoolNode(sp) {
			return true
		}
	}
	return false
}

func (m *ProtocolManager) hasAntigravityPoolVerifiedForService(sel string, selAllowed bool, excluded map[string]bool, domainHint, aiService string) bool {
	if m == nil || !m.hasAntigravityPool() {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	checkPoolNode := func(ptr *harvester.ProxyNode) bool {
		if ptr == nil {
			return false
		}
		cp := *cloneProxyNodePtr(ptr)
		m.hydrateNodeCapabilitiesLocked(&cp)
		if !cp.IsAlive || isAIGeoBlockedNode(cp) {
			return false
		}
		if excluded[nodeID(cp)] {
			return false
		}
		if selAllowed && !strings.EqualFold(normalizeCountryTag(cp.CountryCode), sel) {
			return false
		}
		return isAGCleanCandidate(cp, aiService) && isVerifiedForAntigravityDial(cp, domainHint, aiService)
	}
	if checkPoolNode(m.antigravityActive) {
		return true
	}
	for _, sp := range m.antigravitySpares {
		if checkPoolNode(sp) {
			return true
		}
	}
	return false
}

func (m *ProtocolManager) collectAntigravityCandidates(cfg config.AppConfig, excluded map[string]bool, now time.Time) ([]harvester.ProxyNode, map[string]bool) {
	cands, speedFailed, _ := m.collectAntigravityCandidatesWithSoft(cfg, excluded, now, false)
	return cands, speedFailed
}

func (m *ProtocolManager) collectAntigravityCandidatesWithSoft(cfg config.AppConfig, excluded map[string]bool, now time.Time, allowSoft bool) ([]harvester.ProxyNode, map[string]bool, map[string]time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()

	seen := make(map[string]struct{}, len(m.nodes)+1)
	candidates := make([]harvester.ProxyNode, 0, len(m.nodes)+1)
	var softExpiries map[string]time.Time
	if allowSoft {
		softExpiries = make(map[string]time.Time, len(m.nodes)+1)
	}
	addCandidate := func(raw harvester.ProxyNode) {
		var (
			n  harvester.ProxyNode
			ok bool
		)
		if allowSoft {
			n, ok = m.isEligibleGenericNodeAllowSoftLocked(raw, cfg, now)
		} else {
			n, ok = m.isEligibleGenericNodeLocked(raw, cfg, now)
		}
		if !ok {
			return
		}
		if isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) || isAIGeoBlockedNode(n) {
			return
		}
		if n.BrowserVerified && !n.E2EVerified {
			return
		}
		if !isAntigravityCountryAllowed(n.CountryCode) {
			return
		}
		id := nodeID(n)
		if excluded[id] {
			return
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		if allowSoft {
			if exp := m.softCooldownExpiryLocked(n, now); !exp.IsZero() {
				softExpiries[id] = exp
			}
		}
		candidates = append(candidates, n)
	}
	for _, raw := range m.nodes {
		addCandidate(raw)
	}
	if m.activeNode != nil {
		addCandidate(*m.activeNode)
	}
	return candidates, m.snapshotSpeedFailedLocked(now), softExpiries
}

func isPublicPlaintextSOCKSProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "socks", "socks4", "socks4a", "socks5", "socks5h":
		return true
	default:
		return false
	}
}

func isLoopbackProxyHost(host string) bool {
	h := strings.TrimSpace(host)
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// isPublicPlaintextAGRejected rejects unencrypted HTTP/HTTPS proxies unconditionally and
// public (non-custom, non-loopback) SOCKS relays for strict Antigravity hosts.
func isPublicPlaintextAGRejected(n harvester.ProxyNode) bool {
	if isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) {
		return true
	}
	isCustom := strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom")
	isLoopback := isLoopbackProxyHost(n.Host)
	if isPlaintextUnencryptedTransport(n) && !isCustom && !isLoopback {
		return true
	}
	if isPublicPlaintextSOCKSProtocol(n.Protocol) && !isCustom && !isLoopback {
		return true
	}
	return false
}

func isAGCleanCandidate(n harvester.ProxyNode, aiService string) bool {
	if isFlaggedCleanNode(n) {
		return false
	}
	if aiService == "gemini" && n.GeminiClean != nil && !*n.GeminiClean {
		return false
	}
	return true
}

func isVerifiedForAntigravityDial(n harvester.ProxyNode, domainHint, aiService string) bool {
	if isAntigravityStrictHost(domainHint) {
		return n.AIVerified && !isPublicPlaintextAGRejected(n)
	}
	if aiService == "gemini" {
		if n.GeminiClean != nil {
			return *n.GeminiClean
		}
		return n.AIVerified || (n.GoogleClean != nil && *n.GoogleClean)
	}
	return n.AIVerified || (n.GeminiClean != nil && *n.GeminiClean) || (n.GoogleClean != nil && *n.GoogleClean)
}

func filterAntigravityCandidates(
	candidates []harvester.ProxyNode,
	cfg config.AppConfig,
	sel string,
	selAllowed bool,
	domainHint, aiService string,
) (filtered []harvester.ProxyNode, hasE2E, hasEncrypted, hasSelectedCountry, hasClean, hasNonMarginalClean, hasVerified bool) {
	isAGStrict := isAntigravityStrictHost(domainHint)
	if isAGStrict {
		safe := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if !isPublicPlaintextAGRejected(c) && isVerifiedForAntigravityDial(c, domainHint, aiService) {
				safe = append(safe, c)
			}
		}
		if len(safe) == 0 {
			// Strict Antigravity endpoints (CloudCode / daily-cloudcode-pa / aicode) MUST fail closed
			// when 0 AIVerified exits remain rather than leaking onto unverified/plaintext nodes.
			return nil, false, false, false, false, false, false
		}
		candidates = safe
		hasVerified = true
	}
	for _, c := range candidates {
		if c.E2EVerified {
			hasE2E = true
			break
		}
	}
	if hasE2E {
		e2eOnly := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if c.E2EVerified {
				e2eOnly = append(e2eOnly, c)
			}
		}
		candidates = e2eOnly
	}

	isStrictOrOAuth := isAGStrict || isUnifiedAntigravityOAuthHost(domainHint)
	hasEncryptedCleanVerified := false
	hasAnyCleanVerified := false
	for _, c := range candidates {
		cleanVerified := isAGCleanCandidate(c, aiService) && isVerifiedForAntigravityDial(c, domainHint, aiService)
		if cleanVerified {
			hasAnyCleanVerified = true
		}
		if hasEncryptedProxyTransport(c) {
			hasEncrypted = true
			if cleanVerified {
				hasEncryptedCleanVerified = true
			}
		}
	}
	if hasEncrypted && (isStrictOrOAuth || hasEncryptedCleanVerified || !hasAnyCleanVerified) {
		encOnly := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if hasEncryptedProxyTransport(c) {
				encOnly = append(encOnly, c)
			}
		}
		candidates = encOnly
	} else if hasEncrypted {
		// Preserve clean verified authenticated SOCKS exits for web AI (e.g. gemini.google.com)
		// when no encrypted node holds a clean pass for this service.
		hasEncrypted = false
	}

	if selAllowed && len(candidates) > 0 {
		matched := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if strings.EqualFold(c.CountryCode, sel) {
				matched = append(matched, c)
			}
		}
		if len(matched) > 0 {
			hasSelectedCountry = true
			candidates = matched
		}
	}

	for _, c := range candidates {
		if isAGCleanCandidate(c, aiService) {
			hasClean = true
			if antigravityCountryTierWithConfig(c.CountryCode, cfg) < 2 {
				hasNonMarginalClean = true
			}
		}
	}

	for _, c := range candidates {
		if hasClean && !isAGCleanCandidate(c, aiService) {
			continue
		}
		if hasNonMarginalClean && antigravityCountryTierWithConfig(c.CountryCode, cfg) >= 2 {
			continue
		}
		if isVerifiedForAntigravityDial(c, domainHint, aiService) {
			hasVerified = true
			break
		}
	}
	if hasVerified {
		verifiedOnly := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if isVerifiedForAntigravityDial(c, domainHint, aiService) {
				verifiedOnly = append(verifiedOnly, c)
			}
		}
		candidates = verifiedOnly
	} else if isAGStrict {
		// Strict Antigravity endpoints (CloudCode / daily-cloudcode-pa / aicode) MUST fail closed
		// when 0 AIVerified exits remain rather than leaking onto unverified nodes.
		return nil, hasE2E, hasEncrypted, hasSelectedCountry, hasClean, hasNonMarginalClean, false
	}
	candidates = filterNonCDNWhenAvailable(candidates)
	return candidates, hasE2E, hasEncrypted, hasSelectedCountry, hasClean, hasNonMarginalClean, hasVerified
}

func hasNonCDNNodes(candidates []harvester.ProxyNode) bool {
	for _, c := range candidates {
		if !checker.IsAICDNFrontedOrWorkerNode(c) {
			return true
		}
	}
	return false
}

func filterNonCDNWhenAvailable(candidates []harvester.ProxyNode) []harvester.ProxyNode {
	if !hasNonCDNNodes(candidates) {
		return candidates
	}
	directOnly := make([]harvester.ProxyNode, 0, len(candidates))
	for _, c := range candidates {
		if !checker.IsAICDNFrontedOrWorkerNode(c) {
			directOnly = append(directOnly, c)
		}
	}
	return directOnly
}

// DialOverseasForAntigravity dials targetAddr exclusively via Antigravity-allowed overseas proxy nodes
// (enforcing the official Antigravity region allowlist and strictly rejecting RU, BY, CN, HK, MO, IR, KP,
// CU, SY, AF, AD, MC, SM, VA, MD, MM). Never falls back to an unapproved country.
func (m *ProtocolManager) DialOverseasForAntigravity(ctx context.Context, targetAddr, domainHint string) (net.Conn, *harvester.ProxyNode, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	cfg := config.Get()
	sel := normalizeCountryTag(cfg.SelectedCountry)
	selAllowed := sel != "" && sel != "AUTO" && isAntigravityCountryAllowed(sel)

	stickyID, excluded := kb.GetPreferredNodeForDomain(domainHint)
	tried := make(map[string]struct{}, maxDialOverseasRotations+2)
	var lastErr error

	aiService := aiServiceKindForHost(domainHint)
	isAGStrict := isAntigravityStrictHost(domainHint)
	now := time.Now()
	rawCandidates, speedFailed, softExpiries := m.collectAntigravityCandidatesWithSoft(cfg, excluded, now, false)
	candidates, hasE2E, hasEncrypted, hasSelectedCountry, hasClean, hasNonMarginalClean, hasVerified := filterAntigravityCandidates(
		rawCandidates, cfg, sel, selAllowed, domainHint, aiService,
	)
	usedSoftFallback := false
	if len(candidates) == 0 {
		softRaw, softSpeedFailed, softExp := m.collectAntigravityCandidatesWithSoft(cfg, excluded, now, true)
		if len(softRaw) > 0 {
			softCands, sE2E, sEnc, sSel, sClean, sNonMarg, sVer := filterAntigravityCandidates(
				softRaw, cfg, sel, selAllowed, domainHint, aiService,
			)
			if len(softCands) > 0 {
				candidates = softCands
				speedFailed = softSpeedFailed
				softExpiries = softExp
				hasE2E, hasEncrypted, hasSelectedCountry, hasClean, hasNonMarginalClean, hasVerified = sE2E, sEnc, sSel, sClean, sNonMarg, sVer
				usedSoftFallback = true
			}
		}
	}
	hasPoolVerified := m.hasAntigravityPoolVerifiedForSelection(sel, selAllowed, excluded)
	isUnifiedOAuth := isUnifiedAntigravityOAuthHost(domainHint)

	// 1. Keep browser OAuth (accounts.google.com, consent, myaccount) and Antigravity IDE
	// (oauth2.googleapis.com, daily-cloudcode-pa) pinned to the exact same verified exit IP.
	if pinnedNode := m.resolvePinnedAntigravityOAuthNode(
		cfg, excluded, isAGStrict, hasE2E, hasEncrypted, hasSelectedCountry, sel, domainHint, aiService, now,
	); pinnedNode != nil {
		pinID := nodeID(*pinnedNode)
		tried[pinID] = struct{}{}
		attemptCtx, cancel := withAttemptTimeout(ctx, m.attemptTimeoutForOverseasDial(*pinnedNode))
		conn, err := m.DialNode(attemptCtx, *pinnedNode, targetAddr)
		cancel()
		if err == nil {
			if !isDeferredConnectProtocol(pinnedNode.Protocol) {
				m.recordSuccessNode(pinID, *pinnedNode)
			}
			m.setAntigravityOAuthPinIfUnset(domainHint, *pinnedNode)
			cp := *pinnedNode
			return conn, &cp, nil
		}
		lastErr = err
		m.ClearAntigravityOAuthPinIfMatch(pinnedNode)
		if pinnedNode.E2EVerified && isTransientDialTimeoutErr(err) && ctx.Err() == nil {
			m.RecordTransientRoundtripHiccup(pinnedNode, aiService != "", false)
		} else {
			m.recordDialFailure(pinID, pinnedNode.Host)
		}
		diag.Log("PROTO", "dial Antigravity OAuth pinned node %s for %s failed: %v", pinID, domainHint, err)
	}

	// Share one stable exit IP between www.google.com, gemini.google.com, claude.ai, etc.
	// when no explicit KB sticky node exists and m.activeNode is verified/eligible for this service.
	// Browser OAuth/SSO hosts only use m.activeNode here if no dedicated 1+10 Antigravity pool exists yet.
	allowSharedBeforePool := !isAGStrict && (!isUnifiedOAuth || !m.hasAntigravityPool())
	if stickyID == "" && allowSharedBeforePool && (dns.IsGoogleAIHost(domainHint) || dns.IsGoogleAuthHost(domainHint) || isGoogleHostHint(domainHint) || aiService == "gemini") {
		if activeShared, ok := m.eligibleActiveForSharedAI(excluded); ok {
			sharedGateOK := (!selAllowed || strings.EqualFold(activeShared.CountryCode, sel)) &&
				isAGCleanCandidate(*activeShared, aiService) &&
				isActiveSharedSuitableForService(*activeShared, aiService, candidates) &&
				((!hasVerified && !hasPoolVerified) || isVerifiedForAntigravityDial(*activeShared, domainHint, aiService))
			if sharedGateOK {
				activeID := nodeID(*activeShared)
				tried[activeID] = struct{}{}
				attemptCtx, cancel := withAttemptTimeout(ctx, m.attemptTimeoutForOverseasDial(*activeShared))
				conn, err := m.DialNode(attemptCtx, *activeShared, targetAddr)
				cancel()
				if err == nil {
					if !isDeferredConnectProtocol(activeShared.Protocol) {
						m.recordSuccessNode(activeID, *activeShared)
					}
					m.setAntigravityOAuthPinIfUnset(domainHint, *activeShared)
					cp := *activeShared
					return conn, &cp, nil
				}
				lastErr = err
				if activeShared.E2EVerified && isTransientDialTimeoutErr(err) && ctx.Err() == nil {
					m.RecordTransientRoundtripHiccup(activeShared, aiService != "", false)
				} else {
					m.recordDialFailure(activeID, activeShared.Host)
				}
				diag.Log("PROTO", "dial shared active node %s for %s failed: %v", activeID, domainHint, err)
			}
		}
	}

	usePoolBeforeCandidates := m.hasAntigravityPool() &&
		(!selAllowed || m.hasAntigravityPoolForCountry(sel)) &&
		(isAGStrict || isUnifiedOAuth || !hasVerified || m.hasAntigravityPoolVerifiedForService(sel, selAllowed, excluded, domainHint, aiService))
	tryAntigravityPool := func() (net.Conn, *harvester.ProxyNode, bool) {
		if !m.hasAntigravityPool() || (selAllowed && !m.hasAntigravityPoolForCountry(sel)) {
			return nil, nil, false
		}
		poolExcluded := excluded
		if len(tried) > 0 {
			poolExcluded = make(map[string]bool, len(excluded)+len(tried))
			for k, v := range excluded {
				poolExcluded[k] = v
			}
			for k := range tried {
				poolExcluded[k] = true
			}
		}
		var (
			poolConn net.Conn
			poolNode *harvester.ProxyNode
			poolErr  error
		)
		if selAllowed {
			poolConn, poolNode, poolErr = m.dialAntigravityPoolExcludingCountry(ctx, targetAddr, sel, poolExcluded)
		} else {
			poolConn, poolNode, poolErr = m.DialAntigravityPoolExcluding(ctx, targetAddr, poolExcluded)
		}
		if poolErr == nil && poolConn != nil {
			if poolNode != nil {
				m.setAntigravityOAuthPinIfUnset(domainHint, *poolNode)
			}
			return poolConn, poolNode, true
		}
		if poolErr != nil && lastErr == nil {
			lastErr = poolErr
		}
		return nil, nil, false
	}
	if usePoolBeforeCandidates {
		if poolConn, poolNode, ok := tryAntigravityPool(); ok {
			return poolConn, poolNode, nil
		}
	}

	hasNonCDNCandidate := hasNonCDNNodes(candidates)
	if stickyID != "" && !excluded[stickyID] {
		if stickyNode, ok := m.GetNodeByKey(stickyID); ok && isAntigravityCountryAllowed(stickyNode.CountryCode) && !(stickyNode.BrowserVerified && !stickyNode.E2EVerified) {
			m.mu.RLock()
			m.hydrateNodeCapabilitiesLocked(stickyNode)
			m.mu.RUnlock()
			stickyAllowed := !isHTTPProxyProtocol(stickyNode.Protocol) &&
				!isPlainHTTP(*stickyNode) &&
				(!isAGStrict || !isPublicPlaintextAGRejected(*stickyNode)) &&
				!isAIGeoBlockedNode(*stickyNode) &&
				(!hasNonCDNCandidate || !checker.IsAICDNFrontedOrWorkerNode(*stickyNode)) &&
				(!hasE2E || stickyNode.E2EVerified) &&
				(!hasEncrypted || isEncryptedProxyProtocol(stickyNode.Protocol)) &&
				(!hasClean || isAGCleanCandidate(*stickyNode, aiService)) &&
				(!hasNonMarginalClean || antigravityCountryTierWithConfig(stickyNode.CountryCode, cfg) < 2) &&
				((!hasVerified && !isAGStrict) || isVerifiedForAntigravityDial(*stickyNode, domainHint, aiService))
			if stickyAllowed && (!hasSelectedCountry || strings.EqualFold(stickyNode.CountryCode, sel)) {
				tried[stickyID] = struct{}{}
				attemptCtx, cancel := withAttemptTimeout(ctx, m.attemptTimeoutForOverseasDial(*stickyNode))
				conn, err := m.DialNode(attemptCtx, *stickyNode, targetAddr)
				cancel()
				if err == nil {
					if !isDeferredConnectProtocol(stickyNode.Protocol) {
						m.recordSuccessNode(stickyID, *stickyNode)
					}
					m.setAntigravityOAuthPinIfUnset(domainHint, *stickyNode)
					cp := *stickyNode
					return conn, &cp, nil
				}
				lastErr = err
				if IsCallerContextError(ctx, err) {
					return nil, nil, err
				}
				if !IsTargetUnreachableViaProxyError(err) {
					if stickyNode.E2EVerified && isTransientDialTimeoutErr(err) {
						m.RecordTransientRoundtripHiccup(stickyNode, aiService != "", false)
					} else {
						m.recordDialFailure(stickyID, stickyNode.Host)
					}
				}
				diag.Log("PROTO", "dial Antigravity sticky node %s for %s failed: %v", stickyID, domainHint, err)
				if ShouldReturnTargetUnreachableImmediately(*stickyNode, err) {
					return nil, nil, err
				}
			}
		}
	}

	if len(candidates) == 0 {
		if lastErr != nil {
			return nil, nil, lastErr
		}
		return nil, nil, fmt.Errorf("%w: no Antigravity-allowed overseas proxy nodes available", ErrServiceCountryRestricted)
	}

	prioritizeFastClean := !isAGStrict
	sort.Slice(candidates, func(i, j int) bool {
		if usedSoftFallback {
			if less, decided := compareSoftCooldownExpiry(candidates[i], candidates[j], softExpiries); decided {
				return less
			}
		}
		return compareAICandidateNodesForService(candidates[i], candidates[j], cfg, speedFailed, prioritizeFastClean, true, aiService)
	})

	maxAttempts := maxDialOverseasRotations + 1
	attempts := 0
	quicFails := 0
	for _, candidate := range candidates {
		if attempts >= maxAttempts {
			break
		}
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, nil, fmt.Errorf("%w (last dial error: %v)", err, lastErr)
			}
			return nil, nil, err
		}
		if isQUICProxyProtocol(candidate.Protocol) && !hasUsableMeasuredSpeed(candidate) && quicFails >= 2 {
			continue
		}
		id := nodeID(candidate)
		if _, seen := tried[id]; seen {
			continue
		}
		nowDial := time.Now()
		if m.isNodeInHardCooldown(candidate, nowDial) || (!usedSoftFallback && m.isNodeInCooldown(candidate, nowDial)) {
			continue
		}
		tried[id] = struct{}{}
		attempts++

		attemptCtx, cancel := withAttemptTimeout(ctx, m.attemptTimeoutForOverseasDial(candidate))
		conn, err := m.DialNode(attemptCtx, candidate, targetAddr)
		cancel()
		if err == nil {
			if !isDeferredConnectProtocol(candidate.Protocol) {
				m.recordSuccessNode(id, candidate)
			}
			m.setAntigravityOAuthPinIfUnset(domainHint, candidate)
			cp := candidate
			return conn, &cp, nil
		}
		if isQUICProxyProtocol(candidate.Protocol) {
			quicFails++
		}
		lastErr = err
		if IsCallerContextError(ctx, err) {
			return nil, nil, err
		}
		if !IsTargetUnreachableViaProxyError(err) {
			if candidate.E2EVerified && isTransientDialTimeoutErr(err) {
				m.RecordTransientRoundtripHiccup(&candidate, aiService != "", false)
			} else {
				m.recordDialFailure(id, candidate.Host)
			}
		}
		diag.Log("PROTO", "dial Antigravity overseas for %s attempt %d via %s (%s) failed: %v", domainHint, attempts, id, candidate.CountryCode, err)
		if ShouldReturnTargetUnreachableImmediately(candidate, err) {
			return nil, nil, err
		}
	}

	if !usePoolBeforeCandidates {
		if poolConn, poolNode, ok := tryAntigravityPool(); ok {
			return poolConn, poolNode, nil
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("%w: no Antigravity-allowed overseas proxy nodes available", ErrServiceCountryRestricted)
	}
	return nil, nil, lastErr
}

func (m *ProtocolManager) ensureActiveIfNil(candidate harvester.ProxyNode) {
	if m == nil {
		return
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	if m.activeNode != nil {
		m.mu.Unlock()
		return
	}
	norm, ok := m.isEligibleGenericNodeLocked(candidate, cfg, now)
	if !ok {
		m.mu.Unlock()
		return
	}
	cp := norm
	m.activeNode = &cp
	m.mu.Unlock()
	m.ResetEgressCache()
}

func isAntigravityDomain(host string) bool {
	return dns.IsAIRegionRestrictedHost(host)
}

func isAntigravityCountryAllowed(code string) bool {
	return config.IsAntigravityCountryAllowed(code)
}

func (m *ProtocolManager) hasAntigravityPool() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	has := m.antigravityActive != nil || len(m.antigravitySpares) > 0
	m.mu.RUnlock()
	return has
}
