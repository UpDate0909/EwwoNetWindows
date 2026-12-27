package manager

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
)

func isGoogleHostHint(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
	if h == "" || dns.IsYouTubeDomain(h) || dns.IsGoogleVideoDomain(h) {
		return false
	}
	return h == "google.com" || strings.HasSuffix(h, ".google.com") ||
		h == "googleapis.com" || strings.HasSuffix(h, ".googleapis.com") ||
		h == "gstatic.com" || strings.HasSuffix(h, ".gstatic.com")
}

func (m *ProtocolManager) hasEligibleAntigravityE2EAndFastCleanLocked(excluded map[string]bool, cfg config.AppConfig, now time.Time) (hasE2E bool, hasFastClean bool, hasEncrypted bool, hasCleanTier0 bool, hasNonMarginalClean bool) {
	hasEncryptedE2E := false
	hasEncryptedAny := false
	hasTier0FastClean := false
	hasNonMarginalFastClean := false
	hasAnyFastClean := false
	check := func(raw harvester.ProxyNode) {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok || isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) || isAIGeoBlockedNode(n) || !isAntigravityCountryAllowed(n.CountryCode) {
			return
		}
		if n.BrowserVerified && !n.E2EVerified {
			return
		}
		id := nodeID(n)
		if excluded[id] || m.isNodeSpeedFailedLocked(id, now) {
			return
		}
		if hasEncryptedProxyTransport(n) {
			hasEncryptedAny = true
			if n.E2EVerified {
				hasEncryptedE2E = true
			}
		}
		if n.E2EVerified {
			hasE2E = true
			tier := antigravityCountryTierWithConfig(n.CountryCode, cfg)
			clean := !isFlaggedCleanNode(n)
			fast := clean && isFastGoogleCFCleanNode(n)
			if clean && tier < 2 {
				hasNonMarginalClean = true
				if tier == 0 {
					hasCleanTier0 = true
				}
			}
			if fast {
				hasAnyFastClean = true
				if tier < 2 {
					hasNonMarginalFastClean = true
					if tier == 0 {
						hasTier0FastClean = true
					}
				}
			}
		}
	}
	for _, raw := range m.nodes {
		check(raw)
	}
	if m.antigravityActive != nil {
		check(*m.antigravityActive)
	}
	for _, sp := range m.antigravitySpares {
		if sp != nil {
			check(*sp)
		}
	}
	hasEncrypted = hasEncryptedE2E || (!hasE2E && hasEncryptedAny)
	switch {
	case hasCleanTier0:
		hasFastClean = hasTier0FastClean
	case hasNonMarginalClean:
		hasFastClean = hasNonMarginalFastClean
	default:
		hasFastClean = hasAnyFastClean
	}
	return hasE2E, hasFastClean, hasEncrypted, hasCleanTier0, hasNonMarginalClean
}

func (m *ProtocolManager) hasStrictTier0ForDomainLocked(cfg config.AppConfig, now time.Time, excluded map[string]bool, countryService string, aiOnly bool) bool {
	if m == nil {
		return false
	}
	for _, raw := range m.nodes {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok {
			continue
		}
		if aiOnly && (isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) || isAIGeoBlockedNode(n) || isFlaggedCleanNode(n)) {
			continue
		}
		if countryService != "" && !cfg.IsServiceCountryAllowed(countryService, n.CountryCode) {
			continue
		}
		id := nodeID(n)
		if excluded[id] || m.isNodeSpeedFailedLocked(id, now) {
			continue
		}
		if n.E2EVerified && isBidirectionalTier0Node(n) {
			return true
		}
	}
	return false
}

func (m *ProtocolManager) hasStrictTier0ForDomain(excluded map[string]bool, countryService string, aiOnly bool) bool {
	if m == nil {
		return false
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hasStrictTier0ForDomainLocked(cfg, now, excluded, countryService, aiOnly)
}

func (m *ProtocolManager) eligibleActiveForSharedAI(excluded map[string]bool) (*harvester.ProxyNode, bool) {
	return m.eligibleActiveForSharedAIService(excluded, "antigravity")
}

func (m *ProtocolManager) eligibleActiveForSharedAIService(excluded map[string]bool, countryService string) (*harvester.ProxyNode, bool) {
	if m == nil {
		return nil, false
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeNode == nil {
		return nil, false
	}
	n, ok := m.isEligibleGenericNodeLocked(*m.activeNode, cfg, now)
	if !ok || isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) || isAIGeoBlockedNode(n) {
		return nil, false
	}
	if countryService != "" {
		if !cfg.IsServiceCountryAllowed(countryService, n.CountryCode) {
			return nil, false
		}
	} else if !isAntigravityCountryAllowed(n.CountryCode) {
		return nil, false
	}
	if n.BrowserVerified && !n.E2EVerified {
		return nil, false
	}
	id := nodeID(n)
	if excluded[id] || m.isNodeSpeedFailedLocked(id, now) || isFlaggedCleanNode(n) {
		return nil, false
	}
	if n.SpeedMbps <= 0 && (n.CFClean == nil || !*n.CFClean) && !n.AIVerified {
		return nil, false
	}
	// If strict Tier 0 (>=15/15 <=500ms) AI-eligible nodes exist and activeNode is not Tier 0, defer to Tier 0.
	if !isBidirectionalTier0Node(n) && m.hasStrictTier0ForDomainLocked(cfg, now, excluded, countryService, true) {
		return nil, false
	}
	hasE2E, hasFastClean, hasEncrypted, hasCleanTier0, hasNonMarginalClean := m.hasEligibleAntigravityE2EAndFastCleanLocked(excluded, cfg, now)
	if !n.E2EVerified && hasE2E {
		return nil, false
	}
	if !hasEncryptedProxyTransport(n) && hasEncrypted {
		return nil, false
	}
	if isCloudflareProxyNode(n) {
		hasNonCDN := false
		for _, raw := range m.nodes {
			cand, candOK := m.isEligibleGenericNodeLocked(raw, cfg, now)
			if !candOK || isHTTPProxyProtocol(cand.Protocol) || isPlainHTTP(cand) || isAIGeoBlockedNode(cand) {
				continue
			}
			if countryService != "" && !cfg.IsServiceCountryAllowed(countryService, cand.CountryCode) {
				continue
			}
			if !excluded[nodeID(cand)] && !isCloudflareProxyNode(cand) {
				hasNonCDN = true
				break
			}
		}
		if hasNonCDN {
			return nil, false
		}
	}
	tier := antigravityCountryTierWithConfig(n.CountryCode, cfg)
	if tier > 0 && hasCleanTier0 {
		return nil, false
	}
	if tier >= 2 && hasNonMarginalClean {
		return nil, false
	}
	if !isFastGoogleCFCleanNode(n) && hasFastClean {
		return nil, false
	}
	cp := *cloneProxyNodePtr(&n)
	return &cp, true
}

// DialOverseasForHost dials targetAddr through an overseas node tailored for domainHint:
// 1. Delegates automatically to DialOverseasForAntigravity when domainHint is an Antigravity/CloudCode or regional Google AI domain.
// 2. Tries the domain's KB sticky_node_id first (if alive, non-cooldown, non-excluded).
// 3. Iterates AI-affinity (for AI/Google domains, prioritizing healthy activeNode when no stickyID exists) or diverse/sorted candidates not in the domain's blocked_nodes (up to maxDialOverseasRotations+1).
// 4. Falls back cleanly to DialOverseas if no non-excluded candidate succeeded.
func (m *ProtocolManager) DialOverseasForHost(ctx context.Context, targetAddr, domainHint string) (net.Conn, *harvester.ProxyNode, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if isAntigravityDomain(domainHint) {
		return m.DialOverseasForAntigravity(ctx, targetAddr, domainHint)
	}

	isAI := dns.IsAIDomain(domainHint)
	isAIOrGoogle := isAI || isGoogleHostHint(domainHint)
	isStreaming := dns.IsGoogleVideoDomain(domainHint) || dns.IsYouTubeDomain(domainHint)
	preferNonCDN := IsCloudflareHostedTarget(targetAddr, domainHint)
	aiService := aiServiceKindForHost(domainHint)
	cfg := config.Get()

	stickyID, excluded := kb.GetPreferredNodeForDomain(domainHint)
	tried := make(map[string]struct{}, maxDialOverseasRotations+2)
	var (
		lastErr              error
		deferredEmergencyKey string
	)
	nonCDNExists := (preferNonCDN || isAIOrGoogle) && m.hasNonCDNEligibleCandidate(excluded, aiService, isAIOrGoogle)

	if stickyID != "" && !excluded[stickyID] {
		if stickyNode, ok := m.GetNodeByKey(stickyID); ok {
			serviceValidSticky := !isAIOrGoogle || aiService == "" || cfg.IsServiceCountryAllowed(aiService, stickyNode.CountryCode)
			cdnStickyDeferred := (preferNonCDN || isAIOrGoogle) && isCloudflareProxyNode(*stickyNode) && nonCDNExists
			tier0FirstExists := !isBidirectionalTier0Node(*stickyNode) && m.hasStrictTier0ForDomain(excluded, aiService, isAIOrGoogle)
			if !serviceValidSticky {
				excluded[stickyID] = true
			} else if cdnStickyDeferred {
				// Skip/defer Cloudflare-fronted sticky node so non-CDN tunnels are attempted first.
			} else if tier0FirstExists {
				// Defer non-Tier0 emergency sticky node until Tier 0 candidates are attempted first.
				deferredEmergencyKey = stickyID
			} else {
				tried[stickyID] = struct{}{}
				attemptCtx, cancel := withAttemptTimeout(ctx, m.attemptTimeoutForOverseasDial(*stickyNode))
				conn, err := m.DialNode(attemptCtx, *stickyNode, targetAddr)
				cancel()
				if err == nil {
					if !isDeferredConnectProtocol(stickyNode.Protocol) {
						m.recordSuccessNode(stickyID, *stickyNode)
					}
					m.ensureActiveIfNil(*stickyNode)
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
				diag.Log("PROTO", "dial sticky node %s for %s failed: %v", stickyID, domainHint, err)
				if ShouldReturnTargetUnreachableImmediately(*stickyNode, err) {
					return nil, nil, err
				}
			}
		}
	}

	if stickyID != "" || len(excluded) > 0 || isAIOrGoogle || isStreaming || deferredEmergencyKey != "" || preferNonCDN {
		maxAttempts := maxDialOverseasRotations + 1
		var candidates []harvester.ProxyNode
		if isAIOrGoogle {
			sel := normalizeSelectedCountry(cfg)
			candidates = m.listAICandidatesForService(maxAttempts+len(tried), excluded, sel, aiService)
			if stickyID == "" {
				if activeShared, ok := m.eligibleActiveForSharedAIService(excluded, aiService); ok {
					hasTier0Cand := false
					for _, cand := range candidates {
						if isBidirectionalTier0Node(cand) {
							hasTier0Cand = true
							break
						}
					}
					if (!hasTier0Cand || isBidirectionalTier0Node(*activeShared)) &&
						(sel == "AUTO" || strings.EqualFold(activeShared.CountryCode, sel)) &&
						isActiveSharedSuitableForService(*activeShared, aiService, candidates) {
						activeID := nodeID(*activeShared)
						reordered := make([]harvester.ProxyNode, 0, len(candidates)+1)
						reordered = append(reordered, *activeShared)
						for _, c := range candidates {
							if nodeID(c) != activeID {
								reordered = append(reordered, c)
							}
						}
						candidates = reordered
					}
				}
			}
			if preferNonCDN {
				candidates = prioritizeNonCDNProxyCandidates(candidates, nonCDNExists)
			}
		} else if isStreaming {
			candidates = m.listFastMediaCandidates(maxAttempts+len(tried), excluded)
			if preferNonCDN {
				candidates = prioritizeNonCDNProxyCandidates(candidates, nonCDNExists)
			}
		} else {
			candLimit := maxAttempts + len(tried)
			if preferNonCDN {
				candLimit += 32
			}
			candidates = m.ListCandidateNodesDiverse(candLimit, excluded)
			if preferNonCDN {
				candidates = prioritizeNonCDNProxyCandidates(candidates, nonCDNExists)
			}
		}
		if deferredEmergencyKey != "" {
			if emSticky, ok := m.GetNodeByKey(deferredEmergencyKey); ok {
				already := false
				for _, cand := range candidates {
					if nodeID(cand) == deferredEmergencyKey {
						already = true
						break
					}
				}
				if !already {
					candidates = append(candidates, *emSticky)
				}
			}
		}
		allowSoftFallback := len(candidates) > 0
		nowCandCheck := time.Now()
		for _, c := range candidates {
			if !m.isNodeInCooldown(c, nowCandCheck) {
				allowSoftFallback = false
				break
			}
		}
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
			if m.isNodeInHardCooldown(candidate, nowDial) || (!allowSoftFallback && m.isNodeInCooldown(candidate, nowDial)) {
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
				m.ensureActiveIfNil(candidate)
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
			diag.Log("PROTO", "dial overseas for %s attempt %d via %s failed: %v", domainHint, attempts, id, err)
			if IsTargetUnreachableViaProxyError(err) {
				if ShouldReturnTargetUnreachableImmediately(candidate, err) {
					return nil, nil, err
				}
				continue
			}
			if ctx.Err() == nil {
				if candidate.E2EVerified && isTransientDialTimeoutErr(err) {
					m.RecordTransientRoundtripHiccup(&candidate, aiService != "", false)
				} else {
					m.mu.Lock()
					_, clearedActive := m.recordCooldownFailureLocked(id, endpointCooldownKey(candidate), time.Now())
					m.mu.Unlock()
					if clearedActive {
						m.ResetEgressCache()
						m.SelectBestNode(config.Get().SelectedCountry)
					}
				}
			}
		}
	}

	if aiService != "" {
		if lastErr != nil {
			return nil, nil, fmt.Errorf("%w (%s): %v", ErrServiceCountryRestricted, aiService, lastErr)
		}
		return nil, nil, fmt.Errorf("%w (%s)", ErrServiceCountryRestricted, aiService)
	}

	if preferNonCDN || isAIOrGoogle {
		triedSet := make(map[string]bool, len(excluded)+len(tried))
		for k, v := range excluded {
			if v {
				triedSet[k] = true
			}
		}
		for k := range tried {
			triedSet[k] = true
		}
		conn, node, err := m.DialOverseasExcluding(ctx, targetAddr, triedSet, true)
		if err != nil && lastErr != nil {
			return nil, nil, fmt.Errorf("%w (prior host-affinity error: %v)", err, lastErr)
		}
		return conn, node, err
	}

	conn, node, err := m.DialOverseas(ctx, targetAddr)
	if err != nil && lastErr != nil {
		return nil, nil, fmt.Errorf("%w (prior host-affinity error: %v)", err, lastErr)
	}
	return conn, node, err
}

func (m *ProtocolManager) hasNonCDNEligibleCandidate(excluded map[string]bool, countryService string, aiOnly bool) bool {
	if m == nil {
		return false
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	check := func(raw harvester.ProxyNode) bool {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok || excluded[nodeID(n)] {
			return false
		}
		if aiOnly && (isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) || isAIGeoBlockedNode(n)) {
			return false
		}
		if countryService != "" && !cfg.IsServiceCountryAllowed(countryService, n.CountryCode) {
			return false
		}
		return !isCloudflareProxyNode(n)
	}
	for _, raw := range m.nodes {
		if check(raw) {
			return true
		}
	}
	if m.activeNode != nil && check(*m.activeNode) {
		return true
	}
	return false
}

func prioritizeNonCDNProxyCandidates(candidates []harvester.ProxyNode, filterOnlyWhenAvailable bool) []harvester.ProxyNode {
	if len(candidates) == 0 {
		return candidates
	}
	hasNonCDN := false
	for _, c := range candidates {
		if !isCloudflareProxyNode(c) {
			hasNonCDN = true
			break
		}
	}
	if !hasNonCDN {
		return candidates
	}
	if filterOnlyWhenAvailable {
		nonCDN := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if !isCloudflareProxyNode(c) {
				nonCDN = append(nonCDN, c)
			}
		}
		return nonCDN
	}
	out := append([]harvester.ProxyNode(nil), candidates...)
	sort.SliceStable(out, func(i, j int) bool {
		return !isCloudflareProxyNode(out[i]) && isCloudflareProxyNode(out[j])
	})
	return out
}

func isAntigravityStrictHost(host string) bool {
	h := cleanNormalizedHost(host)
	if h == "" || net.ParseIP(h) != nil {
		return true
	}
	return dns.IsAntigravityHost(h)
}

func aiServiceKindForHost(host string) string {
	h := cleanNormalizedHost(host)
	if h == "" {
		return ""
	}
	if h == "claude.ai" || strings.HasSuffix(h, ".claude.ai") ||
		h == "claude.com" || strings.HasSuffix(h, ".claude.com") ||
		h == "claude.usercontent.com" || strings.HasSuffix(h, ".claude.usercontent.com") ||
		h == "anthropic.com" || strings.HasSuffix(h, ".anthropic.com") {
		return "claude"
	}
	if h == "chatgpt.com" || strings.HasSuffix(h, ".chatgpt.com") ||
		h == "openai.com" || strings.HasSuffix(h, ".openai.com") ||
		h == "oaistatic.com" || strings.HasSuffix(h, ".oaistatic.com") ||
		h == "oaiusercontent.com" || strings.HasSuffix(h, ".oaiusercontent.com") ||
		h == "sora.com" || strings.HasSuffix(h, ".sora.com") {
		return "openai"
	}
	if dns.IsGoogleAIHost(h) {
		return "gemini"
	}
	return ""
}

func serviceCleanTier(n harvester.ProxyNode, service string) int {
	switch service {
	case "claude":
		if n.ClaudeClean != nil {
			if *n.ClaudeClean {
				return 0
			}
			return 3
		}
		return 2
	case "openai":
		if n.OpenAIClean != nil {
			if *n.OpenAIClean {
				return 0
			}
			return 3
		}
		return 2
	case "gemini":
		if n.GeminiClean != nil {
			if *n.GeminiClean {
				return 0
			}
			return 3
		}
		if n.GoogleClean != nil {
			if *n.GoogleClean {
				return 1
			}
			return 3
		}
		return 2
	default:
		return 2
	}
}

func isActiveSharedSuitableForService(active harvester.ProxyNode, service string, candidates []harvester.ProxyNode) bool {
	activeTier := serviceCleanTier(active, service)
	if activeTier >= 3 {
		return false
	}
	// If activeNode has not been verified for Claude/OpenAI/Gemini while candidates include
	// a strictly cleaner service-verified node in an equivalent/better country tier, let it try first.
	if service != "" && activeTier > 0 {
		cfg := config.Get()
		activeCountryTier := antigravityCountryTierWithConfig(active.CountryCode, cfg)
		for _, c := range candidates {
			if service == "gemini" && activeCountryTier < 2 && antigravityCountryTierWithConfig(c.CountryCode, cfg) >= 2 {
				continue
			}
			if serviceCleanTier(c, service) < activeTier {
				return false
			}
		}
	}
	// Prevent high-latency unverified/marginal active nodes (e.g. >1200ms) from shadowing fast priority nodes.
	if active.PingMs > 1200 {
		for _, c := range candidates {
			if c.PingMs > 0 && c.PingMs <= 600 {
				rank := config.GetCountryPriorityRank(c.CountryCode)
				if (rank >= 0 && rank < 1000) || serviceCleanTier(c, service) == 0 {
					return false
				}
			}
		}
	}
	return true
}

func compareAICandidateNodesForService(a, b harvester.ProxyNode, cfg config.AppConfig, speedFailed map[string]bool, prioritizeFastClean, compareUDP bool, service string) bool {
	if a.E2EVerified != b.E2EVerified {
		return a.E2EVerified
	}
	if encA, encB := hasEncryptedProxyTransport(a), hasEncryptedProxyTransport(b); encA != encB {
		return encA
	}
	httpA, httpB := isHTTPProxyProtocol(a.Protocol) || isPlainHTTP(a), isHTTPProxyProtocol(b.Protocol) || isPlainHTTP(b)
	if httpA != httpB {
		return !httpA
	}
	if blkA, blkB := isAIGeoBlockedNode(a), isAIGeoBlockedNode(b); blkA != blkB {
		return !blkA
	}
	if service == "claude" || service == "openai" {
		if sa, sb := serviceCleanTier(a, service), serviceCleanTier(b, service); sa != sb {
			return sa < sb
		}
	}
	flaggedA := isFlaggedCleanNode(a) || (service == "gemini" && isGeminiDirtyNode(a))
	flaggedB := isFlaggedCleanNode(b) || (service == "gemini" && isGeminiDirtyNode(b))
	if flaggedA != flaggedB {
		return !flaggedA
	}
	if cdnA, cdnB := isCDNOrCloudflareRelayNode(a), isCDNOrCloudflareRelayNode(b); cdnA != cdnB {
		return !cdnA
	}
	if sfA, sfB := speedFailed[nodeID(a)], speedFailed[nodeID(b)]; sfA != sfB {
		return !sfA
	}
	if ta, tb := antigravityCountryTierWithConfig(a.CountryCode, cfg), antigravityCountryTierWithConfig(b.CountryCode, cfg); ta != tb {
		return ta < tb
	}
	if service == "gemini" {
		if sa, sb := serviceCleanTier(a, service), serviceCleanTier(b, service); sa != sb {
			return sa < sb
		}
	}
	if prioritizeFastClean {
		if fcA, fcB := isFastGoogleCFCleanNode(a), isFastGoogleCFCleanNode(b); fcA != fcB {
			return fcA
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
		if a.AIVerified != b.AIVerified {
			return a.AIVerified
		}
	} else {
		if aiA, aiB := isAICleanNode(a), isAICleanNode(b); aiA != aiB {
			return aiA
		}
		if a.AIVerified != b.AIVerified {
			return a.AIVerified
		}
		if gmA, gmB := geminiCleanTier(a), geminiCleanTier(b); gmA != gmB {
			return gmA < gmB
		}
		if fcA, fcB := isFastGoogleCFCleanNode(a), isFastGoogleCFCleanNode(b); fcA != fcB {
			return fcA
		}
		if cfA, cfB := cfCleanTier(a), cfCleanTier(b); cfA != cfB {
			return cfA < cfB
		}
		if gA, gB := googleCleanTier(a), googleCleanTier(b); gA != gB {
			return gA < gB
		}
	}
	if va, vb := nodeVerificationTier(a), nodeVerificationTier(b); va != vb {
		return va < vb
	}
	plainA, plainB := isPlainHTTP(a), isPlainHTTP(b)
	if plainA != plainB {
		return !plainA
	}
	if slowA, slowB := isMeasuredSlowTurtle(a), isMeasuredSlowTurtle(b); slowA != slowB {
		return !slowA
	}
	if t0A, t0B := isBidirectionalTier0Node(a), isBidirectionalTier0Node(b); t0A != t0B {
		return t0A
	}
	msA, msB := hasUsableMeasuredSpeed(a), hasUsableMeasuredSpeed(b)
	if msA != msB {
		return msA
	}
	if msA && msB {
		if sa, sb := managerBidirectionalSpeedTier(a), managerBidirectionalSpeedTier(b); sa != sb {
			return sa < sb
		}
	}
	ti, tj := managerLatencyTier(a.PingMs), managerLatencyTier(b.PingMs)
	if ti != tj {
		return ti < tj
	}
	if sa, sb := managerBidirectionalSpeedTier(a), managerBidirectionalSpeedTier(b); sa != sb {
		return sa < sb
	}
	ri := cfg.GetCountryPriorityRank(a.CountryCode)
	rj := cfg.GetCountryPriorityRank(b.CountryCode)
	if ri != rj {
		return ri < rj
	}
	if compareUDP {
		udpA := a.UDPSupported != nil && *a.UDPSupported
		udpB := b.UDPSupported != nil && *b.UDPSupported
		if udpA != udpB {
			return udpA
		}
	}
	return compareNodesByLatency(a, b)
}

// ListAICandidatesForDomain returns top-ranked non-banned AI candidates for domainHint
// (honoring per-service ClaudeClean / OpenAIClean / GeminiClean / Antigravity country & verification policies while preserving Zero Whitelist for general web domains).
func (m *ProtocolManager) ListAICandidatesForDomain(domainHint string, limit int, excluded map[string]bool) []harvester.ProxyNode {
	if m == nil {
		return nil
	}
	cfg := config.Get()
	sel := normalizeSelectedCountry(cfg)
	service := aiServiceKindForHost(domainHint)
	countryService := service
	if isAntigravityDomain(domainHint) {
		countryService = "antigravity"
	}
	return m.listAICandidatesForDomainService(limit, excluded, sel, service, countryService)
}

func (m *ProtocolManager) listAICandidates(limit int, excluded map[string]bool, selectedCountry string) []harvester.ProxyNode {
	return m.listAICandidatesForService(limit, excluded, selectedCountry, "")
}

func (m *ProtocolManager) listAICandidatesForService(limit int, excluded map[string]bool, selectedCountry, service string) []harvester.ProxyNode {
	return m.listAICandidatesForDomainService(limit, excluded, selectedCountry, service, service)
}

func (m *ProtocolManager) listAICandidatesForDomainService(limit int, excluded map[string]bool, selectedCountry, service, countryService string) []harvester.ProxyNode {
	if limit <= 0 {
		limit = 6
	}
	cfg := config.Get()
	sel := strings.ToUpper(strings.TrimSpace(selectedCountry))
	if sel == "UK" {
		sel = "GB"
	}
	if sel == "" || sel == "AUTO" || cfg.IsCountryBanned(sel) {
		sel = "AUTO"
	}

	now := time.Now()
	m.mu.Lock()
	candidates := make([]harvester.ProxyNode, 0, len(m.nodes)+1)
	seen := make(map[string]struct{}, len(m.nodes)+1)
	addCand := func(raw harvester.ProxyNode, allowSoft bool) {
		var (
			n  harvester.ProxyNode
			ok bool
		)
		if allowSoft {
			n, ok = m.isEligibleGenericNodeAllowSoftLocked(raw, cfg, now)
		} else {
			n, ok = m.isEligibleGenericNodeLocked(raw, cfg, now)
		}
		if !ok || isHTTPProxyProtocol(n.Protocol) || isPlainHTTP(n) || isAIGeoBlockedNode(n) {
			return
		}
		if countryService != "" && !cfg.IsServiceCountryAllowed(countryService, n.CountryCode) {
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
		candidates = append(candidates, n)
	}
	for _, raw := range m.nodes {
		addCand(raw, false)
	}
	if m.activeNode != nil {
		addCand(*m.activeNode, false)
	}
	usedSoftFallback := false
	var softExpiries map[string]time.Time
	if len(candidates) == 0 {
		seen = make(map[string]struct{}, len(m.nodes)+1)
		for _, raw := range m.nodes {
			addCand(raw, true)
		}
		if m.activeNode != nil {
			addCand(*m.activeNode, true)
		}
		if len(candidates) > 0 {
			usedSoftFallback = true
			softExpiries = m.snapshotSoftExpiriesLocked(candidates, now)
		}
	}
	speedFailed := m.snapshotSpeedFailedLocked(now)
	m.mu.Unlock()

	if len(candidates) == 0 {
		return nil
	}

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

	// Strict Tier 0 primary gate for AI requests: when clean AI-eligible Tier 0 nodes (>=15/15 <=500ms) exist,
	// enforce Tier 0 strictly and keep sub-15 emergency nodes out of the primary AI selection list.
	if !usedSoftFallback {
		tier0CleanAI := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if !c.E2EVerified || !isBidirectionalTier0Node(c) || speedFailed[nodeID(c)] {
				continue
			}
			if isFlaggedCleanNode(c) || (service == "gemini" && isGeminiDirtyNode(c)) || serviceCleanTier(c, service) == 3 {
				continue
			}
			tier0CleanAI = append(tier0CleanAI, c)
		}
		if len(tier0CleanAI) > 0 {
			candidates = tier0CleanAI
		}
	}

	candidates = filterNonCDNWhenAvailable(candidates)
	candidates = prioritizeNonCDNProxyCandidates(candidates, true)

	sort.Slice(candidates, func(i, j int) bool {
		if usedSoftFallback {
			if less, decided := compareSoftCooldownExpiry(candidates[i], candidates[j], softExpiries); decided {
				return less
			}
		}
		return compareAICandidateNodesForService(candidates[i], candidates[j], cfg, speedFailed, true, false, service)
	})

	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	return candidates
}
