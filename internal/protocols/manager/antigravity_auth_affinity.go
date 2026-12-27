package manager

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
)

const antigravityOAuthPinTTL = 10 * time.Minute

func isUnifiedAntigravityOAuthHost(host string) bool {
	h := cleanNormalizedHost(host)
	if h == "" {
		return false
	}
	return dns.IsAntigravityUnifiedAuthOrAPIHost(h)
}

// PinnedAntigravityOAuthNodeKey returns the active OAuth/Antigravity session proxy key
// when an unexpired OAuth affinity pin is currently held.
func (m *ProtocolManager) PinnedAntigravityOAuthNodeKey() string {
	if m == nil {
		return ""
	}
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.agOAuthPinKey == "" || m.agOAuthPinUntil.IsZero() || !now.Before(m.agOAuthPinUntil) {
		return ""
	}
	return m.agOAuthPinKey
}

// RecordAntigravityOAuthSuccess pins node as the single exit IP for both browser Google
// OAuth login hosts and Antigravity token/API requests for the duration of antigravityOAuthPinTTL.
func (m *ProtocolManager) RecordAntigravityOAuthSuccess(domainHint string, node *harvester.ProxyNode) {
	if m == nil || node == nil {
		return
	}
	if !isUnifiedAntigravityOAuthHost(domainHint) && !isAntigravityDomain(domainHint) {
		return
	}
	key := nodeID(*node)
	if key == "" {
		return
	}
	now := time.Now()
	m.mu.Lock()
	m.agOAuthPinKey = key
	m.agOAuthPinUntil = now.Add(antigravityOAuthPinTTL)
	m.mu.Unlock()
}

// ClearAntigravityOAuthPinIfMatch removes the OAuth exit-IP pin when the pinned node
// itself failed (dial error, roundtrip stall/reset, or geo ban), allowing clean failover.
func (m *ProtocolManager) ClearAntigravityOAuthPinIfMatch(node *harvester.ProxyNode) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if node == nil || nodeID(*node) == m.agOAuthPinKey {
		m.agOAuthPinKey = ""
		m.agOAuthPinUntil = time.Time{}
	}
	m.mu.Unlock()
}

func (m *ProtocolManager) setAntigravityOAuthPinIfUnset(domainHint string, node harvester.ProxyNode) {
	if m == nil || !isUnifiedAntigravityOAuthHost(domainHint) {
		return
	}
	key := nodeID(node)
	if key == "" {
		return
	}
	now := time.Now()
	m.mu.Lock()
	if m.agOAuthPinKey == "" || m.agOAuthPinUntil.IsZero() || !now.Before(m.agOAuthPinUntil) || m.agOAuthPinKey == key {
		m.agOAuthPinKey = key
		m.agOAuthPinUntil = now.Add(antigravityOAuthPinTTL)
	}
	m.mu.Unlock()
}

func (m *ProtocolManager) resolvePinnedAntigravityOAuthNode(
	cfg config.AppConfig,
	excluded map[string]bool,
	isAGStrict bool,
	hasE2E bool,
	hasEncrypted bool,
	hasSelectedCountry bool,
	sel string,
	domainHint string,
	aiService string,
	now time.Time,
) *harvester.ProxyNode {
	if m == nil || !isUnifiedAntigravityOAuthHost(domainHint) {
		return nil
	}
	m.mu.RLock()
	pinKey := m.agOAuthPinKey
	pinUntil := m.agOAuthPinUntil
	m.mu.RUnlock()

	if pinKey == "" || pinUntil.IsZero() || !now.Before(pinUntil) || excluded[pinKey] {
		return nil
	}

	pinned, ok := m.GetNodeByKey(pinKey)
	if !ok || pinned == nil {
		m.ClearAntigravityOAuthPinIfMatch(nil)
		return nil
	}

	m.mu.Lock()
	cand, eligible := m.isEligibleGenericNodeLocked(*pinned, cfg, now)
	m.mu.Unlock()
	if !eligible {
		return nil
	}
	if m.isNodeInCooldown(cand, now) || m.isNodeInHardCooldown(cand, now) {
		return nil
	}
	if isHTTPProxyProtocol(cand.Protocol) || isPlainHTTP(cand) || isAIGeoBlockedNode(cand) {
		return nil
	}
	if !isAntigravityCountryAllowed(cand.CountryCode) || (cand.BrowserVerified && !cand.E2EVerified) {
		return nil
	}
	if isAGStrict && isPublicPlaintextAGRejected(cand) {
		return nil
	}
	if hasE2E && !cand.E2EVerified {
		return nil
	}
	if hasEncrypted && !isEncryptedProxyProtocol(cand.Protocol) {
		return nil
	}
	if hasSelectedCountry && !stringsEqualFoldCountry(cand.CountryCode, sel) {
		return nil
	}
	if checker.IsAICDNFrontedOrWorkerNode(cand) && m.hasAnyNonCDNAntigravityPoolLocked() {
		return nil
	}
	if !isAGCleanCandidate(cand, aiService) {
		return nil
	}
	if isAGStrict && !isVerifiedForAntigravityDial(cand, domainHint, aiService) {
		return nil
	}
	cp := cand
	return &cp
}

// SetAndroidOAuthFallbackPin pins node for antigravityOAuthPinTTL (10m) so Android
// GMS companion hosts, Play fallback, and WebView OAuth share one consistent non-banned exit IP.
func (m *ProtocolManager) SetAndroidOAuthFallbackPin(_ string, node *harvester.ProxyNode) {
	if m == nil || node == nil {
		return
	}
	cc := normalizeCountryTag(node.CountryCode)
	if cc != "" && config.IsCountryBanned(cc) {
		return
	}
	proto := strings.ToLower(strings.TrimSpace(node.Protocol))
	if proto == "masque" || proto == "tgws" {
		return
	}
	key := nodeID(*node)
	if key == "" {
		return
	}
	now := time.Now()
	m.mu.Lock()
	m.agOAuthPinKey = key
	m.agOAuthPinUntil = now.Add(antigravityOAuthPinTTL)
	m.mu.Unlock()
}

// DialPinnedOAuthNodeIfAvailable attempts to dial targetAddr via the currently pinned
// OAuth/Antigravity exit node when present, unexpired, and eligible. If unset or dialing fails,
// clears the stale pin (on non-canceled failure) and returns an error so callers fall back seamlessly.
func (m *ProtocolManager) DialPinnedOAuthNodeIfAvailable(ctx context.Context, targetAddr string) (net.Conn, *harvester.ProxyNode, error) {
	if m == nil {
		return nil, nil, errors.New("manager: nil protocol manager")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	pinKey := m.PinnedAntigravityOAuthNodeKey()
	if pinKey == "" {
		return nil, nil, errors.New("manager: no active OAuth pin")
	}

	pinned, ok := m.lookupEligiblePinNodeByKey(pinKey)
	if !ok || pinned == nil {
		m.ClearAntigravityOAuthPinIfMatch(nil)
		return nil, nil, errors.New("manager: pinned OAuth node unavailable")
	}

	now := time.Now()
	if m.isNodeInCooldown(*pinned, now) || m.isNodeInHardCooldown(*pinned, now) || m.IsNodeSpeedFailed(pinKey) {
		m.ClearAntigravityOAuthPinIfMatch(pinned)
		return nil, nil, errors.New("manager: pinned OAuth node in cooldown")
	}

	attemptCtx, cancel := withAttemptTimeout(ctx, attemptTimeoutForNode(*pinned))
	conn, err := m.DialNode(attemptCtx, *pinned, targetAddr)
	cancel()
	if err == nil {
		if !isDeferredConnectProtocol(pinned.Protocol) {
			m.recordSuccessNode(pinKey, *pinned)
		}
		m.SetAndroidOAuthFallbackPin("", pinned)
		cp := *pinned
		return conn, &cp, nil
	}

	if !IsCallerContextError(ctx, err) {
		m.ClearAntigravityOAuthPinIfMatch(pinned)
		if !IsTargetUnreachableViaProxyError(err) {
			m.recordDialFailure(pinKey, pinned.Host)
		}
	}
	return nil, nil, err
}

func (m *ProtocolManager) lookupEligiblePinNodeByKey(key string) (*harvester.ProxyNode, bool) {
	if node, ok := m.GetNodeByKey(key); ok && node != nil {
		return node, true
	}
	cfg := config.Get()
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.antigravityActive != nil {
		if n, ok := m.isEligibleGenericNodeLocked(*m.antigravityActive, cfg, now); ok && nodeID(n) == key {
			cp := n
			return &cp, true
		}
	}
	for _, sp := range m.antigravitySpares {
		if sp == nil {
			continue
		}
		if n, ok := m.isEligibleGenericNodeLocked(*sp, cfg, now); ok && nodeID(n) == key {
			cp := n
			return &cp, true
		}
	}
	if m.activeNode != nil {
		if n, ok := m.isEligibleGenericNodeLocked(*m.activeNode, cfg, now); ok && nodeID(n) == key {
			cp := n
			return &cp, true
		}
	}
	return nil, false
}

func (m *ProtocolManager) hasAnyNonCDNAntigravityPoolLocked() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.antigravityActive != nil && !checker.IsAICDNFrontedOrWorkerNode(*m.antigravityActive) {
		return true
	}
	for _, sp := range m.antigravitySpares {
		if sp != nil && !checker.IsAICDNFrontedOrWorkerNode(*sp) {
			return true
		}
	}
	return false
}

func stringsEqualFoldCountry(a, b string) bool {
	na := normalizeCountryTag(a)
	nb := normalizeCountryTag(b)
	return na != "" && na == nb
}
