package manager

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/harvester"
)

const updaterNodeExcludeTTL = 5 * time.Minute

var cloudflareProxyCIDRs = func() []*net.IPNet {
	cidrs := []string{
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"104.16.0.0/12",
		"108.162.192.0/18",
		"131.0.72.0/22",
		"141.101.64.0/18",
		"162.158.0.0/15",
		"172.64.0.0/13",
		"173.245.48.0/20",
		"188.114.96.0/20",
		"190.93.240.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
	}
	parsed := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		if _, ipNet, err := net.ParseCIDR(raw); err == nil && ipNet != nil {
			parsed = append(parsed, ipNet)
		}
	}
	return parsed
}()

func isCloudflareProxyNode(n harvester.ProxyNode) bool {
	if checker.IsAICDNFrontedOrWorkerNode(n) {
		return true
	}
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(n.Host), "[]"))
	if ip == nil {
		return false
	}
	for _, netBlock := range cloudflareProxyCIDRs {
		if netBlock.Contains(ip) {
			return true
		}
	}
	return false
}

func isCDNOrCloudflareRelayNode(n harvester.ProxyNode) bool {
	return isCloudflareProxyNode(n)
}

// IsCloudflareProxyNode reports whether node exits or tunnels via Cloudflare CDN / Workers / Pages.
func IsCloudflareProxyNode(n harvester.ProxyNode) bool {
	return isCloudflareProxyNode(n)
}

// IsCloudflareHostedTarget reports whether targetAddr or domainHint points to Cloudflare Workers,
// Pages, ECH, cloudflare.com targets, or a Cloudflare edge IP inside cloudflareProxyCIDRs.
// Intended for routing browser/target traffic (never probe-only helpers) so Cloudflare-hosted
// origins avoid looping through Cloudflare-fronted proxy tunnels.
func IsCloudflareHostedTarget(targetAddr, domainHint string) bool {
	matchesCFHostOrIP := func(raw string) bool {
		h := cleanNormalizedHost(raw)
		if h == "" {
			return false
		}
		if h == "workers.dev" || strings.HasSuffix(h, ".workers.dev") ||
			h == "pages.dev" || strings.HasSuffix(h, ".pages.dev") ||
			h == "cloudflare-ech.com" || strings.HasSuffix(h, ".cloudflare-ech.com") ||
			h == "cloudflare.com" || strings.HasSuffix(h, ".cloudflare.com") {
			return true
		}
		if ip := net.ParseIP(h); ip != nil {
			for _, netBlock := range cloudflareProxyCIDRs {
				if netBlock.Contains(ip) {
					return true
				}
			}
		}
		return false
	}
	return matchesCFHostOrIP(domainHint) || matchesCFHostOrIP(targetAddr)
}

// DialOverseasExcluding dials targetAddr across overseas proxy candidates not in excluded.
// When preferNonCDN is true, non-Cloudflare direct tunnels are attempted before CDN-fronted proxies
// so Cloudflare Workers downloads (e.g. ewwonet.ewwo.workers.dev) avoid Workers-to-Workers loops.
func (m *ProtocolManager) DialOverseasExcluding(
	ctx context.Context,
	targetAddr string,
	excluded map[string]bool,
	preferNonCDN bool,
) (net.Conn, *harvester.ProxyNode, error) {
	if m == nil {
		return nil, nil, errors.New("manager: nil protocol manager")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	extra := len(excluded)
	candidates := m.ListCandidateNodesDiverse(maxDialOverseasRotations+extra+6, excluded)

	now := time.Now()
	if active := m.GetActiveNode(); active != nil {
		activeID := nodeID(*active)
		if !excluded[activeID] &&
			!m.isNodeInHardCooldown(*active, now) &&
			!m.IsNodeSpeedFailed(activeID) &&
			(!preferNonCDN || !isCloudflareProxyNode(*active)) {
			seen := false
			for _, c := range candidates {
				if nodeID(c) == activeID {
					seen = true
					break
				}
			}
			if !seen {
				candidates = append([]harvester.ProxyNode{*active}, candidates...)
			}
		}
	}

	if len(candidates) == 0 {
		return nil, nil, errors.New("manager: no non-excluded overseas proxy nodes available")
	}

	if preferNonCDN {
		sort.SliceStable(candidates, func(i, j int) bool {
			aCDN := isCloudflareProxyNode(candidates[i])
			bCDN := isCloudflareProxyNode(candidates[j])
			if aCDN != bCDN {
				return !aCDN
			}
			cfA, cfB := cfCleanTier(candidates[i]), cfCleanTier(candidates[j])
			if cfA != cfB {
				return cfA < cfB
			}
			return compareNodesByLatency(candidates[i], candidates[j])
		})
	}

	tried := make(map[string]struct{}, maxDialOverseasRotations+2)
	var lastErr error
	maxTries := maxDialOverseasRotations + 2
	if len(candidates) < maxTries {
		maxTries = len(candidates)
	}

	for i := 0; i < maxTries; i++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, nil, lastErr
			}
			return nil, nil, err
		}
		cand := candidates[i]
		id := nodeID(cand)
		if _, dup := tried[id]; dup {
			continue
		}
		tried[id] = struct{}{}

		attemptCtx, cancel := withAttemptTimeout(ctx, m.attemptTimeoutForOverseasDial(cand))
		conn, err := m.DialNode(attemptCtx, cand, targetAddr)
		cancel()
		if err == nil {
			m.recordSuccessNode(id, cand)
			cp := cand
			return conn, &cp, nil
		}
		lastErr = err
	}

	if lastErr == nil {
		lastErr = errors.New("manager: all updater fallback proxy dials failed")
	}
	return nil, nil, lastErr
}

// NewRotatingFallbackDialer returns a paired dialer and failure callback that tracks stalled/failed
// proxy nodes across updater retries so each retry selects a distinct non-CDN overseas exit node.
func (m *ProtocolManager) NewRotatingFallbackDialer(preferNonCDN bool) (
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	onFailure func(err error),
) {
	var (
		mu            sync.Mutex
		excludedUntil = make(map[string]time.Time)
		lastDialedID  string
	)

	dialFn = func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		if m == nil {
			return nil, errors.New("protocol manager unavailable")
		}
		now := time.Now()
		mu.Lock()
		excluded := make(map[string]bool, len(excludedUntil))
		for id, exp := range excludedUntil {
			if now.After(exp) {
				delete(excludedUntil, id)
				continue
			}
			excluded[id] = true
		}
		mu.Unlock()

		conn, node, err := m.DialOverseasExcluding(ctx, addr, excluded, preferNonCDN)
		if err != nil && len(excluded) > 0 && config.Get().MasterEnabled {
			// If every non-excluded candidate failed, clear stale temporary updater exclusions once.
			conn, node, err = m.DialOverseasExcluding(ctx, addr, nil, preferNonCDN)
		}
		if err == nil && node != nil {
			mu.Lock()
			lastDialedID = nodeID(*node)
			mu.Unlock()
		}
		return conn, err
	}

	onFailure = func(err error) {
		mu.Lock()
		failedID := lastDialedID
		lastDialedID = ""
		if failedID != "" {
			excludedUntil[failedID] = time.Now().Add(updaterNodeExcludeTTL)
		}
		mu.Unlock()
		if failedID != "" {
			diag.Log("UPDATER", "rotating away from fallback node %s after failure: %v", failedID, err)
		}
	}

	return dialFn, onFailure
}
