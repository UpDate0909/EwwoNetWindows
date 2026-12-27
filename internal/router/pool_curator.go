package router

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
)

const (
	tcpFailCooldownDuration       = 20 * time.Minute
	e2eFailCooldownDuration       = 15 * time.Minute
	e2eSessionFirstFailCooldown   = 60 * time.Second
	e2eSessionSecondFailCooldown  = 4 * time.Minute
	subscriptionFeedCacheTTL      = 12 * time.Minute
	maxProbeCooldownEntries       = 65536
	maxConsecutiveE2EFailsToEvict = 2
	maxTier3FallbackPingMs        = 3000
	maxNodesPerEgressIP           = 2
	openProxySampleRatioNumerator = 1
	openProxySampleRatioDenom     = 8 // <= 12.5% pre-checked SOCKS5/open feeds when encrypted tunnels are sampled alongside
)

// poolCurator tracks negative probe cooldowns, per-node consecutive E2E failure streaks,
// rotating batch cursors across subscription pools, and a short-lived feed cache so
// repeated warmup waves inspect fresh slices of large subscription lists rather than
// re-testing the exact same top subset every 3-4 minutes.
type poolCurator struct {
	mu              sync.Mutex
	cooldowns       map[string]time.Time
	failStreak      map[string]int
	sessionVerified map[string]struct{}
	cursorOffset    int
	cachedNodes     []harvester.ProxyNode
	cacheSig        string
	cacheExpiresAt  time.Time
}

func newPoolCurator() *poolCurator {
	return &poolCurator{
		cooldowns:       make(map[string]time.Time),
		failStreak:      make(map[string]int),
		sessionVerified: make(map[string]struct{}),
	}
}

func (r *Router) ensureCurator() *poolCurator {
	if r == nil {
		return nil
	}
	r.curatorOnce.Do(func() {
		if r.curator == nil {
			r.curator = newPoolCurator()
		}
	})
	return r.curator
}

func curatorNodeKey(n harvester.ProxyNode) string {
	return strings.ToLower(strings.TrimSpace(manager.NodeKey(n)))
}

func (c *poolCurator) ensureMapsLocked() {
	if c.cooldowns == nil {
		c.cooldowns = make(map[string]time.Time)
	}
	if c.failStreak == nil {
		c.failStreak = make(map[string]int)
	}
	if c.sessionVerified == nil {
		c.sessionVerified = make(map[string]struct{})
	}
}

func (c *poolCurator) pruneExpiredLocked(now time.Time) {
	if len(c.cooldowns) > 0 {
		for k, until := range c.cooldowns {
			if !now.Before(until) {
				delete(c.cooldowns, k)
			}
		}
		if len(c.cooldowns) > maxProbeCooldownEntries {
			// Evict earliest-expiring entries if cache grows above cap.
			type pair struct {
				k     string
				until time.Time
			}
			all := make([]pair, 0, len(c.cooldowns))
			for k, u := range c.cooldowns {
				all = append(all, pair{k: k, until: u})
			}
			sort.Slice(all, func(i, j int) bool {
				return all[i].until.Before(all[j].until)
			})
			drop := len(all) - maxProbeCooldownEntries/2
			for i := 0; i < drop && i < len(all); i++ {
				delete(c.cooldowns, all[i].k)
			}
		}
	}
	if len(c.failStreak) > maxProbeCooldownEntries {
		for k := range c.failStreak {
			if _, onCooldown := c.cooldowns[k]; !onCooldown {
				delete(c.failStreak, k)
			}
		}
		if len(c.failStreak) > maxProbeCooldownEntries {
			drop := len(c.failStreak) - maxProbeCooldownEntries/2
			for k := range c.failStreak {
				if _, isSess := c.sessionVerified[k]; isSess {
					continue
				}
				delete(c.failStreak, k)
				drop--
				if drop <= 0 {
					break
				}
			}
		}
	}
}

// MarkTCPResults places nodes that failed TCP ping into a 20m negative cooldown and
// increments their failStreak so TCP-dead session-verified nodes cannot bypass eviction.
func (c *poolCurator) MarkTCPResults(tested, alive []harvester.ProxyNode, now time.Time) {
	if c == nil || len(tested) == 0 {
		return
	}
	aliveSet := make(map[string]struct{}, len(alive))
	for _, n := range alive {
		aliveSet[curatorNodeKey(n)] = struct{}{}
	}
	until := now.Add(tcpFailCooldownDuration)

	c.mu.Lock()
	c.ensureMapsLocked()
	c.pruneExpiredLocked(now)
	for _, n := range tested {
		k := curatorNodeKey(n)
		if _, ok := aliveSet[k]; !ok {
			c.cooldowns[k] = until
			c.failStreak[k]++
		}
	}
	c.mu.Unlock()
}

// RecordE2EResults resets failure streaks/cooldowns for nodes that passed Stage 1/Wave E2E
// or Browser checks, and increments failStreak + applies 15m E2E cooldown for nodes that were
// actively attempted and failed.
func (c *poolCurator) RecordE2EResults(attempted map[string]struct{}, verified, browserOnly []harvester.ProxyNode, now time.Time) {
	if c == nil || (len(attempted) == 0 && len(verified) == 0 && len(browserOnly) == 0) {
		return
	}
	passed := make(map[string]struct{}, len(verified)+len(browserOnly))
	for _, n := range verified {
		passed[curatorNodeKey(n)] = struct{}{}
	}
	for _, n := range browserOnly {
		passed[curatorNodeKey(n)] = struct{}{}
	}

	c.mu.Lock()
	c.ensureMapsLocked()
	c.pruneExpiredLocked(now)
	for k := range passed {
		delete(c.cooldowns, k)
		c.failStreak[k] = 0
		c.sessionVerified[k] = struct{}{}
	}
	for rawKey := range attempted {
		k := strings.ToLower(strings.TrimSpace(rawKey))
		if k == "" {
			continue
		}
		if _, ok := passed[k]; ok {
			continue
		}
		c.failStreak[k]++
		cd := e2eFailCooldownDuration
		if _, wasSession := c.sessionVerified[k]; wasSession {
			switch c.failStreak[k] {
			case 1:
				cd = e2eSessionFirstFailCooldown
			case 2:
				cd = e2eSessionSecondFailCooldown
			}
		}
		c.cooldowns[k] = now.Add(cd)
	}
	c.mu.Unlock()
}

// ShouldKeepExistingGrace returns true when a previously session-verified node failed at most
// once consecutively and is not banned or tombstoned, preventing transient 5s timeouts from
// erasing working countries between cycles.
func (c *poolCurator) ShouldKeepExistingGrace(n harvester.ProxyNode) bool {
	if c == nil {
		return false
	}
	k := curatorNodeKey(n)
	c.mu.Lock()
	_, wasVerified := c.sessionVerified[k]
	streak := c.failStreak[k]
	c.mu.Unlock()
	return wasVerified && streak < maxConsecutiveE2EFailsToEvict
}

// RecordRuntimeFailure increments failStreak for a node that failed first-roundtrip
// runtime traffic and places repeatedly failing nodes onto tiered cooldown (4m on 2nd fail, 15m on 3rd+).
func (c *poolCurator) RecordRuntimeFailure(n harvester.ProxyNode, now time.Time) {
	if c == nil {
		return
	}
	k := curatorNodeKey(n)
	if k == "" {
		return
	}
	c.mu.Lock()
	c.ensureMapsLocked()
	c.pruneExpiredLocked(now)
	c.failStreak[k]++
	switch {
	case c.failStreak[k] == 2:
		c.cooldowns[k] = now.Add(e2eSessionSecondFailCooldown)
	case c.failStreak[k] >= 3:
		c.cooldowns[k] = now.Add(e2eFailCooldownDuration)
	}
	c.mu.Unlock()
}

// RecordRuntimeSuccess clears runtime failure streaks and cooldowns when a node delivers
// real upstream bytes cleanly.
func (c *poolCurator) RecordRuntimeSuccess(n harvester.ProxyNode) {
	if c == nil {
		return
	}
	k := curatorNodeKey(n)
	if k == "" {
		return
	}
	c.mu.Lock()
	c.ensureMapsLocked()
	c.failStreak[k] = 0
	delete(c.cooldowns, k)
	c.sessionVerified[k] = struct{}{}
	c.mu.Unlock()
}

// PrioritizeHealthyVerified orders verified nodes so uncooled fast nodes (SpeedMbps > 0)
// precede unmeasured (SpeedMbps == 0) and cooled/repeatedly-failing nodes, while preserving
// scarce countries when no healthy replacement exists for that country.
func (c *poolCurator) PrioritizeHealthyVerified(nodes []harvester.ProxyNode, now time.Time) []harvester.ProxyNode {
	if len(nodes) <= 1 {
		return nodes
	}
	var (
		healthyByCC = make(map[string]int)
		cooldownSet = make(map[string]bool)
		streaks     = make(map[string]int)
	)
	if c != nil {
		c.mu.Lock()
		c.ensureMapsLocked()
		c.pruneExpiredLocked(now)
		for _, n := range nodes {
			k := curatorNodeKey(n)
			if until, onCD := c.cooldowns[k]; onCD && now.Before(until) {
				cooldownSet[k] = true
			}
			streaks[k] = c.failStreak[k]
		}
		c.mu.Unlock()
	}

	for _, n := range nodes {
		k := curatorNodeKey(n)
		if !cooldownSet[k] && streaks[k] < maxConsecutiveE2EFailsToEvict {
			cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
			if cc != "" {
				healthyByCC[cc]++
			}
		}
	}

	out := make([]harvester.ProxyNode, 0, len(nodes))
	for _, n := range nodes {
		k := curatorNodeKey(n)
		if streaks[k] >= maxConsecutiveE2EFailsToEvict {
			cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
			if cc != "" && healthyByCC[cc] > 0 {
				continue
			}
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		out = append(out, nodes...)
	}

	hasFast := false
	for _, n := range out {
		if n.SpeedMbps > 0 {
			hasFast = true
			break
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		ki := curatorNodeKey(out[i])
		kj := curatorNodeKey(out[j])
		badI := cooldownSet[ki] || streaks[ki] >= maxConsecutiveE2EFailsToEvict
		badJ := cooldownSet[kj] || streaks[kj] >= maxConsecutiveE2EFailsToEvict
		if badI != badJ {
			return !badI
		}
		if streaks[ki] != streaks[kj] {
			return streaks[ki] < streaks[kj]
		}
		if hasFast {
			fastI := out[i].SpeedMbps >= config.TargetMinSpeedMbps
			fastJ := out[j].SpeedMbps >= config.TargetMinSpeedMbps
			if fastI != fastJ {
				return fastI
			}
			comfortI := manager.IsComfortNode(out[i])
			comfortJ := manager.IsComfortNode(out[j])
			if comfortI != comfortJ {
				return comfortI
			}
			measI := out[i].SpeedMbps > 0
			measJ := out[j].SpeedMbps > 0
			if measI != measJ {
				return measI
			}
		}
		return false
	})
	return out
}

// FilterUncooled excludes nodes currently within negative probe cooldown.
// If fallbackEarliest is true and all nodes are on cooldown, it returns up to maxNodes
// sorted by earliest cooldown expiration so tiny isolated pools never stall completely.
func (c *poolCurator) FilterUncooled(nodes []harvester.ProxyNode, now time.Time, fallbackEarliest bool, fallbackCap int) []harvester.ProxyNode {
	if c == nil || len(nodes) == 0 {
		return nodes
	}
	c.mu.Lock()
	c.ensureMapsLocked()
	c.pruneExpiredLocked(now)
	out := make([]harvester.ProxyNode, 0, len(nodes))
	for _, n := range nodes {
		if until, onCooldown := c.cooldowns[curatorNodeKey(n)]; onCooldown && now.Before(until) {
			continue
		}
		out = append(out, n)
	}
	if len(out) > 0 || !fallbackEarliest {
		c.mu.Unlock()
		return out
	}

	type cooledNode struct {
		node  harvester.ProxyNode
		until time.Time
	}
	cooled := make([]cooledNode, len(nodes))
	for i, n := range nodes {
		cooled[i] = cooledNode{node: n, until: c.cooldowns[curatorNodeKey(n)]}
	}
	c.mu.Unlock()

	sort.SliceStable(cooled, func(i, j int) bool {
		return cooled[i].until.Before(cooled[j].until)
	})
	limit := len(cooled)
	if fallbackCap > 0 && fallbackCap < limit {
		limit = fallbackCap
	}
	fb := make([]harvester.ProxyNode, limit)
	for i := 0; i < limit; i++ {
		fb[i] = cooled[i].node
	}
	return fb
}

// AdvanceCursor returns the current batch cursor offset and advances it for the next pass.
func (c *poolCurator) AdvanceCursor(step int) int {
	if c == nil {
		return 0
	}
	if step <= 0 {
		step = 1
	}
	c.mu.Lock()
	cur := c.cursorOffset
	c.cursorOffset += step
	if c.cursorOffset > 1_000_000_000 {
		c.cursorOffset = 0
	}
	c.mu.Unlock()
	return cur
}

// CachedFeed returns cached fetched nodes when unexpired and matching the exact source URL set.
func (c *poolCurator) CachedFeed(urls []string, now time.Time) ([]harvester.ProxyNode, bool) {
	if c == nil || len(urls) == 0 {
		return nil, false
	}
	sig := computeSourcesSignature(urls)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cachedNodes) == 0 || c.cacheSig != sig || !now.Before(c.cacheExpiresAt) {
		return nil, false
	}
	out := make([]harvester.ProxyNode, len(c.cachedNodes))
	copy(out, c.cachedNodes)
	return out, true
}

// StoreFeed saves parsed dialable nodes for short-term multi-cycle uncooled slicing.
func (c *poolCurator) StoreFeed(urls []string, nodes []harvester.ProxyNode, now time.Time) {
	if c == nil || len(urls) == 0 || len(nodes) == 0 {
		return
	}
	sig := computeSourcesSignature(urls)
	copied := make([]harvester.ProxyNode, len(nodes))
	copy(copied, nodes)
	c.mu.Lock()
	c.cachedNodes = copied
	c.cacheSig = sig
	c.cacheExpiresAt = now.Add(subscriptionFeedCacheTTL)
	c.mu.Unlock()
}

func computeSourcesSignature(urls []string) string {
	sorted := make([]string, len(urls))
	copy(sorted, urls)
	sort.Strings(sorted)
	h := sha256.New()
	for _, u := range sorted {
		_, _ = h.Write([]byte(u))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// isOpenProxyProto reports whether proto is an unencrypted open proxy dump format
// (socks5/socks4/http/https) rather than an encrypted VPN tunnel protocol.
func isOpenProxyProto(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "socks5", "socks", "socks4", "http", "https":
		return true
	default:
		return false
	}
}

// isBulkOpenProxySourceURL detects public raw SOCKS/HTTP proxy list URLs so tunnel
// subscription feeds get priority ahead of 10k-line open-proxy dumps.
func isBulkOpenProxySourceURL(rawURL string) bool {
	return harvester.IsBulkOpenProxyURL(rawURL)
}

// sourceQualityScore scores WorkingSource entries so curated multi-country encrypted tunnel
// feeds rank ahead of huge raw open-proxy dumps during sampling and selection.
func sourceQualityScore(ws harvester.WorkingSource) int {
	score := 0
	if ws.FailCount == 0 {
		score += 5000
	} else {
		score -= ws.FailCount * 200
	}
	if !isBulkOpenProxySourceURL(ws.URL) {
		score += 2000
	}
	countryBonus := len(ws.Countries) * 40
	if countryBonus > 1600 {
		countryBonus = 1600
	}
	score += countryBonus

	nodeBonus := ws.NodeCount
	if nodeBonus > 400 {
		nodeBonus = 400
	}
	score += nodeBonus

	e2eBonus := ws.E2ECount * 60
	if e2eBonus > 1800 {
		e2eBonus = 1800
	}
	score += e2eBonus

	fastBonus := ws.FastNodeCount * 40
	if fastBonus > 800 {
		fastBonus = 800
	}
	score += fastBonus

	if ws.MaxSpeedMbps >= 15.0 {
		score += 600
	} else if ws.MaxSpeedMbps >= 5.0 {
		score += 250
	}
	if ws.AvgPingMs > 1200 {
		score -= 1200
	}

	successBonus := ws.SuccessCount * 2
	if successBonus > 200 {
		successBonus = 200
	}
	score += successBonus
	return score
}

// rotateSliceWindow shifts slice start by offset%len(items) without mutating the backing slice.
func rotateSliceWindow[T any](items []T, offset int) []T {
	n := len(items)
	if n <= 1 || offset <= 0 {
		return items
	}
	shift := offset % n
	if shift == 0 {
		return items
	}
	out := make([]T, n)
	copy(out, items[shift:])
	copy(out[n-shift:], items[:shift])
	return out
}

// diversifyByEgressIP places primary entries first while capping repeated identical exit IPs
// (e.g., clustered AWS endpoints sharing one NAT IP) to maxPerIP ahead of unique servers,
// preserving nodes with empty EgressIP cleanly.
func diversifyByEgressIP(nodes []harvester.ProxyNode, maxPerIP int) []harvester.ProxyNode {
	if len(nodes) <= 1 || maxPerIP <= 0 {
		return nodes
	}
	counts := make(map[string]int, len(nodes))
	primary := make([]harvester.ProxyNode, 0, len(nodes))
	overflow := make([]harvester.ProxyNode, 0)
	for _, n := range nodes {
		ip := strings.TrimSpace(n.EgressIP)
		if ip == "" {
			primary = append(primary, n)
			continue
		}
		if counts[ip] < maxPerIP {
			counts[ip]++
			primary = append(primary, n)
		} else {
			overflow = append(overflow, n)
		}
	}
	if len(overflow) == 0 {
		return primary
	}
	return append(primary, overflow...)
}

// filterPrioritizedUntested orders candidate nodes so encrypted tunnels from
// missing or underrepresented countries sit first, then rotates within each bucket by cursor
// so subsequent cycles scan fresh portions of large subscription pools.
func filterPrioritizedUntested(nodes []harvester.ProxyNode, verified []harvester.ProxyNode, cursor int) []harvester.ProxyNode {
	if len(nodes) <= 1 {
		return nodes
	}
	verifiedCnt := make(map[string]int)
	for _, n := range verified {
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if len(cc) == 2 && !config.IsCountryBanned(cc) {
			verifiedCnt[cc]++
		}
	}

	var missingTunnels, underrepTunnels, extraTunnels, openProxies []harvester.ProxyNode
	for _, n := range nodes {
		if isOpenProxyProto(n.Protocol) {
			openProxies = append(openProxies, n)
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		cnt := verifiedCnt[cc]
		switch {
		case cc != "" && cnt == 0:
			missingTunnels = append(missingTunnels, n)
		case cc == "" || cnt < 4:
			underrepTunnels = append(underrepTunnels, n)
		default:
			extraTunnels = append(extraTunnels, n)
		}
	}

	missingTunnels = rotateSliceWindow(missingTunnels, cursor)
	underrepTunnels = rotateSliceWindow(underrepTunnels, cursor)
	extraTunnels = rotateSliceWindow(extraTunnels, cursor)
	openProxies = rotateSliceWindow(openProxies, cursor)

	out := make([]harvester.ProxyNode, 0, len(nodes))
	out = append(out, missingTunnels...)
	out = append(out, underrepTunnels...)
	out = append(out, extraTunnels...)
	out = append(out, openProxies...)
	return out
}
