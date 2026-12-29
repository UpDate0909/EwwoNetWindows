package router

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
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
)

func antigravityProbeCandidateLess(a, b harvester.ProxyNode, rankA, rankB, prioCount int) bool {
	cdnA, cdnB := checker.IsAICDNFrontedOrWorkerNode(a), checker.IsAICDNFrontedOrWorkerNode(b)
	if cdnA != cdnB {
		return !cdnA
	}
	cfDirtyA := a.CFClean != nil && !*a.CFClean
	cfDirtyB := b.CFClean != nil && !*b.CFClean
	if cfDirtyA != cfDirtyB {
		return !cfDirtyA
	}
	if a.E2EVerified != b.E2EVerified {
		return a.E2EVerified
	}
	fast500A := a.PingMs > 0 && a.PingMs <= config.Tier0MaxPingMs
	fast500B := b.PingMs > 0 && b.PingMs <= config.Tier0MaxPingMs
	if fast500A != fast500B {
		return fast500A
	}
	isPrioA := rankA >= 0 && rankA < prioCount
	isPrioB := rankB >= 0 && rankB < prioCount
	if isPrioA != isPrioB {
		return isPrioA
	}
	la := routerLatencyTier(a.PingMs, a.Protocol)
	lb := routerLatencyTier(b.PingMs, b.Protocol)
	if la != lb {
		return la < lb
	}
	plainA := isStrictAIRouterPublicPlaintext(a)
	plainB := isStrictAIRouterPublicPlaintext(b)
	if plainA != plainB {
		return !plainA
	}
	egressA := strings.TrimSpace(a.EgressIP) != ""
	egressB := strings.TrimSpace(b.EgressIP) != ""
	if egressA != egressB {
		return egressA
	}
	cfCleanA := a.CFClean != nil && *a.CFClean
	cfCleanB := b.CFClean != nil && *b.CFClean
	if cfCleanA != cfCleanB {
		return cfCleanA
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
	if rankA != rankB {
		return rankA < rankB
	}
	return a.ID < b.ID
}

func (r *Router) probeTopAntigravityAI(ctx context.Context, candidates []harvester.ProxyNode, maxNodes int, timeout time.Duration) int {
	cnt, _ := r.probeTopAntigravityAIWithDefaultTracked(ctx, candidates, maxNodes, timeout)
	return cnt
}

func (r *Router) probeTopAntigravityAIWithDefaultTracked(ctx context.Context, candidates []harvester.ProxyNode, maxNodes int, timeout time.Duration) (int, map[string]bool) {
	return r.probeTopAntigravityAIWithFnTracked(ctx, candidates, maxNodes, timeout, func(pCtx context.Context, node harvester.ProxyNode, dialFn checker.E2EDialFunc, pTimeout time.Duration) error {
		if err := checker.ProbeNodeAIEndpoint(pCtx, node, dialFn, pTimeout); err != nil {
			return err
		}
		geoTimeout := pTimeout
		if geoTimeout < 8*time.Second {
			geoTimeout = 8 * time.Second
		}
		if gErr := checker.ProbeNodeGoogleGeoCountry(pCtx, node, dialFn, geoTimeout); gErr != nil {
			if errors.Is(gErr, checker.ErrGoogleGeoBanned) {
				if r != nil && r.pm != nil {
					id := manager.NodeKey(node)
					r.pm.SetNodeAIGeoBlocked(id, true)
					r.pm.SetNodeGoogleClean(id, false)
				}
				return gErr
			}
			if errors.Is(gErr, checker.ErrGoogleSearchBlocked) && r != nil && r.pm != nil {
				r.pm.SetNodeGoogleClean(manager.NodeKey(node), false)
			}
		}
		return nil
	})
}

func (r *Router) probeTopAntigravityAIWithFn(
	ctx context.Context,
	candidates []harvester.ProxyNode,
	maxNodes int,
	timeout time.Duration,
	probeFn func(context.Context, harvester.ProxyNode, checker.E2EDialFunc, time.Duration) error,
) int {
	cnt, _ := r.probeTopAntigravityAIWithFnTracked(ctx, candidates, maxNodes, timeout, probeFn)
	return cnt
}

func (r *Router) probeTopAntigravityAIWithFnTracked(
	ctx context.Context,
	candidates []harvester.ProxyNode,
	maxNodes int,
	timeout time.Duration,
	probeFn func(context.Context, harvester.ProxyNode, checker.E2EDialFunc, time.Duration) error,
) (int, map[string]bool) {
	if r == nil || r.pm == nil || len(candidates) == 0 || probeFn == nil {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if maxNodes <= 0 {
		maxNodes = 16
	}
	if timeout <= 0 {
		timeout = aiInitialReadTimeout
	}

	cfg := config.Get()
	prioCount := len(effectivePriorityCountries(cfg))

	type aiJob struct {
		origIdx int
		node    harvester.ProxyNode
		rank    int
	}
	var jobs []aiJob
	for i := range candidates {
		n := candidates[i]
		if n.AIVerified {
			continue
		}
		if !n.IsAlive || strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if n.BrowserVerified && !n.E2EVerified {
			continue
		}
		if (n.AIGeoBlocked != nil && *n.AIGeoBlocked) || checker.IsAIGeoBlockedASN(n.EgressASN) {
			continue
		}
		if cfg.IsCountryBanned(n.CountryCode) || cfg.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		if !isAntigravityCountryAllowed(n.CountryCode) {
			continue
		}
		if strings.EqualFold(n.Protocol, "http") && !strings.EqualFold(n.Security, "tls") && !strings.EqualFold(n.SourceURL, "custom") {
			continue
		}
		rank := cfg.GetCountryPriorityRank(n.CountryCode)
		jobs = append(jobs, aiJob{
			origIdx: i,
			node:    n,
			rank:    rank,
		})
	}

	var probedResults map[string]bool
	if len(jobs) > 0 && ctx.Err() == nil {
		sort.SliceStable(jobs, func(i, j int) bool {
			return antigravityProbeCandidateLess(jobs[i].node, jobs[j].node, jobs[i].rank, jobs[j].rank, prioCount)
		})
		if len(jobs) > maxNodes {
			jobs = jobs[:maxNodes]
		}

		var (
			resMu   sync.Mutex
			results = make([]bool, len(jobs))
			probed  = make([]bool, len(jobs))
			wg      sync.WaitGroup
		)
		concurrency := 8
		if concurrency > len(jobs) {
			concurrency = len(jobs)
		}
		sem := make(chan struct{}, concurrency)
		dialFn := func(dCtx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
			return r.pm.DialNode(dCtx, node, targetAddr)
		}
		for idx, job := range jobs {
			wg.Add(1)
			go func(jIdx int, n harvester.ProxyNode) {
				defer wg.Done()
				defer recoverAndLogRouter("probeTopAntigravityAI")
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				if ctx.Err() != nil {
					return
				}
				err := probeFn(ctx, n, dialFn, timeout)
				if err != nil && ctx.Err() != nil {
					return
				}
				resMu.Lock()
				probed[jIdx] = true
				results[jIdx] = (err == nil)
				resMu.Unlock()
			}(idx, job.node)
		}
		waitRouterWGWithContext(ctx, &wg, 2*time.Second)

		resMu.Lock()
		probedSnap := append([]bool(nil), probed...)
		resultsSnap := append([]bool(nil), results...)
		resMu.Unlock()

		probedResults = make(map[string]bool, len(jobs))
		for jIdx, job := range jobs {
			if !probedSnap[jIdx] {
				continue
			}
			ok := resultsSnap[jIdx]
			probedResults[manager.NodeKey(job.node)] = ok
			candidates[job.origIdx].AIVerified = ok
			r.pm.SetNodeAIVerified(manager.NodeKey(job.node), ok)
		}
	}

	aiCount := 0
	for i := range candidates {
		if candidates[i].AIVerified {
			aiCount++
		}
	}
	return aiCount, probedResults
}

const agReplenishCooldownSeconds = 180

// TriggerReplenishAsync requests a debounced background pool maintenance pass when the
// 1+10 Antigravity pool loses spares. Safe to invoke concurrently.
// Enforces a 180s (3 minute) cooldown, checks existing E2EVerified nodes via MaintainAntigravityPool
// first, and never re-triggers WarmupNodes within 3 minutes of lastFullWarmupAt.
func (r *Router) TriggerReplenishAsync() {
	if r == nil {
		return
	}
	nowUnix := time.Now().Unix()
	if last := r.agLastReplenishUnix.Load(); last > 0 && nowUnix-last < agReplenishCooldownSeconds {
		return
	}
	if r.IsScanning() {
		return
	}
	if !r.agReplenishInFlight.CompareAndSwap(false, true) {
		return
	}
	r.mu.RLock()
	runCtx := r.ctx
	if runCtx == nil || runCtx.Err() != nil {
		r.mu.RUnlock()
		r.agReplenishInFlight.Store(false)
		return
	}
	r.agLastReplenishUnix.Store(nowUnix)
	r.wg.Add(1)
	r.mu.RUnlock()
	go func() {
		defer r.wg.Done()
		defer r.agReplenishInFlight.Store(false)
		defer recoverAndLogRouter("TriggerReplenishAsync")

		if r.pm != nil {
			existingVerified := filterE2EVerifiedNodes(r.pm.GetNodes())
			if len(existingVerified) > 0 && !r.agMaintainInFlight.Load() {
				agCtx, agCancel := context.WithTimeout(runCtx, 20*time.Second)
				r.pm.MaintainAntigravityPool(agCtx, existingVerified, nil)
				agCancel()
				if agActive, agSpares, _, _ := r.pm.AntigravityPoolStats(); agActive && agSpares >= manager.AntigravityPoolMaxSpares {
					return
				}
			}
		}

		r.warmupMu.RLock()
		lastFull := r.lastFullWarmupAt
		r.warmupMu.RUnlock()
		if !lastFull.IsZero() && time.Since(lastFull) < 3*time.Minute {
			return
		}

		mCtx, cancel := context.WithTimeout(runCtx, 90*time.Second)
		defer cancel()
		r.MaintainPoolOrWarmup(mCtx)
	}()
}

func areAllLoopbackNodes(nodes []harvester.ProxyNode) bool {
	for _, n := range nodes {
		if !isLoopbackHost(n.Host) {
			return false
		}
	}
	return true
}

func (r *Router) scheduleAntigravityPoolMaintenance(candidates []harvester.ProxyNode) {
	if r == nil || r.pm == nil || len(candidates) == 0 {
		return
	}
	verifiedOnly := filterE2EVerifiedNodes(candidates)
	if len(verifiedOnly) == 0 {
		return
	}
	if !r.agMaintainInFlight.CompareAndSwap(false, true) {
		return
	}
	r.mu.RLock()
	runCtx := r.ctx
	if runCtx == nil || runCtx.Err() != nil {
		r.mu.RUnlock()
		r.agMaintainInFlight.Store(false)
		return
	}
	snapshot := append([]harvester.ProxyNode(nil), verifiedOnly...)
	r.wg.Add(1)
	r.mu.RUnlock()
	go func() {
		defer r.wg.Done()
		defer r.agMaintainInFlight.Store(false)
		defer recoverAndLogRouter("scheduleAntigravityPoolMaintenance")
		mCtx, cancel := context.WithTimeout(runCtx, 25*time.Second)
		defer cancel()
		r.pm.MaintainAntigravityPool(mCtx, snapshot, r.TriggerReplenishAsync)
	}()
}

func isStrictAIPlaintextRejectedProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "", "http", "https":
		return true
	default:
		return false
	}
}

func isStrictAIRouterPublicPlaintext(n harvester.ProxyNode) bool {
	if isStrictAIPlaintextRejectedProtocol(n.Protocol) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(n.Protocol)) {
	case "socks", "socks4", "socks4a", "socks5", "socks5h":
		if strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom") {
			return false
		}
		h := strings.Trim(strings.TrimSpace(n.Host), "[]")
		if strings.EqualFold(h, "localhost") {
			return false
		}
		ip := net.ParseIP(h)
		return ip == nil || !ip.IsLoopback()
	default:
		return false
	}
}

func isEncryptedProxyProtocolName(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "vless", "vmess", "trojan", "shadowsocks", "ss", "hysteria", "hysteria2", "hy2", "tuic", "anytls", "wireguard", "wg", "amneziawg", "awg", "ssh", "naive", "juicity", "mieru":
		return true
	default:
		return false
	}
}

func isStrictAIHedgeCandidate(c harvester.ProxyNode) bool {
	if !isAntigravityCountryAllowed(c.CountryCode) || !c.E2EVerified {
		return false
	}
	if config.IsCountryBanned(c.CountryCode) || config.IsCountryBanned(c.EntryCountry) ||
		checker.IsNodeWithEntryBanned(c.CountryCode, c.EntryCountry, c.Host, c.Remark) {
		return false
	}
	if (c.GoogleClean != nil && !*c.GoogleClean) || (c.CFClean != nil && !*c.CFClean) {
		return false
	}
	if (c.AIGeoBlocked != nil && *c.AIGeoBlocked) || checker.IsAIGeoBlockedASN(c.EgressASN) {
		return false
	}
	if isStrictAIPlaintextRejectedProtocol(c.Protocol) {
		return false
	}
	return true
}

const (
	coldStartAntigravityBudget       = 12 * time.Second
	coldStartAntigravityProbeTimeout = 4 * time.Second
	coldStartAntigravityMaxNodes     = 24
	coldStartAntigravityCooldown     = 30 * time.Second
	coldStartReprobeMinAge           = 10 * time.Second
)

func (r *Router) collectColdStartAntigravityCandidates(now time.Time) ([]harvester.ProxyNode, bool) {
	if r == nil || r.pm == nil {
		return nil, false
	}
	cfg := config.Get()
	raw := r.pm.GetNodes()
	var fresh []harvester.ProxyNode
	var cooled []harvester.ProxyNode
	for _, n := range raw {
		if !n.IsAlive || !n.E2EVerified || n.AIVerified {
			continue
		}
		if strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if strings.EqualFold(n.Protocol, "http") || strings.EqualFold(n.Protocol, "https") {
			continue
		}
		if (n.AIGeoBlocked != nil && *n.AIGeoBlocked) || checker.IsAIGeoBlockedASN(n.EgressASN) {
			continue
		}
		if !isAntigravityCountryAllowed(n.CountryCode) {
			continue
		}
		if cfg.IsCountryBanned(n.CountryCode) || cfg.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		id := manager.NodeKey(n)
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(id) {
			continue
		}
		if r.agColdStartCooldown != nil {
			if until, ok := r.agColdStartCooldown[id]; ok && now.Before(until) {
				attemptAt := until.Add(-coldStartAntigravityCooldown)
				if !now.Before(attemptAt.Add(coldStartReprobeMinAge)) {
					cooled = append(cooled, n)
				}
				continue
			}
		}
		fresh = append(fresh, n)
	}

	cands := fresh
	if len(cands) == 0 {
		cands = cooled
	}
	if len(cands) == 0 {
		return nil, false
	}

	allLoopback := true
	for _, n := range cands {
		if !isLoopbackHost(n.Host) {
			allLoopback = false
			break
		}
	}

	prioCount := len(effectivePriorityCountries(cfg))
	sort.SliceStable(cands, func(i, j int) bool {
		return antigravityProbeCandidateLess(cands[i], cands[j], cfg.GetCountryPriorityRank(cands[i].CountryCode), cfg.GetCountryPriorityRank(cands[j].CountryCode), prioCount)
	})
	if len(cands) > coldStartAntigravityMaxNodes {
		cands = cands[:coldStartAntigravityMaxNodes]
	}
	return cands, allLoopback
}

func (r *Router) ensureAntigravityReadyOnColdStart(ctx context.Context) {
	if r == nil || r.pm == nil {
		return
	}
	if ctx != nil && ctx.Err() != nil {
		return
	}
	if r.pm.HasReadyAntigravityNodes() {
		return
	}

	r.agColdStartMu.Lock()
	if r.pm.HasReadyAntigravityNodes() {
		r.agColdStartMu.Unlock()
		return
	}
	if ch := r.agColdStartDoneCh; ch != nil {
		r.agColdStartMu.Unlock()
		waitTimer := time.NewTimer(coldStartAntigravityBudget)
		defer waitTimer.Stop()
		if ctx != nil {
			select {
			case <-ch:
			case <-ctx.Done():
			case <-waitTimer.C:
			}
		} else {
			select {
			case <-ch:
			case <-waitTimer.C:
			}
		}
		return
	}

	now := time.Now()
	cands, allLoopback := r.collectColdStartAntigravityCandidates(now)
	probeFn := r.agColdStartProbeFn
	if len(cands) == 0 || (allLoopback && probeFn == nil) {
		r.agColdStartMu.Unlock()
		return
	}
	if r.agColdStartCooldown == nil {
		r.agColdStartCooldown = make(map[string]time.Time)
	}
	for k, until := range r.agColdStartCooldown {
		if !now.Before(until) {
			delete(r.agColdStartCooldown, k)
		}
	}
	if probeFn != nil {
		until := now.Add(coldStartAntigravityCooldown)
		for _, c := range cands {
			r.agColdStartCooldown[manager.NodeKey(c)] = until
		}
	}
	doneCh := make(chan struct{})
	r.agColdStartDoneCh = doneCh
	r.agColdStartMu.Unlock()

	defer func() {
		r.agColdStartMu.Lock()
		if r.agColdStartDoneCh == doneCh {
			r.agColdStartDoneCh = nil
		}
		r.agColdStartMu.Unlock()
		close(doneCh)
	}()

	r.mu.RLock()
	runCtx := r.ctx
	r.mu.RUnlock()
	baseCtx := ctx
	if runCtx != nil {
		baseCtx = runCtx
	} else if baseCtx == nil {
		baseCtx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(baseCtx, coldStartAntigravityBudget)
	defer cancel()

	var aiCnt int
	if probeFn != nil {
		aiCnt = probeFn(probeCtx, cands, coldStartAntigravityMaxNodes, coldStartAntigravityProbeTimeout)
	} else {
		var probedResults map[string]bool
		aiCnt, probedResults = r.probeTopAntigravityAIWithDefaultTracked(probeCtx, cands, coldStartAntigravityMaxNodes, coldStartAntigravityProbeTimeout)
		r.recordColdStartFailedCooldowns(probedResults)

		// If the first wave failed quickly and untested candidates remain within budget, probe one follow-up wave.
		if aiCnt == 0 && probeCtx.Err() == nil && !r.pm.HasReadyAntigravityNodes() {
			if dl, hasDL := probeCtx.Deadline(); !hasDL || time.Until(dl) >= 2*time.Second {
				r.agColdStartMu.Lock()
				moreCands, moreLoopback := r.collectColdStartAntigravityCandidates(time.Now())
				r.agColdStartMu.Unlock()
				if len(moreCands) > 0 && !moreLoopback {
					moreCnt, moreProbed := r.probeTopAntigravityAIWithDefaultTracked(probeCtx, moreCands, coldStartAntigravityMaxNodes, coldStartAntigravityProbeTimeout)
					aiCnt += moreCnt
					r.recordColdStartFailedCooldowns(moreProbed)
				}
			}
		}
	}
	if aiCnt > 0 && probeCtx.Err() == nil {
		var verifiedCands []harvester.ProxyNode
		for _, n := range r.pm.GetNodes() {
			if n.IsAlive && n.E2EVerified && n.AIVerified {
				verifiedCands = append(verifiedCands, n)
			}
		}
		if len(verifiedCands) > 0 {
			r.pm.MaintainAntigravityPool(probeCtx, verifiedCands, r.TriggerReplenishAsync)
		}
	}
}

func (r *Router) recordColdStartFailedCooldowns(probedResults map[string]bool) {
	if len(probedResults) == 0 {
		return
	}
	now := time.Now()
	until := now.Add(coldStartAntigravityCooldown)
	r.agColdStartMu.Lock()
	if r.agColdStartCooldown == nil {
		r.agColdStartCooldown = make(map[string]time.Time)
	}
	for id, ok := range probedResults {
		if !ok {
			r.agColdStartCooldown[id] = until
		} else {
			delete(r.agColdStartCooldown, id)
		}
	}
	r.agColdStartMu.Unlock()
}
