package router

import (
	"context"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/perf"
	"ewwonet/internal/protocols/manager"
	"net"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

func isRecentAndroidWorkingPoolForOS(goos string, lastFull time.Time, verifiedCount int, now time.Time) bool {
	if goos != "android" || lastFull.IsZero() || verifiedCount < 2 {
		return false
	}
	return now.Sub(lastFull) < 6*time.Minute
}

// MaintainPoolOrWarmup skips heavy subscription downloads and full E2E waves when all
// node, UDP, AI-clean, and country-diversity quotas are already healthy within 12 minutes,
// performing only lightweight capability maintenance; otherwise runs a full WarmupNodes pass.
func (r *Router) MaintainPoolOrWarmup(ctx context.Context) {
	r.maintainPoolOrWarmupForOS(ctx, runtime.GOOS)
}

func (r *Router) maintainPoolOrWarmupForOS(ctx context.Context, goos string) {
	if r == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if !r.scanningAtom.CompareAndSwap(false, true) {
		return
	}
	defer r.scanningAtom.Store(false)

	r.scanMu.Lock()
	defer r.scanMu.Unlock()
	defer recoverAndLogRouter("MaintainPoolOrWarmup")

	r.warmupMu.RLock()
	lastFull := r.lastFullWarmupAt
	r.warmupMu.RUnlock()
	now := time.Now()
	freshWarmup := !lastFull.IsZero() && now.Sub(lastFull) < 12*time.Minute

	var (
		verified          []harvester.ProxyNode
		verifiedCount     int
		distinctCountries int
		fast300Count      int
		udpVerified       int
		cfClean           int
		aiClean           int
	)
	if r.pm != nil {
		if demoted := r.reverifyStaleVerifiedNodesForOS(ctx, goos); demoted > 0 {
			diag.Log("ROUTER", "MaintainPoolOrWarmup: demoted %d dead/stale verified proxies after live probe", demoted)
		}
		if hpm, ok := any(r.pm).(healthyPoolStatsProvider); ok {
			verifiedCount, distinctCountries, fast300Count, _ = hpm.HealthyPoolSummary(config.TargetMinSpeedMbps)
			verified = filterE2EVerifiedNodes(r.pm.GetNodes())
		} else {
			verified = filterE2EVerifiedNodes(r.pm.GetNodes())
			verifiedCount = len(verified)
			distinctCountries, _ = summarizeCountryCoverage(verified)
			fast300Count = countFastLatencyNodes(verified, config.TargetMaxPingMs)
		}
		udpVerified, cfClean, aiClean = r.pm.CapabilitySummary()
	}

	udpTarget := config.TargetUDPNodes
	if udpTarget <= 0 {
		udpTarget = 8
	}
	aiTarget := config.TargetAICleanNodes
	if aiTarget <= 0 {
		aiTarget = 15
	}
	fastLatTarget := effectiveFastLatencyTarget()
	recentWorkingPool := (!lastFull.IsZero() && now.Sub(lastFull) < 8*time.Minute && verifiedCount >= 6) ||
		isRecentAndroidWorkingPoolForOS(goos, lastFull, verifiedCount, now)

	if (freshWarmup &&
		verifiedCount >= 24 &&
		fast300Count >= fastLatTarget &&
		udpVerified >= udpTarget &&
		aiClean >= aiTarget &&
		distinctCountries >= targetVerifiedCountries) || recentWorkingPool {
		poolChanged := false
		tuner := perf.Global()
		capConc := tuner.CapProbeConcurrency()
		if cfClean < aiTarget && ctx.Err() == nil && r.pm != nil {
			unprobedCFBefore := 0
			for _, n := range verified {
				if n.CFClean == nil {
					unprobedCFBefore++
				}
			}
			if unprobedCFBefore > 0 {
				cfCtx, cfCancel := context.WithTimeout(ctx, 20*time.Second)
				_ = r.pm.ProbePoolCloudflareClean(cfCtx, verified, 12, capConc)
				cfCancel()
				unprobedCFAfter := 0
				for _, n := range verified {
					if n.CFClean == nil {
						unprobedCFAfter++
					}
				}
				if unprobedCFAfter != unprobedCFBefore {
					poolChanged = true
				}
			}
		}
		if ctx.Err() == nil && r.pm != nil {
			googleCleanHave := 0
			unprobedGoogleBefore := 0
			for _, n := range verified {
				if n.GoogleClean != nil {
					if *n.GoogleClean {
						googleCleanHave++
					}
				} else {
					unprobedGoogleBefore++
				}
			}
			if googleCleanHave < aiTarget && unprobedGoogleBefore > 0 {
				gCtx, gCancel := context.WithTimeout(ctx, 18*time.Second)
				_ = r.pm.ProbePoolGoogleClean(gCtx, verified, 12, capConc)
				gCancel()
				unprobedGoogleAfter := 0
				for _, n := range verified {
					if n.GoogleClean == nil {
						unprobedGoogleAfter++
					}
				}
				if unprobedGoogleAfter != unprobedGoogleBefore {
					poolChanged = true
				}
			}
		}
		if ctx.Err() == nil && r.pm != nil {
			claudeCleanHave, unprobedClaudeBefore := 0, 0
			openaiCleanHave, unprobedOpenAIBefore := 0, 0
			geminiCleanHave, unprobedGeminiBefore := 0, 0
			for _, n := range verified {
				if n.ClaudeClean != nil {
					if *n.ClaudeClean {
						claudeCleanHave++
					}
				} else {
					unprobedClaudeBefore++
				}
				if n.OpenAIClean != nil {
					if *n.OpenAIClean {
						openaiCleanHave++
					}
				} else {
					unprobedOpenAIBefore++
				}
				if n.GeminiClean != nil {
					if *n.GeminiClean {
						geminiCleanHave++
					}
				} else {
					unprobedGeminiBefore++
				}
			}
			if claudeCleanHave < aiTarget && unprobedClaudeBefore > 0 {
				cCtx, cCancel := context.WithTimeout(ctx, 16*time.Second)
				_ = r.pm.ProbePoolClaudeClean(cCtx, verified, 10, capConc)
				cCancel()
				for _, n := range verified {
					if n.ClaudeClean != nil {
						poolChanged = true
						break
					}
				}
			}
			if openaiCleanHave < aiTarget && unprobedOpenAIBefore > 0 && ctx.Err() == nil {
				oCtx, oCancel := context.WithTimeout(ctx, 16*time.Second)
				_ = r.pm.ProbePoolOpenAIClean(oCtx, verified, 10, capConc)
				oCancel()
				for _, n := range verified {
					if n.OpenAIClean != nil {
						poolChanged = true
						break
					}
				}
			}
			if geminiCleanHave < aiTarget && unprobedGeminiBefore > 0 && ctx.Err() == nil {
				gmCtx, gmCancel := context.WithTimeout(ctx, 16*time.Second)
				_ = r.pm.ProbePoolGeminiClean(gmCtx, verified, 10, capConc)
				gmCancel()
				unprobedGeminiAfter := 0
				for _, n := range verified {
					if n.GeminiClean == nil {
						unprobedGeminiAfter++
					}
				}
				if unprobedGeminiAfter != unprobedGeminiBefore {
					poolChanged = true
				}
			}
		}
		if r.pm != nil && ctx.Err() == nil && !tuner.ShouldDeferHeavyProbes() {
			tier0Cnt := 0
			if bsp, ok := any(r.pm).(bidirectionalSpeedSummaryProvider); ok {
				tier0Cnt, _, _ = bsp.BidirectionalSpeedSummary()
			} else {
				for _, n := range verified {
					if isRouterBidirectionalTier0Node(n) {
						tier0Cnt++
					}
				}
			}
			speedTarget := config.TargetFastSpeedNodes
			if speedTarget <= 0 {
				speedTarget = 5
			}
			if tier0Cnt < speedTarget {
				unmeasuredSpeedBefore := 0
				for _, n := range verified {
					if needsBidirectionalSpeedProbe(n) {
						unmeasuredSpeedBefore++
					}
				}
				if unmeasuredSpeedBefore > 0 {
					spCtx, spCancel := context.WithTimeout(ctx, 15*time.Second)
					_ = r.pm.ProbePoolSpeed(spCtx, verified, 6, tuner.SpeedProbeConcurrency())
					spCancel()
					unmeasuredSpeedAfter := 0
					tier0After := 0
					for _, n := range verified {
						if needsBidirectionalSpeedProbe(n) {
							unmeasuredSpeedAfter++
						}
						if isRouterBidirectionalTier0Node(n) {
							tier0After++
						}
					}
					if unmeasuredSpeedAfter != unmeasuredSpeedBefore || tier0After != tier0Cnt {
						poolChanged = true
					}
					if tier0After > 0 {
						active := r.pm.GetActiveNode()
						// Keep a healthy Tier-0 or fast <=350ms Comfort active node sticky instead of
						// hopping countries whenever background probes discover additional Tier-0 nodes.
						needPromote := active == nil || !active.IsAlive ||
							(!isRouterBidirectionalTier0Node(*active) && (!manager.IsComfortNode(*active) || hasFast300Tier0(verified)))
						if needPromote {
							best := r.pm.SelectBestNode(config.Get().SelectedCountry)
							r.SetWarmupState(false, true, 100, formatGatewayReadyStatus(best))
						}
					}
				}
			}
		}
		if r.pm != nil && ctx.Err() == nil && r.recoverCooledNodes(ctx) > 0 {
			poolChanged = true
		}
		if poolChanged {
			poolPath := filepath.Join(r.baseDir, "data", "verified_overseas_pool.json")
			snapshot := selectDiverseVerifiedPool(selectLatencyFilteredPool(verified), maxVerifiedPoolSave)
			diskSnapshot := filterPoolForDiskSave(snapshot)
			if len(diskSnapshot) >= 3 {
				_ = harvester.SaveVerifiedPool(poolPath, diskSnapshot)
			}
			_ = kb.Save()
		}
		if r.pm != nil {
			if agActive, agSpares, _, _ := r.pm.AntigravityPoolStats(); !agActive || agSpares < 8 {
				r.scheduleAntigravityPoolMaintenance(verified)
			}
		}
		return
	}

	runCtx, runCancel := withTimeoutOrParent(ctx, 5*time.Minute)
	defer runCancel()
	r.warmupNodesLocked(runCtx)
}

type healthyPoolStatsProvider interface {
	HealthyPoolSummary(minMediaMbps float64) (e2eCount, countryCount, fastPingCount, fastMediaCount int)
}

type staleNodeDemoter interface {
	DemoteUnhealthyNodes(ids []string) int
}

// reverifyStaleVerifiedNodes probes top active, fast-media (>=10 Mbps), and lowest-ping
// non-loopback verified nodes via E2E check and demotes unreachable ghosts so dead
// proxies (like a stale 33 Mbps worker) cannot stay active or flip fast-media flags.
func (r *Router) reverifyStaleVerifiedNodes(ctx context.Context) int {
	return r.reverifyStaleVerifiedNodesForOS(ctx, runtime.GOOS)
}

func (r *Router) reverifyStaleVerifiedNodesForOS(ctx context.Context, goos string) int {
	if r == nil || r.pm == nil || ctx == nil || ctx.Err() != nil {
		return 0
	}
	demoter, ok := any(r.pm).(staleNodeDemoter)
	if !ok {
		return 0
	}
	nodes := filterE2EVerifiedNodes(r.pm.GetNodes())
	if len(nodes) == 0 || areAllLoopbackNodes(nodes) {
		return 0
	}
	if goos == "android" && len(nodes) <= 5 {
		return 0
	}

	seen := make(map[string]struct{}, 12)
	cands := make([]harvester.ProxyNode, 0, 12)
	addCand := func(n harvester.ProxyNode) {
		if len(cands) >= 8 || !n.E2EVerified || !n.IsAlive || isLoopbackHost(n.Host) {
			return
		}
		k := manager.NodeKey(n)
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		cands = append(cands, n)
	}
	if active := r.pm.GetActiveNode(); active != nil {
		addCand(*active)
	}
	for _, n := range nodes {
		if n.SpeedMbps >= 10.0 {
			addCand(n)
		}
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		pi, pj := nodes[i].PingMs, nodes[j].PingMs
		if pi <= 0 {
			return false
		}
		if pj <= 0 {
			return true
		}
		return pi < pj
	})
	for _, n := range nodes {
		addCand(n)
	}
	if len(cands) == 0 {
		return 0
	}

	outerTimeout := mobileFriendlyDurationForOS(goos, 7*time.Second, 10*time.Second)
	perNodeTimeout := mobileFriendlyDurationForOS(goos, 4*time.Second, 6*time.Second)
	probeCtx, cancel := context.WithTimeout(ctx, outerTimeout)
	defer cancel()
	dialFn := func(dCtx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		return r.pm.DialNode(dCtx, node, targetAddr)
	}
	passed := checker.VerifyNodesE2E(probeCtx, cands, dialFn, 4, perNodeTimeout)
	if probeCtx.Err() != nil && (goos == "android" || len(passed) == 0) {
		return 0
	}
	passedKeys := make(map[string]struct{}, len(passed))
	for _, p := range passed {
		passedKeys[manager.NodeKey(p)] = struct{}{}
	}
	var failedIDs []string
	for _, c := range cands {
		k := manager.NodeKey(c)
		if _, ok := passedKeys[k]; !ok {
			failedIDs = append(failedIDs, k)
		}
	}
	if len(failedIDs) == 0 {
		return 0
	}
	demoted := demoter.DemoteUnhealthyNodes(failedIDs)
	if demoted > 0 && r.pm.GetActiveNode() == nil {
		_ = r.pm.SelectBestNode(config.Get().SelectedCountry)
	}
	return demoted
}

func (r *Router) backfillStage1BidirectionalSpeed(ctx context.Context, poolPath string, stage1Working []harvester.ProxyNode, cfg config.AppConfig) *harvester.ProxyNode {
	if r == nil || len(stage1Working) == 0 || areAllLoopbackNodes(stage1Working) || ctx.Err() != nil || perf.Global().ShouldDeferHeavyProbes() {
		return nil
	}
	var needBackfill []harvester.ProxyNode
	for _, sn := range stage1Working {
		if sn.SpeedMbps <= 0 || (sn.SpeedMbps >= config.TargetMinSpeedMbps && sn.UploadMbps <= 0) {
			needBackfill = append(needBackfill, sn)
			if len(needBackfill) >= 4 {
				break
			}
		}
	}
	if len(needBackfill) == 0 {
		return nil
	}
	upCtx, upCancel := context.WithTimeout(ctx, 9*time.Second)
	_ = r.pm.ProbePoolSpeed(upCtx, needBackfill, len(needBackfill), 3)
	upCancel()
	backfilled := false
	for i := range stage1Working {
		for _, updated := range needBackfill {
			if manager.NodeKey(stage1Working[i]) == manager.NodeKey(updated) {
				if updated.SpeedMbps > 0 && stage1Working[i].SpeedMbps <= 0 {
					stage1Working[i].SpeedMbps = updated.SpeedMbps
					backfilled = true
				}
				if updated.UploadMbps > 0 && stage1Working[i].UploadMbps <= 0 {
					stage1Working[i].UploadMbps = updated.UploadMbps
					backfilled = true
				}
			}
		}
	}
	best := r.pm.SelectBestNode(cfg.SelectedCountry)
	if backfilled && strings.TrimSpace(poolPath) != "" {
		diskSnap := filterPoolForDiskSave(selectDiverseVerifiedPool(selectLatencyFilteredPool(r.pm.GetNodes()), maxVerifiedPoolSave))
		if len(diskSnap) >= 3 {
			_ = harvester.SaveVerifiedPool(poolPath, diskSnap)
		}
	}
	return best
}

func sourceFeedRepoKey(rawURL string) string {
	low := strings.ToLower(strings.TrimSpace(rawURL))
	if idx := strings.Index(low, "://cdn.jsdelivr.net/gh/"); idx >= 0 {
		rest := low[idx+len("://cdn.jsdelivr.net/gh/"):]
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) >= 2 {
			repo := strings.SplitN(parts[1], "@", 2)[0]
			return "gh/" + parts[0] + "/" + repo
		}
	}
	if idx := strings.Index(low, "://raw.githubusercontent.com/"); idx >= 0 {
		rest := low[idx+len("://raw.githubusercontent.com/"):]
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) >= 2 {
			return "gh/" + parts[0] + "/" + parts[1]
		}
	}
	if idx := strings.Index(low, "://"); idx >= 0 {
		host := strings.SplitN(low[idx+3:], "/", 2)[0]
		return host
	}
	return low
}

func interleaveURLsByRepo(urls []string) []string {
	if len(urls) <= 2 {
		return urls
	}
	buckets := make(map[string][]string, len(urls))
	var order []string
	for _, u := range urls {
		rk := sourceFeedRepoKey(u)
		if _, ok := buckets[rk]; !ok {
			order = append(order, rk)
		}
		buckets[rk] = append(buckets[rk], u)
	}
	out := make([]string, 0, len(urls))
	for depth := 0; len(out) < len(urls); depth++ {
		added := false
		for _, rk := range order {
			grp := buckets[rk]
			if depth < len(grp) {
				out = append(out, grp[depth])
				added = true
			}
		}
		if !added {
			break
		}
	}
	return out
}

func (r *Router) collectSourceURLs(cfg config.AppConfig) []string {
	seen := make(map[string]struct{})
	var urls []string
	add := func(raw string) {
		u := strings.TrimSpace(raw)
		if u == "" {
			return
		}
		lu := strings.ToLower(u)
		if !strings.HasPrefix(lu, "http://") && !strings.HasPrefix(lu, "https://") {
			return
		}
		if _, ok := seen[u]; ok {
			return
		}
		seen[u] = struct{}{}
		urls = append(urls, u)
	}

	for _, u := range cfg.SubscriptionURLs {
		add(u)
	}
	// Diversify curated feeds across distinct GitHub repos first so Stage 1B fast-sample hits
	// QUIC/Hysteria2, SS, and VLESS across multiple aggregators instead of 5 feeds from one author.
	diversifiedPrio := interleaveURLsByRepo(harvester.PriorityCountrySourceURLs())
	fastCurated := diversifiedPrio
	if len(fastCurated) > 10 {
		fastCurated = fastCurated[:10]
	}
	for _, u := range fastCurated {
		add(u)
	}
	sourcesPath := filepath.Join(r.baseDir, "data", "working_sources.json")
	if ws, err := harvester.LoadWorkingSources(sourcesPath); err == nil {
		sort.SliceStable(ws, func(i, j int) bool {
			hi := ws[i].FailCount == 0 && ws[i].NodeCount > 0
			hj := ws[j].FailCount == 0 && ws[j].NodeCount > 0
			if hi != hj {
				return hi
			}
			si := sourceQualityScore(ws[i])
			sj := sourceQualityScore(ws[j])
			if si != sj {
				return si > sj
			}
			return ws[i].SuccessCount > ws[j].SuccessCount
		})
		for _, s := range ws {
			add(s.URL)
		}
	}
	if len(urls) == 0 {
		for _, u := range harvester.DefaultSourceURLs() {
			add(u)
		}
	}
	// Ensure curated Priority 10 & global country feeds are always represented.
	for _, u := range diversifiedPrio {
		add(u)
	}
	if len(cfg.BlacklistURLs) > 0 && len(urls) > 0 {
		blocked := make(map[string]struct{}, len(cfg.BlacklistURLs))
		for _, bu := range cfg.BlacklistURLs {
			blocked[strings.ToLower(strings.TrimSpace(bu))] = struct{}{}
		}
		filtered := make([]string, 0, len(urls))
		for _, u := range urls {
			if _, isBlocked := blocked[strings.ToLower(strings.TrimSpace(u))]; !isBlocked {
				filtered = append(filtered, u)
			}
		}
		urls = filtered
	}
	return urls
}

func (r *Router) recoverCooledNodes(ctx context.Context) int {
	return r.recoverCooledNodesWithFn(ctx, 6, nil)
}

func (r *Router) recoverCooledNodesWithFn(ctx context.Context, maxNodes int, probeFn func(context.Context, harvester.ProxyNode) bool) int {
	if r == nil || r.pm == nil || (ctx != nil && ctx.Err() != nil) {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cands := r.pm.ListRecoveryProbeCandidates(maxNodes)
	if len(cands) == 0 {
		return 0
	}
	if probeFn == nil && areAllLoopbackNodes(cands) {
		return 0
	}
	recCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	var recovered []harvester.ProxyNode
	if probeFn == nil {
		dialFn := func(dCtx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
			return r.pm.DialNode(dCtx, node, targetAddr)
		}
		recovered = checker.VerifyNodesE2E(recCtx, cands, dialFn, 3, 4*time.Second)
	} else {
		var (
			mu sync.Mutex
			wg sync.WaitGroup
		)
		for _, cand := range cands {
			c := cand
			wg.Add(1)
			go func() {
				defer wg.Done()
				if probeFn(recCtx, c) {
					mu.Lock()
					recovered = append(recovered, c)
					mu.Unlock()
				}
			}()
		}
		waitRouterWGWithContext(recCtx, &wg, time.Second)
	}

	recoveredCount := 0
	for i := range recovered {
		n := recovered[i]
		r.pm.MarkSoftProbeRecoverable(&n)
		r.pm.RecordNodeUpstreamSuccess(&n)
		r.ensureCurator().RecordRuntimeSuccess(n)
		recoveredCount++
	}
	if recoveredCount > 0 {
		r.resetStaleLaneFailsIfHealthy()
		diag.Log("ROUTER", "Half-open recovery restored %d/%d cooled proxies", recoveredCount, len(cands))
	}
	return recoveredCount
}
