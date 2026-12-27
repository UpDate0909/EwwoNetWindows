package router

import (
	"context"
	"errors"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/harvester"
	"ewwonet/internal/perf"
	"ewwonet/internal/protocols/manager"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	androidMaxTCPPingConcurrency = 48
	androidMaxE2EConcurrency     = 24
	warmupWave0E2ECap            = 420
	warmupHuntWaveE2ECap         = 320
)

func mobileFriendlyDurationForOS(goos string, desktop, mobile time.Duration) time.Duration {
	if goos == "android" {
		return mobile
	}
	return desktop
}

func mobileFriendlyDuration(desktop, mobile time.Duration) time.Duration {
	return mobileFriendlyDurationForOS(runtime.GOOS, desktop, mobile)
}

func warmupTCPPingConcurrencyForOS(goos string, tuner *perf.AutoTuner) int {
	conc := 64
	if tuner != nil {
		conc = tuner.TCPPingConcurrency()
	}
	if goos == "android" && conc > androidMaxTCPPingConcurrency {
		conc = androidMaxTCPPingConcurrency
	}
	return conc
}

func warmupE2EConcurrencyForOS(goos string, tuner *perf.AutoTuner) int {
	conc := 24
	if tuner != nil {
		conc = tuner.E2EConcurrency()
	}
	if goos == "android" && conc > androidMaxE2EConcurrency {
		conc = androidMaxE2EConcurrency
	}
	return conc
}

// WarmupNodes loads verified overseas pools, parses custom proxies, probes node latency
// in parallel, elects the best overseas gateway, updates TUN /32 bypass routes, and
// refreshes subscription feeds with zero simulated progress or artificial delays.
func (r *Router) WarmupNodes(ctx context.Context) {
	if r == nil {
		return
	}
	if !r.scanningAtom.CompareAndSwap(false, true) {
		return
	}
	defer r.scanningAtom.Store(false)

	if ctx == nil {
		ctx = context.Background()
	}
	r.scanMu.Lock()
	defer r.scanMu.Unlock()
	defer recoverAndLogRouter("WarmupNodes")

	runCtx, runCancel := withTimeoutOrParent(ctx, 5*time.Minute)
	defer runCancel()
	r.warmupNodesLocked(runCtx)
}

func formatGatewayReadyStatus(best *harvester.ProxyNode) string {
	if best == nil {
		return "Браузер готов • фоновый добор узлов..."
	}
	cName := strings.TrimSpace(best.CountryName)
	if cName == "" || isTwoLetterASCII(cName) {
		cName = checker.GetCountryName(best.CountryCode)
	}
	return fmt.Sprintf("Готов: %s (%s:%d, %d мс) • добор стран...", cName, best.Host, best.Port, best.PingMs)
}

func markMatchingCustomSource(nodes, customNodes []harvester.ProxyNode) {
	if len(nodes) == 0 || len(customNodes) == 0 {
		return
	}
	want := make(map[string]struct{}, len(customNodes))
	for _, n := range customNodes {
		want[fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(n.Host)), n.Port)] = struct{}{}
	}
	for i := range nodes {
		if _, ok := want[fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(nodes[i].Host)), nodes[i].Port)]; ok {
			nodes[i].SourceURL = "custom"
		}
	}
}

func (r *Router) warmupNodesLocked(ctx context.Context) {
	defer r.backgroundHunting.Store(false)
	defer recoverAndLogRouter("warmupNodesLocked")
	r.SetWarmupState(true, false, 5, "Загрузка пула зарубежных шлюзов...")
	checker.Tombstones.CleanupExpired()
	if !r.pm.HasCustomE2EProbeTargets() {
		r.pm.SetE2EProbeTargets([]checker.E2EProbeTarget{
			{
				Addr:       "www.google.com:443",
				ServerName: "www.google.com",
				HostHeader: "www.google.com",
				Path:       "/generate_204",
			},
			{
				Addr:       "cp.cloudflare.com:443",
				ServerName: "cp.cloudflare.com",
				HostHeader: "cp.cloudflare.com",
				Path:       "/generate_204",
			},
		})
	}

	poolPath := filepath.Join(r.baseDir, "data", "verified_overseas_pool.json")
	rawPoolNodes, loadErr := harvester.LoadVerifiedPool(poolPath)
	if loadErr != nil {
		diag.Log("ROUTER", "Failed loading verified pool: %v", loadErr)
		rawPoolNodes = []harvester.ProxyNode{}
	}
	poolNodes := sanitizePreloadedVerifiedPool(rawPoolNodes)
	poolNodes, entryChanged, entryPurged := r.enrichAndPurgePreloadedEntries(ctx, poolNodes)
	if loadErr == nil && (entryChanged || entryPurged > 0) {
		_ = harvester.SaveVerifiedPool(poolPath, poolNodes)
	}
	preWarmupPoolCount := len(poolNodes)
	unverifiedGeoCachedKeys := make(map[string]struct{}, len(poolNodes))
	for _, n := range poolNodes {
		if strings.TrimSpace(n.EgressIP) == "" {
			unverifiedGeoCachedKeys[manager.NodeKey(n)] = struct{}{}
		}
	}

	cfg := config.Get()
	customNodes := parseCustomProxyNodes(cfg.CustomProxies)
	if len(customNodes) > 0 {
		r.pm.AddCustomNodes(customNodes)
	}

	tuner := perf.Global()
	curator := r.ensureCurator()
	sessionRAMVerified := filterE2EVerifiedNodes(r.pm.GetNodes())
	for _, sn := range sessionRAMVerified {
		if strings.TrimSpace(sn.EgressIP) != "" {
			delete(unverifiedGeoCachedKeys, manager.NodeKey(sn))
		}
	}
	preExistingUsable := len(filterBrowserOrE2ENodes(r.pm.GetNodes()))
	combined := filterDialableNodes(mergeUniqueNodes(customNodes, sessionRAMVerified, poolNodes))
	poolNodes = nil
	rawPoolNodes = nil

	var (
		stage1E2E        []harvester.ProxyNode
		stage1Browser    []harvester.ProxyNode
		stage1TCPAlive   []harvester.ProxyNode
		aliveCustom      []harvester.ProxyNode
		fastDialable     []harvester.ProxyNode
		fastFetchedURLs  = make(map[string]struct{})
		stage1Attempted  = make(map[string]struct{})
		stage1TCPChecked = make(map[string]struct{})
		stage1TCPDead    = make(map[string]struct{})
	)
	recordKeys := func(dst map[string]struct{}, list []harvester.ProxyNode) {
		for _, n := range list {
			dst[manager.NodeKey(n)] = struct{}{}
		}
	}

	if len(combined) > 0 {
		r.SetWarmupState(true, false, 20, fmt.Sprintf("Проверка %d узлов (TCP Ping)...", len(combined)))
		recordKeys(stage1TCPChecked, combined)
		tcpCtx, tcpCancel := context.WithTimeout(ctx, 12*time.Second)
		alive := checker.CheckNodesParallelWithDialer(tcpCtx, combined, warmupTCPPingConcurrencyForOS(runtime.GOOS, tuner), 2*time.Second, DialPhysicalOrDirect)
		tcpCancel()
		tuner.RecordBatch(len(combined), len(alive), true)
		if curator != nil {
			curator.MarkTCPResults(combined, alive, time.Now())
		}
		aliveSet := make(map[string]struct{}, len(alive))
		for _, n := range alive {
			aliveSet[manager.NodeKey(n)] = struct{}{}
		}
		for _, n := range combined {
			k := manager.NodeKey(n)
			if _, ok := aliveSet[k]; !ok {
				stage1TCPDead[k] = struct{}{}
			}
		}
		stage1TCPAlive = mergeUniqueNodes(stage1TCPAlive, alive)
		if len(alive) > 0 {
			aliveCustom = markCustomAliveNodes(filterMatchingIDs(alive, customNodes))
			if len(aliveCustom) > 0 {
				r.pm.AddCustomNodes(aliveCustom)
			}
			e2eCandidates := prioritizeE2ECandidates(alive, 96)
			r.SetWarmupState(true, false, 45, fmt.Sprintf("Сквозная E2E проверка %d узлов...", len(e2eCandidates)))
			e2eCtx, e2eCancel := context.WithTimeout(ctx, mobileFriendlyDuration(30*time.Second, 36*time.Second))
			e2eVerified, browserAlive, attempted1 := r.pm.ProbeNodesE2ELayeredTracked(e2eCtx, e2eCandidates, warmupE2EConcurrencyForOS(runtime.GOOS, tuner), mobileFriendlyDuration(5*time.Second, 8*time.Second))
			e2eCancel()
			for k := range attempted1 {
				stage1Attempted[k] = struct{}{}
			}
			for _, vn := range e2eVerified {
				delete(unverifiedGeoCachedKeys, manager.NodeKey(vn))
			}
			if curator != nil {
				curator.RecordE2EResults(attempted1, e2eVerified, browserAlive, time.Now())
			}
			markMatchingCustomSource(e2eVerified, customNodes)
			markMatchingCustomSource(browserAlive, customNodes)
			stage1E2E = mergeUniqueNodes(stage1E2E, e2eVerified)
			stage1Browser = mergeUniqueNodes(stage1Browser, browserAlive)
			tuner.RecordBatch(len(e2eCandidates), len(e2eVerified)+len(browserAlive), true)
			diag.Log("ROUTER", "Warmup stage 1A: combined=%d tcp_alive=%d e2e_verified=%d browser_only=%d custom_alive=%d", len(combined), len(alive), len(e2eVerified), len(browserAlive), len(aliveCustom))
		}
	}
	combined = nil

	stage1Working := mergeUniqueNodes(stage1E2E, stage1Browser, aliveCustom)

	// Fast-start initial sample (<=120 nodes from cached/priority sources) when cached pool yields < 3 working nodes.
	allSourceURLs := r.collectSourceURLs(cfg)
	if len(stage1Working) < 3 && len(allSourceURLs) > 0 && ctx.Err() == nil {
		fastURLs := allSourceURLs
		if len(fastURLs) > 10 {
			fastURLs = fastURLs[:10]
		}
		for _, u := range fastURLs {
			fastFetchedURLs[u] = struct{}{}
		}
		r.SetWarmupState(true, false, 52, "Быстрый старт: подбор начальных шлюзов...")
		fastFetchTimeout := 8 * time.Second
		if subscriptionFetchTimeout < fastFetchTimeout {
			fastFetchTimeout = subscriptionFetchTimeout
		}
		fastFetchCtx, fastCancel := context.WithTimeout(ctx, fastFetchTimeout)
		fastRaw, _ := harvester.FetchAllSources(fastFetchCtx, fastURLs, DialPhysicalOrDirect)
		fastCancel()
		fastDialable = filterDialableNodes(fastRaw)
		fastUntested := excludeNodeKeys(excludeNodeKeys(fastDialable, stage1Attempted), stage1TCPChecked)
		if curator != nil {
			fastUntested = filterPrioritizedUntested(fastUntested, stage1E2E, curator.AdvanceCursor(60))
		}
		fastSample := sampleSubscriptionCandidates(fastUntested, fastURLs, 120)
		if len(fastSample) > 0 && ctx.Err() == nil {
			recordKeys(stage1TCPChecked, fastSample)
			tcpCtx, tcpCancel := context.WithTimeout(ctx, 8*time.Second)
			fastAlive := checker.CheckNodesParallelWithDialer(tcpCtx, fastSample, warmupTCPPingConcurrencyForOS(runtime.GOOS, tuner), 1800*time.Millisecond, DialPhysicalOrDirect)
			tcpCancel()
			tuner.RecordBatch(len(fastSample), len(fastAlive), true)
			if curator != nil {
				curator.MarkTCPResults(fastSample, fastAlive, time.Now())
			}
			stage1TCPAlive = mergeUniqueNodes(stage1TCPAlive, fastAlive)
			if len(fastAlive) > 0 && ctx.Err() == nil {
				fastCands := prioritizeE2ECandidates(fastAlive, 64)
				e2eCtx, e2eCancel := context.WithTimeout(ctx, mobileFriendlyDuration(15*time.Second, 24*time.Second))
				fastE2E, fastBrowser, attemptedFast := r.pm.ProbeNodesE2ELayeredTracked(e2eCtx, fastCands, warmupE2EConcurrencyForOS(runtime.GOOS, tuner), mobileFriendlyDuration(4*time.Second, 6*time.Second))
				e2eCancel()
				for k := range attemptedFast {
					stage1Attempted[k] = struct{}{}
				}
				if curator != nil {
					curator.RecordE2EResults(attemptedFast, fastE2E, fastBrowser, time.Now())
				}
				markMatchingCustomSource(fastE2E, customNodes)
				markMatchingCustomSource(fastBrowser, customNodes)
				stage1E2E = mergeUniqueNodes(stage1E2E, fastE2E)
				stage1Browser = mergeUniqueNodes(stage1Browser, fastBrowser)
				diag.Log("ROUTER", "Warmup stage 1B fast-sample: sampled=%d tcp_alive=%d e2e_verified=%d browser_only=%d", len(fastSample), len(fastAlive), len(fastE2E), len(fastBrowser))
			}
		}
		stage1Working = mergeUniqueNodes(stage1E2E, stage1Browser, aliveCustom)
	}

	if len(stage1Working) >= 3 {
		existingActive := r.pm.GetActiveNode()
		if preExistingUsable > 0 || (len(r.pm.GetNodes()) > 0 && existingActive != nil && existingActive.IsAlive) || (len(stage1E2E) == 0 && len(filterE2EVerifiedNodes(r.pm.GetNodes())) > 0) {
			r.pm.SafeMergePool(stage1Working)
		} else {
			r.pm.SwitchPool(stage1Working)
		}
		best := r.pm.SelectBestNode(cfg.SelectedCountry)
		r.syncTunBypasses(ctx, stage1Working)
		r.hasCompletedInitialWarmup.Store(true)
		r.SetWarmupState(true, true, 65, formatGatewayReadyStatus(best))
		if updatedBest := r.backfillStage1BidirectionalSpeed(ctx, poolPath, stage1Working, cfg); updatedBest != nil {
			r.SetWarmupState(true, true, 68, formatGatewayReadyStatus(updatedBest))
		}
		if agAct, _, _, _ := r.pm.AntigravityPoolStats(); !agAct && ctx.Err() == nil && cfg.MasterEnabled && cfg.OverseasEnabled && !areAllLoopbackNodes(stage1Working) {
			r.scheduleAntigravityPoolMaintenance(stage1Working)
		}
	} else if len(stage1Working) > 0 {
		if len(r.pm.GetNodes()) > 0 {
			r.pm.SafeMergePool(stage1Working)
		} else {
			r.pm.SwitchPool(stage1Working)
		}
		best := r.pm.SelectBestNode(cfg.SelectedCountry)
		r.syncTunBypasses(ctx, stage1Working)
		if best != nil {
			r.SetWarmupState(true, false, 65, formatGatewayReadyStatus(best))
		}
		if updatedBest := r.backfillStage1BidirectionalSpeed(ctx, poolPath, stage1Working, cfg); updatedBest != nil {
			r.SetWarmupState(true, false, 68, formatGatewayReadyStatus(updatedBest))
		}
		if agAct, _, _, _ := r.pm.AntigravityPoolStats(); !agAct && ctx.Err() == nil && cfg.MasterEnabled && cfg.OverseasEnabled && !areAllLoopbackNodes(stage1Working) {
			r.scheduleAntigravityPoolMaintenance(stage1Working)
		}
	} else if len(r.pm.GetNodes()) == 0 && len(stage1TCPAlive) > 0 {
		// Cold-start emergency RAM-only fallback when pool is completely empty; never overwrites an existing healthy pool.
		fallbackPool := prioritizeE2ECandidates(stage1TCPAlive, 24)
		for i := range fallbackPool {
			fallbackPool[i].E2EVerified = false
			fallbackPool[i].BrowserVerified = false
		}
		r.pm.SwitchPool(fallbackPool)
		best := r.pm.SelectBestNode(cfg.SelectedCountry)
		r.syncTunBypasses(ctx, fallbackPool)
		if best != nil {
			r.SetWarmupState(true, false, 65, fmt.Sprintf("Выбран шлюз %s (%s:%d, %d мс)", checker.GetCountryName(best.CountryCode), best.Host, best.Port, best.PingMs))
		}
	}

	// Fetch configured subscription URLs + working_sources.json + dynamic discovery until 20+ countries & all priority countries are covered.
	if ctx.Err() == nil {
		sourcesPath := filepath.Join(r.baseDir, "data", "working_sources.json")
		existingSources, _ := harvester.LoadWorkingSources(sourcesPath)
		sourceURLs := allSourceURLs
		if len(sourceURLs) == 0 {
			sourceURLs = r.collectSourceURLs(cfg)
		}
		allDiscoveredURLs := append([]string(nil), sourceURLs...)
		discoveredResult := harvester.DiscoveryResult{
			CountriesByURL: make(map[string][]string),
			CountsByURL:    make(map[string]int),
		}

		remainingURLs := make([]string, 0, len(sourceURLs))
		for _, u := range sourceURLs {
			if _, doneFast := fastFetchedURLs[u]; !doneFast {
				remainingURLs = append(remainingURLs, u)
			}
		}

		var fetched []harvester.ProxyNode
		if len(fastDialable) > 0 {
			fetched = mergeUniqueNodes(fetched, fastDialable)
			fastDialable = nil
		}
		if len(remainingURLs) > 0 {
			now := time.Now()
			usedCache := false
			if curator != nil && r.hasCompletedInitialWarmup.Load() {
				if cachedNodes, ok := curator.CachedFeed(remainingURLs, now); ok {
					uncooledCached := curator.FilterUncooled(cachedNodes, now, false, 0)
					if len(uncooledCached) >= 400 {
						fetched = mergeUniqueNodes(fetched, cachedNodes)
						usedCache = true
						diag.Log("ROUTER", "Warmup using cached feeds (%d dialable, %d uncooled)", len(cachedNodes), len(uncooledCached))
					}
				}
			}
			if !usedCache {
				r.SetWarmupState(true, false, 72, fmt.Sprintf("Обновление %d подписок...", len(sourceURLs)))
				fetchCtx, cancel := context.WithTimeout(ctx, subscriptionFetchTimeout)
				remFetched, fetchErr := harvester.FetchAllSources(fetchCtx, remainingURLs, DialPhysicalOrDirect)
				cancel()
				if fetchErr != nil {
					diag.Log("ROUTER", "Subscription refresh warning: %v", fetchErr)
				}
				remDialable := filterDialableNodes(remFetched)
				if curator != nil && len(remDialable) > 0 {
					curator.StoreFeed(remainingURLs, remDialable, time.Now())
				}
				fetched = mergeUniqueNodes(fetched, remDialable)
			}
		}

		graceVerified := excludeNodeKeys(
			collectGraceVerifiedNodes(sessionRAMVerified, stage1E2E, stage1Browser, stage1TCPDead, stage1Attempted, curator),
			unverifiedGeoCachedKeys,
		)

		verifiedPool := mergeUniqueNodes(stage1E2E, graceVerified)
		browserPool := excludeVerifiedNodes(mergeUniqueNodes(filterBrowserOnlyNodes(r.pm.GetNodes()), stage1Browser), verifiedPool)
		attempted := make(map[string]struct{}, len(verifiedPool)+len(stage1Attempted))
		tcpChecked := make(map[string]struct{}, len(verifiedPool)+len(stage1TCPChecked)+maxSubscriptionCheckCap)
		markTCPChecked := func(list []harvester.ProxyNode) {
			for _, n := range list {
				tcpChecked[manager.NodeKey(n)] = struct{}{}
			}
		}
		for k := range stage1Attempted {
			attempted[k] = struct{}{}
		}
		for k := range stage1TCPChecked {
			tcpChecked[k] = struct{}{}
		}
		for _, n := range verifiedPool {
			k := manager.NodeKey(n)
			attempted[k] = struct{}{}
			tcpChecked[k] = struct{}{}
		}
		for _, n := range browserPool {
			k := manager.NodeKey(n)
			attempted[k] = struct{}{}
			tcpChecked[k] = struct{}{}
		}

		promoteEarlyReadyIfNeeded := func(progress int) {
			if r.hasCompletedInitialWarmup.Load() {
				return
			}
			curCfg := config.Get()
			curCustom := markCustomAliveNodes(filterDialableNodes(parseCustomProxyNodes(curCfg.CustomProxies)))
			working := mergeUniqueNodes(verifiedPool, browserPool, curCustom)
			if len(working) < 3 {
				return
			}
			if len(verifiedPool) == 0 && (len(filterE2EVerifiedNodes(r.pm.GetNodes())) > 0 || (len(r.pm.GetNodes()) > 0 && r.pm.GetActiveNode() != nil && r.pm.GetActiveNode().IsAlive)) {
				r.pm.SafeMergePool(working)
			} else if len(verifiedPool) == 0 {
				r.pm.SwitchPool(working)
			} else {
				r.pm.SafeMergePool(working)
			}
			best := r.pm.SelectBestNode(curCfg.SelectedCountry)
			r.syncTunBypasses(ctx, working)
			r.hasCompletedInitialWarmup.Store(true)
			r.SetWarmupState(true, true, progress, formatGatewayReadyStatus(best))
		}

		alivePool := excludeNodeKeys(stage1TCPAlive, attempted)
		sampledCount := 0
		if len(fetched) > 0 && ctx.Err() == nil {
			now := time.Now()
			untestedFetched := excludeNodeKeys(excludeNodeKeys(fetched, attempted), tcpChecked)
			if curator != nil {
				untestedFetched = curator.FilterUncooled(untestedFetched, now, len(untestedFetched) > 0, maxSubscriptionCheckCap)
				untestedFetched = filterPrioritizedUntested(untestedFetched, verifiedPool, curator.AdvanceCursor(maxSubscriptionCheckCap/4))
			}
			sampled := sampleSubscriptionCandidates(untestedFetched, sourceURLs, maxSubscriptionCheckCap)
			sampledCount = len(sampled)
			if len(sampled) > 0 {
				markTCPChecked(sampled)
				r.SetWarmupState(true, false, 80, fmt.Sprintf("Проверка %d новых узлов (TCP Ping)...", len(sampled)))
				tcpCtx, tcpCancel := context.WithTimeout(ctx, 28*time.Second)
				newlyAlive := checker.CheckNodesParallelWithDialer(tcpCtx, sampled, warmupTCPPingConcurrencyForOS(runtime.GOOS, tuner), 1800*time.Millisecond, DialPhysicalOrDirect)
				tcpCancel()
				tuner.RecordBatch(len(sampled), len(newlyAlive), false)
				if curator != nil {
					curator.MarkTCPResults(sampled, newlyAlive, time.Now())
				}
				alivePool = mergeUniqueNodes(alivePool, newlyAlive)
			}
		}

		if len(alivePool) > 0 && ctx.Err() == nil {
			remainingAlive := excludeNodeKeys(excludeVerifiedNodes(alivePool, verifiedPool), attempted)
			if curator != nil {
				remainingAlive = curator.FilterUncooled(remainingAlive, time.Now(), false, 0)
			}
			var e2eCandidates []harvester.ProxyNode
			if len(unverifiedGeoCachedKeys) > 0 && len(remainingAlive) > 0 {
				cachedNeedGeo := make([]harvester.ProxyNode, 0, len(unverifiedGeoCachedKeys))
				for _, rn := range remainingAlive {
					if _, needGeo := unverifiedGeoCachedKeys[manager.NodeKey(rn)]; needGeo {
						cachedNeedGeo = append(cachedNeedGeo, rn)
						if len(cachedNeedGeo) >= 64 {
							break
						}
					}
				}
				if len(cachedNeedGeo) > 0 {
					remOther := excludeNodeKeys(remainingAlive, unverifiedGeoCachedKeys)
					e2eCandidates = append(cachedNeedGeo, selectMissingCountryCandidates(remOther, verifiedPool, warmupWave0E2ECap-len(cachedNeedGeo))...)
				}
			}
			if len(e2eCandidates) == 0 {
				e2eCandidates = selectMissingCountryCandidates(remainingAlive, verifiedPool, warmupWave0E2ECap)
			}
			if len(e2eCandidates) > 0 {
				r.SetWarmupState(true, false, 85, fmt.Sprintf("E2E и GeoIP проверка %d узлов...", len(e2eCandidates)))
				e2eCtx, e2eCancel := context.WithTimeout(ctx, mobileFriendlyDuration(60*time.Second, 75*time.Second))
				newVerified, newBrowser, justAttempted := r.pm.ProbeNodesE2ELayeredTracked(e2eCtx, e2eCandidates, warmupE2EConcurrencyForOS(runtime.GOOS, tuner), mobileFriendlyDuration(5*time.Second, 8*time.Second))
				e2eCancel()
				for k := range justAttempted {
					attempted[k] = struct{}{}
				}
				for _, vn := range newVerified {
					delete(unverifiedGeoCachedKeys, manager.NodeKey(vn))
				}
				if curator != nil {
					curator.RecordE2EResults(justAttempted, newVerified, newBrowser, time.Now())
				}
				if len(newBrowser) > 0 {
					browserPool = excludeVerifiedNodes(mergeUniqueNodes(browserPool, newBrowser), verifiedPool)
				}
				if len(newVerified) > 0 {
					if r.pm.GetActiveNode() == nil {
						r.pm.SafeMergePool(newVerified)
						if best := r.pm.SelectBestNode(config.Get().SelectedCountry); best != nil {
							r.hasCompletedInitialWarmup.Store(true)
							r.SetWarmupState(true, true, 85, formatGatewayReadyStatus(best))
						}
					}
					verifiedPool = mergeUniqueNodes(verifiedPool, newVerified)
					browserPool = excludeVerifiedNodes(browserPool, verifiedPool)
					diag.Log("ROUTER", "Warmup wave 0 checkpoint start: verified=%d", len(verifiedPool))
					r.checkpointVerifiedPool(ctx, poolPath, verifiedPool, len(verifiedPool) >= preWarmupPoolCount || len(verifiedPool) >= 24)
					diag.Log("ROUTER", "Warmup wave 0 checkpoint done: verified=%d", len(verifiedPool))
				}
				promoteEarlyReadyIfNeeded(85)
			}
			diag.Log("ROUTER", "Warmup wave 0: fetched=%d sampled=%d alive_pool=%d verified=%d browser_only=%d", len(fetched), sampledCount, len(alivePool), len(verifiedPool), len(browserPool))
		}

		discoverAttempts := 0
		discoveryExhausted := false
		prioList := effectivePriorityCountries(cfg)
		fastLatTarget := effectiveFastLatencyTarget()
		huntStart := time.Now()

		// Iterative hunting loop: continue searching new sources & probing untested nodes until >=20 countries,
		// all priority countries, <=300ms quota, and >=36 verified nodes are met.
		for wave := 1; wave <= maxCountryHuntWaves && ctx.Err() == nil; wave++ {
			if runtime.GOOS == "android" && wave > 1 {
				if len(verifiedPool) >= 1 && (wave > 2 || time.Since(huntStart) >= 75*time.Second) {
					diag.Log("ROUTER", "Android warmup hunt budget reached (wave=%d elapsed=%s verified=%d): stopping scan to protect battery & Wi-Fi", wave-1, time.Since(huntStart).Round(time.Second), len(verifiedPool))
					break
				}
				if len(verifiedPool) == 0 && (wave > 3 || time.Since(huntStart) >= 90*time.Second) {
					diag.Log("ROUTER", "Android empty-pool warmup budget reached (wave=%d elapsed=%s): pausing hunt to protect battery & data", wave-1, time.Since(huntStart).Round(time.Second))
					break
				}
			}
			distinctCnt, missingPrio := summarizeCountryCoverage(verifiedPool)
			fast300 := countFastLatencyNodes(verifiedPool, config.TargetMaxPingMs)
			if !shouldContinueCountryHuntWave(len(verifiedPool), distinctCnt, len(missingPrio), fast300, fastLatTarget, targetDesiredVerifiedNodes) {
				diag.Log("ROUTER", "Country & latency goal reached: verified=%d countries=%d, all %d priority countries covered, %d fast <=%dms nodes", len(verifiedPool), distinctCnt, len(prioList), fast300, config.TargetMaxPingMs)
				break
			}

			r.SetWarmupState(true, false, 85+wave, fmt.Sprintf("Поиск быстрых узлов (<=%dмс: %d/%d, стран %d/%d, пул %d/%d)...", config.TargetMaxPingMs, fast300, fastLatTarget, distinctCnt, targetVerifiedCountries, len(verifiedPool), targetDesiredVerifiedNodes))

			// Run dynamic source discovery once per cycle unless new feeds were yielded,
			// avoiding repeated unauthenticated GitHub Search rate-limit retries.
			untestedAlive := excludeNodeKeys(alivePool, attempted)
			if curator != nil {
				untestedAlive = curator.FilterUncooled(untestedAlive, time.Now(), false, 0)
			}
			needMissingPrio := len(missingPrio) > 0 && !hasAllCountriesInNodes(untestedAlive, missingPrio)
			needFastNodes := fast300 < fastLatTarget
			if !discoveryExhausted && (discoverAttempts == 0 || ((len(untestedAlive) < 140 || needMissingPrio || needFastNodes) && discoverAttempts < 2)) {
				discoverAttempts++
				discCtx, discCancel := context.WithTimeout(ctx, 25*time.Second)
				discFeedLimit := tuner.FetchConcurrency()
				if discFeedLimit < 8 {
					discFeedLimit = 8
				}
				if discFeedLimit > 12 {
					discFeedLimit = 12
				}
				waveDisc := harvester.DiscoverSubscriptionURLs(discCtx, DialPhysicalOrDirect, allDiscoveredURLs, cfg.BlacklistURLs, discFeedLimit)
				discCancel()
				if len(waveDisc.URLs) == 0 && len(waveDisc.Nodes) == 0 {
					discoveryExhausted = true
				}
				discoveredResult = mergeDiscoveryResults(discoveredResult, waveDisc)
				discoveredResult.Nodes = nil
				diag.Log("ROUTER", "Dynamic source discovery wave %d: new_feeds=%d new_nodes=%d", wave, len(waveDisc.URLs), len(waveDisc.Nodes))
				if len(waveDisc.URLs) > 0 {
					allDiscoveredURLs = append(allDiscoveredURLs, waveDisc.URLs...)
				}
				discDialable := filterDialableNodes(waveDisc.Nodes)
				waveDisc.Nodes = nil
				if len(discDialable) > 0 && ctx.Err() == nil {
					const maxDiscMergeNodes = 8000
					if len(discDialable) > maxDiscMergeNodes {
						discDialable = harvester.StrideSampleNodes(discDialable, maxDiscMergeNodes)
					}
					const maxFetchedCap = 45000
					if len(fetched) < maxFetchedCap {
						fetched = mergeUniqueNodes(fetched, discDialable)
						if len(fetched) > maxFetchedCap {
							fetched = fetched[:maxFetchedCap]
						}
					}
					discUntested := excludeNodeKeys(excludeNodeKeys(discDialable, attempted), tcpChecked)
					if curator != nil {
						discUntested = curator.FilterUncooled(discUntested, time.Now(), false, 0)
					}
					discCands := selectMissingCountryCandidates(discUntested, verifiedPool, 750)
					if len(discCands) > 0 {
						markTCPChecked(discCands)
						tcpCtx, tcpCancel := context.WithTimeout(ctx, 16*time.Second)
						discAlive := checker.CheckNodesParallelWithDialer(tcpCtx, discCands, warmupTCPPingConcurrencyForOS(runtime.GOOS, tuner), 1200*time.Millisecond, DialPhysicalOrDirect)
						tcpCancel()
						if curator != nil {
							curator.MarkTCPResults(discCands, discAlive, time.Now())
						}
						alivePool = mergeUniqueNodes(alivePool, discAlive)
					}
				}
			}

			untestedAlive = excludeNodeKeys(alivePool, attempted)
			if curator != nil {
				untestedAlive = curator.FilterUncooled(untestedAlive, time.Now(), false, 0)
			}
			needMissingPrio = len(missingPrio) > 0 && !hasAllCountriesInNodes(untestedAlive, missingPrio)
			if len(untestedAlive) < 120 || needMissingPrio || (len(verifiedPool) == 0 && len(browserPool) == 0) {
				// Replenish strictly from previously unchecked & uncooled dialable nodes.
				sampleBudget := 900
				if len(verifiedPool) == 0 && len(browserPool) == 0 {
					sampleBudget = 1200
				}
				untestedRaw := excludeNodeKeys(excludeNodeKeys(fetched, attempted), tcpChecked)
				if curator != nil {
					now := time.Now()
					untestedRaw = curator.FilterUncooled(untestedRaw, now, false, 0)
					untestedRaw = filterPrioritizedUntested(untestedRaw, verifiedPool, curator.AdvanceCursor(450))
				}
				extraCands := selectMissingCountryCandidates(untestedRaw, verifiedPool, sampleBudget)
				if len(extraCands) > 0 && ctx.Err() == nil {
					markTCPChecked(extraCands)
					tcpCtx, tcpCancel := context.WithTimeout(ctx, 16*time.Second)
					extraAlive := checker.CheckNodesParallelWithDialer(tcpCtx, extraCands, warmupTCPPingConcurrencyForOS(runtime.GOOS, tuner), 1200*time.Millisecond, DialPhysicalOrDirect)
					tcpCancel()
					if curator != nil {
						curator.MarkTCPResults(extraCands, extraAlive, time.Now())
					}
					alivePool = mergeUniqueNodes(alivePool, extraAlive)
					untestedAlive = excludeNodeKeys(alivePool, attempted)
					if curator != nil {
						untestedAlive = curator.FilterUncooled(untestedAlive, time.Now(), false, 0)
					}
				}
			}
			if len(untestedAlive) == 0 {
				break
			}

			waveCands := selectMissingCountryCandidates(untestedAlive, verifiedPool, warmupHuntWaveE2ECap)
			if len(waveCands) == 0 {
				break
			}

			diag.Log("ROUTER", "Country hunt wave %d start: untested_alive=%d cand=%d", wave, len(untestedAlive), len(waveCands))
			e2eCtx, e2eCancel := context.WithTimeout(ctx, mobileFriendlyDuration(42*time.Second, 55*time.Second))
			waveVerified, waveBrowser, justAttempted := r.pm.ProbeNodesE2ELayeredTracked(e2eCtx, waveCands, warmupE2EConcurrencyForOS(runtime.GOOS, tuner), mobileFriendlyDuration(5*time.Second, 8*time.Second))
			e2eCancel()
			for k := range justAttempted {
				attempted[k] = struct{}{}
			}
			if curator != nil {
				curator.RecordE2EResults(justAttempted, waveVerified, waveBrowser, time.Now())
			}
			if len(waveBrowser) > 0 {
				browserPool = excludeVerifiedNodes(mergeUniqueNodes(browserPool, waveBrowser), verifiedPool)
			}
			if len(waveVerified) > 0 {
				if r.pm.GetActiveNode() == nil {
					r.pm.SafeMergePool(waveVerified)
					if best := r.pm.SelectBestNode(config.Get().SelectedCountry); best != nil {
						r.hasCompletedInitialWarmup.Store(true)
						r.SetWarmupState(true, true, 86+wave*2, formatGatewayReadyStatus(best))
					}
				}
				verifiedPool = mergeUniqueNodes(verifiedPool, waveVerified)
				browserPool = excludeVerifiedNodes(browserPool, verifiedPool)
				diag.Log("ROUTER", "Warmup wave %d checkpoint start: verified=%d", wave, len(verifiedPool))
				r.checkpointVerifiedPool(ctx, poolPath, verifiedPool, len(verifiedPool) >= preWarmupPoolCount || len(verifiedPool) >= 24)
				diag.Log("ROUTER", "Warmup wave %d checkpoint done: verified=%d", wave, len(verifiedPool))
			}
			promoteEarlyReadyIfNeeded(85 + wave)
			newDistinct, stillMissing := summarizeCountryCoverage(verifiedPool)
			diag.Log("ROUTER", "Country hunt wave %d: tested=%d newly_verified=%d browser_only=%d countries=%d missing_priority=%v", wave, len(justAttempted), len(waveVerified), len(waveBrowser), newDistinct, stillMissing)
		}

		// Persist discovered sources with E2E/ping/speed quality telemetry & release temporary slices before final checkpointing.
		if ctx.Err() == nil {
			qualityNodes := mergeUniqueNodes(verifiedPool, fetched)
			updatedSources := harvester.UpdateWorkingSourcesMetadata(existingSources, sourceURLs, qualityNodes, discoveredResult)
			qualityNodes = nil
			if len(updatedSources) > 0 {
				if saveSrcErr := harvester.SaveWorkingSources(sourcesPath, updatedSources); saveSrcErr != nil {
					diag.Log("ROUTER", "Failed saving working sources: %v", saveSrcErr)
				}
			}
		}
		fetched = nil
		discoveredResult = harvester.DiscoveryResult{}
		attempted = nil
		tcpChecked = nil

		latestCfg := config.Get()
		latestCustom := markCustomAliveNodes(filterDialableNodes(parseCustomProxyNodes(latestCfg.CustomProxies)))
		verifiedOnly := filterE2EVerifiedNodes(verifiedPool)
		browserOnly := excludeVerifiedNodes(filterBrowserOnlyNodes(browserPool), verifiedOnly)
		if len(browserOnly) > 0 && ctx.Err() == nil {
			promoted, remBrowser := r.promoteBrowserOnlyWithGeo(ctx, browserOnly, unverifiedGeoCachedKeys)
			if len(promoted) > 0 {
				verifiedPool = mergeUniqueNodes(verifiedPool, promoted)
				verifiedOnly = filterE2EVerifiedNodes(verifiedPool)
				browserOnly = excludeVerifiedNodes(remBrowser, verifiedOnly)
			}
		}
		if len(verifiedOnly) > 0 {
			alivePool = nil
			r.SetWarmupState(true, false, 96, "Проверка UDP и Antigravity AI шлюзов...")
			persistFinal := ctx.Err() == nil || len(verifiedOnly) >= preWarmupPoolCount
			r.checkpointVerifiedPool(ctx, poolPath, verifiedOnly, persistFinal)
			if len(browserOnly) > 0 {
				// Preserve Layer-1 BrowserVerified backups in RAM for browser failover without touching disk or Antigravity pool.
				r.pm.SafeMergePool(selectLatencyFilteredPool(browserOnly))
				r.pm.SelectBestNode(latestCfg.SelectedCountry)
			}
		} else if len(browserOnly) > 0 || len(latestCustom) > 0 {
			alivePool = nil
			if len(latestCustom) > 0 {
				r.pm.AddCustomNodes(latestCustom)
			}
			ramBrowser := mergeUniqueNodes(selectDiverseVerifiedPool(selectLatencyFilteredPool(browserOnly), maxVerifiedPoolSave), latestCustom)
			if len(ramBrowser) > 0 {
				curActive := r.pm.GetActiveNode()
				if len(filterE2EVerifiedNodes(r.pm.GetNodes())) > 0 || (len(r.pm.GetNodes()) > 0 && curActive != nil && curActive.IsAlive) {
					r.pm.SafeMergePool(ramBrowser)
				} else {
					r.pm.SwitchPool(ramBrowser)
				}
				r.pm.SelectBestNode(latestCfg.SelectedCountry)
				r.syncTunBypasses(ctx, ramBrowser)
			}
		} else {
			if len(latestCustom) > 0 {
				r.pm.AddCustomNodes(latestCustom)
			}
			if len(r.pm.GetNodes()) == 0 && len(alivePool) > 0 {
				fallbackPool := mergeUniqueNodes(prioritizeE2ECandidates(alivePool, 24), latestCustom)
				alivePool = nil
				if ctx.Err() == nil {
					udpCtx, udpCancel := context.WithTimeout(ctx, 6*time.Second)
					_ = r.pm.ProbePoolUDP(udpCtx, fallbackPool, 24, 6)
					udpCancel()
				}
				r.pm.SwitchPool(fallbackPool)
				r.pm.SelectBestNode(latestCfg.SelectedCountry)
				r.syncTunBypasses(ctx, fallbackPool)
			} else {
				alivePool = nil
			}
		}
	} else if len(stage1E2E) > 0 {
		graceVerified := excludeNodeKeys(
			collectGraceVerifiedNodes(sessionRAMVerified, stage1E2E, stage1Browser, stage1TCPDead, stage1Attempted, curator),
			unverifiedGeoCachedKeys,
		)
		abortedVerified := mergeUniqueNodes(stage1E2E, graceVerified)
		if len(abortedVerified) > 0 {
			r.checkpointVerifiedPool(ctx, poolPath, abortedVerified, len(abortedVerified) >= preWarmupPoolCount || len(abortedVerified) >= 24)
		}
	}

	if ctx == nil || ctx.Err() == nil || (errors.Is(ctx.Err(), context.DeadlineExceeded) && (len(stage1E2E) > 0 || r.pm.GetActiveNode() != nil)) {
		now := time.Now()
		r.warmupMu.Lock()
		r.lastFullWarmupAt = now
		r.warmupMu.Unlock()
		r.agLastReplenishUnix.Store(now.Unix())
	}

	active := r.pm.GetActiveNode()
	finalCnt, _ := summarizeCountryCoverage(filterBrowserOrE2ENodes(r.pm.GetNodes()))
	if active != nil {
		if active.IsAlive {
			r.resetStaleLaneFailsIfHealthy()
		}
		cName := strings.TrimSpace(active.CountryName)
		if cName == "" || isTwoLetterASCII(cName) {
			cName = checker.GetCountryName(active.CountryCode)
		}
		status := fmt.Sprintf("Готов: %s (%d мс) • стран: %d", cName, active.PingMs, finalCnt)
		r.SetWarmupState(false, true, 100, status)
		diag.Log("ROUTER", "Warmup finished: active=%s:%d ping=%dms countries=%d status=%q", active.Host, active.Port, active.PingMs, finalCnt, status)
	} else {
		status := "Завершено: нет доступных зарубежных узлов"
		r.SetWarmupState(false, true, 100, status)
		diag.Log("ROUTER", "Warmup finished: active=none countries=%d status=%q", finalCnt, status)
	}
}
