package router

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/harvester"
	"ewwonet/internal/perf"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/tun"
)

func countJSONArrayEntries(path string) int {
	data, err := os.ReadFile(path)
	if err != nil || len(strings.TrimSpace(string(data))) == 0 {
		return -1
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return -1
	}
	return len(raw)
}

// sanitizePreloadedVerifiedPool strips unverified, blacklisted, tombstoned, or
// un-geolocated banned-remark entries loaded from verified_overseas_pool.json.
func sanitizePreloadedVerifiedPool(nodes []harvester.ProxyNode) []harvester.ProxyNode {
	if len(nodes) == 0 {
		return nil
	}
	out := make([]harvester.ProxyNode, 0, len(nodes))
	for _, n := range nodes {
		if !n.E2EVerified {
			continue
		}
		if config.IsCountryBanned(n.CountryCode) ||
			config.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(manager.NodeKey(n)) {
			continue
		}
		// Legacy pools without EgressIP may carry a stale guessed CountryCode despite a banned remark/host/URL.
		if strings.TrimSpace(n.EgressIP) == "" {
			if checker.IsBannedNode("", n.Host, n.Remark) {
				continue
			}
			if inferred, _, _ := checker.InferCountry(n.Remark, n.Host, n.RawURL); config.IsCountryBanned(inferred) {
				continue
			}
		}
		// Never trust stale ai_verified:true flags on cached nodes flagged dirty for Google & Gemini.
		if n.AIVerified && n.GoogleClean != nil && !*n.GoogleClean && n.GeminiClean != nil && !*n.GeminiClean {
			n.AIVerified = false
		}
		out = append(out, n)
	}
	return out
}

var (
	lookupEntryIPCountriesBatchFn = checker.LookupEntryIPCountriesBatch
	updateProxyBypassesFn         = func(m *tun.Manager, ips []net.IP) {
		m.UpdateProxyBypasses(ips)
	}
)

func normalizeEntryLookupHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.Trim(h, "[]")
	return strings.TrimSuffix(h, ".")
}

func (r *Router) enrichAndPurgePreloadedEntries(ctx context.Context, nodes []harvester.ProxyNode) ([]harvester.ProxyNode, bool, int) {
	if len(nodes) == 0 {
		return nodes, false, 0
	}
	filtered := make([]harvester.ProxyNode, 0, len(nodes))
	purged := 0
	for _, n := range nodes {
		if config.IsCountryBanned(n.EntryCountry) || checker.IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			purged++
			continue
		}
		filtered = append(filtered, n)
	}
	nodes = filtered
	if len(nodes) == 0 || ctx == nil || ctx.Err() != nil {
		return nodes, purged > 0, purged
	}
	if r == nil || r.dnsClient == nil || (r.pm != nil && r.pm.HasCustomE2EProbeTargets()) {
		return nodes, purged > 0, purged
	}

	var checkHosts []string
	seenHosts := make(map[string]struct{})
	for _, n := range nodes {
		if strings.TrimSpace(n.EntryCountry) != "" {
			continue
		}
		normHost := normalizeEntryLookupHost(n.Host)
		if normHost == "" || normHost == "localhost" {
			continue
		}
		if ip := net.ParseIP(normHost); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
			continue
		}
		if _, dup := seenHosts[normHost]; dup {
			continue
		}
		seenHosts[normHost] = struct{}{}
		checkHosts = append(checkHosts, normHost)
	}
	if len(checkHosts) == 0 {
		return nodes, purged > 0, purged
	}

	entryCtx, entryCancel := context.WithTimeout(ctx, 3*time.Second)
	entryCountries := lookupEntryIPCountriesBatchFn(entryCtx, checkHosts, DialPhysicalOrDirect)
	entryCancel()
	if len(entryCountries) == 0 {
		return nodes, purged > 0, purged
	}

	out := make([]harvester.ProxyNode, 0, len(nodes))
	changed := purged > 0
	for _, n := range nodes {
		if strings.TrimSpace(n.EntryCountry) == "" {
			normHost := normalizeEntryLookupHost(n.Host)
			if ec := entryCountries[normHost]; ec != "" {
				n.EntryCountry = ec
				changed = true
				if config.IsCountryBanned(ec) || checker.IsNodeWithEntryBanned(n.CountryCode, ec, n.Host, n.Remark) {
					checker.Tombstones.Add(n.Host, fmt.Sprintf("preloaded entry host IP resides in banned country %s", ec), 6*time.Hour)
					checker.Tombstones.Add(manager.NodeKey(n), fmt.Sprintf("preloaded entry host IP resides in banned country %s", ec), 6*time.Hour)
					purged++
					continue
				}
			}
		}
		out = append(out, n)
	}
	return out, changed, purged
}

func (r *Router) preloadVerifiedPool(ctx context.Context) {
	if r == nil || r.pm == nil || len(r.pm.GetNodes()) > 0 {
		return
	}
	cfg := config.Get()
	poolPath := filepath.Join(r.baseDir, "data", "verified_overseas_pool.json")
	rawPoolNodes, loadErr := harvester.LoadVerifiedPool(poolPath)
	if loadErr != nil {
		rawPoolNodes = nil
	}
	poolNodes := sanitizePreloadedVerifiedPool(rawPoolNodes)
	purged := 0
	if loadErr == nil {
		rawCount := countJSONArrayEntries(poolPath)
		if rawCount >= 0 && rawCount > len(poolNodes) {
			purged = rawCount - len(poolNodes)
		} else if len(rawPoolNodes) > len(poolNodes) {
			purged = len(rawPoolNodes) - len(poolNodes)
		}
	}
	poolNodes, entryChanged, entryPurged := r.enrichAndPurgePreloadedEntries(ctx, poolNodes)
	if loadErr == nil && (purged > 0 || entryChanged || entryPurged > 0) {
		if saveErr := harvester.SaveVerifiedPool(poolPath, poolNodes); saveErr != nil {
			diag.Log("ROUTER", "Failed purging poisoned entries from %s: %v", poolPath, saveErr)
		} else {
			diag.Log("ROUTER", "Purged %d poisoned/banned-entry entries from %s on Start()", purged+entryPurged, poolPath)
		}
	}

	customNodes := parseCustomProxyNodes(cfg.CustomProxies)
	for i := range customNodes {
		customNodes[i].IsAlive = true
		customNodes[i].SourceURL = "custom"
	}
	if len(customNodes) > 0 {
		r.pm.AddCustomNodes(customNodes)
	}

	merged := filterDialableNodes(mergeUniqueNodes(customNodes, poolNodes))
	valid := make([]harvester.ProxyNode, 0, len(merged))
	for _, n := range merged {
		isCustom := strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom")
		if !isCustom && !n.E2EVerified {
			continue
		}
		if config.IsCountryBanned(n.CountryCode) ||
			config.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(manager.NodeKey(n)) {
			continue
		}
		if !n.IsAlive && (n.E2EVerified || isCustom) {
			n.IsAlive = true
		}
		if n.IsAlive {
			valid = append(valid, n)
		}
	}
	if len(valid) == 0 {
		return
	}
	r.pm.SetNodes(valid)
	if len(customNodes) > 0 {
		r.pm.AddCustomNodes(customNodes)
	}
	r.pm.SelectBestNode(cfg.SelectedCountry)
	diag.Log("ROUTER", "Preloaded %d cached/custom overseas nodes on Start()", len(valid))
	if ctx != nil && ctx.Err() == nil && cfg.MasterEnabled && cfg.OverseasEnabled && !areAllLoopbackNodes(valid) {
		r.scheduleAntigravityPoolMaintenance(valid)
	}
	if r.tunMgr != nil {
		snapshot := append([]harvester.ProxyNode(nil), valid...)
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer recoverAndLogRouter("Start.syncTunBypasses")
			r.syncTunBypasses(ctx, snapshot)
		}()
	}
}

func waitRouterWGWithContext(ctx context.Context, wg *sync.WaitGroup, grace time.Duration) bool {
	if wg == nil {
		return true
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	if ctx == nil {
		<-done
		return true
	}
	select {
	case <-done:
		return true
	case <-ctx.Done():
		if grace <= 0 {
			grace = time.Second
		}
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-done:
			return true
		case <-timer.C:
			return false
		}
	}
}

func (r *Router) checkpointVerifiedPool(ctx context.Context, poolPath string, verifiedPool []harvester.ProxyNode, persist bool) {
	if r == nil || r.pm == nil || len(verifiedPool) == 0 {
		return
	}
	latestCfg := config.Get()
	latestCustom := markCustomAliveNodes(filterDialableNodes(parseCustomProxyNodes(latestCfg.CustomProxies)))
	verifiedOnly := filterE2EVerifiedNodes(verifiedPool)

	// Preserve cached capability flags and speeds already measured in ProtocolManager before filtering/sorting.
	// Never overwrite a freshly EgressIP-verified node's CountryCode or capabilities with an
	// un-geolocated (EgressIP=="") or mismatched-EgressIP cached entry.
	existingByKey := make(map[string]harvester.ProxyNode)
	for _, existing := range r.pm.GetNodes() {
		existingByKey[manager.NodeKey(existing)] = existing
	}
	for i := range verifiedOnly {
		if cached, ok := existingByKey[manager.NodeKey(verifiedOnly[i])]; ok {
			snapIP := strings.TrimSpace(verifiedOnly[i].EgressIP)
			cachedIP := strings.TrimSpace(cached.EgressIP)
			if snapIP == "" && cachedIP != "" &&
				!config.IsCountryBanned(cached.CountryCode) &&
				!checker.IsBannedNode(cached.CountryCode, cached.Host, cached.Remark) {
				verifiedOnly[i].EgressIP = cached.EgressIP
				verifiedOnly[i].CountryCode = cached.CountryCode
				verifiedOnly[i].CountryName = cached.CountryName
				verifiedOnly[i].Flag = cached.Flag
				snapIP = cachedIP
			}
			sameOrSyntheticGeo := (snapIP == "" && cachedIP == "") || (cachedIP != "" && snapIP == cachedIP)
			if !sameOrSyntheticGeo {
				continue
			}
			if verifiedOnly[i].UDPSupported == nil && cached.UDPSupported != nil {
				v := *cached.UDPSupported
				verifiedOnly[i].UDPSupported = &v
			}
			if verifiedOnly[i].CFClean == nil && cached.CFClean != nil {
				v := *cached.CFClean
				verifiedOnly[i].CFClean = &v
			}
			if verifiedOnly[i].GoogleClean == nil && cached.GoogleClean != nil {
				v := *cached.GoogleClean
				verifiedOnly[i].GoogleClean = &v
			}
			if verifiedOnly[i].ClaudeClean == nil && cached.ClaudeClean != nil {
				v := *cached.ClaudeClean
				verifiedOnly[i].ClaudeClean = &v
			}
			if verifiedOnly[i].OpenAIClean == nil && cached.OpenAIClean != nil {
				v := *cached.OpenAIClean
				verifiedOnly[i].OpenAIClean = &v
			}
			if verifiedOnly[i].GeminiClean == nil && cached.GeminiClean != nil {
				v := *cached.GeminiClean
				verifiedOnly[i].GeminiClean = &v
			}
			if !verifiedOnly[i].AIVerified && cached.AIVerified {
				verifiedOnly[i].AIVerified = true
			}
			if verifiedOnly[i].SpeedMbps <= 0 && cached.SpeedMbps > 0 {
				verifiedOnly[i].SpeedMbps = cached.SpeedMbps
			}
			if verifiedOnly[i].UploadMbps <= 0 && cached.UploadMbps > 0 {
				verifiedOnly[i].UploadMbps = cached.UploadMbps
			}
		}
	}

	verifiedOnly = r.ensureCurator().PrioritizeHealthyVerified(verifiedOnly, time.Now())
	snapshot := selectDiverseVerifiedPool(selectLatencyFilteredPool(verifiedOnly), maxVerifiedPoolSave)
	if len(snapshot) == 0 {
		return
	}

	udpTarget := config.TargetUDPNodes
	if udpTarget <= 0 {
		udpTarget = 8
	}
	aiTarget := config.TargetAICleanNodes
	if aiTarget <= 0 {
		aiTarget = 15
	}

	udpHave, cfHave, googleHave, aiHave := 0, 0, 0, 0
	claudeHave, openaiHave, geminiHave := 0, 0, 0
	for _, n := range snapshot {
		if n.UDPSupported != nil && *n.UDPSupported {
			udpHave++
		}
		if n.CFClean != nil && *n.CFClean {
			cfHave++
		}
		if n.GoogleClean != nil && *n.GoogleClean {
			googleHave++
		}
		if n.ClaudeClean != nil && *n.ClaudeClean {
			claudeHave++
		}
		if n.OpenAIClean != nil && *n.OpenAIClean {
			openaiHave++
		}
		if n.GeminiClean != nil && *n.GeminiClean {
			geminiHave++
		}
		if isAntigravityCountryAllowed(n.CountryCode) && n.AIVerified {
			aiHave++
		}
	}

	if ctx != nil && ctx.Err() == nil {
		tuner := perf.Global()
		capConc := tuner.CapProbeConcurrency()
		if capConc < 6 {
			capConc = 6
		}
		udpCnt, cfCnt, googleCnt, aiCnt := udpHave, cfHave, googleHave, aiHave
		claudeCnt, openaiCnt, geminiCnt := claudeHave, openaiHave, geminiHave

		fastSpeedTarget := config.TargetFastSpeedNodes
		if fastSpeedTarget <= 0 {
			fastSpeedTarget = 5
		}
		speedHave := 0
		tier0Have := 0
		unmeasuredSpeed := 0
		for _, n := range snapshot {
			if n.SpeedMbps >= config.TargetMinSpeedMbps {
				speedHave++
			}
			if isRouterBidirectionalTier0Node(n) {
				tier0Have++
			}
			if needsBidirectionalSpeedProbe(n) {
				unmeasuredSpeed++
			}
		}
		fastSpeedCnt := speedHave

		// Run UDP, Antigravity AI, Cloudflare Clean, Google Search Clean, Claude Clean, and OpenAI Clean probes in parallel via capWG.Wait(),
		// then run bandwidth speed probing ONLY sequentially AFTER capWG.Wait() finishes
		// so bufferbloat from download tests never distorts latency/AI/CF probes.
		var (
			capWG      sync.WaitGroup
			capResMu   sync.Mutex
			udpDone    bool
			aiDone     bool
			cfDone     bool
			googleDone bool
			claudeDone bool
			openaiDone bool
			geminiDone bool
			udpCap     []harvester.ProxyNode
			aiCap      []harvester.ProxyNode
			cfCap      []harvester.ProxyNode
			gCap       []harvester.ProxyNode
			claudeCap  []harvester.ProxyNode
			openaiCap  []harvester.ProxyNode
			geminiCap  []harvester.ProxyNode
			spCap      []harvester.ProxyNode
		)
		capCtx, capCancel := context.WithTimeout(ctx, 25*time.Second)
		defer capCancel()

		if udpHave < udpTarget {
			needUDP := (udpTarget - udpHave) * 3
			if needUDP < 12 {
				needUDP = 12
			}
			if needUDP > 24 {
				needUDP = 24
			}
			udpLocal := append([]harvester.ProxyNode(nil), snapshot...)
			capWG.Add(1)
			go func() {
				defer capWG.Done()
				defer recoverAndLogRouter("checkpointVerifiedPool.udp")
				udpCtx, udpCancel := context.WithTimeout(capCtx, 8*time.Second)
				defer udpCancel()
				cnt := r.pm.ProbePoolUDP(udpCtx, udpLocal, needUDP, capConc)
				capResMu.Lock()
				udpCap = udpLocal
				udpCnt = cnt
				udpDone = true
				capResMu.Unlock()
			}()
		}

		if aiHave < aiTarget && capCtx.Err() == nil {
			needAI := (aiTarget - aiHave) * 3
			if needAI < 12 {
				needAI = 12
			}
			if needAI > 36 {
				needAI = 36
			}
			aiLocal := append([]harvester.ProxyNode(nil), snapshot...)
			capWG.Add(1)
			go func() {
				defer capWG.Done()
				defer recoverAndLogRouter("checkpointVerifiedPool.ai")
				aiCtx, aiCancel := context.WithTimeout(capCtx, 20*time.Second)
				defer aiCancel()
				cnt := r.probeTopAntigravityAI(aiCtx, aiLocal, needAI, aiInitialReadTimeout)
				capResMu.Lock()
				aiCap = aiLocal
				aiCnt = cnt
				aiDone = true
				capResMu.Unlock()
			}()
		}

		if cfHave < aiTarget && capCtx.Err() == nil {
			needCF := (aiTarget - cfHave) * 2
			if needCF < 8 {
				needCF = 8
			}
			if needCF > 24 {
				needCF = 24
			}
			cfLocal := append([]harvester.ProxyNode(nil), snapshot...)
			capWG.Add(1)
			go func() {
				defer capWG.Done()
				defer recoverAndLogRouter("checkpointVerifiedPool.cf")
				cfCtx, cfCancel := context.WithTimeout(capCtx, 20*time.Second)
				defer cfCancel()
				cnt := r.pm.ProbePoolCloudflareClean(cfCtx, cfLocal, needCF, capConc)
				capResMu.Lock()
				cfCap = cfLocal
				cfCnt = cnt
				cfDone = true
				capResMu.Unlock()
			}()
		}

		if googleHave < aiTarget && capCtx.Err() == nil {
			needG := (aiTarget - googleHave) * 2
			if needG < 8 {
				needG = 8
			}
			if needG > 24 {
				needG = 24
			}
			gLocal := append([]harvester.ProxyNode(nil), snapshot...)
			capWG.Add(1)
			go func() {
				defer capWG.Done()
				defer recoverAndLogRouter("checkpointVerifiedPool.google")
				gCtx, gCancel := context.WithTimeout(capCtx, 18*time.Second)
				defer gCancel()
				cnt := r.pm.ProbePoolGoogleClean(gCtx, gLocal, needG, capConc)
				capResMu.Lock()
				gCap = gLocal
				googleCnt = cnt
				googleDone = true
				capResMu.Unlock()
			}()
		}

		if claudeHave < aiTarget && capCtx.Err() == nil {
			needC := (aiTarget - claudeHave) * 2
			if needC < 8 {
				needC = 8
			}
			if needC > 20 {
				needC = 20
			}
			claudeLocal := append([]harvester.ProxyNode(nil), snapshot...)
			capWG.Add(1)
			go func() {
				defer capWG.Done()
				defer recoverAndLogRouter("checkpointVerifiedPool.claude")
				cCtx, cCancel := context.WithTimeout(capCtx, 16*time.Second)
				defer cCancel()
				cnt := r.pm.ProbePoolClaudeClean(cCtx, claudeLocal, needC, capConc)
				capResMu.Lock()
				claudeCap = claudeLocal
				claudeCnt = cnt
				claudeDone = true
				capResMu.Unlock()
			}()
		}

		if openaiHave < aiTarget && capCtx.Err() == nil {
			needO := (aiTarget - openaiHave) * 2
			if needO < 8 {
				needO = 8
			}
			if needO > 20 {
				needO = 20
			}
			openaiLocal := append([]harvester.ProxyNode(nil), snapshot...)
			capWG.Add(1)
			go func() {
				defer capWG.Done()
				defer recoverAndLogRouter("checkpointVerifiedPool.openai")
				oCtx, oCancel := context.WithTimeout(capCtx, 16*time.Second)
				defer oCancel()
				cnt := r.pm.ProbePoolOpenAIClean(oCtx, openaiLocal, needO, capConc)
				capResMu.Lock()
				openaiCap = openaiLocal
				openaiCnt = cnt
				openaiDone = true
				capResMu.Unlock()
			}()
		}

		if geminiHave < aiTarget && capCtx.Err() == nil {
			needGm := (aiTarget - geminiHave) * 2
			if needGm < 8 {
				needGm = 8
			}
			if needGm > 20 {
				needGm = 20
			}
			geminiLocal := append([]harvester.ProxyNode(nil), snapshot...)
			capWG.Add(1)
			go func() {
				defer capWG.Done()
				defer recoverAndLogRouter("checkpointVerifiedPool.gemini")
				gmCtx, gmCancel := context.WithTimeout(capCtx, 16*time.Second)
				defer gmCancel()
				cnt := r.pm.ProbePoolGeminiClean(gmCtx, geminiLocal, needGm, capConc)
				capResMu.Lock()
				geminiCap = geminiLocal
				geminiCnt = cnt
				geminiDone = true
				capResMu.Unlock()
			}()
		}

		waitRouterWGWithContext(capCtx, &capWG, 2*time.Second)

		capResMu.Lock()
		for i := range snapshot {
			if udpDone && len(udpCap) == len(snapshot) && udpCap[i].UDPSupported != nil {
				v := *udpCap[i].UDPSupported
				snapshot[i].UDPSupported = &v
			}
			if aiDone && len(aiCap) == len(snapshot) && aiCap[i].AIVerified {
				snapshot[i].AIVerified = true
			}
			if cfDone && len(cfCap) == len(snapshot) && cfCap[i].CFClean != nil {
				v := *cfCap[i].CFClean
				snapshot[i].CFClean = &v
			}
			if googleDone && len(gCap) == len(snapshot) && gCap[i].GoogleClean != nil {
				v := *gCap[i].GoogleClean
				snapshot[i].GoogleClean = &v
			}
			if claudeDone && len(claudeCap) == len(snapshot) && claudeCap[i].ClaudeClean != nil {
				v := *claudeCap[i].ClaudeClean
				snapshot[i].ClaudeClean = &v
			}
			if openaiDone && len(openaiCap) == len(snapshot) && openaiCap[i].OpenAIClean != nil {
				v := *openaiCap[i].OpenAIClean
				snapshot[i].OpenAIClean = &v
			}
			if geminiDone && len(geminiCap) == len(snapshot) && geminiCap[i].GeminiClean != nil {
				v := *geminiCap[i].GeminiClean
				snapshot[i].GeminiClean = &v
			}
		}
		capResMu.Unlock()

		if (tier0Have < fastSpeedTarget || (tier0Have < fastSpeedTarget*2 && unmeasuredSpeed >= 24)) && unmeasuredSpeed > 0 && !tuner.ShouldDeferHeavyProbes() && ctx.Err() == nil {
			spCap = append([]harvester.ProxyNode(nil), snapshot...)
			spCtx, spCancel := context.WithTimeout(ctx, 18*time.Second)
			fastSpeedCnt = r.pm.ProbePoolSpeed(spCtx, spCap, 24, tuner.SpeedProbeConcurrency())
			spCancel()
			for i := range snapshot {
				if len(spCap) == len(snapshot) {
					if spCap[i].SpeedMbps > 0 && snapshot[i].SpeedMbps <= 0 {
						snapshot[i].SpeedMbps = spCap[i].SpeedMbps
					}
					if spCap[i].UploadMbps > 0 && snapshot[i].UploadMbps <= 0 {
						snapshot[i].UploadMbps = spCap[i].UploadMbps
					}
				}
			}
			snapshot = selectDiverseVerifiedPool(selectLatencyFilteredPool(snapshot), maxVerifiedPoolSave)
		}

		tier0After := 0
		for _, n := range snapshot {
			if isRouterBidirectionalTier0Node(n) {
				tier0After++
			}
		}
		if udpCnt != udpHave || cfCnt != cfHave || googleCnt != googleHave || claudeCnt != claudeHave || openaiCnt != openaiHave || geminiCnt != geminiHave || aiCnt != aiHave || fastSpeedCnt != speedHave || tier0After != tier0Have {
			fast300 := countFastLatencyNodes(snapshot, config.TargetMaxPingMs)
			diag.Log("ROUTER", "Warmup pool capability check (parallel): total=%d fast_300ms=%d udp_verified=%d cf_clean=%d google_clean=%d claude_clean=%d openai_clean=%d gemini_clean=%d ai_verified=%d fast_15mbps=%d tier0_bidir=%d", len(snapshot), fast300, udpCnt, cfCnt, googleCnt, claudeCnt, openaiCnt, geminiCnt, aiCnt, fastSpeedCnt, tier0After)
		}

		// Sync newly probed UDPSupported / CFClean / GoogleClean / ClaudeClean / OpenAIClean / GeminiClean / AIVerified / SpeedMbps / UploadMbps flags back into verifiedPool so later waves skip them.
		byKey := make(map[string]harvester.ProxyNode, len(snapshot))
		for _, sn := range snapshot {
			byKey[manager.NodeKey(sn)] = sn
		}
		for i := range verifiedPool {
			if updated, ok := byKey[manager.NodeKey(verifiedPool[i])]; ok {
				if strings.TrimSpace(verifiedPool[i].EgressIP) == "" && strings.TrimSpace(updated.EgressIP) != "" &&
					!config.IsCountryBanned(updated.CountryCode) && !checker.IsBannedNode(updated.CountryCode, updated.Host, updated.Remark) {
					verifiedPool[i].EgressIP = updated.EgressIP
					verifiedPool[i].CountryCode = updated.CountryCode
					verifiedPool[i].CountryName = updated.CountryName
					verifiedPool[i].Flag = updated.Flag
				}
				if updated.UDPSupported != nil {
					v := *updated.UDPSupported
					verifiedPool[i].UDPSupported = &v
				}
				if updated.CFClean != nil {
					v := *updated.CFClean
					verifiedPool[i].CFClean = &v
				}
				if updated.GoogleClean != nil {
					v := *updated.GoogleClean
					verifiedPool[i].GoogleClean = &v
				}
				if updated.ClaudeClean != nil {
					v := *updated.ClaudeClean
					verifiedPool[i].ClaudeClean = &v
				}
				if updated.OpenAIClean != nil {
					v := *updated.OpenAIClean
					verifiedPool[i].OpenAIClean = &v
				}
				if updated.GeminiClean != nil {
					v := *updated.GeminiClean
					verifiedPool[i].GeminiClean = &v
				}
				if updated.AIVerified {
					verifiedPool[i].AIVerified = true
				}
				if updated.SpeedMbps > 0 && verifiedPool[i].SpeedMbps <= 0 {
					verifiedPool[i].SpeedMbps = updated.SpeedMbps
				}
				if updated.UploadMbps > 0 && verifiedPool[i].UploadMbps <= 0 {
					verifiedPool[i].UploadMbps = updated.UploadMbps
				}
			}
		}
	}

	diskSnapshot := filterPoolForDiskSave(snapshot)
	if persist && strings.TrimSpace(poolPath) != "" && len(diskSnapshot) >= 3 {
		if saveErr := harvester.SaveVerifiedPool(poolPath, diskSnapshot); saveErr != nil {
			diag.Log("ROUTER", "Failed saving verified pool: %v", saveErr)
		}
	}

	ramFinal := mergeUniqueNodes(snapshot, latestCustom)
	if !persist && len(ramFinal) < 8 && len(filterBrowserOnlyNodes(r.pm.GetNodes())) > 0 {
		r.pm.SafeMergePool(ramFinal)
	} else {
		r.pm.SwitchPool(ramFinal)
	}
	if len(latestCustom) > 0 {
		r.pm.AddCustomNodes(latestCustom)
	}
	r.pm.SelectBestNode(latestCfg.SelectedCountry)
	r.scheduleAntigravityPoolMaintenance(ramFinal)
	r.syncTunBypasses(ctx, ramFinal)
}

func filterPoolForDiskSave(nodes []harvester.ProxyNode) []harvester.ProxyNode {
	if len(nodes) == 0 {
		return nodes
	}
	tier0Count := 0
	for _, n := range nodes {
		if isRouterBidirectionalTier0Node(n) {
			tier0Count++
		}
	}
	target := config.TargetFastSpeedNodes
	if target <= 0 {
		target = 5
	}
	if tier0Count < target {
		return nodes
	}
	out := make([]harvester.ProxyNode, 0, len(nodes))
	for _, n := range nodes {
		// When enough confirmed >=15/15 Tier 0 nodes exist, keep measured slow (<15/15) nodes strictly in memory
		// while preserving Tier 0 nodes and custom/unmeasured country diversity on disk.
		if !isRouterBidirectionalTier0Node(n) && (n.SpeedMbps > 0 || n.UploadMbps > 0) && !strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom") {
			continue
		}
		out = append(out, n)
	}
	if len(out) < 3 {
		return nodes
	}
	return out
}

// collectGraceVerifiedNodes preserves previously session-verified nodes across 1 transient
// Stage 1A hiccup (dropping them once >=2 consecutive failures or tombstones are recorded).
func collectGraceVerifiedNodes(
	sessionRAMVerified, stage1E2E, stage1Browser []harvester.ProxyNode,
	stage1TCPDead, stage1Attempted map[string]struct{},
	curator *poolCurator,
) []harvester.ProxyNode {
	if len(sessionRAMVerified) == 0 {
		return nil
	}
	passedStage1 := make(map[string]struct{}, len(stage1E2E)+len(stage1Browser))
	for _, n := range stage1E2E {
		passedStage1[manager.NodeKey(n)] = struct{}{}
	}
	for _, n := range stage1Browser {
		passedStage1[manager.NodeKey(n)] = struct{}{}
	}
	var graceVerified []harvester.ProxyNode
	for _, n := range sessionRAMVerified {
		k := manager.NodeKey(n)
		if _, ok := passedStage1[k]; ok {
			continue
		}
		if config.IsCountryBanned(n.CountryCode) ||
			config.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(k) {
			continue
		}
		if len(stage1E2E) >= 2 {
			if n.PingMs > config.SoftMaxFallbackPingMs || isRouterSlowTurtle(n) {
				continue
			}
		} else if len(stage1E2E) >= 1 && n.PingMs > 1600 {
			continue
		}
		if curator != nil && curator.ShouldKeepExistingGrace(n) {
			graceVerified = append(graceVerified, n)
			continue
		}
		if _, tcpDead := stage1TCPDead[k]; !tcpDead {
			if _, wasAtt := stage1Attempted[k]; !wasAtt {
				graceVerified = append(graceVerified, n)
			}
		}
	}
	return graceVerified
}

func markCustomAliveNodes(nodes []harvester.ProxyNode) []harvester.ProxyNode {
	for i := range nodes {
		nodes[i].IsAlive = true
		nodes[i].SourceURL = "custom"
	}
	return nodes
}
