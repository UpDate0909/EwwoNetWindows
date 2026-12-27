package web

import (
	"fmt"
	"reflect"
	"strings"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/router"
)

type autonomyStatsProvider interface {
	GetAutonomyStats() (desyncPoolCount int, desyncTarget int, udpTarget int, aiCleanCount int, dohAliveCount int, smartDNSAliveCount int)
}

type capabilitySummaryProvider interface {
	CapabilitySummary() (udpVerified int, cfClean int, aiClean int)
}

type speedSummaryProvider interface {
	SpeedSummary() (fast15Count int, measuredCount int)
}

type bidirectionalSpeedSummaryProvider interface {
	BidirectionalSpeedSummary() (tier0Count, emergencyCount, measuredCount int)
}

type comfortSpeedSummaryProvider interface {
	ComfortSpeedSummary() (tier0Count, comfortCount, emergencyCount int)
}

type speedStatsProvider interface {
	GetSpeedStats() (fastSpeedNodes int, minSpeedTarget float64)
}

type bidirectionalSpeedStatsProvider interface {
	GetBidirectionalSpeedStats() (tier0Nodes, emergencyNodes int, minDownMbps, minUpMbps float64)
}

type dnsHealthProvider interface {
	DNSHealth() *dns.DNSHealthManager
}

type readinessCountsProvider interface {
	ReadinessCounts() (browserNodes int, aiNodes int)
}

type routerReadinessCountsProvider interface {
	GetReadinessCounts() (browserNodes int, aiNodes int)
}

type backgroundHuntingProvider interface {
	IsBackgroundHunting() bool
}

type laneHealthProvider interface {
	GetLaneHealthSnapshot() (browserOK, aiOK, agOK bool, reason string)
}

type youtubeMediaRouteProvider interface {
	GetYouTubeMediaRoute() string
}

type transportToolsProvider interface {
	GetTransportToolsSnapshot() router.TransportToolsSnapshot
}

func collectTransportToolsSnapshot(routerAny any) router.TransportToolsSnapshot {
	snap := router.TransportToolsSnapshot{
		ChannelTools: []router.ChannelToolSnapshot{},
	}
	if isNilInterfaceValue(routerAny) {
		return snap
	}
	if tp, ok := routerAny.(transportToolsProvider); ok {
		got := tp.GetTransportToolsSnapshot()
		if got.ChannelTools == nil {
			got.ChannelTools = []router.ChannelToolSnapshot{}
		}
		return got
	}
	return snap
}

func resolveYouTubeMediaRoute(routerAny any, cfg config.AppConfig) string {
	if !isNilInterfaceValue(routerAny) {
		if ytProv, ok := routerAny.(youtubeMediaRouteProvider); ok {
			if route := strings.TrimSpace(ytProv.GetYouTubeMediaRoute()); route != "" {
				return route
			}
		}
	}
	if cfg.YouTubeDesync {
		return "desync"
	}
	return "direct"
}

type readinessStatusSnapshot struct {
	IsBackgroundHunting bool
	BrowserNodesCount   int
	AINodesCount        int
	ReadyBrowser        bool
	ReadyAI             bool
	ReadyAntigravity    bool
	ReadinessReason     string
}

func hasActiveAGConflict(activeTools []string) bool {
	for _, raw := range activeTools {
		lower := strings.ToLower(strings.TrimSpace(raw))
		if lower == "" {
			continue
		}
		if lower == "ag" ||
			strings.HasPrefix(lower, "ag_") ||
			strings.HasPrefix(lower, "ag ") ||
			strings.HasPrefix(lower, "ag-") ||
			strings.Contains(lower, "ag tool") ||
			strings.Contains(lower, "ag unlocker") ||
			strings.Contains(lower, "ag_dns") ||
			strings.Contains(lower, "antigravity") ||
			strings.Contains(lower, "nekobox") ||
			strings.Contains(lower, "nekoray") ||
			strings.Contains(lower, "sing-box") {
			return true
		}
	}
	return false
}

func computeFallbackReadinessCounts(
	pm *manager.ProtocolManager,
	cfg config.AppConfig,
	active *harvester.ProxyNode,
	autoSnap autonomyStatusSnapshot,
) (browserNodes int, aiNodes int) {
	if pm == nil {
		return 0, 0
	}

	customRaw := make(map[string]struct{}, len(cfg.CustomProxies))
	customCanon := make(map[string]struct{}, len(cfg.CustomProxies))
	customHP := make(map[string]struct{}, len(cfg.CustomProxies))
	for _, raw := range cfg.CustomProxies {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		customRaw[trimmed] = struct{}{}
		if parsed, err := harvester.ParseProxyLine(trimmed); err == nil && parsed != nil && strings.TrimSpace(parsed.Host) != "" && parsed.Port > 0 {
			customCanon[canonicalProxyKey(parsed.Protocol, parsed.Host, parsed.Port)] = struct{}{}
			customHP[fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(parsed.Host)), parsed.Port)] = struct{}{}
		}
	}

	pool := pm.GetNodes()
	candidates := make([]harvester.ProxyNode, 0, len(pool)+1)
	candidates = append(candidates, pool...)
	activeID := ""
	activeCanon := ""
	if active != nil {
		activeID = strings.TrimSpace(active.ID)
		activeCanon = canonicalProxyKey(active.Protocol, active.Host, active.Port)
		candidates = append(candidates, *active)
	}

	seen := make(map[string]struct{}, len(candidates))
	for _, n := range candidates {
		host := strings.TrimSpace(n.Host)
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		if host == "" || n.Port <= 0 || n.Port > 65535 || !n.IsAlive {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if cc == "" && (n.Remark != "" || n.RawURL != "" || host != "") {
			cc, _, _ = checker.InferCountry(n.Remark, host, n.RawURL)
		}
		if cfg.IsCountryBanned(cc) || checker.IsBannedNode(cc, host, n.Remark) {
			continue
		}
		id := strings.TrimSpace(n.ID)
		if checker.Tombstones.IsTombstoned(host) || (id != "" && checker.Tombstones.IsTombstoned(id)) {
			continue
		}

		canon := canonicalProxyKey(proto, host, n.Port)
		dedupKey := id
		if dedupKey == "" {
			dedupKey = canon
		}
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		hp := fmt.Sprintf("%s:%d", strings.ToLower(host), n.Port)
		isCustom := strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom")
		if !isCustom && strings.TrimSpace(n.RawURL) != "" {
			_, isCustom = customRaw[strings.TrimSpace(n.RawURL)]
		}
		if !isCustom {
			_, isCustom = customCanon[canon]
		}
		if !isCustom {
			_, isCustom = customHP[hp]
		}
		if proto == "http" && !strings.EqualFold(strings.TrimSpace(n.Security), "tls") && !isCustom {
			continue
		}

		isActive := active != nil && ((id != "" && activeID != "" && id == activeID) || (canon != "" && canon == activeCanon))
		if n.E2EVerified || n.BrowserVerified || isActive || isCustom {
			browserNodes++
		}
		if (n.CFClean != nil && *n.CFClean) || (config.IsAntigravityCountryAllowed(cc) && n.AIVerified && (n.CFClean == nil || *n.CFClean)) {
			aiNodes++
		}
	}

	if autoSnap.AIClean > aiNodes {
		aiNodes = autoSnap.AIClean
	}
	return browserNodes, aiNodes
}

func collectReadinessSnapshot(
	pmAny, routerAny any,
	cfg config.AppConfig,
	active *harvester.ProxyNode,
	scanning, warmupDone bool,
	autoSnap autonomyStatusSnapshot,
	agAllowedNodes int,
	agPoolActive bool,
	conflictSnap ConflictStatusSnapshot,
) readinessStatusSnapshot {
	isBackgroundHunting := scanning && warmupDone
	if !isNilInterfaceValue(routerAny) {
		if bgProv, ok := routerAny.(backgroundHuntingProvider); ok {
			isBackgroundHunting = bgProv.IsBackgroundHunting()
		}
	}

	browserNodesCount := 0
	aiNodesCount := 0
	gotCounts := false
	if !isNilInterfaceValue(pmAny) {
		if rcProv, ok := pmAny.(readinessCountsProvider); ok {
			browserNodesCount, aiNodesCount = rcProv.ReadinessCounts()
			gotCounts = true
		}
	}
	if !isNilInterfaceValue(routerAny) {
		if rrcProv, ok := routerAny.(routerReadinessCountsProvider); ok {
			rb, ra := rrcProv.GetReadinessCounts()
			if !gotCounts {
				browserNodesCount, aiNodesCount = rb, ra
				gotCounts = true
			} else {
				if rb > browserNodesCount {
					browserNodesCount = rb
				}
				if ra > aiNodesCount {
					aiNodesCount = ra
				}
			}
		}
	}
	if !gotCounts {
		var pm *manager.ProtocolManager
		if !isNilInterfaceValue(pmAny) {
			pm, _ = pmAny.(*manager.ProtocolManager)
		}
		browserNodesCount, aiNodesCount = computeFallbackReadinessCounts(pm, cfg, active, autoSnap)
	}

	laneBrowserOK := true
	laneAIOK := true
	laneAGOK := true
	laneReason := ""
	if !isNilInterfaceValue(routerAny) {
		if lhProv, ok := routerAny.(laneHealthProvider); ok {
			laneBrowserOK, laneAIOK, laneAGOK, laneReason = lhProv.GetLaneHealthSnapshot()
		}
	}
	if cfg.OverseasEnabled && active == nil && !isNilInterfaceValue(pmAny) {
		if _, isRealPM := pmAny.(*manager.ProtocolManager); isRealPM {
			laneBrowserOK = false
			laneAIOK = false
			laneAGOK = false
			if strings.TrimSpace(laneReason) == "" {
				laneReason = "Активный зарубежный шлюз не выбран"
			}
		}
	}

	readyBrowser := cfg.MasterEnabled && browserNodesCount > 0 && (warmupDone || browserNodesCount >= 3) && laneBrowserOK
	readyAI := cfg.MasterEnabled && cfg.OverseasEnabled && cfg.AIRouting && aiNodesCount > 0 && laneAIOK
	readyAntigravity := cfg.MasterEnabled && cfg.OverseasEnabled && cfg.AIRouting &&
		(agPoolActive || agAllowedNodes > 0) &&
		!conflictSnap.AntigravityRestartRequired &&
		!hasActiveAGConflict(conflictSnap.ActiveTools) &&
		laneAGOK

	readinessReason := ""
	if cfg.MasterEnabled && (!readyBrowser || !readyAI || !readyAntigravity) {
		switch {
		case conflictSnap.AntigravityRestartRequired:
			readinessReason = "Перезапустите Antigravity IDE для применения прокси"
		case hasActiveAGConflict(conflictSnap.ActiveTools):
			var tools []string
			for _, t := range conflictSnap.ActiveTools {
				if trimmed := strings.TrimSpace(t); trimmed != "" {
					tools = append(tools, trimmed)
				}
			}
			if len(tools) > 0 {
				readinessReason = "Конфликт внешнего прокси: " + strings.Join(tools, ", ")
			} else {
				readinessReason = "Конфликт внешнего прокси"
			}
		case strings.TrimSpace(laneReason) != "":
			readinessReason = strings.TrimSpace(laneReason)
		case !cfg.OverseasEnabled:
			readinessReason = "Зарубежный туннель отключён"
		case !cfg.AIRouting:
			readinessReason = "Маршрутизация ИИ отключена"
		default:
			readinessReason = "Ожидание проверки узлов"
		}
	}

	return readinessStatusSnapshot{
		IsBackgroundHunting: isBackgroundHunting,
		BrowserNodesCount:   browserNodesCount,
		AINodesCount:        aiNodesCount,
		ReadyBrowser:        readyBrowser,
		ReadyAI:             readyAI,
		ReadyAntigravity:    readyAntigravity,
		ReadinessReason:     readinessReason,
	}
}

type autonomyStatusSnapshot struct {
	UDPVerified         int
	UDPTarget           int
	DesyncPool          int
	DesyncTarget        int
	CFClean             int
	AIClean             int
	DoHAlive            int
	SmartDNSAlive       int
	FastSpeedNodes      int
	MinSpeedTargetMbps  float64
	MinUploadTargetMbps float64
	Tier0PoolCount      int
	ComfortPoolCount    int
	EmergencyPoolCount  int
}

func countBidirectionalPoolNodes(nodes []harvester.ProxyNode) (tier0Count, emergencyCount int) {
	if len(nodes) == 0 {
		return 0, 0
	}
	minDown := config.TargetMinSpeedMbps
	if minDown <= 0 {
		minDown = 15.0
	}
	minUp := config.TargetMinUploadMbps
	if minUp <= 0 {
		minUp = 15.0
	}
	minEmergency := config.EmergencyMinSpeedMbps
	if minEmergency <= 0 {
		minEmergency = 1.5
	}
	maxTier0Ping := config.Tier0MaxPingMs
	if maxTier0Ping <= 0 {
		maxTier0Ping = 500
	}
	cfg := config.Get()
	seen := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		host := strings.TrimSpace(n.Host)
		if !n.IsAlive || host == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if cc == "" && (n.Remark != "" || n.RawURL != "" || host != "") {
			cc, _, _ = checker.InferCountry(n.Remark, host, n.RawURL)
		}
		if cfg.IsCountryBanned(cc) ||
			cfg.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(cc, n.EntryCountry, host, n.Remark) {
			continue
		}
		key := manager.NodeKey(n)
		if checker.Tombstones.IsTombstoned(host) || checker.Tombstones.IsTombstoned(key) {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		isTurtle := (n.SpeedMbps > 0 && n.SpeedMbps < minEmergency) || (n.UploadMbps > 0 && n.UploadMbps < minEmergency)
		if n.SpeedMbps >= minDown && n.UploadMbps >= minUp && n.PingMs > 0 && n.PingMs <= maxTier0Ping {
			tier0Count++
		} else if !isTurtle && n.SpeedMbps >= minEmergency {
			emergencyCount++
		}
	}
	return tier0Count, emergencyCount
}

func countComfortPoolNodes(nodes []harvester.ProxyNode) int {
	if len(nodes) == 0 {
		return 0
	}
	cfg := config.Get()
	seen := make(map[string]struct{}, len(nodes))
	comfortCount := 0
	for _, n := range nodes {
		host := strings.TrimSpace(n.Host)
		if !n.IsAlive || host == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if cc == "" && (n.Remark != "" || n.RawURL != "" || host != "") {
			cc, _, _ = checker.InferCountry(n.Remark, host, n.RawURL)
		}
		if cfg.IsCountryBanned(cc) ||
			cfg.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(cc, n.EntryCountry, host, n.Remark) {
			continue
		}
		key := manager.NodeKey(n)
		if checker.Tombstones.IsTombstoned(host) || checker.Tombstones.IsTombstoned(key) {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if !isBidirectionalTier0StatusNode(n) && manager.IsComfortNode(n) {
			comfortCount++
		}
	}
	return comfortCount
}

func isBidirectionalTier0StatusNode(n harvester.ProxyNode) bool {
	minDown := config.TargetMinSpeedMbps
	if minDown <= 0 {
		minDown = 15.0
	}
	minUp := config.TargetMinUploadMbps
	if minUp <= 0 {
		minUp = 15.0
	}
	maxTier0Ping := config.Tier0MaxPingMs
	if maxTier0Ping <= 0 {
		maxTier0Ping = 500
	}
	return n.SpeedMbps >= minDown && n.UploadMbps >= minUp && n.PingMs > 0 && n.PingMs <= maxTier0Ping
}

func isNilInterfaceValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

func collectAutonomyStatus(pmAny, routerAny any, udpVerifiedBase int, dnsSum dns.DNSHealthSummary) autonomyStatusSnapshot {
	snap := autonomyStatusSnapshot{
		UDPVerified:         udpVerifiedBase,
		UDPTarget:           config.TargetUDPNodes,
		DesyncTarget:        config.TargetDesyncPoolSize,
		DoHAlive:            dnsSum.AliveDoHCount,
		SmartDNSAlive:       dnsSum.AliveSmartDNSCount,
		MinSpeedTargetMbps:  config.TargetMinSpeedMbps,
		MinUploadTargetMbps: config.TargetMinUploadMbps,
	}
	if snap.UDPTarget <= 0 {
		snap.UDPTarget = 8
	}
	if snap.DesyncTarget <= 0 {
		snap.DesyncTarget = 20
	}
	if snap.MinSpeedTargetMbps <= 0 {
		snap.MinSpeedTargetMbps = 15.0
	}
	if snap.MinUploadTargetMbps <= 0 {
		snap.MinUploadTargetMbps = 15.0
	}

	if !isNilInterfaceValue(routerAny) && snap.DoHAlive == 0 && snap.SmartDNSAlive == 0 {
		if dhProv, ok := routerAny.(dnsHealthProvider); ok && dhProv.DNSHealth() != nil {
			dhSum := dhProv.DNSHealth().Summary()
			snap.DoHAlive = dhSum.AliveDoHCount
			snap.SmartDNSAlive = dhSum.AliveSmartDNSCount
		}
	}

	gotBidirPM := false
	if !isNilInterfaceValue(pmAny) {
		if capProv, ok := pmAny.(capabilitySummaryProvider); ok {
			udpCap, cfClean, aiClean := capProv.CapabilitySummary()
			if udpCap > snap.UDPVerified {
				snap.UDPVerified = udpCap
			}
			snap.CFClean = cfClean
			snap.AIClean = aiClean
		}
		if spdProv, ok := pmAny.(speedSummaryProvider); ok {
			fast15, _ := spdProv.SpeedSummary()
			snap.FastSpeedNodes = fast15
		}
		if bsp, ok := pmAny.(bidirectionalSpeedSummaryProvider); ok {
			t0, em, _ := bsp.BidirectionalSpeedSummary()
			snap.Tier0PoolCount = t0
			snap.EmergencyPoolCount = em
			gotBidirPM = true
		}
		if csp, ok := pmAny.(comfortSpeedSummaryProvider); ok {
			t0c, cc, _ := csp.ComfortSpeedSummary()
			if !gotBidirPM || t0c > snap.Tier0PoolCount {
				snap.Tier0PoolCount = t0c
			}
			snap.ComfortPoolCount = cc
		}
	}

	gotBidirRouter := false
	if !isNilInterfaceValue(routerAny) {
		if autoProv, ok := routerAny.(autonomyStatsProvider); ok {
			dp, dt, ut, ac, dohC, sdnsC := autoProv.GetAutonomyStats()
			snap.DesyncPool = dp
			if dt > 0 {
				snap.DesyncTarget = dt
			}
			if ut > 0 {
				snap.UDPTarget = ut
			}
			if ac > 0 || snap.AIClean == 0 {
				snap.AIClean = ac
			}
			if dohC > 0 {
				snap.DoHAlive = dohC
			}
			if sdnsC > 0 {
				snap.SmartDNSAlive = sdnsC
			}
		}
		if spProv, ok := routerAny.(speedStatsProvider); ok {
			fastSpd, minSpd := spProv.GetSpeedStats()
			if fastSpd > snap.FastSpeedNodes {
				snap.FastSpeedNodes = fastSpd
			}
			if minSpd > 0 {
				snap.MinSpeedTargetMbps = minSpd
			}
		}
		if bsp, ok := routerAny.(bidirectionalSpeedStatsProvider); ok {
			t0, em, minDown, minUp := bsp.GetBidirectionalSpeedStats()
			if !gotBidirPM || t0 > snap.Tier0PoolCount {
				snap.Tier0PoolCount = t0
			}
			if !gotBidirPM || em > snap.EmergencyPoolCount {
				snap.EmergencyPoolCount = em
			}
			if minDown > 0 {
				snap.MinSpeedTargetMbps = minDown
			}
			if minUp > 0 {
				snap.MinUploadTargetMbps = minUp
			}
			gotBidirRouter = true
		}
	}

	if !gotBidirPM && !gotBidirRouter && !isNilInterfaceValue(pmAny) {
		if np, ok := pmAny.(interface{ GetNodes() []harvester.ProxyNode }); ok {
			nodes := np.GetNodes()
			snap.Tier0PoolCount, snap.EmergencyPoolCount = countBidirectionalPoolNodes(nodes)
			snap.ComfortPoolCount = countComfortPoolNodes(nodes)
		}
	} else if snap.ComfortPoolCount == 0 && !isNilInterfaceValue(pmAny) {
		if csp, ok := pmAny.(comfortSpeedSummaryProvider); ok {
			_, cc, _ := csp.ComfortSpeedSummary()
			snap.ComfortPoolCount = cc
		} else if np, ok := pmAny.(interface{ GetNodes() []harvester.ProxyNode }); ok {
			snap.ComfortPoolCount = countComfortPoolNodes(np.GetNodes())
		}
	}

	return snap
}
