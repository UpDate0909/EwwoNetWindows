package web

import (
	"fmt"
	"net/http"
	"strings"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/perf"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/tun"
	"ewwonet/internal/updater"
)

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	cfg := config.Get()
	var active *harvester.ProxyNode
	if s.pm != nil {
		active = s.pm.GetActiveNode()
	}
	var (
		scanning     bool
		warmupDone   bool
		warmupProg   int
		warmupStatus string
		ytStrat      string
		yt4k         bool
		ytMbps       float64
	)
	if s.router != nil {
		scanning, warmupDone, warmupProg, warmupStatus = s.router.GetWarmupState()
		ytStrat, yt4k, ytMbps = s.router.GetYouTubeStats()
	}
	var ytRouteSrc any = s.router
	if s.ytRouteProvider != nil {
		ytRouteSrc = s.ytRouteProvider
	}
	ytMediaRoute := resolveYouTubeMediaRoute(ytRouteSrc, cfg)
	tunRunning := s.tunMgr != nil && s.tunMgr.IsRunning()
	var tunStats tun.NetstackStats
	if s.tunMgr != nil {
		tunStats = s.tunMgr.Stats()
	}
	udpNodesVerified := 0
	agAllowedNodes := 0
	agCountriesCount := 0
	agPoolActive := false
	agPoolSpares := 0
	agPoolTarget := manager.AntigravityPoolTargetTotal
	agPoolUDP := false
	if s.pm != nil {
		udpNodesVerified = s.pm.VerifiedUDPCount()
		if agProvider, ok := any(s.pm).(interface {
			AntigravityAllowedSummary() (int, int)
		}); ok {
			agAllowedNodes, agCountriesCount = agProvider.AntigravityAllowedSummary()
		}
		if agPoolProvider, ok := any(s.pm).(interface {
			AntigravityPoolStats() (bool, int, int, bool)
		}); ok {
			agPoolActive, agPoolSpares, agPoolTarget, agPoolUDP = agPoolProvider.AntigravityPoolStats()
		}
	}
	hwSnap, _, _, _ := perf.Global().Snapshot()
	conflictSnap := s.getConflictStatus()
	autoTakeover := s.getAutoTakeoverConflicts()
	dnsSum := dns.DNSHealthSummary{Endpoints: []dns.DNSEndpointStatus{}}
	if s.router != nil && s.router.DNSHealth() != nil {
		dnsSum = s.router.DNSHealth().Summary()
	}
	autoSnap := collectAutonomyStatus(s.pm, s.router, udpNodesVerified, dnsSum)
	toolsSnap := collectTransportToolsSnapshot(s.router)
	readinessSnap := collectReadinessSnapshot(
		s.pm,
		s.router,
		cfg,
		active,
		scanning,
		warmupDone,
		autoSnap,
		agAllowedNodes,
		agPoolActive,
		conflictSnap,
	)

	var (
		activeCountry     string
		activeCountryName string
		activeFlag        string
		activeHost        string
		activeNode        string
		activeProto       string
		activePing        int
		activeSpeed       float64
		activeUploadSpeed float64
		egressIP          string
		egressCountry     string
		egressFlag        string
	)
	if active != nil {
		activeCountry = active.CountryCode
		activeCountryName = active.CountryName
		activeFlag = active.Flag
		activeHost = active.Host
		activeNode = fmt.Sprintf("%s:%d", active.Host, active.Port)
		activeProto = strings.ToUpper(active.Protocol)
		if active.PingMs > 0 {
			activePing = active.PingMs
		}
		if active.SpeedMbps > 0 {
			activeSpeed = active.SpeedMbps
		}
		if active.UploadMbps > 0 {
			activeUploadSpeed = active.UploadMbps
		}
		if active.EgressIP != "" {
			egressIP = active.EgressIP
			egressCountry = active.CountryCode
			egressFlag = active.Flag
		}
	}

	s.egressMu.RLock()
	if s.egressIP != "" {
		egressIP = s.egressIP
		egressCountry = s.egressCountry
		egressFlag = s.egressFlag
	}
	s.egressMu.RUnlock()

	var updSt updater.Status
	if u := s.getUpdater(); u != nil {
		updSt = u.StatusSnapshot()
	}

	payload := map[string]any{
		"version":                 config.Version,
		"update_available":        updSt.Available,
		"update_ready":            updSt.Ready,
		"update_checking":         updSt.Checking,
		"update_downloading":      updSt.Downloading,
		"update_installing":       updSt.Installing,
		"update_version":          updSt.Version,
		"update_notes":            updSt.Notes,
		"update_file_name":        updSt.FileName,
		"update_size_bytes":       updSt.FileSize,
		"update_error":            updSt.Error,
		"master_enabled":          cfg.MasterEnabled,
		"overseas_enabled":        cfg.OverseasEnabled,
		"tun_mode":                cfg.TunMode,
		"tun_running":             tunRunning,
		"proxy_browsers":          cfg.ProxyBrowsers,
		"proxy_apps":              cfg.ProxyApps,
		"auto_start":              cfg.AutoStart,
		"auto_arm":                cfg.AutoArm,
		"youtube_desync":          cfg.YouTubeDesync,
		"discord_desync":          cfg.DiscordDesync,
		"ai_routing":              cfg.AIRouting,
		"smart_auto_detect":       cfg.SmartAutoDetect,
		"auto_smart_dns":          cfg.AutoSmartDNS,
		"smart_dns_url":           cfg.SmartDNSURL,
		"active_doh_url":          dnsSum.ActiveDoHURL,
		"active_doh_ms":           dnsSum.ActiveDoHMs,
		"active_smart_dns":        dnsSum.ActiveSmartDNS,
		"active_smart_dns_ms":     dnsSum.ActiveSmartDNSMs,
		"alive_doh_count":         dnsSum.AliveDoHCount,
		"alive_smart_dns_count":   dnsSum.AliveSmartDNSCount,
		"auto_detected_count":     kb.CountAutoDetected(),
		"selected_country":        cfg.SelectedCountry,
		"active_country":          activeCountry,
		"active_country_name":     activeCountryName,
		"active_flag":             activeFlag,
		"active_host":             activeHost,
		"active_node":             activeNode,
		"active_proto":            activeProto,
		"active_ping":             activePing,
		"active_speed":            activeSpeed,
		"active_upload_speed":     activeUploadSpeed,
		"egress_ip":               egressIP,
		"egress_country":          egressCountry,
		"egress_flag":             egressFlag,
		"is_scanning":             scanning,
		"is_background_hunting":   readinessSnap.IsBackgroundHunting,
		"warmup_done":             warmupDone,
		"warmup_progress":         warmupProg,
		"warmup_status":           warmupStatus,
		"browser_nodes_count":     readinessSnap.BrowserNodesCount,
		"ai_nodes_count":          readinessSnap.AINodesCount,
		"ready_browser":           readinessSnap.ReadyBrowser,
		"ready_ai":                readinessSnap.ReadyAI,
		"ready_antigravity":       readinessSnap.ReadyAntigravity,
		"readiness_reason":        readinessSnap.ReadinessReason,
		"direct_apps_cnt":         len(cfg.DirectApps),
		"bytes_up":                desync.FormatBytes(desync.GetBytesUp() + tunStats.BytesUp),
		"bytes_down":              desync.FormatBytes(desync.GetBytesDown() + tunStats.BytesDown),
		"active_udp":              tunStats.ActiveUDP,
		"total_udp":               tunStats.TotalUDP,
		"udp_tun_supported":       true,
		"udp_nodes_verified":      autoSnap.UDPVerified,
		"udp_nodes_target":        autoSnap.UDPTarget,
		"desync_pool_count":       autoSnap.DesyncPool,
		"desync_target_count":     autoSnap.DesyncTarget,
		"ai_clean_nodes":          autoSnap.AIClean,
		"cf_clean_nodes":          autoSnap.CFClean,
		"doh_alive_count":         autoSnap.DoHAlive,
		"smartdns_alive_count":    autoSnap.SmartDNSAlive,
		"fast_speed_nodes":        autoSnap.FastSpeedNodes,
		"min_speed_target_mbps":   autoSnap.MinSpeedTargetMbps,
		"min_upload_target_mbps":  autoSnap.MinUploadTargetMbps,
		"tier0_pool_count":        autoSnap.Tier0PoolCount,
		"comfort_pool_count":      autoSnap.ComfortPoolCount,
		"emergency_pool_count":    autoSnap.EmergencyPoolCount,
		"gemini_region_protected": true,
		"youtube_strategy":             ytStrat,
		"youtube_4k_capable":           yt4k,
		"youtube_speed_mbps":           ytMbps,
		"youtube_media_route":          ytMediaRoute,
		"priority_countries":           cfg.PriorityCountries,
		"blacklist_countries":          cfg.BlacklistCountries,
		"antigravity_allowed_nodes":    agAllowedNodes,
		"antigravity_countries_count":  agCountriesCount,
		"antigravity_ready":            agAllowedNodes > 0,
		"antigravity_pool_active":      agPoolActive,
		"antigravity_pool_spares":      agPoolSpares,
		"antigravity_pool_target":      agPoolTarget,
		"antigravity_pool_udp":         agPoolUDP,
		"gateway_rtt_ms":               hwSnap.RouterRTTMS,
		"link_type":                    hwSnap.LinkType,
		"active_conflict_tools":        conflictSnap.ActiveTools,
		"dead_tails_present":           conflictSnap.DeadTailsPresent,
		"antigravity_restart_required": conflictSnap.AntigravityRestartRequired,
		"last_conflict_cleanup":        conflictSnap.LastCleanupSummary,
		"compat_relay_ports":           conflictSnap.CompatRelayPorts,
		"compat_blocked_apps":          conflictSnap.CompatBlockedApps,
		"auto_takeover_conflicts":      autoTakeover,
		"tgws_ready":                   toolsSnap.TGWSReady,
		"tgws_active_conns":            toolsSnap.TGWSActiveConns,
		"tgws_ping_ms":                 toolsSnap.TGWSPingMs,
		"tgws_error":                   toolsSnap.TGWSError,
		"masque_ready":                 toolsSnap.MASQUEReady,
		"masque_mode":                  toolsSnap.MASQUEMode,
		"masque_ping_ms":               toolsSnap.MASQUEPingMs,
		"masque_error":                 toolsSnap.MASQUEError,
		"channel_tools":                toolsSnap.ChannelTools,
	}
	writeJSON(w, http.StatusOK, payload)
}
