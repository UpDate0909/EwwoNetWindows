package router

import (
	"context"
	"errors"
	"math"
	"net"
	"runtime"
	"strings"
	"time"
	"ewwonet/internal/autodetect"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/amneziawg"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/tun"
)

// SetWarmupState updates the real warmup/scan progress reported by /api/status.
// Once initial warmup finishes (done == true), warmupDone remains permanently true
// across subsequent background hunting waves and periodic re-scans (never reverting to Orange).
func (r *Router) SetWarmupState(scanning, done bool, progress int, status string) {
	if r == nil {
		return
	}
	if progress < 0 {
		progress = 0
	}
	if progress > 100 {
		progress = 100
	}
	if done {
		r.hasCompletedInitialWarmup.Store(true)
	}
	initialDone := r.hasCompletedInitialWarmup.Load()
	effectiveDone := done || initialDone
	r.backgroundHunting.Store(initialDone && scanning)

	r.warmupMu.Lock()
	r.isScanning = scanning
	r.warmupDone = effectiveDone
	if !initialDone || done || progress > r.warmupProgress {
		r.warmupProgress = progress
	}
	r.warmupStatus = status
	r.warmupMu.Unlock()
}

// IsScanning reports whether WarmupNodes is currently executing.
func (r *Router) IsScanning() bool {
	return r != nil && r.scanningAtom.Load()
}

// IsBackgroundHunting reports whether initial browser readiness has completed while
// background waves or re-scans are still actively hunting additional nodes/countries.
func (r *Router) IsBackgroundHunting() bool {
	return r != nil && r.backgroundHunting.Load()
}

// GetReadinessCounts returns real measured dialable browser-capable and AI-capable node counts.
func (r *Router) GetReadinessCounts() (browserNodes int, aiNodes int) {
	if r == nil || r.pm == nil {
		return 0, 0
	}
	return r.pm.ReadinessCounts()
}

// GetWarmupState returns the current scanning/warmup state.
func (r *Router) GetWarmupState() (scanning, done bool, progress int, status string) {
	if r == nil {
		return false, false, 0, ""
	}
	r.warmupMu.RLock()
	defer r.warmupMu.RUnlock()
	return r.isScanning, r.warmupDone, r.warmupProgress, r.warmupStatus
}

// GetYouTubeStats returns real measured YouTube desync strategy, 4K capability, and speed in Mbps.
// Unmeasured speed defaults strictly to 0.
func (r *Router) GetYouTubeStats() (strategy string, capable4k bool, speedMbps float64) {
	if v := r.ytStrategyName.Load(); v != nil {
		if s, ok := v.(string); ok {
			strategy = s
		}
	}
	capable4k = r.yt4kCapable.Load()
	speedMbps = math.Float64frombits(r.ytSpeedBits.Load())
	return strategy, capable4k, speedMbps
}

func (r *Router) hasFastMediaNodes() bool {
	return r.hasFastMediaNodesForOS(runtime.GOOS)
}

func (r *Router) hasFastMediaNodesForOS(goos string) bool {
	if r == nil || r.pm == nil {
		return false
	}
	if fm, ok := any(r.pm).(fastMediaCapable); ok {
		return fm.HasFastMediaNodes(10.0)
	}
	for _, n := range r.pm.ListCandidateNodesDiverse(16, nil) {
		if n.SpeedMbps >= 10.0 {
			return true
		}
	}
	return false
}

func (r *Router) isYouTubeMediaOverseasActive(cfg config.AppConfig) bool {
	if r == nil || !cfg.MasterEnabled || !cfg.YouTubeDesync || !cfg.OverseasEnabled {
		return false
	}
	until := r.youtubeMediaOverseasUntil.Load()
	if until <= 0 || time.Now().UnixNano() >= until {
		return false
	}
	return r.hasFastMediaNodes()
}

func (r *Router) activateYouTubeMediaOverseas() {
	if r == nil {
		return
	}
	cfg := config.Get()
	if !cfg.MasterEnabled || !cfg.OverseasEnabled || !r.hasFastMediaNodes() {
		return
	}
	r.youtubeMediaOverseasUntil.Store(time.Now().Add(youtubeMediaOverseasTTL).UnixNano())
}

// GetYouTubeMediaRoute returns the active adaptive media route for YouTube streaming CDNs:
// "overseas_fast" when global video desync failures or TSPU throttling triggered fast overseas nodes
// (or on kernel-less Android with healthy overseas nodes),
// "desync" when YouTube desync is enabled, or "direct" when YouTube desync is disabled.
func (r *Router) GetYouTubeMediaRoute() string {
	k := desync.GlobalKernelEngine()
	return r.getYouTubeMediaRouteForOS(runtime.GOOS, k != nil && k.IsActive())
}

func (r *Router) getYouTubeMediaRouteForOS(goos string, kernelActive bool) string {
	cfg := config.Get()
	if !cfg.YouTubeDesync {
		return "direct"
	}
	if r == nil {
		return "desync"
	}
	if !kernelActive && cfg.MasterEnabled && cfg.OverseasEnabled &&
		r.isDesyncTargetInCooldown("www.youtube.com", kernelActive) && r.hasHealthyOverseasForMobile() {
		return "overseas_fast"
	}
	if r.isYouTubeMediaOverseasActive(cfg) {
		return "overseas_fast"
	}
	return "desync"
}

func (r *Router) recordYouTubeSpeed(targetLabel string, bytesDown int64, elapsed time.Duration, fromDirectDesync bool) {
	if r == nil {
		return
	}
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetLabel)), "."), "[]")
	if !dns.IsGoogleVideoDomain(clean) {
		return
	}
	if bytesDown < 32*1024 || elapsed <= 0 {
		return
	}
	secs := elapsed.Seconds()
	if secs <= 0 {
		return
	}
	mbps := (float64(bytesDown) * 8.0) / secs / 1_000_000.0
	if mbps <= 0 {
		return
	}
	r.ytSpeedBits.Store(math.Float64bits(mbps))
	r.yt4kCapable.Store(mbps >= 15.0)

	if !fromDirectDesync {
		return
	}
	if mbps >= 10.0 {
		r.youtubeMediaOverseasUntil.Store(0)
		r.youtubeGlobalFailMu.Lock()
		r.youtubeGlobalFails = nil
		r.youtubeGlobalFailMu.Unlock()
		return
	}
	throttled := (bytesDown >= 64*1024 && elapsed >= 1500*time.Millisecond && mbps < 5.0) ||
		(bytesDown >= 32*1024 && elapsed >= 3*time.Second && mbps < 2.5)
	if throttled {
		r.activateYouTubeMediaOverseas()
	}
}

func (r *Router) getStrategy(cfg config.AppConfig) desync.Strategy {
	if r != nil && r.strategyPool != nil {
		if active := r.strategyPool.Active(); active.Name != "" {
			return active
		}
	}
	if r != nil {
		r.strategyMu.RLock()
		strat := r.activeStrategy
		r.strategyMu.RUnlock()
		if strat.Name != "" {
			return strat
		}
	}
	return desync.PresetToStrategy(cfg.DesyncPreset)
}

func (r *Router) getStrategyForDomain(cfg config.AppConfig, domain string) desync.Strategy {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if clean != "" {
		if rec, ok := kb.Lookup(clean); ok && rec.RoutingPolicy == "desync" && !rec.IsLocked {
			if wantName := strings.TrimSpace(rec.OptimalParams["desync_strategy"]); wantName != "" {
				if r != nil && r.strategyPool != nil {
					for _, s := range r.strategyPool.List() {
						if s.Name == wantName {
							return s
						}
					}
				}
				for _, s := range desync.DefaultStrategies() {
					if s.Name == wantName {
						return s
					}
				}
			}
		}
	}
	return r.getStrategy(cfg)
}

// StrategyPool returns the router's live 31-strategy (1 active + 30 hot backups) desync pool manager.
func (r *Router) StrategyPool() *desync.StrategyPoolManager {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	sp := r.strategyPool
	r.mu.RUnlock()
	return sp
}

// SetManageKernelDPI controls whether Router starts and manages the elevated WinDivert 2.2 engine.
// Must remain false in unit tests and non-admin / isolated runs.
func (r *Router) SetManageKernelDPI(enabled bool) {
	if r == nil {
		return
	}
	r.manageKernelDPI.Store(enabled)
}

// ReconcileKernelDPI aligns the elevated WinDivert 2.2 engine with current runtime configuration.
func (r *Router) ReconcileKernelDPI(cfg config.AppConfig) {
	if r == nil || !r.manageKernelDPI.Load() {
		return
	}
	r.kernelSyncMu.Lock()
	defer r.kernelSyncMu.Unlock()

	sp := r.StrategyPool()
	k := desync.GlobalKernelEngine()
	want := cfg.MasterEnabled && cfg.YouTubeDesync
	if !want || k == nil {
		if k != nil {
			_ = k.Stop()
		}
		if sp != nil {
			sp.SetKernelEnabled(false)
		}
		return
	}

	physIf := tun.GetPhysicalInterfaceIndex()
	if physIf == 0 {
		if _, idx, err := tun.GetPhysicalDefaultGateway(); err == nil && idx != 0 {
			physIf = idx
		}
	}

	strat := r.getStrategy(cfg)
	if !strat.IsKernelStrategy() {
		if kStrats := desync.KernelStrategies(); len(kStrats) > 0 {
			strat = kStrats[0]
		}
	}

	if err := k.Start(physIf, strat); err != nil {
		diag.Log("ROUTER", "WinDivert 2.2 kernel DPI engine unavailable (%v); continuing with socket desync + fast proxy fallback", err)
		if sp != nil {
			sp.SetKernelEnabled(false)
		}
		return
	}

	k.SetActiveStrategy(strat)
	for _, baseDom := range []string{
		"youtube.com",
		"www.youtube.com",
		"m.youtube.com",
		"youtu.be",
		"googlevideo.com",
		"ytimg.com",
		"i.ytimg.com",
		"ggpht.com",
		"youtubei.googleapis.com",
	} {
		k.AllowTargetDomain(baseDom)
	}
	if sp != nil {
		sp.SetKernelEnabled(true)
	}
	if r.pm != nil {
		r.syncKernelExcludedProxyIPs(r.pm.GetNodes())
	}
	diag.Log("ROUTER", "WinDivert 2.2 kernel DPI engine active on ifIndex=%d (strategy=%s)", physIf, strat.Name)
}

func (r *Router) allowKernelTarget(targetAddr, targetLabel string) {
	if r == nil || !r.manageKernelDPI.Load() {
		return
	}
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetLabel)), ".")
	if clean != "" && (dns.IsLocalOrLAN(clean) || dns.IsRussianDomain(clean) || dns.IsConnectivityCheckDomain(clean)) {
		return
	}
	k := desync.GlobalKernelEngine()
	if k == nil || !k.IsActive() {
		return
	}
	if clean != "" {
		k.AllowTargetDomain(clean)
	}
	host := strings.TrimSpace(targetAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		k.AllowTargetIP(ip)
	}
}

func (r *Router) syncKernelExcludedProxyIPs(nodes []harvester.ProxyNode) {
	if r == nil || !r.manageKernelDPI.Load() {
		return
	}
	k := desync.GlobalKernelEngine()
	if k == nil {
		return
	}
	seen := make(map[string]struct{}, len(nodes)+8)
	ips := make([]net.IP, 0, len(nodes)+8)
	addIPStr := func(raw string) {
		trimmed := strings.Trim(strings.TrimSpace(raw), "[]")
		if h, _, err := net.SplitHostPort(trimmed); err == nil {
			trimmed = strings.Trim(h, "[]")
		}
		if ip := net.ParseIP(trimmed); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				s := ip4.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					ips = append(ips, ip4)
				}
			}
		}
	}
	for _, n := range nodes {
		addIPStr(n.Host)
	}
	for _, ep := range amneziawg.CollectActiveEndpointIPs() {
		addIPStr(ep)
	}
	k.SetExcludedProxyIPs(ips)
}

// GetAutonomyStats returns real measured subsystem pool counts and target quotas for telemetry.
func (r *Router) GetAutonomyStats() (desyncPoolCount int, desyncTarget int, udpTarget int, aiCleanCount int, dohAliveCount int, smartDNSAliveCount int) {
	desyncTarget = config.TargetDesyncPoolSize
	if desyncTarget <= 0 {
		desyncTarget = 31
	}
	udpTarget = config.TargetUDPNodes
	if udpTarget <= 0 {
		udpTarget = 8
	}
	if r == nil {
		return 0, desyncTarget, udpTarget, 0, 0, 0
	}

	r.mu.RLock()
	sp := r.strategyPool
	pm := r.pm
	dh := r.dnsHealth
	r.mu.RUnlock()

	if sp != nil {
		desyncPoolCount = sp.Count()
		if t := sp.TargetCount(); t > 0 {
			desyncTarget = t
		}
	}
	if pm != nil {
		_, _, aiCleanCount = pm.CapabilitySummary()
	}
	if dh != nil {
		sum := dh.Summary()
		dohAliveCount = sum.AliveDoHCount
		smartDNSAliveCount = sum.AliveSmartDNSCount
	}
	return desyncPoolCount, desyncTarget, udpTarget, aiCleanCount, dohAliveCount, smartDNSAliveCount
}

// GetSpeedStats returns the count of alive pool nodes verified >= TargetMinSpeedMbps
// together with the configured minimum speed target (15.0 Mbps).
func (r *Router) GetSpeedStats() (fastSpeedNodes int, minSpeedTarget float64) {
	minSpeedTarget = config.TargetMinSpeedMbps
	if minSpeedTarget <= 0 {
		minSpeedTarget = 15.0
	}
	if r == nil || r.pm == nil {
		return 0, minSpeedTarget
	}
	fastSpeedNodes, _ = r.pm.SpeedSummary()
	return fastSpeedNodes, minSpeedTarget
}

// GetBidirectionalSpeedStats returns real measured Tier 0 (>=15 Mbps down, >=15 Mbps up, <=500ms)
// and emergency backup (>=1.5 Mbps, non-turtle) node counts along with target thresholds.
func (r *Router) GetBidirectionalSpeedStats() (tier0Nodes, emergencyNodes int, minDownMbps, minUpMbps float64) {
	minDownMbps = config.TargetMinSpeedMbps
	if minDownMbps <= 0 {
		minDownMbps = 15.0
	}
	minUpMbps = config.TargetMinUploadMbps
	if minUpMbps <= 0 {
		minUpMbps = 15.0
	}
	if r == nil || r.pm == nil {
		return 0, 0, minDownMbps, minUpMbps
	}
	if bsp, ok := any(r.pm).(bidirectionalSpeedSummaryProvider); ok {
		tier0Nodes, emergencyNodes, _ = bsp.BidirectionalSpeedSummary()
		return tier0Nodes, emergencyNodes, minDownMbps, minUpMbps
	}
	minEmergency := config.EmergencyMinSpeedMbps
	if minEmergency <= 0 {
		minEmergency = 1.5
	}
	cfg := config.Get()
	nodes := r.pm.GetNodes()
	seen := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		if !n.IsAlive || strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if cc == "" && (n.Remark != "" || n.RawURL != "" || n.Host != "") {
			cc, _, _ = checker.InferCountry(n.Remark, n.Host, n.RawURL)
		}
		if cfg.IsCountryBanned(cc) ||
			cfg.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(cc, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		key := manager.NodeKey(n)
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(key) {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if isRouterBidirectionalTier0Node(n) {
			tier0Nodes++
		} else if !isRouterSlowTurtle(n) && n.SpeedMbps >= minEmergency {
			emergencyNodes++
		}
	}
	return tier0Nodes, emergencyNodes, minDownMbps, minUpMbps
}

// ProbeDomain runs an on-demand adaptive auto-detect probe for domain using the configured detector.
func (r *Router) ProbeDomain(ctx context.Context, domain string) (autodetect.ProbeReport, error) {
	clean := strings.TrimSpace(domain)
	if clean == "" {
		return autodetect.ProbeReport{}, errors.New("domain is required")
	}
	r.mu.RLock()
	det := r.detector
	r.mu.RUnlock()
	if det == nil {
		return autodetect.ProbeReport{}, errors.New("autodetect detector is not initialized")
	}
	return det.ProbeDomainNow(ctx, clean), nil
}

// DNSHealth returns the router's DNSHealthManager instance.
func (r *Router) DNSHealth() *dns.DNSHealthManager {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	dh := r.dnsHealth
	r.mu.RUnlock()
	return dh
}

// EffectiveSmartDNSURL returns the effective SmartDNS DoH URL: manual SmartDNSURL if set,
// otherwise the auto-selected ActiveSmartDNS from DNSHealthManager when AutoSmartDNS is enabled.
func (r *Router) EffectiveSmartDNSURL() string {
	cfg := config.Get()
	if manual := strings.TrimSpace(cfg.SmartDNSURL); manual != "" {
		return manual
	}
	if !cfg.AutoSmartDNS || r == nil {
		return ""
	}
	dh := r.DNSHealth()
	if dh == nil {
		return ""
	}
	return strings.TrimSpace(dh.Summary().ActiveSmartDNS)
}

// ApplyEffectiveSmartDNS updates the runtime SmartDNS DoH client endpoints based on
// manual SmartDNSURL override or resolvedURL when AutoSmartDNS is enabled.
func (r *Router) ApplyEffectiveSmartDNS(resolvedURL string) {
	if r == nil {
		return
	}
	cfg := config.Get()
	effective := strings.TrimSpace(cfg.SmartDNSURL)
	if effective == "" && cfg.AutoSmartDNS {
		effective = strings.TrimSpace(resolvedURL)
	}

	r.mu.RLock()
	sd := r.smartDNS
	det := r.detector
	r.mu.RUnlock()
	if sd != nil {
		if effective == "" {
			sd.SetEndpoints(nil)
		} else {
			sd.SetEndpoints([]string{effective})
		}
	}
	r.smartDNSBackoffUntil.Store(0)
	if det != nil {
		det.SetSmartDNS(sd)
	}
}

// ProbeDNSHealth refreshes configured DNSSourceURLs and probes all DoH/SmartDNS endpoints.
func (r *Router) ProbeDNSHealth(ctx context.Context) dns.DNSHealthSummary {
	if r == nil {
		return dns.DNSHealthSummary{Endpoints: []dns.DNSEndpointStatus{}}
	}
	dh := r.DNSHealth()
	if dh == nil {
		return dns.DNSHealthSummary{Endpoints: []dns.DNSEndpointStatus{}}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := config.Get()
	if len(cfg.DNSSourceURLs) > 0 {
		if err := dh.RefreshFromSources(ctx, cfg.DNSSourceURLs); err != nil {
			diag.Log("DNS", "RefreshFromSources warning: %v", err)
		}
	}
	return dh.ProbeAll(ctx)
}

// UpdateSmartDNS updates the runtime SmartDNS DoH endpoint URL (falling back to the
// current healthy auto-selected SmartDNS endpoint via ApplyEffectiveSmartDNS when rawURL is empty).
func (r *Router) UpdateSmartDNS(rawURL string) {
	if r == nil {
		return
	}
	trimmed := strings.TrimSpace(rawURL)
	if dh := r.DNSHealth(); dh != nil {
		dh.SyncConfiguredSmartDNS(trimmed)
	}
	if trimmed == "" {
		resolved := ""
		if dh := r.DNSHealth(); dh != nil {
			resolved = dh.Summary().ActiveSmartDNS
		}
		r.ApplyEffectiveSmartDNS(resolved)
		return
	}
	r.mu.RLock()
	sd := r.smartDNS
	det := r.detector
	r.mu.RUnlock()
	if sd != nil {
		sd.SetEndpoints([]string{trimmed})
	}
	r.smartDNSBackoffUntil.Store(0)
	if det != nil {
		det.SetSmartDNS(sd)
	}
}

// SetSmartDNSClient replaces the runtime SmartDNS DoH client (primarily for testing).
func (r *Router) SetSmartDNSClient(client *dns.DoHClient) {
	r.mu.Lock()
	r.smartDNS = client
	det := r.detector
	r.mu.Unlock()
	r.smartDNSBackoffUntil.Store(0)
	if det != nil {
		det.SetSmartDNS(client)
	}
}

// SetDetector replaces the runtime autodetect Detector (stopping any previous instance).
func (r *Router) SetDetector(det *autodetect.Detector) {
	r.mu.Lock()
	old := r.detector
	r.detector = det
	r.mu.Unlock()
	if old != nil && old != det {
		old.Stop()
	}
}

func (r *Router) observeDomainAsync(targetLabel string, port int) {
	r.mu.RLock()
	det := r.detector
	r.mu.RUnlock()
	if det != nil {
		det.ObserveDomainAsync(targetLabel, port)
	}
}
