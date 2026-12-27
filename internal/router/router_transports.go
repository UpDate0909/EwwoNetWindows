package router

import (
	"context"
	"errors"
	"fmt"
	"ewwonet/internal/config"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/masque"
	"ewwonet/internal/protocols/tgws"
	"ewwonet/internal/telemetry"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// TransportToolsSnapshot exposes readiness, latency, and autonomous per-channel
// tool elections for the web status API and UI.
type TransportToolsSnapshot struct {
	TGWSReady       bool                  `json:"tgws_ready"`
	TGWSActiveConns int64                 `json:"tgws_active_conns"`
	TGWSPingMs      int                   `json:"tgws_ping_ms"`
	TGWSError       string                `json:"tgws_error,omitempty"`
	MASQUEReady     bool                  `json:"masque_ready"`
	MASQUEMode      string                `json:"masque_mode,omitempty"`
	MASQUEPingMs    int                   `json:"masque_ping_ms"`
	MASQUEError     string                `json:"masque_error,omitempty"`
	ChannelTools    []ChannelToolSnapshot `json:"channel_tools"`
}

// TGWS returns the built-in Telegram WebSocket relay instance.
func (r *Router) TGWS() *tgws.Relay {
	if r == nil {
		return nil
	}
	return r.tgwsRelay
}

// MASQUE returns the built-in usque HTTP/3 MASQUE / WARP+ manager.
func (r *Router) MASQUE() *masque.Manager {
	if r == nil {
		return nil
	}
	return r.masqueMgr
}

// ChannelSelector returns the autonomous per-channel transport tool selector.
func (r *Router) ChannelSelector() *ChannelToolSelector {
	if r == nil {
		return nil
	}
	return r.channelSelector
}

func (r *Router) hasOnlyLoopbackTestPool() bool {
	if r == nil || r.pm == nil {
		return false
	}
	nodes := r.pm.GetNodes()
	if len(nodes) == 0 {
		return false
	}
	for _, n := range nodes {
		h := strings.Trim(strings.TrimSpace(strings.ToLower(n.Host)), "[]")
		if h != "" && h != "127.0.0.1" && h != "localhost" && h != "::1" && !strings.HasSuffix(h, ".local") {
			return false
		}
	}
	return true
}

func (r *Router) hasAliveProxyNodes() bool {
	if r == nil || r.pm == nil {
		return false
	}
	if r.pm.GetActiveNode() != nil {
		return true
	}
	for _, n := range r.pm.GetNodes() {
		if n.IsAlive && strings.TrimSpace(n.Host) != "" && n.Port > 0 && n.Port <= 65535 {
			return true
		}
	}
	return false
}

func (r *Router) toolAvailability() ToolAvailability {
	cfg := config.Get()
	avail := ToolAvailability{
		HasDirect: true,
		HasDesync: cfg.YouTubeDesync || cfg.DiscordDesync,
	}
	if r == nil {
		return avail
	}
	if r.tgwsRelay != nil {
		avail.HasTGWS = r.tgwsRelay.Status().Ready
	}
	if r.masqueMgr != nil {
		avail.HasMASQUE = r.masqueMgr.Status().Ready
	}
	if r.pm != nil {
		t0, em, measured := r.pm.BidirectionalSpeedSummary()
		avail.HasTier0Proxy = t0 > 0
		avail.HasEmergencyProxy = em > 0
		if !avail.HasTier0Proxy && !avail.HasEmergencyProxy && measured == 0 && r.hasAliveProxyNodes() {
			avail.HasEmergencyProxy = true
		}
	}
	return avail
}

// GetTransportToolsSnapshot returns current tgws/MASQUE states and autonomous
// per-channel active tool rankings.
func (r *Router) GetTransportToolsSnapshot() TransportToolsSnapshot {
	var snap TransportToolsSnapshot
	if r == nil {
		return snap
	}
	if r.tgwsRelay != nil {
		ts := r.tgwsRelay.Status()
		snap.TGWSReady = ts.Ready
		snap.TGWSActiveConns = ts.ActiveConns
		snap.TGWSPingMs = ts.LastPingMs
		snap.TGWSError = ts.LastError
	}
	if r.masqueMgr != nil {
		ms := r.masqueMgr.Status()
		snap.MASQUEReady = ms.Ready
		snap.MASQUEMode = ms.Mode
		snap.MASQUEPingMs = ms.PingMs
		snap.MASQUEError = ms.LastError
	}
	if r.channelSelector != nil {
		snap.ChannelTools = r.channelSelector.Snapshot(r.toolAvailability())
	}
	return snap
}

const (
	masqueProbeBackoffBase = 5 * time.Minute
	masqueProbeBackoffMax  = 10 * time.Minute
)

func (r *Router) shouldProbeMASQUE(now time.Time) bool {
	if r == nil || r.masqueMgr == nil {
		return false
	}
	nextNanos := r.masqueProbeNextUnixNanos.Load()
	return nextNanos <= 0 || now.UnixNano() >= nextNanos
}

func (r *Router) recordMASQUEProbeOutcome(now time.Time, err, ctxErr error) {
	if r == nil {
		return
	}
	if err == nil {
		r.masqueProbeFailStreak.Store(0)
		r.masqueProbeNextUnixNanos.Store(0)
		return
	}
	if ctxErr != nil {
		return
	}
	streak := r.masqueProbeFailStreak.Add(1)
	if streak >= 2 {
		backoff := masqueProbeBackoffBase
		if streak >= 3 {
			backoff = masqueProbeBackoffMax
		}
		r.masqueProbeNextUnixNanos.Store(now.Add(backoff).UnixNano())
	}
}

// ProbeTransportTools concurrently probes the built-in Telegram WSS relay and
// Cloudflare MASQUE tunnel and updates real ChannelToolSelector measurements.
func (r *Router) ProbeTransportTools(ctx context.Context) {
	if r == nil {
		return
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
	}

	var wg sync.WaitGroup
	if r.tgwsRelay != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer recoverAndLogRouter("tgws_probe")
			ms, err := r.tgwsRelay.Probe(ctx)
			if r.channelSelector != nil {
				if err == nil {
					r.channelSelector.RecordSuccess(ChannelTelegram, ToolTGWS, ms, 0, 0)
				} else if ctx.Err() == nil {
					r.channelSelector.RecordFailure(ChannelTelegram, ToolTGWS, err)
				}
			}
		}()
	}
	if r.masqueMgr != nil && r.shouldProbeMASQUE(time.Now()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer recoverAndLogRouter("masque_probe")
			ms, err := r.masqueMgr.Probe(ctx)
			r.recordMASQUEProbeOutcome(time.Now(), err, ctx.Err())
			if r.channelSelector != nil {
				if err == nil {
					for _, ch := range []ChannelClass{ChannelYouTube, ChannelDiscord, ChannelTelegram, ChannelGeneral} {
						r.channelSelector.RecordSuccess(ch, ToolMASQUE, ms, 0, 0)
					}
				} else if ctx.Err() == nil {
					for _, ch := range []ChannelClass{ChannelYouTube, ChannelDiscord, ChannelGeneral} {
						r.channelSelector.RecordFailure(ch, ToolMASQUE, err)
					}
				}
			}
		}()
	}
	wg.Wait()
}

func (r *Router) toolForNode(node *harvester.ProxyNode) TransportTool {
	if node == nil {
		return ToolTier0Proxy
	}
	if strings.EqualFold(node.Protocol, "tgws") {
		return ToolTGWS
	}
	if strings.EqualFold(node.Protocol, "masque") || node.ID == "warp_plus_masque" {
		return ToolMASQUE
	}
	if isRouterBidirectionalTier0Node(*node) {
		return ToolTier0Proxy
	}
	return ToolEmergencyProxy
}

func (r *Router) recordChannelOutcome(ch ChannelClass, tool TransportTool, start time.Time, err error) {
	if r == nil || r.channelSelector == nil || tool == "" {
		return
	}
	if err == nil {
		ms := int(time.Since(start).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		r.channelSelector.RecordSuccess(ch, tool, ms, 0, 0)
		return
	}
	if !errors.Is(err, context.Canceled) {
		r.channelSelector.RecordFailure(ch, tool, err)
	}
}

func calcTransferRatesMbps(bytesUp, bytesDown int64, elapsed time.Duration) (downMbps, upMbps float64) {
	if elapsed < 15*time.Millisecond || (bytesDown < 64*1024 && bytesUp < 64*1024) {
		return 0, 0
	}
	secs := elapsed.Seconds()
	if bytesDown >= 64*1024 {
		downMbps = float64(bytesDown*8) / (secs * 1e6)
	}
	if bytesUp >= 64*1024 {
		upMbps = float64(bytesUp*8) / (secs * 1e6)
	}
	return downMbps, upMbps
}

func (r *Router) recordChannelTraffic(ch ChannelClass, tool TransportTool, bytesUp, bytesDown int64, elapsed time.Duration) {
	if r == nil || r.channelSelector == nil || tool == "" {
		return
	}
	downMbps, upMbps := calcTransferRatesMbps(bytesUp, bytesDown, elapsed)
	if downMbps <= 0 && upMbps <= 0 {
		return
	}
	r.channelSelector.RecordSuccess(ch, tool, 0, downMbps, upMbps)
}

func (r *Router) recordOverseasTransferOutcome(
	ctx context.Context,
	ch ChannelClass,
	targetLabel, appName string,
	oc *overseasFirstWriteConn,
	finalNode *harvester.ProxyNode,
	allowKBSuccess bool,
	bytesUp, bytesDown int64,
	pipeErr error,
	start time.Time,
) {
	if r == nil {
		return
	}
	wroteFirst := oc != nil && oc.wroteFirst()
	stalled := oc != nil && oc.stalledWithoutAppResponse()
	elapsed := time.Since(start)
	if bytesDown > 0 && !stalled {
		r.recordLaneSuccess(targetLabel, appName)
		r.recordYouTubeSpeed(targetLabel, bytesDown, elapsed, false)
		if finalNode != nil {
			if r.channelSelector != nil {
				pingMs := 0
				if oc != nil {
					pingMs = oc.firstResponseMs()
				}
				if pingMs <= 0 {
					ms := int(elapsed.Milliseconds())
					if ms < 1 {
						ms = 1
					} else if ms > 5000 {
						ms = 5000
					}
					pingMs = ms
				}
				downMbps, upMbps := calcTransferRatesMbps(bytesUp, bytesDown, elapsed)
				r.channelSelector.RecordSuccess(ch, r.toolForNode(finalNode), pingMs, downMbps, upMbps)
			}
			r.ensureCurator().RecordRuntimeSuccess(*finalNode)
			if allowKBSuccess {
				kb.RecordSuccess(targetLabel, "overseas", finalNode.Protocol, finalNode.CountryCode)
			}
		}
		return
	}
	unexpectedPipeFail := !wroteFirst && pipeErr != nil &&
		!errors.Is(pipeErr, io.EOF) &&
		!errors.Is(pipeErr, context.Canceled) &&
		!errors.Is(pipeErr, net.ErrClosed)
	if (wroteFirst && (bytesDown == 0 || stalled)) || unexpectedPipeFail {
		var failErr error
		if oc != nil {
			failErr = oc.getLastErr()
		}
		if failErr == nil {
			failErr = pipeErr
		}
		if failErr == nil && stalled {
			failErr = errors.New("tls handshake stalled after client finished with zero application bytes")
		}
		if r.channelSelector != nil && finalNode != nil {
			r.channelSelector.RecordFailure(ch, r.toolForNode(finalNode), failErr)
		}
		r.recordLaneFailure(ctx, targetLabel, appName, failErr)
		kb.RecordFailure(targetLabel)
	}
}

func normalizeRouterHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(s, "[]"), "."))
}

func (r *Router) effectiveTargetHost(targetAddr, domainHint string) string {
	if h := normalizeRouterHost(domainHint); h != "" {
		return h
	}
	return normalizeRouterHost(targetAddr)
}

func isTelegramHTTPSWebDomain(host string) bool {
	h := normalizeRouterHost(host)
	if h == "" {
		return false
	}
	for _, dom := range []string{
		"telegram.org",
		"t.me",
		"tdesktop.com",
		"telegra.ph",
		"telesco.pe",
		"cdn-telegram.org",
		"fragment.com",
		"tg.dev",
	} {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return true
		}
	}
	return false
}

func isNonMTProtoHTTPClientApp(appName string) bool {
	low := strings.ToLower(strings.TrimSpace(appName))
	if low == "" {
		return false
	}
	if idx := strings.LastIndexAny(low, `\/`); idx >= 0 {
		low = low[idx+1:]
	}
	low = strings.TrimSuffix(low, ".exe")
	switch low {
	case "chrome", "msedge", "edge", "firefox", "opera", "brave", "vivaldi",
		"browser", "yandex", "zennobrowser", "chromium", "msedgewebview2", "webview2",
		"safari", "arc", "waterfox", "curl", "wget", "powershell", "pwsh",
		"python", "python3", "node", "git", "git-remote-https", "invoke-webrequest":
		return true
	}
	return strings.Contains(low, "zennobrowser") ||
		strings.Contains(low, "chromium") ||
		strings.Contains(low, "webview2") ||
		strings.Contains(low, "chrome") ||
		strings.Contains(low, "firefox")
}

func (r *Router) canUseTGWSForTarget(targetAddr, domainHint, appName string, initialHello []byte) bool {
	if r == nil || r.tgwsRelay == nil || !r.tgwsRelay.Status().Ready {
		return false
	}
	if isStrictAIChannelTarget(domainHint, appName) {
		return false
	}
	if isTelegramHTTPSWebDomain(domainHint) || isTelegramHTTPSWebDomain(targetAddr) || isNonMTProtoHTTPClientApp(appName) {
		return false
	}
	if len(initialHello) > 0 {
		_, _, _, ok := tgws.ExtractDCFromInitPacket(initialHello)
		return ok
	}
	// Hostnames (DNS/TLS SNI hints such as telegram.org, api.telegram.org, t.me) carry HTTPS/TLS, not raw MTProto.
	if h := normalizeRouterHost(domainHint); h != "" && net.ParseIP(h) == nil {
		return false
	}
	return tgws.MapTelegramHostToDC(targetAddr) != 0 || tgws.MapTelegramHostToDC(domainHint) != 0
}

func (r *Router) dialViaTGWS(ctx context.Context, targetAddr, domainHint string, initialHello []byte) (net.Conn, *harvester.ProxyNode, error) {
	if r == nil || r.tgwsRelay == nil {
		return nil, nil, errors.New("tgws relay unavailable")
	}
	dialTarget := targetAddr
	if tgws.MapTelegramHostToDC(dialTarget) == 0 && domainHint != "" {
		dialTarget = domainHint
	}
	dialStart := time.Now()
	conn, err := r.tgwsRelay.Dial(ctx, dialTarget, initialHello)
	r.recordChannelOutcome(ChannelTelegram, ToolTGWS, dialStart, err)
	if err != nil {
		return nil, nil, err
	}
	node := &harvester.ProxyNode{
		ID:          "tgws_builtin",
		Protocol:    "tgws",
		CountryCode: "TG",
		Remark:      "Built-in Telegram WebSocket Relay",
		IsAlive:     true,
		E2EVerified: true,
	}
	return conn, node, nil
}

func (r *Router) dialViaMASQUEOrWarpPlusTCP(ctx context.Context, ch ChannelClass, effectiveHost, appName, targetAddr string) (net.Conn, *harvester.ProxyNode, error) {
	if r == nil || r.masqueMgr == nil {
		return nil, nil, errors.New("masque manager unavailable")
	}
	if ch == ChannelAIStrict || !IsToolAllowed(ch, ToolMASQUE, effectiveHost, appName) {
		return nil, nil, masque.ErrWARPIsolatedDomain
	}
	dialStart := time.Now()
	st := r.masqueMgr.Status()
	conn, err := r.masqueMgr.Dial(ctx, effectiveHost, appName, targetAddr)
	if err != nil && r.pm != nil && !errors.Is(err, masque.ErrWARPIsolatedDomain) &&
		st.Ready && (st.Mode == masque.ModeWarpPlus || st.Mode == masque.ModeWarpInWarp) {
		if warpNode, nErr := r.masqueMgr.BuildWarpPlusNode(ctx, "AUTO"); nErr == nil {
			if pmConn, pmErr := r.pm.DialNode(ctx, warpNode, targetAddr); pmErr == nil {
				conn, err = pmConn, nil
			}
		}
	}
	if err != nil {
		// Record dial errors immediately; ToolMASQUE successes are credited only after
		// real post-handshake application bytes flow (never on bare TCP SYN-ACK).
		r.recordChannelOutcome(ch, ToolMASQUE, dialStart, err)
		return nil, nil, err
	}
	st = r.masqueMgr.Status()
	remark := "Built-in Cloudflare WARP+ / MASQUE"
	if st.Mode != "" {
		remark = "Built-in " + string(st.Mode)
	}
	return conn, &harvester.ProxyNode{
		ID:          "warp_plus_masque",
		Protocol:    "masque",
		CountryCode: "CF",
		Remark:      remark,
		IsAlive:     true,
		E2EVerified: true,
	}, nil
}

func (r *Router) probeTransportsLoop(runCtx context.Context) {
	defer r.wg.Done()
	defer recoverAndLogRouter("transport_probe")

	runOnce := func() {
		probeCtx, pCancel := context.WithTimeout(runCtx, 35*time.Second)
		defer pCancel()
		r.ProbeTransportTools(probeCtx)
	}
	allReady := func() bool {
		tgReady := r.tgwsRelay != nil && r.tgwsRelay.Status().Ready
		mqReady := r.masqueMgr != nil && r.masqueMgr.Status().Ready
		return tgReady && mqReady
	}

	runOnce()
	for attempt := 0; ; attempt++ {
		interval := 45 * time.Second
		if allReady() {
			interval = 3 * time.Minute
		} else if attempt == 0 {
			interval = 8 * time.Second
		} else if attempt == 1 {
			interval = 15 * time.Second
		}
		timer := time.NewTimer(interval)
		select {
		case <-runCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		runOnce()
	}
}

func (r *Router) dialMASQUEUDPPacketConn(ctx context.Context, ch ChannelClass, targetLabel, appName, dstAddr string) (net.PacketConn, *harvester.ProxyNode, error) {
	if r == nil || r.masqueMgr == nil {
		return nil, nil, errors.New("masque manager unavailable")
	}
	if ch == ChannelAIStrict || !IsToolAllowed(ch, ToolMASQUE, targetLabel, appName) {
		return nil, nil, masque.ErrWARPIsolatedDomain
	}
	dialStart := time.Now()
	c, err := r.masqueMgr.DialConnectUDP(ctx, targetLabel, appName, dstAddr)
	if err != nil {
		r.recordChannelOutcome(ch, ToolMASQUE, dialStart, err)
		return nil, nil, err
	}
	pc, ok := c.(net.PacketConn)
	if !ok {
		_ = c.Close()
		return nil, nil, errors.New("masque connection does not implement net.PacketConn")
	}
	node := &harvester.ProxyNode{
		ID:          "masque_warp_udp",
		Protocol:    "masque",
		CountryCode: "CF",
		Remark:      "Built-in usque HTTP/3 MASQUE",
		IsAlive:     true,
		E2EVerified: true,
	}
	return pc, node, nil
}

func (r *Router) dialOverseasUDPWithSelector(ctx context.Context, dstAddr, targetLabel, appName string, agTarget bool) (net.PacketConn, *harvester.ProxyNode, error) {
	ch := ResolveChannelClass(targetLabel, appName)
	masqueAllowed := !agTarget &&
		r.masqueMgr != nil &&
		r.masqueMgr.Status().Ready &&
		IsToolAllowed(ch, ToolMASQUE, targetLabel, appName)

	masqueTried := false
	if masqueAllowed && r.channelSelector != nil {
		if ranked := r.channelSelector.RankedTools(ch, targetLabel, appName, r.toolAvailability()); len(ranked) > 0 && ranked[0] == ToolMASQUE {
			masqueTried = true
			if pc, node, mErr := r.dialMASQUEUDPPacketConn(ctx, ch, targetLabel, appName, dstAddr); mErr == nil {
				return pc, node, nil
			}
		}
	}

	dialStart := time.Now()
	pc, node, err := r.pm.DialOverseasUDPForTarget(ctx, dstAddr, targetLabel, agTarget)
	r.recordChannelOutcome(ch, r.toolForNode(node), dialStart, err)
	if err == nil {
		return pc, node, nil
	}

	if masqueAllowed && !masqueTried {
		if mPC, mNode, mErr := r.dialMASQUEUDPPacketConn(ctx, ch, targetLabel, appName, dstAddr); mErr == nil {
			telemetry.RecordAutoHeal(targetLabel, "masque_udp", "overseas UDP failed; fell back to built-in usque MASQUE")
			return mPC, mNode, nil
		}
	}
	return nil, node, err
}

func (r *Router) dialOverseasUDPWithOptionalPlayFallback(ctx context.Context, dstAddr, targetLabel, appName string, agTarget, allowPlayFallback bool) (net.PacketConn, *harvester.ProxyNode, error) {
	pc, node, err := r.dialOverseasUDPWithSelector(ctx, dstAddr, targetLabel, appName, agTarget)
	if err != nil && agTarget && allowPlayFallback {
		// Bypass DialOverseasUDPForTarget(domainHint) (which re-enters isAntigravityDomain via
		// dns.IsAIRegionRestrictedHost) and ChannelAIStrict restrictions via general overseas UDP.
		fbPC, fbNode, fbErr := r.pm.DialOverseasUDP(ctx, dstAddr)
		if fbErr == nil {
			r.recordChannelOutcome(ChannelGeneral, r.toolForNode(fbNode), time.Now(), nil)
			return fbPC, fbNode, nil
		}
		if r.masqueMgr != nil && r.masqueMgr.Status().Ready {
			if mPC, mNode, mErr := r.dialMASQUEUDPPacketConn(ctx, ChannelGeneral, "", appName, dstAddr); mErr == nil {
				telemetry.RecordAutoHeal(targetLabel, "masque_udp", "Android Play UDP fell back to built-in usque MASQUE")
				return mPC, mNode, nil
			}
		}
		return nil, nil, fmt.Errorf("%w (android play udp fallback: %v)", err, fbErr)
	}
	return pc, node, err
}

func (r *Router) wrapSelectedUDPPacketConn(pc net.PacketConn, node *harvester.ProxyNode, cfg config.AppConfig, appTag, targetLabel, appName, defaultLane string, start time.Time) net.PacketConn {
	laneTag := defaultLane
	if node != nil && node.Protocol == "masque" {
		laneTag = "masque_udp"
	}
	onClose := func(ok bool, up, down int64) {
		ch := ResolveChannelClass(targetLabel, appName)
		elapsed := time.Since(start)
		if node != nil && node.Protocol == "masque" {
			if r.channelSelector != nil {
				if down > 0 {
					ms := int(elapsed.Milliseconds())
					if ms < 1 {
						ms = 1
					} else if ms > 5000 {
						ms = 5000
					}
					downMbps, upMbps := calcTransferRatesMbps(up, down, elapsed)
					r.channelSelector.RecordSuccess(ch, ToolMASQUE, ms, downMbps, upMbps)
				} else if up > 0 {
					r.channelSelector.RecordFailure(ch, ToolMASQUE, errors.New("masque udp closed with zero inbound bytes"))
				}
			}
			return
		}
		if down > 0 || up > 0 {
			r.recordChannelTraffic(ch, r.toolForNode(node), up, down, elapsed)
		}
		if down > 0 && node != nil && node.Protocol != "masque" && !isProtectedDesyncDomain(cfg, targetLabel) {
			kb.RecordSuccess(targetLabel, "overseas", node.Protocol, node.CountryCode)
		}
	}
	return wrapTrackedPacketConn(pc, appTag, targetLabel, laneTag, start, onClose)
}

// GetLaneHealthSnapshot reports real-time lane health derived solely from active gateway
// presence and observed consecutive stream failures/recoveries.
func (r *Router) GetLaneHealthSnapshot() (browserOK, aiOK, agOK bool, reason string) {
	cfg := config.Get()
	if !cfg.MasterEnabled {
		return false, false, false, "Выключено"
	}
	if r == nil {
		return false, false, false, "Роутер не инициализирован"
	}
	browserOK, aiOK, agOK = true, true, true
	var active *harvester.ProxyNode
	if r.pm != nil {
		active = r.pm.GetActiveNode()
	}
	if cfg.OverseasEnabled && active == nil {
		return false, false, false, "Нет активного зарубежного шлюза"
	}
	if r.overseasConsecFails.Load() >= 3 {
		browserOK = false
		reason = "Шлюзы перебираются после сбоев"
	}
	if r.aiConsecFails.Load() >= 2 {
		aiOK = false
		if reason == "" {
			reason = "ИИ-сервисы недоступны — подбор чистого узла"
		}
	}
	if r.agConsecFails.Load() >= 2 {
		agOK = false
		if reason == "" {
			reason = "Antigravity: перебор узла (CloudCode/Auth)"
		}
	}
	return browserOK, aiOK, agOK, reason
}

func (r *Router) laneTargetClass(targetLabel, appName string) (isAG, isAI bool) {
	isAG = isAntigravityTarget(targetLabel, appName) || strings.EqualFold(strings.TrimSpace(appName), "antigravity-ai")
	isAI = isAG || dns.IsAIDomain(targetLabel) || isOverseasAIApp(appName)
	return isAG, isAI
}

func isContextCancelOnly(ctx context.Context, err error) bool {
	if errors.Is(err, context.Canceled) {
		return true
	}
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return true
	}
	return false
}

func (r *Router) resetStaleLaneFailsIfHealthy() {
	if r == nil || r.stopping.Load() || r.pm == nil {
		return
	}
	active := r.pm.GetActiveNode()
	if active == nil || !active.IsAlive {
		return
	}
	r.overseasConsecFails.Store(0)
	r.aiConsecFails.Store(0)
	r.agConsecFails.Store(0)
}

func (r *Router) recordLaneSuccess(targetLabel, appName string) {
	if r == nil {
		return
	}
	isAG, isAI := r.laneTargetClass(targetLabel, appName)
	switch {
	case isAG:
		r.agConsecFails.Store(0)
	case isAI:
		r.aiConsecFails.Store(0)
	default:
		r.overseasConsecFails.Store(0)
	}
}

func (r *Router) recordLaneFailure(ctx context.Context, targetLabel, appName string, err error) {
	if r == nil || r.stopping.Load() || isContextCancelOnly(ctx, err) {
		return
	}
	isAG, isAI := r.laneTargetClass(targetLabel, appName)
	switch {
	case isAG:
		r.agConsecFails.Add(1)
	case isAI:
		r.aiConsecFails.Add(1)
	default:
		r.overseasConsecFails.Add(1)
	}
}
