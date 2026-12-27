package router

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/amneziawg"
	"ewwonet/internal/telemetry"
	"ewwonet/internal/tun"
)

// TunDialTarget matches tun.DialTargetFunc so tun.Manager can route captured TUN TCP flows
// directly through the exact same smart 4-lane routing engine.
func (r *Router) TunDialTarget(ctx context.Context, _ string, dstAddr, sni string) (net.Conn, error) {
	return r.HandleTunTarget(ctx, dstAddr, sni)
}

// HandleTunTarget dials dstAddr (with optional TLS SNI) using EwwoNet's 4-lane routing.
func (r *Router) HandleTunTarget(ctx context.Context, dstAddr, sni string) (net.Conn, error) {
	return r.HandleTunTargetForApp(ctx, dstAddr, sni, tun.ClientAppFromContext(ctx))
}

// HandleTunTargetForApp dials dstAddr (with optional TLS SNI and originating process name)
// using EwwoNet's 4-lane routing engine.
func (r *Router) HandleTunTargetForApp(ctx context.Context, dstAddr, sni, appName string) (net.Conn, error) {
	cfg := config.Get()
	isSelf := tun.IsSelfProcessFromContext(ctx) || isSelfProcessApp(appName)
	lane, targetLabel := r.classifyTargetWithPath(cfg, dstAddr, sni, appName, tun.ClientAppPathFromContext(ctx))
	if isSelf && lane != laneDirect && lane != laneDirectBypass {
		if isLoopbackHost(targetLabel) {
			lane = laneDirect
		} else {
			lane = laneDirectBypass
		}
	}
	start := time.Now()
	appTag := strings.TrimSpace(appName)
	if appTag == "" {
		if isSelf {
			appTag = "ewwonet_core.exe"
		} else {
			appTag = "tun"
		}
	}
	diag.LogRoute(appTag, dstAddr, string(lane))
	telemetry.RecordStart(appTag, targetLabel, string(lane))

	if !cfg.MasterEnabled && !isSelf && isStrictAIHostOrApp(targetLabel, appName) {
		diag.Log("ROUTER", "ROUTER: fail-closed blocked strict AI leak (%s -> %s) while MasterEnabled=false", appTag, targetLabel)
		telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
		return nil, errors.New("router: fail-closed blocked strict AI leak while MasterEnabled=false")
	}

	switch lane {
	case laneDirectBypass, laneDirect:
		dialCtx, dialCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		c, err := DialPhysicalOrDirect(dialCtx, "tcp", dstAddr)
		dialCancel()
		if err != nil {
			if lane == laneDirect && cfg.OverseasEnabled && shouldFallbackAutoHealTarget(runtime.GOOS, targetLabel, appName, true) {
				kb.RecordFailure(targetLabel)
				if overConn, node, overErr := r.dialOverseasForTarget(ctx, dstAddr, targetLabel, appName); overErr == nil {
					telemetry.RecordAutoHeal(targetLabel, "overseas_fallback", fmt.Sprintf("stale direct failed: %v", err))
					return r.wrapOverseasTunConnForApp(overConn, dstAddr, targetLabel, appName, node, start, false), nil
				}
			}
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		return wrapTrackedConn(c, appTag, targetLabel, string(lane), start, nil), nil

	case laneOverseas:
		overAddr := dstAddr
		if dns.IsGoogleVideoDomain(targetLabel) || dns.IsYouTubeDomain(targetLabel) {
			overAddr = overseasDialAddrForTarget(dstAddr, targetLabel)
		}
		r.waitOverseasStartupIfNeeded(ctx)
		c, node, err := r.dialOverseasForTarget(ctx, overAddr, targetLabel, appName)
		if err != nil {
			r.recordLaneFailure(ctx, targetLabel, appName, err)
			kb.RecordFailure(targetLabel)
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		return r.wrapOverseasTunConnForApp(c, overAddr, targetLabel, appName, node, start, !isProtectedDesyncDomain(cfg, targetLabel)), nil

	case laneSmartDNS:
		c, node, usedSmartDNS, err := r.dialSmartDNSOrFallback(ctx, cfg, dstAddr, targetLabel, appName)
		if err != nil {
			kb.RecordFailure(targetLabel)
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		if !usedSmartDNS {
			return r.wrapOverseasTunConnForApp(c, dstAddr, targetLabel, appName, node, start, !isProtectedDesyncDomain(cfg, targetLabel)), nil
		}
		onClose := func(ok bool, up, down int64) {
			if dc, isDC := c.(*desyncFirstWriteConn); isDC && dc.wasHealed() {
				return
			}
			if down > 0 {
				kb.RecordSuccess(targetLabel, "smartdns", "smartdns", "")
			} else if up > 0 && down == 0 {
				kb.RecordFailure(targetLabel)
			}
		}
		return wrapTrackedConn(c, appTag, targetLabel, string(laneSmartDNS), start, onClose), nil

	case laneDesync:
		strat := r.getStrategyForDomain(cfg, targetLabel)
		isVideoHost := dns.IsGoogleVideoDomain(targetLabel)
		isYouTubeHost := isVideoHost || dns.IsYouTubeDomain(targetLabel)
		ch := ResolveChannelClass(targetLabel, appName)
		k := desync.GlobalKernelEngine()
		kernelActive := k != nil && k.IsActive()
		if r.strategyPool != nil && isVideoHost {
			r.strategyPool.ObserveVideoTarget(dstAddr, targetLabel)
		}
		// YouTube always tries desync first (WinDivert on Windows, ByeDPI sockets on Android)
		// and only diverts to overseas proxy on actual desync cooldown, adaptive throttling, or
		// ChannelSelector fallback.
		androidPreferOverseas := !isYouTubeHost && isAndroidNoKernelOverseasPreferred(runtime.GOOS, kernelActive, cfg, r.hasHealthyOverseasForMobile())
		videoCooldown := (cfg.OverseasEnabled && (isVideoHost || (isYouTubeHost && !kernelActive)) && r.isDesyncTargetInCooldown(targetLabel, kernelActive)) ||
			(isVideoHost && r.isYouTubeMediaOverseasActive(cfg))
		preferOverseasTool := false
		if cfg.OverseasEnabled && r.channelSelector != nil {
			if ranked := r.channelSelector.RankedTools(ch, targetLabel, appName, r.toolAvailability()); len(ranked) > 0 && ranked[0] != ToolDesync && ranked[0] != ToolDirect {
				preferOverseasTool = true
			}
		}
		if androidPreferOverseas || videoCooldown || preferOverseasTool {
			overAddr := overseasDialAddrForTarget(dstAddr, targetLabel)
			if overConn, node, overErr := r.dialOverseasForTarget(ctx, overAddr, targetLabel, appName); overErr == nil {
				reason := "video shard desync cooldown bypass"
				if androidPreferOverseas {
					reason = "android no-kernel overseas preference"
				} else if preferOverseasTool && !videoCooldown {
					reason = "autonomous channel selector prefers faster tunnel over desync"
				}
				telemetry.RecordAutoHeal(targetLabel, "overseas_fallback", reason)
				return r.wrapOverseasTunConnForApp(overConn, overAddr, targetLabel, appName, node, start, !isProtectedDesyncDomain(cfg, targetLabel)), nil
			}
			if isYouTubeHost && r.strategyPool != nil {
				if rot, ok := r.strategyPool.RotateNext(); ok && rot.Name != "" {
					strat = rot
				}
			}
		}
		r.allowKernelTarget(dstAddr, targetLabel)
		dialTimeout := 2500 * time.Millisecond
		if !kernelActive && isVideoHost && cfg.OverseasEnabled {
			dialTimeout = 1500 * time.Millisecond
		}
		dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
		c, err := DialPhysicalOrDirect(dialCtx, "tcp", dstAddr)
		dialCancel()
		if err != nil {
			if isVideoHost || (isYouTubeHost && !kernelActive) {
				r.recordDesyncTargetFailure(targetLabel, kernelActive)
			}
			if r.channelSelector != nil {
				r.channelSelector.RecordFailure(ch, ToolDesync, err)
			}
			if cfg.OverseasEnabled {
				overAddr := overseasDialAddrForTarget(dstAddr, targetLabel)
				overConn, node, overErr := r.dialOverseasForTarget(ctx, overAddr, targetLabel, appName)
				if overErr == nil {
					telemetry.RecordAutoHeal(targetLabel, "overseas_fallback", fmt.Sprintf("tun direct dial failed: %v", err))
					return r.wrapOverseasTunConnForApp(overConn, overAddr, targetLabel, appName, node, start, !isProtectedDesyncDomain(cfg, targetLabel)), nil
				}
			}
			kb.RecordFailure(targetLabel)
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		dc := newDesyncFirstWriteConn(c, strat, r, dstAddr, targetLabel, cfg.OverseasEnabled, true, true)
		dc.appName = appName
		onClose := func(ok bool, up, down int64) {
			elapsed := time.Since(start)
			if isStalledDirectDesyncTransfer(isVideoHost, dc.wasHealedViaOverseas(), up, down, elapsed) {
				r.recordDesyncTargetFailure(targetLabel, kernelActive)
				if r.strategyPool != nil && isVideoHost && !dc.wasHealedViaOverseas() {
					if nextStrat, rotated := r.strategyPool.ReportVideoFailure(strat.Name); rotated && nextStrat.Name != "" {
						diag.Log("DESYNC", "rotated active video strategy %s -> %s after stall on %s", strat.Name, nextStrat.Name, targetLabel)
					}
				}
				if r.channelSelector != nil && !dc.wasHealed() {
					r.channelSelector.RecordFailure(ch, ToolDesync, fmt.Errorf("tun desync transfer stalled (up=%d down=%d elapsed=%dms)", up, down, elapsed.Milliseconds()))
				}
				kb.RecordFailure(targetLabel)
				if down > 0 {
					diag.Log("DESYNC", "stalled direct video shard %s (up=%d down=%d elapsed=%dms) -> flagging overseas failover", targetLabel, up, down, elapsed.Milliseconds())
				}
				return
			}
			if down > 0 {
				if !dc.wasHealed() {
					if isVideoHost {
						r.clearVideoDesyncCooldown(targetLabel)
					}
					if r.strategyPool != nil && isVideoHost {
						r.strategyPool.ReportVideoSuccess(strat.Name, elapsed.Milliseconds())
					}
					r.ytStrategyName.Store(strat.Name)
					kb.RecordSuccess(targetLabel, "desync", strat.Name, "")
					r.recordChannelTraffic(ch, ToolDesync, up, down, elapsed)
				} else {
					healedTool := ToolTier0Proxy
					if !dc.wasHealedViaOverseas() {
						healedTool = ToolDesync
					}
					r.recordChannelTraffic(ch, healedTool, up, down, elapsed)
				}
				r.recordYouTubeSpeed(targetLabel, down, elapsed, !dc.wasHealedViaOverseas())
			} else if up > 0 && down == 0 {
				r.recordDesyncTargetFailure(targetLabel, kernelActive)
				if r.channelSelector != nil && !dc.wasHealed() {
					r.channelSelector.RecordFailure(ch, ToolDesync, errors.New("tun desync connection closed with zero response bytes"))
				}
				kb.RecordFailure(targetLabel)
			}
		}
		return wrapTrackedConn(dc, appTag, targetLabel, string(lane), start, onClose), nil

	default: // laneAutoHeal
		if cfg.MasterEnabled && cfg.OverseasEnabled && !isExplicitDirectOrExemptTarget(targetLabel, appName, tun.ClientAppPathFromContext(ctx)) && !dns.IsZennoControlPlaneDomain(targetLabel) {
			overAddr := dstAddr
			if dns.IsGoogleVideoDomain(targetLabel) || dns.IsYouTubeDomain(targetLabel) {
				overAddr = overseasDialAddrForTarget(dstAddr, targetLabel)
			}
			dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout*2)
			r.waitOverseasStartupIfNeeded(dialCtx)
			c, node, err := r.dialOverseasForTarget(dialCtx, overAddr, targetLabel, appName)
			cancel()
			if err != nil {
				r.recordLaneFailure(ctx, targetLabel, appName, err)
				kb.RecordFailure(targetLabel)
				telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
				return nil, err
			}
			return r.wrapOverseasTunConnForApp(c, overAddr, targetLabel, appName, node, start, !isProtectedDesyncDomain(cfg, targetLabel)), nil
		}
		if cfg.SmartAutoDetect && !cfg.OverseasEnabled && isForeignTarget(targetLabel) {
			r.observeDomainAsync(targetLabel, splitPortInt(dstAddr))
		}
		dialCtx, dialCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		c, err := DialPhysicalOrDirect(dialCtx, "tcp", dstAddr)
		dialCancel()
		if err != nil {
			if cfg.OverseasEnabled && shouldFallbackAutoHealTarget(runtime.GOOS, targetLabel, appName, true) {
				overConn, node, overErr := r.dialOverseasForTarget(ctx, dstAddr, targetLabel, appName)
				if overErr == nil {
					telemetry.RecordAutoHeal(targetLabel, "overseas_fallback", fmt.Sprintf("tun direct failed: %v", err))
					return r.wrapOverseasTunConnForApp(overConn, dstAddr, targetLabel, appName, node, start, !isProtectedDesyncDomain(cfg, targetLabel)), nil
				}
			}
			kb.RecordFailure(targetLabel)
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		if shouldFallbackAutoHealTarget(runtime.GOOS, targetLabel, appName, false) {
			ac := newDesyncFirstWriteConn(c, r.getStrategyForDomain(cfg, targetLabel), r, dstAddr, targetLabel, cfg.OverseasEnabled, false, true)
			ac.appName = appName
			return wrapTrackedConn(ac, appTag, targetLabel, string(lane), start, nil), nil
		}
		return wrapTrackedConn(c, appTag, targetLabel, string(lane), start, nil), nil
	}
}

func shouldFallbackAutoHealTarget(goos, targetLabel, appName string, isDirectFail bool) bool {
	if isSelfProcessApp(appName) || dns.IsBuiltInDirectApp(appName, "") || (appName != "" && config.IsAppDirect(appName)) {
		return false
	}
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetLabel)), "."), "[]")
	if clean != "" {
		if dns.IsLocalOrLAN(clean) || dns.IsRussianDomain(clean) || isRawRussianIPv4(clean) || dns.IsConnectivityCheckDomain(clean) || dns.IsDirectGameDomain(clean) || dns.IsZennoControlPlaneDomain(clean) {
			return false
		}
	}
	if isForeignTarget(clean) || isAntigravityTarget(clean, appName) || dns.IsGoogleIP(clean) {
		return true
	}
	if (isDirectFail || goos == "android") && clean != "" && net.ParseIP(clean) != nil {
		return !dns.IsLocalOrLAN(clean) && !dns.IsRussianDomain(clean)
	}
	return false
}

func splitPortInt(addr string) int {
	if _, pStr, err := net.SplitHostPort(addr); err == nil {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
			return p
		}
	}
	return 0
}

// DialPhysicalUDPConnected resolves dstAddr as udp4 and opens a PacketConn bound to the
// physical NIC (or loopback when targeting loopback) with writes always targeting dstAddr.
func DialPhysicalUDPConnected(ctx context.Context, dstAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	raddr, err := net.ResolveUDPAddr("udp4", dstAddr)
	if err != nil {
		return nil, fmt.Errorf("router: resolve udp4 %q: %w", dstAddr, err)
	}

	var pc net.PacketConn
	if raddr.IP != nil && raddr.IP.IsLoopback() {
		var lc net.ListenConfig
		pc, err = lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	} else {
		pc, err = tun.ListenPacketPhysical(ctx, "udp4")
	}
	if err != nil {
		return nil, err
	}

	return &directUDPConn{
		PacketConn: pc,
		remoteAddr: raddr,
	}, nil
}

// TunShouldBypassUDP reports whether a captured TUN UDP flow should be rejected/bypassed
// (specifically YouTube/GoogleVideo QUIC UDP:443 so browsers fall back to TCP TLS Zero-Lag Desync).
func (r *Router) TunShouldBypassUDP(dstAddr, domainHint string) bool {
	cfg := config.Get()
	if !cfg.MasterEnabled || !cfg.YouTubeDesync {
		return false
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(dstAddr))
	if err != nil || port != "443" {
		return false
	}
	domain := strings.TrimSpace(domainHint)
	if domain == "" && r.dnsClient != nil {
		domain = r.dnsClient.GetDomainForIP(host)
	}
	if domain == "" {
		return false
	}
	return dns.IsYouTubeDomain(domain) || dns.IsGoogleVideoDomain(domain)
}

func hasEligibleUDPOverseasChecker(pm any) bool {
	if pm == nil {
		return false
	}
	if uc, ok := pm.(eligibleUDPOverseasChecker); ok {
		return uc.HasEligibleOverseasUDP()
	}
	return false
}

func (r *Router) hasWorkingOverseasUDPRelay() bool {
	if r == nil {
		return false
	}
	if r.pm != nil && hasEligibleUDPOverseasChecker(r.pm) {
		return true
	}
	if r.masqueMgr != nil && r.masqueMgr.Status().Ready {
		return true
	}
	return false
}

var _, tunFakeBenchNet, _ = net.ParseCIDR("198.18.0.0/15")

func isBenchmarkOrTunFakeIP(host string) bool {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	ip := net.ParseIP(clean)
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	return ip4 != nil && tunFakeBenchNet != nil && tunFakeBenchNet.Contains(ip4)
}

func shouldBypassMobileQUIC443(goos string, port string, domain string, cfg config.AppConfig, hasUDPRelay bool) bool {
	if goos != "android" || strings.TrimSpace(port) != "443" || !cfg.MasterEnabled || !cfg.OverseasEnabled || hasUDPRelay {
		return false
	}
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), "."), "[]")
	if clean == "" {
		return true
	}
	if isRawRussianIPv4(clean) {
		return false
	}
	return !dns.IsLocalOrLAN(clean) &&
		!dns.IsRussianDomain(clean) &&
		!dns.IsConnectivityCheckDomain(clean) &&
		!dns.IsDirectGameDomain(clean) &&
		!dns.IsZennoControlPlaneDomain(clean)
}

func isYouTubeOrVideoQUICTarget(domain, host, appName string) bool {
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), "."), "[]")
	if clean != "" {
		if dns.IsYouTubeDomain(clean) || dns.IsGoogleVideoDomain(clean) ||
			clean == "youtubei.googleapis.com" ||
			clean == "yt3.ggpht.com" ||
			clean == "i.ytimg.com" ||
			clean == "ytimg.com" || strings.HasSuffix(clean, ".ytimg.com") ||
			clean == "s.youtube.com" {
			return true
		}
	}
	appLow := strings.ToLower(strings.TrimSpace(appName))
	if strings.Contains(appLow, "youtube") {
		return true
	}
	return clean == "" && dns.IsGoogleIP(host)
}

// TunShouldBypassUDPForApp reports whether a captured TUN UDP flow from appName should be
// rejected/bypassed (ICMP Port Unreachable) so clients fall back cleanly to TCP (YouTube TLS
// Desync or Antigravity/AI TCP HTTP/2 over the 1+10 overseas pool).
func (r *Router) TunShouldBypassUDPForApp(dstAddr, domainHint, appName string) bool {
	return r.tunShouldBypassUDPForAppForOS(runtime.GOOS, dstAddr, domainHint, appName)
}

func (r *Router) tunShouldBypassUDPForAppForOS(goos, dstAddr, domainHint, appName string) bool {
	if r == nil {
		return false
	}
	if isSelfProcessApp(appName) || dns.IsBuiltInDirectApp(appName, "") {
		return false
	}
	if appName != "" && config.IsAppDirect(appName) {
		return false
	}
	cfg := config.Get()
	if !cfg.MasterEnabled {
		return false
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(dstAddr))
	if err != nil {
		return false
	}
	if port == "853" && cfg.OverseasEnabled {
		return true
	}
	if port != "443" {
		return false
	}
	if r.TunShouldBypassUDP(dstAddr, domainHint) {
		return true
	}
	domain := strings.TrimSpace(domainHint)
	if domain == "" && r.dnsClient != nil {
		domain = r.dnsClient.GetDomainForIP(host)
	}
	if domain != "" {
		if dns.IsLocalOrLAN(domain) || dns.IsRussianDomain(domain) || dns.IsConnectivityCheckDomain(domain) || dns.IsDirectGameDomain(domain) {
			return false
		}
	} else if isBenchmarkOrTunFakeIP(host) {
		return true
	} else if dns.IsLocalOrLAN(host) || isRawRussianIPv4(host) {
		return false
	}
	if dns.IsGoogleAIHost(domain) {
		return true
	}
	if port == "443" && cfg.MasterEnabled && cfg.YouTubeDesync && isYouTubeOrVideoQUICTarget(domain, host, appName) {
		return true
	}
	if cfg.OverseasEnabled {
		if dns.IsAntigravityApp(appName) || dns.IsStrictOverseasApp(appName) || isAntigravityTarget(domain, appName) || dns.IsAIDomain(domain) {
			return true
		}
	}
	if (cfg.YouTubeDesync || cfg.OverseasEnabled) && domain == "" && dns.IsGoogleIP(host) {
		return true
	}
	if shouldBypassAndroidForeignQUIC443ForOS(goos, dstAddr, domain, appName, cfg) {
		return true
	}
	return shouldBypassMobileQUIC443(goos, port, domain, cfg, r.hasWorkingOverseasUDPRelay())
}

// TunDialUDPTarget matches tun.DialUDPTargetFunc so tun.Manager can route captured TUN UDP flows
// through EwwoNet's smart 4-lane routing engine.
func (r *Router) TunDialUDPTarget(ctx context.Context, dstAddr, domainHint string) (net.PacketConn, error) {
	return r.TunDialUDPTargetForApp(ctx, dstAddr, domainHint, tun.ClientAppFromContext(ctx))
}

// TunDialUDPTargetForApp dials a TUN UDP PacketConn using EwwoNet's 4-lane routing and optional process name.
func (r *Router) TunDialUDPTargetForApp(ctx context.Context, dstAddr, domainHint, appName string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(domainHint) == "" && r.dnsClient != nil {
		if host, _, err := net.SplitHostPort(dstAddr); err == nil {
			domainHint = r.dnsClient.GetDomainForIP(host)
		}
	}

	cfg := config.Get()
	isSelf := tun.IsSelfProcessFromContext(ctx) || isSelfProcessApp(appName)
	appPath := tun.ClientAppPathFromContext(ctx)
	lane, cleanHost := r.classifyTargetWithPath(cfg, dstAddr, domainHint, appName, appPath)
	if isSelf && lane != laneDirect && lane != laneDirectBypass {
		if isLoopbackHost(cleanHost) {
			lane = laneDirect
		} else {
			lane = laneDirectBypass
		}
	}
	start := time.Now()
	targetLabel := cleanHost
	if targetLabel == "" {
		targetLabel = dstAddr
	}
	appTag := strings.TrimSpace(appName)
	if appTag == "" {
		if isSelf {
			appTag = "ewwonet_core.exe"
		} else {
			appTag = "tun-udp"
		}
	}

	diag.LogRoute(appTag, dstAddr, string(lane))
	telemetry.RecordStart(appTag, targetLabel, string(lane))

	if !cfg.MasterEnabled && !isSelf && isStrictAIHostOrApp(targetLabel, appName) {
		diag.Log("ROUTER", "ROUTER: fail-closed blocked strict AI UDP leak (%s -> %s) while MasterEnabled=false", appTag, targetLabel)
		telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
		return nil, errors.New("router: fail-closed blocked strict AI UDP leak while MasterEnabled=false")
	}

	agTarget := !isSelf && (isAntigravityTarget(targetLabel, appName) || dns.IsAntigravityApp(appPath))
	isPort443 := splitPortInt(dstAddr) == 443

	switch lane {
	case laneDirectBypass, laneDirect:
		if cfg.MasterEnabled && cfg.OverseasEnabled && !isSelf && !isExplicitDirectOrExemptTarget(targetLabel, appName, appPath) && !dns.IsZennoControlPlaneDomain(targetLabel) {
			pc, node, err := r.dialOverseasUDPWithOptionalPlayFallback(ctx, dstAddr, targetLabel, appName, agTarget, isAndroidPlayFallbackHost(targetLabel))
			if err != nil {
				kb.RecordFailure(targetLabel)
				telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
				return nil, err
			}
			return r.wrapSelectedUDPPacketConn(pc, node, cfg, appTag, targetLabel, appName, string(laneOverseas), start), nil
		}
		if agTarget && !dns.IsLocalOrLAN(targetLabel) {
			err := errors.New("router: Antigravity UDP blocked from direct fallback")
			kb.RecordFailure(targetLabel)
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		pc, err := DialPhysicalUDPConnected(ctx, dstAddr)
		if err != nil {
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		return wrapTrackedPacketConn(pc, appTag, targetLabel, string(lane), start, nil), nil

	case laneOverseas:
		if !cfg.OverseasEnabled {
			err := errors.New("router: overseas UDP routing is disabled")
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		r.waitOverseasStartupIfNeeded(ctx)
		pc, node, err := r.dialOverseasUDPWithOptionalPlayFallback(ctx, dstAddr, targetLabel, appName, agTarget, isAndroidPlayFallbackHost(targetLabel))
		if err != nil {
			kb.RecordFailure(targetLabel)
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		return r.wrapSelectedUDPPacketConn(pc, node, cfg, appTag, targetLabel, appName, string(lane), start), nil

	case laneSmartDNS:
		strictForeignPrivacy := cfg.MasterEnabled && cfg.OverseasEnabled && !isSelf && !isExplicitDirectOrExemptTarget(targetLabel, appName, appPath) && !dns.IsZennoControlPlaneDomain(targetLabel)
		// Try direct physical NIC UDP first ONLY when strict foreign privacy is inactive.
		if !agTarget && !strictForeignPrivacy {
			if pc, err := DialPhysicalUDPConnected(ctx, dstAddr); err == nil {
				return wrapTrackedPacketConn(pc, appTag, targetLabel, string(laneSmartDNS), start, nil), nil
			}
		}
		if cfg.OverseasEnabled {
			if pc, node, overErr := r.dialOverseasUDPWithOptionalPlayFallback(ctx, dstAddr, targetLabel, appName, agTarget, isAndroidPlayFallbackHost(targetLabel)); overErr == nil {
				telemetry.RecordAutoHeal(targetLabel, "overseas_udp", "smartdns UDP routed via overseas relay")
				return r.wrapSelectedUDPPacketConn(pc, node, cfg, appTag, targetLabel, appName, string(laneOverseas), start), nil
			}
		}
		err := errors.New("router: smartdns UDP dial failed")
		kb.RecordFailure(targetLabel)
		telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
		return nil, err

	case laneDesync:
		var overErr error
		if cfg.OverseasEnabled {
			var pc net.PacketConn
			var node *harvester.ProxyNode
			pc, node, overErr = r.dialOverseasUDPWithOptionalPlayFallback(ctx, dstAddr, targetLabel, appName, agTarget, isAndroidPlayFallbackHost(targetLabel))
			if overErr == nil {
				telemetry.RecordAutoHeal(targetLabel, "overseas_udp", "desync lane UDP routed via overseas relay")
				return r.wrapSelectedUDPPacketConn(pc, node, cfg, appTag, targetLabel, appName, string(laneOverseas), start), nil
			}
		}
		strictForeignPrivacy := cfg.MasterEnabled && cfg.OverseasEnabled && !isSelf && !isExplicitDirectOrExemptTarget(targetLabel, appName, appPath) && !dns.IsZennoControlPlaneDomain(targetLabel)
		if agTarget || (cfg.OverseasEnabled && isPort443) || strictForeignPrivacy {
			if overErr == nil {
				overErr = errors.New("router: QUIC / foreign UDP blocked without overseas UDP relay")
			}
			kb.RecordFailure(targetLabel)
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, overErr
		}
		pc, err := DialPhysicalUDPConnected(ctx, dstAddr)
		if err != nil {
			kb.RecordFailure(targetLabel)
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		return wrapTrackedPacketConn(pc, appTag, targetLabel, string(lane), start, nil), nil

	default: // laneAutoHeal
		var overErr error
		isZennoDomain := dns.IsZennoControlPlaneDomain(targetLabel)
		strictForeign := cfg.MasterEnabled && cfg.OverseasEnabled && !isSelf && !isExplicitDirectOrExemptTarget(targetLabel, appName, appPath) && !isZennoDomain
		mustOverseas := agTarget || strictForeign || (cfg.OverseasEnabled && !isZennoDomain && isForeignTarget(targetLabel))
		if mustOverseas || (cfg.OverseasEnabled && !isZennoDomain && (agTarget || isPort443)) {
			var pc net.PacketConn
			var node *harvester.ProxyNode
			pc, node, overErr = r.dialOverseasUDPWithOptionalPlayFallback(ctx, dstAddr, targetLabel, appName, agTarget, isAndroidPlayFallbackHost(targetLabel))
			if overErr == nil {
				telemetry.RecordAutoHeal(targetLabel, "overseas_udp", "foreign UDP auto-routed via overseas relay")
				return r.wrapSelectedUDPPacketConn(pc, node, cfg, appTag, targetLabel, appName, string(laneOverseas), start), nil
			}
		}
		if mustOverseas {
			if overErr == nil {
				overErr = errors.New("router: overseas/Antigravity UDP blocked without overseas UDP relay")
			}
			kb.RecordFailure(targetLabel)
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, overErr
		}
		pc, err := DialPhysicalUDPConnected(ctx, dstAddr)
		if err != nil {
			kb.RecordFailure(targetLabel)
			telemetry.RecordCompletion(appTag, targetLabel, string(lane), false, time.Since(start).Milliseconds(), 0, 0)
			return nil, err
		}
		return wrapTrackedPacketConn(pc, appTag, targetLabel, string(lane), start, nil), nil
	}
}

func (r *Router) syncTunBypasses(ctx context.Context, nodes []harvester.ProxyNode) {
	if r.tunMgr == nil {
		return
	}
	if ctx == nil {
		r.mu.RLock()
		ctx = r.ctx
		r.mu.RUnlock()
		if ctx == nil {
			ctx = context.Background()
		}
	}
	var ips []net.IP
	seen := make(map[string]struct{})
	var resolveHosts []string
	seenHosts := make(map[string]struct{})
	limit := len(nodes)
	if limit > maxVerifiedPoolSave {
		limit = maxVerifiedPoolSave
	}
	for _, n := range nodes[:limit] {
		if ctx.Err() != nil {
			break
		}
		host := strings.TrimSpace(n.Host)
		if host == "" {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			if ip4 := ip.To4(); ip4 != nil && !dns.IsSharedCDNIP(ip4) {
				s := ip4.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					ips = append(ips, ip4)
				}
			}
			continue
		}
		if r.dnsClient != nil {
			lower := strings.ToLower(host)
			if _, dup := seenHosts[lower]; !dup {
				seenHosts[lower] = struct{}{}
				resolveHosts = append(resolveHosts, host)
			}
		}
	}

	for _, awgEndpoint := range amneziawg.CollectActiveEndpointIPs() {
		cleanHost := strings.Trim(strings.TrimSpace(awgEndpoint), "[]")
		if h, _, err := net.SplitHostPort(cleanHost); err == nil {
			cleanHost = strings.Trim(h, "[]")
		}
		if cleanHost == "" {
			continue
		}
		if ip := net.ParseIP(cleanHost); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				s := ip4.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					ips = append(ips, ip4)
				}
			}
			continue
		}
		if r.dnsClient != nil {
			lower := strings.ToLower(cleanHost)
			if _, dup := seenHosts[lower]; !dup {
				seenHosts[lower] = struct{}{}
				resolveHosts = append(resolveHosts, cleanHost)
			}
		}
	}

	if len(ips) > 0 {
		updateProxyBypassesFn(r.tunMgr, ips)
		if r.manageKernelDPI.Load() {
			desync.GlobalKernelEngine().SetExcludedProxyIPs(ips)
		}
	}
	if len(resolveHosts) > 0 && r.dnsClient != nil && ctx.Err() == nil && (runtime.GOOS == "windows" || r.manageKernelDPI.Load()) {
		resBatchCtx, batchCancel := context.WithTimeout(ctx, 4*time.Second)
		defer batchCancel()

		var (
			resMu         sync.Mutex
			resWG         sync.WaitGroup
			addedResolved bool
		)
		sem := make(chan struct{}, 16)
		for _, host := range resolveHosts {
			if resBatchCtx.Err() != nil {
				break
			}
			resWG.Add(1)
			go func(h string) {
				defer resWG.Done()
				defer recoverAndLogRouter("syncTunBypasses.resolve")
				select {
				case sem <- struct{}{}:
				case <-resBatchCtx.Done():
					return
				}
				defer func() { <-sem }()

				perCtx, perCancel := context.WithTimeout(resBatchCtx, 2*time.Second)
				resolved, err := r.dnsClient.ResolveA(perCtx, h)
				perCancel()
				if err != nil {
					return
				}
				resMu.Lock()
				for _, ip4 := range resolved {
					if v4 := ip4.To4(); v4 != nil && !dns.IsSharedCDNIP(v4) {
						s := v4.String()
						if _, ok := seen[s]; !ok {
							seen[s] = struct{}{}
							ips = append(ips, v4)
							addedResolved = true
						}
					}
				}
				resMu.Unlock()
			}(host)
		}
		resWG.Wait()
		if addedResolved && len(ips) > 0 && ctx.Err() == nil {
			updateProxyBypassesFn(r.tunMgr, ips)
			if r.manageKernelDPI.Load() {
				desync.GlobalKernelEngine().SetExcludedProxyIPs(ips)
			}
		}
	}
}

func (r *Router) wrapOverseasTunConn(c net.Conn, dstAddr, targetLabel string, node *harvester.ProxyNode, start time.Time, allowKBSuccess bool) net.Conn {
	return r.wrapOverseasTunConnForApp(c, dstAddr, targetLabel, "", node, start, allowKBSuccess)
}

func (r *Router) wrapOverseasTunConnForApp(c net.Conn, dstAddr, targetLabel, appName string, node *harvester.ProxyNode, start time.Time, allowKBSuccess bool) net.Conn {
	oc := newOverseasFirstWriteConn(c, r, dstAddr, targetLabel, node, allowKBSuccess)
	oc.appName = appName
	onClose := func(ok bool, up, down int64) {
		n := oc.currentNode()
		ch := ResolveChannelClass(targetLabel, appName)
		r.recordOverseasTransferOutcome(nil, ch, targetLabel, appName, oc, n, allowKBSuccess, up, down, nil, start)
	}
	return wrapTrackedConn(oc, "tun", targetLabel, string(laneOverseas), start, onClose)
}

func isStalledDirectDesyncTransfer(isVideoHost, healedViaOverseas bool, up, down int64, elapsed time.Duration) bool {
	if healedViaOverseas || up <= 0 {
		return false
	}
	if down == 0 {
		return true
	}
	return isVideoHost && down < 16*1024 && elapsed >= 2*time.Second
}
