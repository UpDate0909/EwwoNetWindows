package router

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/telemetry"
	"ewwonet/internal/tun"
)

func isPlayStoreHost(host string) bool {
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), "[]")
	return clean == "play.google.com" ||
		clean == "play.googleapis.com" ||
		clean == "play-fe.googleapis.com" ||
		clean == "play-lh.googleusercontent.com"
}

func isStrictCloudCodeOrAIOnlyHost(clean string) bool {
	if clean == "" {
		return false
	}
	if dns.IsGoogleAIHost(clean) {
		return true
	}
	strictHosts := []string{
		"antigravity.google",
		"antigravity.googleapis.com",
		"antigravity.dev",
		"antigravity-unleash.goog",
		"daily-cloudcode-pa.googleapis.com",
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"autopush-cloudcode-pa.googleapis.com",
		"staging-cloudcode-pa.googleapis.com",
		"cloudaicompanion.googleapis.com",
		"aicode.googleapis.com",
		"businessaicode.googleapis.com",
		"codeassist.google.com",
		"aisandbox-pa.googleapis.com",
		"aiplatform.googleapis.com",
		"generativelanguage.googleapis.com",
		"cloudresourcemanager.googleapis.com",
	}
	for _, s := range strictHosts {
		if clean == s || strings.HasSuffix(clean, "."+s) {
			return true
		}
	}
	return strings.HasPrefix(clean, "antigravity-") && strings.HasSuffix(clean, ".run.app")
}

func isAndroidChromeOrGMSCompanionFallbackHost(clean string) bool {
	if clean == "" {
		return false
	}
	companionHosts := []string{
		"optimizationguide-pa.googleapis.com",
		"clientservices.googleapis.com",
		"www.googleapis.com",
		"googleusercontent.com",
		"www.gstatic.com",
		"storage.googleapis.com",
		"edgedl.me.gvt1.com",
		"oauthaccountmanager.googleapis.com",
		"apis.google.com",
		"geller-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"chromegemini-pa.googleapis.com",
	}
	for _, h := range companionHosts {
		if clean == h || strings.HasSuffix(clean, "."+h) {
			return true
		}
	}
	return false
}

func isAndroidPlayFallbackHostForOS(goos, host string) bool {
	if goos != "android" {
		return false
	}
	clean := normalizeRouterHost(host)
	if isPlayStoreHost(clean) || isAndroidChromeOrGMSCompanionFallbackHost(clean) {
		return true
	}
	if clean == "" {
		return true
	}
	if isStrictCloudCodeOrAIOnlyHost(clean) {
		return false
	}
	if net.ParseIP(clean) != nil {
		return true
	}
	return dns.IsAIRegionRestrictedHost(clean) || dns.IsGoogleOAuthSessionHost(clean)
}

func isAndroidPlayFallbackHost(host string) bool {
	return isAndroidPlayFallbackHostForOS(runtime.GOOS, host)
}

func (r *Router) dialAntigravityWithOptionalPlayFallback(ctx context.Context, targetAddr, domainHint string, allowPlayFallback bool) (net.Conn, *harvester.ProxyNode, error) {
	triedPin := false
	if allowPlayFallback && shouldShareAndroidGoogleOAuthPinForOS("android", domainHint) && r.pm != nil {
		triedPin = true
		if pinConn, pinNode, pinErr := r.pm.DialPinnedOAuthNodeIfAvailable(ctx, targetAddr); pinErr == nil && pinConn != nil {
			return pinConn, pinNode, nil
		}
	}
	r.ensureAntigravityReadyOnColdStart(ctx)
	dialStart := time.Now()
	conn, node, err := r.pm.DialOverseasForAntigravity(ctx, targetAddr, domainHint)
	r.recordChannelOutcome(ChannelAIStrict, r.toolForNode(node), dialStart, err)
	if err == nil {
		if allowPlayFallback && node != nil && shouldShareAndroidGoogleOAuthPinForOS("android", domainHint) && r.pm != nil {
			r.pm.SetAndroidOAuthFallbackPin(domainHint, node)
		}
		return conn, node, nil
	}
	if allowPlayFallback {
		if !triedPin && r.pm != nil {
			if pinConn, pinNode, pinErr := r.pm.DialPinnedOAuthNodeIfAvailable(ctx, targetAddr); pinErr == nil && pinConn != nil {
				return pinConn, pinNode, nil
			}
		}
		// Bypass DialOverseasForHost (which re-enters DialOverseasForAntigravity via
		// isAntigravityDomain) and dial the general verified overseas pool instead.
		fbConn, fbNode, fbErr := r.pm.DialOverseas(ctx, targetAddr)
		if fbErr == nil {
			if fbNode != nil {
				r.pm.SetAndroidOAuthFallbackPin(domainHint, fbNode)
			}
			return fbConn, fbNode, nil
		}
		return nil, nil, fmt.Errorf("%w (android play fallback: %v)", err, fbErr)
	}
	return conn, node, err
}

func (r *Router) dialOverseasForTarget(ctx context.Context, targetAddr, domainHint, appName string) (net.Conn, *harvester.ProxyNode, error) {
	return r.dialOverseasForTargetForOS(ctx, runtime.GOOS, targetAddr, domainHint, appName)
}

func (r *Router) dialOverseasForTargetForOS(ctx context.Context, goos, targetAddr, domainHint, appName string) (net.Conn, *harvester.ProxyNode, error) {
	appPath := tun.ClientAppPathFromContext(ctx)
	isAGProcess := isAntigravityAppOrPath(appName, appPath)
	if isAntigravityTargetWithPath(domainHint, appName, appPath) || strings.EqualFold(strings.TrimSpace(appName), "antigravity-ai") {
		allowFallback := isAndroidPlayFallbackHostForOS(goos, domainHint) &&
			!isAGProcess &&
			!strings.EqualFold(strings.TrimSpace(appName), "antigravity-ai")
		return r.dialAntigravityWithOptionalPlayFallback(ctx, targetAddr, domainHint, allowFallback)
	}

	effectiveHost := r.effectiveTargetHost(targetAddr, domainHint)
	ch := ResolveChannelClass(effectiveHost, appName)
	shareAndroidOAuthPin := shouldShareAndroidGoogleOAuthPinForOS(goos, effectiveHost)
	cfHosted := manager.IsCloudflareHostedTarget(targetAddr, domainHint) || manager.IsCloudflareHostedTarget(targetAddr, effectiveHost)

	if shareAndroidOAuthPin && r.pm != nil {
		if pinConn, pinNode, pinErr := r.pm.DialPinnedOAuthNodeIfAvailable(ctx, targetAddr); pinErr == nil && pinConn != nil {
			return pinConn, pinNode, nil
		}
	}

	tgEligible := ch == ChannelTelegram && r.canUseTGWSForTarget(targetAddr, domainHint, appName, nil)
	masqueEligible := ch != ChannelAIStrict && r.masqueMgr != nil && r.masqueMgr.Status().Ready && IsToolAllowed(ch, ToolMASQUE, effectiveHost, appName)
	var tgTried, masqueTried bool
	if r.channelSelector != nil && (tgEligible || (masqueEligible && !cfHosted && !shareAndroidOAuthPin)) {
		if ranked := r.channelSelector.RankedTools(ch, effectiveHost, appName, r.toolAvailability()); len(ranked) > 0 {
			switch ranked[0] {
			case ToolTGWS:
				if tgEligible {
					tgTried = true
					if wsConn, tgNode, tgErr := r.dialViaTGWS(ctx, targetAddr, domainHint, nil); tgErr == nil {
						return wsConn, tgNode, nil
					}
				}
			case ToolMASQUE:
				if masqueEligible && !cfHosted && !shareAndroidOAuthPin {
					masqueTried = true
					if wConn, wNode, wErr := r.dialViaMASQUEOrWarpPlusTCP(ctx, ch, effectiveHost, appName, targetAddr); wErr == nil {
						return wConn, wNode, nil
					}
				}
			}
		}
	}

	dialStart := time.Now()
	conn, node, err := r.pm.DialOverseasForHost(ctx, targetAddr, domainHint)
	r.recordChannelOutcome(ch, r.toolForNode(node), dialStart, err)
	if err == nil {
		if shareAndroidOAuthPin && node != nil {
			r.pm.SetAndroidOAuthFallbackPin(effectiveHost, node)
		}
		return conn, node, nil
	}

	if tgEligible && !tgTried {
		if wsConn, tgNode, tgErr := r.dialViaTGWS(ctx, targetAddr, domainHint, nil); tgErr == nil {
			telemetry.RecordAutoHeal(effectiveHost, "tgws_fallback", "overseas Telegram failed; switched to built-in tgws relay")
			return wsConn, tgNode, nil
		}
	}

	if masqueEligible && !masqueTried {
		if wConn, wNode, wErr := r.dialViaMASQUEOrWarpPlusTCP(ctx, ch, effectiveHost, appName, targetAddr); wErr == nil {
			telemetry.RecordAutoHeal(effectiveHost, "warp_plus_fallback", "overseas proxies failed; switched to built-in WARP+")
			return wConn, wNode, nil
		}
	}

	return nil, node, err
}

func (r *Router) routeStream(
	ctx context.Context,
	client net.Conn,
	targetAddr, host, appName string,
	initialPayload []byte,
	sendEstablished func() error,
	sendFailure func(),
) {
	cfg := config.Get()
	lane, cleanHost := r.classifyTargetWithPath(cfg, targetAddr, host, appName, tun.ClientAppPathFromContext(ctx))
	start := time.Now()
	if appName == "" {
		appName = "system"
	}
	targetLabel := cleanHost
	if targetLabel == "" {
		targetLabel = targetAddr
	}

	diag.LogRoute(appName, targetAddr, string(lane))
	telemetry.RecordStart(appName, targetLabel, string(lane))

	var (
		bytesUp   int64
		bytesDown int64
		success   bool
	)
	defer func() {
		latencyMs := time.Since(start).Milliseconds()
		telemetry.RecordCompletion(appName, targetLabel, string(lane), success, latencyMs, bytesUp, bytesDown)
	}()

	if !cfg.MasterEnabled && isStrictAIHostOrApp(cleanHost, appName) {
		diag.Log("ROUTER", "ROUTER: fail-closed blocked strict AI leak (%s -> %s) while MasterEnabled=false", appName, targetLabel)
		sendFailure()
		return
	}

	switch lane {
	case laneDirectBypass, laneDirect:
		dialTarget := targetAddr
		if lane == laneDirect && dns.IsDirectGameDomain(targetLabel) && r.dnsClient != nil {
			if rawHost, portStr, splitErr := net.SplitHostPort(targetAddr); splitErr == nil && rawHost != "" && net.ParseIP(strings.Trim(rawHost, "[]")) == nil {
				resCtx, resCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				ips, resErr := r.dnsClient.ResolveA(resCtx, rawHost)
				resCancel()
				if resErr == nil && len(ips) > 0 {
					dialTarget = net.JoinHostPort(ips[0].String(), portStr)
				}
			}
		}
		dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
		remote, err := DialPhysicalOrDirect(dialCtx, "tcp", dialTarget)
		cancel()
		if err != nil {
			sendFailure()
			return
		}
		defer remote.Close()
		if err := sendEstablished(); err != nil {
			return
		}
		if len(initialPayload) > 0 {
			nw, wErr := remote.Write(initialPayload)
			bytesUp += int64(nw)
			if wErr != nil {
				return
			}
		}
		u, d, pipeErr := desync.DirectPipeContext(ctx, client, remote)
		bytesUp += u
		bytesDown += d
		success = (pipeErr == nil || u > 0 || d > 0)

	case laneOverseas:
		bytesUp, bytesDown, success = r.executeOverseasStream(ctx, client, targetAddr, targetLabel, appName, initialPayload, cfg, sendEstablished, sendFailure)

	case laneSmartDNS:
		dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout*2)
		remote, node, usedSmartDNS, err := r.dialSmartDNSOrFallback(dialCtx, cfg, targetAddr, targetLabel, appName)
		cancel()
		if err != nil {
			kb.RecordFailure(targetLabel)
			sendFailure()
			return
		}
		defer remote.Close()
		if err := sendEstablished(); err != nil {
			return
		}
		if len(initialPayload) > 0 {
			nw, wErr := remote.Write(initialPayload)
			bytesUp += int64(nw)
			if wErr != nil {
				kb.RecordFailure(targetLabel)
				return
			}
		}
		pipeStart := time.Now()
		u, d, pipeErr := desync.DirectPipeContext(ctx, client, remote)
		bytesUp += u
		bytesDown += d
		success = (d > 0) || (pipeErr == nil && len(initialPayload) == 0 && u == 0)
		ch := ResolveChannelClass(targetLabel, appName)
		if d > 0 {
			if dc, isDC := remote.(*desyncFirstWriteConn); isDC && dc.wasHealed() {
				// Auto-heal path already recorded desync/overseas outcome in KB.
			} else if usedSmartDNS {
				kb.RecordSuccess(targetLabel, "smartdns", "smartdns", "")
			} else if node != nil && !isProtectedDesyncDomain(cfg, targetLabel) {
				kb.RecordSuccess(targetLabel, "overseas", node.Protocol, node.CountryCode)
			}
			if node != nil {
				r.recordChannelTraffic(ch, r.toolForNode(node), bytesUp, bytesDown, time.Since(pipeStart))
			}
		} else if u > 0 || pipeErr != nil {
			if r.channelSelector != nil && node != nil {
				r.channelSelector.RecordFailure(ch, r.toolForNode(node), pipeErr)
			}
			kb.RecordFailure(targetLabel)
		}

	case laneDesync:
		bytesUp, bytesDown, success = r.executeDesyncOrFallback(ctx, client, targetAddr, targetLabel, appName, initialPayload, cfg, sendEstablished, sendFailure)

	case laneAutoHeal:
		if cfg.MasterEnabled && cfg.OverseasEnabled && isForeignTarget(targetLabel) && !dns.IsZennoControlPlaneDomain(targetLabel) {
			bytesUp, bytesDown, success = r.executeOverseasStream(ctx, client, targetAddr, targetLabel, appName, initialPayload, cfg, sendEstablished, sendFailure)
			return
		}
		if cfg.SmartAutoDetect && !cfg.OverseasEnabled && isForeignTarget(targetLabel) {
			r.observeDomainAsync(targetLabel, splitPortInt(targetAddr))
		}
		bytesUp, bytesDown, success = r.executeAutoHealDirect(ctx, client, targetAddr, targetLabel, appName, initialPayload, cfg, sendEstablished, sendFailure)
	}
}

func (r *Router) executeOverseasStream(
	ctx context.Context,
	client net.Conn,
	targetAddr, targetLabel, appName string,
	initialPayload []byte,
	cfg config.AppConfig,
	sendEstablished func() error,
	sendFailure func(),
) (bytesUp, bytesDown int64, success bool) {
	overAddr := targetAddr
	if dns.IsGoogleVideoDomain(targetLabel) || dns.IsYouTubeDomain(targetLabel) {
		overAddr = overseasDialAddrForTarget(targetAddr, targetLabel)
	}
	dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout*2)
	r.waitOverseasStartupIfNeeded(dialCtx)
	remote, node, err := r.dialOverseasForTarget(dialCtx, overAddr, targetLabel, appName)
	cancel()
	if err != nil {
		r.recordLaneFailure(ctx, targetLabel, appName, err)
		kb.RecordFailure(targetLabel)
		sendFailure()
		return 0, 0, false
	}
	oc := newOverseasFirstWriteConn(remote, r, overAddr, targetLabel, node, !isProtectedDesyncDomain(cfg, targetLabel))
	oc.appName = appName
	defer oc.Close()
	if err := sendEstablished(); err != nil {
		return 0, 0, false
	}
	if len(initialPayload) > 0 {
		nw, wErr := oc.Write(initialPayload)
		bytesUp += int64(nw)
		if wErr != nil {
			r.recordLaneFailure(ctx, targetLabel, appName, wErr)
			kb.RecordFailure(targetLabel)
			return bytesUp, 0, false
		}
	}
	pipeStart := time.Now()
	u, d, pipeErr := desync.DirectPipeContext(ctx, client, oc)
	bytesUp += u
	bytesDown += d
	finalNode := oc.currentNode()
	wroteFirst := oc.wroteFirst()
	stalled := oc.stalledWithoutAppResponse()
	success = !stalled && ((d > 0) || (pipeErr == nil && !wroteFirst))
	ch := ResolveChannelClass(r.effectiveTargetHost(overAddr, targetLabel), appName)
	allowKB := finalNode != nil && !isProtectedDesyncDomain(cfg, targetLabel) && finalNode.Protocol != "tgws" && finalNode.Protocol != "masque"
	r.recordOverseasTransferOutcome(ctx, ch, targetLabel, appName, oc, finalNode, allowKB, u, d, pipeErr, pipeStart)
	return bytesUp, bytesDown, success
}

func (r *Router) dialFallbackOverseas(ctx context.Context, targetAddr, targetLabel, appName string) (net.Conn, *harvester.ProxyNode, error) {
	dialAddr := overseasDialAddrForTarget(targetAddr, targetLabel)
	return r.dialOverseasForTarget(ctx, dialAddr, targetLabel, appName)
}

func (r *Router) executeAutoHealDirect(
	ctx context.Context,
	client net.Conn,
	targetAddr, targetLabel, appName string,
	initialPayload []byte,
	cfg config.AppConfig,
	sendEstablished func() error,
	sendFailure func(),
) (bytesUp, bytesDown int64, success bool) {
	dialAddr := targetAddr
	usedAutoSmartDNS := false
	r.mu.RLock()
	autoSD := r.smartDNS
	r.mu.RUnlock()
	dh := r.DNSHealth()
	smartHealthOK := dh == nil || strings.TrimSpace(dh.Summary().ActiveSmartDNS) != ""
	smartBackoffOK := time.Now().UnixNano() >= r.smartDNSBackoffUntil.Load()
	if autoSD != nil && r.EffectiveSmartDNSURL() != "" && smartHealthOK && smartBackoffOK &&
		isForeignTarget(targetLabel) && !dns.IsZennoControlPlaneDomain(targetLabel) {
		if rawHost, portStr, splitErr := net.SplitHostPort(targetAddr); splitErr == nil && rawHost != "" && net.ParseIP(rawHost) == nil {
			resCtx, resCancel := context.WithTimeout(ctx, 1200*time.Millisecond)
			ips, resErr := autoSD.ResolveA(resCtx, rawHost)
			resCancel()
			if resErr == nil && len(ips) > 0 {
				dialAddr = net.JoinHostPort(ips[0].String(), portStr)
				usedAutoSmartDNS = true
			} else if resErr != nil && ctx.Err() == nil {
				r.smartDNSBackoffUntil.Store(time.Now().Add(30 * time.Second).UnixNano())
			}
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
	var remote net.Conn
	var directErr error
	if usedAutoSmartDNS {
		remote, directErr = r.dialSmartDNSTarget(dialCtx, "tcp", dialAddr)
	} else {
		remote, directErr = DialPhysicalOrDirect(dialCtx, "tcp", dialAddr)
	}
	cancel()
	if directErr != nil && usedAutoSmartDNS {
		usedAutoSmartDNS = false
		dialAddr = targetAddr
		dialCtx2, cancel2 := context.WithTimeout(ctx, defaultDialTimeout)
		remote, directErr = DialPhysicalOrDirect(dialCtx2, "tcp", dialAddr)
		cancel2()
	}

	if directErr == nil {
		if err := sendEstablished(); err != nil {
			_ = remote.Close()
			return 0, 0, false
		}
		firstChunk := initialPayload
		if len(firstChunk) == 0 {
			firstChunk = peekClientPayload(client, clientFirstPeekTimeout)
		}
		if len(firstChunk) == 0 {
			// Server-speaks-first or idle stream: direct pipe immediately.
			u, d, pipeErr := desync.DirectPipeContext(ctx, client, remote)
			_ = remote.Close()
			if usedAutoSmartDNS && d > 0 {
				kb.RecordSuccess(targetLabel, "smartdns", "smartdns", "")
			}
			return u, d, (pipeErr == nil || u > 0 || d > 0)
		}

		// Write first chunk and probe server response for DPI RST/timeout.
		nw, wErr := remote.Write(firstChunk)
		bytesUp += int64(nw)
		if wErr == nil {
			respBuf, probeErr := readInitialServerResponse(remote, probeResponseWaitTimeout)
			if probeErr == nil && len(respBuf) > 0 {
				cw, cErr := client.Write(respBuf)
				bytesDown += int64(cw)
				if cErr != nil {
					_ = remote.Close()
					return bytesUp, bytesDown, false
				}
				u, d, pipeErr := desync.DirectPipeContext(ctx, client, remote)
				_ = remote.Close()
				bytesUp += u
				bytesDown += d
				if usedAutoSmartDNS && bytesDown > 0 {
					kb.RecordSuccess(targetLabel, "smartdns", "smartdns", "")
				}
				return bytesUp, bytesDown, (pipeErr == nil || bytesDown > 0)
			}
			_ = remote.Close()
			directErr = probeErr
		} else {
			_ = remote.Close()
			directErr = wErr
		}

		// Direct probe failed (TCP reset/timeout/block) -> auto-heal with desync then overseas.
		if desync.IsTLSClientHello(firstChunk) {
			strat := r.getStrategyForDomain(cfg, targetLabel)
			dCtx, dCancel := context.WithTimeout(ctx, defaultDialTimeout)
			var dConn net.Conn
			var dErr error
			if usedAutoSmartDNS {
				dConn, dErr = r.dialSmartDNSTarget(dCtx, "tcp", dialAddr)
			} else {
				dConn, dErr = DialPhysicalOrDirect(dCtx, "tcp", dialAddr)
			}
			dCancel()
			if dErr == nil {
				healCleanup, appErr := desync.ApplyStrategyIsolated(dConn, firstChunk, strat)
				if appErr == nil {
					respBuf, pErr := readInitialServerResponse(dConn, probeResponseWaitTimeout)
					if healCleanup != nil {
						healCleanup()
					}
					if pErr == nil && len(respBuf) > 0 {
						telemetry.RecordAutoHeal(targetLabel, "desync", fmt.Sprintf("direct reset healed via %s", strat.Name))
						kb.RecordSuccess(targetLabel, "desync", strat.Name, "")
						cw, _ := client.Write(respBuf)
						bytesDown += int64(cw)
						u, d, _ := desync.DirectPipeContext(ctx, client, dConn)
						_ = dConn.Close()
						return bytesUp + int64(len(firstChunk)) + u, bytesDown + d, true
					}
				} else if healCleanup != nil {
					healCleanup()
				}
				_ = dConn.Close()
			}
		}

		if cfg.OverseasEnabled && (isForeignTarget(targetLabel) || isAntigravityTarget(targetLabel, appName) || dns.IsGoogleIP(targetLabel)) {
			overCtx, overCancel := context.WithTimeout(ctx, defaultDialTimeout*2)
			overConn, node, overErr := r.dialFallbackOverseas(overCtx, targetAddr, targetLabel, appName)
			overCancel()
			if overErr == nil {
				defer overConn.Close()
				telemetry.RecordAutoHeal(targetLabel, "overseas_fallback", fmt.Sprintf("direct probe failed: %v", directErr))
				if nw, wErr := overConn.Write(firstChunk); wErr == nil {
					bytesUp += int64(nw)
					u, d, pipeErr := desync.DirectPipeContext(ctx, client, overConn)
					bytesUp += u
					bytesDown += d
					ok := (d > 0) || (pipeErr == nil && bytesUp == 0)
					if d > 0 && node != nil && !isProtectedDesyncDomain(cfg, targetLabel) {
						kb.RecordSuccess(targetLabel, "overseas", node.Protocol, node.CountryCode)
					} else if d == 0 && bytesUp > 0 {
						kb.RecordFailure(targetLabel)
					}
					return bytesUp, bytesDown, ok
				}
			}
		}

		kb.RecordFailure(targetLabel)
		return bytesUp, bytesDown, false
	}

	// Direct dial itself failed -> auto-heal via overseas if foreign and overseas enabled.
	if cfg.OverseasEnabled && (isForeignTarget(targetLabel) || isAntigravityTarget(targetLabel, appName) || dns.IsGoogleIP(targetLabel)) {
		overCtx, overCancel := context.WithTimeout(ctx, defaultDialTimeout*2)
		overConn, node, overErr := r.dialFallbackOverseas(overCtx, targetAddr, targetLabel, appName)
		overCancel()
		if overErr == nil {
			defer overConn.Close()
			telemetry.RecordAutoHeal(targetLabel, "overseas_fallback", fmt.Sprintf("direct dial failed: %v", directErr))
			if err := sendEstablished(); err != nil {
				return 0, 0, false
			}
			if len(initialPayload) > 0 {
				nw, wErr := overConn.Write(initialPayload)
				bytesUp += int64(nw)
				if wErr != nil {
					kb.RecordFailure(targetLabel)
					return bytesUp, bytesDown, false
				}
			}
			u, d, pipeErr := desync.DirectPipeContext(ctx, client, overConn)
			bytesUp += u
			bytesDown += d
			ok := (d > 0) || (pipeErr == nil && bytesUp == 0)
			if d > 0 && node != nil && !isProtectedDesyncDomain(cfg, targetLabel) {
				kb.RecordSuccess(targetLabel, "overseas", node.Protocol, node.CountryCode)
			} else if d == 0 && bytesUp > 0 {
				kb.RecordFailure(targetLabel)
			}
			return bytesUp, bytesDown, ok
		}
	}

	kb.RecordFailure(targetLabel)
	sendFailure()
	return 0, 0, false
}

func (r *Router) dialSmartDNSOrFallback(ctx context.Context, cfg config.AppConfig, targetAddr, targetLabel, appName string) (net.Conn, *harvester.ProxyNode, bool, error) {
	host, portStr, splitErr := net.SplitHostPort(targetAddr)
	if splitErr != nil {
		host = strings.Trim(targetAddr, "[]")
		portStr = "443"
	}
	resolveHost := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), "[]")
	if net.ParseIP(resolveHost) != nil || resolveHost == "" {
		resolveHost = strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetLabel)), "."), "[]")
	}

	r.mu.RLock()
	sd := r.smartDNS
	r.mu.RUnlock()

	var smartErr error
	if sd != nil && resolveHost != "" && net.ParseIP(resolveHost) == nil {
		resolveCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
		ips, err := sd.ResolveA(resolveCtx, resolveHost)
		cancel()
		if err == nil && len(ips) > 0 {
			for _, ip := range ips {
				resolvedAddr := net.JoinHostPort(ip.String(), portStr)
				dialCtx, dCancel := context.WithTimeout(ctx, defaultDialTimeout)
				conn, dErr := r.dialSmartDNSTarget(dialCtx, "tcp", resolvedAddr)
				dCancel()
				if dErr == nil {
					if ip.IsLoopback() || isLoopbackRemoteConn(conn) {
						return conn, nil, true, nil
					}
					dc := newDesyncFirstWriteConn(conn, r.getStrategyForDomain(cfg, targetLabel), r, targetAddr, targetLabel, cfg.OverseasEnabled, false, true)
					dc.appName = appName
					dc.desyncDstAddr = resolvedAddr
					return dc, nil, true, nil
				}
				smartErr = dErr
			}
		} else if err != nil {
			smartErr = err
		} else {
			smartErr = errors.New("smartdns returned no A records")
		}
	} else {
		smartErr = errors.New("smartdns unavailable for target")
	}

	if cfg.OverseasEnabled {
		diag.Log("ROUTER", "SmartDNS dial failed for %s (%v), falling back to overseas", targetLabel, smartErr)
		overConn, node, overErr := r.dialOverseasForTarget(ctx, targetAddr, targetLabel, appName)
		if overErr == nil {
			telemetry.RecordAutoHeal(targetLabel, "overseas_fallback", fmt.Sprintf("smartdns failed: %v", smartErr))
			return overConn, node, false, nil
		}
		return nil, nil, false, fmt.Errorf("smartdns (%v) and overseas fallback (%v) failed", smartErr, overErr)
	}

	return nil, nil, false, smartErr
}

func (r *Router) dialSmartDNSTarget(ctx context.Context, network, addr string) (net.Conn, error) {
	r.mu.RLock()
	fn := r.smartDNSTargetDialFn
	r.mu.RUnlock()
	if fn != nil {
		return fn(ctx, network, addr)
	}
	return DialPhysicalOrDirect(ctx, network, addr)
}

func isLoopbackRemoteConn(conn net.Conn) bool {
	if conn == nil || conn.RemoteAddr() == nil {
		return false
	}
	tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
	return ok && tcpAddr.IP != nil && tcpAddr.IP.IsLoopback()
}
