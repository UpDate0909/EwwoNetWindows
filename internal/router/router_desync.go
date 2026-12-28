package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"ewwonet/internal/autodetect"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/kb"
	"ewwonet/internal/telemetry"
)

func (r *Router) listAlternativeDesyncDialers() []autodetect.NamedDesyncDialer {
	if r == nil {
		return nil
	}
	active := r.getStrategy(config.Get())
	var candidates []desync.Strategy
	if r.strategyPool != nil {
		candidates = r.strategyPool.SelectDiverseStandby(active, 3)
	}
	if len(candidates) == 0 {
		for _, s := range desync.DefaultStrategies() {
			if s.Name != "" && s.Name != active.Name {
				candidates = append(candidates, s)
				if len(candidates) >= 3 {
					break
				}
			}
		}
	}
	out := make([]autodetect.NamedDesyncDialer, 0, len(candidates))
	for _, cand := range candidates {
		strat := cand
		out = append(out, autodetect.NamedDesyncDialer{
			Name: strat.Name,
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := DialPhysicalOrDirect(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &desyncProbeConn{
					Conn: conn,
					getStrat: func() desync.Strategy {
						return strat
					},
				}, nil
			},
		})
	}
	return out
}

func (r *Router) desyncProbeDial(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := DialPhysicalOrDirect(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &desyncProbeConn{
		Conn: conn,
		getStrat: func() desync.Strategy {
			return r.getStrategy(config.Get())
		},
	}, nil
}

type desyncProbeConn struct {
	net.Conn
	mu        sync.Mutex
	firstDone bool
	getStrat  func() desync.Strategy
	cleanupFn func()
}

func (d *desyncProbeConn) Write(p []byte) (int, error) {
	d.mu.Lock()
	first := !d.firstDone
	if first {
		d.firstDone = true
	}
	d.mu.Unlock()
	if first && desync.IsTLSClientHello(p) {
		cleanup, err := desync.ApplyStrategyIsolated(d.Conn, p, d.getStrat())
		d.mu.Lock()
		d.cleanupFn = cleanup
		d.mu.Unlock()
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return d.Conn.Write(p)
}

func (d *desyncProbeConn) Close() error {
	err := d.Conn.Close()
	d.mu.Lock()
	fn := d.cleanupFn
	d.cleanupFn = nil
	d.mu.Unlock()
	if fn != nil {
		fn()
	}
	return err
}

func (r *Router) isVideoDesyncInCooldown(targetLabel string) bool {
	return r.isDesyncTargetInCooldown(targetLabel, true)
}

func (r *Router) isDesyncTargetInCooldown(targetLabel string, kernelActive bool) bool {
	if r == nil {
		return false
	}
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetLabel)), "."), "[]")
	if !dns.IsGoogleVideoDomain(clean) && (kernelActive || !dns.IsYouTubeDomain(clean)) {
		return false
	}
	if !kernelActive && (dns.IsGoogleVideoDomain(clean) || dns.IsYouTubeDomain(clean)) && r.isAndroidYouTubeOverseasActive(config.Get(), kernelActive) {
		return true
	}
	r.videoDesyncCooldownMu.RLock()
	entry, ok := r.videoDesyncCooldown[clean]
	r.videoDesyncCooldownMu.RUnlock()
	return ok && !entry.until.IsZero() && time.Now().Before(entry.until)
}

func (r *Router) recordVideoDesyncFailure(targetLabel string) {
	r.recordDesyncTargetFailure(targetLabel, true)
}

func (r *Router) recordDesyncTargetFailure(targetLabel string, kernelActive bool) {
	if r == nil {
		return
	}
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetLabel)), "."), "[]")
	isVideo := dns.IsGoogleVideoDomain(clean)
	isNonKernelYT := !kernelActive && dns.IsYouTubeDomain(clean)
	if !isVideo && !isNonKernelYT {
		return
	}
	now := time.Now()
	r.videoDesyncCooldownMu.Lock()
	if r.videoDesyncCooldown == nil {
		r.videoDesyncCooldown = make(map[string]videoCooldownEntry)
	}
	if len(r.videoDesyncCooldown) > 128 {
		for k, v := range r.videoDesyncCooldown {
			if v.until.IsZero() || now.After(v.until) {
				delete(r.videoDesyncCooldown, k)
			}
		}
	}
	entry := r.videoDesyncCooldown[clean]
	if !entry.until.IsZero() && now.After(entry.until) {
		entry = videoCooldownEntry{}
	}
	entry.fails++
	if entry.fails >= videoDesyncFailThreshold {
		entry.until = now.Add(videoDesyncCooldownTTL)
	}
	r.videoDesyncCooldown[clean] = entry
	r.videoDesyncCooldownMu.Unlock()

	if !kernelActive && (isVideo || isNonKernelYT) {
		r.activateAndroidYouTubeOverseas()
	}

	if !isVideo {
		return
	}

	r.youtubeGlobalFailMu.Lock()
	cutoff := now.Add(-youtubeGlobalFailWindow)
	kept := r.youtubeGlobalFails[:0]
	for _, ts := range r.youtubeGlobalFails {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	r.youtubeGlobalFails = kept
	globalFails := len(kept)
	r.youtubeGlobalFailMu.Unlock()

	if globalFails >= youtubeGlobalFailThreshold {
		r.activateYouTubeMediaOverseas()
	}
}

func (r *Router) clearVideoDesyncCooldown(targetLabel string) {
	if r == nil {
		return
	}
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetLabel)), "."), "[]")
	if clean == "" {
		return
	}
	r.videoDesyncCooldownMu.Lock()
	delete(r.videoDesyncCooldown, clean)
	r.videoDesyncCooldownMu.Unlock()
	if (dns.IsYouTubeDomain(clean) || dns.IsGoogleVideoDomain(clean)) && (desync.GlobalKernelEngine() == nil || !desync.GlobalKernelEngine().IsActive()) {
		r.ClearAndroidYouTubeOverseas()
	}
}

func (r *Router) tryDesyncStandbyFailover(ctx context.Context, targetAddr string, firstHello []byte, failedStrat desync.Strategy) (net.Conn, []byte, desync.Strategy, int64, error) {
	return r.tryDesyncStandbyFailoverForTarget(ctx, targetAddr, "", firstHello, failedStrat)
}

func (r *Router) tryDesyncStandbyFailoverForTarget(ctx context.Context, targetAddr, targetLabel string, firstHello []byte, failedStrat desync.Strategy) (net.Conn, []byte, desync.Strategy, int64, error) {
	if r == nil || r.strategyPool == nil || !desync.IsTLSClientHello(firstHello) {
		return nil, nil, desync.Strategy{}, 0, errors.New("desync standby failover unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	failCtx, failCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer failCancel()
	ctx = failCtx

	standbyProbeWait := probeResponseWaitTimeout
	targetHost := targetAddr
	if h, _, err := net.SplitHostPort(strings.TrimSpace(targetAddr)); err == nil {
		targetHost = h
	}
	_, _, sniHost := desync.FindSNIOffset(firstHello)
	isVideoHost := dns.IsGoogleVideoDomain(targetLabel) || dns.IsGoogleVideoDomain(targetHost) || dns.IsGoogleVideoDomain(sniHost)
	if isVideoHost || dns.IsYouTubeDomain(targetLabel) || dns.IsYouTubeDomain(targetHost) || dns.IsYouTubeDomain(sniHost) {
		standbyProbeWait = videoStandbyProbeWaitTimeout
		if runtime.GOOS == "android" && standbyProbeWait < 2000*time.Millisecond {
			standbyProbeWait = 2000 * time.Millisecond
		}
	}

	tried := map[string]struct{}{
		failedStrat.Name: {},
	}
	var orderedCands []desync.Strategy
	// Select up to 2 diverse standbys first (preferring Sock-TTL / VideoVerified / distinct mechanisms),
	// preserving compatibility with pool promotion while escaping clone failure loops.
	for _, cand := range r.strategyPool.SelectDiverseStandby(failedStrat, 2) {
		if cand.Name == "" {
			continue
		}
		if _, seen := tried[cand.Name]; !seen {
			tried[cand.Name] = struct{}{}
			orderedCands = append(orderedCands, cand)
		}
	}

	// Preserve the verified web/YouTube champion in pool when only a video shard rejects WinDivert;
	// per-domain KB caching switches that shard cleanly to the winning standby (e.g. Sock-TTL2-Dis).
	if !isVideoHost {
		nextStrat, promoted := r.strategyPool.ReportFailure(failedStrat.Name)
		if len(orderedCands) < 2 && promoted && nextStrat.Name != "" {
			if _, seen := tried[nextStrat.Name]; !seen {
				tried[nextStrat.Name] = struct{}{}
				orderedCands = append(orderedCands, nextStrat)
			}
		}
	}
	if len(orderedCands) < 2 {
		if rot, ok := r.strategyPool.RotateNext(); ok && rot.Name != "" {
			if _, seen := tried[rot.Name]; !seen {
				tried[rot.Name] = struct{}{}
				orderedCands = append(orderedCands, rot)
			}
		}
	}
	if len(orderedCands) == 0 {
		return nil, nil, desync.Strategy{}, 0, errors.New("all desync standby strategies failed")
	}

	trySingleStrategy := func(attemptCtx context.Context, cand desync.Strategy) (net.Conn, []byte, int64, error) {
		r.allowKernelTarget(targetAddr, targetLabel)
		dCtx, dCancel := context.WithTimeout(attemptCtx, 1500*time.Millisecond)
		sConn, dErr := DialPhysicalOrDirect(dCtx, "tcp", targetAddr)
		dCancel()
		if dErr != nil {
			return nil, nil, 0, dErr
		}
		stopClose := context.AfterFunc(attemptCtx, func() {
			_ = sConn.Close()
		})
		probeStart := time.Now()
		probeCleanup, appErr := desync.ApplyStrategyIsolated(sConn, firstHello, cand)
		if appErr != nil {
			stopClose()
			_ = sConn.Close()
			if probeCleanup != nil {
				probeCleanup()
			}
			return nil, nil, 0, appErr
		}
		respBuf, pErr := readInitialServerResponse(sConn, standbyProbeWait)
		if probeCleanup != nil {
			probeCleanup()
		}
		if !stopClose() || attemptCtx.Err() != nil {
			_ = sConn.Close()
			if err := attemptCtx.Err(); err != nil {
				return nil, nil, 0, err
			}
			return nil, nil, 0, net.ErrClosed
		}
		if pErr == nil && len(respBuf) > 0 {
			ms := time.Since(probeStart).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			return sConn, respBuf, ms, nil
		}
		_ = sConn.Close()
		if pErr != nil {
			return nil, nil, 0, pErr
		}
		return nil, nil, 0, io.EOF
	}

	if len(orderedCands) == 1 {
		conn, respBuf, ms, err := trySingleStrategy(ctx, orderedCands[0])
		if err == nil {
			r.strategyPool.PromoteWinner(orderedCands[0].Name, ms)
			r.ytStrategyName.Store(orderedCands[0].Name)
			return conn, respBuf, orderedCands[0], ms, nil
		}
		return nil, nil, desync.Strategy{}, 0, err
	}

	// Staggered hedge (150ms or immediate on fast error): fast wins take 1 socket, stalls recover quickly.
	const desyncHedgeDelay = 150 * time.Millisecond
	type desyncRes struct {
		conn    net.Conn
		respBuf []byte
		cand    desync.Strategy
		ms      int64
		err     error
	}
	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	resCh := make(chan desyncRes, len(orderedCands))
	firstDone := make(chan struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		var res desyncRes
		defer func() {
			if rec := recover(); rec != nil {
				diag.Log("PANIC", "router[tryDesyncStandby.primary]: %v\n%s", rec, debug.Stack())
				res = desyncRes{err: fmt.Errorf("panic in desync standby primary: %v", rec)}
				select {
				case <-firstDone:
				default:
					close(firstDone)
				}
			}
			resCh <- res
		}()
		c, buf, ms, err := trySingleStrategy(raceCtx, orderedCands[0])
		if err != nil {
			close(firstDone)
		}
		res = desyncRes{conn: c, respBuf: buf, cand: orderedCands[0], ms: ms, err: err}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		var res desyncRes
		defer func() {
			if rec := recover(); rec != nil {
				diag.Log("PANIC", "router[tryDesyncStandby.alt]: %v\n%s", rec, debug.Stack())
				res = desyncRes{err: fmt.Errorf("panic in desync standby alt: %v", rec)}
			}
			resCh <- res
		}()
		timer := time.NewTimer(desyncHedgeDelay)
		defer timer.Stop()
		select {
		case <-raceCtx.Done():
			res = desyncRes{err: raceCtx.Err()}
			return
		case <-firstDone:
		case <-timer.C:
		}
		c, buf, ms, err := trySingleStrategy(raceCtx, orderedCands[1])
		res = desyncRes{conn: c, respBuf: buf, cand: orderedCands[1], ms: ms, err: err}
	}()

	var lastErr error
	var winner *desyncRes
	for i := 0; i < len(orderedCands); i++ {
		rItem := <-resCh
		if winner == nil && rItem.err == nil && rItem.conn != nil {
			itemCopy := rItem
			winner = &itemCopy
			raceCancel()
			continue
		}
		if rItem.conn != nil {
			_ = rItem.conn.Close()
		}
		if rItem.err != nil {
			lastErr = rItem.err
		}
	}
	wg.Wait()

	if winner != nil {
		r.strategyPool.PromoteWinner(winner.cand.Name, winner.ms)
		r.ytStrategyName.Store(winner.cand.Name)
		return winner.conn, winner.respBuf, winner.cand, winner.ms, nil
	}
	if lastErr == nil {
		lastErr = errors.New("all desync standby strategies failed")
	}
	return nil, nil, desync.Strategy{}, 0, lastErr
}

func (r *Router) shouldPreferOverseasOverDesync(cfg config.AppConfig, ch ChannelClass, targetLabel, appName string, isYouTubeHost bool) bool {
	if !cfg.OverseasEnabled || r == nil || r.channelSelector == nil {
		return false
	}
	ranked := r.channelSelector.RankedTools(ch, targetLabel, appName, r.toolAvailability())
	if len(ranked) == 0 || ranked[0] == ToolDesync || ranked[0] == ToolDirect {
		return false
	}
	// When YouTubeDesync is enabled, keep YouTube/GoogleVideo on direct desync unless
	// ToolDesync is actually in an active failure cooldown. Preemptively diverting YouTube
	// onto an overseas proxy merely because a tunnel scored faster causes geo-blocks on
	// RU/CIS-licensed videos (e.g. watch?v=9RRKpgskcAE) and permanently starves ToolDesync.
	if isYouTubeHost && cfg.YouTubeDesync && !r.channelSelector.IsToolInCooldown(ch, ToolDesync) {
		return false
	}
	return true
}

func (r *Router) executeDesyncOrFallback(
	ctx context.Context,
	client net.Conn,
	targetAddr, targetLabel, appName string,
	initialPayload []byte,
	cfg config.AppConfig,
	sendEstablished func() error,
	sendFailure func(),
) (bytesUp, bytesDown int64, success bool) {
	strat := r.getStrategyForDomain(cfg, targetLabel)
	isVideoHost := dns.IsGoogleVideoDomain(targetLabel)
	isYouTubeHost := isVideoHost || dns.IsYouTubeDomain(targetLabel)
	ch := ResolveChannelClass(targetLabel, appName)
	kernelActive := desync.GlobalKernelEngine() != nil && desync.GlobalKernelEngine().IsActive()
	if r.strategyPool != nil && isVideoHost {
		r.strategyPool.ObserveVideoTarget(targetAddr, targetLabel)
	}

	var (
		remote      net.Conn
		err         error
		established bool
		firstChunk  = initialPayload
	)
	preferOverseasTool := r.shouldPreferOverseasOverDesync(cfg, ch, targetLabel, appName, isYouTubeHost)
	if cfg.OverseasEnabled && (isVideoHost || (isYouTubeHost && !kernelActive)) && r.isDesyncTargetInCooldown(targetLabel, kernelActive) {
		err = errors.New("video shard desync cooldown active")
	} else if preferOverseasTool {
		if isYouTubeHost && cfg.YouTubeDesync {
			err = errors.New("desync tool cooldown active; routing via overseas tunnel")
		} else {
			err = errors.New("autonomous channel selector prefers faster tunnel over desync")
		}
	} else {
		r.allowKernelTarget(targetAddr, targetLabel)
		dialCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		remote, err = DialPhysicalOrDirect(dialCtx, "tcp", targetAddr)
		cancel()
	}

	if err == nil {
		if err := sendEstablished(); err != nil {
			_ = remote.Close()
			return 0, 0, false
		}
		established = true
		if len(firstChunk) == 0 {
			firstChunk = peekClientPayload(client, clientFirstPeekTimeout)
		}

		if len(firstChunk) > 0 && desync.IsTLSClientHello(firstChunk) {
			probeStart := time.Now()
			probeCleanup, applyErr := desync.ApplyStrategyIsolated(remote, firstChunk, strat)
			var (
				respBuf  []byte
				probeErr error
			)
			probeWait := probeResponseWaitTimeout
			if isYouTubeHost {
				probeWait = videoProbeWaitTimeout
			}
			if applyErr == nil {
				// Verify server does not reset immediately after split ClientHello.
				respBuf, probeErr = readInitialServerResponse(remote, probeWait)
			} else {
				probeErr = applyErr
			}
			if probeCleanup != nil {
				probeCleanup()
			}

			usedStrat := strat
			if probeErr == nil && len(respBuf) > 0 {
				probeMs := time.Since(probeStart).Milliseconds()
				if probeMs < 1 {
					probeMs = 1
				}
				if isVideoHost {
					r.clearVideoDesyncCooldown(targetLabel)
				}
				if r.strategyPool != nil {
					if isVideoHost {
						r.strategyPool.ReportVideoSuccess(strat.Name, probeMs)
					} else {
						r.strategyPool.ReportSuccess(strat.Name, probeMs)
					}
				}
				r.ytStrategyName.Store(strat.Name)
			} else {
				_ = remote.Close()
				remote = nil
				err = probeErr
				if err == nil {
					err = io.EOF
				}
				if sConn, sResp, winStrat, sMs, sErr := r.tryDesyncStandbyFailoverForTarget(ctx, targetAddr, targetLabel, firstChunk, strat); sErr == nil && sConn != nil {
					remote = sConn
					respBuf = sResp
					usedStrat = winStrat
					err = nil
					if isVideoHost {
						r.clearVideoDesyncCooldown(targetLabel)
					}
					if r.strategyPool != nil && isVideoHost {
						r.strategyPool.ReportVideoSuccess(winStrat.Name, sMs)
					}
					telemetry.RecordAutoHeal(targetLabel, "desync", fmt.Sprintf("desync standby healed via %s", winStrat.Name))
				}
			}

			if remote != nil && len(respBuf) > 0 {
				nw, wErr := client.Write(respBuf)
				bytesDown += int64(nw)
				if wErr != nil {
					_ = remote.Close()
					return bytesUp, bytesDown, false
				}
				pipeStart := time.Now()
				u, d, pipeErr := desync.DirectPipeContext(ctx, client, remote)
				_ = remote.Close()
				bytesUp += int64(len(firstChunk)) + u
				bytesDown += d
				ok := (pipeErr == nil || bytesDown > 0)
				if bytesDown > 0 {
					r.ytStrategyName.Store(usedStrat.Name)
					pipeDur := time.Since(pipeStart)
					r.recordYouTubeSpeed(targetLabel, bytesDown, pipeDur, true)
					r.recordChannelTraffic(ch, ToolDesync, bytesUp, bytesDown, pipeDur)
					kb.RecordSuccess(targetLabel, "desync", usedStrat.Name, "")
				}
				return bytesUp, bytesDown, ok
			}
		} else {
			var applyErr error
			if len(firstChunk) > 0 {
				_, applyErr = remote.Write(firstChunk)
			}
			if applyErr == nil {
				pipeStart := time.Now()
				u, d, pipeErr := desync.DirectPipeContext(ctx, client, remote)
				_ = remote.Close()
				bytesUp += int64(len(firstChunk)) + u
				bytesDown += d
				ok := (bytesDown > 0) || (pipeErr == nil && len(firstChunk) == 0 && u == 0)
				if bytesDown > 0 {
					r.ytStrategyName.Store(strat.Name)
					pipeDur := time.Since(pipeStart)
					r.recordYouTubeSpeed(targetLabel, bytesDown, pipeDur, true)
					r.recordChannelTraffic(ch, ToolDesync, bytesUp, bytesDown, pipeDur)
					kb.RecordSuccess(targetLabel, "desync", strat.Name, "")
				}
				return bytesUp, bytesDown, ok
			}
			_ = remote.Close()
			err = applyErr
		}
	}

	// Automatic fallback to ProtocolManager.DialOverseasForHost (fast media nodes for YouTube/Shorts)
	if cfg.OverseasEnabled {
		if !preferOverseasTool && r.channelSelector != nil && err != nil {
			r.channelSelector.RecordFailure(ch, ToolDesync, err)
		}
		if isVideoHost || (isYouTubeHost && !kernelActive) {
			r.recordDesyncTargetFailure(targetLabel, kernelActive)
		}
		diag.Log("ROUTER", "Desync failed for %s (%v), auto-healing via overseas tunnel", targetLabel, err)
		overCtx, overCancel := context.WithTimeout(ctx, defaultDialTimeout*2)
		overAddr := overseasDialAddrForTarget(targetAddr, targetLabel)
		allowKB := !isProtectedDesyncDomain(cfg, targetLabel)
		if len(firstChunk) > 0 {
			overConn, node, respBuf, overErr := dialOverseasAndReplayForApp(overCtx, r, overAddr, targetLabel, appName, firstChunk, nil)
			overCancel()
			if overErr == nil && overConn != nil {
				defer overConn.Close()
				if !established {
					if err := sendEstablished(); err != nil {
						return 0, 0, false
					}
					established = true
				}
				telemetry.RecordAutoHeal(targetLabel, "overseas_fallback", fmt.Sprintf("desync error: %v", err))
				bytesUp += int64(len(firstChunk))
				if len(respBuf) > 0 {
					nw, wErr := client.Write(respBuf)
					bytesDown += int64(nw)
					if wErr != nil {
						return bytesUp, bytesDown, false
					}
				}
				pipeStart := time.Now()
				u, d, pipeErr := desync.DirectPipeContext(ctx, client, overConn)
				bytesUp += u
				bytesDown += d
				ok := (bytesDown > 0) || (pipeErr == nil && bytesUp == 0)
				if bytesDown > 0 && node != nil {
					r.recordYouTubeSpeed(targetLabel, bytesDown, time.Since(pipeStart), false)
					r.recordChannelTraffic(ch, r.toolForNode(node), bytesUp, bytesDown, time.Since(pipeStart))
					if allowKB {
						kb.RecordSuccess(targetLabel, "overseas", node.Protocol, node.CountryCode)
					}
				} else if bytesUp > 0 || pipeErr != nil {
					if r.channelSelector != nil && node != nil {
						r.channelSelector.RecordFailure(ch, r.toolForNode(node), pipeErr)
					}
					kb.RecordFailure(targetLabel)
				}
				return bytesUp, bytesDown, ok
			}
		} else {
			overConn, node, overErr := r.dialFallbackOverseas(overCtx, targetAddr, targetLabel, appName)
			overCancel()
			if overErr == nil && overConn != nil {
				oc := newOverseasFirstWriteConn(overConn, r, overAddr, targetLabel, node, allowKB)
				oc.appName = appName
				defer oc.Close()
				telemetry.RecordAutoHeal(targetLabel, "overseas_fallback", fmt.Sprintf("desync error: %v", err))
				if !established {
					if err := sendEstablished(); err != nil {
						return 0, 0, false
					}
					established = true
				}
				pipeStart := time.Now()
				u, d, pipeErr := desync.DirectPipeContext(ctx, client, oc)
				bytesUp += u
				bytesDown += d
				finalNode := oc.currentNode()
				wroteFirst := oc.wroteFirst()
				stalled := oc.stalledWithoutAppResponse()
				ok := !stalled && ((d > 0) || (pipeErr == nil && !wroteFirst))
				r.recordOverseasTransferOutcome(ctx, ch, targetLabel, appName, oc, finalNode, allowKB, u, d, pipeErr, pipeStart)
				return bytesUp, bytesDown, ok
			}
		}
	}

	kb.RecordFailure(targetLabel)
	if !established {
		sendFailure()
	}
	return bytesUp, bytesDown, false
}
