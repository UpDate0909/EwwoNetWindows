package router

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/dns"
	"ewwonet/internal/kb"
	"ewwonet/internal/telemetry"
)

// desyncFirstWriteConn handles first-roundtrip TLS ClientHello coalescing, DPI desync,
// and synchronized fallback to Desync / ProtocolManager.DialOverseasForHost for TUN TCP streams.
type desyncFirstWriteConn struct {
	net.Conn
	mu                sync.Mutex
	cond              *sync.Cond
	firstDone         bool
	readDone          bool
	healAttempted     bool
	healing           bool
	healedViaOverseas bool
	closed            bool
	readInFlight      atomic.Bool
	probeArmed        atomic.Bool
	pendingBuf        []byte
	flushTimer        *time.Timer
	firstHello        []byte
	unread            []byte
	strat             desync.Strategy
	router            *Router
	dstAddr           string
	desyncDstAddr     string
	targetLabel       string
	appName           string
	canFallback       bool
	applyDesync       bool
	healWithSync      bool
	healCtx           context.Context
	healCancel        context.CancelFunc
	probeCleanup      func()
}

func newDesyncFirstWriteConn(conn net.Conn, strat desync.Strategy, r *Router, dstAddr, targetLabel string, canFallback, applyDesync, healWithSync bool) *desyncFirstWriteConn {
	hCtx, hCancel := context.WithCancel(context.Background())
	dc := &desyncFirstWriteConn{
		Conn:         conn,
		strat:        strat,
		router:       r,
		dstAddr:      dstAddr,
		targetLabel:  targetLabel,
		canFallback:  canFallback,
		applyDesync:  applyDesync,
		healWithSync: healWithSync,
		healCtx:      hCtx,
		healCancel:   hCancel,
	}
	dc.cond = sync.NewCond(&dc.mu)
	return dc
}

func (d *desyncFirstWriteConn) wasHealed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.healAttempted && d.readDone
}

func (d *desyncFirstWriteConn) wasHealedViaOverseas() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.healAttempted && d.readDone && d.healedViaOverseas
}

func (d *desyncFirstWriteConn) initialProbeTimeout() time.Duration {
	if dns.IsGoogleVideoDomain(d.targetLabel) {
		if runtime.GOOS == "android" && d.applyDesync && d.strat.Disorder && d.strat.FakeTTL > 0 {
			// On cellular/Wi-Fi Android links, ByeDPI IP_TTL disorder waits for a TCP RTO retransmit.
			return 2000 * time.Millisecond
		}
		return videoProbeWaitTimeout
	}
	return desyncInitialReadTimeout
}

func (d *desyncFirstWriteConn) setProbeCleanup(fn func()) {
	d.mu.Lock()
	old := d.probeCleanup
	d.probeCleanup = fn
	d.mu.Unlock()
	if old != nil {
		old()
	}
}

func (d *desyncFirstWriteConn) releaseProbeCleanup() {
	d.mu.Lock()
	fn := d.probeCleanup
	d.probeCleanup = nil
	d.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (d *desyncFirstWriteConn) Close() error {
	d.mu.Lock()
	d.closed = true
	if d.flushTimer != nil {
		d.flushTimer.Stop()
		d.flushTimer = nil
	}
	if d.healCancel != nil {
		d.healCancel()
	}
	conn := d.Conn
	d.cond.Broadcast()
	d.mu.Unlock()
	var err error
	if conn != nil {
		err = conn.Close()
	}
	d.releaseProbeCleanup()
	return err
}

func (d *desyncFirstWriteConn) CloseWrite() error {
	if err := d.flushPendingHello(false); err != nil && !errors.Is(err, net.ErrClosed) {
	}
	d.mu.Lock()
	for d.healing && !d.closed {
		d.cond.Wait()
	}
	conn := d.Conn
	closed := d.closed
	d.mu.Unlock()
	if closed || conn == nil {
		return net.ErrClosed
	}
	return forwardCloseWrite(conn)
}

func (d *desyncFirstWriteConn) flushPendingHello(fromTimer bool) error {
	d.mu.Lock()
	for d.healing && !d.closed {
		d.cond.Wait()
	}
	if d.closed {
		d.mu.Unlock()
		return net.ErrClosed
	}
	if d.firstDone {
		d.mu.Unlock()
		return nil
	}
	if d.flushTimer != nil {
		if !fromTimer {
			d.flushTimer.Stop()
		}
		d.flushTimer = nil
	}
	if len(d.pendingBuf) == 0 {
		d.mu.Unlock()
		return nil
	}
	payload := append([]byte(nil), d.pendingBuf...)
	d.pendingBuf = nil
	d.firstDone = true
	d.firstHello = captureFirstPayload(payload)
	conn := d.Conn
	d.mu.Unlock()

	var writeErr error
	if d.applyDesync && desync.IsTLSClientHello(payload) {
		var cleanup func()
		cleanup, writeErr = desync.ApplyStrategyIsolated(conn, payload, d.strat)
		d.setProbeCleanup(cleanup)
	} else {
		_, writeErr = conn.Write(payload)
	}
	if writeErr == nil {
		d.mu.Lock()
		armDeadline := d.readInFlight.Load() && !d.readDone && !d.healAttempted && d.router != nil &&
			d.Conn == conn && (desync.IsTLSClientHello(payload) || isHTTPRequestPrefix(payload))
		d.cond.Broadcast()
		d.mu.Unlock()
		if armDeadline {
			d.probeArmed.Store(true)
			_ = conn.SetReadDeadline(time.Now().Add(d.initialProbeTimeout()))
			// Guard against Read() completing between unlocking d.mu and setting the deadline.
			if !d.readInFlight.Load() && d.probeArmed.CompareAndSwap(true, false) {
				_ = conn.SetReadDeadline(time.Time{})
			}
		}
		return nil
	}
	return d.healLockedConnection(conn, payload, writeErr)
}

func (d *desyncFirstWriteConn) healLockedConnection(oldConn net.Conn, payload []byte, cause error) error {
	d.mu.Lock()
	for d.healing && !d.closed {
		d.cond.Wait()
	}
	if d.closed {
		d.mu.Unlock()
		return net.ErrClosed
	}
	if d.Conn != oldConn {
		d.mu.Unlock()
		return nil
	}
	if d.healAttempted {
		d.mu.Unlock()
		return cause
	}
	d.healAttempted = true
	d.healing = true
	d.mu.Unlock()
	d.releaseProbeCleanup()

	healedConn, initialResp, usedOverseas, healErr := d.tryHealConnection(payload, cause)

	d.mu.Lock()
	defer func() {
		d.healing = false
		d.cond.Broadcast()
		d.mu.Unlock()
	}()
	if healErr != nil || healedConn == nil {
		return cause
	}
	if d.closed {
		_ = healedConn.Close()
		return net.ErrClosed
	}
	prevConn := d.Conn
	d.Conn = healedConn
	d.readDone = true
	d.healedViaOverseas = usedOverseas
	if len(initialResp) > 0 {
		d.unread = append(d.unread, initialResp...)
	}
	if prevConn != nil && prevConn != healedConn {
		_ = prevConn.Close()
	}
	return nil
}

func (d *desyncFirstWriteConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	d.mu.Lock()
	for d.healing && !d.closed {
		d.cond.Wait()
	}
	if d.closed {
		d.mu.Unlock()
		return 0, net.ErrClosed
	}

	if !d.firstDone {
		if len(d.pendingBuf)+len(p) <= maxFirstWriteCaptureBytes && (len(d.pendingBuf) > 0 || p[0] == 0x16) {
			d.pendingBuf = append(d.pendingBuf, p...)
			if tlsRecordIncomplete(d.pendingBuf) {
				if d.flushTimer == nil {
					d.flushTimer = time.AfterFunc(helloCoalesceWindow, func() {
						_ = d.flushPendingHello(true)
					})
				}
				d.mu.Unlock()
				return len(p), nil
			}
			d.mu.Unlock()
			if err := d.flushPendingHello(false); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		if len(d.pendingBuf) > 0 {
			d.mu.Unlock()
			if err := d.flushPendingHello(false); err != nil {
				return 0, err
			}
		} else {
			d.firstDone = true
			d.firstHello = captureFirstPayload(p)
			conn := d.Conn
			d.mu.Unlock()

			var writeErr error
			if d.applyDesync && desync.IsTLSClientHello(p) {
				var cleanup func()
				cleanup, writeErr = desync.ApplyStrategyIsolated(conn, p, d.strat)
				d.setProbeCleanup(cleanup)
			} else {
				_, writeErr = conn.Write(p)
			}
			if writeErr != nil {
				if hErr := d.healLockedConnection(conn, p, writeErr); hErr != nil {
					return 0, writeErr
				}
			} else if d.readInFlight.Load() && d.router != nil && (desync.IsTLSClientHello(p) || isHTTPRequestPrefix(p)) {
				d.mu.Lock()
				armDeadline := d.readInFlight.Load() && !d.readDone && !d.healAttempted && d.Conn == conn
				d.mu.Unlock()
				if armDeadline {
					d.probeArmed.Store(true)
					_ = conn.SetReadDeadline(time.Now().Add(d.initialProbeTimeout()))
					if !d.readInFlight.Load() && d.probeArmed.CompareAndSwap(true, false) {
						_ = conn.SetReadDeadline(time.Time{})
					}
				}
			}
			return len(p), nil
		}
	} else {
		conn := d.Conn
		d.mu.Unlock()
		n, err := conn.Write(p)
		if err == nil {
			return n, nil
		}
		d.mu.Lock()
		for d.healing && !d.closed {
			d.cond.Wait()
		}
		if d.closed {
			d.mu.Unlock()
			return n, net.ErrClosed
		}
		curConn := d.Conn
		d.mu.Unlock()
		if curConn != nil && curConn != conn {
			return curConn.Write(p)
		}
		return n, err
	}

	d.mu.Lock()
	conn := d.Conn
	closed := d.closed
	d.mu.Unlock()
	if closed || conn == nil {
		return 0, net.ErrClosed
	}
	return conn.Write(p)
}

func (d *desyncFirstWriteConn) Read(p []byte) (int, error) {
	for {
		d.mu.Lock()
		if len(d.unread) > 0 {
			n := copy(p, d.unread)
			d.unread = d.unread[n:]
			d.mu.Unlock()
			return n, nil
		}
		for (d.healing || (!d.firstDone && len(d.pendingBuf) > 0)) && !d.closed {
			d.cond.Wait()
		}
		if len(d.unread) > 0 {
			n := copy(p, d.unread)
			d.unread = d.unread[n:]
			d.mu.Unlock()
			return n, nil
		}
		if d.closed {
			d.mu.Unlock()
			return 0, net.ErrClosed
		}
		conn := d.Conn
		verified := d.readDone
		canRetry := !verified && !d.healAttempted && d.firstDone && len(d.firstHello) > 0 && d.router != nil
		shouldProbeTimeout := canRetry && (desync.IsTLSClientHello(d.firstHello) || isHTTPRequestPrefix(d.firstHello))
		hello := append([]byte(nil), d.firstHello...)
		d.mu.Unlock()

		if shouldProbeTimeout {
			_ = conn.SetReadDeadline(time.Now().Add(d.initialProbeTimeout()))
		}
		d.readInFlight.Store(true)
		n, err := conn.Read(p)
		d.readInFlight.Store(false)
		if shouldProbeTimeout || d.probeArmed.CompareAndSwap(true, false) {
			_ = conn.SetReadDeadline(time.Time{})
		}
		if verified || n > 0 {
			if !verified && n > 0 {
				d.mu.Lock()
				d.readDone = true
				d.mu.Unlock()
			}
			return n, err
		}

		d.mu.Lock()
		for d.healing && !d.closed {
			d.cond.Wait()
		}
		swapped := !d.closed && d.Conn != conn
		if len(hello) == 0 && len(d.firstHello) > 0 {
			hello = append([]byte(nil), d.firstHello...)
		}
		alreadyTried := d.healAttempted || d.closed || !d.firstDone || len(hello) == 0 || d.router == nil
		d.mu.Unlock()
		if swapped {
			continue
		}
		if alreadyTried {
			return n, err
		}

		if hErr := d.healLockedConnection(conn, hello, err); hErr != nil {
			return n, err
		}
	}
}

func shouldSkipUserSpaceDesyncHeal(goos string, kernelActive, canFallback bool) bool {
	return goos == "android" && !kernelActive && canFallback
}

func (d *desyncFirstWriteConn) tryHealConnection(firstPayload []byte, cause error) (net.Conn, []byte, bool, error) {
	return d.tryHealConnectionForOS(runtime.GOOS, firstPayload, cause)
}

func (d *desyncFirstWriteConn) tryHealConnectionForOS(goos string, firstPayload []byte, cause error) (net.Conn, []byte, bool, error) {
	if d.router == nil {
		return nil, nil, false, cause
	}
	k := desync.GlobalKernelEngine()
	kernelActive := k != nil && k.IsActive()
	isYTDesync := config.Get().YouTubeDesync && !dns.IsGoogleAuthHost(d.targetLabel) && (dns.IsYouTubeDomain(d.targetLabel) || dns.IsGoogleVideoDomain(d.targetLabel))
	allowDesyncHeal := !shouldSkipUserSpaceDesyncHeal(goos, kernelActive, d.canFallback) || d.applyDesync || isYTDesync
	if allowDesyncHeal && d.healWithSync && desync.IsTLSClientHello(firstPayload) {
		dialAddr := d.desyncDstAddr
		if dialAddr == "" {
			dialAddr = d.dstAddr
		}
		// Only run d.strat first when initial connection did NOT already apply desync (e.g. laneAutoHeal).
		// When d.applyDesync is true (laneDesync), d.strat already failed; rotate straight to standbys.
		if !d.applyDesync {
			ctx, cancel := context.WithTimeout(d.healCtx, defaultDialTimeout)
			dConn, dErr := DialPhysicalOrDirect(ctx, "tcp", dialAddr)
			cancel()
			if dErr == nil {
				probeStart := time.Now()
				healCleanup, appErr := desync.ApplyStrategyIsolated(dConn, firstPayload, d.strat)
				if appErr == nil {
					respBuf, pErr := readInitialServerResponse(dConn, probeResponseWaitTimeout)
					if healCleanup != nil {
						healCleanup()
					}
					if pErr == nil && len(respBuf) > 0 {
						probeMs := time.Since(probeStart).Milliseconds()
						if probeMs < 1 {
							probeMs = 1
						}
						if d.router.strategyPool != nil {
							if dns.IsGoogleVideoDomain(d.targetLabel) {
								d.router.strategyPool.ReportVideoSuccess(d.strat.Name, probeMs)
							} else {
								d.router.strategyPool.ReportSuccess(d.strat.Name, probeMs)
							}
						}
						d.router.ytStrategyName.Store(d.strat.Name)
						telemetry.RecordAutoHeal(d.targetLabel, "desync", fmt.Sprintf("tun direct healed via %s", d.strat.Name))
						kb.RecordSuccess(d.targetLabel, "desync", d.strat.Name, "")
						return dConn, respBuf, false, nil
					}
				} else if healCleanup != nil {
					healCleanup()
				}
				_ = dConn.Close()
			}
		}
		if sConn, respBuf, cand, sMs, sErr := d.router.tryDesyncStandbyFailoverForTarget(d.healCtx, dialAddr, d.targetLabel, firstPayload, d.strat); sErr == nil && sConn != nil {
			d.router.clearVideoDesyncCooldown(d.targetLabel)
			if d.router.strategyPool != nil && dns.IsGoogleVideoDomain(d.targetLabel) {
				d.router.strategyPool.ReportVideoSuccess(cand.Name, sMs)
			}
			telemetry.RecordAutoHeal(d.targetLabel, "desync", fmt.Sprintf("tun direct healed via %s", cand.Name))
			kb.RecordSuccess(d.targetLabel, "desync", cand.Name, "")
			return sConn, respBuf, false, nil
		}
	}
	if d.canFallback {
		d.router.recordDesyncTargetFailure(d.targetLabel, kernelActive)
		overAddr := overseasDialAddrForTarget(d.dstAddr, d.targetLabel)
		ctx, cancel := context.WithTimeout(d.healCtx, defaultDialTimeout*3)
		overConn, node, respBuf, overErr := dialOverseasAndReplayForApp(ctx, d.router, overAddr, d.targetLabel, d.appName, firstPayload, nil)
		cancel()
		if overErr == nil && overConn != nil {
			telemetry.RecordAutoHeal(d.targetLabel, "overseas_fallback", fmt.Sprintf("tun first-roundtrip healed: %v", cause))
			if node != nil && len(respBuf) > 0 && !isProtectedDesyncDomain(config.Get(), d.targetLabel) {
				kb.RecordSuccess(d.targetLabel, "overseas", node.Protocol, node.CountryCode)
			}
			return overConn, respBuf, true, nil
		}
	}
	return nil, nil, false, cause
}
