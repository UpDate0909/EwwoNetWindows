package router

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/telemetry"
)

func initialReplayReadTimeout(targetLabel, appName string) time.Duration {
	if isAntigravityTarget(targetLabel, appName) ||
		strings.EqualFold(strings.TrimSpace(appName), "antigravity-ai") ||
		dns.IsAIDomain(targetLabel) ||
		isOverseasAIApp(appName) {
		return aiInitialReadTimeout
	}
	return overseasReplayReadTimeout
}

func isHardFatalOverseasError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, checker.ErrGoogleGeoBanned) ||
		errors.Is(err, checker.ErrGeminiGeoBlocked) ||
		errors.Is(err, manager.ErrServiceCountryRestricted) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, tok := range []string{
		"user location",
		"unsupported location",
		"location is not supported",
		"http 400",
		"http 403",
		"country restricted",
		"geo-blocked",
		"x509:",
		"certificate",
		"tombstoned",
		"country blacklist",
	} {
		if strings.Contains(msg, tok) {
			return true
		}
	}
	return false
}

func peekClientPayload(c net.Conn, timeout time.Duration) []byte {
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	_ = c.SetReadDeadline(time.Time{})
	if n > 0 {
		return buf[:n]
	}
	_ = err
	return nil
}

func readInitialServerResponse(c net.Conn, timeout time.Duration) ([]byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 8192)
	n, err := c.Read(buf)
	_ = c.SetReadDeadline(time.Time{})
	if n > 0 {
		return buf[:n], nil
	}
	if err == nil {
		return nil, io.EOF
	}
	return nil, err
}

func forwardCloseWrite(c net.Conn) error {
	if c == nil {
		return nil
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// bufferedConn wraps net.Conn with bufio.Reader so peeked/buffered handshake bytes are preserved.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	return forwardCloseWrite(b.Conn)
}

type httpPlainClientConn struct {
	net.Conn
	r io.Reader
}

func (h *httpPlainClientConn) Read(p []byte) (int, error) {
	return h.r.Read(p)
}

func (h *httpPlainClientConn) CloseWrite() error {
	return forwardCloseWrite(h.Conn)
}

type writeCollectBuffer struct {
	data []byte
}

func (w *writeCollectBuffer) Write(p []byte) (int, error) {
	w.data = append(w.data, p...)
	return len(p), nil
}

func (w *writeCollectBuffer) Bytes() []byte {
	return w.data
}

func isHTTPRequestPrefix(p []byte) bool {
	if len(p) < 4 {
		return false
	}
	n := len(p)
	if n > 8 {
		n = 8
	}
	head := string(p[:n])
	return strings.HasPrefix(head, "GET ") ||
		strings.HasPrefix(head, "POST ") ||
		strings.HasPrefix(head, "HEAD ") ||
		strings.HasPrefix(head, "PUT ") ||
		strings.HasPrefix(head, "DELETE ") ||
		strings.HasPrefix(head, "OPTIONS ") ||
		strings.HasPrefix(head, "CONNECT ") ||
		strings.HasPrefix(head, "PATCH ")
}

func captureFirstPayload(p []byte) []byte {
	capLen := len(p)
	if capLen > maxFirstWriteCaptureBytes {
		capLen = maxFirstWriteCaptureBytes
	}
	return append([]byte(nil), p[:capLen]...)
}

func isTimeoutNetError(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func tlsRecordIncomplete(buf []byte) bool {
	if len(buf) == 0 || buf[0] != 0x16 {
		return false
	}
	if len(buf) < 5 {
		return true
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	if recLen <= 0 || recLen > maxFirstWriteCaptureBytes-5 {
		return false
	}
	return len(buf) < 5+recLen
}

func dialOverseasAndReplay(
	ctx context.Context,
	r *Router,
	dstAddr, targetLabel string,
	payload []byte,
	initialFailed *harvester.ProxyNode,
) (net.Conn, *harvester.ProxyNode, []byte, error) {
	return dialOverseasAndReplayForApp(ctx, r, dstAddr, targetLabel, "", payload, initialFailed)
}

func dialOverseasAndReplayForApp(
	ctx context.Context,
	r *Router,
	dstAddr, targetLabel, appName string,
	payload []byte,
	initialFailed *harvester.ProxyNode,
) (net.Conn, *harvester.ProxyNode, []byte, error) {
	if r == nil || r.pm == nil {
		return nil, nil, nil, errors.New("router protocol manager unavailable")
	}
	if isAntigravityTarget(targetLabel, appName) || strings.EqualFold(strings.TrimSpace(appName), "antigravity-ai") {
		r.ensureAntigravityReadyOnColdStart(ctx)
	}
	if initialFailed != nil && (ctx == nil || ctx.Err() == nil) {
		failedID := manager.NodeKey(*initialFailed)
		r.pm.RotateNode(failedID)
		r.ensureCurator().RecordRuntimeFailure(*initialFailed, time.Now())
		kb.MarkNodeRejectedForDomain(targetLabel, failedID)
	}

	probeRoundtrip := func(probeCtx context.Context, conn net.Conn) ([]byte, error) {
		stopClose := context.AfterFunc(probeCtx, func() {
			_ = conn.Close()
		})
		_ = conn.SetWriteDeadline(time.Now().Add(defaultDialTimeout))
		_, wErr := conn.Write(payload)
		_ = conn.SetWriteDeadline(time.Time{})
		if wErr != nil {
			stopClose()
			return nil, wErr
		}
		respBuf, rErr := readInitialServerResponse(conn, initialReplayReadTimeout(targetLabel, appName))
		if !stopClose() || probeCtx.Err() != nil {
			_ = conn.Close()
			if err := probeCtx.Err(); err != nil {
				return nil, err
			}
			return nil, net.ErrClosed
		}
		return respBuf, rErr
	}

	markDialFailure := func(node *harvester.ProxyNode, label string, err error) {
		if node == nil || manager.IsNonProxyTargetOrCallerError(ctx, err) {
			return
		}
		failedID := manager.NodeKey(*node)
		if node.E2EVerified && manager.IsTransientDialTimeoutError(err) {
			r.pm.RecordTransientRoundtripHiccup(node, false, false)
			diag.Log("ROUTER", "%s %s transient dial timeout for %s (soft cooldown: %v)", label, failedID, targetLabel, err)
			return
		}
		kb.MarkNodeRejectedForDomain(targetLabel, failedID)
		// Only rotate global activeNode when failedID IS currently activeNode;
		// otherwise record scoped cooldown failure so an AI/affinity dial failure
		// never kicks a healthy global browser activeNode.
		if act := r.pm.GetActiveNode(); act != nil && manager.NodeKey(*act) == failedID {
			r.pm.RotateNode(failedID)
		} else {
			r.pm.RecordDialFailure(node)
		}
		r.pm.ClearAntigravityOAuthPinIfMatch(node)
		r.ensureCurator().RecordRuntimeFailure(*node, time.Now())
		diag.Log("ROUTER", "%s %s failed for %s (%v)", label, failedID, targetLabel, err)
	}

	markRoundtripFailure := func(node *harvester.ProxyNode, label string, rErr error) {
		if node == nil || manager.IsNonProxyTargetOrCallerError(ctx, rErr) {
			return
		}
		failedID := manager.NodeKey(*node)
		isAIorAG := isAntigravityTarget(targetLabel, appName) ||
			strings.EqualFold(strings.TrimSpace(appName), "antigravity-ai") ||
			dns.IsAIDomain(targetLabel) ||
			isOverseasAIApp(appName)
		hardFatal := isHardFatalOverseasError(rErr)
		demotedAI, rotatedActive := r.pm.RecordTransientRoundtripHiccup(node, isAIorAG, hardFatal)
		if hardFatal || demotedAI || rotatedActive {
			kb.MarkNodeRejectedForDomain(targetLabel, failedID)
			r.pm.ClearAntigravityOAuthPinIfMatch(node)
			r.ensureCurator().RecordRuntimeFailure(*node, time.Now())
		}
		diag.Log("ROUTER", "%s %s roundtrip hiccup for %s (hard=%v demotedAI=%v rotated=%v: %v)",
			label, failedID, targetLabel, hardFatal, demotedAI, rotatedActive, rErr)
	}

	dialAndProbe := func(dialCtx context.Context, failLabel string, dialFn func(context.Context) (net.Conn, *harvester.ProxyNode, error)) (net.Conn, *harvester.ProxyNode, []byte, error) {
		attemptCtx, cancel := context.WithTimeout(dialCtx, defaultDialTimeout*2)
		overConn, node, overErr := dialFn(attemptCtx)
		cancel()
		if overErr != nil {
			return nil, node, nil, overErr
		}

		if len(payload) == 0 {
			return overConn, node, nil, nil
		}

		respBuf, rErr := probeRoundtrip(dialCtx, overConn)
		if rErr == nil && len(respBuf) > 0 {
			r.recordLaneSuccess(targetLabel, appName)
			if node != nil {
				r.pm.RecordNodeUpstreamSuccess(node)
				r.recordAntigravityOAuthSuccessIfApplicable(targetLabel, appName, node)
				r.ensureCurator().RecordRuntimeSuccess(*node)
			}
			return overConn, node, respBuf, nil
		}

		_ = overConn.Close()
		if node != nil && dialCtx.Err() == nil && !errors.Is(rErr, context.Canceled) {
			markRoundtripFailure(node, failLabel, rErr)
		}
		if rErr == nil {
			rErr = errors.New("overseas first-roundtrip returned empty response")
		}
		return nil, node, nil, rErr
	}

	dialOnce := func(dialCtx context.Context, trackPrimary *atomic.Value) (net.Conn, *harvester.ProxyNode, []byte, error) {
		return dialAndProbe(dialCtx, "Overseas node", func(attemptCtx context.Context) (net.Conn, *harvester.ProxyNode, error) {
			c, n, err := r.dialOverseasForTarget(attemptCtx, dstAddr, targetLabel, appName)
			if trackPrimary != nil && n != nil {
				trackPrimary.Store(manager.NodeKey(*n))
			}
			return c, n, err
		})
	}

	dialHedgedAlt := func(dialCtx context.Context, avoidKey string) (net.Conn, *harvester.ProxyNode, []byte, error) {
		_, excluded := kb.GetPreferredNodeForDomain(targetLabel)
		hedgeExcluded := excluded
		if avoidKey != "" {
			hedgeExcluded = make(map[string]bool, len(excluded)+1)
			for k, v := range excluded {
				hedgeExcluded[k] = v
			}
			hedgeExcluded[avoidKey] = true
		}
		agOnly := isAntigravityTarget(targetLabel, appName) || strings.EqualFold(strings.TrimSpace(appName), "antigravity-ai")
		aiHost := dns.IsAIRegionRestrictedHost(targetLabel) || dns.IsGoogleSearchOrWorkspaceHost(targetLabel)
		strictAI := agOnly || aiHost
		aiShared := dns.IsAIDomain(targetLabel) || dns.IsStrictOverseasApp(appName)
		lowHost := strings.ToLower(strings.TrimSpace(targetLabel))
		needClaude := strings.Contains(lowHost, "claude") || strings.Contains(lowHost, "anthropic") || strings.Contains(strings.ToLower(appName), "claude")
		needOpenAI := strings.Contains(lowHost, "chatgpt") || strings.Contains(lowHost, "openai") || strings.Contains(lowHost, "oaistatic") || strings.Contains(lowHost, "oaiusercontent") || strings.Contains(strings.ToLower(appName), "chatgpt") || strings.Contains(strings.ToLower(appName), "codex")
		needGemini := isGeminiServiceTarget(targetLabel, appName)
		var cands []harvester.ProxyNode
		if aiShared && !strictAI {
			cands = r.pm.ListAICandidatesForDomain(targetLabel, 16, hedgeExcluded)
		}
		if len(cands) == 0 {
			cands = r.pm.ListCandidateNodesDiverse(16, hedgeExcluded)
		}
		hasEncryptedStrictAI := false
		if strictAI {
			for i := range cands {
				c := cands[i]
				if manager.NodeKey(c) == avoidKey {
					continue
				}
				if isStrictAIHedgeCandidate(c) && isEncryptedProxyProtocolName(c.Protocol) {
					hasEncryptedStrictAI = true
					break
				}
			}
		}
		var picked, fallback *harvester.ProxyNode
		for i := range cands {
			c := cands[i]
			k := manager.NodeKey(c)
			if k == avoidKey {
				continue
			}
			if config.IsCountryBanned(c.CountryCode) || config.IsCountryBanned(c.EntryCountry) ||
				checker.IsNodeWithEntryBanned(c.CountryCode, c.EntryCountry, c.Host, c.Remark) {
				continue
			}
			if needClaude && c.ClaudeClean != nil && !*c.ClaudeClean {
				continue
			}
			if needOpenAI && c.OpenAIClean != nil && !*c.OpenAIClean {
				continue
			}
			if needGemini && c.GeminiClean != nil && !*c.GeminiClean {
				continue
			}
			if agOnly {
				if isStrictAIRouterPublicPlaintext(c) || !c.AIVerified {
					continue
				}
			}
			if strictAI {
				if !isStrictAIHedgeCandidate(c) {
					continue
				}
				if hasEncryptedStrictAI && !isEncryptedProxyProtocolName(c.Protocol) {
					continue
				}
				geminiReady := !needGemini || (c.GeminiClean != nil && *c.GeminiClean)
				if (!agOnly || c.AIVerified) && geminiReady {
					cand := c
					picked = &cand
					break
				}
				if (!agOnly || c.AIVerified) && (fallback == nil ||
					(c.AIVerified && !fallback.AIVerified) ||
					(c.AIVerified == fallback.AIVerified && needGemini && c.GeminiClean != nil && *c.GeminiClean && (fallback.GeminiClean == nil || !*fallback.GeminiClean))) {
					cand := c
					fallback = &cand
				}
				continue
			}
			if fallback == nil {
				cand := c
				fallback = &cand
			} else if (fallback.AIGeoBlocked != nil && *fallback.AIGeoBlocked) || checker.IsAIGeoBlockedASN(fallback.EgressASN) {
				if (c.AIGeoBlocked == nil || !*c.AIGeoBlocked) && !checker.IsAIGeoBlockedASN(c.EgressASN) {
					cand := c
					fallback = &cand
				}
			} else if (fallback.GoogleClean != nil && !*fallback.GoogleClean) && (c.GoogleClean == nil || *c.GoogleClean) {
				cand := c
				fallback = &cand
			}
			if (c.GoogleClean != nil && !*c.GoogleClean) || (c.CFClean != nil && !*c.CFClean) {
				continue
			}
			cand := c
			picked = &cand
			break
		}
		if picked == nil {
			if agOnly && fallback != nil && !fallback.AIVerified {
				fallback = nil
			}
			picked = fallback
		}
		if picked == nil {
			if strictAI {
				return dialAndProbe(dialCtx, "Hedged Antigravity fallback node", func(attemptCtx context.Context) (net.Conn, *harvester.ProxyNode, error) {
					return r.pm.DialOverseasForAntigravity(attemptCtx, dstAddr, targetLabel)
				})
			}
			return dialOnce(dialCtx, nil)
		}
		return dialAndProbe(dialCtx, "Hedged overseas backup", func(attemptCtx context.Context) (net.Conn, *harvester.ProxyNode, error) {
			overConn, err := r.pm.DialNode(attemptCtx, *picked, dstAddr)
			if err != nil {
				if dialCtx.Err() == nil && !errors.Is(err, context.Canceled) {
					markDialFailure(picked, "Hedged overseas backup", err)
				}
				return nil, picked, err
			}
			cp := *picked
			return overConn, &cp, nil
		})
	}

	const overseasHedgeDelay = 450 * time.Millisecond
	type hedgeRes struct {
		conn    net.Conn
		node    *harvester.ProxyNode
		respBuf []byte
		err     error
	}

	var lastErr error
	for attempt := 0; attempt <= maxOverseasFirstReadRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, nil, nil, fmt.Errorf("%w (last dial error: %v)", err, lastErr)
			}
			return nil, nil, nil, err
		}

		// Staggered hedge ONLY on slow stalls (>450ms) when retries remain and payload needs server hello;
		// healthy <450ms nodes use a single socket with zero extra traffic, and Google OAuth / pinned
		// Antigravity sessions stay single-IP to prevent browser-to-IDE IP mismatches.
		if len(payload) == 0 || attempt >= maxOverseasFirstReadRetries || r.shouldDisableCrossNodeHedgeForOAuth(targetLabel, appName) {
			conn, node, respBuf, err := dialOnce(ctx, nil)
			if err == nil {
				return conn, node, respBuf, nil
			}
			lastErr = err
			continue
		}

		primaryKey := ""
		if curAct := r.pm.GetActiveNode(); curAct != nil {
			primaryKey = manager.NodeKey(*curAct)
		}
		var primaryTried atomic.Value

		raceCtx, raceCancel := context.WithCancel(ctx)
		resCh := make(chan hedgeRes, 2)
		firstErrCh := make(chan struct{})
		var wg sync.WaitGroup

		wg.Add(1)
		go func() {
			defer wg.Done()
			var res hedgeRes
			defer func() {
				if rec := recover(); rec != nil {
					diag.Log("PANIC", "router[dialOverseasAndReplay.primary]: %v\n%s", rec, debug.Stack())
					res = hedgeRes{err: fmt.Errorf("panic in primary overseas dial: %v", rec)}
					select {
					case <-firstErrCh:
					default:
						close(firstErrCh)
					}
				}
				resCh <- res
			}()
			c, n, buf, err := dialOnce(raceCtx, &primaryTried)
			if err != nil {
				close(firstErrCh)
			}
			res = hedgeRes{conn: c, node: n, respBuf: buf, err: err}
		}()

		timer := time.NewTimer(overseasHedgeDelay)
		select {
		case r1 := <-resCh:
			timer.Stop()
			if r1.err == nil && r1.conn != nil {
				raceCancel()
				wg.Wait()
				return r1.conn, r1.node, r1.respBuf, nil
			}
			lastErr = r1.err
			raceCancel()
			wg.Wait()
			continue
		case <-firstErrCh:
			timer.Stop()
			r1 := <-resCh
			lastErr = r1.err
			raceCancel()
			wg.Wait()
			continue
		case <-raceCtx.Done():
			timer.Stop()
			raceCancel()
			wg.Wait()
			if lastErr != nil {
				return nil, nil, nil, fmt.Errorf("%w (last dial error: %v)", raceCtx.Err(), lastErr)
			}
			return nil, nil, nil, raceCtx.Err()
		case <-timer.C:
			// Candidate #1 stalled silently beyond 500ms -> fire distinct backup node concurrently!
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			var res hedgeRes
			defer func() {
				if rec := recover(); rec != nil {
					diag.Log("PANIC", "router[dialOverseasAndReplay.alt]: %v\n%s", rec, debug.Stack())
					res = hedgeRes{err: fmt.Errorf("panic in hedged overseas dial: %v", rec)}
				}
				resCh <- res
			}()
			avoidKey := primaryKey
			if k, ok := primaryTried.Load().(string); ok && k != "" {
				avoidKey = k
			}
			c, n, buf, err := dialHedgedAlt(raceCtx, avoidKey)
			res = hedgeRes{conn: c, node: n, respBuf: buf, err: err}
		}()

		var winner *hedgeRes
		for i := 0; i < 2; i++ {
			item := <-resCh
			if winner == nil && item.err == nil && item.conn != nil {
				copyItem := item
				winner = &copyItem
				raceCancel()
				continue
			}
			if item.conn != nil {
				_ = item.conn.Close()
			}
			if item.err != nil {
				lastErr = item.err
			}
		}
		raceCancel()
		wg.Wait()
		if winner != nil {
			return winner.conn, winner.node, winner.respBuf, nil
		}
	}

	if lastErr == nil {
		lastErr = errors.New("overseas first-roundtrip failed after rotations")
	}
	return nil, nil, nil, lastErr
}

type trackedConn struct {
	net.Conn
	app       string
	target    string
	lane      string
	start     time.Time
	bytesUp   atomic.Int64
	bytesDown atomic.Int64
	closeOnce sync.Once
	onClose   func(ok bool, up, down int64)
}

func wrapTrackedConn(c net.Conn, app, target, lane string, start time.Time, onClose func(ok bool, up, down int64)) net.Conn {
	return &trackedConn{
		Conn:    c,
		app:     app,
		target:  target,
		lane:    lane,
		start:   start,
		onClose: onClose,
	}
}

func (t *trackedConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.bytesDown.Add(int64(n))
	}
	return n, err
}

func (t *trackedConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if n > 0 {
		t.bytesUp.Add(int64(n))
	}
	return n, err
}

func (t *trackedConn) CloseWrite() error {
	return forwardCloseWrite(t.Conn)
}

func (t *trackedConn) Close() error {
	var err error
	t.closeOnce.Do(func() {
		err = t.Conn.Close()
		up := t.bytesUp.Load()
		down := t.bytesDown.Load()
		ok := (up > 0 || down > 0)
		if t.onClose != nil {
			t.onClose(ok, up, down)
		}
		telemetry.RecordCompletion(t.app, t.target, t.lane, ok, time.Since(t.start).Milliseconds(), up, down)
	})
	return err
}

type directUDPConn struct {
	net.PacketConn
	remoteAddr *net.UDPAddr
}

func (c *directUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.PacketConn.WriteTo(p, c.remoteAddr)
}

func (c *directUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.PacketConn.ReadFrom(p)
}

type trackedPacketConn struct {
	net.PacketConn
	app       string
	target    string
	lane      string
	start     time.Time
	bytesUp   atomic.Int64
	bytesDown atomic.Int64
	closeOnce sync.Once
	onClose   func(ok bool, up, down int64)
}

func wrapTrackedPacketConn(pc net.PacketConn, app, target, lane string, start time.Time, onClose func(ok bool, up, down int64)) net.PacketConn {
	return &trackedPacketConn{
		PacketConn: pc,
		app:        app,
		target:     target,
		lane:       lane,
		start:      start,
		onClose:    onClose,
	}
}

func (t *trackedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := t.PacketConn.ReadFrom(p)
	if n > 0 {
		t.bytesDown.Add(int64(n))
	}
	return n, addr, err
}

func (t *trackedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := t.PacketConn.WriteTo(p, addr)
	if n > 0 {
		t.bytesUp.Add(int64(n))
	}
	return n, err
}

func (t *trackedPacketConn) Close() error {
	var err error
	t.closeOnce.Do(func() {
		err = t.PacketConn.Close()
		up := t.bytesUp.Load()
		down := t.bytesDown.Load()
		ok := (up > 0 || down > 0)
		if t.onClose != nil {
			t.onClose(ok, up, down)
		}
		telemetry.RecordCompletion(t.app, t.target, t.lane, ok, time.Since(t.start).Milliseconds(), up, down)
	})
	return err
}

// prefixedNetConn replays an already-read server response buffer (from Anti-EOF probing)
// before reading subsequent bytes from the underlying net.Conn.
type prefixedNetConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixedNetConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
