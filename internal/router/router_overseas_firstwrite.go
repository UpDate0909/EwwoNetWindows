package router

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
	"ewwonet/internal/desync"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/telemetry"
)

// overseasFirstWriteConn wraps an overseas proxy stream to coalesce partial TLS ClientHellos
// and recover cleanly without Read/Write races if the initial proxy fails the first roundtrip.
type overseasFirstWriteConn struct {
	net.Conn
	mu                   sync.Mutex
	cond                 *sync.Cond
	firstDone            bool
	readDone             bool
	tlsClientHelloSent   bool
	postHandshakeWritten bool
	postHandshakeRead    bool
	retryAttempted       bool
	healing              bool
	closed               bool
	allowKBSuccess       bool
	pendingBuf           []byte
	flushTimer           *time.Timer
	firstHello           []byte
	unread               []byte
	router               *Router
	dstAddr              string
	targetLabel          string
	appName              string
	activeNode           *harvester.ProxyNode
	lastErr              error
	createdAt            time.Time
	firstRespAt          time.Time
	healCtx              context.Context
	healCancel           context.CancelFunc
}

func newOverseasFirstWriteConn(conn net.Conn, r *Router, dstAddr, targetLabel string, node *harvester.ProxyNode, allowKBSuccess bool) *overseasFirstWriteConn {
	var nodeCopy *harvester.ProxyNode
	if node != nil {
		cp := *node
		nodeCopy = &cp
	}
	hCtx, hCancel := context.WithCancel(context.Background())
	oc := &overseasFirstWriteConn{
		Conn:           conn,
		router:         r,
		dstAddr:        dstAddr,
		targetLabel:    targetLabel,
		activeNode:     nodeCopy,
		allowKBSuccess: allowKBSuccess,
		createdAt:      time.Now(),
		healCtx:        hCtx,
		healCancel:     hCancel,
	}
	oc.cond = sync.NewCond(&oc.mu)
	return oc
}

func (o *overseasFirstWriteConn) captureFirstHelloLocked(payload []byte) {
	o.firstHello = captureFirstPayload(payload)
	o.tlsClientHelloSent = desync.IsTLSClientHello(o.firstHello)
}

func (o *overseasFirstWriteConn) armPostHandshakeWriteDeadlineLocked(conn net.Conn) {
	if conn != nil && o.readDone && o.tlsClientHelloSent && !o.postHandshakeWritten && !o.postHandshakeRead {
		o.postHandshakeWritten = true
		_ = conn.SetReadDeadline(time.Now().Add(postHandshakeReadTimeoutForTarget(o.targetLabel, o.appName)))
	}
}

func (o *overseasFirstWriteConn) stalledWithoutAppResponse() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.postHandshakeWritten && !o.postHandshakeRead
}

func (o *overseasFirstWriteConn) firstResponseMs() int {
	if o == nil {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.createdAt.IsZero() || o.firstRespAt.IsZero() || o.firstRespAt.Before(o.createdAt) {
		return 0
	}
	ms := int(o.firstRespAt.Sub(o.createdAt).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}

func (o *overseasFirstWriteConn) currentNode() *harvester.ProxyNode {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.activeNode == nil {
		return nil
	}
	cp := *o.activeNode
	return &cp
}

func (o *overseasFirstWriteConn) wroteFirst() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.firstDone || len(o.pendingBuf) > 0
}

func (o *overseasFirstWriteConn) getLastErr() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.lastErr
}

func (o *overseasFirstWriteConn) setLastErr(err error) {
	if err == nil {
		return
	}
	o.mu.Lock()
	o.lastErr = err
	o.mu.Unlock()
}

func (o *overseasFirstWriteConn) Close() error {
	o.mu.Lock()
	o.closed = true
	if o.flushTimer != nil {
		o.flushTimer.Stop()
		o.flushTimer = nil
	}
	if o.healCancel != nil {
		o.healCancel()
	}
	conn := o.Conn
	o.cond.Broadcast()
	o.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (o *overseasFirstWriteConn) CloseWrite() error {
	if err := o.flushPendingHello(false); err != nil && !errors.Is(err, net.ErrClosed) {
		// Fall through to half-close underlying connection cleanly.
	}
	o.mu.Lock()
	for o.healing && !o.closed {
		o.cond.Wait()
	}
	conn := o.Conn
	closed := o.closed
	o.mu.Unlock()
	if closed || conn == nil {
		return net.ErrClosed
	}
	return forwardCloseWrite(conn)
}

func (o *overseasFirstWriteConn) flushPendingHello(fromTimer bool) error {
	o.mu.Lock()
	for o.healing && !o.closed {
		o.cond.Wait()
	}
	if o.closed {
		o.mu.Unlock()
		return net.ErrClosed
	}
	if o.firstDone {
		o.mu.Unlock()
		return nil
	}
	if o.flushTimer != nil {
		if !fromTimer {
			o.flushTimer.Stop()
		}
		o.flushTimer = nil
	}
	if len(o.pendingBuf) == 0 {
		o.mu.Unlock()
		return nil
	}
	payload := append([]byte(nil), o.pendingBuf...)
	o.pendingBuf = nil
	o.firstDone = true
	o.captureFirstHelloLocked(payload)
	conn := o.Conn
	o.mu.Unlock()

	_, writeErr := conn.Write(payload)
	if writeErr == nil {
		o.mu.Lock()
		o.cond.Broadcast()
		o.mu.Unlock()
		return nil
	}
	return o.healLockedConnection(conn, payload, writeErr, "overseas first-write rotated")
}

func (o *overseasFirstWriteConn) healLockedConnection(oldConn net.Conn, payload []byte, cause error, diagPrefix string) error {
	o.mu.Lock()
	for o.healing && !o.closed {
		o.cond.Wait()
	}
	if o.closed {
		o.mu.Unlock()
		return net.ErrClosed
	}
	if o.Conn != oldConn {
		// Another goroutine already replaced Conn cleanly.
		o.mu.Unlock()
		return nil
	}
	if o.retryAttempted || o.router == nil {
		o.mu.Unlock()
		return cause
	}
	o.retryAttempted = true
	o.healing = true
	failedNode := o.activeNode
	appName := o.appName
	o.mu.Unlock()

	if o.router != nil && o.router.channelSelector != nil && failedNode != nil {
		ch := ResolveChannelClass(o.targetLabel, appName)
		o.router.channelSelector.RecordFailure(ch, o.router.toolForNode(failedNode), cause)
	}
	if o.router != nil && o.router.pm != nil && failedNode != nil {
		o.router.pm.ClearAntigravityOAuthPinIfMatch(failedNode)
	}

	ctx, cancel := context.WithTimeout(o.healCtx, defaultDialTimeout*3)
	newConn, newNode, initialResp, retryErr := dialOverseasAndReplayForApp(ctx, o.router, o.dstAddr, o.targetLabel, appName, payload, failedNode)
	cancel()

	o.mu.Lock()
	defer func() {
		o.healing = false
		o.cond.Broadcast()
		o.mu.Unlock()
	}()
	if retryErr != nil || newConn == nil {
		o.lastErr = cause
		return cause
	}
	if o.closed {
		_ = newConn.Close()
		return net.ErrClosed
	}
	prevConn := o.Conn
	o.Conn = newConn
	o.activeNode = newNode
	o.readDone = true
	o.lastErr = nil
	if len(initialResp) > 0 {
		if o.firstRespAt.IsZero() {
			o.firstRespAt = time.Now()
		}
		o.unread = append(o.unread, initialResp...)
	}
	if prevConn != nil && prevConn != newConn {
		_ = prevConn.Close()
	}
	telemetry.RecordAutoHeal(o.targetLabel, "overseas_rotate", fmt.Sprintf("%s: %v", diagPrefix, cause))
	if o.router != nil && len(initialResp) > 0 {
		o.router.recordLaneSuccess(o.targetLabel, appName)
		if newNode != nil {
			o.router.recordAntigravityOAuthSuccessIfApplicable(o.targetLabel, appName, newNode)
			o.router.ensureCurator().RecordRuntimeSuccess(*newNode)
		}
	}
	if o.allowKBSuccess && newNode != nil && len(initialResp) > 0 {
		kb.RecordSuccess(o.targetLabel, "overseas", newNode.Protocol, newNode.CountryCode)
	}
	return nil
}

func (o *overseasFirstWriteConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	o.mu.Lock()
	for o.healing && !o.closed {
		o.cond.Wait()
	}
	if o.closed {
		o.mu.Unlock()
		return 0, net.ErrClosed
	}

	if !o.firstDone {
		if len(o.pendingBuf)+len(p) <= maxFirstWriteCaptureBytes && (len(o.pendingBuf) > 0 || p[0] == 0x16) {
			o.pendingBuf = append(o.pendingBuf, p...)
			if tlsRecordIncomplete(o.pendingBuf) {
				if o.flushTimer == nil {
					o.flushTimer = time.AfterFunc(helloCoalesceWindow, func() {
						_ = o.flushPendingHello(true)
					})
				}
				o.mu.Unlock()
				return len(p), nil
			}
			o.mu.Unlock()
			if err := o.flushPendingHello(false); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		if len(o.pendingBuf) > 0 {
			o.mu.Unlock()
			if err := o.flushPendingHello(false); err != nil {
				return 0, err
			}
		} else {
			o.firstDone = true
			o.captureFirstHelloLocked(p)
			conn := o.Conn
			o.mu.Unlock()
			if _, wErr := conn.Write(p); wErr != nil {
				o.setLastErr(wErr)
				if hErr := o.healLockedConnection(conn, p, wErr, "overseas first-write rotated"); hErr != nil {
					return 0, wErr
				}
			}
			return len(p), nil
		}
	} else {
		conn := o.Conn
		o.armPostHandshakeWriteDeadlineLocked(conn)
		o.mu.Unlock()
		n, err := conn.Write(p)
		if err == nil {
			return n, nil
		}
		// If Read healed o.Conn while our Write raced against closing oldConn, retry once on the new conn.
		o.mu.Lock()
		for o.healing && !o.closed {
			o.cond.Wait()
		}
		if o.closed {
			o.mu.Unlock()
			return n, net.ErrClosed
		}
		curConn := o.Conn
		if curConn != nil && curConn != conn {
			o.armPostHandshakeWriteDeadlineLocked(curConn)
		}
		o.mu.Unlock()
		if curConn != nil && curConn != conn {
			return curConn.Write(p)
		}
		o.setLastErr(err)
		return n, err
	}

	// Reached only when pendingBuf flushed before writing excess p.
	o.mu.Lock()
	conn := o.Conn
	closed := o.closed
	if !closed && conn != nil {
		o.armPostHandshakeWriteDeadlineLocked(conn)
	}
	o.mu.Unlock()
	if closed || conn == nil {
		return 0, net.ErrClosed
	}
	return conn.Write(p)
}

func (o *overseasFirstWriteConn) Read(p []byte) (int, error) {
	for {
		o.mu.Lock()
		if len(o.unread) > 0 {
			n := copy(p, o.unread)
			o.unread = o.unread[n:]
			o.mu.Unlock()
			return n, nil
		}
		for (o.healing || (!o.firstDone && len(o.pendingBuf) > 0)) && !o.closed {
			o.cond.Wait()
		}
		if len(o.unread) > 0 {
			n := copy(p, o.unread)
			o.unread = o.unread[n:]
			o.mu.Unlock()
			return n, nil
		}
		if o.closed {
			o.mu.Unlock()
			return 0, net.ErrClosed
		}
		conn := o.Conn
		verified := o.readDone
		canRetry := !verified && !o.retryAttempted && o.firstDone && len(o.firstHello) > 0 && o.router != nil
		shouldProbeTimeout := canRetry && (desync.IsTLSClientHello(o.firstHello) || isHTTPRequestPrefix(o.firstHello))
		hello := append([]byte(nil), o.firstHello...)
		o.mu.Unlock()

		if shouldProbeTimeout {
			_ = conn.SetReadDeadline(time.Now().Add(overseasInitialReadTimeout))
		}
		n, err := conn.Read(p)
		if shouldProbeTimeout {
			_ = conn.SetReadDeadline(time.Time{})
		}
		if verified || n > 0 {
			if n > 0 {
				var firstRead bool
				o.mu.Lock()
				if !o.readDone {
					o.readDone = true
					firstRead = true
				}
				if o.firstRespAt.IsZero() {
					o.firstRespAt = time.Now()
				}
				if o.postHandshakeWritten && !o.postHandshakeRead {
					o.postHandshakeRead = true
					_ = conn.SetReadDeadline(time.Time{})
				}
				node := o.activeNode
				appName := o.appName
				o.mu.Unlock()
				if firstRead && o.router != nil {
					o.router.recordLaneSuccess(o.targetLabel, appName)
					if node != nil {
						if o.router.pm != nil {
							o.router.pm.RecordNodeUpstreamSuccess(node)
							o.router.recordAntigravityOAuthSuccessIfApplicable(o.targetLabel, appName, node)
						}
						o.router.ensureCurator().RecordRuntimeSuccess(*node)
					}
				}
			} else if err != nil {
				o.setLastErr(err)
			}
			return n, err
		}
		o.setLastErr(err)

		// If Write/timer concurrently swapped conn while our Read failed on old conn, loop onto new conn.
		o.mu.Lock()
		for o.healing && !o.closed {
			o.cond.Wait()
		}
		swapped := !o.closed && o.Conn != conn
		if len(hello) == 0 && len(o.firstHello) > 0 {
			hello = append([]byte(nil), o.firstHello...)
		}
		alreadyTried := o.retryAttempted || o.closed || !o.firstDone || len(hello) == 0 || o.router == nil
		failedNode := o.activeNode
		isClosed := o.closed
		o.mu.Unlock()
		if swapped {
			continue
		}
		if alreadyTried {
			if !verified && !isClosed && len(hello) == 0 && failedNode != nil && o.router != nil && o.router.pm != nil && err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) && !manager.IsNonProxyTargetOrCallerError(nil, err) {
				o.router.pm.RotateNode(manager.NodeKey(*failedNode))
				o.router.ensureCurator().RecordRuntimeFailure(*failedNode, time.Now())
			}
			return n, err
		}

		if hErr := o.healLockedConnection(conn, hello, err, "overseas first-read rotated"); hErr != nil {
			return n, err
		}
	}
}
