package router

import (
	"context"
	"net"
	"sort"
	"strconv"

	"ewwonet/internal/diag"
)

// SyncCompatRelays reconciles dynamic loopback compatibility listeners on 127.0.0.1:<port>.
// Each accepted connection is dispatched directly into r.handleClientConn so HTTP CONNECT,
// plain HTTP, and SOCKS5 all work with zero extra loopback hop while preserving the real
// client executable name (e.g., Gemini.exe, Claude.exe, Antigravity.exe).
//
// Callers must pass only safe non-owned ports (1024..65535). Passing an empty slice closes
// all active dynamic compatibility relays cleanly.
func (r *Router) SyncCompatRelays(ctx context.Context, ports []int, appPorts map[int][]string) (active []int, failed map[int]error) {
	if r == nil {
		return nil, nil
	}
	if ctx == nil {
		r.mu.RLock()
		ctx = r.ctx
		r.mu.RUnlock()
		if ctx == nil {
			ctx = context.Background()
		}
	}

	desired := make(map[int]struct{}, len(ports))
	ordered := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1024 || p > 65535 {
			continue
		}
		if _, dup := desired[p]; dup {
			continue
		}
		desired[p] = struct{}{}
		ordered = append(ordered, p)
	}

	r.compatMu.Lock()
	defer r.compatMu.Unlock()

	if r.compatListeners == nil {
		r.compatListeners = make(map[int]net.Listener)
	}

	// Close relays no longer requested.
	for port, ln := range r.compatListeners {
		if _, keep := desired[port]; !keep {
			_ = ln.Close()
			delete(r.compatListeners, port)
			diag.Log("COMPAT", "Stopped dynamic compatibility relay on 127.0.0.1:%d", port)
		}
	}

	// Bind new requested relays strictly on IPv4 loopback 127.0.0.1.
	for _, port := range ordered {
		if _, exists := r.compatListeners[port]; exists {
			continue
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			if failed == nil {
				failed = make(map[int]error)
			}
			failed[port] = err
			diag.Log("COMPAT", "Skipped dynamic compatibility relay on %s (unavailable): %v", addr, err)
			continue
		}
		r.compatListeners[port] = ln
		r.wg.Add(1)
		go r.acceptLoop(ctx, ln)

		apps := appPorts[port]
		if len(apps) > 0 {
			diag.Log("COMPAT", "Started dynamic compatibility relay on %s -> router (apps=%v)", addr, apps)
		} else {
			diag.Log("COMPAT", "Started dynamic compatibility relay on %s -> router", addr)
		}
	}

	active = make([]int, 0, len(r.compatListeners))
	for port := range r.compatListeners {
		active = append(active, port)
	}
	sort.Ints(active)
	return active, failed
}

// CompatRelayPorts returns a sorted copy of currently active dynamic compatibility relay ports.
func (r *Router) CompatRelayPorts() []int {
	if r == nil {
		return nil
	}
	r.compatMu.Lock()
	defer r.compatMu.Unlock()
	if len(r.compatListeners) == 0 {
		return nil
	}
	out := make([]int, 0, len(r.compatListeners))
	for port := range r.compatListeners {
		out = append(out, port)
	}
	sort.Ints(out)
	return out
}

// StopCompatRelays closes all active dynamic compatibility relay listeners.
func (r *Router) StopCompatRelays() {
	if r == nil {
		return
	}
	r.compatMu.Lock()
	defer r.compatMu.Unlock()
	for port, ln := range r.compatListeners {
		_ = ln.Close()
		delete(r.compatListeners, port)
		diag.Log("COMPAT", "Closed dynamic compatibility relay on 127.0.0.1:%d", port)
	}
}
