package tun

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

const agToolProxyAddr = "127.0.0.1:53129"

var (
	agToolMu                 sync.Mutex
	agToolCached             bool
	agToolCheckedAt          time.Time
	externalAGDetectorFn     func() bool
	internalAGCompatActiveFn func() bool

	// externalAGProbeFunc allows deterministic unit testing without probing live localhost ports.
	externalAGProbeFunc = defaultProbeExternalAGTool
)

// SetExternalAGDetector injects a process-level detector (e.g. Toolhelp32 scan for ag_dns.exe)
// so external tool detection works even while EwwoNet's internal compat listener holds 127.0.0.1:53129.
func SetExternalAGDetector(fn func() bool) {
	agToolMu.Lock()
	externalAGDetectorFn = fn
	agToolCheckedAt = time.Time{}
	agToolCached = false
	agToolMu.Unlock()
}

// SetInternalAGCompatActiveFn injects a predicate reporting whether EwwoNet's own
// Antigravity compat listener is bound to 127.0.0.1:53129, suppressing self-detection.
func SetInternalAGCompatActiveFn(fn func() bool) {
	agToolMu.Lock()
	internalAGCompatActiveFn = fn
	agToolCheckedAt = time.Time{}
	agToolCached = false
	agToolMu.Unlock()
}

func defaultProbeExternalAGTool() bool {
	agToolMu.Lock()
	extDetector := externalAGDetectorFn
	compatActiveFn := internalAGCompatActiveFn
	agToolMu.Unlock()

	if extDetector != nil && extDetector() {
		return true
	}
	// Suppress dialing 127.0.0.1:53129 while EwwoNet's own compat listener holds it
	// so EwwoNet never mistakes itself for external ag_dns.exe.
	if compatActiveFn != nil && compatActiveFn() {
		return false
	}

	conn, err := net.DialTimeout("tcp4", agToolProxyAddr, 50*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// IsExternalAGToolActive returns true when external Antigravity Configuration Tool (ag_dns.exe)
// is actively running (detected via external process detector or listening on 127.0.0.1:53129).
// Result is cached for 2 seconds for hot-path packet decisions.
func IsExternalAGToolActive() bool {
	agToolMu.Lock()
	if !agToolCheckedAt.IsZero() && time.Since(agToolCheckedAt) < 2*time.Second {
		cached := agToolCached
		agToolMu.Unlock()
		return cached
	}
	probeFn := externalAGProbeFunc
	agToolMu.Unlock()

	active := false
	if probeFn != nil {
		active = probeFn()
	}

	agToolMu.Lock()
	agToolCached = active
	agToolCheckedAt = time.Now()
	agToolMu.Unlock()
	return active
}

// AGServerSubnets are the upstream relay /24 prefixes used by external ag_dns.exe.
// Bypass routes for these subnets are installed ONLY while external ag_dns is running.
var AGServerSubnets = []struct {
	IP   string
	Mask string
}{
	{"5.175.161.0", "255.255.255.0"},
	{"37.221.93.0", "255.255.255.0"},
	{"45.13.237.0", "255.255.255.0"},
	{"45.151.102.0", "255.255.255.0"},
	{"45.155.204.0", "255.255.255.0"},
	{"143.20.64.0", "255.255.255.0"},
	{"185.251.90.0", "255.255.255.0"},
	{"31.25.239.0", "255.255.255.0"},
}

// IsExternalAGServerEndpoint returns true if destination belongs to external ag_dns relay infrastructure
// while external ag_dns is actively running on this host.
func IsExternalAGServerEndpoint(dstIP, targetHost string) bool {
	if !IsExternalAGToolActive() {
		return false
	}
	return matchAGServerInfra(dstIP, targetHost)
}

func stripOptionalPort(s string) string {
	trimmed := strings.TrimSpace(s)
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(trimmed, "[]")
}

func matchAGServerInfra(dstIP, targetHost string) bool {
	cleanIP := stripOptionalPort(dstIP)
	cleanHost := stripOptionalPort(targetHost)

	parsedDst := net.ParseIP(cleanIP).To4()
	for _, s := range AGServerSubnets {
		if parsedDst != nil {
			base := net.ParseIP(s.IP).To4()
			maskIP := net.ParseIP(s.Mask).To4()
			if base != nil && maskIP != nil {
				ipNet := net.IPNet{IP: base, Mask: net.IPMask(maskIP)}
				if ipNet.Contains(parsedDst) {
					return true
				}
			}
		}
		prefix := strings.TrimSuffix(s.IP, "0")
		if strings.HasPrefix(cleanIP, prefix) || strings.HasPrefix(cleanHost, prefix) {
			return true
		}
	}
	h := strings.ToLower(strings.TrimSuffix(cleanHost, "."))
	return h == "nova-app.eu" || strings.HasSuffix(h, ".nova-app.eu") || strings.Contains(h, "ag-proxy")
}

// LookupFastIPBounded resolves a single IPv4 address for host within a strict deadline
// so route setup never blocks startup on unresponsive OS DNS.
func LookupFastIPBounded(host string, timeout time.Duration) string {
	clean := stripOptionalPort(host)
	if clean == "" {
		return ""
	}
	if ip := net.ParseIP(clean); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
		return ""
	}
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	ch := make(chan string, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", clean)
		if err == nil {
			for _, ip := range ips {
				if ip4 := ip.To4(); ip4 != nil {
					ch <- ip4.String()
					return
				}
			}
		}
		ch <- ""
	}()
	select {
	case out := <-ch:
		return out
	case <-time.After(timeout):
		return ""
	}
}
