package router

import (
	"context"
	"net"
	"strings"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/dns"
)

const overseasColdStartWaitMax = 1500 * time.Millisecond

// isExplicitDirectOrExemptTarget reports whether target/app belongs to local, Russian domestic,
// connectivity-check, explicit direct-game, user DirectApps, or Zenno control-plane destinations
// that intentionally bypass overseas tunneling.
func isExplicitDirectOrExemptTarget(host, appName, appPath string) bool {
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), "[]")
	if dns.IsLocalOrLAN(clean) ||
		dns.IsRussianDomain(clean) ||
		dns.IsConnectivityCheckDomain(clean) ||
		dns.IsDirectGameDomain(clean) ||
		dns.IsBuiltInDirectApp(appName, appPath) ||
		(appName != "" && config.IsAppDirect(appName)) {
		return true
	}
	if ip := net.ParseIP(clean); ip != nil && dns.IsRussianIP(ip) {
		return true
	}
	if dns.IsZennoControlPlaneDomain(clean) {
		if dns.IsZennoControlPlaneApp(appName, appPath) || (strings.TrimSpace(appName) == "" && dns.IsZennoServiceDomain(clean)) {
			return true
		}
	}
	return false
}

// isRawRussianIPv4OrLAN reports whether host (when it is already a raw IP literal, never a foreign hostname)
// is either LAN/local or belongs to an authoritative RIPE Russian IPv4 prefix.
func isRawRussianIPv4(host string) bool {
	clean := strings.Trim(strings.TrimSuffix(strings.TrimSpace(host), "."), "[]")
	if clean == "" {
		return false
	}
	if ip := net.ParseIP(clean); ip != nil {
		return dns.IsRussianIP(ip)
	}
	return false
}

// waitOverseasStartupIfNeeded pauses briefly during initial startup warmup when no ready overseas
// proxy exists yet, so early app/browser sockets route via overseas rather than failing during bootstrap.
func (r *Router) waitOverseasStartupIfNeeded(ctx context.Context) {
	if r == nil || r.pm == nil {
		return
	}
	cfg := config.Get()
	if !cfg.MasterEnabled || !cfg.OverseasEnabled {
		return
	}
	if r.pm.GetActiveNode() != nil {
		return
	}
	if b, a := r.pm.ReadinessCounts(); b > 0 || a > 0 {
		return
	}
	if !r.IsScanning() {
		return
	}

	waitCtx, cancel := withTimeoutOrParent(ctx, overseasColdStartWaitMax)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		if r.pm.GetActiveNode() != nil {
			return
		}
		if b, a := r.pm.ReadinessCounts(); b > 0 || a > 0 {
			return
		}
		if !r.IsScanning() {
			return
		}
		select {
		case <-waitCtx.Done():
			return
		case <-ticker.C:
		}
	}
}

func withTimeoutOrParent(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= d {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, d)
}
