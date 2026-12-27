package router

import (
	"context"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/harvester"
	"ewwonet/internal/perf"
	"ewwonet/internal/protocols/manager"
)

const (
	targetDesiredVerifiedNodes = 36
	browserGeoPromoteCap       = 48
	browserGeoPromoteTimeout   = 16 * time.Second
)

// shouldContinueCountryHuntWave reports whether another discovery/E2E hunt wave should run.
// Waves continue until distinct countries >= 20, all priority countries are covered,
// <=300ms fast latency quota is met, and >=36 E2E-verified nodes are collected (up to wave limit).
func shouldContinueCountryHuntWave(
	verifiedCount int,
	distinctCountries int,
	missingPriorityCount int,
	fast300Count int,
	fastLatTarget int,
	desiredVerified int,
) bool {
	if desiredVerified <= 0 {
		desiredVerified = targetDesiredVerifiedNodes
	}
	return distinctCountries < targetVerifiedCountries ||
		missingPriorityCount > 0 ||
		fast300Count < fastLatTarget ||
		verifiedCount < desiredVerified
}

// promoteBrowserOnlyWithGeo rescues Layer-1 HTTPS-verified nodes (browserOnly) whose GeoIP
// lookup timed out under wave pressure by running a focused layered E2E+GeoIP confirmation pass,
// promoting clean non-banned exits into verified, preserving transient GeoIP-miss nodes in
// remainingBrowser, and dropping nodes proven to exit in blacklisted countries.
func (r *Router) promoteBrowserOnlyWithGeo(
	ctx context.Context,
	browserOnly []harvester.ProxyNode,
	unverifiedGeoCachedKeys map[string]struct{},
) (promoted []harvester.ProxyNode, remainingBrowser []harvester.ProxyNode) {
	if r == nil || r.pm == nil || len(browserOnly) == 0 || (ctx != nil && ctx.Err() != nil) {
		return nil, browserOnly
	}
	if ctx == nil {
		ctx = context.Background()
	}

	toProbe := append([]harvester.ProxyNode(nil), browserOnly...)
	var overflow []harvester.ProxyNode
	if len(toProbe) > browserGeoPromoteCap {
		overflow = append([]harvester.ProxyNode(nil), toProbe[browserGeoPromoteCap:]...)
		toProbe = toProbe[:browserGeoPromoteCap]
	}

	capConc := perf.Global().E2EConcurrency()
	if capConc < 12 {
		capConc = 12
	}
	if capConc > 24 {
		capConc = 24
	}

	geoCtx, geoCancel := context.WithTimeout(ctx, browserGeoPromoteTimeout)
	defer geoCancel()

	verified, stillBrowser, attempted := r.pm.ProbeNodesE2ELayeredTracked(geoCtx, toProbe, capConc, 6*time.Second)
	handledKeys := make(map[string]struct{}, len(verified)+len(stillBrowser)+len(attempted))
	for i := range verified {
		k := manager.NodeKey(verified[i])
		handledKeys[k] = struct{}{}
		if unverifiedGeoCachedKeys != nil {
			delete(unverifiedGeoCachedKeys, k)
		}
	}

	cfg := config.Get()
	remaining := make([]harvester.ProxyNode, 0, len(stillBrowser)+len(overflow))
	for _, n := range stillBrowser {
		k := manager.NodeKey(n)
		handledKeys[k] = struct{}{}
		if cfg.IsCountryBanned(n.CountryCode) || checker.IsBannedNode(n.CountryCode, n.Host, n.Remark) {
			continue
		}
		remaining = append(remaining, n)
	}
	for k := range attempted {
		handledKeys[k] = struct{}{}
	}
	// Preserve unattempted nodes (e.g. context deadline cut off part of the batch or overflow tail).
	for _, n := range toProbe {
		k := manager.NodeKey(n)
		if _, done := handledKeys[k]; done {
			continue
		}
		if cfg.IsCountryBanned(n.CountryCode) || checker.IsBannedNode(n.CountryCode, n.Host, n.Remark) {
			continue
		}
		remaining = append(remaining, n)
	}
	for _, n := range overflow {
		if cfg.IsCountryBanned(n.CountryCode) || checker.IsBannedNode(n.CountryCode, n.Host, n.Remark) {
			continue
		}
		remaining = append(remaining, n)
	}

	if len(verified) > 0 {
		diag.Log("ROUTER", "GeoIP follow-up promoted %d/%d browser_only nodes to E2EVerified", len(verified), len(toProbe))
	}
	return verified, remaining
}
