package router

import (
	"context"
	"crypto/x509"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPromoteBrowserOnlyWithGeo_PromotesReachableAndRejectsBannedRU(t *testing.T) {
	_ = setupIsolatedRouterConfig(t)

	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()
	certPool := x509.NewCertPool()
	certPool.AddCert(tls204.Certificate())

	geoDESrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"query":"85.10.20.30","countryCode":"DE","as":"AS24940 Hetzner Online GmbH"}`))
	}))
	defer geoDESrv.Close()

	socksLive, stopLive := startDynamicLoopbackSOCKS5(t)
	defer stopLive()
	deadPort := getUnusedTestPort(t)

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetE2EProbeTargets([]checker.E2EProbeTarget{{
		Addr:       tls204.Listener.Addr().String(),
		ServerName: "example.com",
		HostHeader: "example.com",
		Path:       "/generate_204",
		RootCAs:    certPool,
	}})
	pm.SetEgressProbeURLs([]string{geoDESrv.URL})
	rtr := NewRouter(pm, nil, nil, t.TempDir())

	nodeLive := harvester.ProxyNode{
		ID:              "browser_only_de",
		Protocol:        "socks5",
		Host:            "127.0.0.1",
		Port:            socksLive,
		CountryCode:     "DE",
		IsAlive:         true,
		BrowserVerified: true,
		PingMs:          40,
	}
	nodeDead := harvester.ProxyNode{
		ID:              "browser_only_dead",
		Protocol:        "socks5",
		Host:            "127.0.0.1",
		Port:            deadPort,
		CountryCode:     "NL",
		IsAlive:         true,
		BrowserVerified: true,
		PingMs:          80,
	}
	unverifiedKeys := map[string]struct{}{
		manager.NodeKey(nodeLive): {},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	promoted, remBrowser := rtr.promoteBrowserOnlyWithGeo(ctx, []harvester.ProxyNode{nodeLive, nodeDead}, unverifiedKeys)
	if len(promoted) != 1 || promoted[0].ID != nodeLive.ID {
		t.Fatalf("expected 1 promoted node (%s), got %+v", nodeLive.ID, promoted)
	}
	if !promoted[0].E2EVerified || promoted[0].CountryCode != "DE" || promoted[0].EgressIP != "85.10.20.30" {
		t.Fatalf("unexpected promoted metadata: %+v", promoted[0])
	}
	if _, stillUnverified := unverifiedKeys[manager.NodeKey(nodeLive)]; stillUnverified {
		t.Fatalf("expected promoted key removed from unverifiedGeoCachedKeys")
	}
	if len(remBrowser) != 0 {
		t.Fatalf("expected dead node dropped after failed HTTPS retry, got %+v", remBrowser)
	}

	// Verify 502 GeoIP keeps alive Layer-1 browserOnly preserved in remBrowser, while proven RU exit is dropped.
	geo502Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer geo502Srv.Close()
	pm.SetEgressProbeURLs([]string{geo502Srv.URL})

	promoted502, rem502 := rtr.promoteBrowserOnlyWithGeo(ctx, []harvester.ProxyNode{nodeLive}, nil)
	if len(promoted502) != 0 || len(rem502) != 1 || rem502[0].ID != nodeLive.ID {
		t.Fatalf("expected transient 502 GeoIP to preserve node in remainingBrowser, got promoted=%+v rem=%+v", promoted502, rem502)
	}

	geoRUSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"query":"95.161.10.20","countryCode":"RU"}`))
	}))
	defer geoRUSrv.Close()
	pm.SetEgressProbeURLs([]string{geoRUSrv.URL})

	promotedRU, remRU := rtr.promoteBrowserOnlyWithGeo(ctx, []harvester.ProxyNode{nodeLive}, nil)
	if len(promotedRU) != 0 || len(remRU) != 0 {
		t.Fatalf("expected misleading-DE node with RU egress IP to be rejected from both promoted and remaining, got promoted=%+v rem=%+v", promotedRU, remRU)
	}
}

func TestShouldContinueCountryHuntWave(t *testing.T) {
	if !shouldContinueCountryHuntWave(17, 20, 0, 8, 8, targetDesiredVerifiedNodes) {
		t.Fatal("expected hunt to continue when verifiedCount (17) < targetDesiredVerifiedNodes (36)")
	}
	if !shouldContinueCountryHuntWave(40, 19, 0, 8, 8, targetDesiredVerifiedNodes) {
		t.Fatal("expected hunt to continue when distinctCountries < 20")
	}
	if !shouldContinueCountryHuntWave(40, 22, 1, 8, 8, targetDesiredVerifiedNodes) {
		t.Fatal("expected hunt to continue when priority countries are still missing")
	}
	if !shouldContinueCountryHuntWave(40, 22, 0, 5, 8, targetDesiredVerifiedNodes) {
		t.Fatal("expected hunt to continue when fast300Count < fastLatTarget")
	}
	if shouldContinueCountryHuntWave(36, 20, 0, 8, 8, targetDesiredVerifiedNodes) {
		t.Fatal("expected hunt to stop once all country, latency, and verified-count goals are satisfied")
	}
}

func TestSelectMissingCountryCandidates_UnknownCapAndCDNOrder(t *testing.T) {
	_ = setupIsolatedRouterConfig(t)

	// Seed 21 verified nodes across 20+ countries so Tier 1/2 are satisfied cleanly.
	countries := []string{"DE", "NL", "FR", "SE", "US", "GB", "AT", "PL", "JP", "FI", "CH", "IT", "ES", "CA", "SG", "TR", "BR", "NO", "DK", "CZ"}
	var verified []harvester.ProxyNode
	for i, cc := range countries {
		verified = append(verified, harvester.ProxyNode{
			ID: fmt.Sprintf("ver_%s", cc), Protocol: "vless", Host: fmt.Sprintf("198.51.%d.1", i+1), Port: 443,
			CountryCode: cc, IsAlive: true, E2EVerified: true, PingMs: 30,
		})
	}

	var candidates []harvester.ProxyNode
	for i := 0; i < 60; i++ {
		candidates = append(candidates, harvester.ProxyNode{
			ID: fmt.Sprintf("unk_%d", i), Protocol: "vless", Host: fmt.Sprintf("203.0.113.%d", (i%200)+1), Port: 10000 + i,
			CountryCode: "", IsAlive: true, PingMs: 40,
		})
	}
	for i := 0; i < 120; i++ {
		candidates = append(candidates, harvester.ProxyNode{
			ID: fmt.Sprintf("de_fast_%d", i), Protocol: "vless", Host: fmt.Sprintf("198.18.%d.%d", i/50+1, (i%50)+1), Port: 20000 + i,
			CountryCode: "DE", IsAlive: true, PingMs: 25 + (i % 40),
		})
	}

	picked := selectMissingCountryCandidates(candidates, verified, 120)
	unkPicked := 0
	for _, n := range picked {
		if n.CountryCode == "" {
			unkPicked++
		}
	}
	if unkPicked > 20 {
		t.Fatalf("expected unknownNodes strictly capped at limit/6 (20) in batch of 120, got %d", unkPicked)
	}

	// Verify non-CDN direct VLESS ranks ahead of CDN-fronted VLESS (e.g. zoom.us) within a missing bucket.
	order := selectMissingCountryCandidates([]harvester.ProxyNode{
		{ID: "cdn_zoom", Protocol: "vless", Host: "news.zoom.us", SNI: "news.zoom.us", Port: 443, CountryCode: "AU", IsAlive: true, PingMs: 20},
		{ID: "direct_au", Protocol: "vless", Host: "203.0.113.55", Port: 443, CountryCode: "AU", IsAlive: true, PingMs: 90},
	}, verified, 2)
	if len(order) != 2 || order[0].ID != "direct_au" {
		t.Fatalf("expected direct non-CDN node ahead of CDN zoom relay, got %+v", order)
	}

	// Verify Tier 6 fills full batch when known-country candidates are exhausted (preferring encrypted over open proxies).
	var onlyMixedUnknown []harvester.ProxyNode
	for i := 0; i < 40; i++ {
		onlyMixedUnknown = append(onlyMixedUnknown,
			harvester.ProxyNode{ID: fmt.Sprintf("u_s5_%d", i), Protocol: "socks5", Host: "198.51.100.5", Port: 1000 + i, CountryCode: "", IsAlive: true, PingMs: 10},
			harvester.ProxyNode{ID: fmt.Sprintf("u_vl_%d", i), Protocol: "vless", Host: "198.51.100.6", Port: 2000 + i, CountryCode: "", IsAlive: true, PingMs: 50},
		)
	}
	filled := selectMissingCountryCandidates(onlyMixedUnknown, verified, 50)
	if len(filled) != 50 {
		t.Fatalf("expected Tier 6 fallback to fill all 50 slots when known-country candidates are absent, got %d", len(filled))
	}
	if isOpenProxyProto(filled[0].Protocol) || isOpenProxyProto(filled[39].Protocol) {
		t.Fatalf("expected encrypted unknown vless nodes prioritized ahead of open socks5 traps")
	}
}

func TestSampleSubscriptionCandidates_ReducedOpenProxyShare(t *testing.T) {
	_ = setupIsolatedRouterConfig(t)
	src := "https://example.com/mix_sub.txt"
	var mix []harvester.ProxyNode
	for i := 0; i < 40; i++ {
		mix = append(mix, harvester.ProxyNode{
			ID: fmt.Sprintf("s5_%d", i), Protocol: "socks5", Host: "198.51.100.10", Port: 1000 + i,
			CountryCode: "DE", IsAlive: true, SourceURL: src,
		})
		mix = append(mix, harvester.ProxyNode{
			ID: fmt.Sprintf("vl_%d", i), Protocol: "vless", Host: "198.51.100.20", Port: 2000 + i,
			CountryCode: "DE", IsAlive: true, SourceURL: src,
		})
	}
	sampled := sampleSubscriptionCandidates(mix, []string{src}, 32)
	openCnt := 0
	for _, n := range sampled {
		if isOpenProxyProto(n.Protocol) {
			openCnt++
		}
	}
	// With openProxySampleRatioDenom=8 and 40 encrypted VLESS nodes, open proxies must be <= 4 (12.5%).
	if len(sampled) != 32 || openCnt > 4 {
		t.Fatalf("expected 32 sampled with <=4 open proxies, got len=%d open=%d", len(sampled), openCnt)
	}
}

func TestFilterDialableNodes_RejectsUnderscoreSpamUUIDAndPreservesMocks(t *testing.T) {
	in := []harvester.ProxyNode{
		{ID: "spam_vless", Protocol: "vless", Host: "198.51.100.1", Port: 443, UUID: "Fluffy_VPN-31IiMnqX"},
		{ID: "mock_empty", Protocol: "vless", Host: "198.51.100.2", Port: 443, UUID: ""},
		{ID: "mock_uuid", Protocol: "vless", Host: "198.51.100.3", Port: 443, UUID: "uuid"},
		{ID: "valid_uuid", Protocol: "vless", Host: "198.51.100.4", Port: 443, UUID: "8da0029e-6ff3-49cc-8b4d-120432cc6414"},
	}
	got := filterDialableNodes(in)
	if len(got) != 3 {
		t.Fatalf("expected 3 dialable nodes after filtering malformed promo UUID, got %d (%+v)", len(got), got)
	}
	for _, n := range got {
		if n.ID == "spam_vless" {
			t.Fatalf("expected malformed underscore VLESS UUID spam node to be rejected")
		}
	}
}

func TestCollectSourceURLs_RepoDiversityInFastStage(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	rtr := NewRouter(nil, nil, nil, dir)
	urls := rtr.collectSourceURLs(config.AppConfig{})
	if len(urls) < 6 {
		t.Fatalf("expected >= 6 curated URLs, got %d", len(urls))
	}
	repoSeen := make(map[string]int)
	for _, u := range urls[:6] {
		repoSeen[sourceFeedRepoKey(u)]++
	}
	for repo, cnt := range repoSeen {
		if cnt > 1 {
			t.Fatalf("expected top-6 fastURLs diversified across repos (1 per repo), got repo %s x%d in %v", repo, cnt, urls[:6])
		}
	}
}

func TestPrioritizeE2ECandidates_CapsDuplicateQUICHostsAheadOfDiversity(t *testing.T) {
	_ = setupIsolatedRouterConfig(t)
	var list []harvester.ProxyNode
	for i := 0; i < 6; i++ {
		list = append(list, harvester.ProxyNode{
			ID: fmt.Sprintf("dup_hy_%d", i), Protocol: "hysteria2", Host: "same.hy2.example", Port: 443,
			Password: fmt.Sprintf("p%d", i), CountryCode: "DE", IsAlive: true,
		})
	}
	list = append(list,
		harvester.ProxyNode{ID: "other_hy", Protocol: "hysteria2", Host: "other.hy2.example", Port: 443, CountryCode: "NL", IsAlive: true},
		harvester.ProxyNode{ID: "other_vl", Protocol: "vless", Host: "198.51.100.88", Port: 443, CountryCode: "FR", IsAlive: true, PingMs: 40},
	)
	picked := prioritizeE2ECandidates(list, 4)
	if len(picked) != 4 {
		t.Fatalf("expected 4 candidates, got %d", len(picked))
	}
	sameCnt := 0
	hasOther := false
	for _, n := range picked {
		if n.Host == "same.hy2.example" {
			sameCnt++
		}
		if n.ID == "other_hy" || n.ID == "other_vl" {
			hasOther = true
		}
	}
	if sameCnt > 2 || !hasOther {
		t.Fatalf("expected <=2 duplicate QUIC hosts in top-4 and diverse backups selected, got same=%d picked=%+v", sameCnt, picked)
	}
}

func TestResetStaleLaneFailsIfHealthy_ClearsStuckCounters(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.overseasConsecFails.Store(3)
	rtr.aiConsecFails.Store(2)
	rtr.agConsecFails.Store(2)

	// Without an active node, counters must NOT be cleared prematurely.
	rtr.resetStaleLaneFailsIfHealthy()
	if rtr.overseasConsecFails.Load() != 3 || rtr.aiConsecFails.Load() != 2 || rtr.agConsecFails.Load() != 2 {
		t.Fatalf("expected counters preserved without healthy active node")
	}

	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_live", Protocol: "vless", Host: "198.51.100.9", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25},
	})
	pm.SelectBestNode("AUTO")
	rtr.resetStaleLaneFailsIfHealthy()
	if rtr.overseasConsecFails.Load() != 0 || rtr.aiConsecFails.Load() != 0 || rtr.agConsecFails.Load() != 0 {
		t.Fatalf("expected stuck counters reset to 0 with live active gateway")
	}
}
