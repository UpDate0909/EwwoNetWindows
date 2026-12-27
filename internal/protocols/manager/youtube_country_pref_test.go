package manager

import (
	"testing"

	"ewwonet/internal/harvester"
)

func TestListFastMediaCandidates_SoftlyPrefersDEAndRUOverlapCountries(t *testing.T) {
	// 1. Within the same Tier 0 speed tier, DE beats CZ/LV which beat CH/IT/US even when
	// CH/IT have slightly higher Mbps inside that same tier.
	mgr := NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{
		{ID: "ch_tier0", Protocol: "shadowsocks", Host: "198.51.100.1", Port: 443, CountryCode: "CH", IsAlive: true, E2EVerified: true, SpeedMbps: 45, UploadMbps: 40, PingMs: 40},
		{ID: "it_tier0", Protocol: "shadowsocks", Host: "198.51.100.2", Port: 443, CountryCode: "IT", IsAlive: true, E2EVerified: true, SpeedMbps: 42, UploadMbps: 38, PingMs: 42},
		{ID: "cz_tier0", Protocol: "shadowsocks", Host: "198.51.100.3", Port: 443, CountryCode: "CZ", IsAlive: true, E2EVerified: true, SpeedMbps: 22, UploadMbps: 20, PingMs: 55},
		{ID: "de_tier0", Protocol: "shadowsocks", Host: "198.51.100.4", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, SpeedMbps: 20, UploadMbps: 18, PingMs: 60},
		// Blacklisted countries (including BY/RU present in YouTube availableCountries) must never appear.
		{ID: "by_banned", Protocol: "shadowsocks", Host: "198.51.100.5", Port: 443, CountryCode: "BY", IsAlive: true, E2EVerified: true, SpeedMbps: 99, UploadMbps: 99, PingMs: 10},
		{ID: "ru_banned", Protocol: "shadowsocks", Host: "198.51.100.6", Port: 443, CountryCode: "RU", IsAlive: true, E2EVerified: true, SpeedMbps: 99, UploadMbps: 99, PingMs: 10},
	})
	got := mgr.listFastMediaCandidates(10, nil)
	if len(got) != 4 {
		t.Fatalf("expected 4 eligible non-blacklisted candidates, got %d: %+v", len(got), got)
	}
	if got[0].ID != "de_tier0" || got[1].ID != "cz_tier0" {
		t.Fatalf("expected [de_tier0, cz_tier0, ...] order inside same speed tier, got [%s, %s, %s, %s]",
			got[0].ID, got[1].ID, got[2].ID, got[3].ID)
	}
	for _, n := range got {
		if n.CountryCode == "BY" || n.CountryCode == "RU" {
			t.Fatalf("blacklisted country %s leaked into listFastMediaCandidates", n.CountryCode)
		}
	}

	// 2. Zero-whitelist fail-safe: when no DE/RU-overlap countries exist, CH/US are still used.
	mgrFallback := NewManager(nil)
	mgrFallback.SetNodes([]harvester.ProxyNode{
		{ID: "us_tier0", Protocol: "shadowsocks", Host: "198.51.100.11", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, SpeedMbps: 30, UploadMbps: 25, PingMs: 120},
		{ID: "ch_tier0", Protocol: "shadowsocks", Host: "198.51.100.12", Port: 443, CountryCode: "CH", IsAlive: true, E2EVerified: true, SpeedMbps: 35, UploadMbps: 30, PingMs: 50},
	})
	gotFB := mgrFallback.listFastMediaCandidates(10, nil)
	if len(gotFB) != 2 || gotFB[0].ID != "ch_tier0" || gotFB[1].ID != "us_tier0" {
		t.Fatalf("expected fail-safe fallback [ch_tier0, us_tier0], got %+v", gotFB)
	}

	// 3. Speed-tier guard: a slow/turtle DE node must NEVER beat a fast CH Tier 0 node.
	mgrGuard := NewManager(nil)
	mgrGuard.SetNodes([]harvester.ProxyNode{
		{ID: "de_turtle", Protocol: "shadowsocks", Host: "198.51.100.21", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, SpeedMbps: 0.5, UploadMbps: 0.4, PingMs: 40},
		{ID: "ch_fast", Protocol: "shadowsocks", Host: "198.51.100.22", Port: 443, CountryCode: "CH", IsAlive: true, E2EVerified: true, SpeedMbps: 30, UploadMbps: 25, PingMs: 45},
	})
	gotGuard := mgrGuard.listFastMediaCandidates(10, nil)
	if len(gotGuard) != 2 || gotGuard[0].ID != "ch_fast" {
		t.Fatalf("expected fast CH Tier 0 to beat slow turtle DE, got %+v", gotGuard)
	}
}
