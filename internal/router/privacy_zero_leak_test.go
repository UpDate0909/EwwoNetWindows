package router

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/tun"
)

func TestStrictOverseasPrivacy_RoutesAllForeignDomainsAndRawIPsViaOverseas(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.YouTubeDesync = true
		c.DiscordDesync = true
		c.AutoSmartDNS = true
		c.SmartAutoDetect = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	// Poison KB with stale auto_detected/direct/auto_heal records like older versions did on unblocked CDNs.
	kb.SetDomainDecision("cloudflare-dns.com", "direct", "Direct+DoH", "", "auto_detected", map[string]string{"auto_detected": "true"})
	kb.SetDomainDecision("cloudflare.com", "direct", "Direct", "", "auto_detected", map[string]string{"auto_detected": "true"})
	kb.SetDomainDecision("api.ipify.org", "auto_heal", "AutoHeal", "", "auto_detected", map[string]string{"auto_detected": "true"})

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	cfg := config.Get()

	overseasCases := []struct {
		addr   string
		domain string
		app    string
	}{
		{"104.21.1.132:443", "cloudflare.com", "chrome.exe"},
		{"104.16.248.249:443", "cloudflare-dns.com", "chrome.exe"},
		{"8.47.69.0:443", "api.ipify.org", "curl.exe"},
		{"142.250.74.14:443", "accounts.youtube.com", "chrome.exe"},
		{"162.159.135.42:443", "discord.com", "Discord.exe"},
		{"151.101.1.1:443", "api.spotify.com", "Spotify.exe"},
		{"128.116.102.3:443", "roblox.com", "RobloxPlayerBeta.exe"},
		{"93.184.216.34:27015", "", "cs2.exe"},          // raw foreign IP game server (non-443)
		{"8.47.69.0:443", "", "curl.exe"},               // raw foreign IP without domain
		{"104.21.1.132:443", "", "com.instagram.android"}, // raw foreign IP from Android app
		{"8.8.8.8:443", "", "msedge.exe"},               // raw Google IP without domain
		{"2.26.101.147:443", "", "firefox.exe"},         // raw foreign CDN IP without domain
	}
	for _, tc := range overseasCases {
		for _, goos := range []string{"windows", "android"} {
			lane, _ := rtr.classifyTargetWithPathForOS(goos, true, cfg, tc.addr, tc.domain, tc.app, "")
			if lane != laneOverseas {
				t.Fatalf("%s classifyTarget(%q, %q, %q) = %s, want laneOverseas", goos, tc.addr, tc.domain, tc.app, lane)
			}
		}
	}

	// YouTube web & GoogleVideo CDNs use max-speed direct desync when YouTubeDesync=true
	// (while keeping accounts.youtube.com and all other foreign traffic on laneOverseas).
	ytCases := []struct {
		addr   string
		domain string
		app    string
	}{
		{"142.250.74.14:443", "www.youtube.com", "chrome.exe"},
		{"172.217.114.4:443", "rr1---sn-test.googlevideo.com", "com.google.android.youtube"},
	}
	noDesyncCfg := cfg
	noDesyncCfg.YouTubeDesync = false
	for _, tc := range ytCases {
		for _, goos := range []string{"windows", "android"} {
			if lane, _ := rtr.classifyTargetWithPathForOS(goos, goos == "windows", cfg, tc.addr, tc.domain, tc.app, ""); lane != laneDesync {
				t.Fatalf("%s max-speed YouTube classifyTarget(%q, %q, %q) = %s, want laneDesync", goos, tc.addr, tc.domain, tc.app, lane)
			}
			if lane, _ := rtr.classifyTargetWithPathForOS(goos, goos == "windows", noDesyncCfg, tc.addr, tc.domain, tc.app, ""); lane != laneOverseas {
				t.Fatalf("%s YouTubeDesync=false classifyTarget(%q, %q, %q) = %s, want laneOverseas", goos, tc.addr, tc.domain, tc.app, lane)
			}
		}
	}

	directCases := []struct {
		addr   string
		domain string
		app    string
	}{
		{"192.168.1.10:445", "dva", "explorer.exe"},
		{"127.0.0.1:8080", "localhost", "curl.exe"},
		{"77.88.55.242:443", "ya.ru", "chrome.exe"},
		{"77.88.55.88:443", "gosuslugi.ru", "firefox.exe"},
		{"77.88.8.8:443", "", "ru.sberbankmobile"},      // raw RIPE RU IP without domain
		{"87.250.250.242:443", "", "ru.yandex.search"},  // raw RIPE RU IP without domain
		{"194.186.207.1:443", "", "ru.sberbankmobile"},  // raw Sberbank RU IP without domain
		{"172.217.1.1:80", "connectivitycheck.gstatic.com", ""},
		{"1.2.3.4:443", "gpassport.pnsofficial.com", "Puzzles & Survival.exe"},
	}
	for _, tc := range directCases {
		for _, goos := range []string{"windows", "android"} {
			lane, _ := rtr.classifyTargetWithPathForOS(goos, true, cfg, tc.addr, tc.domain, tc.app, "")
			if lane != laneDirect {
				t.Fatalf("%s direct classifyTarget(%q, %q, %q) = %s, want laneDirect", goos, tc.addr, tc.domain, tc.app, lane)
			}
		}
	}
}

func TestStrictOverseasPrivacy_NeverLeaksDirectPhysicalTCPOrUDPOnFailure(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.YouTubeDesync = true
		c.DiscordDesync = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	// Closed local port acts as broken overseas proxy so dialing overseas deterministically fails.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen dead port: %v", err)
	}
	deadPort := deadLn.Addr().(*net.TCPAddr).Port
	_ = deadLn.Close()

	var directTCPHits atomic.Int64
	tcpSpy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen tcpSpy: %v", err)
	}
	defer tcpSpy.Close()
	go func() {
		for {
			c, aErr := tcpSpy.Accept()
			if aErr != nil {
				return
			}
			directTCPHits.Add(1)
			_ = c.Close()
		}
	}()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "dead_de", Protocol: "socks5", Host: "127.0.0.1", Port: deadPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10},
	})
	pm.SelectBestNode("AUTO")
	rtr := NewRouter(pm, nil, nil, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Failing overseas proxy MUST fail closed on foreign domain and foreign raw-IP labels (never fall back direct to tcpSpy).
	if conn, err := rtr.HandleTunTargetForApp(ctx, tcpSpy.Addr().String(), "cloudflare.com", "chrome.exe"); err == nil {
		_ = conn.Close()
		t.Fatal("expected fail-closed error for cloudflare.com when overseas proxy fails")
	}
	if conn, err := rtr.HandleTunTargetForApp(ctx, "8.47.69.0:443", "", "curl.exe"); err == nil {
		_ = conn.Close()
		t.Fatal("expected fail-closed error for raw foreign IP 8.47.69.0 when overseas proxy fails")
	}
	if directTCPHits.Load() != 0 {
		t.Fatalf("expected 0 direct TCP hits during overseas fail-closed, got %d", directTCPHits.Load())
	}

	// 2. Non-443 foreign UDP (e.g. game/VoIP/raw foreign IP) MUST fail closed instead of DialPhysicalUDPConnected.
	if pc, err := rtr.TunDialUDPTargetForApp(ctx, "8.47.69.0:27015", "", "game.exe"); err == nil {
		_ = pc.Close()
		t.Fatal("expected fail-closed error for non-443 foreign UDP when no UDP relay is available")
	}

	// Path-qualified direct built-in game (37games\...\game.exe) MUST preserve direct exception via appPath.
	gamePath := `C:\Users\Test\AppData\Roaming\37games\Puzzles & Survival\v17\ztmslg\game.exe`
	if !isExplicitDirectOrExemptTarget("8.47.69.0", "game.exe", gamePath) {
		t.Fatal("expected 37games path-qualified game.exe to match isExplicitDirectOrExemptTarget")
	}
	if isExplicitDirectOrExemptTarget("8.47.69.0", "game.exe", "") {
		t.Fatal("generic game.exe without 37games path must NOT be exempt from strict overseas privacy")
	}
	udpPathCtx := tun.WithClientAppPath(tun.WithClientApp(ctx, "game.exe"), gamePath)
	if pc, err := rtr.TunDialUDPTargetForApp(udpPathCtx, "8.47.69.0:27015", "", "game.exe"); err != nil {
		t.Fatalf("expected 37games path-qualified UDP to dial directly instead of overseas relay fail-closed: %v", err)
	} else {
		_ = pc.Close()
	}

	// 3. DoQ UDP:853 must bypass/drop immediately while raw Russian IP UDP:443 must NOT be dropped.
	if !rtr.TunShouldBypassUDPForApp("8.8.8.8:853", "", "chrome.exe") {
		t.Fatal("expected DoQ UDP:853 to be rejected/dropped under OverseasEnabled=true")
	}
	if rtr.TunShouldBypassUDPForApp("77.88.8.8:443", "", "ru.sberbankmobile") {
		t.Fatal("did not expect raw Russian IP 77.88.8.8:443 UDP to be dropped")
	}
}
