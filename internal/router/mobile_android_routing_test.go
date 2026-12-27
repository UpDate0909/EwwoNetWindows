package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/manager"
)

type stubUDPOverseasChecker struct {
	eligible bool
}

func (s stubUDPOverseasChecker) HasEligibleOverseasUDP() bool {
	return s.eligible
}

// startRecordingLoopbackSOCKS5Backend listens on 127.0.0.1:0, records each SOCKS5 CONNECT target
// ("host:port" or "ip:port"), and bridges traffic to fixedEchoAddr.
func startRecordingLoopbackSOCKS5Backend(t *testing.T, fixedEchoAddr string) (int, *[]string, *sync.Mutex, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen recording socks5 backend: %v", err)
	}
	var (
		mu      sync.Mutex
		targets []string
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}

				reqHdr := make([]byte, 4)
				if _, err := io.ReadFull(conn, reqHdr); err != nil || reqHdr[1] != 0x01 {
					return
				}
				var host string
				switch reqHdr[3] {
				case 0x01:
					ipBuf := make([]byte, 4)
					if _, err := io.ReadFull(conn, ipBuf); err != nil {
						return
					}
					host = net.IP(ipBuf).String()
				case 0x03:
					lb := make([]byte, 1)
					if _, err := io.ReadFull(conn, lb); err != nil {
						return
					}
					nameBuf := make([]byte, int(lb[0]))
					if _, err := io.ReadFull(conn, nameBuf); err != nil {
						return
					}
					host = string(nameBuf)
				case 0x04:
					ipBuf := make([]byte, 16)
					if _, err := io.ReadFull(conn, ipBuf); err != nil {
						return
					}
					host = net.IP(ipBuf).String()
				default:
					return
				}
				portBuf := make([]byte, 2)
				if _, err := io.ReadFull(conn, portBuf); err != nil {
					return
				}
				port := int(portBuf[0])<<8 | int(portBuf[1])
				reqTarget := net.JoinHostPort(host, fmt.Sprintf("%d", port))

				mu.Lock()
				targets = append(targets, reqTarget)
				mu.Unlock()

				up, err := net.DialTimeout("tcp", fixedEchoAddr, 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

				errc := make(chan error, 2)
				go func() {
					_, e := io.Copy(up, conn)
					errc <- e
				}()
				go func() {
					_, e := io.Copy(conn, up)
					errc <- e
				}()
				<-errc
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, &targets, &mu, func() {
		_ = ln.Close()
		<-done
	}
}

func TestAndroidNoKernelOverseasPreferredAndYouTubeMediaRoute(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.YouTubeDesync = true
		c.DiscordDesync = true
		c.OverseasEnabled = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	cfg := config.Get()

	// 1. Pure predicate isAndroidNoKernelOverseasPreferred checks OS, kernel state, config, and node availability.
	if !isAndroidNoKernelOverseasPreferred("android", false, cfg, true) {
		t.Fatal("expected true for android with no kernel engine, overseas enabled, and healthy overseas node")
	}
	if isAndroidNoKernelOverseasPreferred("android", true, cfg, true) {
		t.Fatal("expected false when kernel engine is active")
	}
	if isAndroidNoKernelOverseasPreferred("android", false, cfg, false) {
		t.Fatal("expected false during cold-start when no overseas node is available yet")
	}
	if isAndroidNoKernelOverseasPreferred("windows", false, cfg, true) {
		t.Fatal("expected false on windows")
	}
	noOverseasCfg := cfg
	noOverseasCfg.OverseasEnabled = false
	if isAndroidNoKernelOverseasPreferred("android", false, noOverseasCfg, true) {
		t.Fatal("expected false when OverseasEnabled=false")
	}

	// 2. With YouTubeDesync=true, Android tries unprivileged ByeDPI socket desync (laneDesync) first
	//    on YouTube even during cold start or when OverseasEnabled=true, while Discord & other foreign
	//    targets stay on laneOverseas when OverseasEnabled=true (and laneDesync when OverseasEnabled=false).
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	if rtr.hasHealthyOverseasForMobile() {
		t.Fatal("expected hasHealthyOverseasForMobile() == false on empty pool")
	}
	if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, "www.youtube.com:443", "www.youtube.com", "com.google.android.youtube", ""); lane != laneDesync {
		t.Fatalf("cold-start android YouTube lane with YouTubeDesync=true = %v, want laneDesync", lane)
	}
	if lane, _ := rtr.classifyTargetWithPathForOS("android", false, noOverseasCfg, "www.youtube.com:443", "www.youtube.com", "com.google.android.youtube", ""); lane != laneDesync {
		t.Fatalf("cold-start android YouTube lane with OverseasEnabled=false = %v, want laneDesync", lane)
	}
	if lane, _ := rtr.classifyTargetWithPathForOS("android", false, noOverseasCfg, "discord.com:443", "discord.com", "com.discord", ""); lane != laneDesync {
		t.Fatalf("cold-start android Discord lane with OverseasEnabled=false = %v, want laneDesync", lane)
	}

	// 3. Verified slow node (<10 Mbps) in PM WITHOUT activeNode yet still satisfies ReadinessCounts -> hasHealthyOverseasForMobile().
	slowNode := harvester.ProxyNode{
		ID:          "de_slow_verified",
		Protocol:    "socks5",
		Host:        "198.51.100.10",
		Port:        1080,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      45,
		SpeedMbps:   2.0,
	}
	pm.SetNodes([]harvester.ProxyNode{slowNode})
	if !rtr.hasHealthyOverseasForMobile() {
		t.Fatal("expected hasHealthyOverseasForMobile() == true when ReadinessCounts browserCount > 0")
	}
	// Also verify fast-path when active node is set.
	pm.SelectBestNode("AUTO")
	if !rtr.hasHealthyOverseasForMobile() {
		t.Fatal("expected hasHealthyOverseasForMobile() == true when GetActiveNode() != nil")
	}

	// 4. With OverseasEnabled=true and YouTubeDesync=true:
	//    - BOTH Android (ByeDPI sockets) and Windows (WinDivert) route YouTube/GoogleVideo to laneDesync first.
	//    - Discord & other foreign apps/domains keep laneOverseas when OverseasEnabled=true.
	for _, host := range []string{"www.youtube.com", "rr3---sn-ajaig5-5g.googlevideo.com", "rr1---sn-aj5go5-53.c.youtube.com"} {
		if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, host+":443", host, "", ""); lane != laneDesync {
			t.Fatalf("android classifyTargetWithPathForOS(%q) = %v, want laneDesync", host, lane)
		}
		if lane, _ := rtr.classifyTargetWithPathForOS("windows", true, cfg, host+":443", host, "", ""); lane != laneDesync {
			t.Fatalf("windows OverseasEnabled=true classifyTargetWithPathForOS(%q) = %v, want laneDesync", host, lane)
		}
		if lane, _ := rtr.classifyTargetWithPathForOS("windows", false, noOverseasCfg, host+":443", host, "", ""); lane != laneDesync {
			t.Fatalf("windows OverseasEnabled=false classifyTargetWithPathForOS(%q) = %v, want laneDesync", host, lane)
		}
	}
	for _, host := range []string{"discord.com", "gateway.discord.gg"} {
		if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, host+":443", host, "", ""); lane != laneOverseas {
			t.Fatalf("android Discord classifyTargetWithPathForOS(%q) = %v, want laneOverseas", host, lane)
		}
		if lane, _ := rtr.classifyTargetWithPathForOS("windows", false, cfg, host+":443", host, "", ""); lane != laneOverseas {
			t.Fatalf("windows Discord OverseasEnabled=true classifyTargetWithPathForOS(%q) = %v, want laneOverseas", host, lane)
		}
		if lane, _ := rtr.classifyTargetWithPathForOS("windows", false, noOverseasCfg, host+":443", host, "", ""); lane != laneDesync {
			t.Fatalf("windows Discord OverseasEnabled=false classifyTargetWithPathForOS(%q) = %v, want laneDesync", host, lane)
		}
	}

	// 5. hasFastMediaNodesForOS & GetYouTubeMediaRoute:
	//    By default YouTubeDesync=true reports "desync" on BOTH Android & Windows, switching to "overseas_fast"
	//    on Android non-kernel YouTube cooldown or Windows/Android adaptive speed/failure fallback.
	if rtr.hasFastMediaNodesForOS("android") {
		t.Fatal("expected hasFastMediaNodesForOS(android) == false when only 2 Mbps node exists")
	}
	if rtr.hasFastMediaNodesForOS("windows") {
		t.Fatal("expected hasFastMediaNodesForOS(windows) == false when only 2 Mbps node exists")
	}
	if got := rtr.getYouTubeMediaRouteForOS("android", false); got != "desync" {
		t.Fatalf("initial getYouTubeMediaRouteForOS(android, false) = %q, want desync", got)
	}
	if got := rtr.getYouTubeMediaRouteForOS("windows", false); got != "desync" {
		t.Fatalf("initial getYouTubeMediaRouteForOS(windows, false) = %q, want desync", got)
	}
	rtr.recordDesyncTargetFailure("www.youtube.com", false)
	if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, "www.youtube.com:443", "www.youtube.com", "com.google.android.youtube", ""); lane != laneOverseas {
		t.Fatalf("expected Android YouTube cooldown fallback to laneOverseas, got %v", lane)
	}
	if got := rtr.getYouTubeMediaRouteForOS("android", false); got != "overseas_fast" {
		t.Fatalf("getYouTubeMediaRouteForOS(android, false) after cooldown = %q, want overseas_fast", got)
	}
	rtr.clearVideoDesyncCooldown("www.youtube.com")

	if err := config.Update(func(c *config.AppConfig) { c.OverseasEnabled = false }); err != nil {
		t.Fatalf("config.Update OverseasEnabled=false: %v", err)
	}
	if got := rtr.getYouTubeMediaRouteForOS("windows", false); got != "desync" {
		t.Fatalf("getYouTubeMediaRouteForOS(windows, false) with OverseasEnabled=false = %q, want desync", got)
	}
	if err := config.Update(func(c *config.AppConfig) { c.OverseasEnabled = true }); err != nil {
		t.Fatalf("config.Update OverseasEnabled=true: %v", err)
	}

	// Fast >= 10 Mbps node flips hasFastMediaNodesForOS("windows" & "android") to true and supports adaptive overseas_fast fallback.
	fastNode := slowNode
	fastNode.ID = "de_fast_verified"
	fastNode.SpeedMbps = 25.0
	pm.SetNodes([]harvester.ProxyNode{fastNode})
	pm.SelectBestNode("AUTO")
	if !rtr.hasFastMediaNodesForOS("android") {
		t.Fatal("expected hasFastMediaNodesForOS(android) == true with 25 Mbps node")
	}
	if !rtr.hasFastMediaNodesForOS("windows") {
		t.Fatal("expected hasFastMediaNodesForOS(windows) == true with 25 Mbps node")
	}
	if got := rtr.getYouTubeMediaRouteForOS("windows", false); got != "desync" {
		t.Fatalf("windows GetYouTubeMediaRoute before throttle/fail = %q, want desync", got)
	}
	rtr.activateYouTubeMediaOverseas()
	if got := rtr.getYouTubeMediaRouteForOS("windows", false); got != "overseas_fast" {
		t.Fatalf("windows GetYouTubeMediaRoute after adaptive fallback = %q, want overseas_fast", got)
	}

	// Disabled YouTubeDesync returns "direct" regardless of OS.
	if err := config.Update(func(c *config.AppConfig) { c.YouTubeDesync = false }); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	if got := rtr.getYouTubeMediaRouteForOS("android", false); got != "direct" {
		t.Fatalf("YouTubeDesync=false getYouTubeMediaRouteForOS(android) = %q, want direct", got)
	}
}

func TestHandleTunTargetForApp_LaneOverseasYouTubeDialsHostnameInsteadOfLiteralIP(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.YouTubeDesync = true
		c.OverseasEnabled = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, recordedTargets, recMu, stopSocks := startRecordingLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSocks()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "de_fast_yt",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "DE",
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      20,
			SpeedMbps:   25.0,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.activateYouTubeMediaOverseas()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. googlevideo.com shard with localized IPv4 dials overseas hostname instead of IP.
	c1, err := rtr.HandleTunTargetForApp(ctx, "74.125.4.227:443", "rr3---sn-ajaig5-5g.googlevideo.com", "com.google.android.youtube")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp googlevideo failed: %v", err)
	}
	assertEchoRoundtrip(t, c1, "googlevideo-hostname-dial")
	_ = c1.Close()

	// 2. accounts.youtube.com (IsYouTubeDomain -> laneOverseas) dials hostname instead of literal IP.
	c2, err := rtr.HandleTunTargetForApp(ctx, "173.194.151.65:443", "accounts.youtube.com", "com.google.android.youtube")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp accounts.youtube.com failed: %v", err)
	}
	assertEchoRoundtrip(t, c2, "accounts-yt-hostname-dial")
	_ = c2.Close()

	// 3. www.youtube.com routed via laneOverseas (YouTubeDesync=false + KB overseas policy) dials hostname instead of IP.
	if err := config.Update(func(c *config.AppConfig) { c.YouTubeDesync = false }); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	kb.RecordSuccess("www.youtube.com", "overseas", "socks5", "DE")
	c3, err := rtr.HandleTunTargetForApp(ctx, "142.250.74.14:443", "www.youtube.com", "com.google.android.youtube")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp www.youtube.com failed: %v", err)
	}
	assertEchoRoundtrip(t, c3, "www-yt-hostname-dial")
	_ = c3.Close()

	// 4. Non-YouTube domain keeps its literal IP destination.
	c4, err := rtr.HandleTunTargetForApp(ctx, "104.18.32.47:443", "chatgpt.com", "com.openai.chatgpt")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp chatgpt.com failed: %v", err)
	}
	assertEchoRoundtrip(t, c4, "chatgpt-literal-ip")
	_ = c4.Close()

	recMu.Lock()
	gotTargets := append([]string(nil), (*recordedTargets)...)
	recMu.Unlock()

	wantTargets := []string{
		"rr3---sn-ajaig5-5g.googlevideo.com:443",
		"accounts.youtube.com:443",
		"www.youtube.com:443",
		"104.18.32.47:443",
	}
	if len(gotTargets) != len(wantTargets) {
		t.Fatalf("recorded SOCKS5 targets = %v, want %v", gotTargets, wantTargets)
	}
	for i, want := range wantTargets {
		if gotTargets[i] != want {
			t.Fatalf("SOCKS5 target[%d] = %q, want %q", i, gotTargets[i], want)
		}
	}
}

func TestShouldBypassMobileQUIC443_AndUDPRelayDuckType(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.DirectApps = []string{"qbittorrent.exe"}
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	cfg := config.Get()

	cases := []struct {
		name        string
		goos        string
		port        string
		domain      string
		cfg         config.AppConfig
		hasUDPRelay bool
		want        bool
	}{
		{name: "windows_never_mobile_bypass", goos: "windows", port: "443", domain: "example.com", cfg: cfg, hasUDPRelay: false, want: false},
		{name: "non_443_port_allowed", goos: "android", port: "50000", domain: "discord.com", cfg: cfg, hasUDPRelay: false, want: false},
		{name: "master_disabled", goos: "android", port: "443", domain: "example.com", cfg: func() config.AppConfig { c := cfg; c.MasterEnabled = false; return c }(), hasUDPRelay: false, want: false},
		{name: "overseas_disabled", goos: "android", port: "443", domain: "example.com", cfg: func() config.AppConfig { c := cfg; c.OverseasEnabled = false; return c }(), hasUDPRelay: false, want: false},
		{name: "udp_relay_available_allows_quic", goos: "android", port: "443", domain: "example.com", cfg: cfg, hasUDPRelay: true, want: false},
		{name: "udp_relay_available_empty_domain_allowed", goos: "android", port: "443", domain: "", cfg: cfg, hasUDPRelay: true, want: false},
		{name: "no_udp_relay_empty_domain_bypasses", goos: "android", port: "443", domain: "", cfg: cfg, hasUDPRelay: false, want: true},
		{name: "no_udp_relay_foreign_bypasses", goos: "android", port: "443", domain: "example.com", cfg: cfg, hasUDPRelay: false, want: true},
		{name: "no_udp_relay_discord_quic443_bypasses", goos: "android", port: "443", domain: "discord.com", cfg: cfg, hasUDPRelay: false, want: true},
		{name: "exclusion_ru_domain", goos: "android", port: "443", domain: "ya.ru", cfg: cfg, hasUDPRelay: false, want: false},
		{name: "exclusion_ru_vk", goos: "android", port: "443", domain: "vk.com", cfg: cfg, hasUDPRelay: false, want: false},
		{name: "exclusion_lan_ip", goos: "android", port: "443", domain: "192.168.1.10", cfg: cfg, hasUDPRelay: false, want: false},
		{name: "exclusion_localhost", goos: "android", port: "443", domain: "localhost", cfg: cfg, hasUDPRelay: false, want: false},
		{name: "exclusion_connectivity_check", goos: "android", port: "443", domain: "connectivitycheck.gstatic.com", cfg: cfg, hasUDPRelay: false, want: false},
		{name: "exclusion_direct_game", goos: "android", port: "443", domain: "gpassport.pnsofficial.com", cfg: cfg, hasUDPRelay: false, want: false},
		{name: "exclusion_zenno_control_plane", goos: "android", port: "443", domain: "zennolab.com", cfg: cfg, hasUDPRelay: false, want: false},
		{name: "exclusion_zenno_service", goos: "android", port: "443", domain: "auth.zp.zenno.services", cfg: cfg, hasUDPRelay: false, want: false},
	}

	for _, tc := range cases {
		if got := shouldBypassMobileQUIC443(tc.goos, tc.port, tc.domain, tc.cfg, tc.hasUDPRelay); got != tc.want {
			t.Fatalf("%s: shouldBypassMobileQUIC443(%q, %q, %q, relay=%v) = %v, want %v",
				tc.name, tc.goos, tc.port, tc.domain, tc.hasUDPRelay, got, tc.want)
		}
	}

	// Verify duck-type interface contract for eligibleUDPOverseasChecker.
	if hasEligibleUDPOverseasChecker(nil) {
		t.Fatal("expected nil checker to return false")
	}
	if hasEligibleUDPOverseasChecker(stubUDPOverseasChecker{eligible: false}) {
		t.Fatal("expected false checker to return false")
	}
	if !hasEligibleUDPOverseasChecker(stubUDPOverseasChecker{eligible: true}) {
		t.Fatal("expected true checker to return true")
	}

	rtr := NewRouter(manager.NewManager(DialPhysicalOrDirect), nil, nil, dir)
	if rtr.hasWorkingOverseasUDPRelay() {
		t.Fatal("expected fresh router without UDP nodes or MASQUE to have hasWorkingOverseasUDPRelay() == false")
	}
	if rtr.TunShouldBypassUDPForApp("192.168.1.5:443", "", "com.example.app") {
		t.Fatal("expected LAN IP with empty domain never to trigger UDP bypass")
	}
	if rtr.TunShouldBypassUDPForApp("1.1.1.1:443", "example.com", "qbittorrent.exe") {
		t.Fatal("expected DirectApps exclusion never to trigger UDP bypass")
	}
	if rtr.TunShouldBypassUDPForApp("1.1.1.1:443", "example.com", "ewwonet_core") {
		t.Fatal("expected self-process never to trigger UDP bypass")
	}
}

func TestShouldFallbackAutoHealTarget_AndAndroidTryHealSkipsStandbyLoop(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.DirectApps = []string{"qbittorrent.exe"}
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	// 1. shouldFallbackAutoHealTarget cases (cached public IPv4 on Android vs Windows, plus strict exclusions).
	autoHealCases := []struct {
		name         string
		goos         string
		targetLabel  string
		appName      string
		isDirectFail bool
		want         bool
	}{
		{name: "android_cached_public_ip_established", goos: "android", targetLabel: "93.184.216.34", appName: "com.reddit.frontpage", isDirectFail: false, want: true},
		{name: "android_cached_public_ip_direct_fail", goos: "android", targetLabel: "93.184.216.34", appName: "com.reddit.frontpage", isDirectFail: true, want: true},
		{name: "windows_unknown_public_ip_is_foreign", goos: "windows", targetLabel: "93.184.216.34", appName: "chrome.exe", isDirectFail: false, want: true},
		{name: "windows_raw_russian_ip_direct", goos: "windows", targetLabel: "77.88.8.8", appName: "chrome.exe", isDirectFail: true, want: false},
		{name: "windows_unknown_public_ip_direct_fail", goos: "windows", targetLabel: "93.184.216.34", appName: "chrome.exe", isDirectFail: true, want: true},
		{name: "windows_foreign_domain", goos: "windows", targetLabel: "example.com", appName: "chrome.exe", isDirectFail: false, want: true},
		{name: "android_foreign_domain", goos: "android", targetLabel: "example.com", appName: "com.example.app", isDirectFail: false, want: true},
		{name: "google_ip_allowed", goos: "windows", targetLabel: "142.250.74.99", appName: "chrome.exe", isDirectFail: false, want: true},
		{name: "antigravity_app_empty_label", goos: "windows", targetLabel: "", appName: "language_server.exe", isDirectFail: false, want: true},
		{name: "exclude_lan_private_ip", goos: "android", targetLabel: "192.168.1.25", appName: "com.example.app", isDirectFail: true, want: false},
		{name: "exclude_loopback_ip", goos: "android", targetLabel: "127.0.0.1", appName: "com.example.app", isDirectFail: true, want: false},
		{name: "exclude_cgnat_ip", goos: "android", targetLabel: "100.64.1.10", appName: "com.example.app", isDirectFail: true, want: false},
		{name: "exclude_russian_domain", goos: "android", targetLabel: "ya.ru", appName: "com.example.app", isDirectFail: true, want: false},
		{name: "exclude_connectivity_check", goos: "android", targetLabel: "connectivitycheck.gstatic.com", appName: "com.example.app", isDirectFail: true, want: false},
		{name: "exclude_direct_game", goos: "android", targetLabel: "gpassport.pnsofficial.com", appName: "com.example.app", isDirectFail: true, want: false},
		{name: "exclude_zenno_domain", goos: "android", targetLabel: "zennolab.com", appName: "com.example.app", isDirectFail: true, want: false},
		{name: "exclude_direct_app", goos: "android", targetLabel: "93.184.216.34", appName: "qbittorrent.exe", isDirectFail: true, want: false},
		{name: "exclude_self_process", goos: "android", targetLabel: "93.184.216.34", appName: "ewwonet_core", isDirectFail: true, want: false},
	}
	for _, tc := range autoHealCases {
		if got := shouldFallbackAutoHealTarget(tc.goos, tc.targetLabel, tc.appName, tc.isDirectFail); got != tc.want {
			t.Fatalf("%s: shouldFallbackAutoHealTarget(%q, %q, %q, fail=%v) = %v, want %v",
				tc.name, tc.goos, tc.targetLabel, tc.appName, tc.isDirectFail, got, tc.want)
		}
	}

	// 2. tryHealConnectionForOS on Android skips multi-second standby desync retries and heals via overseas directly.
	if !shouldSkipUserSpaceDesyncHeal("android", false, true) {
		t.Fatal("expected shouldSkipUserSpaceDesyncHeal(android, false, true) == true")
	}
	if shouldSkipUserSpaceDesyncHeal("android", true, true) {
		t.Fatal("expected shouldSkipUserSpaceDesyncHeal(android, true, true) == false")
	}
	if shouldSkipUserSpaceDesyncHeal("android", false, false) {
		t.Fatal("expected shouldSkipUserSpaceDesyncHeal(android, false, false) == false")
	}
	if shouldSkipUserSpaceDesyncHeal("windows", false, true) {
		t.Fatal("expected shouldSkipUserSpaceDesyncHeal(windows, false, true) == false")
	}

	seedTestStrategies(t, dir, []desync.Strategy{
		{ID: 101, Name: "DPI-Fail-Rec5", Type: 6, SplitPos: 0, TLSRecPos: 5, Score: 90, LastMeasuredMs: 10},
		{ID: 102, Name: "DPI-Fail-Rec12", Type: 6, SplitPos: 0, TLSRecPos: 12, Score: 80, LastMeasuredMs: 20},
		{ID: 103, Name: "DPI-Win-Rec20", Type: 6, SplitPos: 0, TLSRecPos: 20, Score: 70, LastMeasuredMs: 30},
	})

	var directHealAttempts atomic.Int32
	dpiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dpi server: %v", err)
	}
	defer dpiLn.Close()
	go func() {
		for {
			c, aErr := dpiLn.Accept()
			if aErr != nil {
				return
			}
			directHealAttempts.Add(1)
			_ = c.Close()
		}
	}()

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, recordedTargets, recMu, stopSocks := startRecordingLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSocks()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "de_mobile_heal",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "DE",
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      15,
			SpeedMbps:   12.0,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	dummyLocal, dummyRemote := net.Pipe()
	defer dummyLocal.Close()
	defer dummyRemote.Close()

	dc := newDesyncFirstWriteConn(dummyLocal, rtr.getStrategy(config.Get()), rtr, dpiLn.Addr().String(), "blocked-mobile.example.org", true, false, true)
	defer dc.Close()

	clientHello := desync.GenerateFakeClientHello("blocked-mobile.example.org")
	healedConn, initialResp, usedOverseas, healErr := dc.tryHealConnectionForOS("android", clientHello, errors.New("rst"))
	if healErr != nil {
		t.Fatalf("tryHealConnectionForOS(android) failed: %v", healErr)
	}
	defer healedConn.Close()
	if !usedOverseas {
		t.Fatal("expected usedOverseas == true on android heal")
	}
	if string(initialResp) != string(clientHello) {
		t.Fatalf("expected echoed ClientHello in initialResp, got %d bytes", len(initialResp))
	}
	if directHealAttempts.Load() != 0 {
		t.Fatalf("expected 0 direct userspace desync attempts on android, got %d", directHealAttempts.Load())
	}
	recMu.Lock()
	targetCount := len(*recordedTargets)
	recMu.Unlock()
	if targetCount != 1 {
		t.Fatalf("expected 1 overseas fallback dial, got %d", targetCount)
	}
}

func TestAndroidByeDPIYouTubeDesyncTriesStandbyThenFailsOverToOverseas(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.YouTubeDesync = true
		c.OverseasEnabled = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	seedTestStrategies(t, dir, []desync.Strategy{
		{ID: 4201, Name: "Sock-TTL2-Dis+R-201-S2-d1ms", Type: 6, Engine: "socket", FakeTTL: 2, Disorder: true, TLSRecPos: -201, SplitPos: 2, SplitDelayMs: 1, Score: 65, LastMeasuredMs: 10},
		{ID: 4202, Name: "Sock-TTL3-Dis+R-104-S1-d1ms", Type: 6, Engine: "socket", FakeTTL: 3, Disorder: true, TLSRecPos: -104, SplitPos: 1, SplitDelayMs: 1, Score: 64, LastMeasuredMs: 20},
		{ID: 4203, Name: "TLSRec-SNI1B+Split-2-d1ms", Type: 6, TLSRecPos: -201, SplitPos: 2, SplitDelayMs: 1, Score: 68, LastMeasuredMs: 30},
	})

	var directAttempts atomic.Int32
	dpiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dpi server: %v", err)
	}
	defer dpiLn.Close()
	go func() {
		for {
			c, aErr := dpiLn.Accept()
			if aErr != nil {
				return
			}
			directAttempts.Add(1)
			_ = c.Close()
		}
	}()

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, recordedTargets, recMu, stopSocks := startRecordingLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSocks()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID: "de_yt_backup", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort,
			CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 15, SpeedMbps: 20.0,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetManageKernelDPI(false)

	dummyLocal, dummyRemote := net.Pipe()
	defer dummyLocal.Close()
	defer dummyRemote.Close()

	dc := newDesyncFirstWriteConn(dummyLocal, rtr.getStrategy(config.Get()), rtr, dpiLn.Addr().String(), "www.youtube.com", true, true, true)
	defer dc.Close()

	hello := desync.GenerateFakeClientHello("www.youtube.com")
	healedConn, initialResp, usedOverseas, healErr := dc.tryHealConnectionForOS("android", hello, errors.New("rst"))
	if healErr != nil {
		t.Fatalf("tryHealConnectionForOS(android, youtube.com) failed: %v", healErr)
	}
	defer healedConn.Close()

	if directAttempts.Load() == 0 {
		t.Fatalf("expected Android YouTube desync to try standby socket desync attempts first before overseas failover, got 0")
	}
	if !usedOverseas || string(initialResp) != string(hello) {
		t.Fatalf("expected overseas failover after standby failures: usedOverseas=%v respLen=%d", usedOverseas, len(initialResp))
	}
	if !rtr.isDesyncTargetInCooldown("www.youtube.com", false) {
		t.Fatal("expected www.youtube.com cooldown after Android desync heal fallback")
	}
	if got := rtr.getYouTubeMediaRouteForOS("android", false); got != "overseas_fast" {
		t.Fatalf("expected getYouTubeMediaRouteForOS(android, false) = overseas_fast during cooldown, got %q", got)
	}
	recMu.Lock()
	targetCount := len(*recordedTargets)
	recMu.Unlock()
	if targetCount != 1 {
		t.Fatalf("expected 1 overseas fallback dial, got %d", targetCount)
	}
}

func TestAndroidGoogleOAuthAndPlayFallbackHostForOS(t *testing.T) {
	cases := []struct {
		goos string
		host string
		want bool
	}{
		// Desktop Windows must never bypass strict Antigravity/AI gate.
		{goos: "windows", host: "accounts.google.com", want: false},
		{goos: "windows", host: "play.googleapis.com", want: false},
		{goos: "windows", host: "www.google.com", want: false},
		{goos: "windows", host: "clientservices.googleapis.com", want: false},
		{goos: "windows", host: "optimizationguide-pa.googleapis.com", want: false},
		// Android general Google apps, OAuth sign-in, Play Store, Chrome/GMS companions, and public IPs
		// can fall back to verified overseas nodes (strict Blacklist still enforced) when AI pool has 0 matches.
		{goos: "android", host: "accounts.google.com", want: true},
		{goos: "android", host: "oauth2.googleapis.com", want: true},
		{goos: "android", host: "play.google.com", want: true},
		{goos: "android", host: "play.googleapis.com", want: true},
		{goos: "android", host: "play-fe.googleapis.com", want: true},
		{goos: "android", host: "www.google.com", want: true},
		{goos: "android", host: "fonts.googleapis.com", want: true},
		{goos: "android", host: "optimizationguide-pa.googleapis.com", want: true},
		{goos: "android", host: "clientservices.googleapis.com", want: true},
		{goos: "android", host: "www.googleapis.com", want: true},
		{goos: "android", host: "googleusercontent.com", want: true},
		{goos: "android", host: "lh3.googleusercontent.com", want: true},
		{goos: "android", host: "www.gstatic.com", want: true},
		{goos: "android", host: "storage.googleapis.com", want: true},
		{goos: "android", host: "edgedl.me.gvt1.com", want: true},
		{goos: "android", host: "oauthaccountmanager.googleapis.com", want: true},
		{goos: "android", host: "apis.google.com", want: true},
		{goos: "android", host: "geller-pa.googleapis.com", want: true},
		{goos: "android", host: "proactivebackend-pa.googleapis.com", want: true},
		{goos: "android", host: "chromegemini-pa.googleapis.com", want: true},
		{goos: "android", host: "173.194.79.84", want: true},
		{goos: "android", host: "", want: true},
		// Strict CloudCode / Antigravity IDE / Gemini AI endpoints remain fail-closed even on Android.
		{goos: "android", host: "daily-cloudcode-pa.googleapis.com", want: false},
		{goos: "android", host: "cloudcode-pa.googleapis.com", want: false},
		{goos: "android", host: "aicode.googleapis.com", want: false},
		{goos: "android", host: "generativelanguage.googleapis.com", want: false},
		{goos: "android", host: "aiplatform.googleapis.com", want: false},
		{goos: "android", host: "aisandbox-pa.googleapis.com", want: false},
		{goos: "android", host: "antigravity.google", want: false},
		{goos: "android", host: "antigravity.googleapis.com", want: false},
		{goos: "android", host: "gemini.google.com", want: false},
		{goos: "android", host: "aistudio.google.com", want: false},
		{goos: "android", host: "flow.google.com", want: false},
		{goos: "android", host: "labs.google", want: false},
		{goos: "android", host: "notebooklm.google.com", want: false},
		{goos: "android", host: "antigravity-auto-updater-974169037036.us-central1.run.app", want: false},
	}
	for _, tc := range cases {
		if got := isAndroidPlayFallbackHostForOS(tc.goos, tc.host); got != tc.want {
			t.Fatalf("isAndroidPlayFallbackHostForOS(%q, %q) = %v, want %v", tc.goos, tc.host, got, tc.want)
		}
	}

	// End-to-end check: accounts.google.com with allowPlayFallback=true falls back to general overseas DE node
	// when no strict Antigravity-allowed nodes exist (e.g. only general SOCKS5 DE exists), while
	// allowPlayFallback=false (Windows/strict CloudCode) fails closed.
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	s5Port, recTargets, recMu, stopS5 := startRecordingLoopbackSOCKS5Backend(t, echoAddr)
	defer stopS5()

	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.SelectedCountry = "AUTO"
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	trueFlag := true
	falseFlag := false
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:           "general_de_socks5",
			Protocol:     "socks5",
			Host:         "127.0.0.1",
			Port:         s5Port,
			CountryCode:  "DE",
			IsAlive:      true,
			E2EVerified:  true,
			AIGeoBlocked: &trueFlag,
			GoogleClean:  &falseFlag,
			GeminiClean:  &falseFlag,
			PingMs:       20,
			SpeedMbps:    10.0,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if cStrict, _, errStrict := rtr.dialAntigravityWithOptionalPlayFallback(ctx, echoAddr, "accounts.google.com", false); errStrict == nil {
		_ = cStrict.Close()
		t.Fatal("expected strict non-fallback dial for accounts.google.com to fail closed with 0 AG-encrypted nodes")
	}

	cFB, usedFB, errFB := rtr.dialAntigravityWithOptionalPlayFallback(ctx, echoAddr, "accounts.google.com", true)
	if errFB != nil || cFB == nil || usedFB == nil || usedFB.ID != "general_de_socks5" {
		if cFB != nil {
			_ = cFB.Close()
		}
		t.Fatalf("expected Android OAuth fallback for accounts.google.com via general_de_socks5, got node=%+v err=%v", usedFB, errFB)
	}
	_ = cFB.Close()

	companionFallbackHosts := []string{
		"optimizationguide-pa.googleapis.com",
		"clientservices.googleapis.com",
		"www.googleapis.com",
		"www.gstatic.com",
		"lh3.googleusercontent.com",
		"storage.googleapis.com",
		"edgedl.me.gvt1.com",
		"oauthaccountmanager.googleapis.com",
		"apis.google.com",
		"geller-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"chromegemini-pa.googleapis.com",
	}
	for _, host := range companionFallbackHosts {
		cComp, usedComp, errComp := rtr.dialOverseasForTargetForOS(ctx, "android", echoAddr, host, "com.android.chrome")
		if errComp != nil || cComp == nil || usedComp == nil || usedComp.ID != "general_de_socks5" {
			if cComp != nil {
				_ = cComp.Close()
			}
			t.Fatalf("expected Android companion fallback for %s via general_de_socks5, got node=%+v err=%v", host, usedComp, errComp)
		}
		_ = cComp.Close()
	}

	for _, strictHost := range []string{"gemini.google.com", "aicode.googleapis.com", "daily-cloudcode-pa.googleapis.com"} {
		if cStrictAI, _, errStrictAI := rtr.dialOverseasForTargetForOS(ctx, "android", echoAddr, strictHost, "com.android.chrome"); errStrictAI == nil {
			_ = cStrictAI.Close()
			t.Fatalf("expected strict AI host %s to remain fail-closed when 0 AG-clean nodes exist", strictHost)
		}
	}

	recMu.Lock()
	gotCalls := len(*recTargets)
	recMu.Unlock()
	if gotCalls != 1+len(companionFallbackHosts) {
		t.Fatalf("expected %d overseas fallback dials, got %d", 1+len(companionFallbackHosts), gotCalls)
	}
}

func TestStaleAutoDetectedDirectKBAndTun19818Bypass(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.SmartAutoDetect = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	// Seed a stale auto-detected direct record with FailCount > 0 (e.g. play-fe.googleapis.com after TSPU block)
	// alongside a locked Russian domain that must always remain laneDirect regardless of FailCount.
	kb.SetDomainDecision("stale-play-fe.googleapis.com", "direct", "direct+doh", "", "direct_ok", nil)
	kb.RecordFailure("stale-play-fe.googleapis.com")
	kb.SetDomainDecision("locked-example.ru", "direct", "Direct-Wire", "", "", map[string]string{"locked": "true"})
	kb.RecordFailure("locked-example.ru")

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	cfg := config.Get()

	if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, "142.251.153.7:443", "stale-play-fe.googleapis.com", "", ""); lane == laneDirect {
		t.Fatalf("expected failing auto-detected direct host to break out of laneDirect, got %v", lane)
	}
	if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, "77.88.8.8:443", "locked-example.ru", "", ""); lane != laneDirect {
		t.Fatalf("expected Russian domain to remain laneDirect, got %v", lane)
	}

	if !isBenchmarkOrTunFakeIP("198.18.0.171") || isBenchmarkOrTunFakeIP("192.168.1.10") {
		t.Fatal("isBenchmarkOrTunFakeIP did not distinguish 198.18.0.171 from LAN 192.168.1.10")
	}
	if !rtr.TunShouldBypassUDPForApp("198.18.0.171:443", "", "") {
		t.Fatal("expected TunShouldBypassUDPForApp to bypass synthetic 198.18.0.171:443 without domain hint")
	}
	if rtr.TunShouldBypassUDPForApp("192.168.1.10:443", "", "") {
		t.Fatal("expected TunShouldBypassUDPForApp NOT to bypass real LAN 192.168.1.10:443")
	}

	// Verify YouTube/GoogleVideo/youtubei QUIC UDP:443 ALWAYS drops for TCP Desync even when UDP relay nodes exist!
	trueFlag := true
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_udp", Protocol: "vless", Host: "198.51.100.22", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, UDPSupported: &trueFlag, PingMs: 40, SpeedMbps: 20},
	})
	if err := config.Update(func(c *config.AppConfig) {
		c.YouTubeDesync = true
		c.OverseasEnabled = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	for _, tc := range []struct {
		dst    string
		domain string
		app    string
	}{
		{dst: "142.251.156.7:443", domain: "youtubei.googleapis.com", app: "com.google.android.youtube"},
		{dst: "173.194.151.67:443", domain: "rr3---sn-aj5go5-53.googlevideo.com", app: "com.google.android.youtube"},
		{dst: "142.250.74.14:443", domain: "manifest.googlevideo.com", app: ""},
		{dst: "142.250.74.14:443", domain: "www.youtube.com", app: "com.google.android.youtube"},
	} {
		if !rtr.TunShouldBypassUDPForApp(tc.dst, tc.domain, tc.app) {
			t.Fatalf("expected YouTube QUIC UDP:443 (%s / %s / %s) to be bypassed even with healthy UDP relay", tc.dst, tc.domain, tc.app)
		}
	}

	// Verify Antigravity Electron child remoting_network.exe routes via laneOverseas when running from Antigravity dir.
	if lane, _ := rtr.classifyTargetWithPathForOS("windows", true, cfg, "172.217.115.4:443", "", "remoting_network.exe", `C:\Users\user\AppData\Local\Programs\Antigravity\remoting_network.exe`); lane != laneOverseas {
		t.Fatalf("expected Antigravity remoting_network.exe child to classify into laneOverseas, got %v", lane)
	}

	// Verify stalled direct video shard detection (handshake-only >=2s <16KB or zero-byte EOF triggers failover, normal chunks do not).
	if !isStalledDirectDesyncTransfer(true, false, 1800, 3500, 3400*time.Millisecond) {
		t.Fatal("expected handshake-only 3.4s video shard stall to trigger desync failover")
	}
	if !isStalledDirectDesyncTransfer(false, false, 1200, 0, 1500*time.Millisecond) {
		t.Fatal("expected zero-response-byte transfer to trigger desync failure")
	}
	if isStalledDirectDesyncTransfer(true, false, 1800, 128*1024, 3400*time.Millisecond) {
		t.Fatal("did not expect 128KB video chunk transfer to be flagged as stalled")
	}
	if isStalledDirectDesyncTransfer(true, true, 1800, 3500, 3400*time.Millisecond) {
		t.Fatal("did not expect already overseas-healed transfer to double-penalize desync")
	}
}
