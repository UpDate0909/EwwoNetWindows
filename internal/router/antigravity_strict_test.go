package router

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
)

func TestStrictAntigravityRouterFailClosedAndSanitizePreloadedSeed(t *testing.T) {
	trueFlag := true
	falseFlag := false

	// 1. sanitizePreloadedVerifiedPool must strip stale ai_verified:true when BOTH GoogleClean & GeminiClean are false.
	raw := []harvester.ProxyNode{
		{
			ID: "seed_dirty_nl", Protocol: "vless", Host: "141.193.213.21", Port: 8443, CountryCode: "NL",
			IsAlive: true, E2EVerified: true, AIVerified: true,
			GoogleClean: &falseFlag, GeminiClean: &falseFlag,
		},
		{
			ID: "seed_clean_de", Protocol: "vless", Host: "198.51.100.77", Port: 443, CountryCode: "DE",
			IsAlive: true, E2EVerified: true, AIVerified: true,
			GoogleClean: &trueFlag, GeminiClean: &trueFlag,
		},
	}
	sanitized := sanitizePreloadedVerifiedPool(raw)
	if len(sanitized) != 2 {
		t.Fatalf("expected 2 kept E2E entries, got %d", len(sanitized))
	}
	if sanitized[0].AIVerified {
		t.Fatal("expected dirty google_clean=false & gemini_clean=false seed node to lose stale AIVerified=true")
	}
	if !sanitized[1].AIVerified {
		t.Fatal("expected clean DE seed node to keep AIVerified=true")
	}

	// 2. When active node stalls and zero verified encrypted Antigravity nodes exist,
	// dialOverseasAndReplayForApp + dialHedgedAlt for daily-cloudcode-pa MUST fail closed
	// without falling back onto unverified or public SOCKS5 nodes.
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	stallPort, stopStall := startStalledSOCKS5Backend(t, 2500*time.Millisecond)
	defer stopStall()
	unverifiedPort, unverifiedHits, stopUnverified := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopUnverified()

	var publicSocksHits atomic.Int32
	dialer := func(c context.Context, network, addr string) (net.Conn, error) {
		if addr == "203.0.113.88:1080" {
			publicSocksHits.Add(1)
			return nil, context.DeadlineExceeded
		}
		return DialPhysicalOrDirect(c, network, addr)
	}

	pm := manager.NewManager(dialer)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "stalled_unverified_de", Protocol: "socks5", Host: "127.0.0.1", Port: stallPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: false, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 5},
		{ID: "unverified_us", Protocol: "socks5", Host: "127.0.0.1", Port: unverifiedPort, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: false, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 15},
		{ID: "public_socks_fr", Protocol: "socks5", Host: "203.0.113.88", Port: 1080, CountryCode: "FR", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 18},
	})
	pm.SelectBestNode("AUTO")

	_ = config.Update(func(c *config.AppConfig) { c.MasterEnabled = true })
	rtr := NewRouter(pm, nil, nil, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	c, used, buf, err := dialOverseasAndReplayForApp(
		ctx, rtr, echoAddr, "daily-cloudcode-pa.googleapis.com", "language_server.exe",
		[]byte("GET / HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com\r\n\r\n"), nil,
	)
	if err == nil || c != nil {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("expected fail-closed dial when AIVerified=0, got used=%+v buf=%q", used, string(buf))
	}
	if unverifiedHits.Load() != 0 || publicSocksHits.Load() != 0 {
		t.Fatalf("strict Antigravity hedged fallback leaked! unverified=%d publicSocks=%d",
			unverifiedHits.Load(), publicSocksHits.Load())
	}
}

func TestAndroidPlayStoreFallbackUsesGeneralOverseasWhenAntigravityEmpty(t *testing.T) {
	trueFlag := true
	falseFlag := false

	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	overseasPort, overseasHits, stopOverseas := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopOverseas()

	pm := manager.NewManager(DialPhysicalOrDirect)
	// Verified DE public SOCKS5 node is NOT allowed for strict Antigravity,
	// so DialOverseasForAntigravity fails closed, while DialOverseas must succeed.
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID: "public_de_socks", Protocol: "socks5", Host: "127.0.0.1", Port: overseasPort,
			CountryCode: "DE", IsAlive: true, E2EVerified: true,
			GoogleClean: &falseFlag, GeminiClean: &falseFlag, CFClean: &trueFlag, PingMs: 25,
		},
	})
	pm.SelectBestNode("AUTO")

	_ = config.Update(func(c *config.AppConfig) { c.MasterEnabled = true })
	rtr := NewRouter(pm, nil, nil, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// When allowPlayFallback=false (Windows desktop / strict Antigravity), must still fail closed.
	cStrict, usedStrict, errStrict := rtr.dialAntigravityWithOptionalPlayFallback(ctx, echoAddr, "play.googleapis.com", false)
	if errStrict == nil || cStrict != nil || usedStrict != nil {
		if cStrict != nil {
			_ = cStrict.Close()
		}
		t.Fatalf("expected strict mode without Play fallback to fail closed, got node=%+v err=%v", usedStrict, errStrict)
	}
	if overseasHits.Load() != 0 {
		t.Fatalf("expected 0 general overseas hits before Play fallback, got %d", overseasHits.Load())
	}

	// When allowPlayFallback=true (Android Play hosts), must fall back directly to general verified DialOverseas.
	cFB, usedFB, errFB := rtr.dialAntigravityWithOptionalPlayFallback(ctx, echoAddr, "play.googleapis.com", true)
	if errFB != nil || cFB == nil || usedFB == nil || usedFB.ID != "public_de_socks" {
		if cFB != nil {
			_ = cFB.Close()
		}
		t.Fatalf("expected Play fallback via public_de_socks, got node=%+v err=%v", usedFB, errFB)
	}
	_ = cFB.Close()
	if overseasHits.Load() == 0 {
		t.Fatal("expected Play fallback to reach verified general overseas node")
	}
}

func TestAndroidPlayStoreUDPFallbackUsesGeneralOverseasWhenAntigravityEmpty(t *testing.T) {
	trueFlag := true
	falseFlag := false

	dir := setupIsolatedRouterConfig(t)
	udpEchoAddr, udpEchoHits, stopEcho := startLoopbackUDPEchoServer(t)
	defer stopEcho()

	udpPort, relayHits, stopRelay := startLoopbackSOCKS5UDPBackend(t, udpEchoAddr)
	defer stopRelay()

	pm := manager.NewManager(DialPhysicalOrDirect)
	// Verified DE node flagged as AI-geo-blocked (valid under Zero-Whitelist for general overseas/Play,
	// but excluded when agOnly=true via Antigravity or isAntigravityDomain("play.googleapis.com")).
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID: "public_de_socks_udp", Protocol: "socks5", Host: "127.0.0.1", Port: udpPort,
			CountryCode: "DE", IsAlive: true, E2EVerified: true, AIGeoBlocked: &trueFlag, UDPSupported: &trueFlag,
			GoogleClean: &falseFlag, GeminiClean: &falseFlag, CFClean: &trueFlag, PingMs: 25,
		},
	})
	pm.SelectBestNode("AUTO")

	_ = config.Update(func(c *config.AppConfig) { c.MasterEnabled = true })
	rtr := NewRouter(pm, nil, nil, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// When allowPlayFallback=false, Antigravity UDP must fail closed without touching AI-geo-blocked node.
	pcStrict, nodeStrict, errStrict := rtr.dialOverseasUDPWithOptionalPlayFallback(ctx, udpEchoAddr, "play.googleapis.com", "", true, false)
	if errStrict == nil || pcStrict != nil || nodeStrict != nil {
		if pcStrict != nil {
			_ = pcStrict.Close()
		}
		t.Fatalf("expected strict UDP without Play fallback to fail closed, got node=%+v err=%v", nodeStrict, errStrict)
	}
	if relayHits.Load() != 0 {
		t.Fatalf("expected 0 general UDP hits before Play fallback, got %d", relayHits.Load())
	}

	// Verify old selector-with-domainHint call would still fail due to isAntigravityDomain(domainHint),
	// proving why bypassing via DialOverseasUDP is required when allowPlayFallback=true.
	if pcLoop, _, errLoop := rtr.pm.DialOverseasUDPForTarget(ctx, udpEchoAddr, "play.googleapis.com", false); errLoop == nil {
		_ = pcLoop.Close()
		t.Fatal("expected DialOverseasUDPForTarget with play.googleapis.com domainHint to enforce agOnly=true")
	}

	// When allowPlayFallback=true, UDP for play.googleapis.com must bypass isAntigravityDomain via DialOverseasUDP.
	pcFB, nodeFB, errFB := rtr.dialOverseasUDPWithOptionalPlayFallback(ctx, udpEchoAddr, "play.googleapis.com", "", true, true)
	if errFB != nil || pcFB == nil || nodeFB == nil || nodeFB.ID != "public_de_socks_udp" {
		if pcFB != nil {
			_ = pcFB.Close()
		}
		t.Fatalf("expected Android Play UDP fallback via public_de_socks_udp, got node=%+v err=%v", nodeFB, errFB)
	}
	defer pcFB.Close()

	dstUDP, _ := net.ResolveUDPAddr("udp4", udpEchoAddr)
	if _, wErr := pcFB.WriteTo([]byte("ping-play-udp"), dstUDP); wErr != nil {
		t.Fatalf("UDP fallback WriteTo failed: %v", wErr)
	}
	buf := make([]byte, 64)
	_ = pcFB.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	n, _, rErr := pcFB.ReadFrom(buf)
	if rErr != nil || string(buf[:n]) != "ping-play-udp" {
		t.Fatalf("expected UDP echo response via fallback relay, got %q err=%v", string(buf[:n]), rErr)
	}
	if relayHits.Load() == 0 || udpEchoHits.Load() == 0 {
		t.Fatalf("expected relayHits>0 and udpEchoHits>0, got relay=%d echo=%d", relayHits.Load(), udpEchoHits.Load())
	}
}
