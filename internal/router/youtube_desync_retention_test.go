package router

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
)

func TestShouldPreferOverseasOverDesync_YouTubeKeepsDesyncUnlessInCooldown(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.YouTubeDesync = true
		c.DiscordDesync = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	cfg := config.Get()

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, socksHits, stopSOCKS := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSOCKS()

	loopbackDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host != "127.0.0.1" && host != "::1" && host != "localhost" {
			return nil, errors.New("offline test dial blocked")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	pm := manager.NewManager(loopbackDial)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "socks5_de_tier0",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "DE",
			IsAlive:     true,
			E2EVerified: true,
			SpeedMbps:   40.0,
			UploadMbps:  30.0,
			PingMs:      30,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	rtr.ChannelSelector().SetNowFuncForTest(func() time.Time { return now })

	// Reproduce the exact v2.10.265 live starvation state: ToolDesync previously failed and
	// recovered with stale high ping/low speed so ToolTier0Proxy outscores it, while cooldown
	// has expired (InCooldown == false).
	rtr.ChannelSelector().RecordFailure(ChannelYouTube, ToolDesync, errors.New("old transient reset"))
	now = now.Add(20 * time.Second)
	rtr.ChannelSelector().RecordSuccess(ChannelYouTube, ToolDesync, 2000, 0.026, 0.012)
	rtr.ChannelSelector().RecordSuccess(ChannelYouTube, ToolTier0Proxy, 83, 1.7, 0.02)

	if rtr.ChannelSelector().IsToolInCooldown(ChannelYouTube, ToolDesync) {
		t.Fatal("expected ToolDesync NOT to be in cooldown after 20s + success")
	}
	if ranked := rtr.ChannelSelector().RankedTools(ChannelYouTube, "www.youtube.com", "chrome.exe", rtr.toolAvailability()); len(ranked) == 0 || ranked[0] != ToolTier0Proxy {
		t.Fatalf("precondition failed: expected ToolTier0Proxy outranking ToolDesync, got %+v", ranked)
	}

	if rtr.shouldPreferOverseasOverDesync(cfg, ChannelYouTube, "www.youtube.com", "chrome.exe", true) {
		t.Fatal("YouTube with YouTubeDesync=true must NOT divert to overseas merely because ToolTier0Proxy scored faster")
	}
	if rtr.shouldPreferOverseasOverDesync(cfg, ChannelYouTube, "rr7---sn-test.googlevideo.com", "chrome.exe", true) {
		t.Fatal("GoogleVideo with YouTubeDesync=true must NOT divert to overseas when ToolDesync is not in cooldown")
	}

	// Non-YouTube channels keep autonomous score-based selection unchanged.
	rtr.ChannelSelector().RecordSuccess(ChannelDiscord, ToolDesync, 2000, 0.05, 0.05)
	rtr.ChannelSelector().RecordSuccess(ChannelDiscord, ToolTier0Proxy, 50, 40.0, 30.0)
	if !rtr.shouldPreferOverseasOverDesync(cfg, ChannelDiscord, "discord.com", "chrome.exe", false) {
		t.Fatal("expected ChannelDiscord to preserve score-based overseas preference")
	}

	// When YouTubeDesync=false, overseas preference remains active.
	cfgNoYT := cfg
	cfgNoYT.YouTubeDesync = false
	if !rtr.shouldPreferOverseasOverDesync(cfgNoYT, ChannelYouTube, "www.youtube.com", "chrome.exe", true) {
		t.Fatal("expected YouTubeDesync=false to allow overseas preference")
	}

	// Live HandleTunTargetForApp: when ToolDesync is NOT in cooldown, www.youtube.com dials
	// directly (0 SOCKS5 overseas hits) and completes echo transfer.
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	directConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "www.youtube.com", "chrome.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp direct YouTube failed: %v", err)
	}
	msg := []byte("yt-direct-ru-ok")
	if _, err := directConn.Write(msg); err != nil {
		_ = directConn.Close()
		t.Fatalf("write directConn: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(directConn, buf); err != nil {
		_ = directConn.Close()
		t.Fatalf("read directConn: %v", err)
	}
	_ = directConn.Close()
	if !bytes.Equal(buf, msg) {
		t.Fatalf("direct echo mismatch: got %q want %q", buf, msg)
	}
	if socksHits.Load() != 0 {
		t.Fatalf("expected 0 overseas SOCKS5 hits when ToolDesync is not in cooldown, got %d", socksHits.Load())
	}

	// Once ToolDesync DOES fail and enters cooldown, YouTube immediately fails over to overseas.
	rtr.ChannelSelector().RecordFailure(ChannelYouTube, ToolDesync, errors.New("real tspu reset"))
	if !rtr.shouldPreferOverseasOverDesync(cfg, ChannelYouTube, "www.youtube.com", "chrome.exe", true) {
		t.Fatal("expected YouTube to divert to overseas while ToolDesync is in active cooldown")
	}
	overConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "www.youtube.com", "chrome.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp overseas failover failed: %v", err)
	}
	_ = overConn.Close()
	if socksHits.Load() != 1 {
		t.Fatalf("expected 1 overseas SOCKS5 hit during ToolDesync cooldown, got %d", socksHits.Load())
	}

	// After cooldown expires, YouTube probes direct desync again instead of starving forever.
	now = now.Add(20 * time.Second)
	if rtr.shouldPreferOverseasOverDesync(cfg, ChannelYouTube, "www.youtube.com", "chrome.exe", true) {
		t.Fatal("expected YouTube to return to desync once ToolDesync cooldown expired")
	}
}
