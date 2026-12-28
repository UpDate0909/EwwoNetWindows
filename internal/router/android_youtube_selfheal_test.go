package router

import (
	"context"
	"errors"
	"net"
	"testing"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
)

func TestAndroidYouTubeSelfHeal_SwitchesAllYouTubeHostsOnProbeOrFirstFailure(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.YouTubeDesync = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	cfg := config.Get()

	offlineDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("offline test dial blocked")
	}
	pm := manager.NewManager(offlineDial)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "pl_test",
			Protocol:    "vless",
			Host:        "198.51.100.10",
			Port:        443,
			CountryCode: "PL",
			IsAlive:     true,
			E2EVerified: true,
			SpeedMbps:   15.0,
			PingMs:      120,
		},
	})
	pm.SelectBestNode("AUTO")
	rtr := NewRouter(pm, nil, nil, dir)

	// 1. Windows (kernel active) MUST NOT be affected by Android self-heal probe.
	if switched := rtr.runAndroidYouTubeSelfHealProbe(context.Background(), "windows", true, func(context.Context) error {
		return errors.New("should not switch windows")
	}); switched {
		t.Fatal("windows must ignore runAndroidYouTubeSelfHealProbe")
	}
	if rtr.isAndroidYouTubeOverseasActive(cfg, false) {
		t.Fatal("androidYouTubeOverseasUntil must remain inactive after windows call")
	}

	// 2. Android direct desync probe succeeds -> keeps direct laneDesync.
	if switched := rtr.runAndroidYouTubeSelfHealProbe(context.Background(), "android", false, func(context.Context) error {
		return nil
	}); switched {
		t.Fatal("expected healthy direct desync probe to keep direct lane")
	}
	if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, "youtubei.googleapis.com:443", "youtubei.googleapis.com", "com.google.android.youtube.tv", ""); lane != laneDesync {
		t.Fatalf("expected laneDesync before failure, got %v", lane)
	}

	// 3. Android direct desync probe fails -> switches ALL YouTube hosts straight to laneOverseas for 30m.
	if switched := rtr.runAndroidYouTubeSelfHealProbe(context.Background(), "android", false, func(context.Context) error {
		return errors.New("dpi reset")
	}); !switched {
		t.Fatal("expected failed direct desync probe to activate Android YouTube overseas shield")
	}
	if !rtr.isAndroidYouTubeOverseasActive(cfg, false) {
		t.Fatal("expected isAndroidYouTubeOverseasActive == true")
	}
	for _, host := range []string{
		"www.youtube.com",
		"youtubei.googleapis.com",
		"rr1---sn-test.googlevideo.com",
		"i.ytimg.com",
		"yt3.ggpht.com",
	} {
		if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, host+":443", host, "com.google.android.youtube.tv", ""); lane != laneOverseas {
			t.Fatalf("expected %s to route directly to laneOverseas on Android after probe fail, got %v", host, lane)
		}
	}
	if got := rtr.getYouTubeMediaRouteForOS("android", false); got != "overseas_fast" {
		t.Fatalf("expected overseas_fast route after Android probe fail, got %q", got)
	}

	// Windows with kernelActive == true MUST stay on laneDesync even when Android shield was set.
	if lane, _ := rtr.classifyTargetWithPathForOS("windows", true, cfg, "www.youtube.com:443", "www.youtube.com", "chrome.exe", ""); lane != laneDesync {
		t.Fatalf("Windows kernelActive=true must remain on laneDesync, got %v", lane)
	}

	// 4. ClearAndroidYouTubeOverseas resets immediately (for manual rescan / network switch).
	rtr.ClearAndroidYouTubeOverseas()
	if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, "www.youtube.com:443", "www.youtube.com", "com.google.android.youtube.tv", ""); lane != laneDesync {
		t.Fatalf("expected laneDesync after ClearAndroidYouTubeOverseas, got %v", lane)
	}

	// 5. Runtime single failure on www.youtube.com protects youtubei.googleapis.com and googlevideo.com immediately.
	rtr.recordDesyncTargetFailure("www.youtube.com", false)
	if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, "youtubei.googleapis.com:443", "youtubei.googleapis.com", "com.google.android.youtube.tv", ""); lane != laneOverseas {
		t.Fatalf("expected single non-kernel YouTube failure to shield youtubei.googleapis.com, got %v", lane)
	}
	if lane, _ := rtr.classifyTargetWithPathForOS("android", false, cfg, "rr2---sn-test.googlevideo.com:443", "rr2---sn-test.googlevideo.com", "com.google.android.youtube.tv", ""); lane != laneOverseas {
		t.Fatalf("expected single non-kernel YouTube failure to shield googlevideo.com, got %v", lane)
	}
}
