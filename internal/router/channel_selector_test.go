package router

import (
	"errors"
	"testing"
	"time"
)

func TestResolveChannelClassAndStrictIsolation(t *testing.T) {
	if got := ResolveChannelClass("api.openai.com", ""); got != ChannelAIStrict {
		t.Fatalf("expected api.openai.com -> ai_strict, got %s", got)
	}
	if got := ResolveChannelClass("claude.ai", ""); got != ChannelAIStrict {
		t.Fatalf("expected claude.ai -> ai_strict, got %s", got)
	}
	if got := ResolveChannelClass("gemini.google.com", ""); got != ChannelAIStrict {
		t.Fatalf("expected gemini.google.com -> ai_strict, got %s", got)
	}
	if got := ResolveChannelClass("149.154.167.50", "Telegram.exe"); got != ChannelTelegram {
		t.Fatalf("expected Telegram DC -> telegram, got %s", got)
	}
	if got := ResolveChannelClass("rr2---sn-4g5e6nzz.googlevideo.com", ""); got != ChannelYouTube {
		t.Fatalf("expected googlevideo -> youtube, got %s", got)
	}
	if got := ResolveChannelClass("gateway.discord.gg", ""); got != ChannelDiscord {
		t.Fatalf("expected discord -> discord, got %s", got)
	}
	if got := ResolveChannelClass("example.org", "chrome.exe"); got != ChannelGeneral {
		t.Fatalf("expected example.org -> general, got %s", got)
	}

	allAvail := ToolAvailability{
		HasDirect:         true,
		HasDesync:         true,
		HasTGWS:           true,
		HasTier0Proxy:     true,
		HasEmergencyProxy: true,
		HasMASQUE:         true,
	}

	sel := NewChannelToolSelector()

	// Strict AI channels may ONLY use Tier 0 or Emergency proxies — never MASQUE, TGWS, desync, or direct.
	for _, tool := range []TransportTool{ToolDirect, ToolDesync, ToolTGWS, ToolMASQUE} {
		if IsToolAllowed(ChannelAIStrict, tool, "claude.ai", "") {
			t.Fatalf("tool %s must NOT be allowed on ai_strict channel", tool)
		}
	}
	for _, host := range []string{"antigravity.googleapis.com", "accounts.google.com", "www.google.com", "claude.ai", "chatgpt.com"} {
		if IsToolAllowed(ChannelGeneral, ToolMASQUE, host, "") {
			t.Fatalf("ToolMASQUE must be forbidden for isolated host %s", host)
		}
	}
	if IsToolAllowed(ChannelGeneral, ToolMASQUE, "example.com", "Antigravity.exe") {
		t.Fatalf("ToolMASQUE must be forbidden for Antigravity.exe process")
	}

	if got := sel.BestTool(ChannelAIStrict, "claude.ai", "", allAvail); got != ToolTier0Proxy {
		t.Fatalf("expected Tier0Proxy first for ai_strict, got %s", got)
	}
	rankedAI := sel.RankedTools(ChannelAIStrict, "claude.ai", "", allAvail)
	if len(rankedAI) != 2 || rankedAI[0] != ToolTier0Proxy || rankedAI[1] != ToolEmergencyProxy {
		t.Fatalf("expected ai_strict ranked tools [tier0_proxy emergency_proxy], got %v", rankedAI)
	}
}

func TestChannelToolSelector_DynamicSwitchoverCooldownAndRecovery(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	sel := NewChannelToolSelector()
	sel.SetNowFuncForTest(func() time.Time { return now })

	avail := ToolAvailability{
		HasDesync:         true,
		HasTGWS:           true,
		HasTier0Proxy:     true,
		HasEmergencyProxy: true,
		HasMASQUE:         true,
	}

	// 1. Telegram starts on tgws by default.
	if got := sel.BestTool(ChannelTelegram, "149.154.167.50", "Telegram.exe", avail); got != ToolTGWS {
		t.Fatalf("expected initial Telegram tool=tgws, got %s", got)
	}

	// If tgws fails, Telegram automatically fails over to Tier0Proxy.
	sel.RecordFailure(ChannelTelegram, ToolTGWS, errors.New("ws handshake timeout"))
	if got := sel.BestTool(ChannelTelegram, "149.154.167.50", "Telegram.exe", avail); got != ToolTier0Proxy {
		t.Fatalf("expected failover to tier0_proxy when tgws is in cooldown, got %s", got)
	}

	// Once cooldown (15s) expires and tgws records faster latency/throughput, it recovers cleanly.
	now = now.Add(16 * time.Second)
	sel.RecordSuccess(ChannelTelegram, ToolTGWS, 28, 85.0, 75.0)
	if got := sel.BestTool(ChannelTelegram, "149.154.167.50", "Telegram.exe", avail); got != ToolTGWS {
		t.Fatalf("expected tgws recovery after cooldown expiry & strong measurements, got %s", got)
	}

	// 2. YouTube starts on desync, autonomously promotes faster Tier0Proxy when desync is throttled,
	// and falls back to MASQUE if both desync and proxies hit failures.
	if got := sel.BestTool(ChannelYouTube, "www.youtube.com", "chrome.exe", avail); got != ToolDesync {
		t.Fatalf("expected initial YouTube tool=desync, got %s", got)
	}
	sel.RecordSuccess(ChannelYouTube, ToolDesync, 140, 3.0, 1.5)
	sel.RecordSuccess(ChannelYouTube, ToolTier0Proxy, 60, 48.0, 42.0)
	if got := sel.BestTool(ChannelYouTube, "www.youtube.com", "chrome.exe", avail); got != ToolTier0Proxy {
		t.Fatalf("expected autonomous switch to faster 48/42 Mbps tier0_proxy over throttled 3/1.5 Mbps desync, got %s", got)
	}

	// Simulate Tier0Proxy and Desync both failing; MASQUE takes over cleanly.
	sel.RecordFailure(ChannelYouTube, ToolTier0Proxy, errors.New("proxy reset"))
	sel.RecordFailure(ChannelYouTube, ToolDesync, errors.New("tls reset"))
	if got := sel.BestTool(ChannelYouTube, "www.youtube.com", "chrome.exe", avail); got != ToolMASQUE {
		t.Fatalf("expected fallback to masque when desync and tier0_proxy fail, got %s", got)
	}

	// Verify Snapshot exposes active elections and ranked stats for all channels.
	snaps := sel.Snapshot(avail)
	if len(snaps) != len(canonicalChannels) {
		t.Fatalf("expected %d channel snapshots, got %d", len(canonicalChannels), len(snaps))
	}
	var foundYT bool
	for _, snap := range snaps {
		if snap.Channel == ChannelYouTube {
			foundYT = true
			if snap.ActiveTool != ToolMASQUE {
				t.Fatalf("expected youtube active_tool=masque in snapshot, got %s", snap.ActiveTool)
			}
		}
	}
	if !foundYT {
		t.Fatalf("youtube snapshot missing")
	}
}
