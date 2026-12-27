package router

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"testing"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
)

func TestV211AdaptiveReplayTimeoutsAndHardFatalClassifier(t *testing.T) {
	if overseasInitialReadTimeout != 2000*time.Millisecond {
		t.Fatalf("overseasInitialReadTimeout = %v, want 2000ms for fast TUN stall guard", overseasInitialReadTimeout)
	}
	if overseasPostHandshakeReadTimeout != 6*time.Second {
		t.Fatalf("overseasPostHandshakeReadTimeout = %v, want 6s", overseasPostHandshakeReadTimeout)
	}
	if got := initialReplayReadTimeout("daily-cloudcode-pa.googleapis.com", "antigravity"); got != 5500*time.Millisecond {
		t.Fatalf("initialReplayReadTimeout(antigravity) = %v, want 5500ms", got)
	}
	if got := initialReplayReadTimeout("chatgpt.com", "chrome.exe"); got != 5500*time.Millisecond {
		t.Fatalf("initialReplayReadTimeout(chatgpt) = %v, want 5500ms", got)
	}
	if got := initialReplayReadTimeout("vercel.com", "chrome.exe"); got != 4000*time.Millisecond {
		t.Fatalf("initialReplayReadTimeout(general overseas) = %v, want 4000ms", got)
	}

	hardCases := []error{
		checker.ErrGoogleGeoBanned,
		checker.ErrGeminiGeoBlocked,
		manager.ErrServiceCountryRestricted,
		errors.New("HTTP 400 user location is not supported"),
		errors.New("HTTP 403 forbidden region"),
		x509.UnknownAuthorityError{},
		errors.New("x509: certificate signed by unknown authority"),
	}
	for _, err := range hardCases {
		if !isHardFatalOverseasError(err) {
			t.Fatalf("expected isHardFatalOverseasError(%v) == true", err)
		}
	}

	softCases := []error{
		nil,
		io.EOF,
		context.DeadlineExceeded,
		errors.New("read tcp 127.0.0.1:9090->1.2.3.4:443: i/o timeout"),
		errors.New("wsarecv: connection reset by peer"),
	}
	for _, err := range softCases {
		if isHardFatalOverseasError(err) {
			t.Fatalf("expected isHardFatalOverseasError(%v) == false", err)
		}
	}
}

func TestDialOverseasAndReplay_ToleratesFirstTransientTimeoutPreservesAIVerified(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	origMaster := config.Get().MasterEnabled
	origOverseas := config.Get().OverseasEnabled
	origAI := config.Get().AIRouting
	_ = config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.AIRouting = true
		c.SelectedCountry = "AUTO"
	})
	defer func() {
		_ = config.Update(func(c *config.AppConfig) {
			c.MasterEnabled = origMaster
			c.OverseasEnabled = origOverseas
			c.AIRouting = origAI
		})
	}()

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	okPort, okHits, stopOK := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopOK()
	eofPort, stopEOF := startLoopbackSOCKS5EOFFailBackend(t)
	defer stopEOF()

	trueFlag := true
	primaryDE := harvester.ProxyNode{
		ID:          "de_ai_transient",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        eofPort,
		CountryCode: "DE",
		SourceURL:   "custom",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      15,
		SpeedMbps:   25.0,
		UploadMbps:  20.0,
	}
	backupNL := harvester.ProxyNode{
		ID:          "nl_ai_backup",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        okPort,
		CountryCode: "NL",
		SourceURL:   "custom",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      30,
		SpeedMbps:   20.0,
		UploadMbps:  18.0,
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{primaryDE, backupNL})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// 1st transient EOF on primaryDE fails over to backupNL WITHOUT wiping primaryDE's AIVerified=true!
	conn, used, resp, err := dialOverseasAndReplayForApp(ctx, rtr, echoAddr, "daily-cloudcode-pa.googleapis.com", "antigravity-ai", []byte("PING-AG"), nil)
	if err != nil || conn == nil || used == nil || used.ID != backupNL.ID || string(resp) != "PING-AG" {
		t.Fatalf("expected clean failover to %s with echo bytes, got used=%+v resp=%q err=%v", backupNL.ID, used, string(resp), err)
	}
	_ = conn.Close()
	if okHits.Load() == 0 {
		t.Fatal("expected backupNL loopback SOCKS5 to serve traffic")
	}

	foundPrimary := false
	for _, n := range pm.GetNodes() {
		if n.ID == primaryDE.ID {
			foundPrimary = true
			if !n.AIVerified {
				t.Fatalf("expected 1st transient EOF hiccup NOT to strip AIVerified on %s", primaryDE.ID)
			}
		}
	}
	if !foundPrimary {
		t.Fatalf("expected %s retained in manager pool", primaryDE.ID)
	}
	if pm.IsNodeSpeedFailed(primaryDE.ID) {
		t.Fatalf("expected 1st transient roundtrip hiccup NOT to trigger 10m speedFailCooldown on %s", primaryDE.ID)
	}

	// 2nd consecutive transient hiccup MUST demote AIVerified=false cleanly.
	demoted, _ := pm.RecordTransientRoundtripHiccup(&primaryDE, true, false)
	if !demoted {
		t.Fatal("expected 2nd consecutive AI roundtrip hiccup to demote AIVerified=false")
	}
	for _, n := range pm.GetNodes() {
		if n.ID == primaryDE.ID && n.AIVerified {
			t.Fatalf("expected %s to have AIVerified=false after 2nd hiccup", primaryDE.ID)
		}
	}
}

func TestPoolCurator_TieredSessionBackoff(t *testing.T) {
	c := newPoolCurator()
	now := time.Now()

	sesNode := harvester.ProxyNode{
		ID:          "de_session_1",
		Protocol:    "vless",
		Host:        "198.51.100.41",
		Port:        443,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
	}
	key := curatorNodeKey(sesNode)

	// Mark node session-verified via clean E2E pass.
	c.RecordE2EResults(map[string]struct{}{key: {}}, []harvester.ProxyNode{sesNode}, nil, now)
	if !c.ShouldKeepExistingGrace(sesNode) {
		t.Fatal("expected ShouldKeepExistingGrace=true right after E2E pass")
	}

	// 1st failed re-probe on sessionVerified -> 60s short cooldown (recovers cleanly at +61s).
	c.RecordE2EResults(map[string]struct{}{key: {}}, nil, nil, now.Add(time.Second))
	if uncooled := c.FilterUncooled([]harvester.ProxyNode{sesNode}, now.Add(10*time.Second), false, 0); len(uncooled) != 0 {
		t.Fatalf("expected strike-1 session node cooled at +10s (<60s), got %d", len(uncooled))
	}
	if uncooled := c.FilterUncooled([]harvester.ProxyNode{sesNode}, now.Add(62*time.Second), false, 0); len(uncooled) != 1 {
		t.Fatalf("expected strike-1 session node recovered after 60s, got %d", len(uncooled))
	}

	// 2nd consecutive failed re-probe -> 4m cooldown (still cooled at +2m, recovered at +4m2s).
	c.RecordE2EResults(map[string]struct{}{key: {}}, nil, nil, now.Add(63*time.Second))
	if uncooled := c.FilterUncooled([]harvester.ProxyNode{sesNode}, now.Add(63*time.Second+2*time.Minute), false, 0); len(uncooled) != 0 {
		t.Fatalf("expected strike-2 session node cooled at +2m, got %d", len(uncooled))
	}
	if uncooled := c.FilterUncooled([]harvester.ProxyNode{sesNode}, now.Add(63*time.Second+4*time.Minute+2*time.Second), false, 0); len(uncooled) != 1 {
		t.Fatalf("expected strike-2 session node recovered after 4m, got %d", len(uncooled))
	}

	// RecordRuntimeFailure tiered backoff: strike 1 -> no blackout, strike 2 -> 4m, strike 3 -> 15m.
	rtNode := harvester.ProxyNode{
		ID:          "nl_runtime_1",
		Protocol:    "vless",
		Host:        "198.51.100.42",
		Port:        443,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
	}
	t0 := now.Add(10 * time.Minute)
	c.RecordRuntimeFailure(rtNode, t0)
	if uncooled := c.FilterUncooled([]harvester.ProxyNode{rtNode}, t0.Add(time.Second), false, 0); len(uncooled) != 1 {
		t.Fatalf("expected runtime failure strike 1 NOT to blackout node, got %d", len(uncooled))
	}
	c.RecordRuntimeFailure(rtNode, t0.Add(2*time.Second))
	if uncooled := c.FilterUncooled([]harvester.ProxyNode{rtNode}, t0.Add(3*time.Minute), false, 0); len(uncooled) != 0 {
		t.Fatalf("expected runtime failure strike 2 in 4m cooldown at +3m, got %d", len(uncooled))
	}
	if uncooled := c.FilterUncooled([]harvester.ProxyNode{rtNode}, t0.Add(4*time.Minute+5*time.Second), false, 0); len(uncooled) != 1 {
		t.Fatalf("expected runtime failure strike 2 recovered after 4m, got %d", len(uncooled))
	}
}

func TestMaintainPoolAndHalfOpenRecovery_RehabAndComfortStickiness(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	_ = config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.SelectedCountry = "AUTO"
	})

	trueFlag := true
	nlComfort := harvester.ProxyNode{
		ID:          "nl_comfort_sticky",
		Protocol:    "vless",
		Host:        "198.51.100.51",
		Port:        443,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      110,
		SpeedMbps:   11.5,
		UploadMbps:  7.0,
	}
	jpSlowTier0 := harvester.ProxyNode{
		ID:          "jp_tier0_420ms",
		Protocol:    "vless",
		Host:        "198.51.100.52",
		Port:        443,
		CountryCode: "JP",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      420,
		SpeedMbps:   19.0,
		UploadMbps:  18.0,
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{nlComfort})
	pm.SetActiveNode(&nlComfort)
	pm.SafeMergePool([]harvester.ProxyNode{nlComfort, jpSlowTier0})

	if act := pm.GetActiveNode(); act == nil || act.ID != nlComfort.ID {
		t.Fatalf("expected healthy Comfort active node %s to stay sticky vs 420ms Tier-0 challenger, got %+v", nlComfort.ID, act)
	}
	if hasFast300Tier0([]harvester.ProxyNode{nlComfort, jpSlowTier0}) {
		t.Fatal("expected hasFast300Tier0 == false when Tier-0 node has 420ms > 300ms")
	}

	// Half-open recovery restores a transient soft-cooled node cleanly back to active/uncooled rotation.
	rtr := NewRouter(pm, nil, nil, dir)
	pm.RecordTransientRoundtripHiccup(&nlComfort, true, false)
	cands := pm.ListRecoveryProbeCandidates(6)
	foundComfort := false
	for _, c := range cands {
		if c.ID == nlComfort.ID {
			foundComfort = true
			break
		}
	}
	if !foundComfort {
		t.Fatalf("expected soft-cooled %s in ListRecoveryProbeCandidates, got %+v", nlComfort.ID, cands)
	}

	recovered := rtr.recoverCooledNodesWithFn(context.Background(), 6, func(_ context.Context, n harvester.ProxyNode) bool {
		return n.ID == nlComfort.ID
	})
	if recovered != 1 {
		t.Fatalf("expected recoverCooledNodesWithFn to recover 1 node, got %d", recovered)
	}
	if best := pm.SelectBestNode("NL"); best == nil || best.ID != nlComfort.ID {
		t.Fatalf("expected recovered %s to be immediately selectable again, got %+v", nlComfort.ID, best)
	}
}
