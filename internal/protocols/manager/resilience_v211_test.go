package manager

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
)

func setupV211TestEnv(t *testing.T) {
	t.Helper()
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	origTombstones := checker.Tombstones
	checker.Tombstones = checker.NewTombstoneManager()

	origUDP := agProbeUDPFn
	origAI := agProbeAIEndpointFn
	origGoogleGeo := agProbeGoogleGeoFn
	origGemini := agProbeGeminiCleanFn
	origTCP := agDialTCPFn
	origPkt := agDialPacketFn

	t.Cleanup(func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
		checker.Tombstones = origTombstones
		agProbeUDPFn = origUDP
		agProbeAIEndpointFn = origAI
		agProbeGoogleGeoFn = origGoogleGeo
		agProbeGeminiCleanFn = origGemini
		agDialTCPFn = origTCP
		agDialPacketFn = origPkt
	})
}

func makeV211Node(id, host string, port int, cc string, pingMs int, downMbps, upMbps float64) harvester.ProxyNode {
	trueVal := true
	return harvester.ProxyNode{
		ID:          id,
		Protocol:    "vless",
		Host:        host,
		Port:        port,
		CountryCode: cc,
		PingMs:      pingMs,
		SpeedMbps:   downMbps,
		UploadMbps:  upMbps,
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueVal,
		GoogleClean: &trueVal,
		GeminiClean: &trueVal,
	}
}

func TestComfortNodeAndComfortSpeedSummaryBoundaries(t *testing.T) {
	setupV211TestEnv(t)

	// Exact IsComfortNode boundaries: >=8.0 down, >=4.0 up, 1..350ms ping, non-turtle.
	cases := []struct {
		name string
		node harvester.ProxyNode
		want bool
	}{
		{"exact_comfort_upper_ping", harvester.ProxyNode{SpeedMbps: 8.0, UploadMbps: 4.0, PingMs: 350}, true},
		{"exact_comfort_min_ping", harvester.ProxyNode{SpeedMbps: 8.0, UploadMbps: 4.0, PingMs: 1}, true},
		{"below_min_down", harvester.ProxyNode{SpeedMbps: 7.99, UploadMbps: 4.0, PingMs: 120}, false},
		{"below_min_up", harvester.ProxyNode{SpeedMbps: 8.0, UploadMbps: 3.99, PingMs: 120}, false},
		{"zero_upload_unmeasured", harvester.ProxyNode{SpeedMbps: 20.0, UploadMbps: 0, PingMs: 80}, false},
		{"zero_ping", harvester.ProxyNode{SpeedMbps: 12.0, UploadMbps: 8.0, PingMs: 0}, false},
		{"ping_above_comfort_max", harvester.ProxyNode{SpeedMbps: 12.0, UploadMbps: 8.0, PingMs: 351}, false},
		{"turtle_upload", harvester.ProxyNode{SpeedMbps: 25.0, UploadMbps: 1.4, PingMs: 40}, false},
	}
	for _, tc := range cases {
		if got := IsComfortNode(tc.node); got != tc.want {
			t.Fatalf("%s: IsComfortNode(%+v) = %v, want %v", tc.name, tc.node, got, tc.want)
		}
	}

	mgr := NewManager(nil)
	tier0Fast := makeV211Node("t0_fast", "198.51.100.1", 443, "DE", 120, 20.0, 18.0)
	tier0Boundary := makeV211Node("t0_boundary", "198.51.100.2", 443, "NL", 500, 15.0, 15.0)
	comfortA := makeV211Node("comfort_a", "198.51.100.3", 443, "FR", 350, 8.0, 4.0)
	comfortB := makeV211Node("comfort_b", "198.51.100.4", 443, "SE", 140, 12.0, 10.0)
	comfortDup := comfortB
	emergLowUp := makeV211Node("emerg_low_up", "198.51.100.5", 443, "US", 25, 40.0, 3.0)
	emergSlowPing := makeV211Node("emerg_slow_ping", "198.51.100.6", 443, "GB", 351, 10.0, 8.0)
	emergSubSpeed := makeV211Node("emerg_sub_speed", "198.51.100.7", 443, "AT", 60, 6.0, 6.0)
	turtle := makeV211Node("turtle_node", "198.51.100.8", 443, "PL", 20, 40.0, 0.8)
	unmeasured := makeV211Node("unmeas_node", "198.51.100.9", 443, "JP", 40, 0, 0)
	banned := makeV211Node("banned_ru", "198.51.100.10", 443, "RU", 10, 30.0, 30.0)
	dead := makeV211Node("dead_fi", "198.51.100.11", 443, "FI", 20, 30.0, 30.0)
	dead.IsAlive = false
	softCooled := makeV211Node("soft_cooled", "198.51.100.12", 443, "DE", 50, 10.0, 6.0)
	hardCooled := makeV211Node("hard_cooled", "198.51.100.13", 443, "NL", 50, 20.0, 20.0)

	mgr.SetNodes([]harvester.ProxyNode{
		tier0Fast, tier0Boundary, comfortA, comfortB, comfortDup,
		emergLowUp, emergSlowPing, emergSubSpeed, turtle, unmeasured,
		banned, dead, softCooled, hardCooled,
	})
	mgr.mu.Lock()
	mgr.softCooldowns[softCooled.ID] = time.Now().Add(25 * time.Second)
	mgr.cooldowns[hardCooled.ID] = time.Now().Add(2 * time.Minute)
	mgr.mu.Unlock()

	t0Cnt, comfCnt, emCnt := mgr.ComfortSpeedSummary()
	if t0Cnt != 2 || comfCnt != 2 || emCnt != 3 {
		t.Fatalf("ComfortSpeedSummary() = (tier0=%d, comfort=%d, emergency=%d), want (2, 2, 3)", t0Cnt, comfCnt, emCnt)
	}

	// Non-Tier0 SelectBestNode preference: Comfort beats low-upload, sub-Comfort, high-ping, unmeasured.
	mgrSel := NewManager(nil)
	highPingFast := makeV211Node("high_ping_20_20", "198.51.100.20", 443, "DE", 620, 20.0, 20.0)
	unverifiedUp := makeV211Node("unverif_up_18_0", "198.51.100.21", 443, "DE", 35, 18.0, 0)
	mgrSel.SetNodes([]harvester.ProxyNode{emergLowUp, emergSubSpeed, highPingFast, unverifiedUp, unmeasured, turtle, comfortA})
	if best := mgrSel.SelectBestNode("AUTO"); best == nil || best.ID != comfortA.ID {
		t.Fatalf("expected Comfort node %s to beat non-Tier0 low-upload/sub-4Mbps/emergency/unmeasured nodes, got %+v", comfortA.ID, best)
	}
}

func TestTransientRoundtripHiccupCircuitBreakerAndRecovery(t *testing.T) {
	setupV211TestEnv(t)

	nodeA := makeV211Node("de_ai_a", "198.51.100.31", 443, "DE", 45, 25.0, 22.0)
	nodeB := makeV211Node("nl_ai_b", "198.51.100.32", 443, "NL", 70, 20.0, 18.0)

	// 1. Single-node pool: strike 1 preserves AIVerified, sets 25s softCooldown, no speedFailCooldown, keeps activeNode non-nil.
	mgrSingle := NewManager(nil)
	mgrSingle.SetNodes([]harvester.ProxyNode{nodeA})
	mgrSingle.SetActiveNode(&nodeA)
	mgrSingle.mu.Lock()
	mgrSingle.antigravityActive = cloneProxyNodePtr(&nodeA)
	mgrSingle.mu.Unlock()

	demoted1, rotated1 := mgrSingle.RecordTransientRoundtripHiccup(&nodeA, true, false)
	if demoted1 {
		t.Fatal("expected strike 1 transient hiccup NOT to demote AIVerified")
	}
	if rotated1 {
		t.Fatal("expected strike 1 with zero replacements NOT to rotate/clear activeNode")
	}
	act := mgrSingle.GetActiveNode()
	if act == nil || act.ID != nodeA.ID || !act.AIVerified {
		t.Fatalf("expected activeNode %s preserved with AIVerified=true on strike 1, got %+v", nodeA.ID, act)
	}
	if mgrSingle.IsNodeSpeedFailed(nodeA.ID) {
		t.Fatal("expected NO speedFailCooldown on strike 1 transient hiccup")
	}
	mgrSingle.mu.Lock()
	s1 := mgrSingle.softStrikes[nodeA.ID]
	ai1 := mgrSingle.aiFailStreak[nodeA.ID]
	exp1 := mgrSingle.softCooldowns[nodeA.ID]
	agAIVerified := mgrSingle.antigravityActive != nil && mgrSingle.antigravityActive.AIVerified
	mgrSingle.mu.Unlock()
	rem1 := time.Until(exp1)
	if s1 != 1 || ai1 != 1 || !agAIVerified || rem1 < 15*time.Second || rem1 > 30*time.Second {
		t.Fatalf("unexpected strike 1 state: strikes=%d aiStreak=%d agAI=%v softRem=%v", s1, ai1, agAIVerified, rem1)
	}

	// Strike 2 on single node: demotes AIVerified (aiFailStreak >= 2), sets 60s softCooldown, still no speedFailCooldown, still avoids nil activeNode!
	demoted2, rotated2 := mgrSingle.RecordTransientRoundtripHiccup(&nodeA, true, false)
	if !demoted2 {
		t.Fatal("expected strike 2 AI hiccup to demote AIVerified")
	}
	if rotated2 {
		t.Fatal("expected strike 2 with zero replacements NOT to flash activeNode=nil")
	}
	act2 := mgrSingle.GetActiveNode()
	if act2 == nil || act2.ID != nodeA.ID || act2.AIVerified {
		t.Fatalf("expected activeNode non-nil with AIVerified=false after strike 2, got %+v", act2)
	}
	if mgrSingle.IsNodeSpeedFailed(nodeA.ID) {
		t.Fatal("expected NO speedFailCooldown on strike 2 transient hiccup")
	}
	mgrSingle.mu.Lock()
	s2 := mgrSingle.softStrikes[nodeA.ID]
	exp2 := mgrSingle.softCooldowns[nodeA.ID]
	mgrSingle.mu.Unlock()
	if s2 != 2 || time.Until(exp2) < 50*time.Second {
		t.Fatalf("unexpected strike 2 state: strikes=%d rem=%v", s2, time.Until(exp2))
	}

	// ListRecoveryProbeCandidates lists strike 1-2 node and MarkSoftProbeRecoverable clears soft cooldown/strikes cleanly.
	recCands := mgrSingle.ListRecoveryProbeCandidates(5)
	if len(recCands) != 1 || recCands[0].ID != nodeA.ID {
		t.Fatalf("expected ListRecoveryProbeCandidates to return [%s], got %+v", nodeA.ID, recCands)
	}
	mgrSingle.MarkSoftProbeRecoverable(&nodeA)
	if mgrSingle.isNodeInCooldown(nodeA, time.Now()) {
		t.Fatal("expected MarkSoftProbeRecoverable to clear soft cooldown")
	}

	// Strike 3 escalation to recordCooldownFailureLocked + RecordNodeUpstreamSuccess full cleanup.
	mgrSingle.RecordTransientRoundtripHiccup(&nodeA, true, false) // strike 1
	mgrSingle.RecordTransientRoundtripHiccup(&nodeA, true, false) // strike 2
	mgrSingle.RecordTransientRoundtripHiccup(&nodeA, true, false) // strike 3 -> hard failure
	if !mgrSingle.IsNodeSpeedFailed(nodeA.ID) {
		t.Fatal("expected strike 3 escalation to set speedFailCooldown")
	}
	if !mgrSingle.isNodeInHardCooldown(nodeA, time.Now()) {
		t.Fatal("expected strike 3 escalation to set hard cooldown")
	}
	mgrSingle.RecordNodeUpstreamSuccess(&nodeA)
	if mgrSingle.IsNodeSpeedFailed(nodeA.ID) || mgrSingle.isNodeInCooldown(nodeA, time.Now()) {
		t.Fatal("expected RecordNodeUpstreamSuccess to clear all cooldowns and speedFailCooldown")
	}
	mgrSingle.mu.Lock()
	if mgrSingle.softStrikes[nodeA.ID] != 0 || mgrSingle.aiFailStreak[nodeA.ID] != 0 ||
		len(mgrSingle.softCooldowns) != 0 || mgrSingle.failures[nodeA.ID] != 0 || len(mgrSingle.cooldowns) != 0 {
		mgrSingle.mu.Unlock()
		t.Fatalf("expected RecordNodeUpstreamSuccess to wipe all failure/strike maps")
	}
	mgrSingle.mu.Unlock()

	// 2. Multi-node pool: strike 1 rotates smoothly to healthy replacement, and when ALL are soft-cooled,
	// candidate lists & SelectBestNode fall back to the earliest-expiring softCooldown node.
	mgrMulti := NewManager(nil)
	mgrMulti.SetNodes([]harvester.ProxyNode{nodeA, nodeB})
	mgrMulti.SetActiveNode(&nodeA)

	demA, rotA := mgrMulti.RecordTransientRoundtripHiccup(&nodeA, true, false)
	if demA || !rotA {
		t.Fatalf("expected strike 1 on multi-node pool to rotate without AI demotion, got demoted=%v rotated=%v", demA, rotA)
	}
	if cur := mgrMulti.GetActiveNode(); cur == nil || cur.ID != nodeB.ID {
		t.Fatalf("expected rotation to healthy replacement %s, got %+v", nodeB.ID, cur)
	}

	// Soft-cool nodeB too, with nodeB expiring EARLIER than nodeA (+10s vs +45s) -> fallback MUST pick nodeB.
	mgrMulti.mu.Lock()
	now := time.Now()
	mgrMulti.softCooldowns[nodeA.ID] = now.Add(45 * time.Second)
	mgrMulti.softCooldowns[nodeB.ID] = now.Add(10 * time.Second)
	mgrMulti.mu.Unlock()

	if best := mgrMulti.SelectBestNode("AUTO"); best == nil || best.ID != nodeB.ID {
		t.Fatalf("expected all-soft-cooled SelectBestNode fallback to earliest-expiring %s, got %+v", nodeB.ID, best)
	}
	div := mgrMulti.ListCandidateNodesDiverse(4, nil)
	if len(div) == 0 || div[0].ID != nodeB.ID {
		t.Fatalf("expected all-soft-cooled ListCandidateNodesDiverse fallback to start with %s, got %+v", nodeB.ID, div)
	}
	aiCands := mgrMulti.ListAICandidatesForDomain("api.openai.com", 4, nil)
	if len(aiCands) == 0 || aiCands[0].ID != nodeB.ID {
		t.Fatalf("expected all-soft-cooled ListAICandidatesForDomain fallback to start with %s, got %+v", nodeB.ID, aiCands)
	}

	// Expired softCooldowns are pruned cleanly by pruneExpiredCooldownsLocked.
	mgrMulti.mu.Lock()
	mgrMulti.softCooldowns[nodeB.ID] = now.Add(-time.Second)
	mgrMulti.pruneExpiredCooldownsLocked(now)
	_, stillInSoft := mgrMulti.softCooldowns[nodeB.ID]
	mgrMulti.mu.Unlock()
	if stillInSoft {
		t.Fatal("expected pruneExpiredCooldownsLocked to delete expired softCooldowns")
	}
}

func TestTransientRoundtripHiccup_HardFatalDemotesImmediately(t *testing.T) {
	setupV211TestEnv(t)

	badNode := makeV211Node("de_geo_400", "198.51.100.41", 443, "DE", 30, 25.0, 25.0)
	backupNode := makeV211Node("nl_clean_ok", "198.51.100.42", 443, "NL", 60, 20.0, 20.0)

	mgr := NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{badNode, backupNode})
	mgr.SetActiveNode(&badNode)

	demoted, rotated := mgr.RecordTransientRoundtripHiccup(&badNode, true, true)
	if !demoted || !rotated {
		t.Fatalf("expected hardFatal AI hiccup to immediately demote & rotate, got demoted=%v rotated=%v", demoted, rotated)
	}
	if cur := mgr.GetActiveNode(); cur == nil || cur.ID != backupNode.ID {
		t.Fatalf("expected immediate re-election to %s, got %+v", backupNode.ID, cur)
	}
	if !mgr.isNodeInHardCooldown(badNode, time.Now()) || !mgr.IsNodeSpeedFailed(badNode.ID) {
		t.Fatal("expected hardFatal hiccup to mark node in hard cooldown and speedFailCooldown")
	}
	mgr.mu.RLock()
	for _, n := range mgr.nodes {
		if n.ID == badNode.ID && n.AIVerified {
			mgr.mu.RUnlock()
			t.Fatal("expected hardFatal hiccup to set AIVerified=false in pool")
		}
	}
	mgr.mu.RUnlock()
}

func TestComfortStickinessAndSafeMergePoolNoNilFlash(t *testing.T) {
	setupV211TestEnv(t)

	comfortActive := makeV211Node("nl_comfort_120", "198.51.100.51", 443, "NL", 120, 10.0, 6.0)
	distantTier0 := makeV211Node("us_tier0_450", "198.51.100.52", 443, "US", 450, 20.0, 20.0)
	fastTier0 := makeV211Node("de_tier0_250", "198.51.100.53", 443, "DE", 250, 20.0, 20.0)
	subComfort := makeV211Node("fr_subcomfort_100", "198.51.100.54", 443, "FR", 100, 6.0, 6.0)

	mgr := NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{comfortActive, distantTier0})
	mgr.SetActiveNode(&comfortActive)

	// 1. SafeMergePool / finalizeActiveAfterPoolUpdateLocked preserves healthy <=350ms Comfort active
	//    against a distant 450ms Tier-0 challenger (no <=300ms fast Tier-0 exists).
	mgr.SafeMergePool([]harvester.ProxyNode{comfortActive, distantTier0})
	if cur := mgr.GetActiveNode(); cur == nil || cur.ID != comfortActive.ID {
		t.Fatalf("expected Comfort active %s to stay sticky against 450ms Tier-0 challenger, got %+v", comfortActive.ID, cur)
	}

	// 2. When a <=300ms fast Tier-0 challenger enters the pool, Comfort upgrades cleanly.
	mgr.SafeMergePool([]harvester.ProxyNode{comfortActive, distantTier0, fastTier0})
	if cur := mgr.GetActiveNode(); cur == nil || cur.ID != fastTier0.ID {
		t.Fatalf("expected <=300ms Tier-0 challenger %s to upgrade Comfort active, got %+v", fastTier0.ID, cur)
	}

	// 3. Sub-Comfort active (6/6 Mbps) is NOT sticky against 450ms Tier-0 challenger.
	mgrSub := NewManager(nil)
	mgrSub.SetNodes([]harvester.ProxyNode{subComfort, distantTier0})
	mgrSub.SetActiveNode(&subComfort)
	mgrSub.SafeMergePool([]harvester.ProxyNode{subComfort, distantTier0})
	if cur := mgrSub.GetActiveNode(); cur == nil || cur.ID != distantTier0.ID {
		t.Fatalf("expected sub-Comfort active to upgrade to Tier-0 %s, got %+v", distantTier0.ID, cur)
	}

	// 4. Concurrent SafeMergePool transitions MUST NEVER transiently expose GetActiveNode() == nil!
	mgrRace := NewManager(nil)
	mgrRace.SetNodes([]harvester.ProxyNode{comfortActive})
	mgrRace.SetActiveNode(&comfortActive)

	stopReaders := make(chan struct{})
	var nilFlash atomicBool
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					if mgrRace.GetActiveNode() == nil {
						nilFlash.Store(true)
						return
					}
				}
			}
		}()
	}
	for iter := 0; iter < 50; iter++ {
		if iter%2 == 0 {
			mgrRace.SafeMergePool([]harvester.ProxyNode{comfortActive, fastTier0})
		} else {
			mgrRace.SafeMergePool([]harvester.ProxyNode{comfortActive, distantTier0})
		}
	}
	close(stopReaders)
	wg.Wait()
	if nilFlash.Load() {
		t.Fatal("observed transient nil from GetActiveNode() during SafeMergePool active re-election")
	}
}

type atomicBool struct {
	mu sync.Mutex
	v  bool
}

func (b *atomicBool) Store(val bool) {
	b.mu.Lock()
	b.v = val
	b.mu.Unlock()
}

func (b *atomicBool) Load() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.v
}

func TestAntigravityPoolTransientProbeAndPurgeTolerance(t *testing.T) {
	setupV211TestEnv(t)

	cfg := config.Get()
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		v := true
		node.UDPSupported = &v
		return nil
	}

	// 1. verifyAntigravityPoolNode transient tolerance on already AIVerified node vs 2nd error vs explicit geo/403 vs unverified.
	var probeMode int
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		switch probeMode {
		case 1:
			return fmt.Errorf("ai endpoint probe timeout: %w", context.DeadlineExceeded)
		case 2:
			return io.EOF
		case 3:
			return errors.New("ai endpoint probe daily-cloudcode-pa.googleapis.com blocked with HTTP 403")
		default:
			return nil
		}
	}

	mgr := NewManager(nil)
	verifiedNode := makeV211Node("ag_verified_de", "198.51.100.61", 443, "DE", 60, 20.0, 20.0)
	mgr.SetNodes([]harvester.ProxyNode{verifiedNode})

	// 1st transient timeout: tolerated! AIVerified stays true, agProbeStrikes=1, softCooldown set.
	probeMode = 1
	if !mgr.verifyAntigravityPoolNode(context.Background(), &verifiedNode, cfg) {
		t.Fatal("expected 1st transient timeout on already AIVerified node to be tolerated")
	}
	if !verifiedNode.AIVerified {
		t.Fatal("expected AIVerified=true preserved on 1st transient probe error")
	}
	mgr.mu.Lock()
	if mgr.agProbeStrikes[verifiedNode.ID] != 1 || mgr.softCooldowns[verifiedNode.ID].IsZero() {
		mgr.mu.Unlock()
		t.Fatalf("expected agProbeStrikes=1 and softCooldown set, got strikes=%d soft=%v", mgr.agProbeStrikes[verifiedNode.ID], mgr.softCooldowns[verifiedNode.ID])
	}
	mgr.mu.Unlock()

	// Passing probe clears strikes and softCooldown.
	probeMode = 0
	if !mgr.verifyAntigravityPoolNode(context.Background(), &verifiedNode, cfg) {
		t.Fatal("expected passing probe to verify and recover node")
	}
	mgr.mu.Lock()
	if mgr.agProbeStrikes[verifiedNode.ID] != 0 || !mgr.softCooldowns[verifiedNode.ID].IsZero() {
		mgr.mu.Unlock()
		t.Fatal("expected passing probe to clear agProbeStrikes and softCooldown")
	}
	mgr.mu.Unlock()

	// 2 consecutive transient probe errors demote AIVerified=false.
	probeMode = 1
	if !mgr.verifyAntigravityPoolNode(context.Background(), &verifiedNode, cfg) {
		t.Fatal("expected 1st transient error after recovery to be tolerated")
	}
	probeMode = 2
	if mgr.verifyAntigravityPoolNode(context.Background(), &verifiedNode, cfg) {
		t.Fatal("expected 2nd consecutive transient probe error to fail verification")
	}
	if verifiedNode.AIVerified {
		t.Fatal("expected AIVerified=false after 2 consecutive transient probe errors")
	}

	// Explicit HTTP 403 block fails immediately even for AIVerified=true.
	verifiedBlock := makeV211Node("ag_verified_403", "198.51.100.62", 443, "NL", 50, 22.0, 22.0)
	mgr.SetNodes([]harvester.ProxyNode{verifiedBlock})
	probeMode = 3
	if mgr.verifyAntigravityPoolNode(context.Background(), &verifiedBlock, cfg) {
		t.Fatal("expected explicit HTTP 403 block to fail immediately")
	}
	if verifiedBlock.AIVerified {
		t.Fatal("expected AIVerified=false immediately on HTTP 403")
	}

	// Unverified candidate (AIVerified=false) fails immediately even on 1st transient error.
	unverified := makeV211Node("ag_unverified", "198.51.100.63", 443, "US", 40, 25.0, 25.0)
	unverified.AIVerified = false
	mgr.SetNodes([]harvester.ProxyNode{unverified})
	probeMode = 1
	if mgr.verifyAntigravityPoolNode(context.Background(), &unverified, cfg) {
		t.Fatal("expected unverified candidate to fail immediately on 1st transient error")
	}

	// 2. dialAntigravityPoolExcludingCountry / purgeFailedAntigravityPool:
	//    When ALL 1+10 nodes fail transiently once, 1-strike soft-paused nodes stay in spares (no 0/10 collapse),
	//    replenish is invoked, and real loopback recovery promotes back to active.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ag1 := makeV211Node("ag_p1", "198.51.100.71", 443, "DE", 50, 20.0, 20.0)
	ag2 := makeV211Node("ag_p2", "198.51.100.72", 443, "NL", 60, 20.0, 20.0)
	ag3 := makeV211Node("ag_p3", "198.51.100.73", 443, "FR", 70, 20.0, 20.0)

	replenishCh := make(chan struct{}, 8)
	mgrPool := NewManager(nil)
	mgrPool.SetNodes([]harvester.ProxyNode{ag1, ag2, ag3})
	mgrPool.mu.Lock()
	mgrPool.antigravityActive = cloneProxyNodePtr(&ag1)
	mgrPool.antigravitySpares = []*harvester.ProxyNode{cloneProxyNodePtr(&ag2), cloneProxyNodePtr(&ag3)}
	mgrPool.antigravityReplenishFn = func() {
		select {
		case replenishCh <- struct{}{}:
		default:
		}
	}
	mgrPool.mu.Unlock()

	var dialFailTransient atomicBool
	dialFailTransient.Store(true)
	agDialTCPFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		if dialFailTransient.Load() {
			return nil, fmt.Errorf("transient isp stutter: %w", io.EOF)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}

	// All 3 fail transiently once -> error returned, replenish invoked, all 3 preserved as soft-paused spares!
	if _, _, dialErr := mgrPool.DialAntigravityPool(context.Background(), "daily-cloudcode-pa.googleapis.com:443"); dialErr == nil {
		t.Fatal("expected error when all AG pool nodes fail transiently")
	}
	select {
	case <-replenishCh:
	case <-time.After(time.Second):
		t.Fatal("expected replenish callback to be invoked on full-pool transient failure")
	}
	_, sparesAfter1, _ := mgrPool.GetAntigravityPoolSnapshot()
	if len(sparesAfter1) != 3 {
		t.Fatalf("expected 1-strike soft-paused nodes preserved in spares (no 0/10 collapse), got %d spares", len(sparesAfter1))
	}

	// ISP recovers -> DialAntigravityPool uses soft fallback, dials real loopback listener, and promotes winner back to active!
	dialFailTransient.Store(false)
	conn, used, recErr := mgrPool.DialAntigravityPool(context.Background(), "daily-cloudcode-pa.googleapis.com:443")
	if recErr != nil || conn == nil || used == nil {
		t.Fatalf("expected DialAntigravityPool recovery via soft-paused spare, got conn=%v used=%v err=%v", conn, used, recErr)
	}
	_ = conn.Close()
	actAfterRec, sparesAfterRec, _ := mgrPool.GetAntigravityPoolSnapshot()
	if actAfterRec == nil || len(sparesAfterRec) != 2 {
		t.Fatalf("expected active promoted and 2 spares retained after recovery, got active=%+v spares=%d", actAfterRec, len(sparesAfterRec))
	}

	// Strike >= 2 (2nd consecutive all-pool transient failure) purges nodes cleanly.
	dialFailTransient.Store(true)
	_, _, _ = mgrPool.DialAntigravityPool(context.Background(), "daily-cloudcode-pa.googleapis.com:443") // strike 1
	_, _, _ = mgrPool.DialAntigravityPool(context.Background(), "daily-cloudcode-pa.googleapis.com:443") // strike 2 -> purged!
	actAfter2, sparesAfter2, _ := mgrPool.GetAntigravityPoolSnapshot()
	if actAfter2 != nil || len(sparesAfter2) != 0 {
		t.Fatalf("expected 2nd consecutive all-pool failure to purge pool, got active=%+v spares=%d", actAfter2, len(sparesAfter2))
	}

	// 3. Mixed hard dial failure vs 1-strike transient failure when NO winner is found:
	//    hard-failed node is purged immediately, while 1-strike transient nodes stay in spares.
	mgrMixed := NewManager(nil)
	mgrMixed.SetNodes([]harvester.ProxyNode{ag1, ag2})
	mgrMixed.mu.Lock()
	mgrMixed.antigravityActive = cloneProxyNodePtr(&ag1)
	mgrMixed.antigravitySpares = []*harvester.ProxyNode{cloneProxyNodePtr(&ag2)}
	mgrMixed.mu.Unlock()
	agDialTCPFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		if node.ID == ag1.ID {
			return nil, errors.New("dial tcp: connection refused")
		}
		return nil, fmt.Errorf("transient timeout: %w", context.DeadlineExceeded)
	}
	if _, _, err := mgrMixed.DialAntigravityPool(context.Background(), "daily-cloudcode-pa.googleapis.com:443"); err == nil {
		t.Fatal("expected error when both nodes fail")
	}
	actMix, sparesMix, _ := mgrMixed.GetAntigravityPoolSnapshot()
	if actMix != nil || len(sparesMix) != 1 || sparesMix[0].ID != ag2.ID {
		t.Fatalf("expected hard-failed %s purged and 1-strike transient %s kept in spares, got active=%+v spares=%+v", ag1.ID, ag2.ID, actMix, sparesMix)
	}

	// 4. MaintainAntigravityPool keeps 1-strike soft-paused node at tail of spares behind healthy 0-strike nodes.
	agHealthy := makeV211Node("ag_clean_healthy", "198.51.100.81", 443, "DE", 60, 20.0, 20.0)
	agStutter := makeV211Node("ag_clean_stutter", "198.51.100.82", 443, "NL", 40, 25.0, 25.0)
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		if node.ID == agStutter.ID {
			return io.EOF
		}
		return nil
	}
	mgrMaint := NewManager(nil)
	mgrMaint.SetNodes([]harvester.ProxyNode{agStutter, agHealthy})
	mgrMaint.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{agStutter, agHealthy}, nil)
	actMaint, sparesMaint, _ := mgrMaint.GetAntigravityPoolSnapshot()
	if actMaint == nil || actMaint.ID != agHealthy.ID || len(sparesMaint) != 1 || sparesMaint[0].ID != agStutter.ID {
		t.Fatalf("expected healthy %s active and 1-strike soft-paused %s at tail of spares, got active=%+v spares=%+v", agHealthy.ID, agStutter.ID, actMaint, sparesMaint)
	}
}

func TestDialOverseas_SoftCooldownFallbackZeroOutage(t *testing.T) {
	setupV211TestEnv(t)

	// Start a minimal real SOCKS5 loopback echo server for nodeB (earliest softCooldown) and nodeA (later softCooldown).
	startSOCKS := func() (int, func()) {
		sLn, sErr := net.Listen("tcp", "127.0.0.1:0")
		if sErr != nil {
			t.Fatalf("socks listen: %v", sErr)
		}
		go func() {
			for {
				c, aErr := sLn.Accept()
				if aErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					var hdr [262]byte
					n, rErr := conn.Read(hdr[:])
					if rErr != nil || n < 3 || hdr[0] != 0x05 {
						return
					}
					_, _ = conn.Write([]byte{0x05, 0x00})
					rn, rErr := conn.Read(hdr[:])
					if rErr != nil || rn < 7 || hdr[1] != 0x01 {
						return
					}
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()
		return sLn.Addr().(*net.TCPAddr).Port, func() { _ = sLn.Close() }
	}
	portA, stopA := startSOCKS()
	defer stopA()
	portB, stopB := startSOCKS()
	defer stopB()

	nodeA := harvester.ProxyNode{
		ID: "soft_a", Protocol: "socks5", Host: "127.0.0.1", Port: portA,
		CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 30, SpeedMbps: 20, UploadMbps: 20,
	}
	nodeB := harvester.ProxyNode{
		ID: "soft_b", Protocol: "socks5", Host: "127.0.0.1", Port: portB,
		CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 60, SpeedMbps: 10, UploadMbps: 6,
	}
	mgrReal := NewManager(nil)
	mgrReal.SetNodes([]harvester.ProxyNode{nodeA, nodeB})
	mgrReal.mu.Lock()
	now := time.Now()
	mgrReal.softCooldowns[nodeA.ID] = now.Add(50 * time.Second)
	mgrReal.softCooldowns[nodeB.ID] = now.Add(5 * time.Second)
	mgrReal.mu.Unlock()

	conn, used, dErr := mgrReal.DialOverseas(context.Background(), "93.184.216.34:443")
	if dErr != nil || conn == nil || used == nil || used.ID != nodeB.ID {
		t.Fatalf("expected DialOverseas to dial earliest-expiring soft fallback %s, got conn=%v used=%+v err=%v", nodeB.ID, conn, used, dErr)
	}
	payload := []byte("soft-fallback-echo")
	if _, wErr := conn.Write(payload); wErr != nil {
		_ = conn.Close()
		t.Fatalf("write payload: %v", wErr)
	}
	got := make([]byte, len(payload))
	if _, rErr := io.ReadFull(conn, got); rErr != nil {
		_ = conn.Close()
		t.Fatalf("read payload: %v", rErr)
	}
	_ = conn.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", got, payload)
	}

	// Verify CloudCode API dial sets unified OAuth session pin for oauth2.googleapis.com & generativelanguage.googleapis.com.
	agPinNode := makeV211Node("ag_pin_de", "198.51.100.91", 443, "DE", 45, 25.0, 20.0)
	mgrPin := NewManager(nil)
	mgrPin.SetNodes([]harvester.ProxyNode{agPinNode})
	mgrPin.setAntigravityOAuthPinIfUnset("daily-cloudcode-pa.googleapis.com", agPinNode)
	if gotPin := mgrPin.PinnedAntigravityOAuthNodeKey(); gotPin != nodeID(agPinNode) {
		t.Fatalf("expected daily-cloudcode-pa.googleapis.com to set unified OAuth pin %q, got %q", nodeID(agPinNode), gotPin)
	}
	if !isUnifiedAntigravityOAuthHost("antigravity.googleapis.com") || !isUnifiedAntigravityOAuthHost("oauth2.googleapis.com") || !isUnifiedAntigravityOAuthHost("generativelanguage.googleapis.com") {
		t.Fatal("expected antigravity.googleapis.com, oauth2.googleapis.com, and generativelanguage.googleapis.com to share unified Antigravity OAuth pin scope")
	}
}

