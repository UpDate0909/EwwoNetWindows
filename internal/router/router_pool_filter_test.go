package router

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/perf"
	"ewwonet/internal/protocols/manager"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

func TestFilterDialableNodes_PreFiltersRealJunkAndPreservesValidAndMocks(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	validRealityRaw := priv.PublicKey().Bytes()
	validRealityB64URL := base64.RawURLEncoding.EncodeToString(validRealityRaw)
	validRealityB64StdPadded := base64.StdEncoding.EncodeToString(validRealityRaw)

	subURL := "https://example.com/sub.txt"
	validUUID := "8da0029e-6ff3-49cc-8b4d-120432cc6414"
	compactUUID := "8da0029e6ff349cc8b4d120432cc6414"

	in := []harvester.ProxyNode{
		// Rejects: bad Shadowsocks ciphers (regardless of SourceURL)
		{ID: "reject_ss_cfb", Protocol: "shadowsocks", Host: "198.51.100.1", Port: 8388, Method: "aes-128-cfb", Password: "pw", SourceURL: subURL},
		{ID: "reject_ss_rc4", Protocol: "ss", Host: "198.51.100.2", Port: 8388, Method: "rc4-md5", Password: "pw"},
		{ID: "reject_ss_empty_method_scraped", Protocol: "ss", Host: "198.51.100.3", Port: 8388, Method: "", Password: "pw", SourceURL: subURL},
		{ID: "reject_ss_2022_bad", Protocol: "ss", Host: "198.51.100.4", Port: 8388, Method: "2022-blake3-aes-128-ccm", Password: "pw"},

		// Keeps: valid Shadowsocks ciphers + mock/custom empty method
		{ID: "keep_ss_128_gcm", Protocol: "shadowsocks", Host: "198.51.100.5", Port: 8388, Method: "aes-128-gcm", Password: "pw", SourceURL: subURL},
		{ID: "keep_ss_256_gcm", Protocol: "ss", Host: "198.51.100.6", Port: 8388, Method: "AES-256-GCM", Password: "pw", SourceURL: subURL},
		{ID: "keep_ss_ietf_cc", Protocol: "ss", Host: "198.51.100.7", Port: 8388, Method: "chacha20-ietf-poly1305", Password: "pw", SourceURL: subURL},
		{ID: "keep_ss_cc", Protocol: "shadowsocks", Host: "198.51.100.8", Port: 8388, Method: "chacha20-poly1305", Password: "pw", SourceURL: subURL},
		{ID: "keep_ss_mock_empty_method", Protocol: "shadowsocks", Host: "198.51.100.9", Port: 8388, Method: ""},

		// Rejects: VLESS & VMess promo spam / invalid UUIDs
		{ID: "reject_vless_digi", Protocol: "vless", Host: "198.51.100.10", Port: 443, UUID: "DIGiV2RAY-", SourceURL: subURL},
		{ID: "reject_vless_tg", Protocol: "vless", Host: "198.51.100.11", Port: 443, UUID: "Telegramid"},
		{ID: "reject_vmess_tg", Protocol: "vmess", Host: "198.51.100.12", Port: 443, UUID: "Telegram-ipV2Ray-cep", SourceURL: subURL},
		{ID: "reject_vmess_fluffy", Protocol: "vmess", Host: "198.51.100.13", Port: 443, UUID: "Fluffy_VPN-31IiMnqX"},
		{ID: "reject_vless_short_scraped", Protocol: "vless", Host: "198.51.100.14", Port: 443, UUID: "uuid", SourceURL: subURL},

		// Keeps: valid VLESS/VMess UUIDs + unit test mocks with empty SourceURL
		{ID: "keep_vless_uuid", Protocol: "vless", Host: "198.51.100.15", Port: 443, UUID: validUUID, SourceURL: subURL},
		{ID: "keep_vmess_compact", Protocol: "vmess", Host: "198.51.100.16", Port: 443, UUID: compactUUID, SourceURL: subURL},
		{ID: "keep_vless_mock_empty", Protocol: "vless", Host: "198.51.100.17", Port: 443, UUID: ""},
		{ID: "keep_vless_mock_u", Protocol: "vless", Host: "198.51.100.18", Port: 443, UUID: "u"},
		{ID: "keep_vmess_mock_uuid", Protocol: "vmess", Host: "198.51.100.19", Port: 443, UUID: "uuid"},

		// Rejects: invalid Reality public keys
		{ID: "reject_reality_empty_scraped", Protocol: "vless", Host: "198.51.100.20", Port: 443, UUID: validUUID, Security: "reality", PublicKey: "", SourceURL: subURL},
		{ID: "reject_reality_short", Protocol: "vless", Host: "198.51.100.21", Port: 443, UUID: validUUID, Security: "reality", PublicKey: "AQID"},
		{ID: "reject_reality_bad_b64", Protocol: "vless", Host: "198.51.100.22", Port: 443, UUID: validUUID, Security: "tls", PublicKey: "not!valid!key!"},

		// Keeps: valid Reality keys & mock empty Reality key
		{ID: "keep_reality_rawurl", Protocol: "vless", Host: "198.51.100.23", Port: 443, UUID: validUUID, Security: "reality", PublicKey: validRealityB64URL, SourceURL: subURL},
		{ID: "keep_reality_std", Protocol: "vless", Host: "198.51.100.24", Port: 443, UUID: validUUID, Security: "reality", PublicKey: validRealityB64StdPadded, SourceURL: subURL},
		{ID: "keep_reality_mock_empty", Protocol: "vless", Host: "198.51.100.25", Port: 443, UUID: "", Security: "reality", PublicKey: ""},

		// Rejects: real scraped ss/trojan with empty password
		{ID: "reject_ss_empty_pw", Protocol: "shadowsocks", Host: "198.51.100.26", Port: 8388, Method: "aes-256-gcm", SourceURL: subURL},
		{ID: "reject_trojan_empty_pw", Protocol: "trojan", Host: "198.51.100.27", Port: 443, SourceURL: subURL},

		// Keeps: scraped trojan with password/UUID, custom/mock trojan without password
		{ID: "keep_trojan_pw", Protocol: "trojan", Host: "198.51.100.28", Port: 443, Password: "secret", SourceURL: subURL},
		{ID: "keep_trojan_uuid_pw", Protocol: "trojan", Host: "198.51.100.29", Port: 443, UUID: "secret", SourceURL: subURL},
		{ID: "keep_trojan_mock", Protocol: "trojan", Host: "198.51.100.30", Port: 443},
	}

	got := filterDialableNodes(in)
	gotIDs := make(map[string]bool, len(got))
	for _, n := range got {
		gotIDs[n.ID] = true
	}

	wantKeep := []string{
		"keep_ss_128_gcm", "keep_ss_256_gcm", "keep_ss_ietf_cc", "keep_ss_cc", "keep_ss_mock_empty_method",
		"keep_vless_uuid", "keep_vmess_compact", "keep_vless_mock_empty", "keep_vless_mock_u", "keep_vmess_mock_uuid",
		"keep_reality_rawurl", "keep_reality_std", "keep_reality_mock_empty",
		"keep_trojan_pw", "keep_trojan_uuid_pw", "keep_trojan_mock",
	}
	wantReject := []string{
		"reject_ss_cfb", "reject_ss_rc4", "reject_ss_empty_method_scraped", "reject_ss_2022_bad",
		"reject_vless_digi", "reject_vless_tg", "reject_vmess_tg", "reject_vmess_fluffy", "reject_vless_short_scraped",
		"reject_reality_empty_scraped", "reject_reality_short", "reject_reality_bad_b64",
		"reject_ss_empty_pw", "reject_trojan_empty_pw",
	}

	for _, id := range wantKeep {
		if !gotIDs[id] {
			t.Fatalf("expected filterDialableNodes to keep %s, got=%v", id, gotIDs)
		}
	}
	for _, id := range wantReject {
		if gotIDs[id] {
			t.Fatalf("expected filterDialableNodes to reject %s", id)
		}
	}
}

func TestSampleSubscriptionCandidates_DeprioritizesCloudflareEdgeHosts(t *testing.T) {
	_ = setupIsolatedRouterConfig(t)
	src := "https://example.com/cf_mix.txt"
	var mix []harvester.ProxyNode
	for i := 0; i < 6; i++ {
		mix = append(mix,
			harvester.ProxyNode{ID: fmt.Sprintf("cf_104_%d", i), Protocol: "vless", Transport: "tcp", Host: fmt.Sprintf("104.18.1.%d", i+1), Port: 443, CountryCode: "DE", SourceURL: src},
			harvester.ProxyNode{ID: fmt.Sprintf("cf_172_%d", i), Protocol: "vless", Transport: "tcp", Host: fmt.Sprintf("172.64.2.%d", i+1), Port: 443, CountryCode: "US", SourceURL: src},
		)
	}
	for i := 0; i < 4; i++ {
		mix = append(mix,
			harvester.ProxyNode{ID: fmt.Sprintf("direct_de_%d", i), Protocol: "vless", Transport: "ws", Host: fmt.Sprintf("198.51.100.%d", 10+i), Port: 443, CountryCode: "DE", SourceURL: src},
			harvester.ProxyNode{ID: fmt.Sprintf("direct_us_%d", i), Protocol: "vmess", Transport: "tcp", Host: fmt.Sprintf("203.0.113.%d", 10+i), Port: 443, CountryCode: "US", SourceURL: src},
		)
	}

	sampled := sampleSubscriptionCandidates(mix, []string{src}, 8)
	if len(sampled) != 8 {
		t.Fatalf("expected 8 sampled nodes, got %d", len(sampled))
	}
	for _, n := range sampled {
		if isLikelyCloudflareEdgeHost(n.Host) {
			t.Fatalf("expected all 8 non-Cloudflare direct tunnels sampled ahead of Cloudflare edge stubs, got %+v", n)
		}
	}
}

func TestAndroidMaintainPoolOrWarmup_CooldownAndStaleReverifyGuard(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)

	var subHits atomic.Int32
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer subSrv.Close()

	if err := config.Update(func(c *config.AppConfig) {
		c.SubscriptionURLs = []string{subSrv.URL}
		c.BlacklistURLs = harvester.PriorityCountrySourceURLs()
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	now := time.Now()
	if !isRecentAndroidWorkingPoolForOS("android", now.Add(-5*time.Minute), 2, now) {
		t.Fatal("expected Android recent working pool true at 5m with 2 verified nodes")
	}
	if isRecentAndroidWorkingPoolForOS("android", now.Add(-5*time.Minute), 1, now) {
		t.Fatal("expected Android recent working pool false with <2 verified nodes")
	}
	if isRecentAndroidWorkingPoolForOS("android", now.Add(-6*time.Minute-time.Second), 5, now) {
		t.Fatal("expected Android recent working pool false after 6m expiry with <6 nodes")
	}
	if isRecentAndroidWorkingPoolForOS("windows", now.Add(-2*time.Minute), 5, now) {
		t.Fatal("expected desktop windows NOT to trigger Android 2-node working pool shortcut")
	}

	// Verify WarmupNodes Android helpers: concurrency caps, 8s probe timeout, raised wave caps.
	tuner := perf.Global()
	if got := warmupTCPPingConcurrencyForOS("android", tuner); got > 48 || got <= 0 {
		t.Fatalf("warmupTCPPingConcurrencyForOS(android) = %d, want in (0, 48]", got)
	}
	if got := warmupE2EConcurrencyForOS("android", tuner); got > 24 || got <= 0 {
		t.Fatalf("warmupE2EConcurrencyForOS(android) = %d, want in (0, 24]", got)
	}
	if got := mobileFriendlyDurationForOS("android", 5*time.Second, 8*time.Second); got != 8*time.Second {
		t.Fatalf("mobileFriendlyDurationForOS(android) = %v, want 8s", got)
	}
	if warmupWave0E2ECap != 420 || warmupHuntWaveE2ECap != 320 {
		t.Fatalf("unexpected wave caps: wave0=%d hunt=%d", warmupWave0E2ECap, warmupHuntWaveE2ECap)
	}

	deadPort := getUnusedTestPort(t)
	trueFlag := true
	makeScarcePool := func(count int) []harvester.ProxyNode {
		out := make([]harvester.ProxyNode, 0, count)
		ccs := []string{"DE", "NL", "FR", "US", "JP"}
		for i := 0; i < count; i++ {
			out = append(out, harvester.ProxyNode{
				ID:           fmt.Sprintf("scarce_%d", i),
				Protocol:     "socks5",
				Host:         "127.0.0.1",
				Port:         deadPort,
				CountryCode:  ccs[i%len(ccs)],
				IsAlive:      true,
				E2EVerified:  true,
				CFClean:      &trueFlag,
				GoogleClean:  &trueFlag,
				ClaudeClean:  &trueFlag,
				OpenAIClean:  &trueFlag,
				GeminiClean:  &trueFlag,
				UDPSupported: &trueFlag,
				PingMs:       120,
				SpeedMbps:    18,
				UploadMbps:   16,
			})
		}
		return out
	}

	// 1. On Android with 3 verified nodes (<= 5) and lastFullWarmupAt = 3m ago:
	// reverifyStaleVerifiedNodesForOS preserves all 3 nodes and MaintainPoolOrWarmup skips subscription storm!
	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes(makeScarcePool(3))
	rtr := NewRouter(pm, nil, nil, dir)
	origWarmup := time.Now().Add(-3 * time.Minute)
	rtr.warmupMu.Lock()
	rtr.lastFullWarmupAt = origWarmup
	rtr.warmupMu.Unlock()
	rtr.SetWarmupState(false, true, 100, "android-ready")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rtr.maintainPoolOrWarmupForOS(ctx, "android")
	if subHits.Load() != 0 {
		t.Fatalf("expected 0 subscription fetch hits on Android with 3 nodes <6m ago, got %d", subHits.Load())
	}
	if gotVerified := len(filterE2EVerifiedNodes(pm.GetNodes())); gotVerified != 3 {
		t.Fatalf("expected reverifyStaleVerifiedNodesForOS(android) not to demote <=5 scarce nodes, got %d verified", gotVerified)
	}

	// 2. Desktop Windows with 5 nodes (< 6) MUST still run full WarmupNodes (desktop behavior untouched).
	winCtx, winCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer winCancel()
	rtr.maintainPoolOrWarmupForOS(winCtx, "windows")
	if subHits.Load() == 0 {
		t.Fatal("expected Windows desktop with 5 nodes (<6) to invoke full WarmupNodes")
	}

	// 3. Android after 6m expiry with 3 nodes (< 6) runs full WarmupNodes again.
	beforeAndroidExpiry := subHits.Load()
	pm.SetNodes(makeScarcePool(3))
	rtr.warmupMu.Lock()
	rtr.lastFullWarmupAt = time.Now().Add(-7 * time.Minute)
	rtr.warmupMu.Unlock()
	expCtx, expCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer expCancel()
	rtr.maintainPoolOrWarmupForOS(expCtx, "android")
	if subHits.Load() <= beforeAndroidExpiry {
		t.Fatal("expected Android after >6m expiry with <6 nodes to run WarmupNodes")
	}
}

func TestProbeTransportTools_MASQUEFailureStreakBackoff(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)

	const testSNI = "consumer-masque.cloudflareclient.com"
	cert, rootCAs := generateRouterTestCert(t, testSNI)
	leafParsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	spkiB64 := base64.StdEncoding.EncodeToString(leafParsed.RawSubjectPublicKeyInfo)

	var regFailMode atomic.Bool
	regFailMode.Store(true)
	var regHits atomic.Int32
	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		regHits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		if regFailMode.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"masque-backoff-ok","token":"tok","config":{"peers":[{"public_key":"`+spkiB64+`","endpoint":{"v4":"127.0.0.1:443","ports":[443]}}],"interface":{"addresses":{"v4":"172.16.0.77"}}}}`)
	}))
	defer regSrv.Close()

	srvTLS := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequestClientCert,
	})
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", srvTLS, &quic.Config{
		EnableDatagrams: true,
		Allow0RTT:       true,
		MaxIdleTimeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("quic.ListenAddrEarly: %v", err)
	}
	h3Srv := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto != "connect-ip" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
		}),
	}
	srvDone := make(chan error, 1)
	go func() { srvDone <- h3Srv.ServeListener(ln) }()
	defer func() {
		_ = ln.Close()
		_ = h3Srv.Close()
		select {
		case <-srvDone:
		case <-time.After(2 * time.Second):
		}
	}()

	loopbackDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	rtr := NewRouter(nil, nil, nil, dir)
	rtr.tgwsRelay = nil // isolate MASQUE probe behavior
	regPool := x509.NewCertPool()
	regPool.AddCert(regSrv.Certificate())
	rtr.MASQUE().SetEndpointsForTest(ln.Addr().String(), regSrv.URL+"/v0a2158/reg", testSNI, rootCAs)
	rtr.MASQUE().SetHTTPClient(&http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: regPool},
		},
	})
	rtr.MASQUE().SetPhysicalBinders(
		loopbackDial,
		func(ctx context.Context, network string) (net.PacketConn, error) {
			return net.ListenPacket(network, "127.0.0.1:0")
		},
		nil,
		nil,
	)

	// Cancelled caller context must NOT count toward failure streak.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	rtr.ProbeTransportTools(canceledCtx)
	if rtr.masqueProbeFailStreak.Load() != 0 {
		t.Fatalf("expected cancelled context not to increment fail streak, got %d", rtr.masqueProbeFailStreak.Load())
	}

	// Failure #1: streak=1, no backoff wait yet.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rtr.ProbeTransportTools(ctx)
	if regHits.Load() != 1 || rtr.masqueProbeFailStreak.Load() != 1 || rtr.masqueProbeNextUnixNanos.Load() != 0 {
		t.Fatalf("after 1st failure: hits=%d streak=%d next=%d", regHits.Load(), rtr.masqueProbeFailStreak.Load(), rtr.masqueProbeNextUnixNanos.Load())
	}

	// Failure #2: streak=2 -> 5m backoff armed.
	before2 := time.Now()
	rtr.ProbeTransportTools(ctx)
	next2 := time.Unix(0, rtr.masqueProbeNextUnixNanos.Load())
	if regHits.Load() != 2 || rtr.masqueProbeFailStreak.Load() != 2 {
		t.Fatalf("after 2nd failure: hits=%d streak=%d", regHits.Load(), rtr.masqueProbeFailStreak.Load())
	}
	if delta := next2.Sub(before2); delta < 4*time.Minute+50*time.Second || delta > 5*time.Minute+10*time.Second {
		t.Fatalf("expected ~5m backoff after 2 consecutive failures, got %v", delta)
	}

	// Subsequent ProbeTransportTools calls inside backoff window MUST skip MASQUE dial attempts.
	rtr.ProbeTransportTools(ctx)
	rtr.ProbeTransportTools(ctx)
	if regHits.Load() != 2 {
		t.Fatalf("expected MASQUE probe skipped during 5m backoff, got %d hits", regHits.Load())
	}

	// Simulate backoff window expiry -> Failure #3 escalates backoff to 10m cap.
	rtr.masqueProbeNextUnixNanos.Store(time.Now().Add(-time.Second).UnixNano())
	before3 := time.Now()
	rtr.ProbeTransportTools(ctx)
	next3 := time.Unix(0, rtr.masqueProbeNextUnixNanos.Load())
	if regHits.Load() != 3 || rtr.masqueProbeFailStreak.Load() != 3 {
		t.Fatalf("after 3rd failure: hits=%d streak=%d", regHits.Load(), rtr.masqueProbeFailStreak.Load())
	}
	if delta := next3.Sub(before3); delta < 9*time.Minute+50*time.Second || delta > 10*time.Minute+10*time.Second {
		t.Fatalf("expected ~10m capped backoff after >=3 consecutive failures, got %v", delta)
	}

	// Once backoff expires and MASQUE succeeds, streak and backoff reset cleanly to 0.
	regFailMode.Store(false)
	rtr.masqueProbeNextUnixNanos.Store(time.Now().Add(-time.Second).UnixNano())
	rtr.ProbeTransportTools(ctx)
	if rtr.masqueProbeFailStreak.Load() != 0 || rtr.masqueProbeNextUnixNanos.Load() != 0 {
		t.Fatalf("expected MASQUE success to reset streak and backoff, got streak=%d next=%d",
			rtr.masqueProbeFailStreak.Load(), rtr.masqueProbeNextUnixNanos.Load())
	}
	if !rtr.MASQUE().Status().Ready {
		t.Fatalf("expected MASQUE Ready=true after successful ProbeTransportTools, err=%q", rtr.MASQUE().Status().LastError)
	}
	// Further immediate probe runs without backoff obstruction.
	if !rtr.shouldProbeMASQUE(time.Now()) {
		t.Fatal("expected shouldProbeMASQUE == true after reset")
	}
}

func TestWarmupNodes_DeadlineExceededWithVerifiedNodeStillSetsLastFullWarmupAt(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = fmt.Sscanf(pStr, "%d", &port)

	pm := manager.NewManager(DialPhysicalOrDirect)
	active := harvester.ProxyNode{
		ID: "de_active", Protocol: "socks5", Host: h, Port: port, CountryCode: "DE",
		IsAlive: true, E2EVerified: true, PingMs: 45,
	}
	pm.SetNodes([]harvester.ProxyNode{active})
	pm.SetActiveNode(&active)

	rtr := NewRouter(pm, nil, nil, dir)
	dlCtx, dlCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer dlCancel()
	rtr.WarmupNodes(dlCtx)

	rtr.warmupMu.RLock()
	stamped := rtr.lastFullWarmupAt
	rtr.warmupMu.RUnlock()
	if stamped.IsZero() {
		t.Fatal("expected DeadlineExceeded with active verified node to stamp lastFullWarmupAt so MaintainPoolOrWarmup does not loop infinitely")
	}

	rtrCanceled := NewRouter(pm, nil, nil, dir)
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	rtrCanceled.WarmupNodes(cCtx)
	rtrCanceled.warmupMu.RLock()
	canceledStamp := rtrCanceled.lastFullWarmupAt
	rtrCanceled.warmupMu.RUnlock()
	if !canceledStamp.IsZero() {
		t.Fatalf("expected explicit context.Canceled NOT to stamp lastFullWarmupAt, got %v", canceledStamp)
	}
}
