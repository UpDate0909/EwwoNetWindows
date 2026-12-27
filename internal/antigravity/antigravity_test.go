//go:build windows

package antigravity

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"

	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/tun"
)

func buildTestTLSClientHello(sni string) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)             // TLS 1.2
	body = append(body, make([]byte, 32)...)    // Random
	body = append(body, 0x00)                   // SessionID len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01) // CipherSuites
	body = append(body, 0x01, 0x00)             // CompressionMethods

	var exts []byte
	if sni != "" {
		sniBytes := []byte(sni)
		listLen := 1 + 2 + len(sniBytes)
		extLen := 2 + listLen
		exts = append(exts, 0x00, 0x00)
		exts = append(exts, byte(extLen>>8), byte(extLen))
		exts = append(exts, byte(listLen>>8), byte(listLen))
		exts = append(exts, 0x00)
		exts = append(exts, byte(len(sniBytes)>>8), byte(len(sniBytes)))
		exts = append(exts, sniBytes...)
	}
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, 0x16, 0x03, 0x01, byte(len(hs)>>8), byte(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestIsAIDomain_AnchoredMatching(t *testing.T) {
	for _, wantTrue := range []string{
		"cloudcode-pa.googleapis.com",
		"cloudcode-pa.googleapis.com.",
		"sub.cloudcode-pa.googleapis.com",
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"accounts.google.com",
		"www.googleapis.com",
		"googleusercontent.com",
		"lh3.googleusercontent.com",
		"antigravity-auto-updater-974169037036.us-central1.run.app",
		"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
		"google.com",
		"www.google.com",
		"translate.google.com",
		"play.google.com",
		"gstatic.com",
		"www.gstatic.com",
		"gemini.gstatic.com",
		"clients6.google.com",
		"waa-pa.clients6.google.com",
		"withgoogle.com",
		"csp.withgoogle.com",
		"g.co",
		"goo.gl",
		"accounts.youtube.com",
		"chatgpt.com",
		"api.openai.com",
		"bard.google.com",
		"notebooklm.google.com",
		"antigravity.google",
		"optimizationguide-pa.googleapis.com",
		"geller-pa.googleapis.com",
		"chromegemini-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"clientservices.googleapis.com",
	} {
		if !isAIDomain(wantTrue) {
			t.Errorf("expected isAIDomain(%q) == true", wantTrue)
		}
	}

	for _, wantFalse := range []string{
		"evil-cloudcode-pa.googleapis.com.attacker.com",
		"cloudcode-pa.googleapis.com.evil.org",
		"notchatgpt.com",
		"evil-gstatic.com",
		"gstatic.com.attacker.com",
		"notgoogle.com",
		"evil-google.com",
		"fakegoogleusercontent.com",
		"evil-clients6.google.com.attacker.com",
		"notwithgoogle.com",
		"notg.co",
		"notgoo.gl",
		"connectivitycheck.gstatic.com",
		"youtube.com",
		"www.youtube.com",
		"googlevideo.com",
		"rr1---sn-test.googlevideo.com",
		"c.youtube.com",
		"rr1---sn-test.c.youtube.com",
		"i.ytimg.com",
		"yt3.googleusercontent.com",
		"yt4.googleusercontent.com",
		"youtubei.googleapis.com",
		"youtube.googleapis.com",
		"jnn-pa.googleapis.com",
		"redirector.gvt1.com",
		"beacons.gcp.gvt2.com",
		"beacons2.gvt2.com",
		"beacons5.gvt3.com",
	} {
		if isAIDomain(wantFalse) {
			t.Errorf("expected isAIDomain(%q) == false (unanchored match or YouTube exclusion leak!)", wantFalse)
		}
	}

	nsSet := make(map[string]bool, len(agNRPTNamespaces))
	for _, ns := range agNRPTNamespaces {
		nsSet[ns] = true
	}
	for _, reqNS := range []string{
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"accounts.google.com",
		"www.googleapis.com",
		"googleusercontent.com",
		"lh3.googleusercontent.com",
		"antigravity-auto-updater-974169037036.us-central1.run.app",
		"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
		"google.com",
		"www.google.com",
		"translate.google.com",
		"play.google.com",
		"gstatic.com",
		"www.gstatic.com",
		"gemini.gstatic.com",
		"clients6.google.com",
		"waa-pa.clients6.google.com",
		"withgoogle.com",
		"csp.withgoogle.com",
		"g.co",
		"goo.gl",
		"accounts.youtube.com",
		"optimizationguide-pa.googleapis.com",
		"geller-pa.googleapis.com",
		"chromegemini-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"clientservices.googleapis.com",
	} {
		if !nsSet[reqNS] {
			t.Errorf("expected agNRPTNamespaces to include %q", reqNS)
		}
	}

	// Verify Engine's default IsGoogleAITarget aligns with unified Google/AI routing and excludes YouTube/Shorts.
	deps := normalizeEngineDeps(EngineDeps{})
	for _, h := range []string{
		"gemini.gstatic.com",
		"www.google.com",
		"translate.google.com",
		"waa-pa.clients6.google.com",
		"lh3.googleusercontent.com",
		"accounts.youtube.com",
		"optimizationguide-pa.googleapis.com",
		"geller-pa.googleapis.com",
		"chromegemini-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"clientservices.googleapis.com",
	} {
		if !deps.IsGoogleAITarget(h) {
			t.Errorf("expected IsGoogleAITarget(%q) == true", h)
		}
	}
	for _, h := range []string{"yt3.googleusercontent.com", "c.youtube.com", "googlevideo.com", "beacons2.gvt2.com", "redirector.gvt1.com", "connectivitycheck.gstatic.com"} {
		if deps.IsGoogleAITarget(h) {
			t.Errorf("expected IsGoogleAITarget(%q) == false", h)
		}
	}

	// EnsureNRPTRulesWithChecker(true) must return immediately without mutating OS NRPT when external tool is present.
	EnsureNRPTRulesWithChecker(true)
}

func TestShouldRemoveNRPTRule_CoexistsAndPreservesMainNRPT(t *testing.T) {
	if shouldRemoveNRPTRule("AG_UNLOCKER", "AG Unlocker", "127.0.0.53", true) {
		t.Fatal("must preserve external AG_UNLOCKER NRPT rule while external ag_dns is active")
	}
	if shouldRemoveNRPTRule("AG_UNLOCKER_NRPT_V2", "AG Unlocker", "127.0.0.53", true) {
		t.Fatal("must preserve external AG_UNLOCKER_NRPT_V2 NRPT rule while external ag_dns is active")
	}
	if !shouldRemoveNRPTRule("EWWONET_AG_NRPT", "EwwoNet AG chatgpt.com", "127.0.0.53", true) {
		t.Fatal("must clean EwwoNet's own EWWONET_AG_NRPT rule even when external ag_dns is active")
	}
	if !shouldRemoveNRPTRule("AG_UNLOCKER_NRPT_V2", "AG Unlocker", "127.0.0.53", false) {
		t.Fatal("must clean stale AG_UNLOCKER rule when external ag_dns is inactive")
	}
	// Crucial: sysproxy's general autonomous DNS rule uses EWWONET_NRPT / EwwoNet Autonomous DNS (Ewwo)
	// and MUST NOT be wiped by Antigravity NRPT cleanup!
	if shouldRemoveNRPTRule("EWWONET_NRPT", "EwwoNet Autonomous DNS (Ewwo)", "127.0.0.1", false) {
		t.Fatal("must preserve sysproxy EWWONET_NRPT rule")
	}
	if shouldRemoveNRPTRule("EWWONET_NRPT", "EwwoNet Autonomous DNS (Ewwo)", "127.0.0.1", true) {
		t.Fatal("must preserve sysproxy EWWONET_NRPT rule when external ag_dns is active")
	}
}

func TestIsExternalToolPresent_NoSelfDetectionLoop(t *testing.T) {
	if agCompatAddr != "127.0.0.1:53129" {
		t.Fatalf("agCompatAddr = %q, want 127.0.0.1:53129", agCompatAddr)
	}

	// Bind a real ephemeral listener to simulate compat listener port.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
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

	var extPresent atomic.Bool
	var fallbackProbed atomic.Int32

	eng := NewEngine()
	eng.addrCompat = ln.Addr().String()
	eng.compatProbeFn = func(addr string) bool {
		fallbackProbed.Add(1)
		conn, dErr := net.DialTimeout("tcp4", addr, 60*time.Millisecond)
		if dErr != nil {
			return false
		}
		_ = conn.Close()
		return true
	}
	eng.deps = normalizeEngineDeps(EngineDeps{
		ExternalAGActive: func() bool {
			return extPresent.Load()
		},
	})

	// 1. When compat listener is NOT active, fallback probes compat port -> detects external tool.
	if !eng.IsExternalToolPresent() {
		t.Fatal("expected IsExternalToolPresent=true when compat inactive and port listening")
	}
	if fallbackProbed.Load() != 1 {
		t.Fatalf("expected fallback probe to run when compat inactive, got %d", fallbackProbed.Load())
	}

	// 2. When compat listener IS active and ExternalAGActive is false -> MUST NOT probe 53129 (prevents self-detect loop!).
	eng.mu.Lock()
	eng.isRunning = true
	eng.isShieldActive = true
	eng.compatActive = true
	eng.tcpCompat = ln
	eng.mu.Unlock()

	if eng.IsExternalToolPresent() {
		t.Fatal("self-detect loop bug: IsExternalToolPresent returned true when compat listener is active and ExternalAGActive is false")
	}
	if fallbackProbed.Load() != 1 {
		t.Fatalf("fallback port probe MUST NOT execute when compat listener is active (got %d probes)", fallbackProbed.Load())
	}

	// 3. When ExternalAGActive turns true while compat is active -> IsExternalToolPresent MUST return true!
	extPresent.Store(true)
	if !eng.IsExternalToolPresent() {
		t.Fatal("expected IsExternalToolPresent=true when injected ExternalAGActive reports true")
	}
}

func TestShieldManagedEnv_PreservesPreExistingUserAGLSProxy(t *testing.T) {
	sanitized := strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(t.Name())
	subKey := fmt.Sprintf(`Software\EwwoNet_Test_%d_%s`, os.Getpid(), sanitized)
	k, _, err := registry.CreateKey(registry.CURRENT_USER, subKey, registry.ALL_ACCESS)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	_ = k.SetStringValue("AG_LS_PROXY", "http://127.0.0.1:7777")
	_ = k.Close()
	defer func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, subKey)
	}()

	readVal := func(name string) (string, bool) {
		rk, oErr := registry.OpenKey(registry.CURRENT_USER, subKey, registry.QUERY_VALUE)
		if oErr != nil {
			return "", false
		}
		defer rk.Close()
		v, _, gErr := rk.GetStringValue(name)
		if gErr != nil {
			return "", false
		}
		return v, true
	}

	// Case 1: Pre-existing AG_LS_PROXY with ShouldManageEnv=false -> Stop() MUST NOT wipe it.
	eng1 := NewEngine()
	eng1.envRegRoot = registry.CURRENT_USER
	eng1.envRegSubKey = subKey
	eng1.disableBroadcast = true
	eng1.disableOSNRPT = true
	eng1.supervisorTick = 20 * time.Millisecond
	eng1.addrSNI443 = "127.0.0.1:0"
	eng1.addrHTTP80 = "127.0.0.1:0"
	eng1.addrCloud443 = "127.0.0.1:0"
	eng1.addrDaily443 = "127.0.0.1:0"
	eng1.addrAICode443 = "127.0.0.1:0"
	eng1.addrCompat = "127.0.0.1:0"
	eng1.addrDNS53 = "127.0.0.1:0"

	eng1.Start(9090, EngineDeps{
		ExternalAGActive:   func() bool { return false },
		ShouldEnableShield: func() bool { return true },
		ShouldManageEnv:    func() bool { return false },
	})
	time.Sleep(60 * time.Millisecond)
	eng1.Stop()

	if eng1.IsShieldManagedEnv() {
		t.Fatal("expected shieldManagedEnv=false when ShouldManageEnv=false")
	}
	if v, ok := readVal("AG_LS_PROXY"); !ok || v != "http://127.0.0.1:7777" {
		t.Fatalf("pre-existing AG_LS_PROXY wiped! got (%q, %v)", v, ok)
	}

	// Case 2: ShouldManageEnv=true sets ONLY AG_LS_PROXY (never polluting HTTP_PROXY/HTTPS_PROXY),
	// cleans any stale EwwoNet 127.0.0.1:9090 HTTP_PROXY/HTTPS_PROXY (preserving unrelated external proxy),
	// and Stop()/cleanupEnvironment() removes AG_LS_PROXY cleanly.
	k2, _, k2Err := registry.CreateKey(registry.CURRENT_USER, subKey, registry.ALL_ACCESS)
	if k2Err != nil {
		t.Fatalf("CreateKey stale check: %v", k2Err)
	}
	_ = k2.SetStringValue("HTTP_PROXY", "http://127.0.0.1:9090")
	_ = k2.SetStringValue("HTTPS_PROXY", "http://10.20.30.40:8080")
	_ = k2.Close()

	eng2 := NewEngine()
	eng2.envRegRoot = registry.CURRENT_USER
	eng2.envRegSubKey = subKey
	eng2.disableBroadcast = true
	eng2.disableOSNRPT = true
	eng2.configureEnvironment(9090)

	if !eng2.IsShieldManagedEnv() {
		t.Fatal("expected shieldManagedEnv=true after configureEnvironment")
	}
	if v, ok := readVal("AG_LS_PROXY"); !ok || v != "http://127.0.0.1:9090" {
		t.Fatalf("expected AG_LS_PROXY=http://127.0.0.1:9090, got (%q, %v)", v, ok)
	}
	if v, ok := readVal("HTTP_PROXY"); ok {
		t.Fatalf("expected stale EwwoNet HTTP_PROXY removed and never written globally, got %q", v)
	}
	if v, ok := readVal("HTTPS_PROXY"); !ok || v != "http://10.20.30.40:8080" {
		t.Fatalf("expected non-EwwoNet external HTTPS_PROXY preserved, got (%q, %v)", v, ok)
	}
	eng2.cleanupEnvironment()
	if eng2.IsShieldManagedEnv() {
		t.Fatal("expected shieldManagedEnv=false after cleanupEnvironment")
	}
	if v, ok := readVal("AG_LS_PROXY"); ok {
		t.Fatalf("expected AG_LS_PROXY deleted on cleanup, still got %q", v)
	}
	if v, ok := readVal("HTTPS_PROXY"); !ok || v != "http://10.20.30.40:8080" {
		t.Fatalf("expected non-EwwoNet external HTTPS_PROXY still preserved after cleanup, got (%q, %v)", v, ok)
	}

	// Verify startup cleanupStaleLoopbackProxyEnvAt removes leftover EwwoNet 9090 HTTP_PROXY/HTTPS_PROXY
	// while keeping external AG_LS_PROXY (:53129) untouched when clearAGLS=false.
	k3, _, _ := registry.CreateKey(registry.CURRENT_USER, subKey, registry.ALL_ACCESS)
	_ = k3.SetStringValue("HTTP_PROXY", "http://127.0.0.1:9090")
	_ = k3.SetStringValue("AG_LS_PROXY", "http://127.0.0.1:53129")
	_ = k3.Close()
	cleanupStaleLoopbackProxyEnvAt(registry.CURRENT_USER, subKey, 9090, false, false)
	if v, ok := readVal("HTTP_PROXY"); ok {
		t.Fatalf("expected stale HTTP_PROXY=127.0.0.1:9090 cleared by startup cleaner, got %q", v)
	}
	if v, ok := readVal("AG_LS_PROXY"); !ok || v != "http://127.0.0.1:53129" {
		t.Fatalf("expected external AG_LS_PROXY=127.0.0.1:53129 preserved, got (%q, %v)", v, ok)
	}
}

func TestStopShieldInternal_ExitsDNSResponderWithoutSpinOrLeak(t *testing.T) {
	addr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("resolve udp: %v", err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}

	stopCh := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	wg := &sync.WaitGroup{}
	wg.Add(1)

	eng := &Engine{
		isRunning:      true,
		isShieldActive: true,
		dnsConn:        conn,
		shieldStopCh:   stopCh,
		shieldCtx:      ctx,
		shieldCancel:   cancel,
		shieldWg:       wg,
	}
	eng.shouldServeShieldDNS.Store(true)

	go func() {
		defer wg.Done()
		eng.serveDNSPackets(ctx, conn, stopCh)
	}()

	// Send real AI DNS query and non-AI DNS query through serveDNSPackets.
	var nonAICalled atomic.Int32
	eng.mu.Lock()
	eng.deps.LookupDNS = func(q []byte) []byte {
		nonAICalled.Add(1)
		resp, _ := dns.BuildDNSResponseA(q, net.IPv4(93, 184, 216, 34), 60)
		return resp
	}
	eng.mu.Unlock()

	clientUDP, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer clientUDP.Close()

	// Query AI domain -> 127.65.71.2
	_, _ = clientUDP.Write(dns.BuildDNSQuery(0x1111, "daily-cloudcode-pa.googleapis.com", dns.TypeA))
	_ = clientUDP.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 512)
	rn, err := clientUDP.Read(buf)
	if err != nil {
		t.Fatalf("read AI DNS response: %v", err)
	}
	ips, _ := dns.ExtractAnswerIPs(buf[:rn])
	if len(ips) == 0 || ips[0].String() != "127.65.71.2" {
		t.Fatalf("expected 127.65.71.2 for daily-cloudcode-pa, got %v", ips)
	}

	// Query sandbox, updater, and unified gstatic/Google AI domains -> 127.65.0.1 without hitting LookupDNS
	for idx, aiHost := range []string{
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"antigravity-auto-updater-974169037036.us-central1.run.app",
		"www.gstatic.com",
		"gemini.gstatic.com",
		"www.google.com",
		"waa-pa.clients6.google.com",
	} {
		_, _ = clientUDP.Write(dns.BuildDNSQuery(uint16(0x1200+idx), aiHost, dns.TypeA))
		_ = clientUDP.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		rnAI, rErr := clientUDP.Read(buf)
		if rErr != nil {
			t.Fatalf("read AI DNS response for %s: %v", aiHost, rErr)
		}
		aiIPs, _ := dns.ExtractAnswerIPs(buf[:rnAI])
		if len(aiIPs) == 0 || aiIPs[0].String() != "127.65.0.1" {
			t.Fatalf("expected 127.65.0.1 for %s, got %v", aiHost, aiIPs)
		}
	}
	if nonAICalled.Load() != 0 {
		t.Fatalf("expected AI domains handled locally without LookupDNS, got calls=%d", nonAICalled.Load())
	}

	// Query non-AI & excluded YouTube media/beacon domains -> forwarded to LookupDNS
	for idx, nonAIHost := range []string{"example.com", "yt3.googleusercontent.com", "beacons2.gvt2.com"} {
		_, _ = clientUDP.Write(dns.BuildDNSQuery(uint16(0x2222+idx), nonAIHost, dns.TypeA))
		_ = clientUDP.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		rn2, rErr := clientUDP.Read(buf)
		if rErr != nil {
			t.Fatalf("read non-AI DNS response for %s: %v", nonAIHost, rErr)
		}
		ips2, _ := dns.ExtractAnswerIPs(buf[:rn2])
		if len(ips2) == 0 || ips2[0].String() != "93.184.216.34" {
			t.Fatalf("expected LookupDNS response 93.184.216.34 for %s, got %v", nonAIHost, ips2)
		}
	}
	if nonAICalled.Load() != 3 {
		t.Fatalf("expected 3 LookupDNS calls for non-AI/YouTube hosts, got calls=%d", nonAICalled.Load())
	}

	// Once shouldServeShieldDNS is cleared (prior to NRPT/env cleanup), serveDNSPackets MUST NOT
	// return 127.65.71.x for AI domains and must forward to LookupDNS instead.
	eng.shouldServeShieldDNS.Store(false)
	_, _ = clientUDP.Write(dns.BuildDNSQuery(0x3333, "daily-cloudcode-pa.googleapis.com", dns.TypeA))
	_ = clientUDP.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	rn3, rErr3 := clientUDP.Read(buf)
	if rErr3 != nil {
		t.Fatalf("read DNS response after shouldServeShieldDNS=false: %v", rErr3)
	}
	ips3, _ := dns.ExtractAnswerIPs(buf[:rn3])
	if len(ips3) == 0 || ips3[0].String() != "93.184.216.34" {
		t.Fatalf("expected LookupDNS fallback 93.184.216.34 when shouldServeShieldDNS=false, got %v", ips3)
	}
	if nonAICalled.Load() != 4 {
		t.Fatalf("expected LookupDNS call count=4, got %d", nonAICalled.Load())
	}

	eng.mu.Lock()
	waitFn := eng.stopShieldInternalLocked()
	eng.mu.Unlock()

	done := make(chan struct{})
	go func() {
		waitFn()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("serveDNSPackets did not exit cleanly after stopShieldInternalLocked")
	}
}

func TestCompatProxyAndSNIDispatcher_NoSelfLoopAndCleanStop(t *testing.T) {
	backendHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-For") != "" {
			http.Error(w, "privacy header leaked", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "compat-ok:"+r.Host)
	}))
	defer backendHTTP.Close()
	backendAddr := strings.TrimPrefix(backendHTTP.URL, "http://")

	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var dialCalls atomic.Int32
	var seenSNI atomic.Value
	eng := NewEngine()
	eng.disableBroadcast = true
	eng.disableOSNRPT = true
	eng.supervisorTick = 25 * time.Millisecond
	eng.addrSNI443 = "127.0.0.1:0"
	eng.addrHTTP80 = "127.0.0.1:0"
	eng.addrCloud443 = "127.0.0.1:0"
	eng.addrDaily443 = "127.0.0.1:0"
	eng.addrAICode443 = "127.0.0.1:0"
	eng.addrCompat = "127.0.0.1:0"
	eng.addrDNS53 = "127.0.0.1:0"

	eng.Start(9090, EngineDeps{
		ExternalAGActive:   func() bool { return false },
		ShouldEnableShield: func() bool { return true },
		ShouldManageEnv:    func() bool { return false },
		ExtractSNI:         tun.ExtractSNI,
		DialAI: func(ctx context.Context, host string, port int, initialHello []byte, isGoogleAI bool) (net.Conn, string, error) {
			dialCalls.Add(1)
			if len(initialHello) > 0 {
				seenSNI.Store(host)
				c, dErr := (&net.Dialer{}).DialContext(ctx, "tcp4", echoLn.Addr().String())
				if dErr != nil {
					return nil, "", dErr
				}
				if _, wErr := c.Write(initialHello); wErr != nil {
					_ = c.Close()
					return nil, "", wErr
				}
				return c, "test-sni-egress", nil
			}
			if port == 80 {
				c, dErr := (&net.Dialer{}).DialContext(ctx, "tcp4", backendAddr)
				return c, "test-http-egress", dErr
			}
			c, dErr := (&net.Dialer{}).DialContext(ctx, "tcp4", echoLn.Addr().String())
			return c, "test-connect-egress", dErr
		},
	})

	// Wait until compat + SNI listeners are bound.
	var compatAddr, sniAddr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eng.mu.Lock()
		if eng.tcpCompat != nil {
			compatAddr = eng.tcpCompat.Addr().String()
		}
		if eng.tcpSNI != nil {
			sniAddr = eng.tcpSNI.Addr().String()
		}
		eng.mu.Unlock()
		if compatAddr != "" && sniAddr != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if compatAddr == "" || sniAddr == "" {
		eng.Stop()
		t.Fatalf("listeners did not bind in time: compat=%q sni=%q", compatAddr, sniAddr)
	}

	// 1. Self-loop protection: CONNECT to compat listener's own address MUST be rejected (403) without calling DialAI.
	selfConn, err := net.DialTimeout("tcp4", compatAddr, time.Second)
	if err != nil {
		t.Fatalf("dial compat self: %v", err)
	}
	_, _ = fmt.Fprintf(selfConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", compatAddr, compatAddr)
	selfResp, err := http.ReadResponse(bufio.NewReader(selfConn), nil)
	_ = selfConn.Close()
	if err != nil || selfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for self-loop CONNECT, got err=%v status=%v", err, selfResp)
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("DialAI must NOT be called for self-loop target, got %d calls", dialCalls.Load())
	}

	// 2. CONNECT tunnel forwarding through compat listener.
	cConn, err := net.DialTimeout("tcp4", compatAddr, time.Second)
	if err != nil {
		t.Fatalf("dial compat connect: %v", err)
	}
	_, _ = io.WriteString(cConn, "CONNECT cloudcode-pa.googleapis.com:443 HTTP/1.1\r\nHost: cloudcode-pa.googleapis.com:443\r\n\r\n")
	br := bufio.NewReader(cConn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		_ = cConn.Close()
		t.Fatalf("expected 200 Connection Established, got err=%v resp=%v", err, cResp)
	}
	_, _ = io.WriteString(cConn, "hello-ag-tunnel")
	echoBuf := make([]byte, len("hello-ag-tunnel"))
	_ = cConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(br, echoBuf); err != nil || string(echoBuf) != "hello-ag-tunnel" {
		_ = cConn.Close()
		t.Fatalf("expected echoed tunnel payload, got %q err=%v", string(echoBuf), err)
	}
	_ = cConn.Close()

	// 3. Plain HTTP proxy forwarding via compat listener + privacy header stripping.
	proxyURL, _ := url.Parse("http://" + compatAddr)
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   2 * time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, "http://daily-cloudcode-pa.googleapis.com/ping", nil)
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	httpResp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("plain HTTP proxy request failed: %v", err)
	}
	body, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || string(body) != "compat-ok:daily-cloudcode-pa.googleapis.com" {
		t.Fatalf("unexpected plain HTTP proxy response: status=%d body=%q", httpResp.StatusCode, string(body))
	}

	// 4. SNI dispatcher extracts SNI from TLS ClientHello and relays via DialAI.
	sniConn, err := net.DialTimeout("tcp4", sniAddr, time.Second)
	if err != nil {
		t.Fatalf("dial sni: %v", err)
	}
	hello := buildTestTLSClientHello("claude.ai")
	_, _ = sniConn.Write(hello)
	echoHello := make([]byte, len(hello))
	_ = sniConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(sniConn, echoHello); err != nil {
		_ = sniConn.Close()
		t.Fatalf("read sni echo: %v", err)
	}
	_ = sniConn.Close()
	if got, _ := seenSNI.Load().(string); got != "claude.ai" {
		t.Fatalf("expected SNI claude.ai, got %q", got)
	}

	// 5. Stop() completes promptly with zero goroutine leaks.
	done := make(chan struct{})
	go func() {
		eng.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Engine.Stop timed out")
	}
	if eng.IsRunning() || eng.IsShieldActive() || eng.IsCompatListenerActive() {
		t.Fatal("expected all engine/shield/compat states false after Stop")
	}
}

func TestSupervisor_ExternalCoexistenceAndShieldRecovery(t *testing.T) {
	var extActive atomic.Bool
	eng := NewEngine()
	eng.disableBroadcast = true
	eng.disableOSNRPT = true
	eng.supervisorTick = 20 * time.Millisecond
	eng.addrSNI443 = "127.0.0.1:0"
	eng.addrHTTP80 = "127.0.0.1:0"
	eng.addrCloud443 = "127.0.0.1:0"
	eng.addrDaily443 = "127.0.0.1:0"
	eng.addrAICode443 = "127.0.0.1:0"
	eng.addrCompat = "127.0.0.1:0"
	eng.addrDNS53 = "127.0.0.1:0"

	eng.Start(9090, EngineDeps{
		ExternalAGActive:   func() bool { return extActive.Load() },
		ShouldEnableShield: func() bool { return true },
		ShouldManageEnv:    func() bool { return false },
	})
	defer eng.Stop()

	waitForShield := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if eng.IsShieldActive() == want && eng.IsCompatListenerActive() == want {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for shieldActive=%v (got shield=%v compat=%v)", want, eng.IsShieldActive(), eng.IsCompatListenerActive())
	}

	// 1. Standalone mode: shield activates and compat listener binds without self-detecting.
	waitForShield(true)
	time.Sleep(80 * time.Millisecond)
	if !eng.IsShieldActive() || !eng.IsCompatListenerActive() {
		t.Fatal("shield must stay active across supervisor ticks when external tool is absent")
	}

	// 2. External ag_dns appears: shield yields cleanly.
	extActive.Store(true)
	waitForShield(false)

	// 3. External ag_dns exits: autonomous shield resumes automatically.
	extActive.Store(false)
	waitForShield(true)
}

func TestNRPTNamespacesAndDiagLogging(t *testing.T) {
	seen := make(map[string]int, len(agNRPTNamespaces))
	for _, ns := range agNRPTNamespaces {
		seen[ns]++
		if seen[ns] > 1 {
			t.Fatalf("duplicate namespace %q in agNRPTNamespaces", ns)
		}
	}

	requiredNew := []string{
		"generativelanguage.googleapis.com",
		"aiplatform.googleapis.com",
		"cloudresourcemanager.googleapis.com",
		"storage.googleapis.com",
		"edgedl.me.gvt1.com",
		"apis.google.com",
		"myaccount.google.com",
		"oauthaccountmanager.googleapis.com",
		"waa-pa.googleapis.com",
		"fonts.googleapis.com",
		"play.googleapis.com",
		"signaler-pa.clients6.google.com",
		"makersuite.google.com",
		"optimizationguide-pa.googleapis.com",
		"geller-pa.googleapis.com",
		"chromegemini-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"clientservices.googleapis.com",
	}
	deps := normalizeEngineDeps(EngineDeps{})
	for _, ns := range requiredNew {
		if seen[ns] != 1 {
			t.Fatalf("expected agNRPTNamespaces to contain %q once, got %d", ns, seen[ns])
		}
		if !isAIDomain(ns) {
			t.Fatalf("expected isAIDomain(%q) == true", ns)
		}
		if !deps.IsGoogleAITarget(ns) {
			t.Fatalf("expected IsGoogleAITarget(%q) == true", ns)
		}
	}
	if !deps.IsGoogleAITarget("142.250.74.14") {
		t.Fatal("expected IsGoogleAITarget to match raw Google IP 142.250.74.14")
	}

	// Verify compat proxy dial failure logs via diag.Log before returning 502,
	// and shield transitions log via diag.Log.
	diag.Clear()
	var extActive atomic.Bool
	eng := NewEngine()
	eng.disableBroadcast = true
	eng.disableOSNRPT = true
	eng.supervisorTick = 20 * time.Millisecond
	eng.addrSNI443 = "127.0.0.1:0"
	eng.addrHTTP80 = "127.0.0.1:0"
	eng.addrCloud443 = "127.0.0.1:0"
	eng.addrDaily443 = "127.0.0.1:0"
	eng.addrAICode443 = "127.0.0.1:0"
	eng.addrCompat = "127.0.0.1:0"
	eng.addrDNS53 = "127.0.0.1:0"

	eng.Start(9090, EngineDeps{
		ExternalAGActive:   func() bool { return extActive.Load() },
		ShouldEnableShield: func() bool { return true },
		ShouldManageEnv:    func() bool { return false },
		DialAI: func(ctx context.Context, host string, port int, initialHello []byte, isGoogleAI bool) (net.Conn, string, error) {
			return nil, "", fmt.Errorf("simulated upstream failure for %s:%d", host, port)
		},
	})
	defer eng.Stop()

	var compatAddr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eng.mu.Lock()
		if eng.tcpCompat != nil {
			compatAddr = eng.tcpCompat.Addr().String()
		}
		eng.mu.Unlock()
		if compatAddr != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if compatAddr == "" {
		t.Fatal("compat listener did not start in time")
	}

	cConn, err := net.DialTimeout("tcp4", compatAddr, time.Second)
	if err != nil {
		t.Fatalf("dial compat: %v", err)
	}
	_, _ = io.WriteString(cConn, "CONNECT generativelanguage.googleapis.com:443 HTTP/1.1\r\nHost: generativelanguage.googleapis.com:443\r\n\r\n")
	resp, rErr := http.ReadResponse(bufio.NewReader(cConn), &http.Request{Method: http.MethodConnect})
	_ = cConn.Close()
	if rErr != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway on DialAI error, got err=%v resp=%v", rErr, resp)
	}

	// Trigger external takeover transition log.
	extActive.Store(true)
	waitOff := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitOff) && eng.IsShieldActive() {
		time.Sleep(15 * time.Millisecond)
	}
	if eng.IsShieldActive() {
		t.Fatal("expected shield to yield when ExternalAGActive became true")
	}

	lines := strings.Join(diag.GetLines(), "\n")
	if !strings.Contains(lines, "activating autonomous internal Antigravity shield") {
		t.Fatalf("expected shield activation diag log, got:\n%s", lines)
	}
	if !strings.Contains(lines, "External ag_dns detected; releasing shield ports") {
		t.Fatalf("expected external ag_dns release diag log, got:\n%s", lines)
	}
	if !strings.Contains(lines, "Compat proxy dial generativelanguage.googleapis.com:443 failed:") {
		t.Fatalf("expected compat dial failure diag log, got:\n%s", lines)
	}
}

func TestHandleSNIConn_RejectsWhenShieldDisabled(t *testing.T) {
	diag.Clear()

	var shieldEnabled atomic.Bool
	shieldEnabled.Store(true)
	var dialCalls atomic.Int32

	eng := NewEngine()
	eng.disableBroadcast = true
	eng.disableOSNRPT = true
	eng.supervisorTick = 30 * time.Second
	eng.addrSNI443 = "127.0.0.1:0"
	eng.addrHTTP80 = "127.0.0.1:0"
	eng.addrCloud443 = "127.0.0.1:0"
	eng.addrDaily443 = "127.0.0.1:0"
	eng.addrAICode443 = "127.0.0.1:0"
	eng.addrCompat = "127.0.0.1:0"
	eng.addrDNS53 = "127.0.0.1:0"

	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	eng.Start(9090, EngineDeps{
		ExternalAGActive:   func() bool { return false },
		ShouldEnableShield: func() bool { return shieldEnabled.Load() },
		ShouldManageEnv:    func() bool { return false },
		ExtractSNI:         tun.ExtractSNI,
		DialAI: func(ctx context.Context, host string, port int, initialHello []byte, isGoogleAI bool) (net.Conn, string, error) {
			dialCalls.Add(1)
			c, dErr := (&net.Dialer{}).DialContext(ctx, "tcp4", echoLn.Addr().String())
			if dErr != nil {
				return nil, "", dErr
			}
			if _, wErr := c.Write(initialHello); wErr != nil {
				_ = c.Close()
				return nil, "", wErr
			}
			return c, "test-egress", nil
		},
	})
	defer eng.Stop()

	var sniAddr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eng.mu.Lock()
		if eng.tcpSNI != nil {
			sniAddr = eng.tcpSNI.Addr().String()
		}
		eng.mu.Unlock()
		if sniAddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sniAddr == "" {
		t.Fatal("tcpSNI listener did not bind in time")
	}

	// Flip shield disabled -> handleSNIConn MUST reject without calling DialAI.
	shieldEnabled.Store(false)
	for _, host := range []string{"daily-cloudcode-pa.googleapis.com", "chatgpt.com"} {
		c, dErr := net.DialTimeout("tcp4", sniAddr, time.Second)
		if dErr != nil {
			t.Fatalf("dial sni (%s): %v", host, dErr)
		}
		_, _ = c.Write(buildTestTLSClientHello(host))
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 16)
		rn, rErr := c.Read(buf)
		_ = c.Close()
		if rn != 0 || rErr == nil {
			t.Fatalf("expected closed/rejected conn when shield disabled for %s, got rn=%d err=%v", host, rn, rErr)
		}
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("expected 0 DialAI calls when ShouldEnableShield returns false, got %d", dialCalls.Load())
	}

	// Re-enable shield -> SNI dispatcher relays and emits enriched SNI-DISPATCH diagnostics.
	shieldEnabled.Store(true)
	c2, err := net.DialTimeout("tcp4", sniAddr, time.Second)
	if err != nil {
		t.Fatalf("dial sni enabled: %v", err)
	}
	hello := buildTestTLSClientHello("daily-cloudcode-pa.googleapis.com")
	_, _ = c2.Write(hello)
	echo := make([]byte, len(hello))
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(c2, echo); err != nil {
		_ = c2.Close()
		t.Fatalf("expected SNI echo when shield enabled, got %v", err)
	}
	_ = c2.Close()
	if dialCalls.Load() != 1 {
		t.Fatalf("expected 1 DialAI call when shield re-enabled, got %d", dialCalls.Load())
	}

	logs := strings.Join(diag.GetLines(), "\n")
	if !strings.Contains(logs, "dial rejected: shield/master disabled") {
		t.Fatalf("expected rejection log in diag, got:\n%s", logs)
	}
	if !strings.Contains(logs, "[SNI-DISPATCH]") || !strings.Contains(logs, "googleAI=true") {
		t.Fatalf("expected enriched SNI-DISPATCH log, got:\n%s", logs)
	}
}

func TestEngineReconcile_StopsShieldImmediatelyWithoutWaitingForTicker(t *testing.T) {
	var shieldEnabled atomic.Bool
	shieldEnabled.Store(true)

	eng := NewEngine()
	eng.disableBroadcast = true
	eng.disableOSNRPT = true
	eng.supervisorTick = 30 * time.Second
	eng.addrSNI443 = "127.0.0.1:0"
	eng.addrHTTP80 = "127.0.0.1:0"
	eng.addrCloud443 = "127.0.0.1:0"
	eng.addrDaily443 = "127.0.0.1:0"
	eng.addrAICode443 = "127.0.0.1:0"
	eng.addrCompat = "127.0.0.1:0"
	eng.addrDNS53 = "127.0.0.1:0"

	eng.Start(9090, EngineDeps{
		ExternalAGActive:   func() bool { return false },
		ShouldEnableShield: func() bool { return shieldEnabled.Load() },
		ShouldManageEnv:    func() bool { return false },
	})
	defer eng.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if eng.IsShieldActive() && eng.IsCompatListenerActive() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !eng.IsShieldActive() || !eng.IsCompatListenerActive() {
		t.Fatalf("shield did not start initially (shield=%v compat=%v)", eng.IsShieldActive(), eng.IsCompatListenerActive())
	}

	// Disable shield and invoke Reconcile(): must stop shield immediately without waiting 30s ticker.
	shieldEnabled.Store(false)
	start := time.Now()
	eng.Reconcile()
	elapsed := time.Since(start)
	if eng.IsShieldActive() || eng.IsCompatListenerActive() {
		t.Fatalf("expected shield and compat stopped immediately after Reconcile (shield=%v compat=%v)",
			eng.IsShieldActive(), eng.IsCompatListenerActive())
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Reconcile took too long: %v", elapsed)
	}
}

func deleteNRPTTestRegTree(root registry.Key, path string) {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err == nil {
		names, _ := k.ReadSubKeyNames(-1)
		_ = k.Close()
		for _, sub := range names {
			deleteNRPTTestRegTree(root, path+`\`+sub)
		}
	}
	_ = registry.DeleteKey(root, path)
}

func TestEnsureNRPTRulesWithEnv_AtomicSingleRuleOrderingIdempotencyAndCleanup(t *testing.T) {
	parentPath := fmt.Sprintf(`Software\EwwoNet_NRPT_Test_%d_%s`, os.Getpid(), strings.ReplaceAll(t.Name(), "/", "_"))
	t.Cleanup(func() {
		deleteNRPTTestRegTree(registry.CURRENT_USER, parentPath)
	})

	// Seed two legacy per-domain EwwoNet AG keys + one unrelated corporate key.
	for _, legacy := range []string{"{LEGACY-AG-01}", "{LEGACY-AG-02}"} {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, parentPath+`\`+legacy, registry.SET_VALUE)
		if err != nil {
			t.Fatalf("create legacy AG key %s: %v", legacy, err)
		}
		_ = k.SetStringValue("Comment", agNRPTComment)
		_ = k.SetStringValue("DisplayName", agNRPTDisplayPref+"Legacy")
		_ = k.SetStringsValue("Name", []string{"googleapis.com"})
		_ = k.SetDWordValue("Version", 2)
		_ = k.Close()
	}
	corpKey := "{CORP-KEEP-01}"
	if k, _, err := registry.CreateKey(registry.CURRENT_USER, parentPath+`\`+corpKey, registry.SET_VALUE); err != nil {
		t.Fatalf("create corp key: %v", err)
	} else {
		_ = k.SetStringValue("Comment", "CORP_POLICY")
		_ = k.SetStringValue("DisplayName", "Corp NRPT")
		_ = k.SetStringsValue("Name", []string{"corp.local"})
		_ = k.SetDWordValue("Version", 2)
		_ = k.Close()
	}

	var beforeVersionCalls int
	var flushes int
	env := nrptEnv{
		root:         registry.CURRENT_USER,
		parentSubKey: parentPath,
		flushDNS: func() error {
			flushes++
			return nil
		},
		removeNRPTPS: func(context.Context, bool) error { return nil },
		beforeSetVersion: func(ruleKeyPath string) {
			beforeVersionCalls++
			k, err := registry.OpenKey(registry.CURRENT_USER, ruleKeyPath, registry.QUERY_VALUE)
			if err != nil {
				t.Fatalf("beforeSetVersion open key: %v", err)
			}
			defer k.Close()
			if _, _, vErr := k.GetIntegerValue("Version"); vErr == nil {
				t.Fatal("Version DWORD must be written LAST after all other NRPT schema values")
			}
			if srv, _, sErr := k.GetStringValue("GenericDNSServers"); sErr != nil || srv != agNRPTDNSServer {
				t.Fatalf("GenericDNSServers not written before Version: srv=%q err=%v", srv, sErr)
			}
			if names, _, nErr := k.GetStringsValue("Name"); nErr != nil || len(names) == 0 {
				t.Fatalf("Name REG_MULTI_SZ not written before Version: names=%v err=%v", names, nErr)
			}
		},
	}

	ensureNRPTRulesWithEnv(context.Background(), env)
	if beforeVersionCalls != 1 {
		t.Fatalf("beforeSetVersion calls = %d, want 1", beforeVersionCalls)
	}
	if flushes != 1 {
		t.Fatalf("flushDNS calls = %d, want 1", flushes)
	}

	pk, err := registry.OpenKey(registry.CURRENT_USER, parentPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open parent NRPT key: %v", err)
	}
	subKeys, err := pk.ReadSubKeyNames(-1)
	_ = pk.Close()
	if err != nil {
		t.Fatalf("ReadSubKeyNames: %v", err)
	}
	if len(subKeys) != 2 {
		t.Fatalf("expected exactly 2 subkeys (single %s + %s), got %v", agNRPTRuleGUID, corpKey, subKeys)
	}

	ak, err := registry.OpenKey(registry.CURRENT_USER, parentPath+`\`+agNRPTRuleGUID, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open atomic AG key: %v", err)
	}
	names, _, nErr := ak.GetStringsValue("Name")
	ver, _, vErr := ak.GetIntegerValue("Version")
	_ = ak.Close()
	if nErr != nil || vErr != nil || ver != uint64(nrptPolicyVersion) {
		t.Fatalf("unexpected AG NRPT schema: namesErr=%v ver=%d verErr=%v", nErr, ver, vErr)
	}
	hasCloudCode := false
	for _, n := range names {
		if n == "." {
			t.Fatal("atomic AG NRPT rule must NEVER contain wildcard '.'")
		}
		if n == "daily-cloudcode-pa.googleapis.com" {
			hasCloudCode = true
		}
	}
	if !hasCloudCode {
		t.Fatalf("expected daily-cloudcode-pa.googleapis.com in AG NRPT rule, got %v", names)
	}

	// Second call must be idempotent (zero registry rewrite, zero extra flush).
	ensureNRPTRulesWithEnv(context.Background(), env)
	if beforeVersionCalls != 1 || flushes != 1 {
		t.Fatalf("expected idempotent second call: beforeVersionCalls=%d flushes=%d", beforeVersionCalls, flushes)
	}

	// RemoveNRPTRules clears AG rule while preserving corporate rule.
	removeNRPTRulesWithEnv(context.Background(), false, env)
	if _, err := registry.OpenKey(registry.CURRENT_USER, parentPath+`\`+agNRPTRuleGUID, registry.QUERY_VALUE); err == nil {
		t.Fatal("expected atomic AG NRPT rule deleted after removeNRPTRulesWithEnv")
	}
	if _, err := registry.OpenKey(registry.CURRENT_USER, parentPath+`\`+corpKey, registry.QUERY_VALUE); err != nil {
		t.Fatalf("expected unrelated corporate NRPT key preserved: %v", err)
	}
}

func TestEngineStopAndReconcile_CleansNRPTAndEnvBeforeClosingListeners(t *testing.T) {
	runTeardownCheck := func(t *testing.T, mode string) {
		t.Helper()
		sanitized := strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(t.Name())
		envSubKey := fmt.Sprintf(`Software\EwwoNet_Test_Env_%d_%s`, os.Getpid(), sanitized)
		nrptSubKey := fmt.Sprintf(`Software\EwwoNet_Test_NRPT_%d_%s`, os.Getpid(), sanitized)
		t.Cleanup(func() {
			deleteNRPTTestRegTree(registry.CURRENT_USER, envSubKey)
			deleteNRPTTestRegTree(registry.CURRENT_USER, nrptSubKey)
		})

		echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen echo: %v", err)
		}
		defer echoLn.Close()
		go func() {
			for {
				c, aErr := echoLn.Accept()
				if aErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()

		var (
			shieldEnabled atomic.Bool
			extActive     atomic.Bool
			phaseRemoving atomic.Bool
			installFlush  atomic.Int32
			eventsMu      sync.Mutex
			events        []string
		)
		shieldEnabled.Store(true)

		recordEvent := func(ev string) {
			eventsMu.Lock()
			events = append(events, ev)
			eventsMu.Unlock()
		}

		eng := NewEngine()
		eng.envRegRoot = registry.CURRENT_USER
		eng.envRegSubKey = envSubKey
		eng.disableBroadcast = true
		eng.disableOSNRPT = false
		eng.supervisorTick = 30 * time.Second
		eng.addrSNI443 = "127.0.0.1:0"
		eng.addrHTTP80 = "127.0.0.1:0"
		eng.addrCloud443 = "127.0.0.1:0"
		eng.addrDaily443 = "127.0.0.1:0"
		eng.addrAICode443 = "127.0.0.1:0"
		eng.addrCompat = "127.0.0.1:0"
		eng.addrDNS53 = "127.0.0.1:0"

		var dailyAddr, compatAddr, sniAddr, dnsAddr string
		var activeDailyConn net.Conn

		assertPortOpen := func(label, addr string) {
			t.Helper()
			c, dErr := net.DialTimeout("tcp4", addr, 300*time.Millisecond)
			if dErr != nil {
				t.Fatalf("%s: expected listener %s STILL OPEN during teardown, got dial err: %v", label, addr, dErr)
			}
			_ = c.Close()
		}
		assertNRPTAbsent := func(label string) {
			t.Helper()
			if k, oErr := registry.OpenKey(registry.CURRENT_USER, nrptSubKey+`\`+agNRPTRuleGUID, registry.QUERY_VALUE); oErr == nil {
				_ = k.Close()
				t.Fatalf("%s: expected NRPT key %s already deleted", label, agNRPTRuleGUID)
			}
		}
		assertEnvAbsent := func(label string) {
			t.Helper()
			if k, oErr := registry.OpenKey(registry.CURRENT_USER, envSubKey, registry.QUERY_VALUE); oErr == nil {
				v, _, gErr := k.GetStringValue("AG_LS_PROXY")
				_ = k.Close()
				if gErr == nil {
					t.Fatalf("%s: expected AG_LS_PROXY already deleted, got %q", label, v)
				}
			}
		}

		testNRPTEnv := nrptEnv{
			root:         registry.CURRENT_USER,
			parentSubKey: nrptSubKey,
			removeNRPTPS: func(ctx context.Context, externalAGActive bool) error {
				if !phaseRemoving.Load() {
					return nil
				}
				if eng.shouldServeShieldDNS.Load() {
					t.Fatal("removeNRPTPS: shouldServeShieldDNS MUST be false BEFORE NRPT removal")
				}
				// Live DNS socket must immediately stop answering 127.65.71.2 and forward to LookupDNS.
				udpC, uErr := net.DialTimeout("udp4", dnsAddr, 300*time.Millisecond)
				if uErr != nil {
					t.Fatalf("removeNRPTPS: dial dnsAddr %s: %v", dnsAddr, uErr)
				}
				_, _ = udpC.Write(dns.BuildDNSQuery(0x4444, "daily-cloudcode-pa.googleapis.com", dns.TypeA))
				_ = udpC.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 512)
				rn, rErr := udpC.Read(buf)
				_ = udpC.Close()
				if rErr != nil {
					t.Fatalf("removeNRPTPS: read DNS fallback response: %v", rErr)
				}
				ips, _ := dns.ExtractAnswerIPs(buf[:rn])
				if len(ips) == 0 || ips[0].String() != "93.184.216.34" {
					t.Fatalf("removeNRPTPS: expected LookupDNS IP 93.184.216.34 instead of 127.65.71.2, got %v", ips)
				}

				assertNRPTAbsent("removeNRPTPS")
				assertPortOpen("removeNRPTPS(daily)", dailyAddr)
				assertPortOpen("removeNRPTPS(compat)", compatAddr)
				assertPortOpen("removeNRPTPS(sni)", sniAddr)

				if activeDailyConn != nil {
					payload := []byte("still-alive-during-nrpt-cleanup")
					if _, wErr := activeDailyConn.Write(payload); wErr != nil {
						t.Fatalf("removeNRPTPS: active daily conn write failed prematurely: %v", wErr)
					}
					got := make([]byte, len(payload))
					_ = activeDailyConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
					if _, rErr := io.ReadFull(activeDailyConn, got); rErr != nil || string(got) != string(payload) {
						t.Fatalf("removeNRPTPS: active daily conn read failed prematurely: got=%q err=%v", string(got), rErr)
					}
				}
				recordEvent("removeNRPTPS")
				return nil
			},
			flushDNS: func() error {
				if !phaseRemoving.Load() {
					installFlush.Add(1)
					return nil
				}
				assertNRPTAbsent("flushDNS")
				assertPortOpen("flushDNS(daily)", dailyAddr)
				assertPortOpen("flushDNS(compat)", compatAddr)
				recordEvent("flushDNS")
				return nil
			},
		}
		eng.nrptEnvOverride = &testNRPTEnv
		eng.onAfterEnvCleanup = func() {
			if !phaseRemoving.Load() {
				return
			}
			if eng.IsShieldManagedEnv() {
				t.Fatal("onAfterEnvCleanup: expected IsShieldManagedEnv=false")
			}
			assertNRPTAbsent("cleanupEnv")
			assertEnvAbsent("cleanupEnv")
			assertPortOpen("cleanupEnv(daily)", dailyAddr)
			assertPortOpen("cleanupEnv(compat)", compatAddr)
			recordEvent("cleanupEnv")
		}
		eng.onBeforeStopShield = func() {
			if !phaseRemoving.Load() {
				return
			}
			if mode != "external" {
				assertNRPTAbsent("beforeStopShield")
				assertEnvAbsent("beforeStopShield")
			}
			assertPortOpen("beforeStopShield(daily)", dailyAddr)
			assertPortOpen("beforeStopShield(compat)", compatAddr)
			assertPortOpen("beforeStopShield(sni)", sniAddr)
			recordEvent("beforeStopShield")
		}

		eng.Start(9090, EngineDeps{
			ExternalAGActive:   func() bool { return extActive.Load() },
			ShouldEnableShield: func() bool { return shieldEnabled.Load() },
			ShouldManageEnv:    func() bool { return true },
			ExtractSNI:         tun.ExtractSNI,
			LookupDNS: func(q []byte) []byte {
				resp, _ := dns.BuildDNSResponseA(q, net.IPv4(93, 184, 216, 34), 60)
				return resp
			},
			DialAI: func(ctx context.Context, host string, port int, initialHello []byte, isGoogleAI bool) (net.Conn, string, error) {
				c, dErr := (&net.Dialer{}).DialContext(ctx, "tcp4", echoLn.Addr().String())
				if dErr != nil {
					return nil, "", dErr
				}
				if len(initialHello) > 0 {
					if _, wErr := c.Write(initialHello); wErr != nil {
						_ = c.Close()
						return nil, "", wErr
					}
				}
				return c, "test-egress", nil
			},
		})
		defer eng.Stop()

		// Wait until listeners, DNS responder, env, and atomic NRPT rule are all fully established.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			eng.mu.Lock()
			if eng.tcpDaily != nil {
				dailyAddr = eng.tcpDaily.Addr().String()
			}
			if eng.tcpCompat != nil {
				compatAddr = eng.tcpCompat.Addr().String()
			}
			if eng.tcpSNI != nil {
				sniAddr = eng.tcpSNI.Addr().String()
			}
			if eng.dnsConn != nil {
				dnsAddr = eng.dnsConn.LocalAddr().String()
			}
			eng.mu.Unlock()

			nrptReady := false
			if ak, oErr := registry.OpenKey(registry.CURRENT_USER, nrptSubKey+`\`+agNRPTRuleGUID, registry.QUERY_VALUE); oErr == nil {
				if ver, _, vErr := ak.GetIntegerValue("Version"); vErr == nil && ver == uint64(nrptPolicyVersion) {
					nrptReady = true
				}
				_ = ak.Close()
			}
			if eng.IsShieldActive() && eng.IsCompatListenerActive() && eng.IsShieldManagedEnv() &&
				dailyAddr != "" && compatAddr != "" && sniAddr != "" && dnsAddr != "" &&
				nrptReady && installFlush.Load() >= 1 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if dailyAddr == "" || compatAddr == "" || sniAddr == "" || dnsAddr == "" || installFlush.Load() < 1 {
			t.Fatalf("engine did not reach full ready state: daily=%q compat=%q sni=%q dns=%q installFlush=%d",
				dailyAddr, compatAddr, sniAddr, dnsAddr, installFlush.Load())
		}

		// Confirm active shield DNS answers 127.65.71.2 before teardown.
		udpPre, err := net.DialTimeout("udp4", dnsAddr, time.Second)
		if err != nil {
			t.Fatalf("pre dial dnsAddr: %v", err)
		}
		_, _ = udpPre.Write(dns.BuildDNSQuery(0x1010, "daily-cloudcode-pa.googleapis.com", dns.TypeA))
		_ = udpPre.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		preBuf := make([]byte, 512)
		preN, err := udpPre.Read(preBuf)
		_ = udpPre.Close()
		if err != nil {
			t.Fatalf("pre read dnsAddr: %v", err)
		}
		if preIPs, _ := dns.ExtractAnswerIPs(preBuf[:preN]); len(preIPs) == 0 || preIPs[0].String() != "127.65.71.2" {
			t.Fatalf("expected 127.65.71.2 while shield active, got %v", preIPs)
		}

		// Establish a persistent connection on tcpDaily (127.65.71.2 equivalent).
		dailyConn, err := net.DialTimeout("tcp4", dailyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial dailyAddr: %v", err)
		}
		defer dailyConn.Close()
		hello := buildTestTLSClientHello("daily-cloudcode-pa.googleapis.com")
		if _, err := dailyConn.Write(hello); err != nil {
			t.Fatalf("write daily hello: %v", err)
		}
		echoHello := make([]byte, len(hello))
		_ = dailyConn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(dailyConn, echoHello); err != nil {
			t.Fatalf("read daily hello echo: %v", err)
		}
		activeDailyConn = dailyConn

		phaseRemoving.Store(true)
		switch mode {
		case "reconcile":
			shieldEnabled.Store(false)
			eng.Reconcile()
		case "stop":
			eng.Stop()
		case "external":
			extActive.Store(true)
			eng.Stop()
		default:
			t.Fatalf("unknown mode %q", mode)
		}
		phaseRemoving.Store(false)

		if mode == "external" {
			eventsMu.Lock()
			gotEvents := append([]string(nil), events...)
			eventsMu.Unlock()
			// External tool active: MUST skip NRPT removal and env cleanup, only running beforeStopShield before closing listeners.
			if len(gotEvents) != 1 || gotEvents[0] != "beforeStopShield" {
				t.Fatalf("external mode: expected [beforeStopShield], got %v", gotEvents)
			}
			if _, oErr := registry.OpenKey(registry.CURRENT_USER, nrptSubKey+`\`+agNRPTRuleGUID, registry.QUERY_VALUE); oErr != nil {
				t.Fatalf("external mode: expected NRPT preserved when external tool present, err=%v", oErr)
			}
			if k, oErr := registry.OpenKey(registry.CURRENT_USER, envSubKey, registry.QUERY_VALUE); oErr != nil {
				t.Fatalf("external mode: open envSubKey: %v", oErr)
			} else {
				v, _, gErr := k.GetStringValue("AG_LS_PROXY")
				_ = k.Close()
				if gErr != nil || v != "http://127.0.0.1:9090" {
					t.Fatalf("external mode: expected AG_LS_PROXY preserved, got (%q, %v)", v, gErr)
				}
			}
			return
		}

		wantOrder := []string{"removeNRPTPS", "flushDNS", "cleanupEnv", "beforeStopShield"}
		eventsMu.Lock()
		gotEvents := append([]string(nil), events...)
		eventsMu.Unlock()
		if !stringSlicesEqual(gotEvents, wantOrder) {
			t.Fatalf("%s: unexpected teardown event sequence: got %v, want %v", mode, gotEvents, wantOrder)
		}

		if eng.IsShieldActive() || eng.IsCompatListenerActive() || eng.IsShieldManagedEnv() || eng.shouldServeShieldDNS.Load() {
			t.Fatalf("%s: expected shield/compat/env/dnsServing all false after teardown", mode)
		}
		assertNRPTAbsent(mode + "-post")
		assertEnvAbsent(mode + "-post")

		for _, closedAddr := range []string{dailyAddr, compatAddr} {
			if c, dErr := net.DialTimeout("tcp4", closedAddr, 120*time.Millisecond); dErr == nil {
				_ = c.Close()
				t.Fatalf("%s: expected shield listener %s closed after teardown", mode, closedAddr)
			}
		}
		if mode == "stop" {
			if eng.IsRunning() {
				t.Fatal("stop: expected IsRunning() == false")
			}
			if c, dErr := net.DialTimeout("tcp4", sniAddr, 120*time.Millisecond); dErr == nil {
				_ = c.Close()
				t.Fatalf("stop: expected engine SNI listener %s closed after Stop", sniAddr)
			}
		}
	}

	t.Run("Reconcile_Disable_Ordering", func(t *testing.T) {
		runTeardownCheck(t, "reconcile")
	})
	t.Run("Stop_Ordering", func(t *testing.T) {
		runTeardownCheck(t, "stop")
	})
	t.Run("ExternalToolPresent_PreservesNRPTAndEnv", func(t *testing.T) {
		runTeardownCheck(t, "external")
	})
}

func TestShieldDNS_SuppressesAAAAAndHTTPSWithoutLookupDNS_AndIncludesSubdomains(t *testing.T) {
	var lookupCalls atomic.Int32
	eng := NewEngine()
	eng.mu.Lock()
	eng.isRunning = true
	eng.shouldServeShieldDNS.Store(true)
	eng.deps = normalizeEngineDeps(EngineDeps{
		LookupDNS: func(q []byte) []byte {
			lookupCalls.Add(1)
			resp, _ := dns.BuildDNSResponseA(q, net.ParseIP("93.184.216.34"), 60)
			return resp
		},
	})
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		eng.mu.Unlock()
		t.Fatalf("listen udp: %v", err)
	}
	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		eng.serveDNSPackets(context.Background(), conn, stopCh)
	}()
	eng.mu.Unlock()

	defer func() {
		close(stopCh)
		_ = conn.Close()
		wg.Wait()
	}()

	clientUDP, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer clientUDP.Close()

	for i, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		_, _ = clientUDP.Write(dns.BuildDNSQuery(uint16(0x6100+i), "daily-cloudcode-pa.googleapis.com", qt))
		_ = clientUDP.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 512)
		n, rErr := clientUDP.Read(buf)
		if rErr != nil {
			t.Fatalf("read NODATA for qtype %d: %v", qt, rErr)
		}
		if rcode := dns.ExtractRCode(buf[:n]); rcode != dns.RCodeNoError {
			t.Fatalf("qtype %d rcode = %d, want NOERROR", qt, rcode)
		}
		if ips, _ := dns.ExtractAnswerIPs(buf[:n]); len(ips) != 0 {
			t.Fatalf("qtype %d expected 0 answer IPs, got %v", qt, ips)
		}
	}
	if lookupCalls.Load() != 0 {
		t.Fatalf("expected 0 LookupDNS calls for AI TypeAAAA/HTTPS/SVCB, got %d", lookupCalls.Load())
	}
	for _, host := range []string{"autopush-cloudcode-pa.googleapis.com", "staging-cloudcode-pa.googleapis.com", "codeassist.google.com", "antigravity.dev"} {
		if !isAIDomain(host) {
			t.Fatalf("expected isAIDomain(%q) == true", host)
		}
	}
}
