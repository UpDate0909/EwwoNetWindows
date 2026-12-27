package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
)

func TestPacketParseAndBuilders(t *testing.T) {
	qPkt := BuildDNSQuery(0x1234, "api.openai.com", TypeA)
	q, err := ParseDNSQuestion(qPkt)
	if err != nil {
		t.Fatalf("ParseDNSQuestion failed: %v", err)
	}
	if q.ID != 0x1234 || q.Name != "api.openai.com" || q.QType != TypeA || q.QClass != ClassIN {
		t.Fatalf("unexpected parsed question: %+v", q)
	}

	respA, err := BuildDNSResponseA(qPkt, net.ParseIP("104.18.7.192"), 120)
	if err != nil {
		t.Fatalf("BuildDNSResponseA failed: %v", err)
	}
	if rcode := ExtractRCode(respA); rcode != RCodeNoError {
		t.Fatalf("expected NOERROR, got %d", rcode)
	}
	ips, ttl := ExtractAnswerIPs(respA)
	if len(ips) != 1 || ips[0].String() != "104.18.7.192" || ttl != 120 {
		t.Fatalf("unexpected extracted answers: ips=%v ttl=%d", ips, ttl)
	}

	emptyResp, err := BuildEmptyDNSResponse(qPkt)
	if err != nil {
		t.Fatalf("BuildEmptyDNSResponse failed: %v", err)
	}
	if rcode := ExtractRCode(emptyResp); rcode != RCodeNoError {
		t.Fatalf("expected NOERROR for empty response, got %d", rcode)
	}
	if emptyIPs, _ := ExtractAnswerIPs(emptyResp); len(emptyIPs) != 0 {
		t.Fatalf("expected 0 IPs in empty response, got %v", emptyIPs)
	}

	nxResp, err := BuildNXDomainDNSResponse(qPkt)
	if err != nil {
		t.Fatalf("BuildNXDomainDNSResponse failed: %v", err)
	}
	if rcode := ExtractRCode(nxResp); rcode != RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN (3), got %d", rcode)
	}

	sfResp, err := BuildServFailResponse(qPkt)
	if err != nil {
		t.Fatalf("BuildServFailResponse failed: %v", err)
	}
	if rcode := ExtractRCode(sfResp); rcode != RCodeServFail {
		t.Fatalf("expected SERVFAIL (2), got %d", rcode)
	}

	// Pointer loop guard test
	loopPkt := make([]byte, 16)
	binary.BigEndian.PutUint16(loopPkt[0:2], 1)
	binary.BigEndian.PutUint16(loopPkt[4:6], 1)
	binary.BigEndian.PutUint16(loopPkt[12:14], 0xC00C) // points back to offset 12
	if _, err := ParseDNSQuestion(loopPkt); err == nil {
		t.Fatal("expected error for DNS compression pointer loop")
	}
}

func TestPACDomainClassifiers(t *testing.T) {
	if !IsRussianDomain("ya.ru") || !IsRussianDomain("sub.gosuslugi.ru:443") || !IsRussianDomain("vk.com") {
		t.Fatal("expected Russian domains to match IsRussianDomain")
	}
	if IsRussianDomain("youtube.com") || IsRussianDomain("openai.com") {
		t.Fatal("unexpected Russian domain match")
	}

	if !IsLocalOrLAN("localhost") || !IsLocalOrLAN("192.168.1.1:8080") || !IsLocalOrLAN("127.0.0.1") || !IsLocalOrLAN("printer.local") {
		t.Fatal("expected local/LAN hosts to match IsLocalOrLAN")
	}
	if IsLocalOrLAN("8.8.8.8") || IsLocalOrLAN("google.com") {
		t.Fatal("unexpected local/LAN match for public host")
	}

	if !IsYouTubeDomain("www.youtube.com") || !IsYouTubeDomain("i.ytimg.com") || !IsGoogleVideoDomain("rr1---sn-test.googlevideo.com") {
		t.Fatal("expected YouTube/googlevideo domains to match")
	}
	if IsGoogleVideoDomain("www.youtube.com") {
		t.Fatal("www.youtube.com should not match IsGoogleVideoDomain")
	}

	if !IsAIDomain("chatgpt.com") || !IsAIDomain("claude.ai") || !IsAIDomain("gemini.google.com") {
		t.Fatal("expected AI domains to match IsAIDomain")
	}
	if !IsAIDomain("daily-cloudcode-pa.googleapis.com") || !IsAIDomain("oauth2.googleapis.com") ||
		!IsAIDomain("a-cdn.claude.ai") || !IsAIDomain("ab.chatgpt.com") || !IsAIDomain("ws.chatgpt.com") ||
		!IsAIDomain("glif.app") || !IsAIDomain("suno.ai") {
		t.Fatal("expected Antigravity, Claude, ChatGPT, and AI bookmark domains to match IsAIDomain")
	}
	if IsYouTubeDomain("daily-cloudcode-pa.googleapis.com") || !IsYouTubeDomain("youtubei.googleapis.com") {
		t.Fatal("unexpected YouTube/CloudCode classification mismatch")
	}
	if !IsConnectivityCheckDomain("www.msftconnecttest.com") || !IsConnectivityCheckDomain("dns.msftncsi.com") ||
		!IsConnectivityCheckDomain("connectivitycheck.gstatic.com") || IsConnectivityCheckDomain("www.gstatic.com") || IsConnectivityCheckDomain("google.com") {
		t.Fatal("unexpected IsConnectivityCheckDomain result")
	}
	if !IsTelegramDomain("web.telegram.org") || !IsTelegramDomain("t.me") {
		t.Fatal("expected Telegram domains to match IsTelegramDomain")
	}
	if !IsDiscordDomain("discord.com") || !IsDiscordDomain("gateway.discord.gg") || !IsDiscordDomain("us-east1.discord.media") || IsDiscordDomain("example.com") {
		t.Fatal("unexpected IsDiscordDomain result")
	}
	if !IsIPChecker("api.ipify.org") || !IsIPChecker("ip-api.com") {
		t.Fatal("expected IP checker domains to match IsIPChecker")
	}
	if !IsOverseasTarget("api.openai.com") || !IsOverseasTarget("discord.com") || !IsOverseasTarget("vercel.com") ||
		!IsOverseasTarget("mobbin.com") || !IsOverseasTarget("supabase.com") || IsOverseasTarget("yandex.ru") {
		t.Fatal("unexpected IsOverseasTarget result")
	}
	if !IsDirectGameDomain("ztmslg-gate.37games.com") || !IsDirectGameDomain("gpassport.pnsofficial.com") ||
		!IsDirectGameDomain("ztmslg-cdn.hwrescdn.com") || !IsDirectGameDomain("report.37hwdata.com") ||
		IsDirectGameDomain("google.com") {
		t.Fatal("unexpected IsDirectGameDomain result")
	}
	if !IsBuiltInDirectApp("Puzzles && Survival.exe", "") ||
		!IsBuiltInDirectApp("game.exe", `C:\Users\FEDMAN\AppData\Roaming\37games\Puzzles & Survival\v17\ztmslg\game.exe`) ||
		!IsBuiltInDirectApp("downloader.exe", `C:\Users\FEDMAN\AppData\Roaming\37games\Puzzles & Survival\downloader.exe`) ||
		IsBuiltInDirectApp("game.exe", `C:\Games\Other\game.exe`) ||
		IsBuiltInDirectApp("chrome.exe", `C:\Program Files\Google\Chrome\chrome.exe`) {
		t.Fatal("unexpected IsBuiltInDirectApp result")
	}
}

func TestDNSServerUDP_TCP_CacheAndFilterAAAA(t *testing.T) {
	var upstreamHits atomic.Int32
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		q, err := ParseDNSQuestion(body)
		if err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		var resp []byte
		switch q.Name {
		case "missing.example":
			resp, _ = BuildNXDomainDNSResponse(body)
		default:
			resp, _ = BuildDNSResponseA(body, net.ParseIP("93.184.216.34"), 60)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	srv, err := StartServer("127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("StartServer failed: %v", err)
	}
	defer srv.Stop()

	srv.Client().SetEndpoints([]string{dohSrv.URL})
	srv.SetFilterAAAA(true)

	// 1. UDP A query -> upstream hit
	udpConn, err := net.DialTimeout("udp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp failed: %v", err)
	}
	defer udpConn.Close()

	qA := BuildDNSQuery(0x00AA, "example.com", TypeA)
	if _, err := udpConn.Write(qA); err != nil {
		t.Fatalf("udp write failed: %v", err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := udpConn.Read(buf)
	if err != nil {
		t.Fatalf("udp read failed: %v", err)
	}
	ips, _ := ExtractAnswerIPs(buf[:n])
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected UDP A answer: %v", ips)
	}

	// 2. TCP A query for same domain -> served from positive cache (upstreamHits stays 1)
	tcpConn, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp failed: %v", err)
	}
	defer tcpConn.Close()

	qA2 := BuildDNSQuery(0x00BB, "example.com", TypeA)
	frame := make([]byte, 2+len(qA2))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(qA2)))
	copy(frame[2:], qA2)
	if _, err := tcpConn.Write(frame); err != nil {
		t.Fatalf("tcp write failed: %v", err)
	}
	_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(tcpConn, lenBuf[:]); err != nil {
		t.Fatalf("tcp read len failed: %v", err)
	}
	tcpResp := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(tcpConn, tcpResp); err != nil {
		t.Fatalf("tcp read body failed: %v", err)
	}
	if binary.BigEndian.Uint16(tcpResp[0:2]) != 0x00BB {
		t.Fatalf("expected rewritten query ID 0x00BB")
	}
	if hits := upstreamHits.Load(); hits != 1 {
		t.Fatalf("expected cached response without extra upstream hit, got hits=%d", hits)
	}

	// 3. AAAA suppressed cleanly when FilterAAAA=true
	qAAAA := BuildDNSQuery(0x00CC, "example.com", TypeAAAA)
	respAAAA, err := srv.Client().Exchange(context.Background(), qAAAA)
	if err != nil {
		t.Fatalf("AAAA exchange failed: %v", err)
	}
	if ExtractRCode(respAAAA) != RCodeNoError {
		t.Fatalf("expected NOERROR for filtered AAAA")
	}
	if aaaaIPs, _ := ExtractAnswerIPs(respAAAA); len(aaaaIPs) != 0 {
		t.Fatalf("expected empty AAAA answer when FilterAAAA=true, got %v", aaaaIPs)
	}

	// 4. Negative cache test
	qNX := BuildDNSQuery(0x00DD, "missing.example", TypeA)
	respNX1, err := srv.Client().Exchange(context.Background(), qNX)
	if err != nil || ExtractRCode(respNX1) != RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN on first query, err=%v", err)
	}
	hitsBefore := upstreamHits.Load()
	respNX2, err := srv.Client().Exchange(context.Background(), qNX)
	if err != nil || ExtractRCode(respNX2) != RCodeNXDomain {
		t.Fatalf("expected cached NXDOMAIN on second query, err=%v", err)
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatalf("expected negative cache hit without upstream call")
	}

	// 5. Dead-IP cache invalidates cached answer
	srv.Client().MarkDeadIP("93.184.216.34", time.Minute)
	if !srv.Client().IsDeadIP("93.184.216.34") {
		t.Fatal("expected 93.184.216.34 to be marked dead")
	}
	if _, err := srv.Client().Exchange(context.Background(), qA); err == nil {
		t.Fatal("expected error when only returned IP is marked dead")
	}
}

func TestDoHClientReverseIPDomainCache(t *testing.T) {
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		resp, err := BuildDNSResponseA(body, net.ParseIP("162.159.135.42"), 5)
		if err != nil {
			http.Error(w, "build err", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	client := NewDoHClient(nil)
	client.SetEndpoints([]string{dohSrv.URL})
	var hookDomain string
	var hookIPs []net.IP
	client.SetOnResolveHook(func(domain string, ips []net.IP) {
		hookDomain = domain
		hookIPs = append([]net.IP(nil), ips...)
	})

	// Uppercase & trailing dot query should normalize to lowercase without trailing dot.
	q := BuildDNSQuery(0x4242, "Voice.Discord.COM.", TypeA)
	if _, err := client.Exchange(context.Background(), q); err != nil {
		t.Fatalf("Exchange failed: %v", err)
	}
	if hookDomain != "voice.discord.com" || len(hookIPs) != 1 || hookIPs[0].String() != "162.159.135.42" {
		t.Fatalf("SetOnResolveHook got (%q, %v), want (voice.discord.com, [162.159.135.42])", hookDomain, hookIPs)
	}

	if got := client.GetDomainForIP("162.159.135.42"); got != "voice.discord.com" {
		t.Fatalf("GetDomainForIP mismatch: got %q, want %q", got, "voice.discord.com")
	}
	if got := client.GetDomainForIP(" 162.159.135.42:443 "); got != "voice.discord.com" {
		t.Fatalf("GetDomainForIP with port mismatch: got %q, want %q", got, "voice.discord.com")
	}
	if got := client.GetDomainForIP("1.1.1.1"); got != "" {
		t.Fatalf("expected empty domain for uncached IP, got %q", got)
	}
	if got := client.GetDomainForIP("::1"); got != "" {
		t.Fatalf("expected empty domain for IPv6, got %q", got)
	}

	// Verify forward cache TTL clamping [30s..300s] (server returned TTL=5s, clamped to >=30s)
	// while reverse ipDomains hint keeps at least minIPDomainHintTTL (10m).
	client.mu.RLock()
	fwdEntry, fwdOK := client.cache[cacheKey{name: "voice.discord.com", qtype: TypeA, qclass: ClassIN}]
	entry, ok := client.ipDomains["162.159.135.42"]
	client.mu.RUnlock()
	if !fwdOK {
		t.Fatal("expected forward cache entry to exist")
	}
	fwdRemaining := time.Until(fwdEntry.expiresAt)
	if fwdRemaining < 25*time.Second || fwdRemaining > 35*time.Second {
		t.Fatalf("expected clamped forward TTL ~30s, got %v", fwdRemaining)
	}
	if !ok {
		t.Fatal("expected ipDomains entry to exist")
	}
	remaining := time.Until(entry.expiresAt)
	if remaining < 9*time.Minute+50*time.Second || remaining > 10*time.Minute+5*time.Second {
		t.Fatalf("expected ipDomains hint TTL ~10m, got %v", remaining)
	}

	// Verify lazy eviction on expired entry.
	client.mu.Lock()
	client.ipDomains["162.159.135.42"] = ipDomainEntry{
		domain:    "voice.discord.com",
		expiresAt: time.Now().Add(-time.Second),
	}
	client.mu.Unlock()

	if got := client.GetDomainForIP("162.159.135.42"); got != "" {
		t.Fatalf("expected expired entry to return empty string, got %q", got)
	}
	client.mu.RLock()
	_, stillExists := client.ipDomains["162.159.135.42"]
	client.mu.RUnlock()
	if stillExists {
		t.Fatal("expected expired entry to be lazily evicted from ipDomains")
	}
}

func newTestWireDoHServer(t *testing.T, delay time.Duration, mode string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		if mode == "http500" {
			http.Error(w, "upstream failure", http.StatusInternalServerError)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		var resp []byte
		switch mode {
		case "servfail":
			resp, err = BuildServFailResponse(body)
		case "empty":
			resp, err = BuildEmptyDNSResponse(body)
		default:
			resp, err = BuildDNSResponseA(body, net.ParseIP("1.1.1.1"), 60)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
}

func initIsolatedTestConfig(t *testing.T) {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "ewwonet_config.json")
	if _, err := config.Load(cfgPath); err != nil {
		t.Fatalf("Load isolated config failed: %v", err)
	}
}

func TestDNSHealthManager_DoHRankingAndFailure(t *testing.T) {
	initIsolatedTestConfig(t)

	fastSrv := newTestWireDoHServer(t, 0, "ok")
	defer fastSrv.Close()
	slowSrv := newTestWireDoHServer(t, 70*time.Millisecond, "ok")
	defer slowSrv.Close()
	failSrv := newTestWireDoHServer(t, 0, "servfail")
	defer failSrv.Close()

	dohClient := NewDoHClient(nil)
	mgr := NewDNSHealthManager(dohClient, nil)
	mgr.SetCustomSeedsForTest([]DNSSeedEntry{
		{URL: slowSrv.URL, Name: "Slow DoH", Kind: "doh"},
		{URL: failSrv.URL, Name: "Fail DoH", Kind: "doh"},
		{URL: fastSrv.URL, Name: "Fast DoH", Kind: "doh"},
	}, nil)

	summary := mgr.ProbeAll(context.Background())
	if summary.AliveDoHCount != 2 {
		t.Fatalf("AliveDoHCount = %d, want 2", summary.AliveDoHCount)
	}
	if summary.ActiveDoHURL != fastSrv.URL {
		t.Fatalf("ActiveDoHURL = %q, want %q", summary.ActiveDoHURL, fastSrv.URL)
	}
	if summary.ActiveDoHMs <= 0 {
		t.Fatalf("expected positive ActiveDoHMs, got %d", summary.ActiveDoHMs)
	}

	endpoints := dohClient.Endpoints()
	if len(endpoints) != 2 || endpoints[0] != fastSrv.URL || endpoints[1] != slowSrv.URL {
		t.Fatalf("DoHClient.Endpoints() = %v, want [%s %s]", endpoints, fastSrv.URL, slowSrv.URL)
	}

	var sawFailed bool
	for _, st := range summary.Endpoints {
		if st.URL == failSrv.URL {
			sawFailed = true
			if st.Alive || st.LatencyMs != 0 || st.LastError == "" {
				t.Fatalf("expected failed endpoint with 0 latency and LastError, got %+v", st)
			}
		}
	}
	if !sawFailed {
		t.Fatalf("expected failed endpoint %s in summary.Endpoints", failSrv.URL)
	}

	// If all DoH endpoints fail, ActiveDoHURL/Ms reset to empty/0 and DoHClient falls back to DefaultDoHEndpoints.
	httpErrSrv := newTestWireDoHServer(t, 0, "http500")
	defer httpErrSrv.Close()
	mgr.SetCustomSeedsForTest([]DNSSeedEntry{
		{URL: failSrv.URL, Name: "Fail 1", Kind: "doh"},
		{URL: httpErrSrv.URL, Name: "Fail 2", Kind: "doh"},
	}, nil)
	allDead := mgr.ProbeAll(context.Background())
	if allDead.AliveDoHCount != 0 || allDead.ActiveDoHURL != "" || allDead.ActiveDoHMs != 0 {
		t.Fatalf("expected zeroed active DoH when all fail, got %+v", allDead)
	}
	gotFallback := dohClient.Endpoints()
	if len(gotFallback) != len(DefaultDoHEndpoints) || gotFallback[0] != DefaultDoHEndpoints[0] {
		t.Fatalf("expected DefaultDoHEndpoints fallback, got %v", gotFallback)
	}
}

func TestDNSHealthManager_SmartDNSAutoAndManualSelection(t *testing.T) {
	initIsolatedTestConfig(t)

	fastSmart := newTestWireDoHServer(t, 0, "ok")
	defer fastSmart.Close()
	slowSmart := newTestWireDoHServer(t, 60*time.Millisecond, "ok")
	defer slowSmart.Close()
	emptySmart := newTestWireDoHServer(t, 0, "empty")
	defer emptySmart.Close()

	mgr := NewDNSHealthManager(NewDoHClient(nil), nil)
	mgr.SetCustomSeedsForTest(nil, []DNSSeedEntry{
		{URL: slowSmart.URL, Name: "Slow Smart", Kind: "smartdns"},
		{URL: emptySmart.URL, Name: "Empty Smart", Kind: "smartdns"},
		{URL: fastSmart.URL, Name: "Fast Smart", Kind: "smartdns"},
	})

	type changeEvent struct {
		url string
		ms  int64
	}
	var cbMu sync.Mutex
	var events []changeEvent
	mgr.SetOnSmartDNSChanged(func(url string, latencyMs int64) {
		cbMu.Lock()
		events = append(events, changeEvent{url: url, ms: latencyMs})
		cbMu.Unlock()
	})

	summary := mgr.ProbeAll(context.Background())
	if summary.AliveSmartDNSCount != 2 {
		t.Fatalf("AliveSmartDNSCount = %d, want 2 (empty A answer must be rejected)", summary.AliveSmartDNSCount)
	}
	if summary.ActiveSmartDNS != fastSmart.URL || summary.ActiveSmartDNSMs <= 0 {
		t.Fatalf("unexpected ActiveSmartDNS: url=%q ms=%d", summary.ActiveSmartDNS, summary.ActiveSmartDNSMs)
	}

	snap := mgr.Summary()
	if snap.ActiveSmartDNS != summary.ActiveSmartDNS || len(snap.Endpoints) != 3 {
		t.Fatalf("Summary() mismatch: %+v", snap)
	}
	snap.Endpoints[0].URL = "mutated"
	if mgr.Summary().Endpoints[0].URL == "mutated" {
		t.Fatal("Summary() returned non-cloned slice")
	}

	cbMu.Lock()
	if len(events) != 1 || events[0].url != fastSmart.URL || events[0].ms <= 0 {
		cbMu.Unlock()
		t.Fatalf("unexpected onSmartDNSChanged events: %+v", events)
	}
	cbMu.Unlock()

	// Disable AutoSmartDNS -> clears active SmartDNS and notifies callback.
	if err := config.Update(func(c *config.AppConfig) {
		c.AutoSmartDNS = false
	}); err != nil {
		t.Fatalf("config.Update failed: %v", err)
	}
	disabledSum := mgr.ProbeAll(context.Background())
	if disabledSum.ActiveSmartDNS != "" || disabledSum.ActiveSmartDNSMs != 0 {
		t.Fatalf("expected empty ActiveSmartDNS when AutoSmartDNS=false, got %+v", disabledSum)
	}

	// Manual SmartDNSURL overrides AutoSmartDNS=false and reports real TLS DoH latency.
	tlsSmart := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, _ := BuildDNSResponseA(body, net.ParseIP("9.9.9.9"), 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer tlsSmart.Close()

	mgr.SetHTTPClientForTest(tlsSmart.Client())
	if err := config.Update(func(c *config.AppConfig) {
		c.SmartDNSURL = tlsSmart.URL
	}); err != nil {
		t.Fatalf("config.Update manual SmartDNSURL failed: %v", err)
	}
	manualSum := mgr.ProbeAll(context.Background())
	if manualSum.ActiveSmartDNS != tlsSmart.URL || manualSum.ActiveSmartDNSMs <= 0 {
		t.Fatalf("expected manual SmartDNS %q with positive latency, got %+v", tlsSmart.URL, manualSum)
	}
}

func TestDNSHealthManager_RefreshFromSourcesAndBlacklistFilter(t *testing.T) {
	initIsolatedTestConfig(t)

	srcSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[
				"https://dns.quad9.net/dns-query",
				"doh|https://1.1.1.1/dns-query",
				{"url":"https://dns.yandex.ru/dns-query","name":"RU","kind":"doh"},
				"https://doh.by/dns-query",
				"doh|https://doh.cn/dns-query",
				"https://dns.ir/dns-query",
				"https://dns.kp/dns-query",
				"http://plain.example.com/dns-query"
			]`)
		case "/txt":
			_, _ = io.WriteString(w, "# comment\nhttps://dns.comss.one/dns-query\nhttps://evil.ru/dns-query\ndoh|https://8.8.8.8/dns-query\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srcSrv.Close()

	mgr := NewDNSHealthManager(NewDoHClient(nil), nil)
	mgr.SetHTTPClientForTest(srcSrv.Client())

	err := mgr.RefreshFromSources(context.Background(), []string{
		srcSrv.URL + "/json",
		srcSrv.URL + "/txt",
		"http://insecure.example.com/list.txt",
		"https://blocked.ru/list.txt",
	})
	if err != nil {
		t.Fatalf("RefreshFromSources failed: %v", err)
	}

	mgr.mu.RLock()
	seeds := append([]DNSSeedEntry(nil), mgr.sourceSeeds...)
	mgr.mu.RUnlock()

	if len(seeds) != 4 {
		t.Fatalf("expected 4 valid non-blacklisted seeds, got %d: %+v", len(seeds), seeds)
	}
	wantURLs := map[string]string{
		"https://dns.quad9.net/dns-query": "smartdns",
		"https://1.1.1.1/dns-query":       "doh",
		"https://dns.comss.one/dns-query": "smartdns",
		"https://8.8.8.8/dns-query":       "doh",
	}
	for _, s := range seeds {
		wantKind, ok := wantURLs[s.URL]
		if !ok || s.Kind != wantKind {
			t.Fatalf("unexpected parsed seed: %+v", s)
		}
	}

	// Only invalid/blacklisted source URLs -> returns error.
	if err := mgr.RefreshFromSources(context.Background(), []string{
		"http://insecure.example.com/list.txt",
		"https://blocked.cn/list.txt",
	}); err == nil {
		t.Fatal("expected error when all source URLs are invalid or blacklisted")
	}
}

func TestDNSHealthManager_StartStopZeroLeaks(t *testing.T) {
	initIsolatedTestConfig(t)

	mgr := NewDNSHealthManager(NewDoHClient(nil), nil)
	initial := mgr.Summary()
	if initial.ActiveDoHMs != 0 || initial.ActiveSmartDNSMs != 0 || initial.Endpoints == nil {
		t.Fatalf("unexpected initial Summary(): %+v", initial)
	}

	// Calling Stop before Start must be safe.
	mgr.Stop()

	baseGoroutines := runtime.NumGoroutine()
	mgr.Start(context.Background())
	// Double Start must be a no-op.
	mgr.Start(context.Background())

	// Stop immediately before 2s initial timer fires; must exit cleanly without leaking goroutines.
	done := make(chan struct{})
	go func() {
		mgr.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("DNSHealthManager.Stop timed out")
	}
	mgr.Stop()

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseGoroutines+1 {
		t.Fatalf("goroutine leak detected: base=%d after=%d", baseGoroutines, got)
	}
}

func TestExtractAnswerIPs_MDNSZeroQD_CacheFlush_AndZeroTTL(t *testing.T) {
	// Construct an mDNS response with QDCOUNT=0, Class=0x8001 (cache-flush), RR1 TTL=0, RR2 TTL=300.
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], 0)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8400) // QR=1, AA=1, NOERROR
	binary.BigEndian.PutUint16(pkt[4:6], 0)      // QDCOUNT=0
	binary.BigEndian.PutUint16(pkt[6:8], 2)      // ANCOUNT=2

	appendARecord := func(ttl uint32, ip [4]byte) {
		pkt = append(pkt, 3, 'd', 'v', 'a', 5, 'l', 'o', 'c', 'a', 'l', 0)
		var rr [10]byte
		binary.BigEndian.PutUint16(rr[0:2], TypeA)
		binary.BigEndian.PutUint16(rr[2:4], 0x8001) // ClassIN + mDNS cache-flush bit
		binary.BigEndian.PutUint32(rr[4:8], ttl)
		binary.BigEndian.PutUint16(rr[8:10], 4)
		pkt = append(pkt, rr[:]...)
		pkt = append(pkt, ip[:]...)
	}
	appendARecord(0, [4]byte{192, 168, 1, 50})
	appendARecord(300, [4]byte{192, 168, 1, 51})

	ips, minTTL := ExtractAnswerIPs(pkt)
	if len(ips) != 2 || ips[0].String() != "192.168.1.50" || ips[1].String() != "192.168.1.51" {
		t.Fatalf("unexpected extracted IPs: %v", ips)
	}
	if minTTL != 0 {
		t.Fatalf("minTTL = %d, want 0 (must not overwrite explicit TTL=0 with later TTL=300)", minTTL)
	}
}

func TestDoHClient_RCODEFallback_AndNonNegativeHTTPSCache(t *testing.T) {
	sfSrv := newTestWireDoHServer(t, 0, "servfail")
	defer sfSrv.Close()
	refusedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, _ := buildHeaderAndQuestion(body, RCodeRefused, 0)
		_, _ = w.Write(resp)
	}))
	defer refusedSrv.Close()

	var okHits atomic.Int32
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		okHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		q, err := ParseDNSQuestion(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if q.QType == TypeHTTPS {
			// Build a NOERROR TypeHTTPS answer with 0 A IPs and TTL=120.
			hdr, _ := buildHeaderAndQuestion(body, RCodeNoError, 1)
			rr := make([]byte, 12+4)
			binary.BigEndian.PutUint16(rr[0:2], 0xC00C)
			binary.BigEndian.PutUint16(rr[2:4], TypeHTTPS)
			binary.BigEndian.PutUint16(rr[4:6], ClassIN)
			binary.BigEndian.PutUint32(rr[6:10], 120)
			binary.BigEndian.PutUint16(rr[10:12], 4)
			copy(rr[12:16], []byte{0, 1, 0, 0})
			_, _ = w.Write(append(hdr, rr...))
			return
		}
		resp, _ := BuildDNSResponseA(body, net.ParseIP("93.184.216.34"), 60)
		_, _ = w.Write(resp)
	}))
	defer okSrv.Close()

	client := NewDoHClient(nil)
	client.SetEndpoints([]string{sfSrv.URL, refusedSrv.URL, okSrv.URL})

	// 1. SERVFAIL + REFUSED fall back cleanly to okSrv.
	resp, err := client.Exchange(context.Background(), BuildDNSQuery(0x1122, "fallback.example.com", TypeA))
	if err != nil {
		t.Fatalf("Exchange fallback failed: %v", err)
	}
	ips, _ := ExtractAnswerIPs(resp)
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected fallback IPs: %v", ips)
	}

	// 2. TypeHTTPS response with 0 A records must be cached with negative=false!
	qHTTPS := BuildDNSQuery(0x3344, "https.example.com", TypeHTTPS)
	if _, err := client.Exchange(context.Background(), qHTTPS); err != nil {
		t.Fatalf("TypeHTTPS exchange failed: %v", err)
	}
	qParsed, _ := ParseDNSQuestion(qHTTPS)
	client.mu.RLock()
	entry, ok := client.cache[cacheKey{name: qParsed.Name, qtype: TypeHTTPS, qclass: ClassIN}]
	client.mu.RUnlock()
	if !ok || entry.negative {
		t.Fatalf("expected TypeHTTPS record to be cached positively (negative=false), ok=%v negative=%v", ok, entry.negative)
	}
}

func TestDNSServer_UDPTruncationTC1_AndTCPPipelining(t *testing.T) {
	// Return a large TXT response (>600 bytes) to trigger UDP TC=1 truncation when query has no EDNS0.
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q, err := ParseDNSQuestion(body)
		if err != nil {
			return
		}
		if q.QType == TypeTXT {
			hdr, _ := buildHeaderAndQuestion(body, RCodeNoError, 1)
			txt := make([]byte, 250)
			for i := range txt {
				txt[i] = 'a'
			}
			var rdata []byte
			for i := 0; i < 3; i++ {
				rdata = append(rdata, byte(len(txt)))
				rdata = append(rdata, txt...)
			}
			rr := make([]byte, 12+len(rdata))
			binary.BigEndian.PutUint16(rr[0:2], 0xC00C)
			binary.BigEndian.PutUint16(rr[2:4], TypeTXT)
			binary.BigEndian.PutUint16(rr[4:6], ClassIN)
			binary.BigEndian.PutUint32(rr[6:10], 60)
			binary.BigEndian.PutUint16(rr[10:12], uint16(len(rdata)))
			copy(rr[12:], rdata)
			_, _ = w.Write(append(hdr, rr...))
			return
		}
		resp, _ := BuildDNSResponseA(body, net.ParseIP("1.1.1.1"), 60)
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	srv, err := StartServer("127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Stop()
	srv.Client().SetEndpoints([]string{dohSrv.URL})

	udpConn, err := net.DialTimeout("udp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer udpConn.Close()
	_, _ = udpConn.Write(BuildDNSQuery(0x5566, "bigtxt.example.com", TypeTXT))
	_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, err := udpConn.Read(buf)
	if err != nil || n < 12 {
		t.Fatalf("udp read failed: n=%d err=%v", n, err)
	}
	flags := binary.BigEndian.Uint16(buf[2:4])
	if flags&0x0200 == 0 {
		t.Fatalf("expected TC=1 truncation bit on >512B UDP DNS response, flags=0x%04x", flags)
	}

	// Verify pipelined TCP queries on one connection.
	tcpConn, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer tcpConn.Close()
	q1 := BuildDNSQuery(0x0001, "pipe1.example.com", TypeA)
	q2 := BuildDNSQuery(0x0002, "pipe2.example.com", TypeA)
	var batch []byte
	for _, q := range [][]byte{q1, q2} {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(q)))
		batch = append(batch, l[:]...)
		batch = append(batch, q...)
	}
	if _, err := tcpConn.Write(batch); err != nil {
		t.Fatalf("tcp write pipeline: %v", err)
	}
	_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotIDs := make(map[uint16]bool)
	for i := 0; i < 2; i++ {
		var l [2]byte
		if _, err := io.ReadFull(tcpConn, l[:]); err != nil {
			t.Fatalf("tcp read len %d: %v", i, err)
		}
		rBody := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(tcpConn, rBody); err != nil {
			t.Fatalf("tcp read body %d: %v", i, err)
		}
		gotIDs[binary.BigEndian.Uint16(rBody[0:2])] = true
	}
	if !gotIDs[0x0001] || !gotIDs[0x0002] {
		t.Fatalf("expected both pipelined TCP DNS responses, got IDs=%v", gotIDs)
	}
}

func TestDNSHealthManager_SyncSmartDNS_RefreshConfig_AndBogonReject(t *testing.T) {
	initIsolatedTestConfig(t)

	fastSmart := newTestWireDoHServer(t, 0, "ok")
	defer fastSmart.Close()
	bogonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, _ := BuildDNSResponseA(body, net.ParseIP("127.0.0.1"), 60)
		_, _ = w.Write(resp)
	}))
	defer bogonSrv.Close()

	mgr := NewDNSHealthManager(NewDoHClient(nil), nil)
	mgr.SetCustomSeedsForTest(nil, []DNSSeedEntry{
		{URL: fastSmart.URL, Name: "Fast Smart", Kind: "smartdns"},
		{URL: bogonSrv.URL, Name: "Bogon Hijack", Kind: "smartdns"},
	})

	sum := mgr.ProbeAll(context.Background())
	if sum.AliveSmartDNSCount != 1 {
		t.Fatalf("expected loopback/bogon 127.0.0.1 DNS answer to be rejected, AliveSmartDNSCount=%d", sum.AliveSmartDNSCount)
	}

	// Test SyncConfiguredSmartDNS immediate update & clear recomputation.
	mgr.SyncConfiguredSmartDNS("https://manual.smartdns.example/dns-query")
	if got := mgr.Summary().ActiveSmartDNS; got != "https://manual.smartdns.example/dns-query" {
		t.Fatalf("SyncConfiguredSmartDNS manual = %q", got)
	}
	mgr.SyncConfiguredSmartDNS("")
	if got := mgr.Summary().ActiveSmartDNS; got != fastSmart.URL {
		t.Fatalf("SyncConfiguredSmartDNS clear should recompute fastest alive %q, got %q", fastSmart.URL, got)
	}

	// Test RefreshConfiguredEndpointsFromConfig adds/removes custom DNS while keeping probe stats.
	_ = config.Update(func(c *config.AppConfig) {
		c.CustomDNSURLs = []string{"smartdns|https://custom-one.example/dns-query"}
	})
	mgr.RefreshConfiguredEndpointsFromConfig()
	snap := mgr.Summary()
	var sawCustom, sawFastAlive bool
	for _, ep := range snap.Endpoints {
		if ep.URL == "https://custom-one.example/dns-query" {
			sawCustom = true
		}
		if ep.URL == fastSmart.URL && ep.Alive {
			sawFastAlive = true
		}
	}
	if !sawCustom || !sawFastAlive {
		t.Fatalf("RefreshConfiguredEndpointsFromConfig failed: sawCustom=%v sawFastAlive=%v", sawCustom, sawFastAlive)
	}

	_ = config.Update(func(c *config.AppConfig) {
		c.CustomDNSURLs = nil
	})
	mgr.RefreshConfiguredEndpointsFromConfig()
	for _, ep := range mgr.Summary().Endpoints {
		if ep.URL == "https://custom-one.example/dns-query" {
			t.Fatal("expected removed CustomDNSURL to be reconciled out of summary.Endpoints")
		}
	}
}

func TestPACRulesLocaldomainAndTUNRange(t *testing.T) {
	if !IsLocalOrLAN("nas.localdomain") || !IsLocalOrLAN("198.18.0.1") || !IsLocalOrLAN("198.19.255.1") {
		t.Fatal("expected .localdomain and 198.18.0.0/15 to be classified as local/LAN")
	}
}

func TestAntigravityHostsAndApps(t *testing.T) {
	antigravityHosts := []string{
		"antigravity.google",
		"sub.antigravity.google:443",
		"antigravity-unleash.goog",
		"daily-cloudcode-pa.googleapis.com",
		"cloudcode-pa.googleapis.com",
		"aicode.googleapis.com",
		"aisandbox-pa.googleapis.com",
		"aiplatform.googleapis.com",
		"sub.aiplatform.googleapis.com",
		"generativelanguage.googleapis.com",
		"cloudresourcemanager.googleapis.com",
		"oauth2.googleapis.com",
		"accounts.google.com",
		"play.googleapis.com",
		"www.googleapis.com",
		"lh3.googleusercontent.com",
		"googleusercontent.com",
		"edgedl.me.gvt1.com",
		"storage.googleapis.com",
		"DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM.",
	}
	for _, h := range antigravityHosts {
		if !IsAntigravityHost(h) {
			t.Fatalf("expected IsAntigravityHost(%q) == true", h)
		}
		if !IsAIDomain(h) {
			t.Fatalf("expected IsAIDomain(%q) == true", h)
		}
		if !IsOverseasTarget(h) {
			t.Fatalf("expected IsOverseasTarget(%q) == true", h)
		}
	}

	for _, nonAG := range []string{"", "youtube.com", "api.openai.com", "claude.ai", "example.com", "127.0.0.1"} {
		if IsAntigravityHost(nonAG) {
			t.Fatalf("expected IsAntigravityHost(%q) == false", nonAG)
		}
	}

	for _, app := range []string{
		"antigravity",
		"Antigravity.exe",
		`C:\Users\Test\AppData\Local\Programs\Antigravity\Antigravity.exe`,
		"language_server",
		"language_server.exe",
		"LANGUAGE_SERVER_WINDOWS_X64.EXE",
	} {
		if !IsAntigravityApp(app) {
			t.Fatalf("expected IsAntigravityApp(%q) == true", app)
		}
	}

	for _, nonApp := range []string{"", "   ", "chrome.exe", "claude.exe", "nekobox.exe"} {
		if IsAntigravityApp(nonApp) {
			t.Fatalf("expected IsAntigravityApp(%q) == false", nonApp)
		}
	}
}

func TestGoogleAIAndAIRegionRestrictedHosts(t *testing.T) {
	googleAIHosts := []string{
		"gemini.google.com",
		"aistudio.google.com",
		"alkalimakersuite-pa.clients6.google.com",
		"bard.google.com",
		"labs.google",
		"labs.google.com",
		"flow.google.com",
		"jules.google.com",
		"notebook.google.com",
		"notebooklm.google.com",
		"opal.google",
		"opal.withgoogle.com",
		"stitch.withgoogle.com",
		"generativelanguage.googleapis.com",
		"aiplatform.googleapis.com",
		"aisandbox-pa.googleapis.com",
		"GEMINI.GOOGLE.COM:443",
		"sub.flow.google.com.",
	}
	for _, h := range googleAIHosts {
		if !IsGoogleAIHost(h) {
			t.Fatalf("expected IsGoogleAIHost(%q) == true", h)
		}
		if !IsAIRegionRestrictedHost(h) {
			t.Fatalf("expected IsAIRegionRestrictedHost(%q) == true", h)
		}
	}

	antigravityOnly := []string{
		"antigravity.google",
		"aicode.googleapis.com",
		"daily-cloudcode-pa.googleapis.com",
		"cloudcode-pa.googleapis.com",
	}
	for _, h := range antigravityOnly {
		if !IsAntigravityHost(h) {
			t.Fatalf("expected IsAntigravityHost(%q) == true", h)
		}
		if !IsAIRegionRestrictedHost(h) {
			t.Fatalf("expected IsAIRegionRestrictedHost(%q) == true", h)
		}
	}

	nonRestricted := []string{
		"",
		"claude.ai",
		"api.openai.com",
		"youtube.com",
		"www.youtube.com",
		"chatgpt.com",
		"example.com",
	}
	for _, h := range nonRestricted {
		if IsGoogleAIHost(h) {
			t.Fatalf("expected IsGoogleAIHost(%q) == false", h)
		}
		if IsAIRegionRestrictedHost(h) {
			t.Fatalf("expected IsAIRegionRestrictedHost(%q) == false", h)
		}
	}
}

func makeTestSDNSStamp(host, path string) string {
	var raw []byte
	raw = append(raw, 0x02) // DoH
	var props [8]byte
	raw = append(raw, props[:]...)
	raw = append(raw, 0) // empty addr
	raw = append(raw, 0) // empty hash
	raw = append(raw, byte(len(host)))
	raw = append(raw, host...)
	raw = append(raw, byte(len(path)))
	raw = append(raw, path...)
	return "sdns://" + base64.RawURLEncoding.EncodeToString(raw)
}

func TestParseDiscoveredDNSCatalogFilteringAndFormats(t *testing.T) {
	initIsolatedTestConfig(t)
	cfg := config.Get()

	stamp := makeTestSDNSStamp("doh-stamp.example.net", "/dns-query")
	mdAndTXT := strings.Join([]string{
		"# Curated Resolvers",
		"| Provider | Endpoint | Notes |",
		"| --- | --- | --- |",
		"| Public DoH | [https://doh1.example.net/dns-query](https://doh1.example.net/dns-query{?dns}) | Clean |",
		"| ControlD Free | `https://freedns.controld.com/p0` | SmartDNS uncensored |",
		"| ControlD AdBlock | `https://freedns.controld.com/p2` | SmartDNS blocks malware and ads |",
		"| AdGuard AdBlock | `https://dns.adguard-dns.com/dns-query` | Ad blocking |",
		"| AdGuard IP AdBlock | `https://94.140.14.14/dns-query` | AdGuard |",
		"| AdFilter | `https://per.adfilter.net/dns-query` | AdFilter |",
		"| CIRA Family | `https://family.canadianshield.cira.ca/dns-query` | Family |",
		"smartdns|https://smart1.example.net/dns-query",
		"doh|https://doh2.example.net/dns-query",
		stamp,
		// Docs/homepage links without known DNS paths must be ignored:
		"https://github.com/curl/curl",
		"https://quad9.net/privacy",
		// Blacklisted / private / bogon / loopback hosts must be rejected:
		"https://dns.yandex.ru/dns-query",
		"https://doh.by/dns-query",
		"https://doh.cn/dns-query",
		"https://dns.ir/dns-query",
		"https://dns.kp/dns-query",
		"https://127.0.0.1/dns-query",
		"https://localhost/dns-query",
		"https://[::1]/dns-query",
		"https://192.168.1.1/dns-query",
		"https://10.0.0.1/dns-query",
		"https://172.16.0.5/dns-query",
		"https://100.64.1.1/dns-query",
		"https://169.254.1.1/dns-query",
		"https://198.18.0.1/dns-query",
		"https://printer.local/dns-query",
		"http://insecure.example.net/dns-query",
	}, "\n")

	parsed := parseDiscoveredDNSCatalog([]byte(mdAndTXT), cfg)
	want := map[string]string{
		"https://doh1.example.net/dns-query":      "doh",
		"https://freedns.controld.com/p0":         "smartdns",
		"https://smart1.example.net/dns-query":    "smartdns",
		"https://doh2.example.net/dns-query":      "doh",
		"https://doh-stamp.example.net/dns-query": "doh",
	}
	if len(parsed) != len(want) {
		t.Fatalf("expected %d filtered entries, got %d: %+v", len(want), len(parsed), parsed)
	}
	for _, entry := range parsed {
		wKind, ok := want[entry.URL]
		if !ok || entry.Kind != wKind {
			t.Fatalf("unexpected parsed entry: %+v", entry)
		}
	}

	jsonCatalog := `{"endpoints":["doh|https://json-doh.example.net/dns-query",{"url":"https://json-smart.example.net/dns-query","name":"JSON Smart","kind":"smartdns"},"https://127.0.0.1/dns-query","https://blocked.ru/dns-query"]}`
	jsonParsed := parseDiscoveredDNSCatalog([]byte(jsonCatalog), cfg)
	if len(jsonParsed) != 2 {
		t.Fatalf("expected 2 JSON entries after filtering, got %d: %+v", len(jsonParsed), jsonParsed)
	}
}

func newDomainRoutedTLSDoHTestServer(t *testing.T, domains []string, poisonHosts map[string]net.IP) (*httptest.Server, *http.Client) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "dns-test.example.net"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              domains,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		answerIP := net.ParseIP("93.184.216.34")
		host, _, _ := net.SplitHostPort(r.Host)
		if host == "" {
			host = r.Host
		}
		if pIP, poisoned := poisonHosts[strings.ToLower(host)]; poisoned {
			answerIP = pIP
		}
		resp, bErr := BuildDNSResponseA(body, answerIP, 60)
		if bErr != nil {
			http.Error(w, bErr.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	srv.StartTLS()

	srvAddr := srv.Listener.Addr().String()
	client := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, srvAddr)
			},
		},
	}
	return srv, client
}

func TestDNSHealthManager_DiscoverSourcesQuotaPersistenceAndZeroLeaks(t *testing.T) {
	initIsolatedTestConfig(t)

	var allDomains []string
	var txtLines []string
	for i := 1; i <= 10; i++ {
		h := fmt.Sprintf("doh%d.example.net", i)
		allDomains = append(allDomains, h)
		txtLines = append(txtLines, fmt.Sprintf("doh|https://%s/dns-query", h))
	}
	for i := 1; i <= 4; i++ {
		h := fmt.Sprintf("smart%d.example.net", i)
		allDomains = append(allDomains, h)
		txtLines = append(txtLines, fmt.Sprintf("smartdns|https://%s/dns-query", h))
	}
	// Poisoned SmartDNS returning 127.0.0.1 and valid 5th SmartDNS discovered via GitHub Search API fallback.
	allDomains = append(allDomains, "poison-smart.example.net", "gh-smart5.example.net", "gh-doh11.example.net")
	txtLines = append(txtLines, "smartdns|https://poison-smart.example.net/dns-query")
	// Blacklisted & private hosts in TXT must never pass.
	txtLines = append(txtLines, "https://bad.ru/dns-query", "https://192.168.10.1/dns-query", "https://127.0.0.1/dns-query")

	poisonHosts := map[string]net.IP{
		"poison-smart.example.net": net.ParseIP("127.0.0.1"),
	}
	dohSrv, routedClient := newDomainRoutedTLSDoHTestServer(t, allDomains, poisonHosts)
	defer dohSrv.Close()

	var txtHits, ghSearchHits atomic.Int32
	var catalogSrv *httptest.Server
	catalogSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public-list.txt":
			txtHits.Add(1)
			_, _ = io.WriteString(w, strings.Join(txtLines, "\n"))
		case "/search/repositories":
			ghSearchHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]string{
					{"full_name": "test/doh-list", "default_branch": "main"},
				},
			})
		case "/repos/test/doh-list/contents":
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{
					"name":         "resolvers.md",
					"path":         "resolvers.md",
					"type":         "file",
					"download_url": catalogSrv.URL + "/raw/resolvers.md",
				},
			})
		case "/raw/resolvers.md":
			_, _ = io.WriteString(w, "| Name | URL |\n| --- | --- |\n| GH Smart5 | smartdns|https://gh-smart5.example.net/dns-query |\n| GH DoH11 | https://gh-doh11.example.net/dns-query |\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer catalogSrv.Close()

	// Route catalogSrv HTTP requests to catalogSrv and TLS DoH requests to dohSrv.
	combinedClient := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: routedClient.Transport.(*http.Transport).TLSClientConfig,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == strings.TrimPrefix(catalogSrv.URL, "http://") {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
				}
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, dohSrv.Listener.Addr().String())
			},
		},
	}

	prevGH := githubDNSDiscoveryURL
	githubDNSDiscoveryURL = catalogSrv.URL + "/search/repositories?q=doh"
	defer func() { githubDNSDiscoveryURL = prevGH }()

	poolPath := filepath.Join(t.TempDir(), "working_dns_pool.json")
	mgr := NewDNSHealthManager(NewDoHClient(nil), nil)
	mgr.SetCustomSeedsForTest(nil, nil)
	mgr.SetDiscoverySourcesForTest([]string{catalogSrv.URL + "/public-list.txt"})
	mgr.SetHTTPClientForTest(combinedClient)
	mgr.SetPoolPath(poolPath)

	added := mgr.DiscoverSourcesNow(context.Background())
	if added != 16 {
		t.Fatalf("expected 16 live discovered entries (11 DoH + 5 SmartDNS, excluding poison/blacklisted/private), got %d", added)
	}
	sum := mgr.Summary()
	if sum.AliveDoHCount < config.TargetDoHNodes || sum.AliveSmartDNSCount < config.TargetSmartDNSNodes {
		t.Fatalf("expected >=%d DoH and >=%d SmartDNS alive, got doh=%d smart=%d",
			config.TargetDoHNodes, config.TargetSmartDNSNodes, sum.AliveDoHCount, sum.AliveSmartDNSCount)
	}
	for _, ep := range sum.Endpoints {
		if ep.URL == "https://poison-smart.example.net/dns-query" && ep.Alive {
			t.Fatal("expected poisoned 127.0.0.1 SmartDNS endpoint to be rejected")
		}
	}
	if txtHits.Load() == 0 || ghSearchHits.Load() == 0 {
		t.Fatalf("expected both TXT list and GitHub Search fallback hits, got txt=%d gh=%d", txtHits.Load(), ghSearchHits.Load())
	}

	// Verify working_dns_pool.json was persisted atomically on disk.
	rawPool, err := os.ReadFile(poolPath)
	if err != nil {
		t.Fatalf("expected persisted pool file %s: %v", poolPath, err)
	}
	var diskSeeds []DNSSeedEntry
	if err := json.Unmarshal(rawPool, &diskSeeds); err != nil || len(diskSeeds) != 16 {
		t.Fatalf("expected 16 persisted DNSSeedEntry records, got len=%d err=%v", len(diskSeeds), err)
	}

	// When quotas are already healthy (>=10 DoH & >=5 SmartDNS), refreshAndProbe must do ZERO discovery work!
	txtBefore := txtHits.Load()
	ghBefore := ghSearchHits.Load()

	mgr2 := NewDNSHealthManager(NewDoHClient(nil), nil)
	mgr2.SetCustomSeedsForTest(nil, nil)
	mgr2.SetDiscoverySourcesForTest([]string{catalogSrv.URL + "/public-list.txt"})
	mgr2.SetHTTPClientForTest(combinedClient)
	mgr2.SetIntervalsForTest(10*time.Millisecond, time.Hour, 10*time.Minute)
	mgr2.SetPoolPath(poolPath)

	baseGoroutines := runtime.NumGoroutine()
	mgr2.Start(context.Background())

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s := mgr2.Summary()
		if s.AliveDoHCount >= config.TargetDoHNodes && s.AliveSmartDNSCount >= config.TargetSmartDNSNodes {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	s2 := mgr2.Summary()
	if s2.AliveDoHCount < config.TargetDoHNodes || s2.AliveSmartDNSCount < config.TargetSmartDNSNodes {
		mgr2.Stop()
		t.Fatalf("expected mgr2 loaded from SetPoolPath to reach healthy quotas, got doh=%d smart=%d", s2.AliveDoHCount, s2.AliveSmartDNSCount)
	}
	mgr2.Stop()

	if txtHits.Load() != txtBefore || ghSearchHits.Load() != ghBefore {
		t.Fatalf("quota skip violated: expected 0 external discovery hits when >=10 DoH & >=5 SmartDNS already alive, got txt +%d gh +%d",
			txtHits.Load()-txtBefore, ghSearchHits.Load()-ghBefore)
	}

	leakDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(leakDeadline) {
		if runtime.NumGoroutine() <= baseGoroutines+1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseGoroutines+1 {
		t.Fatalf("goroutine leak after Start/Stop: base=%d after=%d", baseGoroutines, got)
	}
}

func TestDNSBlacklistFiltersCNAndBannedProviders(t *testing.T) {
	initIsolatedTestConfig(t)
	cfg := config.Get()

	// Markdown / text catalog containing CN IP-based AliDNS, RU Yandex, IR Shecan, duplicate family filter, and clean endpoints.
	mdCatalog := `
| alidns-doh | https://123.184.198.22/dns-query |
| alidns-doh | https://8.129.152.230/dns-query |
| Yandex DNS | https://77.88.8.8/dns-query |
| Shecan IR  | https://free.shecan.ir/dns-query |
| AdGuard Family | https://family.adguard-dns.com/dns-query |
| ControlD Free | https://freedns.controld.com/p0 |
| Cloudflare | https://1.1.1.1/dns-query |
`
	parsedMD := parseDiscoveredDNSCatalog([]byte(mdCatalog), cfg)
	for _, e := range parsedMD {
		if strings.Contains(e.URL, "123.184.198.22") || strings.Contains(e.URL, "8.129.152.230") ||
			strings.Contains(e.URL, "77.88.8.8") || strings.Contains(e.URL, "shecan") {
			t.Fatalf("banned provider/IP slipped into parseDiscoveredDNSCatalog: %+v", e)
		}
		if strings.Contains(e.URL, "family.adguard-dns.com") && e.Kind == "smartdns" {
			t.Fatalf("family filter must not be mislabeled as smartdns: %+v", e)
		}
	}
	if len(parsedMD) < 2 {
		t.Fatalf("expected clean endpoints retained, got %+v", parsedMD)
	}

	// JSON catalog with explicit "country": "CN" and banned provider names must also be dropped.
	jsonCatalog := `[
		{"url":"https://39.103.26.204/dns-query","name":"custom-resolver","kind":"doh","country":"CN"},
		{"url":"https://120.55.203.44/dns-query","name":"alidns-doh","kind":"doh"},
		{"url":"https://1.0.0.1/dns-query","name":"Cloudflare 1.0.0.1","kind":"doh","country":"US"}
	]`
	parsedJSON := parseDiscoveredDNSCatalog([]byte(jsonCatalog), cfg)
	if len(parsedJSON) != 1 || parsedJSON[0].URL != "https://1.0.0.1/dns-query" {
		t.Fatalf("expected only Cloudflare 1.0.0.1 after CN filter, got %+v", parsedJSON)
	}

	// loadPoolFromDisk must scrub any pre-existing blacklisted/CN entries and duplicate URLs.
	tmpPool := filepath.Join(t.TempDir(), "working_dns_pool.json")
	dirtyPool := `[
		{"url":"https://123.184.198.22/dns-query","name":"alidns-doh","kind":"doh"},
		{"url":"https://9.9.9.9/dns-query","name":"Quad9","kind":"doh"},
		{"url":"https://9.9.9.9/dns-query","name":"Quad9 dup","kind":"smartdns"},
		{"url":"https://freedns.controld.com/p0","name":"ControlD Free","kind":"smartdns"}
	]`
	if err := os.WriteFile(tmpPool, []byte(dirtyPool), 0o600); err != nil {
		t.Fatalf("write tmpPool: %v", err)
	}
	mgr := NewDNSHealthManager(NewDoHClient(nil), nil)
	mgr.SetCustomSeedsForTest(nil, nil)
	mgr.SetPoolPath(tmpPool)
	mgr.loadPoolFromDisk()
	mgr.mu.RLock()
	seeds := append([]DNSSeedEntry(nil), mgr.sourceSeeds...)
	mgr.mu.RUnlock()
	if len(seeds) != 2 {
		t.Fatalf("expected 2 clean deduplicated seeds from disk, got %d: %+v", len(seeds), seeds)
	}
}

func TestDNSHealthManager_RefreshAndProbeAutoDiscoveryCooldownAndPublicURLs(t *testing.T) {
	initIsolatedTestConfig(t)

	urls := PublicDNSSourceURLs()
	if len(urls) < 2 {
		t.Fatalf("expected curated PublicDNSSourceURLs, got %v", urls)
	}
	cfg := config.Get()
	for _, u := range urls {
		if !strings.HasPrefix(u, "https://") || cfg.IsBlacklistedDNSHost(u) {
			t.Fatalf("invalid curated PublicDNSSourceURL: %q", u)
		}
	}

	var hits atomic.Int32
	catSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "doh|https://cand1.example.net/dns-query\n")
	}))
	defer catSrv.Close()

	dohSrv, routedClient := newDomainRoutedTLSDoHTestServer(t, []string{"cand1.example.net"}, nil)
	defer dohSrv.Close()

	combinedClient := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: routedClient.Transport.(*http.Transport).TLSClientConfig,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == strings.TrimPrefix(catSrv.URL, "http://") {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
				}
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, dohSrv.Listener.Addr().String())
			},
		},
	}

	prevGH := githubDNSDiscoveryURL
	githubDNSDiscoveryURL = ""
	defer func() { githubDNSDiscoveryURL = prevGH }()

	mgr := NewDNSHealthManager(NewDoHClient(nil), nil)
	mgr.SetCustomSeedsForTest(nil, nil)
	mgr.SetDiscoverySourcesForTest([]string{catSrv.URL + "/list.txt"})
	mgr.SetHTTPClientForTest(combinedClient)
	mgr.SetIntervalsForTest(10*time.Millisecond, time.Hour, 10*time.Minute)

	// First refreshAndProbe (below quota on startup): triggers discovery immediately.
	mgr.refreshAndProbe(context.Background())
	if hits.Load() != 1 {
		t.Fatalf("expected initial refreshAndProbe to trigger discovery once, hits=%d", hits.Load())
	}
	// Second immediate refreshAndProbe (still below quota 1 < 10): must skip due to 10m discoverCooldown.
	mgr.refreshAndProbe(context.Background())
	if hits.Load() != 1 {
		t.Fatalf("expected discoverCooldown to suppress repeat discovery, hits=%d", hits.Load())
	}
}

func TestTelegramCIDRs_GoogleAuth_AndSmartDNSPriorityRules(t *testing.T) {
	// Telegram DC IPs, domains, and desktop apps must all resolve via IsTelegramTarget.
	for _, host := range []string{"149.154.175.50", "91.108.56.100", "91.108.4.5", "95.161.76.100", "2001:b28:f23d:f001::a"} {
		if !IsTelegramIP(host) || !IsTelegramTarget(host, "") {
			t.Fatalf("expected IsTelegramIP/Target(%q) == true", host)
		}
	}
	if IsTelegramIP("8.8.8.8") || IsTelegramIP("1.1.1.1") {
		t.Fatal("unexpected non-Telegram IP match in IsTelegramIP")
	}
	for _, app := range []string{"Telegram.exe", `C:\Users\Test\AppData\Roaming\Telegram Desktop\Telegram.exe`, "AyuGram.exe", "Unigram.exe"} {
		if !IsTelegramApp(app) || !IsTelegramTarget("198.51.100.10", app) {
			t.Fatalf("expected IsTelegramApp/Target(%q) == true", app)
		}
	}

	// Google Auth & sign-in endpoints share non-RU/non-HK AI eligibility.
	for _, host := range []string{"ogs.google.com", "accounts.youtube.com", "clients6.google.com", "apis.google.com", "myaccount.google.com", "recaptcha.net"} {
		if !IsGoogleAuthHost(host) || !IsAIRegionRestrictedHost(host) || !IsOverseasTarget(host) {
			t.Fatalf("expected Google Auth host %q to be region-protected", host)
		}
	}

	// Strict overseas apps vs SmartDNS-priority games/media/dev apps.
	for _, app := range []string{"Cursor.exe", "Windsurf.exe", "Signal.exe", "Viber.exe", "Figma.exe", "Canva.exe"} {
		if !IsStrictOverseasApp(app) {
			t.Fatalf("expected IsStrictOverseasApp(%q) == true", app)
		}
		if IsSmartDNSPriorityTarget("example.com", app) {
			t.Fatalf("strict overseas app %q must not fall into SmartDNS priority", app)
		}
	}
	for _, host := range []string{"roblox.com", "brawlstars.com", "spotify.com", "netflix.com", "hub.docker.com", "plugins.jetbrains.com", "github.com"} {
		if !IsSmartDNSPriorityDomain(host) || !IsSmartDNSPriorityTarget(host, "") {
			t.Fatalf("expected IsSmartDNSPriorityDomain/Target(%q) == true", host)
		}
	}
	for _, app := range []string{"RobloxPlayerBeta.exe", "HD-Player.exe", "Spotify.exe", "Docker Desktop.exe", "RiotClientServices.exe"} {
		if !IsSmartDNSPriorityApp(app) || !IsSmartDNSPriorityTarget("203.0.113.5", app) {
			t.Fatalf("expected IsSmartDNSPriorityApp/Target(%q) == true", app)
		}
	}
	if IsSmartDNSPriorityTarget("yandex.ru", "chrome.exe") || IsSmartDNSPriorityTarget("chatgpt.com", "chrome.exe") {
		t.Fatal("Russian or AI domains must never classify into SmartDNS priority")
	}

	// Google Search, Gemini, Workspace, Google Auth, and Antigravity hosts MUST share ONE unified
	// strict Antigravity/Google egress policy (IsAIRegionRestrictedHost + IsAIDomain + IsOverseasTarget),
	// and MUST NEVER classify into SmartDNS priority.
	googleSearchUnified := []string{
		"google.com",
		"gstatic.com",
		"gemini.gstatic.com",
		"googleusercontent.com",
		"lh3.googleusercontent.com",
		"clients6.google.com",
		"waa-pa.clients6.google.com",
		"withgoogle.com",
		"opal.withgoogle.com",
		"g.co",
		"goo.gl",
		"www.google.com",
		"www.gstatic.com",
		"ssl.gstatic.com",
		"fonts.gstatic.com",
		"fonts.googleapis.com",
		"encrypted-tbn0.gstatic.com",
		"encrypted-tbn1.gstatic.com",
		"encrypted-tbn2.gstatic.com",
		"encrypted-tbn3.gstatic.com",
		"translate.google.com",
		"csp.withgoogle.com",
		"waa-pa.googleapis.com",
		"play.google.com",
	}
	for _, h := range googleSearchUnified {
		if !IsGoogleSearchOrWorkspaceHost(h) {
			t.Fatalf("expected IsGoogleSearchOrWorkspaceHost(%q) == true", h)
		}
		if !IsAIRegionRestrictedHost(h) || !IsAIDomain(h) || !IsOverseasTarget(h) {
			t.Fatalf("expected unified Google Search/Workspace host %q to match strict AI egress (Restricted=%v, IsAIDomain=%v, IsOverseasTarget=%v)",
				h, IsAIRegionRestrictedHost(h), IsAIDomain(h), IsOverseasTarget(h))
		}
		if IsSmartDNSPriorityTarget(h, "") || IsSmartDNSPriorityTarget(h, "chrome.exe") || IsSmartDNSPriorityTarget(h, "Spotify.exe") {
			t.Fatalf("expected %q NEVER to match IsSmartDNSPriorityTarget", h)
		}
	}
	for _, h := range []string{
		"gemini.google.com",
		"aistudio.google.com",
		"flow.google.com",
		"labs.google.com",
		"accounts.google.com",
		"ogs.google.com",
		"waa-pa.clients6.google.com",
		"oauthaccountmanager.googleapis.com",
		"accounts.youtube.com",
		"daily-cloudcode-pa.googleapis.com",
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"cloudaicompanion.googleapis.com",
		"businessaicode.googleapis.com",
		"antigravity-auto-updater-974169037036.us-central1.run.app",
		"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
		"lh3.googleusercontent.com",
		"gemini.gstatic.com",
	} {
		if !IsAIRegionRestrictedHost(h) || !IsAIDomain(h) || !IsOverseasTarget(h) {
			t.Fatalf("expected region-restricted AI/Auth host %q to match IsAIRegionRestrictedHost && IsAIDomain && IsOverseasTarget", h)
		}
		if IsSmartDNSPriorityTarget(h, "chrome.exe") || IsSmartDNSPriorityTarget(h, "") {
			t.Fatalf("expected region-restricted AI/Auth host %q NEVER to match IsSmartDNSPriorityTarget", h)
		}
	}

	// Zero-Whitelist check: unrelated generic domains and Android captive portal check must remain non-overseas.
	for _, generic := range []string{"example.com", "connectivitycheck.gstatic.com", "evil-gstatic.com", "notgoogle.com"} {
		if IsGoogleSearchOrWorkspaceHost(generic) || IsAIDomain(generic) || IsAIRegionRestrictedHost(generic) || IsOverseasTarget(generic) {
			t.Fatalf("Zero-Whitelist violation for %q", generic)
		}
	}
}

func TestYouTubeShortsAndMediaBeaconRules(t *testing.T) {
	youtubeCoreAndCDN := []string{
		"youtube.com",
		"www.youtube.com",
		"m.youtube.com",
		"youtu.be",
		"ytimg.com",
		"i.ytimg.com",
		"yt3.ggpht.com",
		"yt4.ggpht.com",
		"ggpht.com",
		"googlevideo.com",
		"rr4---sn-nx5pm-3ggl.googlevideo.com",
		"c.youtube.com",
		"rr1---sn-aj5go5-53.c.youtube.com",
		"rr5---sn-5goeen7y.c.youtube.com",
		"youtube-nocookie.com",
		"youtubekids.com",
	}
	for _, h := range youtubeCoreAndCDN {
		if !IsYouTubeDomain(h) {
			t.Fatalf("expected IsYouTubeDomain(%q) == true", h)
		}
		if IsAIDomain(h) || IsAIRegionRestrictedHost(h) || IsOverseasTarget(h) || IsGoogleSearchOrWorkspaceHost(h) {
			t.Fatalf("YouTube core/CDN host %q must stay strictly on DPI Desync (AI=%v Restricted=%v Overseas=%v Search=%v)",
				h, IsAIDomain(h), IsAIRegionRestrictedHost(h), IsOverseasTarget(h), IsGoogleSearchOrWorkspaceHost(h))
		}
	}

	shortsMediaHosts := []string{
		"rr1---sn-aj5go5-53.c.youtube.com",
		"rr5---sn-5goeen7y.c.youtube.com",
		"rr4---sn-nx5pm-3ggl.googlevideo.com",
	}
	for _, h := range shortsMediaHosts {
		if !IsGoogleVideoDomain(h) {
			t.Fatalf("expected IsGoogleVideoDomain(%q) == true", h)
		}
		if !IsYouTubeDomain(h) {
			t.Fatalf("expected IsYouTubeDomain(%q) == true", h)
		}
	}

	shortsInfraHosts := []string{
		"yt3.googleusercontent.com",
		"yt4.googleusercontent.com",
		"jnn-pa.googleapis.com",
		"youtube.googleapis.com",
		"youtubei.googleapis.com",
		"redirector.gvt1.com",
		"beacons.gcp.gvt2.com",
		"beacons2.gvt2.com",
		"beacons5.gvt3.com",
	}
	for _, h := range shortsInfraHosts {
		if !IsYouTubeDomain(h) {
			t.Fatalf("expected IsYouTubeDomain(%q) == true", h)
		}
		if !IsYouTubeMediaOrBeaconDomain(h) {
			t.Fatalf("expected IsYouTubeMediaOrBeaconDomain(%q) == true", h)
		}
		if IsAntigravityHost(h) {
			t.Fatalf("expected IsAntigravityHost(%q) == false", h)
		}
		if IsAIDomain(h) || IsAIRegionRestrictedHost(h) || IsGoogleSearchOrWorkspaceHost(h) {
			t.Fatalf("expected Shorts infra %q excluded from AI/Search/Restricted", h)
		}
		if IsOverseasTarget(h) {
			t.Fatalf("expected IsOverseasTarget(%q) == false (must not divert Shorts assets to slow proxy)", h)
		}
	}

	// Sign-in on YouTube must remain protected across all auth/AI/overseas checks.
	if !IsGoogleAuthHost("accounts.youtube.com") || !IsAIRegionRestrictedHost("accounts.youtube.com") ||
		!IsAIDomain("accounts.youtube.com") || !IsOverseasTarget("accounts.youtube.com") {
		t.Fatal("expected accounts.youtube.com to stay protected in GoogleAuth, AIRegionRestricted, AIDomain, and OverseasTarget")
	}
	if IsYouTubeMediaOrBeaconDomain("accounts.youtube.com") || IsYouTubeMediaOrBeaconDomain("lh3.googleusercontent.com") {
		t.Fatal("accounts.youtube.com and lh3.googleusercontent.com must not be exempted as YouTube media/beacons")
	}
}

func TestAISPACDNAuthBotCheckAndAntigravitySandboxHosts(t *testing.T) {
	aiCDNsAndAuthHosts := []string{
		// Antigravity
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"cloudaicompanion.googleapis.com",
		"businessaicode.googleapis.com",
		"antigravity-auto-updater-974169037036.us-central1.run.app",
		"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
		"lh3.googleusercontent.com",
		// ChatGPT & Claude
		"assets-proxy.anthropic.com",
		"assets.claude.ai",
		"statsigapi.net",
		"featureassets.org",
		"assetsconfigcdn.org",
		"prodregistryv2.org",
		"cdn.oaistatic.com",
		"persistent.oaistatic.com",
		"intercomcdn.com",
		"js.intercomcdn.com",
		"api-iam.intercom.io",
		"challenges.cloudflare.com",
		"turnstile.cloudflare.com",
		"browser-intake-datadoghq.com",
		// Qwen
		"chat.qwen.ai",
		"qwenlm.ai",
		"chat.qwenlm.ai",
		"g.alicdn.com",
		"assets.alicdn.com",
		"at.alicdn.com",
		"o.alicdn.com",
		"img.alicdn.com",
		// DeepSeek
		"fe-static.deepseek.com",
		"cdn.deepseek.com",
		"static.deepseek.com",
		"api.deepseek.com",
		// Higgsfield & AI Creative
		"assets.higgsfield.ai",
		"l10n.higgsfield.ai",
		"cdn.higgsfield.ai",
		"api.higgsfield.ai",
		"clerk.higgsfield.ai",
		"accounts.higgsfield.ai",
		"clerk.accounts.dev",
		"cdn-prod.securiti.ai",
		"magi.com",
		"sand.ai",
	}
	for _, h := range aiCDNsAndAuthHosts {
		for _, bannedTLD := range []string{".ru", ".cn", ".by", ".ir", ".kp"} {
			if strings.HasSuffix(h, bannedTLD) {
				t.Fatalf("forbidden TLD %s in AI host %q", bannedTLD, h)
			}
		}
		if !IsAIDomain(h) {
			t.Fatalf("expected IsAIDomain(%q) == true", h)
		}
		if !IsOverseasTarget(h) {
			t.Fatalf("expected IsOverseasTarget(%q) == true", h)
		}
		if IsSmartDNSPriorityTarget(h, "chrome.exe") {
			t.Fatalf("AI SPA CDN/Auth host %q must not fall back to SmartDNS priority", h)
		}
	}

	// Ensure banned TLD / Russian hosts remain blocked from Overseas routing even if crafted.
	for _, banned := range []string{"ai.ru", "search.cn", "test.by", "api.ir", "portal.kp"} {
		if IsAIDomain(banned) || IsOverseasTarget(banned) {
			t.Fatalf("banned TLD host %q must never match AI/Overseas", banned)
		}
	}
}

func TestRejectFilteringResolversInDiscoveryAndProbePool(t *testing.T) {
	initIsolatedTestConfig(t)
	cfg := config.Get()

	rejectedURLs := []string{
		"https://94.140.14.14/dns-query",
		"https://94.140.15.15/dns-query",
		"https://94.140.14.15/dns-query",
		"https://94.140.15.16/dns-query",
		"https://dns.adguard-dns.com/dns-query",
		"https://family.adguard-dns.com/dns-query",
		"https://freedns.controld.com/p1",
		"https://freedns.controld.com/p2",
		"https://freedns.controld.com/p3",
		"https://per.adfilter.net/dns-query",
		"https://syd.adfilter.net/dns-query",
		"https://adl.adfilter.net/dns-query",
		"https://protected.canadianshield.cira.ca/dns-query",
		"https://family.canadianshield.cira.ca/dns-query",
		"https://private.canadianshield.cira.ca/dns-query",
		"https://doh.cleanbrowsing.org/doh/family-filter/",
		"https://dns.nextdns.io/abc123",
		"https://security.cloudflare-dns.com/dns-query",
		"https://family.cloudflare-dns.com/dns-query",
		"https://one.one.one.one/family",
		"https://one.one.one.one/security",
		"https://1.1.1.2/dns-query",
		"https://1.1.1.3/dns-query",
		"https://adblock.dns.mullvad.net/dns-query",
		"https://base.dns.mullvad.net/dns-query",
		"https://extended.dns.mullvad.net/dns-query",
		"https://all.dns.mullvad.net/dns-query",
	}
	allowedURLs := []string{
		"https://94.140.14.140/dns-query",
		"https://94.140.14.141/dns-query",
		"https://unfiltered.adguard-dns.com/dns-query",
		"https://9.9.9.10/dns-query",
		"https://149.112.112.10/dns-query",
		"https://dns10.quad9.net/dns-query",
		"https://freedns.controld.com/p0",
		"https://freedns.controld.com/uncensored",
		"https://dns.mullvad.net/dns-query",
		"https://1.1.1.1/dns-query",
		"https://8.8.8.8/dns-query",
	}

	var mdLines []string
	for _, u := range rejectedURLs {
		mdLines = append(mdLines, u)
	}
	// Context-based rejection vs negated unfiltered description.
	mdLines = append(mdLines,
		"| Custom AdBlock | https://custom-adblock.example.net/dns-query | Blocks ads and trackers |",
		"| Clean Open | https://clean-open.example.net/dns-query | Unfiltered DNS, no adblock, no malware |",
	)
	for _, u := range allowedURLs {
		mdLines = append(mdLines, u)
	}

	parsed := parseDiscoveredDNSCatalog([]byte(strings.Join(mdLines, "\n")), cfg)
	parsedMap := make(map[string]bool, len(parsed))
	for _, e := range parsed {
		parsedMap[e.URL] = true
	}

	for _, bad := range rejectedURLs {
		if parsedMap[bad] {
			t.Fatalf("filtering resolver %s slipped into parseDiscoveredDNSCatalog", bad)
		}
	}
	if parsedMap["https://custom-adblock.example.net/dns-query"] {
		t.Fatal("context-flagged adblock resolver slipped into parseDiscoveredDNSCatalog")
	}
	if !parsedMap["https://clean-open.example.net/dns-query"] {
		t.Fatal("negated-filter description wrongly rejected clean-open.example.net")
	}
	for _, good := range allowedURLs {
		if !parsedMap[good] {
			t.Fatalf("expected genuine unfiltered resolver %s to pass parseDiscoveredDNSCatalog", good)
		}
	}

	// Verify buildProbePool rejects filtering resolvers and keeps unfiltered ones.
	mgr := NewDNSHealthManager(NewDoHClient(nil), nil)
	var testSeeds []DNSSeedEntry
	for _, u := range rejectedURLs {
		testSeeds = append(testSeeds, DNSSeedEntry{URL: u, Name: "bad", Kind: "doh"})
	}
	for _, u := range allowedURLs {
		testSeeds = append(testSeeds, DNSSeedEntry{URL: u, Name: "good", Kind: "doh"})
	}
	mgr.SetCustomSeedsForTest(testSeeds, nil)
	pool := mgr.buildProbePool(cfg)
	poolMap := make(map[string]bool, len(pool))
	for _, e := range pool {
		poolMap[e.URL] = true
	}
	for _, bad := range rejectedURLs {
		if poolMap[bad] {
			t.Fatalf("filtering resolver %s slipped into buildProbePool", bad)
		}
	}
	for _, good := range allowedURLs {
		if !poolMap[good] {
			t.Fatalf("expected unfiltered resolver %s in buildProbePool", good)
		}
	}

	// Verify TrustedDoHSeeds, BootstrapDoHIPs, and repo data/working_dns_pool.json are clean.
	for _, seed := range TrustedDoHSeeds {
		if isFilteringDNSResolverEntry(seed.URL, "", seed.Name, "") {
			t.Fatalf("TrustedDoHSeeds contains filtering resolver: %+v", seed)
		}
		if strings.Contains(seed.URL, "94.140.14.14/") || strings.Contains(seed.URL, "94.140.15.15/") {
			t.Fatalf("TrustedDoHSeeds still contains AdGuard ad-blocking IP: %+v", seed)
		}
	}
	if _, hasAdguardBlock := BootstrapDoHIPs["dns.adguard-dns.com"]; hasAdguardBlock {
		t.Fatal("BootstrapDoHIPs must not contain ad-blocking dns.adguard-dns.com")
	}
	if _, hasUnfilteredAG := BootstrapDoHIPs["unfiltered.adguard-dns.com"]; !hasUnfilteredAG {
		t.Fatal("BootstrapDoHIPs missing unfiltered.adguard-dns.com")
	}
	if _, hasQuad9Unfiltered := BootstrapDoHIPs["dns10.quad9.net"]; !hasQuad9Unfiltered {
		t.Fatal("BootstrapDoHIPs missing dns10.quad9.net")
	}

	repoPoolPath := filepath.Join("..", "..", "data", "working_dns_pool.json")
	if raw, err := os.ReadFile(repoPoolPath); err == nil {
		var entries []DNSSeedEntry
		if uErr := json.Unmarshal(raw, &entries); uErr != nil {
			t.Fatalf("unmarshal %s: %v", repoPoolPath, uErr)
		}
		if len(entries) < 10 {
			t.Fatalf("expected >=10 clean unfiltered entries in %s, got %d", repoPoolPath, len(entries))
		}
		for _, e := range entries {
			if strings.Contains(strings.ToLower(e.URL), "comss.one") {
				t.Fatalf("blacklisted RU-bootstrap dns.comss.one still in %s", repoPoolPath)
			}
			if isFilteringDNSResolverEntry(e.URL, "", e.Name, "") {
				t.Fatalf("filtering resolver %+v still present in %s", e, repoPoolPath)
			}
		}
	}
}

func TestDNSHealthManager_ProbeAllRejectsSinkholeAndBlacklistedBootstrapIP(t *testing.T) {
	initIsolatedTestConfig(t)

	// 1. Live sinkhole check on mc.yandex.ru for non-loopback HTTPS resolvers.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	domains := []string{
		"clean.doh.example.net",
		"sinkhole-zero.doh.example.net",
		"sinkhole-loop.doh.example.net",
		"sinkhole-nx.doh.example.net",
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "sinkhole-test.example.net"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              domains,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	dohSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q, qErr := ParseDNSQuestion(body)
		if qErr != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		host, _, _ := net.SplitHostPort(r.Host)
		if host == "" {
			host = r.Host
		}
		var resp []byte
		if q.Name == probeSinkholeTestDomain {
			switch strings.ToLower(host) {
			case "sinkhole-zero.doh.example.net":
				resp, _ = BuildDNSResponseA(body, net.IPv4zero, 60)
			case "sinkhole-loop.doh.example.net":
				resp, _ = BuildDNSResponseA(body, net.IPv4(127, 0, 0, 1), 60)
			case "sinkhole-nx.doh.example.net":
				resp, _ = BuildNXDomainDNSResponse(body)
			default:
				resp, _ = BuildDNSResponseA(body, net.IPv4(77, 88, 21, 119), 60)
			}
		} else {
			resp, _ = BuildDNSResponseA(body, net.IPv4(93, 184, 216, 34), 60)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	dohSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	dohSrv.StartTLS()
	defer dohSrv.Close()

	mgr := NewDNSHealthManager(NewDoHClient(nil), nil)
	mgr.SetHTTPClientForTest(&http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, dohSrv.Listener.Addr().String())
			},
		},
	})
	mgr.SetCustomSeedsForTest([]DNSSeedEntry{
		{URL: "https://clean.doh.example.net/dns-query", Name: "Clean", Kind: "doh"},
		{URL: "https://sinkhole-zero.doh.example.net/dns-query", Name: "SinkholeZero", Kind: "doh"},
		{URL: "https://sinkhole-loop.doh.example.net/dns-query", Name: "SinkholeLoop", Kind: "doh"},
		{URL: "https://sinkhole-nx.doh.example.net/dns-query", Name: "SinkholeNX", Kind: "doh"},
	}, nil)

	sum := mgr.ProbeAll(context.Background())
	if sum.AliveDoHCount != 1 || sum.ActiveDoHURL != "https://clean.doh.example.net/dns-query" {
		t.Fatalf("expected only clean.doh.example.net alive after mc.yandex.ru sinkhole check, got %+v", sum)
	}

	// 2. Blacklisted bootstrap IP (RU IP) rejected directly inside ProbeAll when NewDNSHealthManager wires physical bootstrap dialer.
	origDefault := DefaultDoHEndpoints
	defer func() {
		DefaultDoHEndpoints = origDefault
		SetBootstrapIPBlacklistChecker(nil)
	}()

	bootstrapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		hdr, err := buildHeaderAndQuestion(body, RCodeNoError, 2)
		if err != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		var out []byte
		out = append(out, hdr...)
		appendA := func(ip net.IP) {
			var rr [16]byte
			binary.BigEndian.PutUint16(rr[0:2], 0xC00C)
			binary.BigEndian.PutUint16(rr[2:4], TypeA)
			binary.BigEndian.PutUint16(rr[4:6], ClassIN)
			binary.BigEndian.PutUint32(rr[6:10], 60)
			binary.BigEndian.PutUint16(rr[10:12], 4)
			copy(rr[12:16], ip.To4())
			out = append(out, rr[:]...)
		}
		appendA(net.ParseIP("45.8.146.110"))
		appendA(net.ParseIP("91.107.124.176"))
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer bootstrapSrv.Close()

	DefaultDoHEndpoints = []string{bootstrapSrv.URL}
	SetBootstrapIPBlacklistChecker(func(_ context.Context, ips []string) map[string]bool {
		res := make(map[string]bool)
		for _, ip := range ips {
			if ip == "45.8.146.110" || ip == "91.107.124.176" {
				res[ip] = true
			}
		}
		return res
	})

	bootstrapAddr := strings.TrimPrefix(bootstrapSrv.URL, "http://")
	var dialedMu sync.Mutex
	var dialedTargets []string
	forwardDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == bootstrapAddr {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
		}
		dialedMu.Lock()
		dialedTargets = append(dialedTargets, addr)
		dialedMu.Unlock()
		return nil, fmt.Errorf("unexpected dial to %s", addr)
	}

	mgrBoot := NewDNSHealthManager(NewDoHClient(forwardDial), forwardDial)
	mgrBoot.SetCustomSeedsForTest(nil, []DNSSeedEntry{
		{URL: "https://ru-smart.example.invalid/dns-query", Name: "RU SmartDNS", Kind: "smartdns"},
	})
	bootSum := mgrBoot.ProbeAll(context.Background())
	if bootSum.AliveSmartDNSCount != 0 || len(bootSum.Endpoints) != 1 {
		t.Fatalf("expected RU-bootstrap SmartDNS rejected (AliveSmartDNSCount=0), got %+v", bootSum)
	}
	if bootSum.Endpoints[0].Alive || !strings.Contains(bootSum.Endpoints[0].LastError, "blacklisted") {
		t.Fatalf("expected Alive=false with blacklisted LastError, got %+v", bootSum.Endpoints[0])
	}
	dialedMu.Lock()
	if len(dialedTargets) != 0 {
		dialedMu.Unlock()
		t.Fatalf("expected 0 TCP dials to blacklisted RU bootstrap IPs, got %v", dialedTargets)
	}
	dialedMu.Unlock()
}
