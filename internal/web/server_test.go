package web

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ewwonet/internal/autodetect"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/router"
	"ewwonet/internal/telemetry"
)

func setupTestWebServer(t *testing.T) (*Server, http.Handler, chan struct{}) {
	t.Helper()
	dir := t.TempDir()
	if _, err := config.Load(filepath.Join(dir, "ewwonet_config.json")); err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := kb.Init(filepath.Join(dir, "knowledge_base.json")); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}

	pm := manager.NewManager(router.DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "de_1",
			Protocol:    "vless",
			Host:        "198.51.100.10",
			Port:        443,
			CountryCode: "DE",
			CountryName: "Германия",
			Flag:        "🇩🇪",
			PingMs:      42,
			SpeedMbps:   35.5,
			IsAlive:     true,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := router.NewRouter(pm, nil, nil, dir)
	shutdownCh := make(chan struct{}, 1)
	srv := NewServer(pm, rtr, nil, nil, shutdownCh)
	return srv, srv.Handler(), shutdownCh
}

func doJSONReq(t *testing.T, handler http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestWebServerStatusAndStaticEmbeddedAssets(t *testing.T) {
	srv, handler, _ := setupTestWebServer(t)

	// 1. /api/status must return config.Version and exact schema fields.
	rec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/status code = %d, body = %s", rec.Code, rec.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	if st["version"] != config.Version {
		t.Fatalf("version = %v, want %s", st["version"], config.Version)
	}
	if st["active_country"] != "DE" {
		t.Fatalf("active_country = %v, want DE", st["active_country"])
	}
	if int(st["active_ping"].(float64)) != 42 {
		t.Fatalf("active_ping = %v, want 42", st["active_ping"])
	}
	if v, ok := st["active_udp"].(float64); !ok || int64(v) != 0 {
		t.Fatalf("active_udp = %v (present=%v), want 0", st["active_udp"], ok)
	}
	if v, ok := st["total_udp"].(float64); !ok || int64(v) != 0 {
		t.Fatalf("total_udp = %v (present=%v), want 0", st["total_udp"], ok)
	}
	if v, ok := st["udp_tun_supported"].(bool); !ok || !v {
		t.Fatalf("udp_tun_supported = %v (present=%v), want true", st["udp_tun_supported"], ok)
	}
	if v, ok := st["udp_nodes_verified"].(float64); !ok || int(v) != 0 {
		t.Fatalf("udp_nodes_verified = %v (present=%v), want 0", st["udp_nodes_verified"], ok)
	}
	if v, ok := st["udp_nodes_target"].(float64); !ok || int(v) != config.TargetUDPNodes {
		t.Fatalf("udp_nodes_target = %v (present=%v), want %d", st["udp_nodes_target"], ok, config.TargetUDPNodes)
	}
	if v, ok := st["desync_pool_count"].(float64); !ok || int(v) != 0 {
		t.Fatalf("desync_pool_count = %v (present=%v), want 0", st["desync_pool_count"], ok)
	}
	if v, ok := st["desync_target_count"].(float64); !ok || int(v) != config.TargetDesyncPoolSize {
		t.Fatalf("desync_target_count = %v (present=%v), want %d", st["desync_target_count"], ok, config.TargetDesyncPoolSize)
	}
	if v, ok := st["ai_clean_nodes"].(float64); !ok || int(v) != 0 {
		t.Fatalf("ai_clean_nodes = %v (present=%v), want 0", st["ai_clean_nodes"], ok)
	}
	if v, ok := st["doh_alive_count"].(float64); !ok || int(v) != 0 {
		t.Fatalf("doh_alive_count = %v (present=%v), want 0", st["doh_alive_count"], ok)
	}
	if v, ok := st["smartdns_alive_count"].(float64); !ok || int(v) != 0 {
		t.Fatalf("smartdns_alive_count = %v (present=%v), want 0", st["smartdns_alive_count"], ok)
	}
	if v, ok := st["fast_speed_nodes"].(float64); !ok || int(v) != 1 {
		t.Fatalf("fast_speed_nodes = %v (present=%v), want 1", st["fast_speed_nodes"], ok)
	}
	if v, ok := st["min_speed_target_mbps"].(float64); !ok || v != config.TargetMinSpeedMbps {
		t.Fatalf("min_speed_target_mbps = %v (present=%v), want %.1f", st["min_speed_target_mbps"], ok, config.TargetMinSpeedMbps)
	}
	if v, ok := st["active_upload_speed"].(float64); !ok || v != 0 {
		t.Fatalf("active_upload_speed = %v (present=%v), want 0", st["active_upload_speed"], ok)
	}
	if v, ok := st["min_upload_target_mbps"].(float64); !ok || v != config.TargetMinUploadMbps {
		t.Fatalf("min_upload_target_mbps = %v (present=%v), want %.1f", st["min_upload_target_mbps"], ok, config.TargetMinUploadMbps)
	}
	if v, ok := st["tier0_pool_count"].(float64); !ok || int(v) != 0 {
		t.Fatalf("tier0_pool_count = %v (present=%v), want 0", st["tier0_pool_count"], ok)
	}
	if v, ok := st["emergency_pool_count"].(float64); !ok || int(v) != 1 {
		t.Fatalf("emergency_pool_count = %v (present=%v), want 1", st["emergency_pool_count"], ok)
	}
	if v, ok := st["gemini_region_protected"].(bool); !ok || !v {
		t.Fatalf("gemini_region_protected = %v (present=%v), want true", st["gemini_region_protected"], ok)
	}

	srv.pm.SetNodeUDPSupported("de_1", true)
	rec2 := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if rec2.Code != http.StatusOK {
		t.Fatalf("/api/status code = %d, body = %s", rec2.Code, rec2.Body.String())
	}
	var st2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &st2); err != nil {
		t.Fatalf("unmarshal /api/status 2: %v", err)
	}
	if v, ok := st2["udp_nodes_verified"].(float64); !ok || int(v) != 1 {
		t.Fatalf("udp_nodes_verified after SetNodeUDPSupported = %v (present=%v), want 1", st2["udp_nodes_verified"], ok)
	}

	// 2. Embedded static index.html must use v2.10.271, ewwo branding + about/donate links, have NO fonts.googleapis.com or UpDate0909, and set no-cache.
	idxReq := httptest.NewRequest(http.MethodGet, "/", nil)
	idxRec := httptest.NewRecorder()
	handler.ServeHTTP(idxRec, idxReq)
	if idxRec.Code != http.StatusOK {
		t.Fatalf("GET / code = %d", idxRec.Code)
	}
	if cc := idxRec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("Cache-Control = %q, want no-cache, no-store, must-revalidate", cc)
	}
	html := idxRec.Body.String()
	if strings.Contains(html, "fonts.googleapis.com") {
		t.Fatalf("embedded index.html contains forbidden fonts.googleapis.com reference")
	}
	if !strings.Contains(html, "2.10.271") {
		t.Fatalf("embedded index.html does not contain version 2.10.271")
	}
	if !strings.Contains(html, "https://ewwonet.ewwo.workers.dev/") || !strings.Contains(html, "О программе") {
		t.Fatalf("embedded index.html missing About site link")
	}
	if !strings.Contains(html, `class="dev-name">ewwo</span>`) ||
		!strings.Contains(html, "https://ewwonet.ewwo.workers.dev/donate/") ||
		!strings.Contains(html, "Поблагодарить разработчика") {
		t.Fatalf("embedded index.html missing ewwo branding or voluntary donate link")
	}
	if strings.Contains(html, "UpDate0909") || strings.Contains(html, "t.me/UpDate0909") {
		t.Fatalf("embedded index.html still contains legacy UpDate0909 Telegram credit")
	}
	if strings.Contains(html, `id="transportToolsLabel"`) {
		t.Fatalf("embedded index.html must preserve intact DEC-06 DOM without extra #transportToolsLabel element")
	}
	for _, mustID := range []string{`id="autonomyPoolLabel"`, `id="readinessTriplet"`, `id="readyBrowserPill"`, `id="readyAiPill"`, `id="readyAgPill"`} {
		if !strings.Contains(html, mustID) {
			t.Fatalf("embedded index.html missing %s", mustID)
		}
	}
	jsReq := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	jsRec := httptest.NewRecorder()
	handler.ServeHTTP(jsRec, jsReq)
	jsBody := jsRec.Body.String()
	if jsRec.Code != http.StatusOK || !strings.Contains(jsBody, "function updateUI(data)") {
		t.Fatalf("embedded /app.js missing updateUI(data) or unexpected code %d", jsRec.Code)
	}
	if !strings.Contains(jsBody, "active_upload_speed") || !strings.Contains(jsBody, "tier0_pool_count") || !strings.Contains(jsBody, "comfort_pool_count") || !strings.Contains(jsBody, "emergency_pool_count") || !strings.Contains(jsBody, "tgws_ready") || !strings.Contains(jsBody, "masque_ready") || !strings.Contains(jsBody, "channel_tools") || !strings.Contains(jsBody, "🚀 ↓") {
		t.Fatalf("embedded /app.js missing bidirectional speed, Tier 0/Comfort/Emergency, or transport tools rendering")
	}
	if strings.Contains(jsBody, "UpDate0909") {
		t.Fatalf("embedded /app.js must not contain UpDate0909")
	}
}

func TestWebServerTopCountriesAndNoWhitelist(t *testing.T) {
	_, handler, _ := setupTestWebServer(t)

	// /api/top-countries
	rec := doJSONReq(t, handler, http.MethodGet, "/api/top-countries", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/top-countries code = %d", rec.Code)
	}
	var countries []checker.CountrySummary
	if err := json.Unmarshal(rec.Body.Bytes(), &countries); err != nil {
		t.Fatalf("unmarshal top-countries: %v", err)
	}
	if len(countries) != 1 || countries[0].CountryCode != "DE" || countries[0].BestPingMs != 42 {
		t.Fatalf("unexpected /api/top-countries: %+v", countries)
	}

	// /api/set-allowed-countries MUST NOT exist (404).
	badRec := doJSONReq(t, handler, http.MethodPost, "/api/set-allowed-countries", map[string]any{
		"countries": []string{"DE"},
	})
	if badRec.Code != http.StatusNotFound {
		t.Fatalf("/api/set-allowed-countries code = %d, want 404", badRec.Code)
	}
}

func TestWebServerDirectAppsCustomProxiesBlacklistAndShutdown(t *testing.T) {
	_, handler, shutdownCh := setupTestWebServer(t)

	// /api/add-direct-app with {"path": ...} and {"app": ...}
	r1 := doJSONReq(t, handler, http.MethodPost, "/api/add-direct-app", map[string]string{
		"path": `C:\Games\Launcher.exe`,
	})
	if r1.Code != http.StatusOK {
		t.Fatalf("add-direct-app path code = %d, body = %s", r1.Code, r1.Body.String())
	}
	r2 := doJSONReq(t, handler, http.MethodPost, "/api/add-direct-app", map[string]string{
		"app": "steam",
	})
	if r2.Code != http.StatusOK {
		t.Fatalf("add-direct-app app code = %d, body = %s", r2.Code, r2.Body.String())
	}

	rList := doJSONReq(t, handler, http.MethodGet, "/api/direct-apps", nil)
	var apps []string
	if err := json.Unmarshal(rList.Body.Bytes(), &apps); err != nil {
		t.Fatalf("unmarshal direct-apps: %v", err)
	}
	if len(apps) != 2 || apps[0] != "launcher.exe" || apps[1] != "steam.exe" {
		t.Fatalf("unexpected direct-apps = %v", apps)
	}

	// /api/custom-proxies/add
	cpRec := doJSONReq(t, handler, http.MethodPost, "/api/custom-proxies/add", map[string]string{
		"proxies": "socks5://198.51.100.77:1080#Germany",
	})
	if cpRec.Code != http.StatusOK {
		t.Fatalf("custom-proxies/add code = %d, body = %s", cpRec.Code, cpRec.Body.String())
	}
	cpListRec := doJSONReq(t, handler, http.MethodGet, "/api/custom-proxies", nil)
	var cpList struct {
		Count   int `json:"count"`
		Proxies []struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(cpListRec.Body.Bytes(), &cpList); err != nil {
		t.Fatalf("unmarshal custom-proxies: %v", err)
	}
	if cpList.Count != 1 || cpList.Proxies[0].Host != "198.51.100.77" || cpList.Proxies[0].Port != 1080 {
		t.Fatalf("unexpected custom-proxies = %+v", cpList)
	}

	// /api/set-blacklist-countries must retain core banned [RU, BY, CN, IR, KP] + new entry
	blRec := doJSONReq(t, handler, http.MethodPost, "/api/set-blacklist-countries", map[string]any{
		"countries": []string{"KP", "ZZ"},
	})
	if blRec.Code != http.StatusOK {
		t.Fatalf("set-blacklist-countries code = %d, body = %s", blRec.Code, blRec.Body.String())
	}
	for _, must := range []string{"RU", "BY", "CN", "IR", "KP", "ZZ"} {
		if !config.IsCountryBanned(must) {
			t.Fatalf("expected %s to remain/be blacklisted", must)
		}
	}

	// /api/shutdown must trigger shutdownCh
	shutRec := doJSONReq(t, handler, http.MethodPost, "/api/shutdown", nil)
	if shutRec.Code != http.StatusOK {
		t.Fatalf("/api/shutdown code = %d", shutRec.Code)
	}
	select {
	case <-shutdownCh:
	default:
		t.Fatalf("expected /api/shutdown to signal shutdownCh")
	}
}

func TestWebServerSmartAutoDetectAndSmartDNS(t *testing.T) {
	srv, handler, _ := setupTestWebServer(t)
	defer srv.router.Stop()

	// 1. Verify /api/status includes smart_auto_detect, smart_dns_url, auto_detected_count.
	rec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/status code = %d", rec.Code)
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	if v, ok := st["smart_auto_detect"].(bool); !ok || !v {
		t.Fatalf("smart_auto_detect = %v (present=%v), want true", st["smart_auto_detect"], ok)
	}
	if v, ok := st["smart_dns_url"].(string); !ok || v != "" {
		t.Fatalf("smart_dns_url = %v (present=%v), want empty string", st["smart_dns_url"], ok)
	}
	if v, ok := st["auto_detected_count"].(float64); !ok || int(v) != 0 {
		t.Fatalf("auto_detected_count = %v (present=%v), want 0", st["auto_detected_count"], ok)
	}

	// 2. Toggle autodetect and ai via /api/toggle-service.
	tRec := doJSONReq(t, handler, http.MethodPost, "/api/toggle-service", map[string]any{
		"service": "autodetect",
		"enabled": false,
	})
	if tRec.Code != http.StatusOK {
		t.Fatalf("toggle autodetect code = %d, body = %s", tRec.Code, tRec.Body.String())
	}
	if config.Get().SmartAutoDetect {
		t.Fatal("expected SmartAutoDetect=false after toggle")
	}

	aiRec := doJSONReq(t, handler, http.MethodPost, "/api/toggle-service", map[string]any{
		"service": "ai",
		"enabled": false,
	})
	if aiRec.Code != http.StatusOK {
		t.Fatalf("toggle ai code = %d, body = %s", aiRec.Code, aiRec.Body.String())
	}
	if config.Get().AIRouting {
		t.Fatal("expected AIRouting=false after toggle")
	}

	// 3. /api/set-smart-dns validation and persistence.
	badDNS := doJSONReq(t, handler, http.MethodPost, "/api/set-smart-dns", map[string]string{
		"url": "http://1.1.1.1/dns-query",
	})
	if badDNS.Code != http.StatusBadRequest {
		t.Fatalf("set-smart-dns http:// code = %d, want 400", badDNS.Code)
	}

	goodDNS := doJSONReq(t, handler, http.MethodPost, "/api/set-smart-dns", map[string]string{
		"url": "https://dns.example.org/dns-query",
	})
	if goodDNS.Code != http.StatusOK {
		t.Fatalf("set-smart-dns https:// code = %d, body = %s", goodDNS.Code, goodDNS.Body.String())
	}
	if got := config.Get().SmartDNSURL; got != "https://dns.example.org/dns-query" {
		t.Fatalf("SmartDNSURL = %q, want https://dns.example.org/dns-query", got)
	}

	clearDNS := doJSONReq(t, handler, http.MethodPost, "/api/set-smart-dns", map[string]string{
		"url": "",
	})
	if clearDNS.Code != http.StatusOK {
		t.Fatalf("clear set-smart-dns code = %d, body = %s", clearDNS.Code, clearDNS.Body.String())
	}
	if got := config.Get().SmartDNSURL; got != "" {
		t.Fatalf("SmartDNSURL after clear = %q, want empty", got)
	}

	// 4. /api/autodetect/probe: empty domain returns HTTP 400.
	emptyProbe := doJSONReq(t, handler, http.MethodPost, "/api/autodetect/probe", map[string]string{
		"domain": "   ",
	})
	if emptyProbe.Code != http.StatusBadRequest {
		t.Fatalf("empty probe code = %d, want 400", emptyProbe.Code)
	}

	// 5. /api/autodetect/probe with a real local TLS server returns ProbeReport JSON and updates auto_detected_count.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "OK")
	}))
	defer tlsSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	srv.router.SetDetector(autodetect.NewDetector(autodetect.Config{
		PM:          srv.pm,
		ProbeScheme: "https",
		RootCAs:     pool,
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, tlsSrv.Listener.Addr().String())
		},
	}))

	probeRec := doJSONReq(t, handler, http.MethodPost, "/api/autodetect/probe", map[string]string{
		"domain": "example.com",
	})
	if probeRec.Code != http.StatusOK {
		t.Fatalf("probe code = %d, body = %s", probeRec.Code, probeRec.Body.String())
	}
	var report autodetect.ProbeReport
	if err := json.Unmarshal(probeRec.Body.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal ProbeReport: %v", err)
	}
	if report.Domain != "example.com" || report.Policy != "direct" || report.ProbeReason != "direct_ok" || report.DirectMs <= 0 {
		t.Fatalf("unexpected ProbeReport: %+v", report)
	}

	// Confirm auto_detected_count incremented in /api/status.
	recAfter := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	var stAfter map[string]any
	if err := json.Unmarshal(recAfter.Body.Bytes(), &stAfter); err != nil {
		t.Fatalf("unmarshal /api/status after probe: %v", err)
	}
	if v, ok := stAfter["auto_detected_count"].(float64); !ok || int(v) != 1 {
		t.Fatalf("auto_detected_count after probe = %v (present=%v), want 1", stAfter["auto_detected_count"], ok)
	}
}

func TestWebServerDNSHealthProbeToggleAndCustomDNS(t *testing.T) {
	srv, handler, _ := setupTestWebServer(t)
	defer srv.router.Stop()

	// Real local wire-DNS DoH & SmartDNS test servers.
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, err := dns.BuildDNSResponseA(body, net.IPv4(1, 1, 1, 1), 60)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	smartSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, err := dns.BuildDNSResponseA(body, net.IPv4(198, 51, 100, 55), 60)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer smartSrv.Close()

	dh := srv.router.DNSHealth()
	if dh == nil {
		t.Fatal("expected non-nil router DNSHealth()")
	}
	dh.SetCustomSeedsForTest(
		[]dns.DNSSeedEntry{{URL: dohSrv.URL, Name: "Local DoH", Kind: "doh"}},
		[]dns.DNSSeedEntry{{URL: smartSrv.URL, Name: "Local SmartDNS", Kind: "smartdns"}},
	)

	// 1. /api/status initial DNS health fields.
	stRec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if stRec.Code != http.StatusOK {
		t.Fatalf("/api/status code = %d, body = %s", stRec.Code, stRec.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	for _, key := range []string{
		"auto_smart_dns",
		"active_doh_url",
		"active_doh_ms",
		"active_smart_dns",
		"active_smart_dns_ms",
		"alive_doh_count",
		"alive_smart_dns_count",
	} {
		if _, ok := st[key]; !ok {
			t.Fatalf("/api/status missing expected DNS field %q", key)
		}
	}
	if v, ok := st["auto_smart_dns"].(bool); !ok || !v {
		t.Fatalf("auto_smart_dns = %v, want true", st["auto_smart_dns"])
	}

	// 2. GET /api/dns/health before probe.
	hRec := doJSONReq(t, handler, http.MethodGet, "/api/dns/health", nil)
	if hRec.Code != http.StatusOK {
		t.Fatalf("GET /api/dns/health code = %d, body = %s", hRec.Code, hRec.Body.String())
	}

	// 3. POST /api/dns/probe executes real wire-DNS probes and populates summary + /api/status.
	pRec := doJSONReq(t, handler, http.MethodPost, "/api/dns/probe", nil)
	if pRec.Code != http.StatusOK {
		t.Fatalf("POST /api/dns/probe code = %d, body = %s", pRec.Code, pRec.Body.String())
	}
	var sum dns.DNSHealthSummary
	if err := json.Unmarshal(pRec.Body.Bytes(), &sum); err != nil {
		t.Fatalf("unmarshal /api/dns/probe: %v", err)
	}
	if sum.ActiveDoHURL != dohSrv.URL || sum.AliveDoHCount != 1 || sum.ActiveDoHMs <= 0 {
		t.Fatalf("unexpected DoH probe summary: %+v", sum)
	}
	if sum.ActiveSmartDNS != smartSrv.URL || sum.AliveSmartDNSCount != 1 || sum.ActiveSmartDNSMs <= 0 {
		t.Fatalf("unexpected SmartDNS probe summary: %+v", sum)
	}

	stAfterProbeRec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	var stAfterProbe map[string]any
	if err := json.Unmarshal(stAfterProbeRec.Body.Bytes(), &stAfterProbe); err != nil {
		t.Fatalf("unmarshal /api/status after probe: %v", err)
	}
	if stAfterProbe["active_doh_url"] != dohSrv.URL || stAfterProbe["active_smart_dns"] != smartSrv.URL {
		t.Fatalf("unexpected /api/status DNS fields after probe: %+v", stAfterProbe)
	}
	if v, ok := stAfterProbe["doh_alive_count"].(float64); !ok || int(v) != 1 {
		t.Fatalf("doh_alive_count after probe = %v (present=%v), want 1", stAfterProbe["doh_alive_count"], ok)
	}
	if v, ok := stAfterProbe["smartdns_alive_count"].(float64); !ok || int(v) != 1 {
		t.Fatalf("smartdns_alive_count after probe = %v (present=%v), want 1", stAfterProbe["smartdns_alive_count"], ok)
	}

	// 4. Toggle autosmartdns off and back on via /api/toggle-service.
	offRec := doJSONReq(t, handler, http.MethodPost, "/api/toggle-service", map[string]any{
		"service": "autosmartdns",
		"enabled": false,
	})
	if offRec.Code != http.StatusOK {
		t.Fatalf("toggle autosmartdns off code = %d, body = %s", offRec.Code, offRec.Body.String())
	}
	if config.Get().AutoSmartDNS {
		t.Fatal("expected AutoSmartDNS=false after toggle")
	}
	if eff := srv.router.EffectiveSmartDNSURL(); eff != "" {
		t.Fatalf("expected EffectiveSmartDNSURL empty when AutoSmartDNS=false, got %q", eff)
	}

	onRec := doJSONReq(t, handler, http.MethodPost, "/api/toggle-service", map[string]any{
		"service": "autosmartdns",
		"enabled": true,
	})
	if onRec.Code != http.StatusOK {
		t.Fatalf("toggle autosmartdns on code = %d, body = %s", onRec.Code, onRec.Body.String())
	}
	if !config.Get().AutoSmartDNS {
		t.Fatal("expected AutoSmartDNS=true after toggle")
	}
	if eff := srv.router.EffectiveSmartDNSURL(); eff != smartSrv.URL {
		t.Fatalf("expected EffectiveSmartDNSURL=%q after toggle on, got %q", smartSrv.URL, eff)
	}

	// 5. /api/dns/custom/add: reject http:// and .ru, accept valid https://, deduplicate.
	badHTTP := doJSONReq(t, handler, http.MethodPost, "/api/dns/custom/add", map[string]string{
		"url":  "http://1.1.1.1/dns-query",
		"kind": "doh",
	})
	if badHTTP.Code != http.StatusBadRequest {
		t.Fatalf("custom/add http:// code = %d, want 400", badHTTP.Code)
	}

	badRU := doJSONReq(t, handler, http.MethodPost, "/api/dns/custom/add", map[string]string{
		"url":  "https://dns.yandex.ru/dns-query",
		"kind": "doh",
	})
	if badRU.Code != http.StatusBadRequest {
		t.Fatalf("custom/add .ru code = %d, want 400", badRU.Code)
	}

	goodAdd1 := doJSONReq(t, handler, http.MethodPost, "/api/dns/custom/add", map[string]string{
		"url":  "https://dns.quad9.net/dns-query",
		"kind": "doh",
	})
	if goodAdd1.Code != http.StatusOK {
		t.Fatalf("custom/add valid https code = %d, body = %s", goodAdd1.Code, goodAdd1.Body.String())
	}
	// Duplicate normalized URL must not append twice.
	goodAddDup := doJSONReq(t, handler, http.MethodPost, "/api/dns/custom/add", map[string]string{
		"url":  "https://dns.quad9.net/dns-query",
		"kind": "smartdns",
	})
	if goodAddDup.Code != http.StatusOK {
		t.Fatalf("custom/add duplicate code = %d, body = %s", goodAddDup.Code, goodAddDup.Body.String())
	}
	if got := config.Get().CustomDNSURLs; len(got) != 1 || got[0] != "doh|https://dns.quad9.net/dns-query" {
		t.Fatalf("CustomDNSURLs after add+dup = %v, want [doh|https://dns.quad9.net/dns-query]", got)
	}

	goodAdd2 := doJSONReq(t, handler, http.MethodPost, "/api/dns/custom/add", map[string]string{
		"url":  "https://dns.adguard-dns.com/dns-query",
		"kind": "smartdns",
	})
	if goodAdd2.Code != http.StatusOK {
		t.Fatalf("custom/add second valid https code = %d, body = %s", goodAdd2.Code, goodAdd2.Body.String())
	}

	// 6. /api/dns/custom/remove: remove by bare URL and by kind|url.
	rm1 := doJSONReq(t, handler, http.MethodPost, "/api/dns/custom/remove", map[string]string{
		"url": "https://dns.quad9.net/dns-query",
	})
	if rm1.Code != http.StatusOK {
		t.Fatalf("custom/remove bare URL code = %d, body = %s", rm1.Code, rm1.Body.String())
	}
	if got := config.Get().CustomDNSURLs; len(got) != 1 || got[0] != "smartdns|https://dns.adguard-dns.com/dns-query" {
		t.Fatalf("CustomDNSURLs after bare remove = %v", got)
	}

	rm2 := doJSONReq(t, handler, http.MethodPost, "/api/dns/custom/remove", map[string]string{
		"url": "smartdns|https://dns.adguard-dns.com/dns-query",
	})
	if rm2.Code != http.StatusOK {
		t.Fatalf("custom/remove kind|url code = %d, body = %s", rm2.Code, rm2.Body.String())
	}
	if got := config.Get().CustomDNSURLs; len(got) != 0 {
		t.Fatalf("CustomDNSURLs after second remove = %v, want empty", got)
	}
}

func TestWebServerSecurityCSRFMethodAndSSRF(t *testing.T) {
	srv, handler, _ := setupTestWebServer(t)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	}()

	// 1. /api/calibrate must reject GET (405) and accept POST (200).
	calGet := doJSONReq(t, handler, http.MethodGet, "/api/calibrate", nil)
	if calGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/calibrate code = %d, want 405", calGet.Code)
	}
	calPost := doJSONReq(t, handler, http.MethodPost, "/api/calibrate", nil)
	if calPost.Code != http.StatusOK {
		t.Fatalf("POST /api/calibrate code = %d, body = %s", calPost.Code, calPost.Body.String())
	}

	// 2. CSRF header protections on mutating routes.
	csrfCases := []struct {
		name    string
		headers map[string]string
		host    string
	}{
		{"cross-site fetch metadata", map[string]string{"Sec-Fetch-Site": "cross-site"}, "127.0.0.1:9099"},
		{"external origin", map[string]string{"Origin": "https://evil.example"}, "127.0.0.1:9099"},
		{"null origin", map[string]string{"Origin": "null"}, "127.0.0.1:9099"},
		{"wrong-port loopback origin", map[string]string{"Origin": "http://127.0.0.1:8888"}, "127.0.0.1:9099"},
		{"external referer", map[string]string{"Referer": "https://evil.example/exploit.html"}, "127.0.0.1:9099"},
	}
	for _, tc := range csrfCases {
		req := httptest.NewRequest(http.MethodPost, "/api/toggle", strings.NewReader(`{}`))
		req.Host = tc.host
		req.Header.Set("Content-Type", "application/json")
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: expected 403, got %d (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Same-origin loopback request must succeed.
	sameReq := httptest.NewRequest(http.MethodPost, "/api/toggle", strings.NewReader(`{}`))
	sameReq.Host = "127.0.0.1:9099"
	sameReq.Header.Set("Origin", "http://127.0.0.1:9099")
	sameReq.Header.Set("Sec-Fetch-Site", "same-origin")
	sameReq.Header.Set("Content-Type", "application/json")
	sameRec := httptest.NewRecorder()
	handler.ServeHTTP(sameRec, sameReq)
	if sameRec.Code != http.StatusOK {
		t.Fatalf("same-origin toggle expected 200, got %d (%s)", sameRec.Code, sameRec.Body.String())
	}

	// 3. Non-JSON Content-Type with body on mutating POST must return 415.
	for _, ct := range []string{"application/x-www-form-urlencoded", "text/plain", "multipart/form-data; boundary=abc"} {
		req := httptest.NewRequest(http.MethodPost, "/api/toggle-service", strings.NewReader("service=tun&enabled=false"))
		req.Header.Set("Content-Type", ct)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("Content-Type %q expected 415, got %d (%s)", ct, rec.Code, rec.Body.String())
		}
	}

	// 4. SSRF protection on /api/sources/add, /api/dns/custom/add, and /api/set-smart-dns.
	ssrfTargets := []string{
		"https://127.0.0.1/dns-query",
		"https://localhost/dns-query",
		"https://169.254.169.254/latest/meta-data/",
		"https://10.0.0.1/internal",
		"https://[::1]/dns-query",
		"https://0x7f000001/dns-query",
	}
	for _, target := range ssrfTargets {
		rSrc := doJSONReq(t, handler, http.MethodPost, "/api/sources/add", map[string]string{"url": target})
		if rSrc.Code != http.StatusBadRequest {
			t.Fatalf("/api/sources/add %q expected 400, got %d (%s)", target, rSrc.Code, rSrc.Body.String())
		}
		rDns := doJSONReq(t, handler, http.MethodPost, "/api/dns/custom/add", map[string]string{"url": target, "kind": "doh"})
		if rDns.Code != http.StatusBadRequest {
			t.Fatalf("/api/dns/custom/add %q expected 400, got %d (%s)", target, rDns.Code, rDns.Body.String())
		}
		rSmart := doJSONReq(t, handler, http.MethodPost, "/api/set-smart-dns", map[string]string{"url": target})
		if rSmart.Code != http.StatusBadRequest {
			t.Fatalf("/api/set-smart-dns %q expected 400, got %d (%s)", target, rSmart.Code, rSmart.Body.String())
		}
	}
}

func TestWebServerEgressCustomProxyAliasSmartDNSClearTelemetryAndStop(t *testing.T) {
	srv, handler, _ := setupTestWebServer(t)

	// 1. /api/egress-ip must include country_name alongside country.
	egRec := doJSONReq(t, handler, http.MethodGet, "/api/egress-ip", nil)
	if egRec.Code != http.StatusOK {
		t.Fatalf("/api/egress-ip code = %d, body = %s", egRec.Code, egRec.Body.String())
	}
	var eg map[string]any
	if err := json.Unmarshal(egRec.Body.Bytes(), &eg); err != nil {
		t.Fatalf("unmarshal egress-ip: %v", err)
	}
	if _, ok := eg["country_name"]; !ok {
		t.Fatalf("expected country_name field in /api/egress-ip response: %+v", eg)
	}

	// 2. Custom proxy removal with scheme aliases (hy2 <-> hysteria2, ss <-> shadowsocks).
	hyURL := "hy2://pass123@198.51.100.88:443?sni=example.com#FastHY2"
	if err := config.Update(func(c *config.AppConfig) {
		c.CustomProxies = []string{hyURL, "ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.89:8388#SSNode"}
	}); err != nil {
		t.Fatalf("config.Update custom_proxies: %v", err)
	}
	rmAlias := doJSONReq(t, handler, http.MethodPost, "/api/custom-proxies/remove", map[string]string{
		"url": "hysteria2://pass123@198.51.100.88:443?sni=example.com#FastHY2",
	})
	if rmAlias.Code != http.StatusOK {
		t.Fatalf("remove custom proxy alias code = %d, body = %s", rmAlias.Code, rmAlias.Body.String())
	}
	if rem := config.Get().CustomProxies; len(rem) != 1 || !strings.HasPrefix(rem[0], "ss://") {
		t.Fatalf("expected hy2 entry removed via hysteria2 alias, remaining = %v", rem)
	}

	// 3. Removing active manual SmartDNS via /api/dns/custom/remove clears config.SmartDNSURL.
	setSmart := doJSONReq(t, handler, http.MethodPost, "/api/set-smart-dns", map[string]string{
		"url": "https://dns.quad9.net/dns-query",
	})
	if setSmart.Code != http.StatusOK {
		t.Fatalf("/api/set-smart-dns code = %d, body = %s", setSmart.Code, setSmart.Body.String())
	}
	if config.Get().SmartDNSURL != "https://dns.quad9.net/dns-query" {
		t.Fatalf("expected SmartDNSURL set, got %q", config.Get().SmartDNSURL)
	}
	rmSmart := doJSONReq(t, handler, http.MethodPost, "/api/dns/custom/remove", map[string]string{
		"url": "https://dns.quad9.net/dns-query",
	})
	if rmSmart.Code != http.StatusOK {
		t.Fatalf("/api/dns/custom/remove smartdns code = %d, body = %s", rmSmart.Code, rmSmart.Body.String())
	}
	if got := config.Get().SmartDNSURL; got != "" {
		t.Fatalf("expected SmartDNSURL cleared on remove, got %q", got)
	}

	// 4. Non-blocking toggles return quickly (< 500ms).
	for _, ep := range []string{"/api/toggle", "/api/toggle-tun", "/api/toggle-browsers", "/api/toggle-apps"} {
		start := time.Now()
		rec := doJSONReq(t, handler, http.MethodPost, ep, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s code = %d, body = %s", ep, rec.Code, rec.Body.String())
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("%s blocked for %v (> 500ms)", ep, elapsed)
		}
	}

	// 5. Real telemetry status mapping & non-zero desync traffic formatting via real DirectPipe.
	desync.ResetCounters()
	cA, cB := net.Pipe()
	rA, rB := net.Pipe()
	pipeWait := make(chan struct{})
	go func() {
		defer close(pipeWait)
		_, _, _ = desync.DirectPipe(cB, rA)
	}()
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		_, _ = cA.Write(bytes.Repeat([]byte("U"), 2048))
		buf := make([]byte, 4096)
		_, _ = io.ReadFull(cA, buf)
		_ = cA.Close()
	}()
	downBuf := make([]byte, 2048)
	_, _ = io.ReadFull(rB, downBuf)
	_, _ = rB.Write(bytes.Repeat([]byte("D"), 4096))
	_ = rB.Close()
	<-upDone
	<-pipeWait

	stRec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	var st map[string]any
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	if st["bytes_up"] != "2.0 KB" || st["bytes_down"] != "4.0 KB" {
		t.Fatalf("unexpected bytes formatting: up=%v down=%v", st["bytes_up"], st["bytes_down"])
	}
	desync.ResetCounters()

	rb := telemetry.GetBuffer()
	rb.RecordStart("testapp.exe", "start.example", "DESYNC")
	rb.RecordCompletion("testapp.exe", "complete.example", "OVERSEAS", true, 25, 100, 200)
	rb.RecordCompletion("testapp.exe", "blocked.example", "DIRECT", false, 50, 0, 0)
	rb.RecordAutoHeal("heal.example", "OVERSEAS", "switched")

	teleRec := doJSONReq(t, handler, http.MethodGet, "/api/telemetry/events", nil)
	if teleRec.Code != http.StatusOK {
		t.Fatalf("/api/telemetry/events code = %d", teleRec.Code)
	}
	var teleEvents []struct {
		Target string `json:"target"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(teleRec.Body.Bytes(), &teleEvents); err != nil {
		t.Fatalf("unmarshal /api/telemetry/events: %v", err)
	}
	foundStatuses := map[string]string{}
	for _, ev := range teleEvents {
		if _, exists := foundStatuses[ev.Target]; !exists {
			foundStatuses[ev.Target] = ev.Status
		}
	}
	if foundStatuses["start.example"] != "DESYNC" {
		t.Fatalf("expected status DESYNC for start.example, got %q", foundStatuses["start.example"])
	}
	if foundStatuses["complete.example"] != "OVERSEAS" {
		t.Fatalf("expected status OVERSEAS for complete.example, got %q", foundStatuses["complete.example"])
	}
	if foundStatuses["blocked.example"] != "FAIL" {
		t.Fatalf("expected status FAIL for blocked.example, got %q", foundStatuses["blocked.example"])
	}
	if !strings.HasPrefix(foundStatuses["heal.example"], "AUTO_HEAL") {
		t.Fatalf("expected status AUTO_HEAL* for heal.example, got %q", foundStatuses["heal.example"])
	}

	// 6. Server.Stop waits cleanly for tracked background workers.
	stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Stop(stopCtx); err != nil {
		t.Fatalf("srv.Stop error = %v", err)
	}
}

func TestWebServerConflictsStatusCleanupTakeoverAndCSRF(t *testing.T) {
	srv, handler, _ := setupTestWebServer(t)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	}()

	t.Cleanup(func() {
		SetConflictHandlers(nil, nil, nil)
	})

	state := ConflictStatusSnapshot{
		ActiveTools:                []string{"AG Tool"},
		DeadTailsPresent:           true,
		HasAGLSProxy:               true,
		HasAGNRPT:                  true,
		HasNekoBoxLeftover:         false,
		AntigravityRestartRequired: false,
		LastCleanupSummary:         "",
	}
	cleanupCalls := 0
	lastForce := false
	lastSummary := ""

	SetConflictHandlers(
		func() ConflictStatusSnapshot {
			out := state
			out.ActiveTools = append([]string(nil), state.ActiveTools...)
			return out
		},
		func(force bool) (ConflictStatusSnapshot, error) {
			cleanupCalls++
			lastForce = force
			if force {
				state.ActiveTools = []string{}
			}
			state.DeadTailsPresent = false
			state.HasAGLSProxy = false
			state.HasAGNRPT = false
			state.AntigravityRestartRequired = true
			lastSummary = "Удалены AG_LS_PROXY и AG_UNLOCKER_NRPT_V2"
			state.LastCleanupSummary = lastSummary
			out := state
			out.ActiveTools = append([]string(nil), state.ActiveTools...)
			return out, nil
		},
		func() string {
			return lastSummary
		},
	)

	// 1. /api/status must include Antigravity & conflict telemetry fields.
	stRec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if stRec.Code != http.StatusOK {
		t.Fatalf("/api/status code = %d, body = %s", stRec.Code, stRec.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	for _, key := range []string{
		"antigravity_allowed_nodes",
		"antigravity_countries_count",
		"antigravity_ready",
		"active_conflict_tools",
		"dead_tails_present",
		"antigravity_restart_required",
		"last_conflict_cleanup",
		"auto_takeover_conflicts",
	} {
		if _, ok := st[key]; !ok {
			t.Fatalf("/api/status missing field %q: %+v", key, st)
		}
	}
	if v, ok := st["dead_tails_present"].(bool); !ok || !v {
		t.Fatalf("dead_tails_present = %v, want true", st["dead_tails_present"])
	}
	if v, ok := st["auto_takeover_conflicts"].(bool); !ok || !v {
		t.Fatalf("auto_takeover_conflicts = %v, want true initially", st["auto_takeover_conflicts"])
	}

	// 2. GET /api/conflicts/status returns ConflictStatusSnapshot + auto_takeover_conflicts; POST returns 405.
	cGet := doJSONReq(t, handler, http.MethodGet, "/api/conflicts/status", nil)
	if cGet.Code != http.StatusOK {
		t.Fatalf("GET /api/conflicts/status code = %d, body = %s", cGet.Code, cGet.Body.String())
	}
	var cStatus struct {
		ConflictStatusSnapshot
		AutoTakeoverConflicts bool `json:"auto_takeover_conflicts"`
	}
	if err := json.Unmarshal(cGet.Body.Bytes(), &cStatus); err != nil {
		t.Fatalf("unmarshal /api/conflicts/status: %v", err)
	}
	if len(cStatus.ActiveTools) != 1 || cStatus.ActiveTools[0] != "AG Tool" || !cStatus.HasAGLSProxy || !cStatus.HasAGNRPT || !cStatus.AutoTakeoverConflicts {
		t.Fatalf("unexpected /api/conflicts/status payload: %+v", cStatus)
	}
	cPostBadMethod := doJSONReq(t, handler, http.MethodPost, "/api/conflicts/status", nil)
	if cPostBadMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/conflicts/status code = %d, want 405", cPostBadMethod.Code)
	}

	// 3. /api/conflicts/cleanup: GET returns 405, invalid JSON returns 400, POST force:true invokes handler.
	cleanGet := doJSONReq(t, handler, http.MethodGet, "/api/conflicts/cleanup", nil)
	if cleanGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/conflicts/cleanup code = %d, want 405", cleanGet.Code)
	}

	badJSONReq := httptest.NewRequest(http.MethodPost, "/api/conflicts/cleanup", strings.NewReader(`{"force":`))
	badJSONReq.Header.Set("Content-Type", "application/json")
	badJSONRec := httptest.NewRecorder()
	handler.ServeHTTP(badJSONRec, badJSONReq)
	if badJSONRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON /api/conflicts/cleanup code = %d, want 400", badJSONRec.Code)
	}

	cleanPost := doJSONReq(t, handler, http.MethodPost, "/api/conflicts/cleanup", map[string]bool{"force": true})
	if cleanPost.Code != http.StatusOK {
		t.Fatalf("POST /api/conflicts/cleanup code = %d, body = %s", cleanPost.Code, cleanPost.Body.String())
	}
	if cleanupCalls != 1 || !lastForce {
		t.Fatalf("expected cleanupCalls=1 and force=true, got calls=%d force=%v", cleanupCalls, lastForce)
	}
	var cleanResp map[string]any
	if err := json.Unmarshal(cleanPost.Body.Bytes(), &cleanResp); err != nil {
		t.Fatalf("unmarshal /api/conflicts/cleanup: %v", err)
	}
	if cleanResp["status"] != "ok" || cleanResp["antigravity_restart_required"] != true || cleanResp["last_cleanup_summary"] != lastSummary {
		t.Fatalf("unexpected cleanup response: %+v", cleanResp)
	}

	// 4. /api/toggle-takeover: GET returns 405; starts ON (Variant A default); turning OFF does not trigger forced cleanup; turning ON triggers runtime cleanup.
	tkGet := doJSONReq(t, handler, http.MethodGet, "/api/toggle-takeover", nil)
	if tkGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/toggle-takeover code = %d, want 405", tkGet.Code)
	}

	prevCalls := cleanupCalls
	tkOff := doJSONReq(t, handler, http.MethodPost, "/api/toggle-takeover", map[string]bool{"enabled": false})
	if tkOff.Code != http.StatusOK {
		t.Fatalf("POST /api/toggle-takeover OFF code = %d, body = %s", tkOff.Code, tkOff.Body.String())
	}
	var tkOffResp map[string]any
	if err := json.Unmarshal(tkOff.Body.Bytes(), &tkOffResp); err != nil {
		t.Fatalf("unmarshal /api/toggle-takeover OFF: %v", err)
	}
	if tkOffResp["auto_takeover_conflicts"] != false || cleanupCalls != prevCalls {
		t.Fatalf("expected toggle OFF without forced cleanup, resp=%+v calls=%d prev=%d", tkOffResp, cleanupCalls, prevCalls)
	}

	prevCalls = cleanupCalls
	tkOn := doJSONReq(t, handler, http.MethodPost, "/api/toggle-takeover", nil)
	if tkOn.Code != http.StatusOK {
		t.Fatalf("POST /api/toggle-takeover ON code = %d, body = %s", tkOn.Code, tkOn.Body.String())
	}
	var tkOnResp map[string]any
	if err := json.Unmarshal(tkOn.Body.Bytes(), &tkOnResp); err != nil {
		t.Fatalf("unmarshal /api/toggle-takeover ON: %v", err)
	}
	if tkOnResp["auto_takeover_conflicts"] != true {
		t.Fatalf("expected auto_takeover_conflicts=true, got %+v", tkOnResp)
	}
	if cleanupCalls != prevCalls+1 || !lastForce {
		t.Fatalf("expected toggle ON to trigger runtime cleanup(force=true), calls=%d (prev=%d)", cleanupCalls, prevCalls)
	}

	cGetAfterOn := doJSONReq(t, handler, http.MethodGet, "/api/conflicts/status", nil)
	if err := json.Unmarshal(cGetAfterOn.Body.Bytes(), &cStatus); err != nil {
		t.Fatalf("unmarshal /api/conflicts/status after ON: %v", err)
	}
	if !cStatus.AutoTakeoverConflicts {
		t.Fatalf("expected AutoTakeoverConflicts=true in /api/conflicts/status")
	}

	// 5. CSRF rejection on /api/conflicts/cleanup and /api/toggle-takeover.
	for _, route := range []string{"/api/conflicts/cleanup", "/api/toggle-takeover"} {
		for _, tc := range []struct {
			name    string
			headers map[string]string
		}{
			{"cross-site", map[string]string{"Sec-Fetch-Site": "cross-site"}},
			{"foreign origin", map[string]string{"Origin": "https://evil.example"}},
			{"null origin", map[string]string{"Origin": "null"}},
			{"wrong port origin", map[string]string{"Origin": "http://127.0.0.1:7777"}},
			{"foreign referer", map[string]string{"Referer": "https://evil.example/pwn.html"}},
		} {
			req := httptest.NewRequest(http.MethodPost, route, strings.NewReader(`{}`))
			req.Host = "127.0.0.1:9099"
			req.Header.Set("Content-Type", "application/json")
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s on %s: expected 403, got %d (%s)", tc.name, route, rec.Code, rec.Body.String())
			}
		}
	}
}

type fakeCapabilityPM struct {
	udp int
	cf  int
	ai  int
}

func (f fakeCapabilityPM) CapabilitySummary() (int, int, int) {
	return f.udp, f.cf, f.ai
}

type fakeAutonomyRouter struct {
	desyncPool    int
	desyncTarget  int
	udpTarget     int
	aiClean       int
	dohAlive      int
	smartDNSAlive int
}

func (f fakeAutonomyRouter) GetAutonomyStats() (int, int, int, int, int, int) {
	return f.desyncPool, f.desyncTarget, f.udpTarget, f.aiClean, f.dohAlive, f.smartDNSAlive
}

type fakeDNSOnlyRouter struct {
	dh *dns.DNSHealthManager
}

func (f fakeDNSOnlyRouter) DNSHealth() *dns.DNSHealthManager {
	return f.dh
}

func TestWebServerAutonomyStatsInterfacesAndFallback(t *testing.T) {
	// 1. Full capabilitySummaryProvider + autonomyStatsProvider assertion path.
	snapFull := collectAutonomyStatus(
		fakeCapabilityPM{udp: 8, cf: 12, ai: 15},
		fakeAutonomyRouter{desyncPool: 20, desyncTarget: 20, udpTarget: 8, aiClean: 15, dohAlive: 10, smartDNSAlive: 5},
		3,
		dns.DNSHealthSummary{},
	)
	if snapFull.UDPVerified != 8 || snapFull.UDPTarget != 8 || snapFull.DesyncPool != 20 || snapFull.DesyncTarget != 20 ||
		snapFull.CFClean != 12 || snapFull.AIClean != 15 || snapFull.DoHAlive != 10 || snapFull.SmartDNSAlive != 5 {
		t.Fatalf("unexpected full autonomy snapshot: %+v", snapFull)
	}

	// 2. Fallback when router doesn't implement autonomyStatsProvider (e.g. only DNSHealth()).
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, err := dns.BuildDNSResponseA(body, net.IPv4(1, 1, 1, 1), 60)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	dh := dns.NewDNSHealthManager(nil, nil)
	dh.SetCustomSeedsForTest(
		[]dns.DNSSeedEntry{{URL: dohSrv.URL, Name: "Test DoH", Kind: "doh"}},
		nil,
	)
	probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = dh.ProbeAll(probeCtx)

	snapFallback := collectAutonomyStatus(nil, fakeDNSOnlyRouter{dh: dh}, 2, dns.DNSHealthSummary{})
	if snapFallback.UDPVerified != 2 || snapFallback.UDPTarget != config.TargetUDPNodes || snapFallback.DesyncPool != 0 || snapFallback.DesyncTarget != config.TargetDesyncPoolSize ||
		snapFallback.AIClean != 0 || snapFallback.DoHAlive != 1 || snapFallback.SmartDNSAlive != 0 {
		t.Fatalf("unexpected fallback autonomy snapshot: %+v", snapFallback)
	}

	// 3. Nil-safe /api/status with uninitialized pm/router returns honest 0 counts and target quotas.
	dir := t.TempDir()
	if _, err := config.Load(filepath.Join(dir, "ewwonet_config.json")); err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := kb.Init(filepath.Join(dir, "knowledge_base.json")); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}
	bareSrv := &Server{bgCtx: context.Background(), bgCancel: func() {}}
	rec := doJSONReq(t, bareSrv.Handler(), http.MethodGet, "/api/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bare /api/status code = %d, body = %s", rec.Code, rec.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal bare /api/status: %v", err)
	}
	if int(st["desync_pool_count"].(float64)) != 0 ||
		int(st["desync_target_count"].(float64)) != config.TargetDesyncPoolSize ||
		int(st["udp_nodes_target"].(float64)) != config.TargetUDPNodes ||
		int(st["ai_clean_nodes"].(float64)) != 0 ||
		int(st["doh_alive_count"].(float64)) != 0 ||
		int(st["smartdns_alive_count"].(float64)) != 0 ||
		int(st["fast_speed_nodes"].(float64)) != 0 ||
		st["min_speed_target_mbps"].(float64) != 15.0 ||
		st["active_upload_speed"].(float64) != 0 ||
		st["min_upload_target_mbps"].(float64) != 15.0 ||
		int(st["tier0_pool_count"].(float64)) != 0 ||
		int(st["emergency_pool_count"].(float64)) != 0 ||
		st["gemini_region_protected"] != true {
		t.Fatalf("unexpected bare /api/status autonomy fields: %+v", st)
	}
}

func TestWebCustomProxiesRichStatusAndBatchDelimiters(t *testing.T) {
	srv, handler, _ := setupTestWebServer(t)

	// Mark active node with UDP support and add invalid URI directly to config to test parse_error rendering.
	udpTrue := true
	srv.pm.SetNodes([]harvester.ProxyNode{
		{
			ID:           "de_custom",
			Protocol:     "vless",
			Host:         "198.51.100.10",
			Port:         443,
			UUID:         "11111111-1111-1111-1111-111111111111",
			CountryCode:  "DE",
			Flag:         "🇩🇪",
			PingMs:       38,
			IsAlive:      true,
			UDPSupported: &udpTrue,
		},
	})
	srv.pm.SelectBestNode("AUTO")

	// 1. Batch add separated by newline, semicolon, and scheme-delimited comma (preserving "?alpn=h2,http/1.1").
	batch := strings.Join([]string{
		"vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?alpn=h2,http/1.1#DE-Main;trojan://secret@198.51.100.11:443#NL-Alt,socks5://198.51.100.12:1080#US-Socks",
		"awg://privKeyAAABBBCCC=@198.51.100.13:51820?pk=pubKeyXXYYZZ=&jc=4&jmin=40&jmax=70#FI-AWG",
		"tuic://11111111-1111-1111-1111-111111111111:secret@198.51.100.14:443?alpn=h3,h2#DE-Tuic,anytls://pass123@198.51.100.15:443#NL-AnyTLS",
	}, "\n")
	recAdd := doJSONReq(t, handler, http.MethodPost, "/api/custom-proxies/add", map[string]string{
		"proxies": batch,
	})
	if recAdd.Code != http.StatusOK {
		t.Fatalf("batch add failed (%d): %s", recAdd.Code, recAdd.Body.String())
	}
	var addResp map[string]any
	if err := json.Unmarshal(recAdd.Body.Bytes(), &addResp); err != nil {
		t.Fatalf("unmarshal addResp: %v", err)
	}
	if int(addResp["added"].(float64)) != 6 {
		t.Fatalf("added = %v, want 6", addResp["added"])
	}

	if err := config.AddCustomProxy("broken-not-a-uri"); err != nil {
		t.Fatalf("AddCustomProxy invalid line: %v", err)
	}

	// 2. Verify GET /api/custom-proxies populates is_alive, is_active, udp_supported, and parse_error.
	recList := doJSONReq(t, handler, http.MethodGet, "/api/custom-proxies", nil)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /api/custom-proxies failed (%d): %s", recList.Code, recList.Body.String())
	}
	var listResp struct {
		Count   int               `json:"count"`
		Proxies []customProxyItem `json:"proxies"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal listResp: %v", err)
	}
	if listResp.Count != 7 {
		t.Fatalf("count = %d, want 7", listResp.Count)
	}

	byURL := make(map[string]customProxyItem, len(listResp.Proxies))
	for _, item := range listResp.Proxies {
		byURL[item.URL] = item
	}
	deItem, ok := byURL["vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?alpn=h2,http/1.1#DE-Main"]
	if !ok || !deItem.IsAlive || !deItem.IsActive || !deItem.UDPSupported || deItem.ParseError {
		t.Fatalf("expected active/alive/udp flags on DE custom node, got %+v", deItem)
	}
	if awgItem, ok := byURL["awg://privKeyAAABBBCCC=@198.51.100.13:51820?pk=pubKeyXXYYZZ=&jc=4&jmin=40&jmax=70#FI-AWG"]; !ok || awgItem.Protocol != "amneziawg" {
		t.Fatalf("expected parsed amneziawg item, got %+v (present=%v)", awgItem, ok)
	}
	if tuicItem, ok := byURL["tuic://11111111-1111-1111-1111-111111111111:secret@198.51.100.14:443?alpn=h3,h2#DE-Tuic"]; !ok || tuicItem.Protocol != "tuic" || tuicItem.ParseError {
		t.Fatalf("expected parsed tuic item, got %+v (present=%v)", tuicItem, ok)
	}
	if anytlsItem, ok := byURL["anytls://pass123@198.51.100.15:443#NL-AnyTLS"]; !ok || anytlsItem.Protocol != "anytls" || anytlsItem.ParseError {
		t.Fatalf("expected parsed anytls item, got %+v (present=%v)", anytlsItem, ok)
	}
	if badItem, ok := byURL["broken-not-a-uri"]; !ok || !badItem.ParseError || badItem.IsAlive || badItem.IsActive {
		t.Fatalf("expected parse_error=true, is_alive=false, is_active=false on broken URI, got %+v", badItem)
	}
	var rawListResp struct {
		Proxies []map[string]any `json:"proxies"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &rawListResp); err != nil {
		t.Fatalf("unmarshal rawListResp: %v", err)
	}
	for _, rawItem := range rawListResp.Proxies {
		if _, hasAlive := rawItem["is_alive"]; !hasAlive {
			t.Fatalf("expected is_alive key always present in JSON: %+v", rawItem)
		}
		if _, hasActive := rawItem["is_active"]; !hasActive {
			t.Fatalf("expected is_active key always present in JSON even when false: %+v", rawItem)
		}
	}

	// 3. Verify /api/status exposes 1+10 Antigravity pool and gateway/link telemetry keys.
	recSt := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if recSt.Code != http.StatusOK {
		t.Fatalf("/api/status code = %d", recSt.Code)
	}
	var st map[string]any
	if err := json.Unmarshal(recSt.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	for _, k := range []string{"antigravity_pool_active", "antigravity_pool_spares", "antigravity_pool_target", "antigravity_pool_udp", "gateway_rtt_ms", "link_type"} {
		if _, exists := st[k]; !exists {
			t.Fatalf("expected /api/status to include %q", k)
		}
	}
	if int(st["antigravity_pool_target"].(float64)) != 11 {
		t.Fatalf("antigravity_pool_target = %v, want 11", st["antigravity_pool_target"])
	}
}

type fakeReadinessPM struct {
	browser int
	ai      int
}

func (f fakeReadinessPM) ReadinessCounts() (int, int) {
	return f.browser, f.ai
}

type fakeReadinessRouter struct {
	browser int
	ai      int
	hunting bool
}

func (f fakeReadinessRouter) GetReadinessCounts() (int, int) {
	return f.browser, f.ai
}

func (f fakeReadinessRouter) IsBackgroundHunting() bool {
	return f.hunting
}

func TestWebServerReadinessTripletAndBackgroundHunting(t *testing.T) {
	t.Cleanup(func() {
		SetConflictHandlers(nil, nil, nil)
	})

	// 1. Nil / bare server must honestly report false/0 for all readiness triplet fields.
	bareDir := t.TempDir()
	if _, err := config.Load(filepath.Join(bareDir, "ewwonet_config.json")); err != nil {
		t.Fatalf("config.Load bare: %v", err)
	}
	if err := kb.Init(filepath.Join(bareDir, "knowledge_base.json")); err != nil {
		t.Fatalf("kb.Init bare: %v", err)
	}
	bareSrv := &Server{bgCtx: context.Background(), bgCancel: func() {}}
	bareRec := doJSONReq(t, bareSrv.Handler(), http.MethodGet, "/api/status", nil)
	if bareRec.Code != http.StatusOK {
		t.Fatalf("bare /api/status code = %d, body = %s", bareRec.Code, bareRec.Body.String())
	}
	var bareSt map[string]any
	if err := json.Unmarshal(bareRec.Body.Bytes(), &bareSt); err != nil {
		t.Fatalf("unmarshal bare /api/status: %v", err)
	}
	for _, boolKey := range []string{"ready_browser", "ready_ai", "ready_antigravity", "is_background_hunting"} {
		v, ok := bareSt[boolKey].(bool)
		if !ok || v {
			t.Fatalf("bare %s = %v (present=%v), want false", boolKey, bareSt[boolKey], ok)
		}
	}
	for _, intKey := range []string{"browser_nodes_count", "ai_nodes_count"} {
		v, ok := bareSt[intKey].(float64)
		if !ok || int(v) != 0 {
			t.Fatalf("bare %s = %v (present=%v), want 0", intKey, bareSt[intKey], ok)
		}
	}

	// 2. Active healthy server with live E2EVerified + AI/CF-clean nodes => all 3 readiness flags true.
	srv, handler, _ := setupTestWebServer(t)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	}()

	cfTrue := true
	cfFalse := false
	srv.pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "de_ready_1",
			Protocol:    "vless",
			Host:        "198.51.100.21",
			Port:        443,
			CountryCode: "DE",
			PingMs:      35,
			IsAlive:     true,
			E2EVerified: true,
			AIVerified:  true,
			CFClean:     &cfTrue,
		},
		{
			ID:          "nl_ready_2",
			Protocol:    "vless",
			Host:        "198.51.100.22",
			Port:        443,
			CountryCode: "NL",
			PingMs:      40,
			IsAlive:     true,
			E2EVerified: true,
			CFClean:     &cfTrue,
		},
		{
			ID:          "fr_ready_3",
			Protocol:    "trojan",
			Host:        "198.51.100.23",
			Port:        443,
			CountryCode: "FR",
			PingMs:      45,
			IsAlive:     true,
			E2EVerified: true,
			CFClean:     &cfFalse,
		},
		{
			ID:          "us_raw_unverified",
			Protocol:    "vless",
			Host:        "198.51.100.24",
			Port:        443,
			CountryCode: "US",
			PingMs:      90,
			IsAlive:     true,
			E2EVerified: false,
		},
	})
	srv.pm.SelectBestNode("AUTO")

	healthyRec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if healthyRec.Code != http.StatusOK {
		t.Fatalf("healthy /api/status code = %d, body = %s", healthyRec.Code, healthyRec.Body.String())
	}
	var healthySt map[string]any
	if err := json.Unmarshal(healthyRec.Body.Bytes(), &healthySt); err != nil {
		t.Fatalf("unmarshal healthy /api/status: %v", err)
	}
	if int(healthySt["browser_nodes_count"].(float64)) != 3 {
		t.Fatalf("healthy browser_nodes_count = %v, want 3 (only E2EVerified/active/custom)", healthySt["browser_nodes_count"])
	}
	if int(healthySt["ai_nodes_count"].(float64)) != 2 {
		t.Fatalf("healthy ai_nodes_count = %v, want 2", healthySt["ai_nodes_count"])
	}
	if healthySt["ready_browser"] != true || healthySt["ready_ai"] != true || healthySt["ready_antigravity"] != true {
		t.Fatalf("expected all 3 ready_* flags true on healthy server, got browser=%v ai=%v ag=%v",
			healthySt["ready_browser"], healthySt["ready_ai"], healthySt["ready_antigravity"])
	}
	if healthySt["is_background_hunting"] != false {
		t.Fatalf("expected is_background_hunting=false before warmup completion, got %v", healthySt["is_background_hunting"])
	}

	// 3. Antigravity conflict (active external tool) => ready_antigravity=false while ready_browser=true and ready_ai=true.
	SetConflictHandlers(
		func() ConflictStatusSnapshot {
			return ConflictStatusSnapshot{
				ActiveTools: []string{"AG Tool"},
			}
		},
		nil,
		nil,
	)
	conflictRec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if conflictRec.Code != http.StatusOK {
		t.Fatalf("conflict /api/status code = %d", conflictRec.Code)
	}
	var conflictSt map[string]any
	if err := json.Unmarshal(conflictRec.Body.Bytes(), &conflictSt); err != nil {
		t.Fatalf("unmarshal conflict /api/status: %v", err)
	}
	if conflictSt["ready_browser"] != true || conflictSt["ready_ai"] != true {
		t.Fatalf("expected ready_browser=true and ready_ai=true during AG conflict, got browser=%v ai=%v",
			conflictSt["ready_browser"], conflictSt["ready_ai"])
	}
	if conflictSt["ready_antigravity"] != false {
		t.Fatalf("expected ready_antigravity=false during AG Tool conflict, got %v", conflictSt["ready_antigravity"])
	}
	if reason, _ := conflictSt["readiness_reason"].(string); !strings.Contains(reason, "AG Tool") {
		t.Fatalf("expected conflict readiness_reason mentioning AG Tool, got %q", conflictSt["readiness_reason"])
	}

	// Restart required alone (even after tools cleared) must also keep ready_antigravity=false while browser remains true.
	SetConflictHandlers(
		func() ConflictStatusSnapshot {
			return ConflictStatusSnapshot{
				ActiveTools:                []string{},
				AntigravityRestartRequired: true,
			}
		},
		nil,
		nil,
	)
	restartRec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	var restartSt map[string]any
	if err := json.Unmarshal(restartRec.Body.Bytes(), &restartSt); err != nil {
		t.Fatalf("unmarshal restart /api/status: %v", err)
	}
	if restartSt["ready_browser"] != true || restartSt["ready_antigravity"] != false {
		t.Fatalf("expected ready_browser=true and ready_antigravity=false on AntigravityRestartRequired, got browser=%v ag=%v",
			restartSt["ready_browser"], restartSt["ready_antigravity"])
	}
	if reason, _ := restartSt["readiness_reason"].(string); reason != "Перезапустите Antigravity IDE для применения прокси" {
		t.Fatalf("expected restart readiness_reason, got %q", restartSt["readiness_reason"])
	}
	SetConflictHandlers(nil, nil, nil)

	// 4. Optional local interface assertions (ReadinessCounts / GetReadinessCounts / IsBackgroundHunting) take precedence when implemented.
	cfgOn := config.Get()
	snap := collectReadinessSnapshot(
		fakeReadinessPM{browser: 5, ai: 2},
		fakeReadinessRouter{browser: 6, ai: 3, hunting: true},
		cfgOn,
		nil,
		false,
		true,
		autonomyStatusSnapshot{},
		4,
		true,
		ConflictStatusSnapshot{},
	)
	if !snap.IsBackgroundHunting || snap.BrowserNodesCount != 6 || snap.AINodesCount != 3 ||
		!snap.ReadyBrowser || !snap.ReadyAI || !snap.ReadyAntigravity || snap.ReadinessReason != "" {
		t.Fatalf("unexpected optional-interface readiness snapshot: %+v", snap)
	}
}

type fakeLaneHealthRouter struct {
	browser   int
	ai        int
	hunting   bool
	browserOK bool
	aiOK      bool
	agOK      bool
	reason    string
}

func (f fakeLaneHealthRouter) GetReadinessCounts() (int, int) {
	return f.browser, f.ai
}

func (f fakeLaneHealthRouter) IsBackgroundHunting() bool {
	return f.hunting
}

func (f fakeLaneHealthRouter) GetLaneHealthSnapshot() (bool, bool, bool, string) {
	return f.browserOK, f.aiOK, f.agOK, f.reason
}

func TestWebServerReadinessLaneHealthProviderDegraded(t *testing.T) {
	dir := t.TempDir()
	if _, err := config.Load(filepath.Join(dir, "ewwonet_config.json")); err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfgOn := config.Get()
	cfgOn.MasterEnabled = true
	cfgOn.OverseasEnabled = true
	cfgOn.AIRouting = true

	// 1. Degraded laneHealthProvider must force ready_* = false even with positive node counts.
	degradedAll := collectReadinessSnapshot(
		fakeReadinessPM{browser: 12, ai: 5},
		fakeLaneHealthRouter{
			browser:   12,
			ai:        5,
			hunting:   true,
			browserOK: false,
			aiOK:      false,
			agOK:      false,
			reason:    "Все зарубежные шлюзы на кулдауне",
		},
		cfgOn,
		&harvester.ProxyNode{ID: "de_1", IsAlive: true},
		true,
		true,
		autonomyStatusSnapshot{},
		6,
		true,
		ConflictStatusSnapshot{},
	)
	if degradedAll.ReadyBrowser || degradedAll.ReadyAI || degradedAll.ReadyAntigravity {
		t.Fatalf("expected all ready_* false under degraded laneHealthProvider, got %+v", degradedAll)
	}
	if degradedAll.ReadinessReason != "Все зарубежные шлюзы на кулдауне" {
		t.Fatalf("ReadinessReason = %q, want %q", degradedAll.ReadinessReason, "Все зарубежные шлюзы на кулдауне")
	}

	// 2. Partial degradation: browserOK=true, aiOK=false, agOK=false.
	degradedAI := collectReadinessSnapshot(
		fakeReadinessPM{browser: 8, ai: 3},
		fakeLaneHealthRouter{
			browser:   8,
			ai:        3,
			browserOK: true,
			aiOK:      false,
			agOK:      false,
			reason:    "Нет AI-чистых узлов без кулдауна",
		},
		cfgOn,
		&harvester.ProxyNode{ID: "de_1", IsAlive: true},
		false,
		true,
		autonomyStatusSnapshot{},
		4,
		true,
		ConflictStatusSnapshot{},
	)
	if !degradedAI.ReadyBrowser || degradedAI.ReadyAI || degradedAI.ReadyAntigravity {
		t.Fatalf("expected browser=true, ai=false, ag=false, got %+v", degradedAI)
	}
	if degradedAI.ReadinessReason != "Нет AI-чистых узлов без кулдауна" {
		t.Fatalf("ReadinessReason = %q, want %q", degradedAI.ReadinessReason, "Нет AI-чистых узлов без кулдауна")
	}

	// 3. AIRouting disabled must keep ready_ai=false and ready_antigravity=false with clear reason.
	cfgNoAI := cfgOn
	cfgNoAI.AIRouting = false
	noAI := collectReadinessSnapshot(
		fakeReadinessPM{browser: 6, ai: 4},
		fakeLaneHealthRouter{
			browser:   6,
			ai:        4,
			browserOK: true,
			aiOK:      true,
			agOK:      true,
		},
		cfgNoAI,
		&harvester.ProxyNode{ID: "de_1", IsAlive: true},
		false,
		true,
		autonomyStatusSnapshot{},
		4,
		true,
		ConflictStatusSnapshot{},
	)
	if !noAI.ReadyBrowser || noAI.ReadyAI || noAI.ReadyAntigravity {
		t.Fatalf("expected browser=true, ai=false, ag=false when AIRouting=false, got %+v", noAI)
	}
	if noAI.ReadinessReason != "Маршрутизация ИИ отключена" {
		t.Fatalf("ReadinessReason = %q, want Маршрутизация ИИ отключена", noAI.ReadinessReason)
	}

	// 4. Real ProtocolManager with OverseasEnabled=true and activeNode=nil must not claim ready=true.
	pm := manager.NewManager(router.DialPhysicalOrDirect)
	cfTrue := true
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "de_no_active",
			Protocol:    "vless",
			Host:        "198.51.100.31",
			Port:        443,
			CountryCode: "DE",
			PingMs:      30,
			IsAlive:     true,
			E2EVerified: true,
			AIVerified:  true,
			CFClean:     &cfTrue,
		},
	})
	// Note: SelectBestNode is intentionally NOT called, so activeNode == nil.
	noActiveSnap := collectReadinessSnapshot(
		pm,
		nil,
		cfgOn,
		nil,
		false,
		true,
		autonomyStatusSnapshot{},
		1,
		false,
		ConflictStatusSnapshot{},
	)
	if noActiveSnap.ReadyBrowser || noActiveSnap.ReadyAI || noActiveSnap.ReadyAntigravity {
		t.Fatalf("expected all ready_* false when real PM has active==nil under OverseasEnabled, got %+v", noActiveSnap)
	}
	if noActiveSnap.ReadinessReason != "Активный зарубежный шлюз не выбран" {
		t.Fatalf("ReadinessReason = %q, want Активный зарубежный шлюз не выбран", noActiveSnap.ReadinessReason)
	}

	// 5. MasterEnabled=false clears ReadinessReason and sets all ready_*=false.
	cfgOff := cfgOn
	cfgOff.MasterEnabled = false
	offSnap := collectReadinessSnapshot(
		fakeReadinessPM{browser: 6, ai: 3},
		fakeLaneHealthRouter{browser: 6, ai: 3, browserOK: false, aiOK: false, agOK: false, reason: "some"},
		cfgOff,
		nil,
		false,
		true,
		autonomyStatusSnapshot{},
		4,
		true,
		ConflictStatusSnapshot{AntigravityRestartRequired: true},
	)
	if offSnap.ReadyBrowser || offSnap.ReadyAI || offSnap.ReadyAntigravity || offSnap.ReadinessReason != "" {
		t.Fatalf("expected all false and empty ReadinessReason when MasterEnabled=false, got %+v", offSnap)
	}

	// 6. /api/status JSON always includes readiness_reason key.
	srv, handler, _ := setupTestWebServer(t)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	}()
	rec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/status code = %d", rec.Code)
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	if _, ok := st["readiness_reason"]; !ok {
		t.Fatalf("expected readiness_reason key in /api/status payload")
	}
}

type fakeYouTubeMediaRouteProvider struct {
	route string
}

func (f fakeYouTubeMediaRouteProvider) GetYouTubeMediaRoute() string {
	return f.route
}

func TestWebServerYouTubeMediaRouteStatus(t *testing.T) {
	srv, handler, _ := setupTestWebServer(t)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	}()

	// 1. Under YouTubeDesync=true && OverseasEnabled=true, youtube_media_route defaults to "desync"
	//    and falls back cleanly when YouTubeDesync=false ("direct") or via provider override ("overseas_fast").
	if err := config.Update(func(c *config.AppConfig) {
		c.OverseasEnabled = true
		c.YouTubeDesync = true
	}); err != nil {
		t.Fatalf("config.Update(OverseasEnabled=true): %v", err)
	}
	recOver := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if recOver.Code != http.StatusOK {
		t.Fatalf("/api/status overseas code = %d, body = %s", recOver.Code, recOver.Body.String())
	}
	var stOver map[string]any
	if err := json.Unmarshal(recOver.Body.Bytes(), &stOver); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	if got, ok := stOver["youtube_media_route"].(string); !ok || got != "desync" {
		t.Fatalf("OverseasEnabled=true YouTubeDesync=true -> youtube_media_route = %v (present=%v), want desync", stOver["youtube_media_route"], ok)
	}

	if err := config.Update(func(c *config.AppConfig) {
		c.OverseasEnabled = false
	}); err != nil {
		t.Fatalf("config.Update(OverseasEnabled=false): %v", err)
	}
	for _, tc := range []struct {
		desync bool
		want   string
	}{
		{desync: true, want: "desync"},
		{desync: false, want: "direct"},
	} {
		if err := config.Update(func(c *config.AppConfig) {
			c.YouTubeDesync = tc.desync
		}); err != nil {
			t.Fatalf("config.Update(YouTubeDesync=%v): %v", tc.desync, err)
		}
		rec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("/api/status code = %d, body = %s", rec.Code, rec.Body.String())
		}
		var st map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatalf("unmarshal /api/status: %v", err)
		}
		if got, ok := st["youtube_media_route"].(string); !ok || got != tc.want {
			t.Fatalf("YouTubeDesync=%v -> youtube_media_route = %v (present=%v), want %q", tc.desync, st["youtube_media_route"], ok, tc.want)
		}
		for _, legacyKey := range []string{"youtube_strategy", "youtube_4k_capable", "youtube_speed_mbps"} {
			if _, exists := st[legacyKey]; !exists {
				t.Fatalf("expected existing field %q in /api/status payload", legacyKey)
			}
		}
	}

	// 2. When youtubeMediaRouteProvider is provided, /api/status emits its route ("overseas_fast" & "desync").
	if err := config.Update(func(c *config.AppConfig) {
		c.YouTubeDesync = true
	}); err != nil {
		t.Fatalf("config.Update restore: %v", err)
	}

	for _, wantRoute := range []string{"overseas_fast", "desync"} {
		srv.ytRouteProvider = fakeYouTubeMediaRouteProvider{route: wantRoute}
		rec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("/api/status (%s) code = %d, body = %s", wantRoute, rec.Code, rec.Body.String())
		}
		var st map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatalf("unmarshal /api/status (%s): %v", wantRoute, err)
		}
		if got, ok := st["youtube_media_route"].(string); !ok || got != wantRoute {
			t.Fatalf("youtubeMediaRouteProvider(%q) -> youtube_media_route = %v (present=%v), want %q",
				wantRoute, st["youtube_media_route"], ok, wantRoute)
		}
		for _, legacyKey := range []string{"youtube_strategy", "youtube_4k_capable", "youtube_speed_mbps"} {
			if _, exists := st[legacyKey]; !exists {
				t.Fatalf("expected existing field %q in /api/status payload for route %q", legacyKey, wantRoute)
			}
		}
	}

	// 3. Blank provider string and typed-nil router fallback cleanly to config default without panic.
	srv.ytRouteProvider = fakeYouTubeMediaRouteProvider{route: "   "}
	recBlank := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if recBlank.Code != http.StatusOK {
		t.Fatalf("/api/status blank provider code = %d", recBlank.Code)
	}
	var blankSt map[string]any
	if err := json.Unmarshal(recBlank.Body.Bytes(), &blankSt); err != nil {
		t.Fatalf("unmarshal blank provider /api/status: %v", err)
	}
	if blankSt["youtube_media_route"] != "desync" {
		t.Fatalf("blank provider fallback = %v, want desync", blankSt["youtube_media_route"])
	}
	var typedNilRouter *router.Router
	if got := resolveYouTubeMediaRoute(typedNilRouter, config.AppConfig{YouTubeDesync: false}); got != "direct" {
		t.Fatalf("typed-nil router fallback = %q, want direct", got)
	}
}

func TestWebServerRuntimeApplyHook_MasterToggleTriggersImmediately(t *testing.T) {
	srv, handler, _ := setupTestWebServer(t)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	}()

	appliedCh := make(chan config.AppConfig, 4)
	SetRuntimeApplyHook(func(cfg config.AppConfig) {
		select {
		case appliedCh <- cfg:
		default:
		}
	})
	defer SetRuntimeApplyHook(nil)

	rec := doJSONReq(t, handler, http.MethodPost, "/api/toggle", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/toggle code = %d, body = %s", rec.Code, rec.Body.String())
	}
	select {
	case gotCfg := <-appliedCh:
		if gotCfg.MasterEnabled {
			t.Fatal("expected runtime apply hook to observe MasterEnabled=false after toggle")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SetRuntimeApplyHook callback after /api/toggle")
	}
}

func TestWebServerIsolatesSystemProxyByDefaultAndHonorsManageFlag(t *testing.T) {
	srv, _, _ := setupTestWebServer(t)

	var applyCalls, disableCalls int32
	applyCh := make(chan config.AppConfig, 4)
	disableCh := make(chan struct{}, 4)

	srv.applyProxyStateFn = func(cfg config.AppConfig) error {
		applyCh <- cfg
		return nil
	}
	srv.disableProxyStateFn = func() error {
		disableCh <- struct{}{}
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.SetListenAddr("127.0.0.1:0")
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer stopCancel()
		_ = srv.Stop(stopCtx)
	}()

	baseURL := "http://" + srv.Addr()
	client := &http.Client{Timeout: 3 * time.Second}

	// Default started server (tests & -isolated mode) has manageSystemProxy=false:
	// /api/toggle and /api/calibrate MUST NOT invoke OS proxy mutation functions.
	respToggle, err := client.Post(baseURL+"/api/toggle", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /api/toggle: %v", err)
	}
	_ = respToggle.Body.Close()
	if respToggle.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/toggle status = %d", respToggle.StatusCode)
	}

	respCal, err := client.Post(baseURL+"/api/calibrate", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /api/calibrate: %v", err)
	}
	_ = respCal.Body.Close()
	if respCal.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/calibrate status = %d", respCal.StatusCode)
	}

	time.Sleep(150 * time.Millisecond)
	select {
	case <-applyCh:
		t.Fatal("applyProxyStateFn must NOT run when manageSystemProxy=false")
	default:
	}
	select {
	case <-disableCh:
		t.Fatal("disableProxyStateFn must NOT run when manageSystemProxy=false")
	default:
	}

	// When manageSystemProxy=true (production mode), both toggle & calibrate invoke the handlers cleanly.
	srv.SetManageSystemProxy(true)

	respToggle2, err := client.Post(baseURL+"/api/toggle", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /api/toggle (managed): %v", err)
	}
	_ = respToggle2.Body.Close()

	select {
	case got := <-applyCh:
		applyCalls++
		if !got.MasterEnabled {
			t.Fatalf("expected MasterEnabled=true on second toggle, got false")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for applyProxyStateFn with manageSystemProxy=true")
	}

	respCal2, err := client.Post(baseURL+"/api/calibrate", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /api/calibrate (managed): %v", err)
	}
	_ = respCal2.Body.Close()

	select {
	case <-disableCh:
		disableCalls++
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for disableProxyStateFn on /api/calibrate")
	}
	select {
	case <-applyCh:
		applyCalls++
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for applyProxyStateFn after /api/calibrate")
	}
	if applyCalls != 2 || disableCalls != 1 {
		t.Fatalf("unexpected handler counts apply=%d disable=%d", applyCalls, disableCalls)
	}
}

type testBidirectionalPM struct {
	tier0    int
	emerg    int
	measured int
}

func (f testBidirectionalPM) BidirectionalSpeedSummary() (int, int, int) {
	return f.tier0, f.emerg, f.measured
}

type testBidirectionalRouter struct {
	tier0   int
	emerg   int
	minDown float64
	minUp   float64
}

func (f testBidirectionalRouter) GetBidirectionalSpeedStats() (int, int, float64, float64) {
	return f.tier0, f.emerg, f.minDown, f.minUp
}

func TestWebServerBidirectionalSpeedStatusAndProviderFallback(t *testing.T) {
	dir := t.TempDir()
	if _, err := config.Load(filepath.Join(dir, "ewwonet_config.json")); err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := kb.Init(filepath.Join(dir, "knowledge_base.json")); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}

	// 1. Live /api/status with Tier 0 active node (Down=32.5, Up=21.4, Ping=120ms), emergency node (8.5/6.0), and turtle (28.0/0.6).
	pm := manager.NewManager(router.DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "de_tier0",
			Protocol:    "vless",
			Host:        "198.51.100.10",
			Port:        443,
			CountryCode: "DE",
			CountryName: "Германия",
			Flag:        "🇩🇪",
			PingMs:      120,
			SpeedMbps:   32.5,
			UploadMbps:  21.4,
			IsAlive:     true,
			E2EVerified: true,
		},
		{
			ID:          "nl_emerg",
			Protocol:    "vless",
			Host:        "198.51.100.11",
			Port:        443,
			CountryCode: "NL",
			CountryName: "Нидерланды",
			Flag:        "🇳🇱",
			PingMs:      95,
			SpeedMbps:   8.5,
			UploadMbps:  6.0,
			IsAlive:     true,
			E2EVerified: true,
		},
		{
			ID:          "fr_turtle_up",
			Protocol:    "vless",
			Host:        "198.51.100.12",
			Port:        443,
			CountryCode: "FR",
			CountryName: "Франция",
			Flag:        "🇫🇷",
			PingMs:      45,
			SpeedMbps:   28.0,
			UploadMbps:  0.6,
			IsAlive:     true,
			E2EVerified: true,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := router.NewRouter(pm, nil, nil, dir)
	srv := NewServer(pm, rtr, nil, nil, nil)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	}()

	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/status code = %d, body = %s", rec.Code, rec.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	if st["active_speed"].(float64) != 32.5 {
		t.Fatalf("active_speed = %v, want 32.5", st["active_speed"])
	}
	if st["active_upload_speed"].(float64) != 21.4 {
		t.Fatalf("active_upload_speed = %v, want 21.4", st["active_upload_speed"])
	}
	if st["min_upload_target_mbps"].(float64) != config.TargetMinUploadMbps {
		t.Fatalf("min_upload_target_mbps = %v, want %.1f", st["min_upload_target_mbps"], config.TargetMinUploadMbps)
	}
	if int(st["tier0_pool_count"].(float64)) != 1 {
		t.Fatalf("tier0_pool_count = %v, want 1", st["tier0_pool_count"])
	}
	if int(st["comfort_pool_count"].(float64)) != 1 {
		t.Fatalf("comfort_pool_count = %v, want 1", st["comfort_pool_count"])
	}
	if int(st["emergency_pool_count"].(float64)) != 1 {
		t.Fatalf("emergency_pool_count = %v, want 1", st["emergency_pool_count"])
	}

	// 2. collectAutonomyStatus supports bidirectionalSpeedSummaryProvider & bidirectionalSpeedStatsProvider interfaces
	//    as well as scanning pm.GetNodes() when router is nil.
	snapFromProviders := collectAutonomyStatus(
		testBidirectionalPM{tier0: 4, emerg: 2, measured: 6},
		testBidirectionalRouter{tier0: 5, emerg: 3, minDown: 15.0, minUp: 16.0},
		0,
		dns.DNSHealthSummary{},
	)
	if snapFromProviders.Tier0PoolCount != 5 || snapFromProviders.EmergencyPoolCount != 3 || snapFromProviders.MinUploadTargetMbps != 16.0 {
		t.Fatalf("unexpected provider snapshot: %+v", snapFromProviders)
	}

	snapFallback := collectAutonomyStatus(pm, nil, 0, dns.DNSHealthSummary{})
	if snapFallback.Tier0PoolCount != 1 || snapFallback.EmergencyPoolCount != 1 {
		t.Fatalf("unexpected GetNodes fallback snapshot: %+v", snapFallback)
	}
}

type fakeTransportToolsRouter struct{}

func (fakeTransportToolsRouter) GetTransportToolsSnapshot() router.TransportToolsSnapshot {
	return router.TransportToolsSnapshot{
		TGWSReady:       true,
		TGWSActiveConns: 3,
		TGWSPingMs:      19,
		MASQUEReady:     true,
		MASQUEMode:      "usque_http3",
		MASQUEPingMs:    34,
		ChannelTools: []router.ChannelToolSnapshot{
			{Channel: router.ChannelTelegram, ActiveTool: router.ToolTGWS},
			{Channel: router.ChannelAIStrict, ActiveTool: router.ToolTier0Proxy},
		},
	}
}

func TestWebServerStatusTransportToolsSnapshot(t *testing.T) {
	_, handler, _ := setupTestWebServer(t)

	// Bare server without router returns false/zero defaults and non-null channel_tools slice.
	rec := doJSONReq(t, handler, http.MethodGet, "/api/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/status code = %d", rec.Code)
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	for _, key := range []string{"tgws_ready", "tgws_ping_ms", "masque_ready", "masque_ping_ms", "channel_tools"} {
		if _, exists := st[key]; !exists {
			t.Fatalf("/api/status missing key %q", key)
		}
	}
	if _, ok := st["channel_tools"].([]any); !ok {
		t.Fatalf("expected channel_tools to be JSON array, got %T", st["channel_tools"])
	}

	snap := collectTransportToolsSnapshot(fakeTransportToolsRouter{})
	if !snap.TGWSReady || snap.TGWSPingMs != 19 || !snap.MASQUEReady || snap.MASQUEMode != "usque_http3" || len(snap.ChannelTools) != 2 {
		t.Fatalf("unexpected collectTransportToolsSnapshot result: %+v", snap)
	}
}

func TestHandleDiagnostics_YouTubeUsesDesyncWhenEnabledAndOverseasWhenDisabled(t *testing.T) {
	dir := t.TempDir()
	if _, err := config.Load(filepath.Join(dir, "ewwonet_config.json")); err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := kb.Init(filepath.Join(dir, "knowledge_base.json")); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}
	_ = config.Update(func(c *config.AppConfig) {
		c.OverseasEnabled = true
		c.YouTubeDesync = false
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00})
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				switch req[3] {
				case 0x01:
					_, _ = io.ReadFull(c, make([]byte, 4+2))
				case 0x03:
					l := make([]byte, 1)
					if _, err := io.ReadFull(c, l); err != nil {
						return
					}
					_, _ = io.ReadFull(c, make([]byte, int(l[0])+2))
				case 0x04:
					_, _ = io.ReadFull(c, make([]byte, 16+2))
				}
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				_, _ = io.Copy(io.Discard, c)
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	pm := manager.NewManager(nil)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID: "de_diag", Protocol: "socks5", Host: "127.0.0.1", Port: tcpAddr.Port,
			CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25, SpeedMbps: 25.0,
		},
	})
	if act := pm.SelectBestNode("AUTO"); act == nil {
		t.Fatal("expected active node")
	}

	rtr := router.NewRouter(pm, nil, nil, dir)
	srv := NewServer(pm, rtr, nil, nil, make(chan struct{}, 1))
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/diagnostics", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/diagnostics status = %d", rec.Code)
	}
	var payload struct {
		Probes []diagnosticProbeResult `json:"probes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal diagnostics: %v", err)
	}
	var ytProbe *diagnosticProbeResult
	for i := range payload.Probes {
		if payload.Probes[i].Target == "youtube.com" {
			ytProbe = &payload.Probes[i]
			break
		}
	}
	if ytProbe == nil {
		t.Fatalf("youtube.com probe missing in %+v", payload.Probes)
	}
	if ytProbe.Lane != "overseas" || !ytProbe.OK {
		t.Fatalf("expected youtube.com probe via overseas when YouTubeDesync=false, got %+v", *ytProbe)
	}

	// Now enable YouTubeDesync=true alongside OverseasEnabled=true and confirm youtube.com selects desync lane.
	_ = config.Update(func(c *config.AppConfig) {
		c.OverseasEnabled = true
		c.YouTubeDesync = true
	})
	rec2 := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/diagnostics", nil)
	if rec2.Code != http.StatusOK {
		t.Fatalf("/api/diagnostics(desync) status = %d", rec2.Code)
	}
	var payload2 struct {
		Probes []diagnosticProbeResult `json:"probes"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &payload2); err != nil {
		t.Fatalf("unmarshal diagnostics(desync): %v", err)
	}
	for _, p := range payload2.Probes {
		if p.Target == "youtube.com" && p.Lane != "desync" {
			t.Fatalf("expected youtube.com probe Lane=desync when YouTubeDesync=true, got %+v", p)
		}
	}
}
