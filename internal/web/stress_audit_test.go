package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/diag"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/router"
	"ewwonet/internal/telemetry"
)

func setupStressWebServer(t *testing.T, startListeners bool) (*Server, *manager.ProtocolManager, *router.Router, chan struct{}, func()) {
	t.Helper()
	dir := t.TempDir()
	if _, err := config.Load(filepath.Join(dir, "ewwonet_config.json")); err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := kb.Init(filepath.Join(dir, "knowledge_base.json")); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}

	strats := make([]desync.Strategy, 0, config.TargetDesyncPoolSize)
	for i := 0; i < config.TargetDesyncPoolSize; i++ {
		strats = append(strats, desync.Strategy{
			ID:             500 + i,
			Name:           fmt.Sprintf("WebStressStrat-%02d", i),
			Type:           6,
			SplitPos:       2 + (i % 4),
			TLSRecPos:      -104,
			Score:          90 - i,
			LastMeasuredMs: int64(10 + i),
		})
	}
	if err := desync.SaveStrategies(filepath.Join(dir, "data", "working_desync_strategies.json"), strats); err != nil {
		t.Fatalf("SaveStrategies: %v", err)
	}
	if err := desync.SaveActiveStrategy(filepath.Join(dir, "data", "working_desync_strategy.json"), strats[0]); err != nil {
		t.Fatalf("SaveActiveStrategy: %v", err)
	}

	origTomb := checker.Tombstones
	checker.Tombstones = checker.NewTombstoneManager()
	SetConflictHandlers(
		func() ConflictStatusSnapshot {
			return ConflictStatusSnapshot{ActiveTools: []string{}}
		},
		func(force bool) (ConflictStatusSnapshot, error) {
			return ConflictStatusSnapshot{ActiveTools: []string{}}, nil
		},
		func() string { return "" },
	)

	trueFlag := true
	pm := manager.NewManager(router.DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_web_1", Protocol: "vless", Host: "198.51.100.10", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 32, SpeedMbps: 25.0},
		{ID: "nl_web_2", Protocol: "trojan", Host: "198.51.100.11", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 41, SpeedMbps: 18.0},
		{ID: "us_web_3", Protocol: "anytls", Host: "198.51.100.12", Port: 443, CountryCode: "US", IsAlive: true, BrowserVerified: true, PingMs: 85},
	})
	pm.SelectBestNode("AUTO")

	rtr := router.NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	rtr.StrategyPool().SetIntervalsForTest(10 * time.Minute)
	rtr.DNSHealth().SetIntervalsForTest(10*time.Minute, 10*time.Minute, 10*time.Minute)

	shutdownCh := make(chan struct{}, 4)
	srv := NewServer(pm, rtr, nil, nil, shutdownCh)
	srv.SetListenAddr("127.0.0.1:0")

	var cancel context.CancelFunc
	if startListeners {
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		if err := rtr.Start(ctx); err != nil {
			t.Fatalf("rtr.Start: %v", err)
		}
		if err := srv.Start(ctx); err != nil {
			_ = rtr.Stop()
			t.Fatalf("srv.Start: %v", err)
		}
	}

	cleanup := func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Stop(stopCtx)
		stopCancel()
		if cancel != nil {
			cancel()
		}
		_ = rtr.Stop()
		SetConflictHandlers(nil, nil, nil)
		checker.Tombstones = origTomb
	}
	t.Cleanup(cleanup)
	return srv, pm, rtr, shutdownCh, cleanup
}

func execHandlerReq(handler http.Handler, method, target string, body io.Reader, headers map[string]string, host string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	if host != "" {
		req.Host = host
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestWebAudit_CustomProxiesAndInputsValidation(t *testing.T) {
	srv, _, _, _, _ := setupStressWebServer(t, false)
	handler := srv.Handler()

	// 1. Oversized payload (> 1 MiB limit in decodeJSON io.LimitReader) must fail cleanly with 400.
	oversizedStr := "socks5://198.51.100.50:1080#" + strings.Repeat("A", 1200*1024)
	oversizedBody, _ := json.Marshal(map[string]string{"proxies": oversizedStr})
	recOver := execHandlerReq(handler, http.MethodPost, "/api/custom-proxies/add", bytes.NewReader(oversizedBody), map[string]string{
		"Content-Type": "application/json",
	}, "127.0.0.1:9099")
	if recOver.Code != http.StatusBadRequest {
		t.Fatalf("oversized /api/custom-proxies/add code = %d, want 400 (body=%s)", recOver.Code, recOver.Body.String())
	}

	// 2. Malformed JSON payloads must return 400.
	malformedBodies := []string{
		"",
		"{",
		`{"proxies":`,
		`{"proxies":12345}`,
		`[1,2,3]`,
		`{"proxies":"   "}`,
	}
	for _, raw := range malformedBodies {
		rec := execHandlerReq(handler, http.MethodPost, "/api/custom-proxies/add", strings.NewReader(raw), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("malformed JSON %q on /api/custom-proxies/add code = %d, want 400 (%s)", raw, rec.Code, rec.Body.String())
		}
	}

	// 3. Malformed URIs, disallowed schemes, and banned-country custom proxies must all be rejected (400).
	rejectedProxies := []struct {
		name string
		uri  string
	}{
		{"plain-text-garbage", "not-a-proxy-uri"},
		{"empty-scheme-host", "://198.51.100.1:443"},
		{"missing-vless-uuid", "vless://@198.51.100.1:443#DE"},
		{"missing-trojan-pass", "trojan://@198.51.100.1:443#DE"},
		{"invalid-port-overflow", "socks5://198.51.100.1:99999#DE"},
		{"invalid-port-zero", "socks5://198.51.100.1:0#DE"},
		{"missing-host", "vless://11111111-1111-1111-1111-111111111111@:443"},
		{"invalid-vmess-b64", "vmess://!!!not-base64!!!"},
		{"invalid-ss-uri", "ss://invalid-without-at"},
		{"disallowed-file-scheme", "file:///etc/passwd"},
		{"disallowed-javascript-scheme", "javascript:alert(1)"},
		{"disallowed-ftp-scheme", "ftp://198.51.100.1:21"},
		{"disallowed-gopher-scheme", "gopher://198.51.100.1:70/_1"},
		{"disallowed-data-scheme", "data:text/plain,evil"},
		{"disallowed-ssh-scheme", "ssh://root@198.51.100.1:22"},
		{"banned-ru-remark", "socks5://198.51.100.2:1080#Russia-Moscow"},
		{"banned-by-tld", "trojan://pw@edge.by:443#DE"},
		{"banned-cn-flag", "socks5://198.51.100.3:1080#🇨🇳Node"},
		{"banned-ir-tld", "vless://11111111-1111-1111-1111-111111111111@node.ir:443"},
		{"banned-kp-remark", "socks5://198.51.100.4:1080#KP-Pyongyang"},
	}
	for _, tc := range rejectedProxies {
		body, _ := json.Marshal(map[string]string{"proxies": tc.uri})
		rec := execHandlerReq(handler, http.MethodPost, "/api/custom-proxies/add", bytes.NewReader(body), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s (%q) expected 400, got %d (%s)", tc.name, tc.uri, rec.Code, rec.Body.String())
		}
	}
	if len(config.Get().CustomProxies) != 0 {
		t.Fatalf("expected 0 custom proxies persisted after rejected inputs, got %v", config.Get().CustomProxies)
	}

	// 4. Valid custom proxy add + list + remove lifecycle.
	validAddBody, _ := json.Marshal(map[string]string{
		"proxies": "anytls://secret@198.51.100.60:443#DE-AnyTLS\nsocks5://198.51.100.61:1080#NL-Socks",
	})
	recAdd := execHandlerReq(handler, http.MethodPost, "/api/custom-proxies/add", bytes.NewReader(validAddBody), map[string]string{
		"Content-Type": "application/json",
	}, "127.0.0.1:9099")
	if recAdd.Code != http.StatusOK {
		t.Fatalf("valid /api/custom-proxies/add code = %d, body = %s", recAdd.Code, recAdd.Body.String())
	}
	recList := execHandlerReq(handler, http.MethodGet, "/api/custom-proxies", nil, nil, "127.0.0.1:9099")
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /api/custom-proxies code = %d", recList.Code)
	}
	var listData struct {
		Count   int               `json:"count"`
		Proxies []customProxyItem `json:"proxies"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listData); err != nil {
		t.Fatalf("unmarshal /api/custom-proxies: %v", err)
	}
	if listData.Count != 2 || len(listData.Proxies) != 2 {
		t.Fatalf("expected 2 custom proxies, got %+v", listData)
	}

	// Remove missing key vs valid key.
	rmEmpty := execHandlerReq(handler, http.MethodPost, "/api/custom-proxies/remove", strings.NewReader(`{"key":""}`), map[string]string{
		"Content-Type": "application/json",
	}, "127.0.0.1:9099")
	if rmEmpty.Code != http.StatusBadRequest {
		t.Fatalf("empty remove key expected 400, got %d", rmEmpty.Code)
	}
	rmOK := execHandlerReq(handler, http.MethodPost, "/api/custom-proxies/remove", strings.NewReader(`{"key":"anytls_198.51.100.60:443"}`), map[string]string{
		"Content-Type": "application/json",
	}, "127.0.0.1:9099")
	if rmOK.Code != http.StatusOK {
		t.Fatalf("remove anytls failed: %d (%s)", rmOK.Code, rmOK.Body.String())
	}
	if len(config.Get().CustomProxies) != 1 {
		t.Fatalf("expected 1 remaining custom proxy after removal, got %v", config.Get().CustomProxies)
	}
}

func TestWebAudit_SSRFAndURLValidation(t *testing.T) {
	srv, _, _, _, _ := setupStressWebServer(t, false)
	handler := srv.Handler()

	// All remote URL endpoints in internal/web/server.go:
	// - POST /api/sources/add (validatePublicRemoteURL + config.AddSubscriptionURL)
	// - POST /api/set-smart-dns (config.ValidateSmartDNSURL + validatePublicRemoteURL)
	// - POST /api/dns/custom/add (config.NormalizeCustomDNSEntry + validatePublicRemoteURL)
	ssrfAndBadURLs := []struct {
		name      string
		url       string
		sourcesOK bool // only true if valid http(s) public URL (unused here; all should fail)
	}{
		{"loopback-ipv4", "https://127.0.0.1/path", false},
		{"loopback-ipv4-alt", "https://127.0.0.2:8443/path", false},
		{"localhost", "https://localhost/path", false},
		{"sub-localhost", "https://api.localhost/path", false},
		{"loopback-ipv6", "https://[::1]/path", false},
		{"ipv4-mapped-loopback", "https://[::ffff:127.0.0.1]/path", false},
		{"ipv4-mapped-hex-loopback", "https://[::ffff:7f00:1]/path", false},
		{"aws-imds-linklocal", "https://169.254.169.254/latest/meta-data/", false},
		{"rfc1918-10", "https://10.0.0.1/admin", false},
		{"rfc1918-172", "https://172.16.0.1/admin", false},
		{"rfc1918-192", "https://192.168.1.1/admin", false},
		{"cgnat-100-64", "https://100.64.0.1/admin", false},
		{"bench-198-18", "https://198.18.0.1/admin", false},
		{"unspecified-v4", "https://0.0.0.0/admin", false},
		{"unspecified-v6", "https://[::]/admin", false},
		{"ipv6-linklocal", "https://[fe80::1]/admin", false},
		{"ipv6-ula", "https://[fc00::1]/admin", false},
		{"dot-local", "https://service.local/sub", false},
		{"dot-internal", "https://metadata.google.internal/computeMetadata/v1/", false},
		{"dot-lan", "https://router.lan/api", false},
		{"dot-home", "https://nas.home/api", false},
		{"hex-ip", "https://0x7f000001/path", false},
		{"decimal-ip", "https://2130706433/path", false},
		{"octal-ip", "https://0177.0.0.1/path", false},
		{"octal-full", "https://0177.0000.0000.0001/path", false},
		{"hex-dotted", "https://0x7f.0.0.1/path", false},
		{"scheme-file", "file:///etc/passwd", false},
		{"scheme-gopher", "gopher://8.8.8.8:6379/_INFO", false},
		{"scheme-ftp", "ftp://8.8.8.8/sub.txt", false},
		{"scheme-javascript", "javascript:alert(1)", false},
		{"empty-host", "https:///dns-query", false},
	}

	for _, tc := range ssrfAndBadURLs {
		payload, _ := json.Marshal(map[string]string{"url": tc.url, "kind": "doh"})

		rSrc := execHandlerReq(handler, http.MethodPost, "/api/sources/add", bytes.NewReader(payload), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099")
		if rSrc.Code != http.StatusBadRequest {
			t.Fatalf("/api/sources/add accepted SSRF/invalid %s (%q): code=%d body=%s", tc.name, tc.url, rSrc.Code, rSrc.Body.String())
		}

		rSmart := execHandlerReq(handler, http.MethodPost, "/api/set-smart-dns", bytes.NewReader(payload), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099")
		if rSmart.Code != http.StatusBadRequest {
			t.Fatalf("/api/set-smart-dns accepted SSRF/invalid %s (%q): code=%d body=%s", tc.name, tc.url, rSmart.Code, rSmart.Body.String())
		}

		rDNS := execHandlerReq(handler, http.MethodPost, "/api/dns/custom/add", bytes.NewReader(payload), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099")
		if rDNS.Code != http.StatusBadRequest {
			t.Fatalf("/api/dns/custom/add accepted SSRF/invalid %s (%q): code=%d body=%s", tc.name, tc.url, rDNS.Code, rDNS.Body.String())
		}
	}

	// Plaintext http:// is rejected on SmartDNS / custom DNS endpoints, and blacklisted country TLDs (.ru/.cn/.ir/.by/.kp) are rejected.
	for _, dnsReject := range []string{
		"http://8.8.8.8/dns-query",
		"https://dns.yandex.ru/dns-query",
		"https://doh.example.cn/dns-query",
		"https://dns.example.ir/dns-query",
		"https://dns.example.by/dns-query",
	} {
		payload, _ := json.Marshal(map[string]string{"url": dnsReject, "kind": "smartdns"})
		if r := execHandlerReq(handler, http.MethodPost, "/api/set-smart-dns", bytes.NewReader(payload), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099"); r.Code != http.StatusBadRequest {
			t.Fatalf("/api/set-smart-dns should reject %q, got %d", dnsReject, r.Code)
		}
		if r := execHandlerReq(handler, http.MethodPost, "/api/dns/custom/add", bytes.NewReader(payload), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099"); r.Code != http.StatusBadRequest {
			t.Fatalf("/api/dns/custom/add should reject %q, got %d", dnsReject, r.Code)
		}
	}

	// Verify validatePublicRemoteURL hard-blocks shorthand numeric IPv4, IPv4-compat IPv6, NAT64 loopback, non-HTTP schemes, and single-label hosts.
	for _, edge := range []string{
		"https://127.1/sub",
		"https://127.0.1/sub",
		"https://[::127.0.0.1]/sub",
		"https://[64:ff9b::127.0.0.1]/sub",
		"https://metadata/latest",
		"file:///etc/passwd",
	} {
		if err := validatePublicRemoteURL(edge); err == nil {
			t.Fatalf("validatePublicRemoteURL(%q) unexpectedly succeeded; want SSRF rejection", edge)
		}
	}
}

func TestWebAudit_ConfigValidationMethodAndCSRF(t *testing.T) {
	srv, _, _, _, _ := setupStressWebServer(t, false)
	handler := srv.Handler()

	// 1. All POST-only mutation endpoints must reject GET, PUT, DELETE with 405 Method Not Allowed.
	postOnlyRoutes := []string{
		"/api/toggle",
		"/api/toggle-overseas",
		"/api/toggle-tun",
		"/api/toggle-browsers",
		"/api/toggle-apps",
		"/api/toggle-autostart",
		"/api/toggle-autoarm",
		"/api/toggle-service",
		"/api/set-smart-dns",
		"/api/dns/probe",
		"/api/dns/custom/add",
		"/api/dns/custom/remove",
		"/api/autodetect/probe",
		"/api/select-country",
		"/api/set-priority-countries",
		"/api/set-blacklist-countries",
		"/api/add-direct-app",
		"/api/remove-direct-app",
		"/api/custom-proxies/add",
		"/api/custom-proxies/remove",
		"/api/sources/add",
		"/api/sources/remove",
		"/api/scan",
		"/api/calibrate",
		"/api/shutdown",
		"/api/conflicts/cleanup",
		"/api/toggle-takeover",
	}
	for _, route := range postOnlyRoutes {
		for _, badMethod := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
			rec := execHandlerReq(handler, badMethod, route, nil, map[string]string{
				"Content-Type": "application/json",
			}, "127.0.0.1:9099")
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s expected 405, got %d (%s)", badMethod, route, rec.Code, rec.Body.String())
			}
		}
	}

	// 2. All GET-only query endpoints must reject POST with 405 Method Not Allowed.
	getOnlyRoutes := []string{
		"/api/status",
		"/api/dns/health",
		"/api/top-countries",
		"/api/direct-apps",
		"/api/custom-proxies",
		"/api/sources",
		"/api/conflicts/status",
		"/api/egress-ip",
		"/api/diagnostics",
		"/api/logs",
		"/api/kb",
		"/api/telemetry/events",
		"/api/telemetry/stats",
	}
	for _, route := range getOnlyRoutes {
		rec := execHandlerReq(handler, http.MethodPost, route, strings.NewReader(`{}`), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s expected 405, got %d (%s)", route, rec.Code, rec.Body.String())
		}
	}

	// 3. Invalid JSON rejection on config/mutation routes.
	jsonRoutes := []string{
		"/api/select-country",
		"/api/set-priority-countries",
		"/api/set-blacklist-countries",
		"/api/set-smart-dns",
		"/api/dns/custom/add",
		"/api/dns/custom/remove",
		"/api/autodetect/probe",
		"/api/add-direct-app",
		"/api/remove-direct-app",
		"/api/custom-proxies/add",
		"/api/custom-proxies/remove",
		"/api/sources/add",
		"/api/sources/remove",
		"/api/conflicts/cleanup",
		"/api/toggle-takeover",
	}
	for _, route := range jsonRoutes {
		rec := execHandlerReq(handler, http.MethodPost, route, strings.NewReader(`{"bad_json":`), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid JSON on %s expected 400, got %d (%s)", route, rec.Code, rec.Body.String())
		}
	}

	// 4. Country blacklist enforcement on /api/select-country, /api/set-priority-countries, /api/set-blacklist-countries.
	for _, banned := range []string{"RU", "BY", "CN", "IR", "KP", "ru"} {
		body, _ := json.Marshal(map[string]string{"country": banned})
		rec := execHandlerReq(handler, http.MethodPost, "/api/select-country", bytes.NewReader(body), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("/api/select-country %q expected 400, got %d (%s)", banned, rec.Code, rec.Body.String())
		}
	}

	prioRec := execHandlerReq(handler, http.MethodPost, "/api/set-priority-countries", strings.NewReader(`{"countries":["RU","CN","DE","INVALID","NL"]}`), map[string]string{
		"Content-Type": "application/json",
	}, "127.0.0.1:9099")
	if prioRec.Code != http.StatusOK {
		t.Fatalf("/api/set-priority-countries code = %d, body = %s", prioRec.Code, prioRec.Body.String())
	}
	for _, cc := range config.Get().PriorityCountries {
		if config.IsCountryBanned(cc) || len(cc) != 2 {
			t.Fatalf("invalid/banned country %q survived in PriorityCountries: %v", cc, config.Get().PriorityCountries)
		}
	}

	blClearRec := execHandlerReq(handler, http.MethodPost, "/api/set-blacklist-countries", strings.NewReader(`{"countries":[]}`), map[string]string{
		"Content-Type": "application/json",
	}, "127.0.0.1:9099")
	if blClearRec.Code != http.StatusOK {
		t.Fatalf("/api/set-blacklist-countries clear code = %d", blClearRec.Code)
	}
	for _, must := range config.CoreBannedCountries {
		if !config.IsCountryBanned(must) {
			t.Fatalf("core banned country %s was cleared!", must)
		}
	}

	// 5. Verify non-existent endpoints (/api/ag-key, /api/config, /api/set-allowed-countries) return 404.
	for _, missing := range []string{"/api/ag-key", "/api/config", "/api/set-allowed-countries"} {
		rec := execHandlerReq(handler, http.MethodPost, missing, strings.NewReader(`{}`), map[string]string{
			"Content-Type": "application/json",
		}, "127.0.0.1:9099")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s, got %d", missing, rec.Code)
		}
	}

	// 6. CSRF & Content-Type enforcement against a REAL started loopback HTTP server.
	liveSrv, _, _, _, _ := setupStressWebServer(t, true)
	baseURL := "http://" + liveSrv.Addr()
	httpClient := &http.Client{Timeout: 3 * time.Second}

	csrfDenied := []struct {
		name    string
		headers map[string]string
		body    string
		want    int
	}{
		{"cross-site-fetch", map[string]string{"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"}, `{}`, http.StatusForbidden},
		{"evil-origin", map[string]string{"Origin": "https://evil.example", "Content-Type": "application/json"}, `{}`, http.StatusForbidden},
		{"null-origin", map[string]string{"Origin": "null", "Content-Type": "application/json"}, `{}`, http.StatusForbidden},
		{"wrong-port-loopback-origin", map[string]string{"Origin": "http://127.0.0.1:19999", "Content-Type": "application/json"}, `{}`, http.StatusForbidden},
		{"evil-referer", map[string]string{"Referer": "https://evil.example/csrf.html", "Content-Type": "application/json"}, `{}`, http.StatusForbidden},
		{"form-content-type", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, `country=DE`, http.StatusUnsupportedMediaType},
		{"text-plain-content-type", map[string]string{"Content-Type": "text/plain"}, `{}`, http.StatusUnsupportedMediaType},
		{"missing-content-type-with-body", map[string]string{}, `{"country":"DE"}`, http.StatusUnsupportedMediaType},
	}
	for _, tc := range csrfDenied {
		req, err := http.NewRequest(http.MethodPost, baseURL+"/api/select-country", strings.NewReader(tc.body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s request failed: %v", tc.name, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("CSRF/CT case %s expected %d, got %d", tc.name, tc.want, resp.StatusCode)
		}
	}

	// Same-origin loopback POST must succeed with 200 OK.
	okReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/toggle-overseas", strings.NewReader(`{}`))
	okReq.Header.Set("Origin", baseURL)
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	okReq.Header.Set("Content-Type", "application/json")
	okResp, err := httpClient.Do(okReq)
	if err != nil {
		t.Fatalf("same-origin POST failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, okResp.Body)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("same-origin POST expected 200, got %d", okResp.StatusCode)
	}

	// DNS rebinding guard: started server must reject non-loopback / wrong-port Host headers with 403 Forbidden.
	rebindGetReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/status", nil)
	rebindGetReq.Host = "rebind.evil.example:9099"
	rebindGetResp, err := httpClient.Do(rebindGetReq)
	if err != nil {
		t.Fatalf("Host-header rebinding probe failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, rebindGetResp.Body)
	_ = rebindGetResp.Body.Close()
	if rebindGetResp.StatusCode != http.StatusForbidden {
		t.Fatalf("DNS rebinding Host=%q expected 403, got %d", rebindGetReq.Host, rebindGetResp.StatusCode)
	}
}

func TestWebStress_ConcurrentAPIReadsAndMutations(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()
	srv, pm, rtr, _, _ := setupStressWebServer(t, true)
	baseURL := "http://" + srv.Addr()

	// Seed initial custom proxy, source, KB record, and telemetry events.
	_ = config.AddDirectApp("steam.exe")
	kb.SetDomainDecision("stress-test.example", "overseas", "vless", "DE", "audit", nil)
	telemetry.RecordStart("chrome.exe", "stress-test.example", "overseas")
	telemetry.RecordCompletion("chrome.exe", "stress-test.example", "overseas", true, 12, 128, 256)
	diag.Log("TEST", "stress audit initialized")

	// Also verify /api/diagnostics returns valid JSON when called directly (with bounded request timeout).
	diagClient := &http.Client{Timeout: 6 * time.Second}
	diagResp, err := diagClient.Get(baseURL + "/api/diagnostics")
	if err != nil {
		t.Fatalf("GET /api/diagnostics failed: %v", err)
	}
	diagBody, _ := io.ReadAll(diagResp.Body)
	_ = diagResp.Body.Close()
	if diagResp.StatusCode != http.StatusOK || !json.Valid(diagBody) {
		t.Fatalf("/api/diagnostics invalid status=%d validJSON=%v body=%s", diagResp.StatusCode, json.Valid(diagBody), string(diagBody))
	}

	readEndpoints := []string{
		"/api/status",
		"/api/logs",
		"/api/top-countries",
		"/api/custom-proxies",
		"/api/sources",
		"/api/direct-apps",
		"/api/kb",
		"/api/telemetry/events",
		"/api/telemetry/stats",
		"/api/dns/health",
		"/api/conflicts/status",
	}

	const readersCount = 30
	const stressDuration = 2500 * time.Millisecond
	stopAt := time.Now().Add(stressDuration)

	var (
		panicCount atomic.Int32
		totalReads atomic.Int64
		errMu      sync.Mutex
		firstErr   error
	)
	recordErr := func(e error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		errMu.Unlock()
	}

	var wg sync.WaitGroup

	// 30 concurrent HTTP reader goroutines verifying 200 JSON + zero torn JSON.
	for i := 0; i < readersCount; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					panicCount.Add(1)
					recordErr(fmt.Errorf("reader %d panicked: %v", workerID, rec))
				}
			}()
			client := &http.Client{
				Timeout: 4 * time.Second,
				Transport: &http.Transport{
					MaxIdleConnsPerHost: 4,
				},
			}
			defer client.CloseIdleConnections()

			step := 0
			for time.Now().Before(stopAt) {
				ep := readEndpoints[(workerID+step)%len(readEndpoints)]
				step++
				resp, err := client.Get(baseURL + ep)
				if err != nil {
					recordErr(fmt.Errorf("GET %s failed: %w", ep, err))
					return
				}
				body, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if readErr != nil {
					recordErr(fmt.Errorf("read %s failed: %w", ep, readErr))
					return
				}
				if resp.StatusCode != http.StatusOK {
					recordErr(fmt.Errorf("GET %s status=%d body=%s", ep, resp.StatusCode, string(body)))
					return
				}
				if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
					recordErr(fmt.Errorf("GET %s unexpected Content-Type %q", ep, ct))
					return
				}
				if !json.Valid(body) {
					recordErr(fmt.Errorf("GET %s returned TORN/INVALID JSON: %q", ep, string(body)))
					return
				}
				var decoded any
				if err := json.Unmarshal(body, &decoded); err != nil {
					recordErr(fmt.Errorf("GET %s json.Unmarshal failed: %v", ep, err))
					return
				}
				totalReads.Add(1)
			}
		}(i)
	}

	// Concurrent mutators modifying config, nodes, KB, logs, and telemetry simultaneously.
	for m := 0; m < 4; m++ {
		wg.Add(1)
		go func(mutID int) {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					panicCount.Add(1)
					recordErr(fmt.Errorf("mutator %d panicked: %v", mutID, rec))
				}
			}()
			client := &http.Client{Timeout: 4 * time.Second}
			trueVal := true
			falseVal := false

			step := 0
			for time.Now().Before(stopAt) {
				step++
				switch mutID {
				case 0:
					// Mutate ProtocolManager pool & active node
					nodes := []harvester.ProxyNode{
						{ID: fmt.Sprintf("de_m_%d", step%5), Protocol: "vless", Host: "198.51.100.10", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueVal, UDPSupported: &trueVal, PingMs: 20 + (step % 30), SpeedMbps: 22.0},
						{ID: fmt.Sprintf("nl_m_%d", step%5), Protocol: "trojan", Host: "198.51.100.11", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, CFClean: &falseVal, PingMs: 35, SpeedMbps: 16.0},
					}
					if step%2 == 0 {
						pm.SetNodes(nodes)
					} else {
						pm.SwitchPool(nodes)
					}
					pm.SelectBestNode("AUTO")
					pm.SetNodeCFClean(nodes[0].ID, step%3 != 0)
					pm.SetNodeUDPSupported(nodes[0].ID, step%2 == 0)
				case 1:
					// Mutate HTTP API state (toggle-overseas, select-country, set-priority-countries)
					postJSON := func(path string, payload any) {
						b, _ := json.Marshal(payload)
						req, _ := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(b))
						req.Header.Set("Content-Type", "application/json")
						req.Header.Set("Origin", baseURL)
						resp, err := client.Do(req)
						if err != nil {
							recordErr(fmt.Errorf("POST %s failed: %w", path, err))
							return
						}
						respBody, _ := io.ReadAll(resp.Body)
						_ = resp.Body.Close()
						if resp.StatusCode != http.StatusOK || !json.Valid(respBody) {
							recordErr(fmt.Errorf("POST %s unexpected status=%d body=%s", path, resp.StatusCode, string(respBody)))
						}
					}
					postJSON("/api/toggle-overseas", map[string]any{})
					postJSON("/api/select-country", map[string]string{"country": []string{"AUTO", "DE", "NL"}[step%3]})
					postJSON("/api/set-priority-countries", map[string]any{"countries": []string{"DE", "NL", "US", "FR"}})
				case 2:
					// Mutate direct-apps and sources via HTTP API
					appName := fmt.Sprintf("app%d.exe", step%3)
					addB, _ := json.Marshal(map[string]string{"app": appName})
					req1, _ := http.NewRequest(http.MethodPost, baseURL+"/api/add-direct-app", bytes.NewReader(addB))
					req1.Header.Set("Content-Type", "application/json")
					if resp, err := client.Do(req1); err == nil {
						_, _ = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
					}
					req2, _ := http.NewRequest(http.MethodPost, baseURL+"/api/remove-direct-app", bytes.NewReader(addB))
					req2.Header.Set("Content-Type", "application/json")
					if resp, err := client.Do(req2); err == nil {
						_, _ = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
					}
				case 3:
					// Mutate logs, telemetry, KB, and warmup state
					diag.Log("STRESS", "concurrent log entry %d", step)
					telemetry.RecordStart("stress.exe", "example.com", "overseas")
					telemetry.RecordCompletion("stress.exe", "example.com", "overseas", true, int64(step%50), 100, 200)
					rtr.SetWarmupState(step%2 == 0, true, 50+(step%50), "stress-running")
				}
				time.Sleep(5 * time.Millisecond)
			}
		}(m)
	}

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case <-doneCh:
	case <-time.After(15 * time.Second):
		t.Fatal("web API concurrency stress test timed out / deadlocked")
	}

	if panicCount.Load() != 0 {
		t.Fatalf("observed %d panics during web stress test: %v", panicCount.Load(), firstErr)
	}
	if firstErr != nil {
		t.Fatalf("web stress error: %v", firstErr)
	}
	if totalReads.Load() < 100 {
		t.Fatalf("expected substantial concurrent reads (>=100), got %d", totalReads.Load())
	}

	// Verify clean Stop(ctx) for both Server and Router and no goroutine leaks.
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopCancel()
	if err := srv.Stop(stopCtx); err != nil {
		t.Fatalf("srv.Stop failed: %v", err)
	}
	if err := rtr.Stop(); err != nil {
		t.Fatalf("rtr.Stop failed: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			break
		}
		runtime.Gosched()
		time.Sleep(25 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+4 {
		t.Fatalf("goroutine leak after Server.Stop/Router.Stop: before=%d after=%d", baseGoroutines, after)
	}
}
