package config

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func buildTestLNK(targetPath string) []byte {
	var buf bytes.Buffer
	// 76-byte ShellLinkHeader
	header := make([]byte, 76)
	binary.LittleEndian.PutUint32(header[0:4], 0x4C)
	// Standard ShellLink CLSID
	clsid := []byte{0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}
	copy(header[4:20], clsid)
	// LinkFlags: HasLinkInfo (0x02)
	binary.LittleEndian.PutUint32(header[20:24], 0x02)
	buf.Write(header)

	// LinkInfo: HeaderSize=28, Flags=1 (VolumeIDAndLocalBasePath)
	targetBytes := append([]byte(targetPath), 0)
	linkInfoHeaderSize := uint32(28)
	localBasePathOffset := linkInfoHeaderSize
	commonPathSuffixOffset := linkInfoHeaderSize + uint32(len(targetBytes))
	suffixBytes := []byte{0}
	linkInfoSize := linkInfoHeaderSize + uint32(len(targetBytes)) + uint32(len(suffixBytes))

	li := make([]byte, 28)
	binary.LittleEndian.PutUint32(li[0:4], linkInfoSize)
	binary.LittleEndian.PutUint32(li[4:8], linkInfoHeaderSize)
	binary.LittleEndian.PutUint32(li[8:12], 0x01)
	binary.LittleEndian.PutUint32(li[12:16], 0)
	binary.LittleEndian.PutUint32(li[16:20], localBasePathOffset)
	binary.LittleEndian.PutUint32(li[20:24], 0)
	binary.LittleEndian.PutUint32(li[24:28], commonPathSuffixOffset)
	buf.Write(li)
	buf.Write(targetBytes)
	buf.Write(suffixBytes)

	return buf.Bytes()
}

func TestDefaultsAndZeroWhitelist(t *testing.T) {
	if Version != "2.10.265" {
		t.Fatalf("expected Version 2.10.265, got %q", Version)
	}
	if CurrentConfigSchemaVersion != 2 {
		t.Fatalf("expected CurrentConfigSchemaVersion 2, got %d", CurrentConfigSchemaVersion)
	}
	if TargetUDPNodes != 8 || TargetAICleanNodes != 15 || TargetDoHNodes != 10 || TargetSmartDNSNodes != 5 || TargetDesyncPoolSize != 31 || TargetMinSpeedMbps != 15.0 || TargetMinUploadMbps != 15.0 || EmergencyMinSpeedMbps != 1.5 || TargetFastSpeedNodes != 5 || TargetMaxPingMs != 300 || Tier0MaxPingMs != 500 || TargetFastLatencyNodes != 8 || SoftMaxFallbackPingMs != 1200 {
		t.Fatalf("unexpected quota constants: udp=%d ai=%d doh=%d smart=%d desync=%d minSpeed=%.1f minUpload=%.1f emergencyMin=%.1f fastSpeed=%d maxPing=%d tier0Ping=%d fastLat=%d softMax=%d",
			TargetUDPNodes, TargetAICleanNodes, TargetDoHNodes, TargetSmartDNSNodes, TargetDesyncPoolSize, TargetMinSpeedMbps, TargetMinUploadMbps, EmergencyMinSpeedMbps, TargetFastSpeedNodes, TargetMaxPingMs, Tier0MaxPingMs, TargetFastLatencyNodes, SoftMaxFallbackPingMs)
	}
	if ComfortMinSpeedMbps != 8.0 || ComfortMinUploadMbps != 4.0 || ComfortMaxPingMs != 350 {
		t.Fatalf("unexpected comfort constants: minSpeed=%.1f minUpload=%.1f maxPing=%d",
			ComfortMinSpeedMbps, ComfortMinUploadMbps, ComfortMaxPingMs)
	}
	if IsServiceCountryAllowed("", "RU") || !IsServiceCountryAllowed("", "HK") || !IsServiceCountryAllowed("", "DE") {
		t.Fatal("general routing must reject RU and follow Zero-Whitelist (allow HK/DE)")
	}
	if IsServiceCountryAllowed("openai", "HK") || IsServiceCountryAllowed("claude", "HK") || IsServiceCountryAllowed("gemini", "HK") || IsServiceCountryAllowed("antigravity", "HK") {
		t.Fatal("strict AI services must exclude HK while general browsing preserves Zero-Whitelist")
	}
	if !IsServiceCountryAllowed("openai", "DE") || !IsServiceCountryAllowed("claude", "US") || !IsServiceCountryAllowed("gemini", "NL") || !IsServiceCountryAllowed("antigravity", "JP") {
		t.Fatal("strict AI services should allow DE/US/NL/JP")
	}
	cfg := DefaultConfig()
	if cfg.ConfigSchemaVersion != CurrentConfigSchemaVersion {
		t.Fatalf("expected ConfigSchemaVersion=%d, got %d", CurrentConfigSchemaVersion, cfg.ConfigSchemaVersion)
	}
	if cfg.ProxyPort != 9090 || cfg.DashboardPort != 9099 {
		t.Fatalf("unexpected default ports: %+v", cfg)
	}
	if !cfg.SmartAutoDetect || !cfg.AutoSmartDNS || cfg.SmartDNSURL != "" {
		t.Fatalf("unexpected smart defaults: SmartAutoDetect=%v AutoSmartDNS=%v SmartDNSURL=%q", cfg.SmartAutoDetect, cfg.AutoSmartDNS, cfg.SmartDNSURL)
	}
	if !cfg.AutoTakeoverConflicts {
		t.Fatalf("expected AutoTakeoverConflicts default to be true")
	}
	if cfg.DirectApps == nil || cfg.SubscriptionURLs == nil || cfg.CustomProxies == nil || cfg.BlacklistURLs == nil || cfg.CustomDNSURLs == nil || cfg.DNSSourceURLs == nil || cfg.AntigravityAllowedCountries == nil {
		t.Fatalf("expected non-nil slices in DefaultConfig")
	}

	// Banned countries must return -1.
	for _, banned := range []string{"RU", "by", "Cn", "IR", "kp"} {
		if !cfg.IsCountryBanned(banned) {
			t.Fatalf("expected %s to be banned", banned)
		}
		if cfg.IsCountryPriority(banned) {
			t.Fatalf("expected banned %s not to be priority", banned)
		}
		if rank := cfg.GetCountryPriorityRank(banned); rank != -1 {
			t.Fatalf("expected rank -1 for banned %s, got %d", banned, rank)
		}
	}

	// Priority countries must return 0..9.
	if rank := cfg.GetCountryPriorityRank("DE"); rank != 0 {
		t.Fatalf("expected DE rank 0, got %d", rank)
	}
	if rank := cfg.GetCountryPriorityRank("fi"); rank != 9 {
		t.Fatalf("expected FI rank 9, got %d", rank)
	}
	if !cfg.IsCountryPriority("NL") {
		t.Fatalf("expected NL to be priority")
	}

	// Non-priority, non-banned countries worldwide MUST remain eligible (rank 1000, NOT banned).
	for _, fallback := range []string{"BR", "SI", "IE", "TR", "CA", "SG", "AU", "KR"} {
		if cfg.IsCountryBanned(fallback) {
			t.Fatalf("zero-whitelist violation: %s must not be banned", fallback)
		}
		if rank := cfg.GetCountryPriorityRank(fallback); rank != 1000 {
			t.Fatalf("expected fallback rank 1000 for %s, got %d", fallback, rank)
		}
	}
}

func TestLoadSaveAtomicAndMutations(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ewwonet_config.json")

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load missing file failed: %v", err)
	}
	if cfg.SelectedCountry != "AUTO" {
		t.Fatalf("expected AUTO selected_country, got %q", cfg.SelectedCountry)
	}

	// Ensure serialized JSON keeps empty arrays instead of null.
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal raw json: %v", err)
	}
	if arr, ok := parsed["direct_apps"].([]any); !ok || len(arr) != 0 {
		t.Fatalf("expected direct_apps to be [], got %#v", parsed["direct_apps"])
	}

	// Test .lnk resolution & DirectApps management.
	lnkPath := filepath.Join(dir, "Telegram.lnk")
	if err := os.WriteFile(lnkPath, buildTestLNK(`C:\Users\Test\AppData\Roaming\Telegram Desktop\Telegram.exe`), 0o644); err != nil {
		t.Fatalf("write test lnk: %v", err)
	}
	resolved, err := ResolveShortcutTarget(lnkPath)
	if err != nil {
		t.Fatalf("ResolveShortcutTarget failed: %v", err)
	}
	if resolved != `C:\Users\Test\AppData\Roaming\Telegram Desktop\Telegram.exe` {
		t.Fatalf("unexpected resolved lnk target: %q", resolved)
	}

	if err := AddDirectApp(lnkPath); err != nil {
		t.Fatalf("AddDirectApp failed: %v", err)
	}
	if !IsAppDirect("telegram.exe") || !IsAppDirect("Telegram") {
		t.Fatalf("expected telegram.exe to be direct")
	}
	if err := RemoveDirectApp("Telegram.exe"); err != nil {
		t.Fatalf("RemoveDirectApp failed: %v", err)
	}
	if IsAppDirect("telegram.exe") {
		t.Fatalf("expected telegram.exe to be removed from direct apps")
	}

	// Test custom proxies & subscription URLs.
	proxy := "vless://11111111-1111-1111-1111-111111111111@de.example.com:443#DE"
	if err := AddCustomProxy(proxy); err != nil {
		t.Fatalf("AddCustomProxy failed: %v", err)
	}
	if got := Get().CustomProxies; len(got) != 1 || got[0] != proxy {
		t.Fatalf("unexpected CustomProxies: %v", got)
	}
	if err := RemoveCustomProxy("vless_de.example.com:443"); err != nil {
		t.Fatalf("RemoveCustomProxy failed: %v", err)
	}
	if got := Get().CustomProxies; len(got) != 0 {
		t.Fatalf("expected empty CustomProxies, got %v", got)
	}

	if err := AddSubscriptionURL("https://example.com/sub.txt"); err != nil {
		t.Fatalf("AddSubscriptionURL failed: %v", err)
	}
	if err := AddSubscriptionURL("ftp://invalid.example.com/sub.txt"); err == nil {
		t.Fatalf("expected error for non-http subscription URL")
	}
	if err := RemoveSubscriptionURL("https://example.com/sub.txt"); err != nil {
		t.Fatalf("RemoveSubscriptionURL failed: %v", err)
	}

	// Concurrency test
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_ = Update(func(c *AppConfig) {
				c.ProxyPort = 9090 + (n % 3)
			})
			_ = Get()
		}(i)
	}
	wg.Wait()
}

func TestSmartAutoDetectBackwardCompatAndSmartDNSValidation(t *testing.T) {
	dir := t.TempDir()

	// Legacy JSON without smart_auto_detect must default SmartAutoDetect to true.
	legacyPath := filepath.Join(dir, "legacy_config.json")
	legacyJSON := `{"proxy_port": 9090, "dashboard_port": 9099, "master_enabled": true}`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0o644); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	loadedLegacy, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("Load legacy config failed: %v", err)
	}
	if !loadedLegacy.SmartAutoDetect {
		t.Fatalf("expected omitted smart_auto_detect to default to true, got false")
	}

	// Explicit false must be preserved across Load and Update/Save.
	falsePath := filepath.Join(dir, "false_config.json")
	falseJSON := `{"proxy_port": 9090, "dashboard_port": 9099, "smart_auto_detect": false, "smart_dns_url": "  https://dns.google/dns-query  "}`
	if err := os.WriteFile(falsePath, []byte(falseJSON), 0o644); err != nil {
		t.Fatalf("write false config: %v", err)
	}
	loadedFalse, err := Load(falsePath)
	if err != nil {
		t.Fatalf("Load explicit-false config failed: %v", err)
	}
	if loadedFalse.SmartAutoDetect {
		t.Fatalf("expected explicit smart_auto_detect=false to be preserved")
	}
	if loadedFalse.SmartDNSURL != "https://dns.google/dns-query" {
		t.Fatalf("expected trimmed SmartDNSURL, got %q", loadedFalse.SmartDNSURL)
	}

	// ValidateSmartDNSURL checks.
	if got, err := ValidateSmartDNSURL("   "); err != nil || got != "" {
		t.Fatalf("expected empty SmartDNS URL to clear cleanly, got %q err=%v", got, err)
	}
	if got, err := ValidateSmartDNSURL("  https://cloudflare-dns.com/dns-query  "); err != nil || got != "https://cloudflare-dns.com/dns-query" {
		t.Fatalf("expected valid https SmartDNS URL, got %q err=%v", got, err)
	}
	for _, bad := range []string{
		"http://dns.google/dns-query",
		"https://",
		"https:///dns-query",
		"https://:443/dns-query",
		"dns.google/dns-query",
		"://broken",
	} {
		if got, err := ValidateSmartDNSURL(bad); err == nil {
			t.Fatalf("expected ValidateSmartDNSURL(%q) to fail, got %q", bad, got)
		}
	}

	// Invalid SmartDNSURL in JSON or Update must be sanitized to empty on normalization.
	if err := Update(func(c *AppConfig) {
		c.SmartDNSURL = "http://insecure.example.com/dns-query"
	}); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if got := Get().SmartDNSURL; got != "" {
		t.Fatalf("expected invalid http:// SmartDNSURL to be sanitized to empty, got %q", got)
	}
}

func TestAutoSmartDNSBackwardCompatAndCustomDNSNormalization(t *testing.T) {
	dir := t.TempDir()

	// Legacy JSON without auto_smart_dns must default AutoSmartDNS to true.
	legacyPath := filepath.Join(dir, "legacy_dns_config.json")
	legacyJSON := `{"proxy_port": 9090, "dashboard_port": 9099}`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0o644); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	loadedLegacy, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("Load legacy config failed: %v", err)
	}
	if !loadedLegacy.AutoSmartDNS {
		t.Fatalf("expected omitted auto_smart_dns to default to true, got false")
	}
	if loadedLegacy.CustomDNSURLs == nil || loadedLegacy.DNSSourceURLs == nil {
		t.Fatalf("expected non-nil CustomDNSURLs and DNSSourceURLs")
	}

	// Explicit false must be preserved, and invalid/blacklisted custom_dns_urls & dns_source_urls stripped.
	customPath := filepath.Join(dir, "custom_dns_config.json")
	customJSON := `{
		"proxy_port": 9090,
		"dashboard_port": 9099,
		"auto_smart_dns": false,
		"custom_dns_urls": [
			"  https://dns.comss.one/dns-query  ",
			"doh|https://1.1.1.1/dns-query",
			"DOH | https://1.1.1.1/dns-query ",
			"smartdns|https://freedns.controld.com/p0",
			"http://insecure.example.com/dns-query",
			"doh|https://dns.yandex.ru/dns-query",
			"https://doh.cn/dns-query",
			"bad|https://8.8.8.8/dns-query",
			"doh|"
		],
		"dns_source_urls": [
			" https://example.com/dns.json ",
			"https://example.com/dns.json",
			"http://example.com/insecure.txt",
			"https://mirror.ru/dns.txt",
			"https://mirror.by/dns.txt",
			"https://mirror.ir/dns.txt",
			"https://mirror.kp/dns.txt"
		]
	}`
	if err := os.WriteFile(customPath, []byte(customJSON), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}
	loadedCustom, err := Load(customPath)
	if err != nil {
		t.Fatalf("Load custom config failed: %v", err)
	}
	if loadedCustom.AutoSmartDNS {
		t.Fatalf("expected explicit auto_smart_dns=false to be preserved")
	}

	wantCustom := []string{
		"smartdns|https://dns.comss.one/dns-query",
		"doh|https://1.1.1.1/dns-query",
		"smartdns|https://freedns.controld.com/p0",
	}
	if len(loadedCustom.CustomDNSURLs) != len(wantCustom) {
		t.Fatalf("CustomDNSURLs = %v, want %v", loadedCustom.CustomDNSURLs, wantCustom)
	}
	for i := range wantCustom {
		if loadedCustom.CustomDNSURLs[i] != wantCustom[i] {
			t.Fatalf("CustomDNSURLs[%d] = %q, want %q", i, loadedCustom.CustomDNSURLs[i], wantCustom[i])
		}
	}

	wantSources := []string{"https://example.com/dns.json"}
	if len(loadedCustom.DNSSourceURLs) != len(wantSources) || loadedCustom.DNSSourceURLs[0] != wantSources[0] {
		t.Fatalf("DNSSourceURLs = %v, want %v", loadedCustom.DNSSourceURLs, wantSources)
	}

	// Verify NormalizeCustomDNSEntry directly.
	kind, clean, err := NormalizeCustomDNSEntry("https://dns.quad9.net/dns-query")
	if err != nil || kind != "smartdns" || clean != "https://dns.quad9.net/dns-query" {
		t.Fatalf("NormalizeCustomDNSEntry bare failed: kind=%q clean=%q err=%v", kind, clean, err)
	}
	kind, clean, err = NormalizeCustomDNSEntry("doh|https://8.8.8.8/dns-query")
	if err != nil || kind != "doh" || clean != "https://8.8.8.8/dns-query" {
		t.Fatalf("NormalizeCustomDNSEntry doh failed: kind=%q clean=%q err=%v", kind, clean, err)
	}
	for _, bad := range []string{
		"",
		"doh|",
		"smartdns|",
		"udp|https://1.1.1.1/dns-query",
		"http://1.1.1.1/dns-query",
		"https://dns.ru/dns-query",
		"doh|https://sub.by/dns-query",
		"https://ns.cn/dns-query",
		"https://ns.ir/dns-query",
		"https://ns.kp/dns-query",
	} {
		if _, _, err := NormalizeCustomDNSEntry(bad); err == nil {
			t.Fatalf("expected NormalizeCustomDNSEntry(%q) to fail", bad)
		}
	}
}

func TestRemoveCustomProxyAliasesBase64AndDefaultPorts(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "ewwonet_config.json")
	if _, err := Load(cfgPath); err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	vmessJSON := `{"v":"2","ps":"DE","add":"vmess.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111"}`
	vmessURL := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	legacySS := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:secret@ss-legacy.example.com:8388")) + "#NL"
	hy2Default := "hy2://pass@hy2.example.com#DE"
	socksDefault := "socks://user:pass@socks.example.com#FI"
	httpDefault := "http://user:pass@http.example.com#US"
	vlessShared := "vless://11111111-1111-1111-1111-111111111111@shared.example.com:443#DE"

	for _, u := range []string{vmessURL, legacySS, hy2Default, socksDefault, httpDefault, vlessShared} {
		if err := AddCustomProxy(u); err != nil {
			t.Fatalf("AddCustomProxy(%q) failed: %v", u, err)
		}
	}

	// Different protocol key on shared host:port MUST NOT remove vlessShared.
	if err := RemoveCustomProxy("trojan_shared.example.com:443"); err != nil {
		t.Fatalf("RemoveCustomProxy failed: %v", err)
	}
	if len(Get().CustomProxies) != 6 {
		t.Fatalf("expected 6 proxies (different protocol must not match), got %v", Get().CustomProxies)
	}

	if err := RemoveCustomProxy("vmess_vmess.example.com:443"); err != nil {
		t.Fatalf("RemoveCustomProxy(vmess) failed: %v", err)
	}
	if err := RemoveCustomProxy("shadowsocks_ss-legacy.example.com:8388"); err != nil {
		t.Fatalf("RemoveCustomProxy(ss) failed: %v", err)
	}
	if err := RemoveCustomProxy("hysteria2_hy2.example.com:443"); err != nil {
		t.Fatalf("RemoveCustomProxy(hy2) failed: %v", err)
	}
	if err := RemoveCustomProxy("socks5_socks.example.com:1080"); err != nil {
		t.Fatalf("RemoveCustomProxy(socks) failed: %v", err)
	}
	if err := RemoveCustomProxy("http_http.example.com:80"); err != nil {
		t.Fatalf("RemoveCustomProxy(http) failed: %v", err)
	}

	got := Get().CustomProxies
	if len(got) != 1 || got[0] != vlessShared {
		t.Fatalf("expected only %q remaining, got %v", vlessShared, got)
	}
}

func TestIsBlacklistedDNSHostDynamicAndCyrillicTLDs(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "ewwonet_config.json")
	if _, err := Load(cfgPath); err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	for _, host := range []string{
		"dns.yandex.ru",
		"sub.domain.su",
		"xn--80aswg.xn--p1ai",
		"doh.by",
		"doh.cn",
		"dns.ir",
		"dns.kp",
	} {
		if !IsBlacklistedDNSHost(host) {
			t.Fatalf("expected IsBlacklistedDNSHost(%q) = true", host)
		}
	}

	if IsBlacklistedDNSHost("dns.example.de") {
		t.Fatal("did not expect dns.example.de to be blacklisted initially")
	}
	if err := Update(func(c *AppConfig) {
		c.BlacklistCountries = append(c.BlacklistCountries, "ZZ")
	}); err != nil {
		t.Fatalf("Update BlacklistCountries failed: %v", err)
	}
	if !IsBlacklistedDNSHost("doh.zz") {
		t.Fatal("expected dynamically blacklisted TLD .zz to be rejected")
	}
}

func TestSetConfigPathAfterCorruptLoadAndGetInsideUpdate(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ewwonet_config.json")
	if err := os.WriteFile(cfgPath, []byte("{corrupt"), 0o644); err != nil {
		t.Fatalf("write corrupt config: %v", err)
	}
	if _, err := Load(cfgPath); err == nil {
		t.Fatal("expected Load on corrupt JSON to fail")
	}

	SetConfigPath(cfgPath)
	if err := Update(func(c *AppConfig) {
		// Verify calling Get() inside Update callback does not deadlock!
		_ = Get()
		c.ProxyPort = 9191
	}); err != nil {
		t.Fatalf("Update after SetConfigPath failed: %v", err)
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load after Update failed: %v", err)
	}
	if loaded.ProxyPort != 9191 {
		t.Fatalf("ProxyPort = %d, want 9191", loaded.ProxyPort)
	}
}

func TestAntigravityAllowedCountriesAndAutoTakeover(t *testing.T) {
	if Version != "2.10.265" {
		t.Fatalf("Version = %q, want 2.10.265", Version)
	}
	cfg := DefaultConfig()
	if !cfg.AutoTakeoverConflicts {
		t.Fatal("expected DefaultConfig().AutoTakeoverConflicts == true")
	}
	if len(DefaultAntigravityAllowedCountries) != 222 {
		t.Fatalf("DefaultAntigravityAllowedCountries len = %d, want 222 official entries", len(DefaultAntigravityAllowedCountries))
	}

	// Ensure no duplicates in DefaultAntigravityAllowedCountries.
	seen := make(map[string]bool, len(DefaultAntigravityAllowedCountries))
	for _, code := range DefaultAntigravityAllowedCountries {
		if len(code) != 2 || seen[code] {
			t.Fatalf("invalid or duplicate Antigravity country code: %q", code)
		}
		seen[code] = true
	}

	// Allowed countries (including UK -> GB mapping & lowercase handling).
	for _, allowed := range []string{"US", "us", "GB", "uk", "UK", "DE", "NL", "FR", "JP", "KR", "TW", "SG", "AU", "NZ", "BR", "UA", "XK", "LR", "AQ"} {
		if !cfg.IsAntigravityCountryAllowed(allowed) {
			t.Fatalf("expected IsAntigravityCountryAllowed(%q) == true", allowed)
		}
	}

	// Explicitly excluded / banned countries for Antigravity.
	for _, disallowed := range []string{"RU", "BY", "CN", "IR", "KP", "HK", "hk", "MO", "CU", "SY", "AF", "AD", "MC", "SM", "VA", "MD", "md", "MM", "", "USA"} {
		if cfg.IsAntigravityCountryAllowed(disallowed) {
			t.Fatalf("expected IsAntigravityCountryAllowed(%q) == false", disallowed)
		}
	}

	// General internet routing MUST keep Zero Whitelist intact for non-banned countries like HK, MD, AD.
	for _, generalAllowed := range []string{"HK", "MO", "MD", "AD", "MC"} {
		if cfg.IsCountryBanned(generalAllowed) {
			t.Fatalf("Zero Whitelist violation: %s must not be globally banned", generalAllowed)
		}
		if rank := cfg.GetCountryPriorityRank(generalAllowed); rank != 1000 {
			t.Fatalf("expected general routing rank 1000 for %s, got %d", generalAllowed, rank)
		}
	}

	// Empty slice fallback uses DefaultAntigravityAllowedCountries while checking blacklist first.
	emptyCfg := AppConfig{BlacklistCountries: []string{"US"}}
	if !emptyCfg.IsAntigravityCountryAllowed("DE") {
		t.Fatal("expected empty AntigravityAllowedCountries to fall back to defaults for DE")
	}
	if emptyCfg.IsAntigravityCountryAllowed("US") {
		t.Fatal("expected BlacklistCountries entry US to override Antigravity defaults")
	}
	if emptyCfg.IsAntigravityCountryAllowed("RU") || emptyCfg.IsAntigravityCountryAllowed("HK") {
		t.Fatal("expected RU and HK to remain rejected on empty AppConfig")
	}

	// Normalization strips CoreBannedCountries, maps UK -> GB, and persists auto_takeover_conflicts.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ag_config.json")
	rawJSON := `{"auto_takeover_conflicts": true, "antigravity_allowed_countries": ["ru", "BY", "uk", "us", "HK"]}`
	if err := os.WriteFile(cfgPath, []byte(rawJSON), 0o644); err != nil {
		t.Fatalf("write test config: %v", err)
	}
	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !loaded.AutoTakeoverConflicts {
		t.Fatal("expected auto_takeover_conflicts=true to be preserved")
	}
	if IsAntigravityCountryAllowed("RU") || IsAntigravityCountryAllowed("BY") {
		t.Fatal("expected CoreBannedCountries to be stripped during normalization")
	}
	if !IsAntigravityCountryAllowed("GB") || !IsAntigravityCountryAllowed("UK") || !IsAntigravityCountryAllowed("US") {
		t.Fatal("expected normalized GB/UK and US to be allowed via package-level IsAntigravityCountryAllowed")
	}
	if IsAntigravityCountryAllowed("DE") {
		t.Fatal("expected custom non-empty AntigravityAllowedCountries to restrict DE when omitted from custom slice")
	}
	// Verify clone isolation.
	loaded.AntigravityAllowedCountries[0] = "ZZ"
	if !IsAntigravityCountryAllowed("GB") {
		t.Fatal("mutating returned slice from Load must not mutate globalCfg")
	}
}

func TestConfigSchemaMigrationAndAutoTakeoverPreservation(t *testing.T) {
	dir := t.TempDir()

	// 1. Legacy JSON without config_schema_version and explicit auto_takeover_conflicts=false
	// must perform a one-time upgrade to v2 with AutoTakeoverConflicts=true and persist it.
	legacyV0Path := filepath.Join(dir, "v0_config.json")
	legacyV0JSON := `{"proxy_port": 9090, "dashboard_port": 9099, "auto_takeover_conflicts": false}`
	if err := os.WriteFile(legacyV0Path, []byte(legacyV0JSON), 0o644); err != nil {
		t.Fatalf("write v0 config: %v", err)
	}
	upgradedV0, err := Load(legacyV0Path)
	if err != nil {
		t.Fatalf("Load v0 config failed: %v", err)
	}
	if upgradedV0.ConfigSchemaVersion != CurrentConfigSchemaVersion {
		t.Fatalf("v0 upgraded ConfigSchemaVersion = %d, want %d", upgradedV0.ConfigSchemaVersion, CurrentConfigSchemaVersion)
	}
	if !upgradedV0.AutoTakeoverConflicts {
		t.Fatal("expected one-time v0 -> v2 migration to set AutoTakeoverConflicts=true")
	}
	rawV0After, err := os.ReadFile(legacyV0Path)
	if err != nil {
		t.Fatalf("read upgraded v0 config: %v", err)
	}
	var diskV0 AppConfig
	if err := json.Unmarshal(rawV0After, &diskV0); err != nil {
		t.Fatalf("unmarshal upgraded v0 config: %v", err)
	}
	if diskV0.ConfigSchemaVersion != CurrentConfigSchemaVersion || !diskV0.AutoTakeoverConflicts {
		t.Fatalf("persisted upgraded v0 config mismatch: schema=%d autoTakeover=%v", diskV0.ConfigSchemaVersion, diskV0.AutoTakeoverConflicts)
	}

	// 2. Explicit schema v1 with auto_takeover_conflicts=false must also upgrade once to v2 (true).
	v1Path := filepath.Join(dir, "v1_config.json")
	v1JSON := `{"config_schema_version": 1, "proxy_port": 9090, "dashboard_port": 9099, "auto_takeover_conflicts": false}`
	if err := os.WriteFile(v1Path, []byte(v1JSON), 0o644); err != nil {
		t.Fatalf("write v1 config: %v", err)
	}
	upgradedV1, err := Load(v1Path)
	if err != nil {
		t.Fatalf("Load v1 config failed: %v", err)
	}
	if upgradedV1.ConfigSchemaVersion != CurrentConfigSchemaVersion || !upgradedV1.AutoTakeoverConflicts {
		t.Fatalf("expected v1 -> v2 upgrade: schema=%d autoTakeover=%v", upgradedV1.ConfigSchemaVersion, upgradedV1.AutoTakeoverConflicts)
	}

	// 3. After v2 upgrade, if user manually disables AutoTakeoverConflicts via Update, subsequent Load MUST preserve false!
	if err := Update(func(c *AppConfig) {
		c.AutoTakeoverConflicts = false
	}); err != nil {
		t.Fatalf("Update AutoTakeoverConflicts=false failed: %v", err)
	}
	reloadedManualFalse, err := Load(v1Path)
	if err != nil {
		t.Fatalf("reload v2 config failed: %v", err)
	}
	if reloadedManualFalse.ConfigSchemaVersion != CurrentConfigSchemaVersion {
		t.Fatalf("reloaded ConfigSchemaVersion = %d, want %d", reloadedManualFalse.ConfigSchemaVersion, CurrentConfigSchemaVersion)
	}
	if reloadedManualFalse.AutoTakeoverConflicts {
		t.Fatal("expected v2 config to preserve user's manual AutoTakeoverConflicts=false choice across reloads")
	}

	// 4. Fresh JSON already at schema v2 with auto_takeover_conflicts=false must preserve false immediately.
	v2Path := filepath.Join(dir, "v2_false_config.json")
	v2JSON := `{"config_schema_version": 2, "proxy_port": 9090, "dashboard_port": 9099, "auto_takeover_conflicts": false}`
	if err := os.WriteFile(v2Path, []byte(v2JSON), 0o644); err != nil {
		t.Fatalf("write v2 config: %v", err)
	}
	loadedV2, err := Load(v2Path)
	if err != nil {
		t.Fatalf("Load v2 config failed: %v", err)
	}
	if loadedV2.ConfigSchemaVersion != CurrentConfigSchemaVersion || loadedV2.AutoTakeoverConflicts {
		t.Fatalf("expected v2 false preserved: schema=%d autoTakeover=%v", loadedV2.ConfigSchemaVersion, loadedV2.AutoTakeoverConflicts)
	}
}
