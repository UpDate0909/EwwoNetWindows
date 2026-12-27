//go:build windows

package sysproxy

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"

	"ewwonet/internal/config"
)

func testRegRootPath(t *testing.T) string {
	t.Helper()
	sanitized := strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(t.Name())
	path := fmt.Sprintf(`Software\EwwoNet_Test_%d_%s`, os.Getpid(), sanitized)
	t.Cleanup(func() {
		deleteRegistryTree(registry.CURRENT_USER, path)
	})
	return path
}

func deleteRegistryTree(root registry.Key, path string) {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err == nil {
		names, _ := k.ReadSubKeyNames(-1)
		_ = k.Close()
		for _, sub := range names {
			deleteRegistryTree(root, path+`\`+sub)
		}
	}
	_ = registry.DeleteKey(root, path)
}

func TestConnectionSettingsBlobRoundTrip(t *testing.T) {
	srv := "127.0.0.1:9090"
	blob := BuildConnectionSettingsBlob(true, srv, DefaultProxyBypass, 12)
	enabled, gotSrv, gotBypass, counter, ok := ParseConnectionSettingsBlob(blob)
	if !ok {
		t.Fatal("ParseConnectionSettingsBlob failed on valid enabled blob")
	}
	if !enabled || gotSrv != srv || gotBypass != DefaultProxyBypass || counter != 12 {
		t.Fatalf("unexpected parsed blob: enabled=%v srv=%q bypass=%q counter=%d", enabled, gotSrv, gotBypass, counter)
	}

	offBlob := BuildConnectionSettingsBlob(false, "", "", 13)
	enabled, gotSrv, gotBypass, counter, ok = ParseConnectionSettingsBlob(offBlob)
	if !ok {
		t.Fatal("ParseConnectionSettingsBlob failed on valid disabled blob")
	}
	if enabled || gotSrv != "" || gotBypass != "" || counter != 13 {
		t.Fatalf("unexpected disabled blob: enabled=%v srv=%q bypass=%q counter=%d", enabled, gotSrv, gotBypass, counter)
	}

	if _, _, _, _, ok := ParseConnectionSettingsBlob([]byte{1, 2, 3}); ok {
		t.Fatal("expected short blob to fail parsing")
	}
}

func TestDesiredEnvVars(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ProxyPort = 9095
	cfg.MasterEnabled = true
	cfg.ProxyApps = true

	vars := DesiredEnvVars(cfg)
	if len(vars) != 6 {
		t.Fatalf("expected 6 env vars, got %d", len(vars))
	}
	wantURL := "http://127.0.0.1:9095"
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if vars[k] != wantURL {
			t.Fatalf("env %s = %q, want %q", k, vars[k], wantURL)
		}
	}
	for _, forbidden := range []string{"ALL_PROXY", "all_proxy"} {
		if v, exists := vars[forbidden]; exists {
			t.Fatalf("DesiredEnvVars must NOT contain %s (got %q)", forbidden, v)
		}
	}
	if vars["NO_PROXY"] != DefaultNoProxy || vars["no_proxy"] != DefaultNoProxy {
		t.Fatalf("NO_PROXY mismatch")
	}

	cfg.ProxyApps = false
	if len(DesiredEnvVars(cfg)) != 0 {
		t.Fatal("expected empty env vars when ProxyApps is false")
	}

	cfg.ProxyApps = true
	cfg.MasterEnabled = false
	if len(DesiredEnvVars(cfg)) != 0 {
		t.Fatal("expected empty env vars when MasterEnabled is false")
	}
}

func TestLegacyCleanupEnvVarsAndBypass(t *testing.T) {
	has := make(map[string]bool, len(legacyCleanupEnvVars))
	for _, name := range legacyCleanupEnvVars {
		has[name] = true
	}
	if !has["ALL_PROXY"] || !has["all_proxy"] {
		t.Fatalf("legacyCleanupEnvVars = %v, want ALL_PROXY and all_proxy", legacyCleanupEnvVars)
	}
	if has["AG_LS_PROXY"] {
		t.Fatalf("legacyCleanupEnvVars must NOT contain AG_LS_PROXY: %v", legacyCleanupEnvVars)
	}

	bypassTokens := make(map[string]bool)
	for _, tok := range strings.Split(DefaultProxyBypass, ";") {
		bypassTokens[strings.TrimSpace(tok)] = true
	}
	if !bypassTokens["127.0.0.1"] || !bypassTokens["[::1]"] {
		t.Fatalf("DefaultProxyBypass missing 127.0.0.1 or [::1]: %q", DefaultProxyBypass)
	}
	if bypassTokens["::1"] {
		t.Fatalf("DefaultProxyBypass must NOT contain bare ::1 (breaks WinHttpOpen): %q", DefaultProxyBypass)
	}

	noProxyTokens := make(map[string]bool)
	for _, tok := range strings.Split(DefaultNoProxy, ",") {
		noProxyTokens[strings.TrimSpace(tok)] = true
	}
	if !noProxyTokens["127.0.0.1"] || !noProxyTokens["::1"] {
		t.Fatalf("DefaultNoProxy missing 127.0.0.1 or ::1: %q", DefaultNoProxy)
	}
}

func TestWinINetKeyLifecycleAndIdempotency(t *testing.T) {
	base := testRegRootPath(t)
	settingsPath := base + `\Internet Settings`
	connPath := settingsPath + `\Connections`

	changed, err := applyWinINetStateToKeys(registry.CURRENT_USER, settingsPath, connPath, true, 9090, false)
	if err != nil {
		t.Fatalf("enable WinINet failed: %v", err)
	}
	if !changed {
		t.Fatal("expected initial enable to report changed=true")
	}

	enabled, srv := isSystemProxyEnabledInKey(registry.CURRENT_USER, settingsPath)
	if !enabled || srv != "127.0.0.1:9090" {
		t.Fatalf("isSystemProxyEnabledInKey = (%v, %q), want (true, 127.0.0.1:9090)", enabled, srv)
	}

	// Second identical call MUST be idempotent (changed == false).
	changed, err = applyWinINetStateToKeys(registry.CURRENT_USER, settingsPath, connPath, true, 9090, false)
	if err != nil {
		t.Fatalf("repeat enable WinINet failed: %v", err)
	}
	if changed {
		t.Fatal("expected identical repeat enable to report changed=false")
	}

	// Disable should clear ProxyEnable and ProxyServer.
	changed, err = applyWinINetStateToKeys(registry.CURRENT_USER, settingsPath, connPath, false, 0, false)
	if err != nil {
		t.Fatalf("disable WinINet failed: %v", err)
	}
	if !changed {
		t.Fatal("expected disable to report changed=true")
	}

	enabled, srv = isSystemProxyEnabledInKey(registry.CURRENT_USER, settingsPath)
	if enabled || srv != "" {
		t.Fatalf("after disable: (%v, %q), want (false, \"\")", enabled, srv)
	}

	// Repeat disable should be idempotent (changed == false).
	changed, err = applyWinINetStateToKeys(registry.CURRENT_USER, settingsPath, connPath, false, 0, false)
	if err != nil {
		t.Fatalf("repeat disable WinINet failed: %v", err)
	}
	if changed {
		t.Fatal("expected repeat disable to report changed=false")
	}
}

func TestEnvVarsSyncIdempotency(t *testing.T) {
	base := testRegRootPath(t)
	envPath := base + `\Environment`

	cfg := config.DefaultConfig()
	cfg.ProxyApps = true
	desired := DesiredEnvVars(cfg)

	changed, err := syncEnvVarsInKey(registry.CURRENT_USER, envPath, desired)
	if err != nil {
		t.Fatalf("syncEnvVarsInKey enable failed: %v", err)
	}
	if !changed {
		t.Fatal("expected first env sync to report changed=true")
	}

	// Repeating identical state MUST return changed=false so WM_SETTINGCHANGE is never spammed.
	changed, err = syncEnvVarsInKey(registry.CURRENT_USER, envPath, desired)
	if err != nil {
		t.Fatalf("syncEnvVarsInKey repeat failed: %v", err)
	}
	if changed {
		t.Fatal("expected repeat env sync to report changed=false")
	}

	// Clearing env vars must delete all managed keys.
	changed, err = syncEnvVarsInKey(registry.CURRENT_USER, envPath, nil)
	if err != nil {
		t.Fatalf("syncEnvVarsInKey clear failed: %v", err)
	}
	if !changed {
		t.Fatal("expected clearing env vars to report changed=true")
	}

	// Repeat clear must return changed=false.
	changed, err = syncEnvVarsInKey(registry.CURRENT_USER, envPath, nil)
	if err != nil {
		t.Fatalf("syncEnvVarsInKey repeat clear failed: %v", err)
	}
	if changed {
		t.Fatal("expected repeat env clear to report changed=false")
	}
}

func TestEnvVarsPreservesAGLSProxyAndCleansAllProxy(t *testing.T) {
	base := testRegRootPath(t)
	envPath := base + `\Environment`

	k, _, err := registry.CreateKey(registry.CURRENT_USER, envPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey(%s): %v", envPath, err)
	}
	if err := k.SetStringValue("AG_LS_PROXY", "http://127.0.0.1:42100"); err != nil {
		_ = k.Close()
		t.Fatalf("set AG_LS_PROXY: %v", err)
	}
	if err := k.SetStringValue("ALL_PROXY", "http://127.0.0.1:9090"); err != nil {
		_ = k.Close()
		t.Fatalf("set ALL_PROXY: %v", err)
	}
	if err := k.SetStringValue("all_proxy", "http://127.0.0.1:9090"); err != nil {
		_ = k.Close()
		t.Fatalf("set all_proxy: %v", err)
	}
	_ = k.Close()

	cfg := config.DefaultConfig()
	changed, err := syncEnvVarsInKey(registry.CURRENT_USER, envPath, DesiredEnvVars(cfg))
	if err != nil {
		t.Fatalf("syncEnvVarsInKey enable failed: %v", err)
	}
	if !changed {
		t.Fatal("expected syncEnvVarsInKey to report changed=true")
	}

	checkKey, err := registry.OpenKey(registry.CURRENT_USER, envPath, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("OpenKey(%s): %v", envPath, err)
	}
	defer checkKey.Close()

	gotAG, _, err := checkKey.GetStringValue("AG_LS_PROXY")
	if err != nil || gotAG != "http://127.0.0.1:42100" {
		t.Fatalf("AG_LS_PROXY = (%q, %v), want preserved \"http://127.0.0.1:42100\"", gotAG, err)
	}
	for _, deleted := range []string{"ALL_PROXY", "all_proxy"} {
		if v, _, getErr := checkKey.GetStringValue(deleted); getErr == nil {
			t.Fatalf("%s should have been deleted, still has %q", deleted, v)
		}
	}

	// Clearing EwwoNet proxy vars must STILL preserve AG_LS_PROXY.
	if _, err := syncEnvVarsInKey(registry.CURRENT_USER, envPath, nil); err != nil {
		t.Fatalf("syncEnvVarsInKey clear failed: %v", err)
	}
	gotAG, _, err = checkKey.GetStringValue("AG_LS_PROXY")
	if err != nil || gotAG != "http://127.0.0.1:42100" {
		t.Fatalf("AG_LS_PROXY after clear = (%q, %v), want preserved", gotAG, err)
	}
}

func TestNRPTKeyConfigurationAndCleanup(t *testing.T) {
	base := testRegRootPath(t)
	nrptPath := base + `\DnsPolicyConfig\` + nrptEwwoNetRuleGUID

	ipStr, err := parseDNSServerIP("127.0.0.1:53")
	if err != nil {
		t.Fatalf("parseDNSServerIP failed: %v", err)
	}
	if ipStr != "127.0.0.1" {
		t.Fatalf("parseDNSServerIP = %q, want 127.0.0.1", ipStr)
	}

	if err := configureNRPTInKey(registry.CURRENT_USER, nrptPath, ipStr); err != nil {
		t.Fatalf("configureNRPTInKey failed: %v", err)
	}
	if !isNRPTConfiguredInKey(registry.CURRENT_USER, nrptPath) {
		t.Fatal("expected NRPT key to be reported as configured")
	}

	if err := restoreNRPTInKey(registry.CURRENT_USER, nrptPath); err != nil {
		t.Fatalf("restoreNRPTInKey failed: %v", err)
	}
	if isNRPTConfiguredInKey(registry.CURRENT_USER, nrptPath) {
		t.Fatal("expected NRPT key to be removed after restore")
	}
}

func TestReadOnlyOSQueries(t *testing.T) {
	build := GetWindowsBuildNumber()
	if build <= 0 {
		t.Fatalf("GetWindowsBuildNumber = %d, want > 0 on Windows", build)
	}
	_, _ = IsSystemProxyEnabled()
	if err := FlushDNSResolverCache(); err != nil {
		t.Fatalf("FlushDNSResolverCache failed: %v", err)
	}
}

func TestZeroForbiddenModificationMandate(t *testing.T) {
	files := []string{"sysproxy_windows.go", "dns_config_windows.go"}
	forbidden := []string{
		"ms_tcpip6",
		"Disable-NetAdapterBinding",
		"AutoPatchAntigravity",
		"CleanGeminiSessionCache",
		"taskkill",
		"Gemini.exe",
		"Set-DnsClientServerAddress",
		"netsh interface ip set dns",
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		text := string(raw)
		for _, tok := range forbidden {
			if strings.Contains(text, tok) {
				t.Fatalf("%s contains forbidden token %q", f, tok)
			}
		}
	}
}

func TestBypassFullRFC1918AndCyrillicTLD(t *testing.T) {
	bypassTokens := make(map[string]bool)
	for _, tok := range strings.Split(DefaultProxyBypass, ";") {
		bypassTokens[strings.TrimSpace(tok)] = true
	}
	for second := 16; second <= 31; second++ {
		want := fmt.Sprintf("172.%d.*", second)
		if !bypassTokens[want] {
			t.Fatalf("DefaultProxyBypass missing %s", want)
		}
	}
	if !bypassTokens["*.xn--p1ai"] {
		t.Fatal("DefaultProxyBypass missing *.xn--p1ai")
	}
}

func TestWinINetBackupRestoreAndCorruptVersionCleanup(t *testing.T) {
	base := testRegRootPath(t)
	settingsPath := base + `\Internet Settings`
	connPath := settingsPath + `\Connections`

	sk, _, err := registry.CreateKey(registry.CURRENT_USER, settingsPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey settings: %v", err)
	}
	_ = sk.SetDWordValue("ProxyEnable", 1)
	_ = sk.SetStringValue("ProxyServer", "corp-proxy.local:3128")
	_ = sk.SetStringValue("ProxyOverride", "*.corp.local")
	_ = sk.SetStringValue("AutoConfigURL", "http://pac.corp.local/proxy.pac")
	_ = sk.Close()

	ck, _, err := registry.CreateKey(registry.CURRENT_USER, connPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey conn: %v", err)
	}
	origBlob := BuildConnectionSettingsBlob(true, "corp-proxy.local:3128", "*.corp.local", 42)
	_ = ck.SetBinaryValue("DefaultConnectionSettings", origBlob)
	_ = ck.SetBinaryValue("SavedLegacySettings", origBlob)
	_ = ck.Close()

	// Enable EwwoNet WinINet -> overrides user proxy and removes AutoConfigURL after backing up.
	changed, err := applyWinINetStateToKeys(registry.CURRENT_USER, settingsPath, connPath, true, 9090, false)
	if err != nil || !changed {
		t.Fatalf("enable WinINet failed: changed=%v err=%v", changed, err)
	}
	if enabled, srv := isSystemProxyEnabledInKey(registry.CURRENT_USER, settingsPath); !enabled || srv != "127.0.0.1:9090" {
		t.Fatalf("unexpected enabled state: (%v, %q)", enabled, srv)
	}

	// Disable -> MUST restore pre-existing AutoConfigURL and corp-proxy.local:3128.
	changed, err = applyWinINetStateToKeys(registry.CURRENT_USER, settingsPath, connPath, false, 0, false)
	if err != nil || !changed {
		t.Fatalf("disable WinINet restore failed: changed=%v err=%v", changed, err)
	}

	checkK, err := registry.OpenKey(registry.CURRENT_USER, settingsPath, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open restored settings: %v", err)
	}
	defer checkK.Close()
	if pac, _, gErr := checkK.GetStringValue("AutoConfigURL"); gErr != nil || pac != "http://pac.corp.local/proxy.pac" {
		t.Fatalf("restored AutoConfigURL = (%q, %v), want http://pac.corp.local/proxy.pac", pac, gErr)
	}
	if srv, _, gErr := checkK.GetStringValue("ProxyServer"); gErr != nil || srv != "corp-proxy.local:3128" {
		t.Fatalf("restored ProxyServer = (%q, %v), want corp-proxy.local:3128", srv, gErr)
	}

	// Verify alreadyDisabled does NOT skip corrupt blob version != 70 or stale SavedLegacySettings.
	s2 := base + `\CorruptTest\Internet Settings`
	c2 := s2 + `\Connections`
	sk2, _, _ := registry.CreateKey(registry.CURRENT_USER, s2, registry.QUERY_VALUE|registry.SET_VALUE)
	_ = sk2.SetDWordValue("ProxyEnable", 0)
	_ = sk2.SetStringValue("ProxyOverride", DefaultProxyBypass)
	_ = sk2.Close()
	ck2, _, _ := registry.CreateKey(registry.CURRENT_USER, c2, registry.QUERY_VALUE|registry.SET_VALUE)
	_ = ck2.SetBinaryValue("DefaultConnectionSettings", []byte{69, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0})
	_ = ck2.SetBinaryValue("SavedLegacySettings", BuildConnectionSettingsBlob(true, "127.0.0.1:9090", DefaultProxyBypass, 9))
	_ = ck2.Close()

	changed2, err := applyWinINetStateToKeys(registry.CURRENT_USER, s2, c2, false, 0, false)
	if err != nil || !changed2 {
		t.Fatalf("expected corrupt blob/stale override/SavedLegacySettings cleanup to change, got changed=%v err=%v", changed2, err)
	}
}

func TestEnvVarsPreservesPreExistingUserLowercaseAndRestores(t *testing.T) {
	base := testRegRootPath(t)
	envPath := base + `\Environment`

	k, _, err := registry.CreateKey(registry.CURRENT_USER, envPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	_ = k.SetStringValue("http_proxy", "http://corp.internal:8080")
	_ = k.SetStringValue("no_proxy", "corp.internal")
	_ = k.Close()

	// Clearing when user already had non-EwwoNet lowercase vars must preserve them!
	changed, err := syncEnvVarsInKey(registry.CURRENT_USER, envPath, nil)
	if err != nil || changed {
		t.Fatalf("clear with non-EwwoNet user vars should preserve & return changed=false, got changed=%v err=%v", changed, err)
	}

	// Enabling EwwoNet overrides, then disabling restores exact user lowercase vars.
	cfg := config.DefaultConfig()
	cfg.ProxyApps = true
	changed, err = syncEnvVarsInKey(registry.CURRENT_USER, envPath, DesiredEnvVars(cfg))
	if err != nil || !changed {
		t.Fatalf("enable env sync failed: changed=%v err=%v", changed, err)
	}
	changed, err = syncEnvVarsInKey(registry.CURRENT_USER, envPath, nil)
	if err != nil || !changed {
		t.Fatalf("disable env restore failed: changed=%v err=%v", changed, err)
	}

	rk, err := registry.OpenKey(registry.CURRENT_USER, envPath, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open env: %v", err)
	}
	defer rk.Close()
	if got, _, gErr := rk.GetStringValue("http_proxy"); gErr != nil || got != "http://corp.internal:8080" {
		t.Fatalf("restored http_proxy = (%q, %v), want http://corp.internal:8080", got, gErr)
	}
	if got, _, gErr := rk.GetStringValue("no_proxy"); gErr != nil || got != "corp.internal" {
		t.Fatalf("restored no_proxy = (%q, %v), want corp.internal", got, gErr)
	}
	if _, _, gErr := rk.GetStringValue("HTTPS_PROXY"); gErr == nil {
		t.Fatal("expected HTTPS_PROXY (which did not exist originally) to be deleted after restore")
	}
	names, err := rk.ReadValueNames(-1)
	if err != nil {
		t.Fatalf("ReadValueNames: %v", err)
	}
	hasExactLower := false
	for _, n := range names {
		if n == "http_proxy" {
			hasExactLower = true
		}
	}
	if !hasExactLower {
		t.Fatalf("expected exact lowercase 'http_proxy' registry name to be preserved, got %v", names)
	}
}

func TestNRPTSchemaAndMultiRuleParentCleanup(t *testing.T) {
	base := testRegRootPath(t)
	parent := base + `\DnsPolicyConfig`
	fixedPath := parent + `\` + nrptEwwoNetRuleGUID
	psStylePath := parent + `\{11111111-2222-3333-4444-555555555555}`
	otherVPNPath := parent + `\{99999999-8888-7777-6666-555555555555}`

	if err := configureNRPTInKey(registry.CURRENT_USER, fixedPath, "127.0.0.1"); err != nil {
		t.Fatalf("configureNRPTInKey fixed: %v", err)
	}
	if err := configureNRPTInKey(registry.CURRENT_USER, psStylePath, "127.0.0.1"); err != nil {
		t.Fatalf("configureNRPTInKey ps-style: %v", err)
	}
	if okK, _, err := registry.CreateKey(registry.CURRENT_USER, otherVPNPath, registry.QUERY_VALUE|registry.SET_VALUE); err == nil {
		_ = okK.SetStringValue("DisplayName", "Corporate Split DNS")
		_ = okK.SetStringValue("GenericDNSServers", "10.0.0.53")
		_ = okK.Close()
	}

	if !isAnyEwwoNRPTConfiguredInParent(registry.CURRENT_USER, parent) {
		t.Fatal("expected isAnyEwwoNRPTConfiguredInParent = true")
	}
	if err := restoreAllEwwoNRPTInParent(registry.CURRENT_USER, parent); err != nil {
		t.Fatalf("restoreAllEwwoNRPTInParent failed: %v", err)
	}
	if isAnyEwwoNRPTConfiguredInParent(registry.CURRENT_USER, parent) {
		t.Fatal("expected all EwwoNet NRPT rules to be removed")
	}
	if !isNRPTConfiguredInKey(registry.CURRENT_USER, otherVPNPath) {
		t.Fatal("non-EwwoNet NRPT rule must NEVER be deleted")
	}
}

func TestConflictsZeroForbiddenTokens(t *testing.T) {
	raw, err := os.ReadFile("conflicts_windows.go")
	if err != nil {
		t.Fatalf("read conflicts_windows.go: %v", err)
	}
	text := string(raw)
	forbidden := []string{
		"ms_" + "tcpip6",
		"Disable-" + "NetAdapterBinding",
		"AutoPatch" + "Antigravity",
		"CleanGemini" + "SessionCache",
		"task" + "kill",
		"Gemini." + "exe",
	}
	for _, tok := range forbidden {
		if strings.Contains(text, tok) {
			t.Fatalf("conflicts_windows.go contains forbidden token %q", tok)
		}
	}
}

func newIsolatedConflictEnv(t *testing.T) (conflictEnv, string) {
	t.Helper()
	base := testRegRootPath(t)
	env := conflictEnv{
		envRoot:          registry.CURRENT_USER,
		envSubKey:        base + `\Environment`,
		inetRoot:         registry.CURRENT_USER,
		inetSettingsKey:  base + `\Internet Settings`,
		inetConnKey:      base + `\Internet Settings\Connections`,
		nrptRoot:         registry.CURRENT_USER,
		nrptParentKey:    base + `\DnsPolicyConfig`,
		ewwoProxyPort:    9090,
		notifyOS:         false,
		trackGlobalState: false,
		listProcesses:    func() ([]processEntry, error) { return nil, nil },
		isTCPPortOpen:    func(int) bool { return false },
		isUDP53AGActive:  func() bool { return false },
		findNekoTunNames: func() []string { return nil },
		disableInterface: func(string) error { return nil },
		stopServices:     func([]string) error { return nil },
		terminatePID:     func(uint32) error { return nil },
		flushDNS:         func() error { return nil },
		broadcastEnv:     func() {},
		notifyWinINet:    func() {},
		removeNRPTPS:     func() error { return nil },
	}
	return env, base
}

func getUnusedLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestConflictDetectionAndDeadOnlyCleanup(t *testing.T) {
	env, _ := newIsolatedConflictEnv(t)
	closedPort := getUnusedLoopbackPort(t)

	// Populate dead AG_LS_PROXY, dead AG Unlocker NRPT rules (+ EwwoNet & Corp rules),
	// dead NekoBox WinINet proxy & backup, while Antigravity IDE processes are running.
	ek, _, err := registry.CreateKey(env.envRoot, env.envSubKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey env: %v", err)
	}
	_ = ek.SetStringValue("AG_LS_PROXY", fmt.Sprintf("http://127.0.0.1:%d", closedPort))
	_ = ek.SetStringValue("KEEP_USER_VAR", "preserved")
	_ = ek.Close()

	agNRPT1 := env.nrptParentKey + `\{11111111-1111-1111-1111-000000000001}`
	agNRPT2 := env.nrptParentKey + `\{11111111-1111-1111-1111-000000000002}`
	corpNRPT := env.nrptParentKey + `\{99999999-9999-9999-9999-000000000001}`
	ewwoNRPT := env.nrptParentKey + `\` + nrptEwwoNetRuleGUID

	if k, _, e := registry.CreateKey(env.nrptRoot, agNRPT1, registry.SET_VALUE); e == nil {
		_ = k.SetStringValue("Comment", "AG_UNLOCKER_NRPT_V2")
		_ = k.SetStringValue("DisplayName", "AG Unlocker Rule 1")
		_ = k.SetStringValue("GenericDNSServers", "127.0.0.53")
		_ = k.Close()
	}
	if k, _, e := registry.CreateKey(env.nrptRoot, agNRPT2, registry.SET_VALUE); e == nil {
		_ = k.SetStringValue("DisplayName", "AG Unlocker Legacy")
		_ = k.SetStringValue("GenericDNSServers", "127.0.0.53")
		_ = k.Close()
	}
	if k, _, e := registry.CreateKey(env.nrptRoot, corpNRPT, registry.SET_VALUE); e == nil {
		_ = k.SetStringValue("DisplayName", "Corporate Split DNS")
		_ = k.SetStringValue("GenericDNSServers", "10.0.0.53")
		_ = k.Close()
	}
	if err := configureNRPTInKey(env.nrptRoot, ewwoNRPT, "127.0.0.1"); err != nil {
		t.Fatalf("configureNRPTInKey: %v", err)
	}

	if sk, _, e := registry.CreateKey(env.inetRoot, env.inetSettingsKey, registry.SET_VALUE); e == nil {
		_ = sk.SetDWordValue("ProxyEnable", 1)
		_ = sk.SetStringValue("ProxyServer", "http=127.0.0.1:2080;https=127.0.0.1:2080")
		_ = sk.Close()
	}
	if ck, _, e := registry.CreateKey(env.inetRoot, env.inetConnKey, registry.SET_VALUE); e == nil {
		blob := BuildConnectionSettingsBlob(true, "127.0.0.1:2080", DefaultProxyBypass, 9)
		_ = ck.SetBinaryValue("DefaultConnectionSettings", blob)
		_ = ck.SetBinaryValue("SavedLegacySettings", blob)
		_ = ck.Close()
	}
	if bk, _, e := registry.CreateKey(env.inetRoot, env.inetSettingsKey+`\EwwoNetBackup`, registry.SET_VALUE); e == nil {
		_ = bk.SetDWordValue("HasBackup", 1)
		_ = bk.SetDWordValue("HasProxyServer", 1)
		_ = bk.SetStringValue("ProxyServer", "127.0.0.1:2081")
		_ = bk.Close()
	}

	env.listProcesses = func() ([]processEntry, error) {
		return []processEntry{
			{pid: 3001, exe: "Antigravity.exe"},
			{pid: 3002, exe: "language_server_windows_x64.exe"},
		}, nil
	}
	var broadcastCount, winINetNotifyCount, dnsFlushCount int
	env.notifyOS = true
	env.broadcastEnv = func() { broadcastCount++ }
	env.notifyWinINet = func() { winINetNotifyCount++ }
	env.flushDNS = func() error { dnsFlushCount++; return nil }

	detected := detectConflictStatusWithEnv(env)
	if len(detected.ActiveTools) != 0 {
		t.Fatalf("expected 0 ActiveTools, got %v", detected.ActiveTools)
	}
	if !detected.HasAGLSProxy || !detected.HasAGNRPT || !detected.HasNekoBoxLeftover || !detected.DeadTailsPresent {
		t.Fatalf("unexpected detection flags: %+v", detected)
	}
	if !detected.AntigravityRestartRequired {
		t.Fatal("expected AntigravityRestartRequired=true when AG_LS_PROXY is stale while Antigravity is running")
	}

	cleaned, err := cleanupExternalProxyConflictsWithEnv(env, false)
	if err != nil {
		t.Fatalf("cleanupExternalProxyConflictsWithEnv(false) failed: %v", err)
	}
	if cleaned.HasAGLSProxy || cleaned.HasAGNRPT || cleaned.HasNekoBoxLeftover || cleaned.DeadTailsPresent {
		t.Fatalf("expected all dead leftovers cleaned, got %+v", cleaned)
	}
	if !cleaned.AntigravityRestartRequired {
		t.Fatal("expected AntigravityRestartRequired=true after clearing AG_LS_PROXY while Antigravity running")
	}
	if broadcastCount != 1 || winINetNotifyCount != 1 || dnsFlushCount != 1 {
		t.Fatalf("unexpected OS notification counts: broadcast=%d wininet=%d dns=%d", broadcastCount, winINetNotifyCount, dnsFlushCount)
	}
	if cleaned.LastCleanupSummary == "" {
		t.Fatal("expected non-empty LastCleanupSummary")
	}

	// Verify KEEP_USER_VAR, EwwoNet NRPT, and Corporate NRPT remained untouched.
	checkEnv, _ := registry.OpenKey(env.envRoot, env.envSubKey, registry.QUERY_VALUE)
	defer checkEnv.Close()
	if _, _, gErr := checkEnv.GetStringValue("AG_LS_PROXY"); gErr == nil {
		t.Fatal("expected AG_LS_PROXY to be deleted")
	}
	if keep, _, gErr := checkEnv.GetStringValue("KEEP_USER_VAR"); gErr != nil || keep != "preserved" {
		t.Fatalf("KEEP_USER_VAR = (%q, %v), want preserved", keep, gErr)
	}
	if !isNRPTConfiguredInKey(env.nrptRoot, ewwoNRPT) {
		t.Fatal("EwwoNet NRPT rule must NOT be deleted by AG Unlocker cleanup")
	}
	if !isNRPTConfiguredInKey(env.nrptRoot, corpNRPT) {
		t.Fatal("Corporate NRPT rule must NOT be deleted by AG Unlocker cleanup")
	}

	// Case 2: Live TCP listener on AG_LS_PROXY port (using real OS GetExtendedTcpTable) protects AG_LS_PROXY in dead-only mode.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	livePort := ln.Addr().(*net.TCPAddr).Port

	ek2, _, _ := registry.CreateKey(env.envRoot, env.envSubKey, registry.SET_VALUE)
	_ = ek2.SetStringValue("AG_LS_PROXY", fmt.Sprintf("http://127.0.0.1:%d", livePort))
	_ = ek2.Close()

	env.isTCPPortOpen = isLocalTCPPortReachable
	liveRes, err := cleanupExternalProxyConflictsWithEnv(env, false)
	if err != nil {
		t.Fatalf("cleanup with live listener failed: %v", err)
	}
	if !liveRes.HasAGLSProxy {
		t.Fatal("dead-only mode must NOT delete AG_LS_PROXY when local TCP port is reachable")
	}
}

func TestConflictLiveProtectionAndForceTakeover(t *testing.T) {
	env, _ := newIsolatedConflictEnv(t)

	lnAG, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen AG: %v", err)
	}
	defer lnAG.Close()
	agPort := lnAG.Addr().(*net.TCPAddr).Port

	ek, _, _ := registry.CreateKey(env.envRoot, env.envSubKey, registry.SET_VALUE)
	_ = ek.SetStringValue("AG_LS_PROXY", fmt.Sprintf("http://127.0.0.1:%d", agPort))
	_ = ek.Close()
	if k, _, e := registry.CreateKey(env.nrptRoot, env.nrptParentKey+`\{22222222-2222-2222-2222-000000000001}`, registry.SET_VALUE); e == nil {
		_ = k.SetStringValue("Comment", "AG_UNLOCKER_NRPT_V2")
		_ = k.SetStringValue("DisplayName", "AG Unlocker Active")
		_ = k.Close()
	}
	if sk, _, e := registry.CreateKey(env.inetRoot, env.inetSettingsKey, registry.SET_VALUE); e == nil {
		_ = sk.SetDWordValue("ProxyEnable", 1)
		_ = sk.SetStringValue("ProxyServer", "127.0.0.1:2080")
		_ = sk.Close()
	}

	liveProcs := []processEntry{
		{pid: 101, exe: "ag_dns.exe"},
		{pid: 102, exe: "AG_2.35.0_ABCDEF.exe"},
		{pid: 103, exe: "nekobox_core.exe"},
		{pid: 104, exe: "nekobox.exe"},
		{pid: 105, exe: "sing-box.exe"},
		{pid: 106, exe: "language_server.exe"},
		{pid: 107, exe: "antigravity-tools.exe"},
	}
	terminated := make([]uint32, 0, 4)
	nekoTunUp := true
	port2080Open := true

	env.listProcesses = func() ([]processEntry, error) {
		return append([]processEntry(nil), liveProcs...), nil
	}
	env.isTCPPortOpen = func(port int) bool {
		if port == agPort {
			return len(liveProcs) > 5 // closed once ag_dns killed
		}
		if port == 2080 {
			return port2080Open
		}
		return false
	}
	env.isUDP53AGActive = func() bool {
		for _, p := range liveProcs {
			if p.exe == "ag_dns.exe" {
				return true
			}
		}
		return false
	}
	env.findNekoTunNames = func() []string {
		if nekoTunUp {
			return []string{"neko-tun"}
		}
		return nil
	}
	env.disableInterface = func(name string) error {
		if name == "neko-tun" {
			nekoTunUp = false
		}
		return nil
	}
	env.terminatePID = func(pid uint32) error {
		terminated = append(terminated, pid)
		filtered := liveProcs[:0]
		for _, p := range liveProcs {
			if p.pid != pid {
				filtered = append(filtered, p)
			}
		}
		liveProcs = filtered
		if pid == 103 {
			port2080Open = false
		}
		return nil
	}

	// Dead-only mode MUST leave all live tools and configs intact.
	deadRes, err := cleanupExternalProxyConflictsWithEnv(env, false)
	if err != nil {
		t.Fatalf("dead-only cleanup failed: %v", err)
	}
	if len(terminated) != 0 {
		t.Fatalf("dead-only mode must not terminate live processes, killed=%v", terminated)
	}
	if !deadRes.HasAGLSProxy || !deadRes.HasAGNRPT || !deadRes.HasNekoBoxLeftover {
		t.Fatalf("dead-only mode must preserve live tool state, got %+v", deadRes)
	}
	if deadRes.AntigravityRestartRequired {
		t.Fatal("AntigravityRestartRequired must be false when AG_LS_PROXY is live and untouched")
	}
	if len(deadRes.ActiveTools) != 5 {
		t.Fatalf("expected 5 ActiveTools (ag_dns, AG_2.35.0, nekobox_core, nekobox, sing-box), got %v", deadRes.ActiveTools)
	}

	// Force takeover mode MUST terminate supervisors (102, 104) before daemons (101, 103, 105),
	// leave language_server.exe/antigravity-tools.exe untouched, clear all configs, and disable neko-tun.
	forceRes, err := cleanupExternalProxyConflictsWithEnv(env, true)
	if err != nil {
		t.Fatalf("force cleanup failed: %v", err)
	}
	if len(terminated) != 5 {
		t.Fatalf("expected 5 terminated PIDs (102, 104, 101, 103, 105), got %v", terminated)
	}
	// Supervisors (102, 104) must precede daemons (101, 103, 105).
	if !((terminated[0] == 102 || terminated[0] == 104) && (terminated[1] == 102 || terminated[1] == 104)) {
		t.Fatalf("expected supervisor processes terminated before daemons, got order %v", terminated)
	}
	for _, pid := range terminated {
		if pid == 106 || pid == 107 {
			t.Fatalf("protected process PID %d was unexpectedly terminated: %v", pid, terminated)
		}
	}
	if forceRes.HasAGLSProxy || forceRes.HasAGNRPT || forceRes.HasNekoBoxLeftover || nekoTunUp {
		t.Fatalf("expected full conflict cleanup in force mode, got %+v nekoTunUp=%v", forceRes, nekoTunUp)
	}
	if !forceRes.AntigravityRestartRequired {
		t.Fatal("expected AntigravityRestartRequired=true after force clearing AG_LS_PROXY while language_server.exe running")
	}
}

func TestConflictNekoBoxBackupCleanupDoesNotClobberActiveEwwoNetProxy(t *testing.T) {
	env, _ := newIsolatedConflictEnv(t)

	// EwwoNet is currently active on 127.0.0.1:9090, while EwwoNetBackup holds a dead NekoBox 127.0.0.1:2080 entry.
	if sk, _, e := registry.CreateKey(env.inetRoot, env.inetSettingsKey, registry.SET_VALUE); e == nil {
		_ = sk.SetDWordValue("ProxyEnable", 1)
		_ = sk.SetStringValue("ProxyServer", "127.0.0.1:9090")
		_ = sk.Close()
	}
	if bk, _, e := registry.CreateKey(env.inetRoot, env.inetSettingsKey+`\EwwoNetBackup`, registry.SET_VALUE); e == nil {
		_ = bk.SetDWordValue("HasBackup", 1)
		_ = bk.SetDWordValue("HasProxyServer", 1)
		_ = bk.SetStringValue("ProxyServer", "127.0.0.1:2080")
		_ = bk.Close()
	}

	res, err := cleanupExternalProxyConflictsWithEnv(env, false)
	if err != nil {
		t.Fatalf("cleanup failed: %v", err)
	}
	if res.HasNekoBoxLeftover {
		t.Fatal("expected NekoBox backup leftover to be cleared")
	}
	enabled, srv := isSystemProxyEnabledInKey(env.inetRoot, env.inetSettingsKey)
	if !enabled || srv != "127.0.0.1:9090" {
		t.Fatalf("active EwwoNet proxy must NOT be clobbered when cleaning NekoBox backup: enabled=%v srv=%q", enabled, srv)
	}
}

func TestConflictHelperProcess(t *testing.T) {
	if os.Getenv("EWWONET_CONFLICT_HELPER") != "1" {
		return
	}
	time.Sleep(15 * time.Second)
	os.Exit(0)
}

func TestWin32ProcessSnapshotAndTerminateRealChildProcess(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestConflictHelperProcess$")
	cmd.Env = append(os.Environ(), "EWWONET_CONFLICT_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper child process: %v", err)
	}
	pid := uint32(cmd.Process.Pid)
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	procs, err := snapshotRunningProcesses()
	if err != nil {
		t.Fatalf("snapshotRunningProcesses failed: %v", err)
	}
	var found bool
	for _, p := range procs {
		if p.pid == pid {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected CreateToolhelp32Snapshot to include child PID %d", pid)
	}

	if err := terminatePIDCleanly(pid); err != nil {
		t.Fatalf("terminatePIDCleanly(%d) failed: %v", pid, err)
	}
	if waitErr := cmd.Wait(); waitErr == nil {
		t.Fatalf("expected terminated child PID %d to return non-zero exit status", pid)
	}
}

func TestDetectConflictStatusReadOnlyAndLastSummary(t *testing.T) {
	st := DetectConflictStatus()
	if st.ActiveTools == nil {
		t.Fatal("expected non-nil ActiveTools slice in DetectConflictStatus")
	}
	cached := LastConflictSummary()
	if cached.ActiveTools == nil {
		t.Fatal("expected non-nil ActiveTools slice in LastConflictSummary")
	}
}

func TestConflictHelpersEdgeCases(t *testing.T) {
	portCases := map[string]int{
		"http://127.0.0.1:53129":  53129,
		"https://127.0.0.1:42100": 42100,
		"127.0.0.1:53129":         53129,
		"localhost:53129":         53129,
		"[::1]:53129":             53129,
		"http://10.0.0.1:53129":   0,
		"not-a-proxy":             0,
		"":                        0,
	}
	for raw, want := range portCases {
		if got := parseLoopbackProxyPort(raw); got != want {
			t.Fatalf("parseLoopbackProxyPort(%q) = %d, want %d", raw, got, want)
		}
	}

	for _, nekoStr := range []string{
		"127.0.0.1:2080",
		"127.0.0.1:2081",
		"http=127.0.0.1:2080;https=127.0.0.1:2080",
		"socks=127.0.0.1:2080",
		"http://localhost:2081/pac",
	} {
		if !isNekoBoxProxyTarget(nekoStr) {
			t.Fatalf("expected isNekoBoxProxyTarget(%q) == true", nekoStr)
		}
	}
	for _, nonNeko := range []string{"", "127.0.0.1:9090", "127.0.0.1:20800", "corp-proxy.local:" + strconv.Itoa(3128)} {
		if isNekoBoxProxyTarget(nonNeko) {
			t.Fatalf("expected isNekoBoxProxyTarget(%q) == false", nonNeko)
		}
	}
}

func TestCleanupDeadConflictTailsWithEnvLifecycle(t *testing.T) {
	env, _ := newIsolatedConflictEnv(t)

	agNRPT := env.nrptParentKey + `\{33333333-3333-3333-3333-000000000001}`
	corpNRPT := env.nrptParentKey + `\{99999999-9999-9999-9999-000000000002}`
	ewwoNRPT := env.nrptParentKey + `\` + nrptEwwoNetRuleGUID

	if k, _, err := registry.CreateKey(env.nrptRoot, agNRPT, registry.SET_VALUE); err != nil {
		t.Fatalf("CreateKey agNRPT: %v", err)
	} else {
		_ = k.SetStringValue("Comment", agNRPTComment)
		_ = k.SetStringValue("DisplayName", "AG Unlocker Rule")
		_ = k.SetStringValue("GenericDNSServers", "127.0.0.53")
		_ = k.Close()
	}
	if k, _, err := registry.CreateKey(env.nrptRoot, corpNRPT, registry.SET_VALUE); err != nil {
		t.Fatalf("CreateKey corpNRPT: %v", err)
	} else {
		_ = k.SetStringValue("DisplayName", "Corporate Split DNS")
		_ = k.SetStringValue("GenericDNSServers", "10.0.0.53")
		_ = k.Close()
	}
	if err := configureNRPTInKey(env.nrptRoot, ewwoNRPT, "127.0.0.1"); err != nil {
		t.Fatalf("configureNRPTInKey: %v", err)
	}

	agDNSLive := true
	var psCalls, flushCalls, terminateCalls int

	env.notifyOS = true
	env.listProcesses = func() ([]processEntry, error) {
		procs := []processEntry{{pid: 4100, exe: "Antigravity.exe"}}
		if agDNSLive {
			procs = append(procs, processEntry{pid: 4101, exe: "ag_dns.exe"})
		}
		return procs, nil
	}
	env.isUDP53AGActive = func() bool {
		return agDNSLive
	}
	env.removeNRPTPS = func() error {
		psCalls++
		return nil
	}
	env.flushDNS = func() error {
		flushCalls++
		return nil
	}
	env.terminatePID = func(pid uint32) error {
		terminateCalls++
		return nil
	}

	// 1. While agDNSLive == true, cleanupDeadConflictTailsWithEnv MUST be a zero-mutation, zero-PS no-op.
	liveSt, err := cleanupDeadConflictTailsWithEnv(env)
	if err != nil {
		t.Fatalf("cleanupDeadConflictTailsWithEnv(live) failed: %v", err)
	}
	if liveSt.DeadTailsPresent || !liveSt.HasAGNRPT || liveSt.LastCleanupSummary != "" {
		t.Fatalf("expected clean live no-op status, got %+v", liveSt)
	}
	if psCalls != 0 || flushCalls != 0 || terminateCalls != 0 {
		t.Fatalf("expected zero PS/flush/terminate calls while ag_dns live, got ps=%d flush=%d term=%d", psCalls, flushCalls, terminateCalls)
	}
	if len(findAGNRPTSubkeys(env.nrptRoot, env.nrptParentKey)) != 1 {
		t.Fatal("expected AG Unlocker NRPT rule to remain untouched while ag_dns is live")
	}

	// 2. Flip agDNSLive to false (simulating user closing AG Unlocker mid-session): dead NRPT must be removed automatically.
	agDNSLive = false
	deadSt, err := cleanupDeadConflictTailsWithEnv(env)
	if err != nil {
		t.Fatalf("cleanupDeadConflictTailsWithEnv(dead) failed: %v", err)
	}
	if deadSt.HasAGNRPT || deadSt.DeadTailsPresent {
		t.Fatalf("expected dead AG Unlocker NRPT rule removed, got %+v", deadSt)
	}
	if !strings.Contains(deadSt.LastCleanupSummary, "removed 1 AG Unlocker NRPT rule(s)") {
		t.Fatalf("unexpected LastCleanupSummary: %q", deadSt.LastCleanupSummary)
	}
	if psCalls != 1 || flushCalls != 1 || terminateCalls != 0 {
		t.Fatalf("expected ps=1 flush=1 terminate=0, got ps=%d flush=%d term=%d", psCalls, flushCalls, terminateCalls)
	}
	if len(findAGNRPTSubkeys(env.nrptRoot, env.nrptParentKey)) != 0 {
		t.Fatal("expected AG Unlocker NRPT key deleted from registry")
	}
	if !isNRPTConfiguredInKey(env.nrptRoot, corpNRPT) || !isNRPTConfiguredInKey(env.nrptRoot, ewwoNRPT) {
		t.Fatal("unrelated corporate and EwwoNet NRPT rules must remain untouched")
	}

	// 3. Subsequent tick after cleanup must return clean status with zero PowerShell spawns.
	againSt, err := cleanupDeadConflictTailsWithEnv(env)
	if err != nil {
		t.Fatalf("cleanupDeadConflictTailsWithEnv(after) failed: %v", err)
	}
	if againSt.LastCleanupSummary != "" || psCalls != 1 || flushCalls != 1 {
		t.Fatalf("expected subsequent clean tick to be silent no-op, got status=%+v ps=%d flush=%d", againSt, psCalls, flushCalls)
	}

	// 4. When PowerShell removes the NRPT rule directly before deleteNRPTSubkeys runs, summary and DNS flush still fire.
	agNRPTPS := env.nrptParentKey + `\{33333333-3333-3333-3333-000000000002}`
	if k, _, err := registry.CreateKey(env.nrptRoot, agNRPTPS, registry.SET_VALUE); err != nil {
		t.Fatalf("CreateKey agNRPTPS: %v", err)
	} else {
		_ = k.SetStringValue("Comment", agNRPTComment)
		_ = k.SetStringValue("DisplayName", "AG Unlocker Rule PS")
		_ = k.Close()
	}
	env.removeNRPTPS = func() error {
		psCalls++
		return registry.DeleteKey(env.nrptRoot, agNRPTPS)
	}
	psSt, err := cleanupDeadConflictTailsWithEnv(env)
	if err != nil {
		t.Fatalf("cleanupDeadConflictTailsWithEnv(psDeleted) failed: %v", err)
	}
	if psSt.HasAGNRPT || psSt.DeadTailsPresent || !strings.Contains(psSt.LastCleanupSummary, "removed 1 AG Unlocker NRPT rule(s)") {
		t.Fatalf("expected summary to report PS-removed NRPT rule, got %+v", psSt)
	}
	if flushCalls != 2 || psCalls != 2 {
		t.Fatalf("expected flushCalls=2 psCalls=2, got flush=%d ps=%d", flushCalls, psCalls)
	}
}

func TestVariantAConflictTakeoverProtectsAntigravityToolsAndZennoBrowserAndStopsVPNs(t *testing.T) {
	env, _ := newIsolatedConflictEnv(t)

	procs := []processEntry{
		// Strictly protected processes (must NEVER appear in ActiveTools or be terminated)
		{pid: 201, exe: "ZennoBrowser.exe"},
		{pid: 202, exe: "ZennoLab.Browser.exe"},
		{pid: 203, exe: "zbe1.exe"},
		{pid: 204, exe: "antigravity-tools.exe"},
		{pid: 205, exe: "antigravity_tools.exe"},
		{pid: 210, exe: "ewwonet_core.exe"},
		{pid: 211, exe: "Antigravity.exe"},
		{pid: 212, exe: "language_server_windows_x64.exe"},
		// Interfering VPN & bypass daemons/cores (listed BEFORE supervisors to verify ordering!)
		{pid: 301, exe: "winws.exe"},
		{pid: 302, exe: "goodbyedpi.exe"},
		{pid: 303, exe: "byedpi.exe"},
		{pid: 304, exe: "ciadpi.exe"},
		{pid: 305, exe: "xray.exe"},
		{pid: 306, exe: "mihomo.exe"},
		{pid: 307, exe: "nekobox_core.exe"},
		{pid: 308, exe: "ag_dns.exe"},
		{pid: 309, exe: "singbox.exe"},
		{pid: 310, exe: "v2ray.exe"},
		{pid: 311, exe: "hiddifycli.exe"},
		{pid: 312, exe: "clash.exe"},
		{pid: 313, exe: "clash-meta.exe"},
		{pid: 314, exe: "openvpn.exe"},
		{pid: 315, exe: "tailscaled.exe"},
		{pid: 316, exe: "zerotier-one_x64.exe"},
		{pid: 317, exe: "protonvpnservice.exe"},
		// Conflicting GUI supervisors & VPN UIs (must be terminated BEFORE daemons!)
		{pid: 401, exe: "v2rayN.exe"},
		{pid: 402, exe: "Hiddify.exe"},
		{pid: 403, exe: "Clash-Verge.exe"},
		{pid: 404, exe: "nekoray.exe"},
		{pid: 405, exe: "nekobox.exe"},
		{pid: 406, exe: "antigravity_unlocker_gui.exe"},
		{pid: 407, exe: "WireGuard.exe"},
		{pid: 408, exe: "AmneziaVPN.exe"},
		{pid: 409, exe: "AmneziaWG.exe"},
		{pid: 410, exe: "openvpn-gui.exe"},
		{pid: 411, exe: "ProtonVPN.exe"},
	}

	var events []string
	var stoppedSvcNames []string
	terminatedPIDs := make(map[uint32]bool)

	env.listProcesses = func() ([]processEntry, error) {
		out := make([]processEntry, 0, len(procs))
		for _, p := range procs {
			if !terminatedPIDs[p.pid] {
				out = append(out, p)
			}
		}
		return out, nil
	}
	env.findActiveVPNServices = func() []string {
		return []string{"WireGuardManager", "WireGuardTunnel$wg0", "AmneziaVPN", "Tailscale", "ZeroTierOneService", "ewwonet_safe_ignored"}
	}
	env.stopServices = func(services []string) error {
		stoppedSvcNames = append([]string(nil), services...)
		events = append(events, "stopServices")
		return nil
	}
	env.terminatePID = func(pid uint32) error {
		terminatedPIDs[pid] = true
		events = append(events, fmt.Sprintf("kill:%d", pid))
		return nil
	}

	detected := detectConflictStatusWithEnv(env)
	for _, tool := range detected.ActiveTools {
		lower := strings.ToLower(tool)
		for _, prot := range []string{"zenno", "zbe1", "antigravity-tools", "antigravity_tools", "ewwonet", "antigravity.exe", "language_server"} {
			if strings.Contains(lower, prot) {
				t.Fatalf("protected process %q leaked into ActiveTools: %v", tool, detected.ActiveTools)
			}
		}
	}
	if len(detected.ActiveTools) != 28 {
		t.Fatalf("expected 28 conflicting ActiveTools, got %d: %v", len(detected.ActiveTools), detected.ActiveTools)
	}

	res, err := cleanupExternalProxyConflictsWithEnv(env, true)
	if err != nil {
		t.Fatalf("force takeover failed: %v", err)
	}
	// After takeover, terminated VPN processes are gone; even if VPN service list was cleared, ActiveTools should drop to 0 when services stop cleanly.
	env.findActiveVPNServices = nil
	resAfter := detectConflictStatusWithEnv(env)
	if len(resAfter.ActiveTools) != 0 {
		t.Fatalf("expected 0 ActiveTools after takeover, got %v (cleanup res=%v)", resAfter.ActiveTools, res.ActiveTools)
	}

	// Verify stopServices ran FIRST with DPI + filtered interfering VPN services before any kill event.
	if len(events) == 0 || events[0] != "stopServices" {
		t.Fatalf("expected stopServices before process kills, got events=%v", events)
	}
	wantSvcs := []string{"zapret", "goodbyedpi", "WinDivert", "WinDivert1.4", "AmneziaVPN", "Tailscale", "WireGuardManager", "WireGuardTunnel$wg0", "ZeroTierOneService"}
	if strings.Join(stoppedSvcNames, ",") != strings.Join(wantSvcs, ",") {
		t.Fatalf("stopServices args = %v, want %v", stoppedSvcNames, wantSvcs)
	}

	// Verify none of the protected PIDs (201..212) were terminated.
	for _, pid := range []uint32{201, 202, 203, 204, 205, 210, 211, 212} {
		if terminatedPIDs[pid] {
			t.Fatalf("protected PID %d was terminated!", pid)
		}
	}

	// Verify all 11 supervisors (401..411) were terminated strictly BEFORE all 17 daemons (301..317).
	if len(events) != 1+11+17 {
		t.Fatalf("expected 29 events (1 stopServices + 28 kills), got %d: %v", len(events), events)
	}
	for i := 1; i <= 11; i++ {
		if !strings.HasPrefix(events[i], "kill:4") {
			t.Fatalf("event[%d]=%s expected supervisor kill:4xx before daemons; all events=%v", i, events[i], events)
		}
	}
	for i := 12; i < len(events); i++ {
		if !strings.HasPrefix(events[i], "kill:3") {
			t.Fatalf("event[%d]=%s expected daemon kill:3xx after supervisors; all events=%v", i, events[i], events)
		}
	}
}

func TestVariantAExternalPortsEnvVarsAndInterfaces(t *testing.T) {
	for _, port := range []int{2080, 2081, 10808, 10809, 7890, 7897, 1080} {
		target := fmt.Sprintf("127.0.0.1:%d", port)
		if !isExternalLoopbackProxyTarget(target, 9090) {
			t.Fatalf("expected isExternalLoopbackProxyTarget(%q, 9090) == true", target)
		}
		if isExternalLoopbackProxyTarget(target, port) {
			t.Fatalf("expected isExternalLoopbackProxyTarget(%q, %d) == false when matching EwwoNet ProxyPort", target, port)
		}
	}
	if !isExternalTunInterfaceName("neko-tun") || !isExternalTunInterfaceName("singbox_tun") {
		t.Fatal("expected neko-tun and singbox_tun to match external TUN interfaces")
	}
	for _, safeIf := range []string{"ewwo-tun", "AmneziaWG", "WireGuard Tunnel", "Tailscale", "OpenVPN Wintun", "ProtonVPN"} {
		if isExternalTunInterfaceName(safeIf) {
			t.Fatalf("protected interface %q must not match external TUN cleanup", safeIf)
		}
	}

	// Verify dead WinINet proxy on 10809 (v2rayN) is cleaned, while external loopback HTTP_PROXY is
	// ONLY cleaned when forceStopLive=true (preserving corporate HTTP_PROXY and EwwoNet's active port).
	env, _ := newIsolatedConflictEnv(t)
	env.ewwoProxyPort = 9090

	ek, _, _ := registry.CreateKey(env.envRoot, env.envSubKey, registry.SET_VALUE)
	_ = ek.SetStringValue("HTTP_PROXY", "http://127.0.0.1:7890")
	_ = ek.SetStringValue("https_proxy", "http://127.0.0.1:10809")
	_ = ek.Close()
	if sk, _, e := registry.CreateKey(env.inetRoot, env.inetSettingsKey, registry.SET_VALUE); e == nil {
		_ = sk.SetDWordValue("ProxyEnable", 1)
		_ = sk.SetStringValue("ProxyServer", "http=127.0.0.1:10809;https=127.0.0.1:10809")
		_ = sk.Close()
	}

	singTunUp := true
	env.findNekoTunNames = func() []string {
		if singTunUp {
			return []string{"singbox_tun"}
		}
		return nil
	}
	env.disableInterface = func(name string) error {
		if name == "singbox_tun" {
			singTunUp = false
		}
		return nil
	}

	var broadcasts int
	env.notifyOS = true
	env.broadcastEnv = func() { broadcasts++ }

	// Dead-only mode clears dead WinINet (10809) and dead singbox_tun, leaving HTTP_PROXY/https_proxy untouched.
	deadRes, err := cleanupExternalProxyConflictsWithEnv(env, false)
	if err != nil {
		t.Fatalf("dead-only cleanup failed: %v", err)
	}
	if deadRes.HasNekoBoxLeftover || singTunUp {
		t.Fatalf("expected dead 10809 WinINet & dead singbox_tun cleared, got %+v singTunUp=%v", deadRes, singTunUp)
	}
	checkEnv, _ := registry.OpenKey(env.envRoot, env.envSubKey, registry.QUERY_VALUE)
	if v, _, gErr := checkEnv.GetStringValue("HTTP_PROXY"); gErr != nil || v != "http://127.0.0.1:7890" {
		_ = checkEnv.Close()
		t.Fatalf("dead-only mode must preserve HTTP_PROXY, got (%q, %v)", v, gErr)
	}
	_ = checkEnv.Close()

	// Force mode clears external loopback HTTP_PROXY / https_proxy and broadcasts WM_SETTINGCHANGE.
	if _, err := cleanupExternalProxyConflictsWithEnv(env, true); err != nil {
		t.Fatalf("force cleanup failed: %v", err)
	}
	checkEnv2, _ := registry.OpenKey(env.envRoot, env.envSubKey, registry.QUERY_VALUE)
	defer checkEnv2.Close()
	if v, _, gErr := checkEnv2.GetStringValue("HTTP_PROXY"); gErr == nil {
		t.Fatalf("expected external loopback HTTP_PROXY deleted in force mode, still got %q", v)
	}
	if v, _, gErr := checkEnv2.GetStringValue("https_proxy"); gErr == nil {
		t.Fatalf("expected external loopback https_proxy deleted in force mode, still got %q", v)
	}
	if broadcasts != 1 {
		t.Fatalf("expected 1 WM_SETTINGCHANGE broadcast after force env cleanup, got %d", broadcasts)
	}
}

func TestCleanupOwnedAGLSProxyIfNoExternal(t *testing.T) {
	env, _ := newIsolatedConflictEnv(t)
	var broadcasts int
	env.notifyOS = true
	env.broadcastEnv = func() { broadcasts++ }

	setAGLS := func(val string) {
		k, _, err := registry.CreateKey(env.envRoot, env.envSubKey, registry.SET_VALUE)
		if err != nil {
			t.Fatalf("CreateKey env: %v", err)
		}
		_ = k.SetStringValue("AG_LS_PROXY", val)
		_ = k.Close()
	}

	// 1. External ag_dns.exe running -> must NOT delete AG_LS_PROXY=127.0.0.1:53129.
	setAGLS("http://127.0.0.1:53129")
	env.listProcesses = func() ([]processEntry, error) {
		return []processEntry{{pid: 901, exe: "ag_dns.exe"}}, nil
	}
	deleted, err := cleanupOwnedAGLSProxyWithEnv(env)
	if err != nil || deleted {
		t.Fatalf("expected (false, nil) when ag_dns.exe running, got (%v, %v)", deleted, err)
	}

	// 2. No external AG process, but AG_LS_PROXY points to non-53129 port -> must NOT delete.
	setAGLS("http://127.0.0.1:42100")
	env.listProcesses = func() ([]processEntry, error) {
		return []processEntry{{pid: 902, exe: "Antigravity.exe"}}, nil
	}
	deleted, err = cleanupOwnedAGLSProxyWithEnv(env)
	if err != nil || deleted {
		t.Fatalf("expected (false, nil) for non-53129 port, got (%v, %v)", deleted, err)
	}

	// 3. No external AG process AND AG_LS_PROXY points to 127.0.0.1:53129 -> MUST delete & broadcast.
	setAGLS("http://127.0.0.1:53129")
	deleted, err = cleanupOwnedAGLSProxyWithEnv(env)
	if err != nil || !deleted {
		t.Fatalf("expected (true, nil) when no external AG running and port=53129, got (%v, %v)", deleted, err)
	}
	if broadcasts != 1 {
		t.Fatalf("expected 1 WM_SETTINGCHANGE broadcast, got %d", broadcasts)
	}
	if exists, _, _ := readAGLSProxy(env.envRoot, env.envSubKey); exists {
		t.Fatal("expected AG_LS_PROXY to be deleted")
	}
}

func TestRemoveBrowserQUICPoliciesAndAGNRPT(t *testing.T) {
	base := testRegRootPath(t)
	chromeKey := base + `\Policies\Google\Chrome`
	edgeKey := base + `\Policies\Microsoft\Edge`
	yandexKey := base + `\Policies\YandexBrowser`

	for _, sub := range []string{chromeKey, edgeKey, yandexKey} {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, sub, registry.SET_VALUE)
		if err != nil {
			t.Fatalf("CreateKey %s: %v", sub, err)
		}
		_ = k.SetDWordValue("QuicAllowed", 0)
		_ = k.SetStringValue("KeepOtherPolicy", "yes")
		_ = k.Close()
	}

	targets := []browserPolicyTarget{
		{root: registry.CURRENT_USER, subKey: chromeKey},
		{root: registry.CURRENT_USER, subKey: edgeKey},
		{root: registry.CURRENT_USER, subKey: yandexKey},
		{root: registry.CURRENT_USER, subKey: base + `\Policies\NonExistentBrowser`},
	}
	if err := removeBrowserQUICPoliciesFromTargets(targets); err != nil {
		t.Fatalf("removeBrowserQUICPoliciesFromTargets failed: %v", err)
	}
	// Second invocation when absent must be a clean no-op.
	if err := removeBrowserQUICPoliciesFromTargets(targets); err != nil {
		t.Fatalf("repeat removeBrowserQUICPoliciesFromTargets failed: %v", err)
	}

	for _, sub := range []string{chromeKey, edgeKey, yandexKey} {
		k, err := registry.OpenKey(registry.CURRENT_USER, sub, registry.QUERY_VALUE)
		if err != nil {
			t.Fatalf("OpenKey %s: %v", sub, err)
		}
		if _, _, gErr := k.GetValue("QuicAllowed", nil); gErr == nil {
			_ = k.Close()
			t.Fatalf("expected QuicAllowed deleted in %s", sub)
		}
		if keep, _, gErr := k.GetStringValue("KeepOtherPolicy"); gErr != nil || keep != "yes" {
			_ = k.Close()
			t.Fatalf("expected KeepOtherPolicy preserved in %s, got (%q, %v)", sub, keep, gErr)
		}
		_ = k.Close()
	}

	// Verify cleanupEwwoAGNRPTInParent removes EWWONET_AG_NRPT rules while preserving Corp & AG_UNLOCKER rules.
	nrptParent := base + `\DnsPolicyConfig`
	ewwoAG := nrptParent + `\{44444444-4444-4444-4444-000000000001}`
	corp := nrptParent + `\{44444444-4444-4444-4444-000000000002}`
	extAG := nrptParent + `\{44444444-4444-4444-4444-000000000003}`

	for _, item := range []struct {
		path, comment, disp string
	}{
		{ewwoAG, "EWWONET_AG_NRPT", "EwwoNet AG chatgpt.com"},
		{corp, "", "Corporate Split DNS"},
		{extAG, "AG_UNLOCKER_NRPT_V2", "AG Unlocker"},
	} {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, item.path, registry.SET_VALUE)
		if err != nil {
			t.Fatalf("CreateKey NRPT %s: %v", item.path, err)
		}
		if item.comment != "" {
			_ = k.SetStringValue("Comment", item.comment)
		}
		_ = k.SetStringValue("DisplayName", item.disp)
		_ = k.SetStringValue("GenericDNSServers", "127.0.0.53")
		_ = k.Close()
	}

	if err := cleanupEwwoAGNRPTInParent(registry.CURRENT_USER, nrptParent); err != nil {
		t.Fatalf("cleanupEwwoAGNRPTInParent failed: %v", err)
	}
	if isNRPTConfiguredInKey(registry.CURRENT_USER, ewwoAG) {
		t.Fatal("expected EWWONET_AG_NRPT rule to be deleted")
	}
	if !isNRPTConfiguredInKey(registry.CURRENT_USER, corp) || !isNRPTConfiguredInKey(registry.CURRENT_USER, extAG) {
		t.Fatal("corporate and AG_UNLOCKER_NRPT_V2 rules must remain untouched by cleanupEwwoAGNRPTInParent")
	}
}

func TestConflictScheduledTaskStopBeforeTerminateAndProtection(t *testing.T) {
	// 1. CSV parsing finds active/running AG Unlocker tasks, skips already-disabled stopped tasks,
	//    and strictly protects EwwoNet, ZennoBrowser, and third-party VPN tasks.
	sampleCSV := strings.Join([]string{
		`"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In","Comment","Scheduled Task State","Idle Time","Power Management","Run As User","Delete Task If Not Rescheduled","Stop Task If Runs X Hours and X Mins","Schedule","Schedule Type","Start Time","Start Date","End Date","Days","Months","Repeat: Every","Repeat: Until: Time","Repeat: Until: Duration","Repeat: Stop If Still Running"`,
		`"PC-1","\AG Unlocker DNS","N/A","Running","Interactive/Background","30.11.2026 16:32:19","267009","N/A","C:\ProgramData\AGUnlocker\ag_dns.exe --dns-forwarder","N/A","AI Unlocker","Enabled","Disabled","","USER","Disabled","Disabled","N/A","At logon time","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
		`"PC-1","\CustomHelper","N/A","Ready","Interactive","N/A","0","N/A","""C:\Tools\ag_dns.exe""","N/A","N/A","Enabled","Disabled","","USER","Disabled","Disabled","N/A","On demand","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
		`"PC-1","\AG Unlocker Old","N/A","Ready","Interactive","N/A","0","N/A","C:\Old\ag_dns.exe","N/A","N/A","Disabled","Disabled","","USER","Disabled","Disabled","N/A","On demand","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
		`"PC-1","\EwwoNet","N/A","Ready","Interactive","N/A","0","N/A","""C:\Program Files\EwwoNet\EwwoNet.exe"" /autostart","N/A","N/A","Enabled","Disabled","","USER","Disabled","Disabled","N/A","At logon time","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
		`"PC-1","\ZennoBrowserAgent","N/A","Running","Interactive","N/A","0","N/A","C:\Program Files\ZennoLab\ZennoBrowser.exe ag_dns.exe","N/A","N/A","Enabled","Disabled","","USER","Disabled","Disabled","N/A","At logon time","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
		`"PC-1","\WireGuard Tunnel","N/A","Running","Interactive","N/A","0","N/A","C:\Program Files\WireGuard\wireguard.exe","N/A","N/A","Enabled","Disabled","","SYSTEM","Disabled","Disabled","N/A","At boot","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
		`"PC-1","\AmneziaWG Service","N/A","Running","Interactive","N/A","0","N/A","C:\Program Files\AmneziaWG\amneziawg.exe","N/A","N/A","Enabled","Disabled","","SYSTEM","Disabled","Disabled","N/A","At boot","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
		`"PC-1","\OpenVPN Connect","N/A","Ready","Interactive","N/A","0","N/A","C:\Program Files\OpenVPN\openvpn.exe","N/A","N/A","Enabled","Disabled","","SYSTEM","Disabled","Disabled","N/A","At boot","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
		`"PC-1","\Tailscale Service","N/A","Ready","Interactive","N/A","0","N/A","C:\Program Files\Tailscale\tailscaled.exe","N/A","N/A","Enabled","Disabled","","SYSTEM","Disabled","Disabled","N/A","At boot","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
		`"PC-1","\ZeroTier One","N/A","Ready","Interactive","N/A","0","N/A","C:\Program Files\ZeroTier\zerotier-one.exe","N/A","N/A","Enabled","Disabled","","SYSTEM","Disabled","Disabled","N/A","At boot","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
		`"PC-1","\ProtonVPN Tray","N/A","Ready","Interactive","N/A","0","N/A","C:\Program Files\Proton\ProtonVPN.exe","N/A","N/A","Enabled","Disabled","","USER","Disabled","Disabled","N/A","At logon","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A","N/A"`,
	}, "\r\n")

	parsed := parseConflictingAGScheduledTasksCSV(sampleCSV)
	wantParsed := []string{`\AG Unlocker DNS`, `\CustomHelper`}
	if strings.Join(parsed, ",") != strings.Join(wantParsed, ",") {
		t.Fatalf("parseConflictingAGScheduledTasksCSV = %v, want %v", parsed, wantParsed)
	}

	safeFiltered := filterSafeAGTaskTargets([]string{
		`\AG Unlocker DNS`,
		`\EwwoNet`,
		`\ZennoBrowser`,
		`\WireGuard`,
		`\AmneziaWG`,
		`\OpenVPN`,
		`\Tailscale`,
		`\ZeroTier`,
		`\ProtonVPN`,
	})
	if len(safeFiltered) != 1 || safeFiltered[0] != `\AG Unlocker DNS` {
		t.Fatalf("filterSafeAGTaskTargets leaked or dropped tasks: %v", safeFiltered)
	}

	// 2. Verify stopScheduledTasks runs BEFORE terminatePID in force takeover mode and is recorded in summary.
	env, _ := newIsolatedConflictEnv(t)
	procs := []processEntry{
		{pid: 501, exe: "ag_dns.exe"},
		{pid: 502, exe: "ZennoBrowser.exe"},
		{pid: 503, exe: "antigravity-tools.exe"},
		{pid: 504, exe: "winws.exe"},
	}
	var events []string
	var stoppedTasks []string
	agAlive := true

	env.listProcesses = func() ([]processEntry, error) {
		var out []processEntry
		for _, p := range procs {
			if (p.pid == 501 || p.pid == 504) && !agAlive {
				continue
			}
			out = append(out, p)
		}
		return out, nil
	}
	env.isUDP53AGActive = func() bool { return agAlive }
	env.stopServices = func(svcs []string) error {
		events = append(events, "stopServices")
		return nil
	}
	env.findScheduledTasks = func() []string {
		return []string{`\AG Unlocker DNS`, `\EwwoNet`, `\ZennoBrowser`, `\WireGuard`}
	}
	env.stopScheduledTasks = func(tasks []string) error {
		stoppedTasks = append([]string(nil), tasks...)
		events = append(events, "stopScheduledTasks")
		return nil
	}
	env.terminatePID = func(pid uint32) error {
		if pid == 501 || pid == 504 {
			agAlive = false
		}
		events = append(events, fmt.Sprintf("kill:%d", pid))
		return nil
	}

	// detectConflictStatusWithEnv must NOT stop scheduled tasks (read-only).
	_ = detectConflictStatusWithEnv(env)
	if len(events) != 0 {
		t.Fatalf("detectConflictStatusWithEnv mutated state: %v", events)
	}

	res, err := cleanupExternalProxyConflictsWithEnv(env, true)
	if err != nil {
		t.Fatalf("force cleanup failed: %v", err)
	}
	if len(stoppedTasks) != 1 || stoppedTasks[0] != `\AG Unlocker DNS` {
		t.Fatalf("stoppedTasks = %v, want [\\AG Unlocker DNS]", stoppedTasks)
	}
	if !strings.Contains(res.LastCleanupSummary, `stopped scheduled task(s) [\AG Unlocker DNS]`) {
		t.Fatalf("expected stopped scheduled task in summary, got %q", res.LastCleanupSummary)
	}
	// Exact order: stopServices -> stopScheduledTasks -> kill:504 / kill:501 (never 502 or 503).
	if len(events) != 4 || events[0] != "stopServices" || events[1] != "stopScheduledTasks" {
		t.Fatalf("expected stopServices & stopScheduledTasks BEFORE terminatePID kills, got events=%v", events)
	}
	for _, ev := range events {
		if ev == "kill:502" || ev == "kill:503" {
			t.Fatalf("protected process killed unexpectedly: %v", events)
		}
	}

	// 3. Fallback when findScheduledTasks is nil and ag_dns is running still passes AG Unlocker DNS.
	envFallback, _ := newIsolatedConflictEnv(t)
	var fallbackTasks []string
	var fallbackEvents []string
	envFallback.listProcesses = func() ([]processEntry, error) {
		return []processEntry{{pid: 601, exe: "ag_dns.exe"}}, nil
	}
	envFallback.stopScheduledTasks = func(tasks []string) error {
		fallbackTasks = append([]string(nil), tasks...)
		fallbackEvents = append(fallbackEvents, "stopScheduledTasks")
		return nil
	}
	envFallback.terminatePID = func(pid uint32) error {
		fallbackEvents = append(fallbackEvents, fmt.Sprintf("kill:%d", pid))
		return nil
	}
	if _, err := cleanupExternalProxyConflictsWithEnv(envFallback, true); err != nil {
		t.Fatalf("fallback force cleanup failed: %v", err)
	}
	if len(fallbackTasks) != 1 || fallbackTasks[0] != "AG Unlocker DNS" {
		t.Fatalf("fallbackTasks = %v, want [AG Unlocker DNS]", fallbackTasks)
	}
	if len(fallbackEvents) != 2 || fallbackEvents[0] != "stopScheduledTasks" || fallbackEvents[1] != "kill:601" {
		t.Fatalf("expected stopScheduledTasks before kill:601, got %v", fallbackEvents)
	}
}

func TestAutonomousDNS_NoWildcardNRPTBackupAndRestore(t *testing.T) {
	basePath := testRegRootPath(t)
	env := autonomousDNSEnv{
		stateRoot:      registry.CURRENT_USER,
		stateSubKey:    basePath + `\State`,
		backupRoot:     registry.CURRENT_USER,
		backupSubKey:   basePath + `\DNSBackup`,
		nrptRoot:       registry.CURRENT_USER,
		nrptParentKey:  basePath + `\DnsPolicyConfig`,
		dohRoot:        registry.CURRENT_USER,
		dohIfParamsKey: basePath + `\IfParams`,
	}

	// Pre-seed: legacy wildcard '.' EWWONET_NRPT rule (breaks \\DVA\tdata with 0x7B),
	// plus an EwwoNet AG NRPT rule and an unrelated corporate rule that must NOT be removed.
	legacyPath := env.nrptParentKey + `\` + nrptEwwoNetRuleGUID
	if k, _, err := registry.CreateKey(env.nrptRoot, legacyPath, registry.SET_VALUE); err != nil {
		t.Fatalf("create legacy NRPT key: %v", err)
	} else {
		_ = k.SetStringValue("Comment", nrptCommentMarker)
		_ = k.SetStringValue("DisplayName", nrptDisplayName)
		_ = k.SetStringsValue("Name", []string{"."})
		_ = k.SetStringValue("GenericDNSServers", "127.0.0.1")
		_ = k.SetDWordValue("ConfigOptions", nrptConfigGenericDNS)
		_ = k.SetDWordValue("Version", nrptPolicyVersion)
		_ = k.Close()
	}

	agGUID := `{E7700002-4E57-4F4E-9090-000000000002}`
	if k, _, err := registry.CreateKey(env.nrptRoot, env.nrptParentKey+`\`+agGUID, registry.SET_VALUE); err != nil {
		t.Fatalf("create AG NRPT key: %v", err)
	} else {
		_ = k.SetStringValue("Comment", ewwoAGNRPTComment)
		_ = k.SetStringValue("DisplayName", "EwwoNet AG NRPT")
		_ = k.SetStringsValue("Name", []string{"googleapis.com"})
		_ = k.SetStringValue("GenericDNSServers", "127.0.0.53")
		_ = k.SetDWordValue("Version", nrptPolicyVersion)
		_ = k.Close()
	}

	corpGUID := `{CCCCCCCC-0000-0000-0000-000000000001}`
	if k, _, err := registry.CreateKey(env.nrptRoot, env.nrptParentKey+`\`+corpGUID, registry.SET_VALUE); err != nil {
		t.Fatalf("create corp NRPT key: %v", err)
	} else {
		_ = k.SetStringValue("Comment", "CORP_VPN")
		_ = k.SetStringValue("DisplayName", "Corporate Intranet")
		_ = k.SetStringsValue("Name", []string{"corp.internal"})
		_ = k.SetStringValue("GenericDNSServers", "10.0.0.2")
		_ = k.SetDWordValue("Version", 2)
		_ = k.Close()
	}

	// Pre-seed a DoH registry value on the Ethernet GUID to ensure OriginalDoH is preserved.
	if dk, _, err := registry.CreateKey(env.dohRoot, env.dohIfParamsKey+`\{ETH-GUID-1}\DohInterfaceSettings\Doh\8.8.8.8`, registry.SET_VALUE); err != nil {
		t.Fatalf("create DoH key: %v", err)
	} else {
		_ = dk.SetQWordValue("DohFlags", 0x11)
		_ = dk.Close()
	}

	adapters := []physicalAdapterDNSState{
		{
			IfIndex:       8,
			InterfaceGUID: "{ETH-GUID-1}",
			AdapterName:   "Ethernet",
			Description:   "Realtek Gaming GbE",
			NameServerV4:  []string{"192.168.2.1"},
		},
		{
			IfIndex:       99,
			InterfaceGUID: "{TUN-GUID-99}",
			AdapterName:   "ewwo-tun",
			Description:   "Wintun Userspace Tunnel",
			NameServerV4:  []string{"198.18.0.1"},
		},
	}

	var appliedTargets []string
	var restoredBackups []adapterDNSBackupEntry
	var flushes int

	env.listAdapters = func() ([]physicalAdapterDNSState, error) {
		out := make([]physicalAdapterDNSState, len(adapters))
		copy(out, adapters)
		return out, nil
	}
	env.applyNetshDNS = func(proto, target string, servers []string) error {
		appliedTargets = append(appliedTargets, fmt.Sprintf("%s:%s=%s", proto, target, strings.Join(servers, ",")))
		if target == "8" && len(servers) == 1 {
			adapters[0].NameServerV4 = []string{servers[0]}
			adapters[0].ActiveDNS = []string{servers[0]}
		}
		return nil
	}
	env.restoreAdapter = func(b adapterDNSBackupEntry) error {
		restoredBackups = append(restoredBackups, b)
		if b.IfIndex == 8 {
			adapters[0].NameServerV4 = append([]string(nil), b.OriginalServers...)
			adapters[0].ActiveDNS = append([]string(nil), b.OriginalServers...)
		}
		return nil
	}
	env.stripAdapterToken = func(a physicalAdapterDNSState, keepV4, _ []string, fixV4, _ bool) error {
		if a.IfIndex == 8 && fixV4 {
			adapters[0].NameServerV4 = keepV4
			adapters[0].ActiveDNS = keepV4
		}
		return nil
	}
	env.removeNRPTPS = func() error { return nil }
	env.flushDNS = func() error {
		flushes++
		return nil
	}

	if err := configureAutonomousDNSWithEnv("127.0.0.1:53", env); err != nil {
		t.Fatalf("configureAutonomousDNSWithEnv: %v", err)
	}

	// Legacy '.' rule MUST be gone, while AG & corporate NRPT keys remain untouched, and no '.' rule exists anywhere.
	if _, err := registry.OpenKey(env.nrptRoot, legacyPath, registry.QUERY_VALUE); err == nil {
		t.Fatal("expected legacy EWWONET_NRPT '.' rule to be removed")
	}
	if _, err := registry.OpenKey(env.nrptRoot, env.nrptParentKey+`\`+agGUID, registry.QUERY_VALUE); err != nil {
		t.Fatalf("expected AG NRPT rule preserved: %v", err)
	}
	if _, err := registry.OpenKey(env.nrptRoot, env.nrptParentKey+`\`+corpGUID, registry.QUERY_VALUE); err != nil {
		t.Fatalf("expected corporate NRPT rule preserved: %v", err)
	}
	if isAnyEwwoNRPTConfiguredInParent(env.nrptRoot, env.nrptParentKey) {
		t.Fatal("expected no generic EwwoNet '.' NRPT rule to remain configured")
	}

	// Only physical adapter 8 should be pointed to 127.0.0.1, never ewwo-tun 99.
	if len(appliedTargets) != 1 || appliedTargets[0] != "ipv4:8=127.0.0.1" {
		t.Fatalf("appliedTargets = %v, want [ipv4:8=127.0.0.1]", appliedTargets)
	}
	if !isAutonomousDNSConfiguredWithEnv(env) {
		t.Fatal("expected isAutonomousDNSConfiguredWithEnv=true after configuration")
	}

	// Re-applying while backup & 127.0.0.1 already set must be a no-op for netsh (no duplicate backup overwrite).
	if err := configureAutonomousDNSWithEnv("127.0.0.1:53", env); err != nil {
		t.Fatalf("re-apply configureAutonomousDNSWithEnv: %v", err)
	}
	if len(appliedTargets) != 1 {
		t.Fatalf("expected idempotent re-apply without extra netsh call, got %v", appliedTargets)
	}

	// Restore must recover 192.168.2.1 + OriginalDoH and clear DnsDirty.
	if err := restoreAutonomousDNSWithEnv(env); err != nil {
		t.Fatalf("restoreAutonomousDNSWithEnv: %v", err)
	}
	if len(restoredBackups) != 1 || len(restoredBackups[0].OriginalServers) != 1 || restoredBackups[0].OriginalServers[0] != "192.168.2.1" {
		t.Fatalf("unexpected restored backups: %+v", restoredBackups)
	}
	if doh, ok := restoredBackups[0].OriginalDoH["8.8.8.8"]; !ok || !doh.Existed || doh.Value != 0x11 {
		t.Fatalf("expected OriginalDoH for 8.8.8.8 preserved, got %+v", restoredBackups[0].OriginalDoH)
	}
	if isAutonomousDNSConfiguredWithEnv(env) {
		t.Fatal("expected isAutonomousDNSConfiguredWithEnv=false after restore")
	}
	if flushes < 2 {
		t.Fatalf("expected DNS cache flush on configure & restore, got %d", flushes)
	}
}

func TestConflictTakeoverSeamlessWhenCompatListenerActive_AndDNSAIProcess(t *testing.T) {
	conflictStateMu.Lock()
	prevStatus := cloneConflictStatus(lastConflictStatus)
	prevWatch := make(map[uint32]string, len(agClearedWatchPIDs))
	for k, v := range agClearedWatchPIDs {
		prevWatch[k] = v
	}
	prevWatchPort := agClearedWatchPort
	prevChecker := compatActiveChecker
	lastConflictStatus = ConflictStatus{ActiveTools: []string{}}
	agClearedWatchPIDs = make(map[uint32]string)
	agClearedWatchPort = 0
	compatActiveChecker = nil
	conflictStateMu.Unlock()

	t.Cleanup(func() {
		conflictStateMu.Lock()
		lastConflictStatus = prevStatus
		agClearedWatchPIDs = prevWatch
		agClearedWatchPort = prevWatchPort
		compatActiveChecker = prevChecker
		conflictStateMu.Unlock()
	})

	if !isAGUnlockerProcess("DNS-AI.exe") {
		t.Fatal("expected DNS-AI.exe to be recognized as conflicting AG unlocker process")
	}
	if !isSupervisorConflictProcess("dns-ai.exe") {
		t.Fatal("expected dns-ai.exe to be classified as supervisor process")
	}
	if !isConflictingAGScheduledTask(`\DNS-AI`, `"D:\Downloads\DNS-AI.exe" --tray`) {
		t.Fatal("expected DNS-AI scheduled task to match conflict task filter")
	}
	if isConflictingAGScheduledTask(`\EwwoNet`, `"C:\Program Files\EwwoNet\EwwoNet.exe"`) {
		t.Fatal("EwwoNet scheduled task must remain protected")
	}

	// Sub-case A: compat listener already active on 53129 when DNS-AI / ag_unlocker / ag_dns cleared.
	env, _ := newIsolatedConflictEnv(t)
	compatUp := true
	env.isCompatActive = func() bool { return compatUp }

	ek, _, err := registry.CreateKey(env.envRoot, env.envSubKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey env: %v", err)
	}
	_ = ek.SetStringValue("AG_LS_PROXY", fmt.Sprintf("http://127.0.0.1:%d", agCompatPort))
	_ = ek.Close()

	liveProcs := []processEntry{
		{pid: 2003, exe: "ag_dns.exe"},
		{pid: 2001, exe: "DNS-AI.exe"},
		{pid: 2002, exe: "ag_unlocker.exe"},
		{pid: 3001, exe: "Antigravity.exe"},
		{pid: 3002, exe: "language_server_windows_x64.exe"},
	}
	var killed []uint32
	env.listProcesses = func() ([]processEntry, error) {
		return append([]processEntry(nil), liveProcs...), nil
	}
	env.isTCPPortOpen = func(port int) bool {
		if port != agCompatPort {
			return false
		}
		for _, p := range liveProcs {
			if p.pid == 2003 {
				return true
			}
		}
		return false
	}
	env.terminatePID = func(pid uint32) error {
		killed = append(killed, pid)
		filtered := liveProcs[:0]
		for _, p := range liveProcs {
			if p.pid != pid {
				filtered = append(filtered, p)
			}
		}
		liveProcs = filtered
		return nil
	}

	detBefore := detectConflictStatusWithEnv(env)
	if len(detBefore.ActiveTools) != 3 {
		t.Fatalf("expected 3 active conflict tools (DNS-AI, ag_unlocker, ag_dns), got %v", detBefore.ActiveTools)
	}

	resA, err := cleanupExternalProxyConflictsWithEnv(env, true)
	if err != nil {
		t.Fatalf("cleanupExternalProxyConflictsWithEnv failed: %v", err)
	}
	if len(killed) != 3 {
		t.Fatalf("expected 3 terminated PIDs, got %v", killed)
	}
	if killed[2] != 2003 {
		t.Fatalf("expected daemon ag_dns (2003) terminated after supervisors [2001,2002], got %v", killed)
	}
	if resA.AntigravityRestartRequired {
		t.Fatal("expected AntigravityRestartRequired=false when compat listener is active on cleared port 53129")
	}

	// Sub-case B: cleanup runs BEFORE compat listener starts, then compat comes up before DetectConflictStatus().
	envB, _ := newIsolatedConflictEnv(t)
	envB.trackGlobalState = true
	compatB := false
	envB.isCompatActive = func() bool { return compatB }
	ekB, _, err := registry.CreateKey(envB.envRoot, envB.envSubKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey envB: %v", err)
	}
	_ = ekB.SetStringValue("AG_LS_PROXY", fmt.Sprintf("http://127.0.0.1:%d", agCompatPort))
	_ = ekB.Close()
	ideProcs := []processEntry{
		{pid: 4001, exe: "Antigravity.exe"},
		{pid: 4002, exe: "language_server_windows_x64.exe"},
	}
	envB.listProcesses = func() ([]processEntry, error) {
		return append([]processEntry(nil), ideProcs...), nil
	}

	resB1, err := cleanupExternalProxyConflictsWithEnv(envB, true)
	if err != nil {
		t.Fatalf("cleanup envB failed: %v", err)
	}
	if !resB1.AntigravityRestartRequired {
		t.Fatal("expected AntigravityRestartRequired=true while compat listener is still down")
	}

	compatB = true
	detB2 := detectConflictStatusWithEnv(envB)
	if detB2.AntigravityRestartRequired {
		t.Fatal("expected AntigravityRestartRequired to clear automatically once compat listener covers 53129")
	}

	// Sub-case C: foreign AG_LS_PROXY port (7777 != 53129) must keep AntigravityRestartRequired=true even when compat is active.
	envC, _ := newIsolatedConflictEnv(t)
	envC.trackGlobalState = true
	envC.isCompatActive = func() bool { return true }
	ekC, _, err := registry.CreateKey(envC.envRoot, envC.envSubKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey envC: %v", err)
	}
	_ = ekC.SetStringValue("AG_LS_PROXY", "http://127.0.0.1:7777")
	_ = ekC.Close()
	envC.listProcesses = func() ([]processEntry, error) {
		return append([]processEntry(nil), ideProcs...), nil
	}

	resC1, err := cleanupExternalProxyConflictsWithEnv(envC, true)
	if err != nil {
		t.Fatalf("cleanup envC failed: %v", err)
	}
	if !resC1.AntigravityRestartRequired {
		t.Fatal("expected AntigravityRestartRequired=true when cleared AG_LS_PROXY used non-compat port 7777")
	}
	detC2 := detectConflictStatusWithEnv(envC)
	if !detC2.AntigravityRestartRequired {
		t.Fatal("expected AntigravityRestartRequired=true to persist for foreign port 7777 while IDE PIDs live")
	}
	ideProcs = nil
	detC3 := detectConflictStatusWithEnv(envC)
	if detC3.AntigravityRestartRequired {
		t.Fatal("expected AntigravityRestartRequired=false after all watched IDE PIDs exit")
	}
}

func TestDefaultBypassAndNoProxyIncludeLoopbackIPv6AndZenno(t *testing.T) {
	bypassTokens := make(map[string]bool)
	for _, tok := range strings.Split(DefaultProxyBypass, ";") {
		bypassTokens[strings.TrimSpace(tok)] = true
	}
	for _, want := range []string{
		"[::1]",
		"0.0.0.0",
		"*.localhost",
		"zennolab.com",
		"*.zennolab.com",
		"zenno.services",
		"*.zenno.services",
		"zenno.club",
		"*.zenno.club",
	} {
		if !bypassTokens[want] {
			t.Fatalf("DefaultProxyBypass missing %q: %q", want, DefaultProxyBypass)
		}
	}

	noProxyTokens := make(map[string]bool)
	for _, tok := range strings.Split(DefaultNoProxy, ",") {
		noProxyTokens[strings.TrimSpace(tok)] = true
	}
	for _, want := range []string{
		"[::1]",
		"0.0.0.0",
		".localhost",
		"*.localhost",
		"zennolab.com",
		".zennolab.com",
		"*.zennolab.com",
		"zenno.services",
		".zenno.services",
		"*.zenno.services",
		"zenno.club",
		".zenno.club",
		"*.zenno.club",
	} {
		if !noProxyTokens[want] {
			t.Fatalf("DefaultNoProxy missing %q: %q", want, DefaultNoProxy)
		}
	}
}
