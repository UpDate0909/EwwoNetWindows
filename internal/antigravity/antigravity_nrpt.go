//go:build windows

package antigravity

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"ewwonet/internal/config"
	"ewwonet/internal/diag"
)

const (
	agNRPTRuleGUID       = `{E7700002-4E57-4F4E-9090-000000000002}`
	agNRPTComment        = "EWWONET_AG_NRPT"
	agNRPTDisplayPref    = "EwwoNet AG "
	agNRPTDisplayName    = "EwwoNet AG NRPT"
	agNRPTDNSServer      = "127.0.0.53"
	nrptPolicySubKey     = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptConfigGenericDNS = uint32(0x00000008)
	nrptPolicyVersion    = uint32(2)
	nrptExecTimeout      = 10 * time.Second
)

var (
	moduser32                 = syscall.NewLazyDLL("user32.dll")
	procSendMessageTimeoutW   = moduser32.NewProc("SendMessageTimeoutW")
	modDNSAPI                 = syscall.NewLazyDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDNSAPI.NewProc("DnsFlushResolverCache")
	HWND_BROADCAST            = uintptr(0xffff)
	WM_SETTINGCHANGE          = uintptr(0x001A)
	SMTO_ABORTIFHUNG          = uintptr(0x0002)

	nrptMu sync.Mutex
)

type antigravityPlatformState struct {
	envRegRoot      registry.Key
	envRegSubKey    string
	nrptEnvOverride *nrptEnv
}

// BroadcastEnvironmentChange notifies top-level Windows processes that HKCU\Environment changed.
func BroadcastEnvironmentChange() {
	envStr, _ := syscall.UTF16PtrFromString("Environment")
	var result uintptr
	_, _, _ = procSendMessageTimeoutW.Call(
		HWND_BROADCAST,
		WM_SETTINGCHANGE,
		0,
		uintptr(unsafe.Pointer(envStr)),
		SMTO_ABORTIFHUNG,
		2000,
		uintptr(unsafe.Pointer(&result)),
	)
	runtime.KeepAlive(envStr)
	runtime.KeepAlive(&result)
}

func (e *Engine) envRegistryLocation() (registry.Key, string) {
	if e != nil && e.envRegRoot != 0 && strings.TrimSpace(e.envRegSubKey) != "" {
		return e.envRegRoot, e.envRegSubKey
	}
	return registry.CURRENT_USER, "Environment"
}

func setEnvRegValue(root registry.Key, subKey, valName, valData string) error {
	k, _, err := registry.CreateKey(root, subKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(valName, valData)
}

func deleteEnvRegValue(root registry.Key, subKey, valName string) error {
	k, err := registry.OpenKey(root, subKey, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()
	err = k.DeleteValue(valName)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

func (e *Engine) shouldManageEnv() bool {
	if e != nil {
		e.mu.Lock()
		fn := e.deps.ShouldManageEnv
		e.mu.Unlock()
		if fn != nil {
			return fn()
		}
	}
	cfg := config.Get()
	return cfg.MasterEnabled && (cfg.AIRouting || cfg.ProxyApps)
}

func parseLoopbackProxyPort(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "http://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return 0
	}
	host := strings.Trim(strings.TrimSpace(u.Hostname()), "[]")
	if host != "127.0.0.1" && !strings.EqualFold(host, "localhost") && host != "::1" {
		return 0
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

func isEwwoLoopbackProxyPort(port, proxyPort int) bool {
	if port <= 0 {
		return false
	}
	if proxyPort > 0 && port == proxyPort {
		return true
	}
	return port == 9090
}

func deleteLoopbackEnvIfMatches(root registry.Key, subKey string, names []string, proxyPort int) bool {
	k, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	changed := false
	for _, name := range names {
		val, _, gErr := k.GetStringValue(name)
		if gErr != nil {
			continue
		}
		if port := parseLoopbackProxyPort(val); isEwwoLoopbackProxyPort(port, proxyPort) {
			if dErr := k.DeleteValue(name); dErr == nil {
				changed = true
			}
		}
	}
	return changed
}

// CleanupStaleLoopbackProxyEnv removes leftover global HTTP_PROXY / HTTPS_PROXY / ALL_PROXY entries
// pointing to EwwoNet's local proxy port (never removing unrelated external proxies or external AG_LS_PROXY).
func CleanupStaleLoopbackProxyEnv(proxyPort int) {
	cleanupStaleLoopbackProxyEnvAt(registry.CURRENT_USER, "Environment", proxyPort, false, true)
}

func cleanupStaleLoopbackProxyEnvAt(root registry.Key, subKey string, proxyPort int, clearAGLS, broadcast bool) bool {
	changed := deleteLoopbackEnvIfMatches(
		root,
		subKey,
		[]string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"},
		proxyPort,
	)
	for _, name := range []string{"ALL_PROXY", "all_proxy"} {
		k, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE|registry.SET_VALUE)
		if err == nil {
			if _, _, gErr := k.GetStringValue(name); gErr == nil {
				if dErr := k.DeleteValue(name); dErr == nil {
					changed = true
				}
			}
			_ = k.Close()
		}
	}
	if clearAGLS {
		if deleteLoopbackEnvIfMatches(root, subKey, []string{"AG_LS_PROXY", "ag_ls_proxy"}, proxyPort) {
			changed = true
		}
	}
	if changed && broadcast {
		BroadcastEnvironmentChange()
	}
	return changed
}

func (e *Engine) configureEnvironment(proxyPort int) {
	e.configureEnvironmentGuarded(nil, false, proxyPort)
}

func (e *Engine) configureShieldEnvironment(nrptCtx context.Context, proxyPort int) {
	e.configureEnvironmentGuarded(nrptCtx, true, proxyPort)
}

func (e *Engine) configureEnvironmentGuarded(nrptCtx context.Context, requireShieldDNS bool, proxyPort int) {
	if e == nil {
		return
	}
	if !e.shouldManageEnv() || proxyPort <= 0 || proxyPort > 65535 {
		// Only clean up if this engine previously wrote the env vars; never wipe pre-existing user AG_LS_PROXY.
		e.cleanupEnvironment()
		return
	}

	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	root, subKey := e.envRegistryLocation()

	e.envMu.Lock()
	if (nrptCtx != nil && nrptCtx.Err() != nil) || (requireShieldDNS && !e.shouldServeShieldDNS.Load()) {
		e.envMu.Unlock()
		return
	}
	_ = setEnvRegValue(root, subKey, "AG_LS_PROXY", proxyURL)
	// Never pollute global HTTP_PROXY/HTTPS_PROXY when ProxyApps is disabled (prevents breaking dev tools/AI Unlocker if core stops).
	if e.envRegRoot != 0 || !config.Get().ProxyApps {
		deleteLoopbackEnvIfMatches(root, subKey, []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"}, proxyPort)
	}
	_ = deleteEnvRegValue(root, subKey, "ALL_PROXY")
	_ = deleteEnvRegValue(root, subKey, "all_proxy")
	e.shieldManagedEnv = true
	doBroadcast := !e.disableBroadcast
	e.envMu.Unlock()

	if doBroadcast {
		BroadcastEnvironmentChange()
	}
}

func (e *Engine) cleanupEnvironment() {
	if e == nil {
		return
	}
	root, subKey := e.envRegistryLocation()

	e.envMu.Lock()
	if !e.shieldManagedEnv {
		e.envMu.Unlock()
		return
	}
	for _, name := range []string{
		"AG_LS_PROXY", "ag_ls_proxy",
		"ALL_PROXY", "all_proxy",
	} {
		_ = deleteEnvRegValue(root, subKey, name)
	}
	deleteLoopbackEnvIfMatches(root, subKey, []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"}, 0)
	e.shieldManagedEnv = false
	doBroadcast := !e.disableBroadcast
	afterCleanupHook := e.onAfterEnvCleanup
	e.envMu.Unlock()

	if afterCleanupHook != nil {
		afterCleanupHook()
	}
	if doBroadcast {
		BroadcastEnvironmentChange()
	}
}

// suppress unused net import check if only net/url used; keep net.ParseIP validation below:
var _ = net.ParseIP

// IsShieldManagedEnv reports whether this engine currently owns AG_LS_PROXY / HTTP_PROXY / HTTPS_PROXY.
func (e *Engine) IsShieldManagedEnv() bool {
	if e == nil {
		return false
	}
	e.envMu.Lock()
	defer e.envMu.Unlock()
	return e.shieldManagedEnv
}

// ConfigureEnvironment writes Antigravity proxy environment variables for GlobalEngine when enabled.
func ConfigureEnvironment(proxyPort int) {
	GlobalEngine.configureEnvironment(proxyPort)
}

// CleanupEnvironment removes Antigravity proxy environment variables if GlobalEngine wrote them.
func CleanupEnvironment() {
	GlobalEngine.cleanupEnvironment()
}

var agNRPTNamespaces = []string{
	"cloudcode-pa.googleapis.com",
	".cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.googleapis.com",
	".daily-cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.sandbox.googleapis.com",
	"cloudcode-pa.sandbox.googleapis.com",
	"autopush-cloudcode-pa.googleapis.com",
	"staging-cloudcode-pa.googleapis.com",
	"aicode.googleapis.com",
	"businessaicode.googleapis.com",
	"codeassist.google.com",
	"cloudaicompanion.googleapis.com",
	".cloudaicompanion.googleapis.com",
	"aisandbox-pa.googleapis.com",
	"generativelanguage.googleapis.com",
	"optimizationguide-pa.googleapis.com",
	"geller-pa.googleapis.com",
	"chromegemini-pa.googleapis.com",
	"proactivebackend-pa.googleapis.com",
	"clientservices.googleapis.com",
	"aiplatform.googleapis.com",
	".aiplatform.googleapis.com",
	"cloudresourcemanager.googleapis.com",
	"storage.googleapis.com",
	"edgedl.me.gvt1.com",
	"oauth2.googleapis.com",
	"accounts.google.com",
	"apis.google.com",
	"myaccount.google.com",
	"oauthaccountmanager.googleapis.com",
	"www.googleapis.com",
	"waa-pa.googleapis.com",
	"fonts.googleapis.com",
	"play.googleapis.com",
	"googleusercontent.com",
	"lh3.googleusercontent.com",
	"antigravity.google",
	".antigravity.google",
	"antigravity.googleapis.com",
	".antigravity.googleapis.com",
	"antigravity.dev",
	".antigravity.dev",
	"antigravity-unleash.goog",
	"antigravity-auto-updater-974169037036.us-central1.run.app",
	"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
	"google.com",
	"www.google.com",
	"translate.google.com",
	"play.google.com",
	"ogs.google.com",
	"gstatic.com",
	"www.gstatic.com",
	"gemini.gstatic.com",
	"ssl.gstatic.com",
	"fonts.gstatic.com",
	"clients6.google.com",
	"waa-pa.clients6.google.com",
	"signaler-pa.clients6.google.com",
	"alkalimakersuite-pa.clients6.google.com",
	"withgoogle.com",
	"csp.withgoogle.com",
	"opal.withgoogle.com",
	"stitch.withgoogle.com",
	"g.co",
	"goo.gl",
	"accounts.youtube.com",
	"gemini.google.com",
	"bard.google.com",
	"aistudio.google.com",
	"makersuite.google.com",
	"flow.google.com",
	"labs.google",
	"labs.google.com",
	"notebook.google.com",
	"notebooklm.google.com",
	"jules.google.com",
	"chatgpt.com",
	".chatgpt.com",
	"codex.openai.com",
	"oaistatic.com",
	".oaistatic.com",
	"oaiusercontent.com",
	".oaiusercontent.com",
	"openai.com",
	".openai.com",
	"sora.com",
	".sora.com",
	"claude.ai",
	".claude.ai",
	"claude.com",
	".claude.com",
	"claude.usercontent.com",
	"anthropic.com",
	".anthropic.com",
	"perplexity.ai",
	".perplexity.ai",
	"grok.com",
	".grok.com",
	"deepseek.com",
	".deepseek.com",
}

type nrptEnv struct {
	root             registry.Key
	parentSubKey     string
	flushDNS         func() error
	removeNRPTPS     func(ctx context.Context, externalAGActive bool) error
	beforeSetVersion func(ruleKeyPath string)
}

func defaultNRPTEnv() nrptEnv {
	return nrptEnv{
		root:         registry.LOCAL_MACHINE,
		parentSubKey: nrptPolicySubKey,
		flushDNS:     flushDNSResolverCache,
		removeNRPTPS: removeAGNRPTViaPowerShell,
	}
}

func flushDNSResolverCache() error {
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return err
	}
	r0, _, callErr := procDnsFlushResolverCache.Call()
	if r0 == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return callErr
		}
		return errors.New("DnsFlushResolverCache failed")
	}
	return nil
}

func removeAGNRPTViaPowerShell(parentCtx context.Context, externalAGActive bool) error {
	filterExpr := fmt.Sprintf(`$_.Comment -like '*%s*' -or $_.DisplayName -like '%s*'`, agNRPTComment, agNRPTDisplayPref)
	if !externalAGActive {
		filterExpr = fmt.Sprintf(
			`$_.Comment -like '*AG_UNLOCKER*' -or $_.Comment -like '*%s*' -or $_.DisplayName -like '*AG Unlocker*' -or $_.DisplayName -like '%s*'`,
			agNRPTComment, agNRPTDisplayPref,
		)
	}
	psCmd := fmt.Sprintf(`
Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { %s } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue
Clear-DnsClientCache -ErrorAction SilentlyContinue
`, filterExpr)

	ctx, cancel := context.WithTimeout(parentCtx, nrptExecTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psCmd)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd.Run()
}

func normalizedAGNRPTNamespaces() []string {
	seen := make(map[string]struct{}, len(agNRPTNamespaces))
	out := make([]string, 0, len(agNRPTNamespaces))
	for _, raw := range agNRPTNamespaces {
		ns := strings.ToLower(strings.TrimSpace(raw))
		if ns == "" || ns == "." {
			continue
		}
		if _, exists := seen[ns]; exists {
			continue
		}
		seen[ns] = struct{}{}
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

func isEwwoAGLegacyNRPTRule(comment, dispName string) bool {
	return strings.Contains(comment, agNRPTComment) || strings.Contains(dispName, agNRPTDisplayPref)
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func matchesAGNRPTSchema(k registry.Key, wantNamespaces []string) bool {
	ver, _, verErr := k.GetIntegerValue("Version")
	if verErr != nil || ver != uint64(nrptPolicyVersion) {
		return false
	}
	cfgOpts, _, cfgErr := k.GetIntegerValue("ConfigOptions")
	if cfgErr != nil || cfgOpts != uint64(nrptConfigGenericDNS) {
		return false
	}
	dnsSrv, _, dnsErr := k.GetStringValue("GenericDNSServers")
	if dnsErr != nil || dnsSrv != agNRPTDNSServer {
		return false
	}
	comment, _, cErr := k.GetStringValue("Comment")
	if cErr != nil || comment != agNRPTComment {
		return false
	}
	dispName, _, dErr := k.GetStringValue("DisplayName")
	if dErr != nil || dispName != agNRPTDisplayName {
		return false
	}
	ipsec, _, iErr := k.GetStringValue("IPSECCARestriction")
	if iErr != nil || ipsec != "" {
		return false
	}
	gotNames, _, nErr := k.GetStringsValue("Name")
	if nErr != nil || !stringSlicesEqual(gotNames, wantNamespaces) {
		return false
	}
	return true
}

func writeAGNRPTRuleInKey(root registry.Key, rulePath string, namespaces []string, beforeSetVersion func(string)) error {
	k, _, err := registry.CreateKey(root, rulePath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}

	cleanupPartial := func(writeErr error) error {
		_ = k.Close()
		_ = registry.DeleteKey(root, rulePath)
		return writeErr
	}

	// Write all fields FIRST, and Version=2 DWORD LAST so Dnscache never reads a partial rule (Event ID 1023 / 0x57).
	if err := k.SetStringValue("DisplayName", agNRPTDisplayName); err != nil {
		return cleanupPartial(err)
	}
	if err := k.SetStringValue("Comment", agNRPTComment); err != nil {
		return cleanupPartial(err)
	}
	if err := k.SetStringValue("IPSECCARestriction", ""); err != nil {
		return cleanupPartial(err)
	}
	if err := k.SetStringsValue("Name", namespaces); err != nil {
		return cleanupPartial(err)
	}
	if err := k.SetStringValue("GenericDNSServers", agNRPTDNSServer); err != nil {
		return cleanupPartial(err)
	}
	if err := k.SetDWordValue("ConfigOptions", nrptConfigGenericDNS); err != nil {
		return cleanupPartial(err)
	}
	if beforeSetVersion != nil {
		beforeSetVersion(rulePath)
	}
	if err := k.SetDWordValue("Version", nrptPolicyVersion); err != nil {
		return cleanupPartial(err)
	}
	return k.Close()
}

// EnsureNRPTRules installs a single atomic domain-scoped Windows NRPT rule pointing AI domains
// to 127.0.0.53 using Comment='EWWONET_AG_NRPT' and DisplayName='EwwoNet AG NRPT'.
func EnsureNRPTRules() {
	ensureNRPTRulesWithContext(context.Background())
}

// EnsureNRPTRulesWithChecker installs the atomic AI NRPT rule pointing AI domains to 127.0.0.53
// unless an external Antigravity DNS/unlocker tool is already active.
func EnsureNRPTRulesWithChecker(externalActive bool) {
	if externalActive {
		return
	}
	ensureNRPTRulesWithContext(context.Background())
}

func ensureNRPTRulesWithContext(parentCtx context.Context) {
	ensureNRPTRulesWithEnv(parentCtx, defaultNRPTEnv())
}

func ensureNRPTRulesWithEnv(parentCtx context.Context, env nrptEnv) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil {
		return
	}
	if env.root == 0 || strings.TrimSpace(env.parentSubKey) == "" {
		return
	}

	nrptMu.Lock()
	defer nrptMu.Unlock()

	if parentCtx.Err() != nil {
		return
	}

	desiredNamespaces := normalizedAGNRPTNamespaces()
	if len(desiredNamespaces) == 0 {
		return
	}

	pk, _, err := registry.CreateKey(env.root, env.parentSubKey, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|registry.CREATE_SUB_KEY)
	if err != nil {
		diag.Log("ANTIGRAVITY", "NRPT parent open error (%s): %v", env.parentSubKey, err)
		return
	}

	subKeys, readErr := pk.ReadSubKeyNames(-1)
	_ = pk.Close()
	if readErr != nil {
		diag.Log("ANTIGRAVITY", "NRPT enumerate error (%s): %v", env.parentSubKey, readErr)
		return
	}

	legacyCleaned := 0
	targetExists := false
	targetSubName := agNRPTRuleGUID
	for _, sub := range subKeys {
		if strings.EqualFold(strings.TrimSpace(sub), agNRPTRuleGUID) {
			targetExists = true
			targetSubName = sub
			continue
		}
		fullPath := env.parentSubKey + `\` + sub
		sk, oErr := registry.OpenKey(env.root, fullPath, registry.QUERY_VALUE)
		if oErr != nil {
			continue
		}
		comment, _, _ := sk.GetStringValue("Comment")
		dispName, _, _ := sk.GetStringValue("DisplayName")
		_ = sk.Close()
		if isEwwoAGLegacyNRPTRule(comment, dispName) {
			if delErr := registry.DeleteKey(env.root, fullPath); delErr == nil {
				legacyCleaned++
			}
		}
	}

	if parentCtx.Err() != nil {
		return
	}

	rulePath := env.parentSubKey + `\` + agNRPTRuleGUID
	if targetExists {
		existingPath := env.parentSubKey + `\` + targetSubName
		if ek, oErr := registry.OpenKey(env.root, existingPath, registry.QUERY_VALUE); oErr == nil {
			matches := matchesAGNRPTSchema(ek, desiredNamespaces)
			_ = ek.Close()
			if matches && strings.EqualFold(targetSubName, agNRPTRuleGUID) {
				if legacyCleaned > 0 {
					if env.flushDNS != nil {
						_ = env.flushDNS()
					}
					diag.Log("ANTIGRAVITY", "NRPT atomic rule verified (%s, %d namespaces, legacy_cleaned=%d)", agNRPTRuleGUID, len(desiredNamespaces), legacyCleaned)
				}
				return
			}
		}
		_ = registry.DeleteKey(env.root, existingPath)
	}

	if parentCtx.Err() != nil {
		return
	}

	if err := writeAGNRPTRuleInKey(env.root, rulePath, desiredNamespaces, env.beforeSetVersion); err != nil {
		diag.Log("ANTIGRAVITY", "NRPT atomic install error: %v", err)
		return
	}

	if env.flushDNS != nil {
		_ = env.flushDNS()
	}
	diag.Log("ANTIGRAVITY", "NRPT atomic rule ensured (%s, %d namespaces, legacy_cleaned=%d)", agNRPTRuleGUID, len(desiredNamespaces), legacyCleaned)
}

func shouldRemoveNRPTRule(comment, dispName, ns string, externalAGActive bool) bool {
	isEwwoAG := strings.Contains(comment, agNRPTComment) || strings.Contains(dispName, agNRPTDisplayPref)
	if isEwwoAG {
		return true
	}
	if externalAGActive {
		// Preserve external ag_dns.exe NRPT rules (AG_UNLOCKER* / 127.0.0.53)
		return false
	}
	return strings.Contains(comment, "AG_UNLOCKER") ||
		strings.Contains(dispName, "AG Unlocker") ||
		strings.Contains(ns, "127.0.0.53")
}

func (e *Engine) effectiveNRPTEnv() nrptEnv {
	if e != nil {
		e.mu.Lock()
		override := e.nrptEnvOverride
		e.mu.Unlock()
		if override != nil {
			return *override
		}
	}
	return defaultNRPTEnv()
}

func (e *Engine) ensureNRPTRulesWithContext(parentCtx context.Context) {
	ensureNRPTRulesWithEnv(parentCtx, e.effectiveNRPTEnv())
}

func (e *Engine) removeNRPTRules() {
	e.removeNRPTRulesWithContext(context.Background())
}

func (e *Engine) removeNRPTRulesWithContext(ctx context.Context) {
	externalAGActive := false
	if e != nil {
		externalAGActive = e.IsExternalToolPresent()
	} else {
		externalAGActive = IsExternalToolPresent()
	}
	removeNRPTRulesWithEnv(ctx, externalAGActive, e.effectiveNRPTEnv())
}

// RemoveNRPTRules synchronously cleans EwwoNet Antigravity NRPT entries ('EWWONET_AG_NRPT' / 'EwwoNet AG *')
// without colliding with sysproxy's 'EWWONET_NRPT' or active external ag_dns.exe ('AG_UNLOCKER*') rules.
func RemoveNRPTRules() {
	removeNRPTRulesWithContext(context.Background(), IsExternalToolPresent())
}

func removeNRPTRulesWithState(externalAGActive bool) {
	removeNRPTRulesWithContext(context.Background(), externalAGActive)
}

func removeNRPTRulesWithContext(parentCtx context.Context, externalAGActive bool) {
	removeNRPTRulesWithEnv(parentCtx, externalAGActive, defaultNRPTEnv())
}

func removeNRPTRulesWithEnv(parentCtx context.Context, externalAGActive bool, env nrptEnv) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil {
		return
	}
	if env.root == 0 || strings.TrimSpace(env.parentSubKey) == "" {
		return
	}

	nrptMu.Lock()
	defer nrptMu.Unlock()

	if parentCtx.Err() != nil {
		return
	}

	removed := 0
	var scanErr error
	if k, err := registry.OpenKey(env.root, env.parentSubKey, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE); err == nil {
		if subkeys, sErr := k.ReadSubKeyNames(-1); sErr == nil {
			for _, sk := range subkeys {
				if subK, oErr := registry.OpenKey(k, sk, registry.QUERY_VALUE); oErr == nil {
					comment, _, _ := subK.GetStringValue("Comment")
					dispName, _, _ := subK.GetStringValue("DisplayName")
					ns, _, _ := subK.GetStringValue("GenericDNSServers")
					if ns == "" {
						ns, _, _ = subK.GetStringValue("NameServers")
					}
					_ = subK.Close()

					if shouldRemoveNRPTRule(comment, dispName, ns, externalAGActive) {
						if dErr := registry.DeleteKey(k, sk); dErr == nil {
							removed++
						} else if !errors.Is(dErr, registry.ErrNotExist) && scanErr == nil {
							scanErr = dErr
						}
					}
				}
			}
		} else {
			scanErr = sErr
		}
		_ = k.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		scanErr = err
	}

	if parentCtx.Err() != nil {
		return
	}

	if removed > 0 || scanErr != nil {
		if env.removeNRPTPS != nil {
			_ = env.removeNRPTPS(parentCtx, externalAGActive)
		}
		if env.flushDNS != nil {
			_ = env.flushDNS()
		}
	}
}
