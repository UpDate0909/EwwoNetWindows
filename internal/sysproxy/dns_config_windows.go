//go:build windows

package sysproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"ewwonet/internal/diag"
)

const (
	nrptPolicyParentPath = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptEwwoNetRuleGUID  = `{E7700001-4E57-4F4E-9090-000000000001}`
	nrptEwwoNetRulePath  = nrptPolicyParentPath + `\` + nrptEwwoNetRuleGUID
	nrptCommentMarker    = "EWWONET_NRPT"
	nrptDisplayName      = "EwwoNet Autonomous DNS (Ewwo)"

	nrptConfigGenericDNS = 0x00000008
	nrptPolicyVersion    = 2
	nrptPSCmdTimeout     = 5 * time.Second
)

var (
	modDNSAPI                 = syscall.NewLazyDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDNSAPI.NewProc("DnsFlushResolverCache")
)

func runNRPTPowerShell(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), nrptPSCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type autonomousDNSEnv struct {
	stateRoot         registry.Key
	stateSubKey       string
	backupRoot        registry.Key
	backupSubKey      string
	nrptRoot          registry.Key
	nrptParentKey     string
	dohRoot           registry.Key
	dohIfParamsKey    string
	listAdapters      func() ([]physicalAdapterDNSState, error)
	applyNetshDNS     func(proto, target string, servers []string) error
	restoreAdapter    func(b adapterDNSBackupEntry) error
	stripAdapterToken func(a physicalAdapterDNSState, keepV4, keepV6 []string, fixV4, fixV6 bool) error
	ipv6LoopbackReady func() bool
	removeNRPTPS      func() error
	flushDNS          func() error
}

func defaultAutonomousDNSEnv() autonomousDNSEnv {
	recEnv := defaultDNSRecoveryEnv()
	return autonomousDNSEnv{
		stateRoot:         recEnv.stateRoot,
		stateSubKey:       recEnv.stateSubKey,
		backupRoot:        recEnv.backupRoot,
		backupSubKey:      recEnv.backupSubKey,
		nrptRoot:          registry.LOCAL_MACHINE,
		nrptParentKey:     nrptPolicyParentPath,
		dohRoot:           registry.LOCAL_MACHINE,
		dohIfParamsKey:    regDnscacheIfParamsKey,
		listAdapters:      recEnv.listAdapters,
		applyNetshDNS:     applyNetshDNSServers,
		restoreAdapter:    recEnv.restoreAdapter,
		stripAdapterToken: recEnv.stripAdapterToken,
		ipv6LoopbackReady: func() bool {
			return ProbeLocalDNSReady("[::1]:53")
		},
		removeNRPTPS:      removeEwwoNRPTViaPowerShell,
		flushDNS:          FlushDNSResolverCache,
	}
}

func (e autonomousDNSEnv) toRecoveryEnv() dnsRecoveryEnv {
	return dnsRecoveryEnv{
		stateRoot:         e.stateRoot,
		stateSubKey:       e.stateSubKey,
		backupRoot:        e.backupRoot,
		backupSubKey:      e.backupSubKey,
		listAdapters:      e.listAdapters,
		restoreAdapter:    e.restoreAdapter,
		stripAdapterToken: e.stripAdapterToken,
		flushDNS:          e.flushDNS,
	}
}

func removeEwwoNRPTViaPowerShell() error {
	psScript := fmt.Sprintf(
		"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '%s' -or ($_.DisplayName -like '*EwwoNet*' -and $_.DisplayName -notlike 'EwwoNet AG*' -and $_.Comment -ne '%s') } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; "+
			"Clear-DnsClientCache -ErrorAction SilentlyContinue",
		nrptCommentMarker, ewwoAGNRPTComment,
	)
	return runNRPTPowerShell(psScript)
}

func cleanupLegacyEwwoNRPT(env autonomousDNSEnv) error {
	if env.nrptRoot == 0 || strings.TrimSpace(env.nrptParentKey) == "" {
		return nil
	}
	removed, regErr := removeEwwoNRPTInParent(env.nrptRoot, env.nrptParentKey)
	if (removed || regErr != nil) && env.removeNRPTPS != nil {
		if psErr := env.removeNRPTPS(); psErr != nil && regErr == nil {
			diag.Log("DNS", "Remove legacy EwwoNet NRPT PowerShell warning (registry cleaned): %v", psErr)
		}
	}
	return regErr
}

// ConfigureAutonomousDNS removes any legacy wildcard '.' NRPT rules (which break single-label
// SMB/UNC hostnames like \\DVA\tdata with ERROR_INVALID_NAME), backs up each active physical
// adapter's original IPv4/DoH DNS settings into HKCU\Software\Ewwo\EwwoNet\DNSBackup,
// binds physical adapters' IPv4 DNS to dnsAddr, and flushes the Windows DNS resolver cache.
func ConfigureAutonomousDNS(dnsAddr string) error {
	return configureAutonomousDNSWithEnv(dnsAddr, defaultAutonomousDNSEnv())
}

func configureAutonomousDNSWithEnv(dnsAddr string, env autonomousDNSEnv) error {
	ipStr, err := parseDNSServerIP(dnsAddr)
	if err != nil {
		return err
	}

	var firstErr error
	recordErr := func(e error) {
		if e != nil && firstErr == nil {
			firstErr = e
		}
	}

	// 1. Always purge any legacy EWWONET_NRPT / Namespace='.' rules so SMB single-label shares never fail with 0x7B.
	if nrptErr := cleanupLegacyEwwoNRPT(env); nrptErr != nil {
		recordErr(fmt.Errorf("cleanup legacy EwwoNet NRPT: %w", nrptErr))
	}

	// 2. Discover active non-protected physical adapters and configure their IPv4 DNS safely with backup.
	if env.listAdapters != nil {
		adapters, listErr := env.listAdapters()
		if listErr != nil {
			recordErr(fmt.Errorf("discover physical adapters DNS: %w", listErr))
		} else {
			if env.stateRoot != 0 && strings.TrimSpace(env.stateSubKey) != "" {
				if dErr := setDNSDirtyFlagAt(env.stateRoot, env.stateSubKey, true); dErr != nil {
					diag.Log("DNS", "SetDNSDirty warning: %v", dErr)
				}
			}
			for _, a := range adapters {
				if isProtectedAdapter(a.AdapterName, a.Description) {
					continue
				}
				if bErr := ensureAdapterDNSBackup(env, a); bErr != nil {
					recordErr(fmt.Errorf("backup DNS for %q (if=%d): %w", a.AdapterName, a.IfIndex, bErr))
					continue
				}
				needV4 := !isStrictSingleDNSServer(a.NameServerV4, ipStr)
				needV6 := ipStr == "127.0.0.1" && env.ipv6LoopbackReady != nil && env.ipv6LoopbackReady() &&
					!isStrictSingleDNSServer(a.NameServerV6, "::1")
				if !needV4 && !needV6 {
					continue
				}
				target := adapterNetshTarget(int(a.IfIndex), a.AdapterName)
				if target == "" {
					recordErr(fmt.Errorf("missing adapter identifier for %q", a.AdapterName))
					continue
				}
				if env.applyNetshDNS != nil {
					if needV4 {
						if aErr := env.applyNetshDNS("ipv4", target, []string{ipStr}); aErr != nil {
							recordErr(fmt.Errorf("set IPv4 DNS for %q (if=%d): %w", a.AdapterName, a.IfIndex, aErr))
							continue
						}
						diag.Log("DNS", "Configured physical adapter %q (if=%d) IPv4 DNS -> %s", a.AdapterName, a.IfIndex, ipStr)
					}
					if needV6 {
						if v6Err := env.applyNetshDNS("ipv6", target, []string{"::1"}); v6Err != nil {
							diag.Log("DNS", "Set IPv6 loopback DNS warning for %q (if=%d): %v", a.AdapterName, a.IfIndex, v6Err)
						} else {
							diag.Log("DNS", "Configured physical adapter %q (if=%d) IPv6 DNS -> ::1", a.AdapterName, a.IfIndex)
						}
					}
				}
			}
		}
	}

	if env.flushDNS != nil {
		if fErr := env.flushDNS(); fErr != nil {
			diag.Log("DNS", "FlushDNSResolverCache warning: %v", fErr)
		}
	}

	if firstErr == nil {
		diag.Log("DNS", "Configured autonomous physical DNS -> %s (NRPT '.' disabled for SMB/UNC safety)", ipStr)
	}
	return firstErr
}

// RestoreAutonomousDNS removes any legacy EWWONET_NRPT rules, restores physical adapters from
// HKCU\Software\Ewwo\EwwoNet\DNSBackup, strips any remaining EwwoNet loopback DNS tokens,
// flushes the DNS resolver cache, and clears DnsDirty only when restore succeeded cleanly.
func RestoreAutonomousDNS() error {
	return restoreAutonomousDNSWithEnv(defaultAutonomousDNSEnv())
}

func restoreAutonomousDNSWithEnv(env autonomousDNSEnv) error {
	var firstErr error
	recordErr := func(e error) {
		if e != nil && firstErr == nil {
			firstErr = e
		}
	}

	if nrptErr := cleanupLegacyEwwoNRPT(env); nrptErr != nil {
		recordErr(fmt.Errorf("restore autonomous DNS NRPT: %w", nrptErr))
	}

	recEnv := env.toRecoveryEnv()
	if recEnv.backupRoot != 0 && strings.TrimSpace(recEnv.backupSubKey) != "" {
		if _, bErr := restoreSavedDNSBackups(recEnv); bErr != nil {
			recordErr(fmt.Errorf("restore saved DNSBackup: %w", bErr))
		}
	}

	if env.listAdapters != nil {
		adapters, listErr := env.listAdapters()
		if listErr != nil {
			recordErr(fmt.Errorf("list physical adapters for DNS restore: %w", listErr))
		} else if stripErr := stripStaleAdapterTokens(adapters, env.stripAdapterToken); stripErr != nil {
			recordErr(stripErr)
		}
	}

	if env.flushDNS != nil {
		if fErr := env.flushDNS(); fErr != nil {
			diag.Log("DNS", "FlushDNSResolverCache after restore warning: %v", fErr)
		}
	}

	if firstErr == nil {
		if env.stateRoot != 0 && strings.TrimSpace(env.stateSubKey) != "" {
			if dErr := setDNSDirtyFlagAt(env.stateRoot, env.stateSubKey, false); dErr != nil {
				recordErr(fmt.Errorf("clear DnsDirty flag: %w", dErr))
			}
		}
		if firstErr == nil {
			diag.Log("DNS", "Restored Windows physical DNS and cleared EwwoNet NRPT/DNSBackup state")
		}
	}
	return firstErr
}

// IsAutonomousDNSConfigured returns true if any legacy EwwoNet NRPT rule exists, any active
// non-protected physical adapter currently uses an EwwoNet loopback DNS token, or DNSBackup + DnsDirty is set.
func IsAutonomousDNSConfigured() bool {
	return isAutonomousDNSConfiguredWithEnv(defaultAutonomousDNSEnv())
}

func isAutonomousDNSConfiguredWithEnv(env autonomousDNSEnv) bool {
	if env.nrptRoot != 0 && strings.TrimSpace(env.nrptParentKey) != "" {
		if isAnyEwwoNRPTConfiguredInParent(env.nrptRoot, env.nrptParentKey) {
			return true
		}
	}
	if env.listAdapters != nil {
		if adapters, err := env.listAdapters(); err == nil {
			for _, a := range adapters {
				if adapterHasStaleLoopbackDNS(a) {
					return true
				}
			}
		}
	}
	if env.stateRoot != 0 && strings.TrimSpace(env.stateSubKey) != "" &&
		env.backupRoot != 0 && strings.TrimSpace(env.backupSubKey) != "" {
		if isDNSDirtyAt(env.stateRoot, env.stateSubKey) && hasDNSBackupEntries(env.backupRoot, env.backupSubKey) {
			return true
		}
	}
	return false
}

func isStrictSingleDNSServer(servers []string, wantIP string) bool {
	return len(servers) == 1 && strings.EqualFold(strings.TrimSpace(servers[0]), strings.TrimSpace(wantIP))
}

func hasDNSBackupEntries(root registry.Key, subKey string) bool {
	bk, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer bk.Close()

	names, err := bk.ReadValueNames(-1)
	if err != nil {
		return false
	}
	for _, n := range names {
		if val, _, vErr := bk.GetStringValue(n); vErr == nil && strings.TrimSpace(val) != "" {
			return true
		}
	}
	return false
}

func backupAdapterKeyName(a physicalAdapterDNSState) string {
	if a.IfIndex > 0 {
		return "if_" + strconv.Itoa(int(a.IfIndex))
	}
	if guid := strings.TrimSpace(a.InterfaceGUID); guid != "" {
		return "guid_" + guid
	}
	return "name_" + strings.TrimSpace(a.AdapterName)
}

func backupEntryMatchesAdapter(keyName string, entry adapterDNSBackupEntry, a physicalAdapterDNSState) bool {
	aGUID := strings.TrimSpace(a.InterfaceGUID)
	eGUID := strings.TrimSpace(entry.InterfaceGUID)
	if aGUID != "" && eGUID != "" {
		return strings.EqualFold(aGUID, eGUID)
	}
	if a.IfIndex > 0 && entry.IfIndex == int(a.IfIndex) {
		return true
	}
	if aName := strings.TrimSpace(a.AdapterName); aName != "" && strings.EqualFold(strings.TrimSpace(entry.AdapterName), aName) {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(keyName), backupAdapterKeyName(a))
}

func isNonStaleDNSBackupValue(keyName, val string) (adapterDNSBackupEntry, bool) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return adapterDNSBackupEntry{}, false
	}
	if strings.HasPrefix(trimmed, "{") {
		var raw adapterDNSBackupEntry
		if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
			return adapterDNSBackupEntry{}, false
		}
		kept, hadStale := filterStaleDNSTokens(raw.OriginalServers)
		if strings.EqualFold(raw.OriginalMode, "dhcp") && !hadStale {
			return raw, true
		}
		if len(kept) > 0 {
			return raw, true
		}
		return raw, false
	}
	if strings.EqualFold(trimmed, "dhcp") {
		return adapterDNSBackupEntry{AdapterName: keyName, OriginalMode: "dhcp"}, true
	}
	kept, _ := filterStaleDNSTokens(parseDNSServerList(trimmed))
	if len(kept) > 0 {
		return adapterDNSBackupEntry{AdapterName: keyName, OriginalMode: "static", OriginalServers: kept}, true
	}
	return adapterDNSBackupEntry{}, false
}

func ensureAdapterDNSBackup(env autonomousDNSEnv, a physicalAdapterDNSState) error {
	if env.backupRoot == 0 || strings.TrimSpace(env.backupSubKey) == "" {
		return errors.New("DNSBackup registry location is unset")
	}
	bk, _, err := registry.CreateKey(env.backupRoot, env.backupSubKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer bk.Close()

	var staleKeyToDelete string
	if names, rErr := bk.ReadValueNames(-1); rErr == nil {
		for _, keyName := range names {
			val, _, vErr := bk.GetStringValue(keyName)
			if vErr != nil || strings.TrimSpace(val) == "" {
				continue
			}
			parsed := parseStoredDNSBackupValue(keyName, val)
			if !backupEntryMatchesAdapter(keyName, parsed, a) {
				continue
			}
			if _, nonStale := isNonStaleDNSBackupValue(keyName, val); nonStale {
				return nil
			}
			staleKeyToDelete = keyName
			break
		}
	}

	cleanServers, _ := filterStaleDNSTokens(a.NameServerV4)
	mode := "dhcp"
	if len(cleanServers) > 0 {
		mode = "static"
	}
	cleanV6, _ := filterStaleDNSTokens(a.NameServerV6)
	modeV6 := "dhcp"
	if len(cleanV6) > 0 {
		modeV6 = "static"
	}
	entry := adapterDNSBackupEntry{
		IfIndex:           int(a.IfIndex),
		InterfaceGUID:     strings.TrimSpace(a.InterfaceGUID),
		AdapterName:       strings.TrimSpace(a.AdapterName),
		OriginalMode:      mode,
		OriginalServers:   cleanServers,
		OriginalModeV6:    modeV6,
		OriginalServersV6: cleanV6,
		OriginalDoH:       readDoHBackupAt(env.dohRoot, env.dohIfParamsKey, a.InterfaceGUID),
	}
	rawJSON, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	targetKey := backupAdapterKeyName(a)
	if staleKeyToDelete != "" && staleKeyToDelete != targetKey {
		_ = bk.DeleteValue(staleKeyToDelete)
	}
	return bk.SetStringValue(targetKey, string(rawJSON))
}

// FlushDNSResolverCache flushes the Windows DNS client resolver cache via dnsapi.dll.
func FlushDNSResolverCache() error {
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

func parseDNSServerIP(dnsAddr string) (string, error) {
	trimmed := strings.TrimSpace(dnsAddr)
	if trimmed == "" {
		return "127.0.0.1", nil
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("invalid autonomous DNS server IP %q", dnsAddr)
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String(), nil
	}
	return ip.String(), nil
}

func configureNRPTInKey(root registry.Key, keyPath, dnsServerIP string) error {
	k, _, err := registry.CreateKey(root, keyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	// Write all schema fields before setting Version=2 last so Dnscache never reads a partial rule (Event ID 1023).
	if err := k.SetStringValue("DisplayName", nrptDisplayName); err != nil {
		return err
	}
	if err := k.SetStringValue("Comment", nrptCommentMarker); err != nil {
		return err
	}
	if err := k.SetStringValue("IPSECCARestriction", ""); err != nil {
		return err
	}
	if err := k.SetStringsValue("Name", []string{"."}); err != nil {
		return err
	}
	if err := k.SetStringValue("GenericDNSServers", dnsServerIP); err != nil {
		return err
	}
	if err := k.SetDWordValue("ConfigOptions", nrptConfigGenericDNS); err != nil {
		return err
	}
	if err := k.SetDWordValue("Version", nrptPolicyVersion); err != nil {
		return err
	}
	return nil
}

func restoreNRPTInKey(root registry.Key, keyPath string) error {
	err := registry.DeleteKey(root, keyPath)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

func isEwwoNRPTSubkey(root registry.Key, subName, fullPath string) (isEwwo bool, hasServer bool) {
	k, err := registry.OpenKey(root, fullPath, registry.QUERY_VALUE)
	if err != nil {
		return false, false
	}
	defer k.Close()

	comment, _, _ := k.GetStringValue("Comment")
	displayName, _, _ := k.GetStringValue("DisplayName")
	srv, _, srvErr := k.GetStringValue("GenericDNSServers")
	if strings.TrimSpace(srv) == "" {
		if ns, _, nsErr := k.GetStringValue("NameServers"); nsErr == nil && strings.TrimSpace(ns) != "" {
			srv = ns
			srvErr = nil
		}
	}
	hasServer = srvErr == nil && strings.TrimSpace(srv) != ""

	trimmedComment := strings.TrimSpace(comment)
	lowerDisp := strings.ToLower(strings.TrimSpace(displayName))
	if strings.EqualFold(trimmedComment, ewwoAGNRPTComment) ||
		strings.Contains(strings.ToLower(trimmedComment), strings.ToLower(ewwoAGNRPTComment)) ||
		strings.HasPrefix(lowerDisp, ewwoAGNRPTDisplayPrefix) {
		return false, hasServer
	}

	if strings.EqualFold(strings.TrimSpace(subName), nrptEwwoNetRuleGUID) ||
		strings.EqualFold(trimmedComment, nrptCommentMarker) ||
		strings.Contains(lowerDisp, "ewwonet") {
		return true, hasServer
	}
	return false, hasServer
}

func restoreAllEwwoNRPTInParent(root registry.Key, parentPath string) error {
	_, err := removeEwwoNRPTInParent(root, parentPath)
	return err
}

func removeEwwoNRPTInParent(root registry.Key, parentPath string) (bool, error) {
	pk, err := registry.OpenKey(root, parentPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	subKeys, err := pk.ReadSubKeyNames(-1)
	_ = pk.Close()
	if err != nil {
		return false, err
	}

	removed := false
	var firstErr error
	for _, sub := range subKeys {
		fullPath := parentPath + `\` + sub
		isEwwo, _ := isEwwoNRPTSubkey(root, sub, fullPath)
		if !isEwwo {
			continue
		}
		if delErr := restoreNRPTInKey(root, fullPath); delErr != nil {
			if firstErr == nil {
				firstErr = delErr
			}
			continue
		}
		removed = true
	}
	return removed, firstErr
}

func isAnyEwwoNRPTConfiguredInParent(root registry.Key, parentPath string) bool {
	pk, err := registry.OpenKey(root, parentPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	subKeys, err := pk.ReadSubKeyNames(-1)
	_ = pk.Close()
	if err != nil {
		return false
	}
	for _, sub := range subKeys {
		fullPath := parentPath + `\` + sub
		if isEwwo, hasServer := isEwwoNRPTSubkey(root, sub, fullPath); isEwwo && hasServer {
			return true
		}
	}
	return false
}

func isNRPTConfiguredInKey(root registry.Key, keyPath string) bool {
	k, err := registry.OpenKey(root, keyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	srv, _, err := k.GetStringValue("GenericDNSServers")
	return err == nil && strings.TrimSpace(srv) != ""
}
