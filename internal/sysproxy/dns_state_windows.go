//go:build windows

package sysproxy

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"ewwonet/internal/diag"
)

const (
	regDNSStateKey         = `Software\Ewwo\EwwoNet\State`
	regDNSBackupKey        = `Software\Ewwo\EwwoNet\DNSBackup`
	regLegacyDNSStateKey   = `Software\UpDate0909\EwwoNet\State`
	regLegacyDNSBackupKey  = `Software\UpDate0909\EwwoNet\DNSBackup`
	regTcpipInterfacesKey  = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`
	regTcpip6InterfacesKey = `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces`
	regDnscacheIfParamsKey = `SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters`

	dnsProbeHost            = "dns.msftncsi.com"
	netshDNSRecoveryTimeout = 5 * time.Second
	ewwoAGNRPTComment       = "EWWONET_AG_NRPT"
	ewwoAGNRPTDisplayPrefix = "ewwonet ag "
)

var (
	dohTrackedIPs = []string{"1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "1.0.0.1"}

	protectedAdapterTokens = []string{
		"wintun", "ewwo", "neko", "sing", "wireguard", "tailscale",
		"amnezia", "clash", "proton", "vmware", "virtualbox", "vethernet",
		"hyper-v", "zerotier", "openvpn", "tap-windows", "loopback",
		"teredo", "isatap", "6to4",
	}

	probeTxSeq atomic.Uint32
)

type dohFlagBackupEntry struct {
	Existed bool   `json:"existed"`
	Value   uint64 `json:"value"`
}

type adapterDNSBackupEntry struct {
	IfIndex           int                           `json:"if_index"`
	InterfaceGUID     string                        `json:"interface_guid"`
	AdapterName       string                        `json:"adapter_name"`
	OriginalMode      string                        `json:"original_mode"`
	OriginalServers   []string                      `json:"original_servers,omitempty"`
	OriginalModeV6    string                        `json:"original_mode_v6,omitempty"`
	OriginalServersV6 []string                      `json:"original_servers_v6,omitempty"`
	OriginalDoH       map[string]dohFlagBackupEntry `json:"original_doh,omitempty"`
}

type physicalAdapterDNSState struct {
	IfIndex       uint32
	InterfaceGUID string
	AdapterName   string
	Description   string
	NameServerV4  []string
	NameServerV6  []string
	ActiveDNS     []string
}

type dnsRecoveryEnv struct {
	stateRoot         registry.Key
	stateSubKey       string
	backupRoot        registry.Key
	backupSubKey      string
	listAdapters      func() ([]physicalAdapterDNSState, error)
	restoreAdapter    func(b adapterDNSBackupEntry) error
	stripAdapterToken func(a physicalAdapterDNSState, keepV4, keepV6 []string, fixV4, fixV6 bool) error
	probeLocalDNS     func(addr string) bool
	restoreNRPT       func() error
	flushDNS          func() error
}

func defaultDNSRecoveryEnv() dnsRecoveryEnv {
	return dnsRecoveryEnv{
		stateRoot:         registry.CURRENT_USER,
		stateSubKey:       regDNSStateKey,
		backupRoot:        registry.CURRENT_USER,
		backupSubKey:      regDNSBackupKey,
		listAdapters:      discoverActivePhysicalAdaptersDNS,
		restoreAdapter:    restoreAdapterBackupNetsh,
		stripAdapterToken: stripAdapterTokensNetsh,
		probeLocalDNS:     ProbeLocalDNSReady,
		restoreNRPT: func() error {
			err := RestoreAutonomousDNS()
			if agErr := CleanupEwwoAGNRPT(); err == nil && agErr != nil {
				err = agErr
			}
			return err
		},
		flushDNS:          FlushDNSResolverCache,
	}
}

// CleanupEwwoAGNRPT removes EwwoNet Antigravity NRPT rules (Comment='EWWONET_AG_NRPT'
// or DisplayName='EwwoNet AG ...') via registry and Windows DnsClient without touching
// unrelated corporate or active external AG Unlocker NRPT entries.
func CleanupEwwoAGNRPT() error {
	removed, regErr := cleanupEwwoAGNRPTInParentCount(registry.LOCAL_MACHINE, nrptPolicyParentPath)
	var psErr error
	if removed > 0 || regErr != nil {
		psScript := fmt.Sprintf(
			"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '%s' -or $_.DisplayName -like 'EwwoNet AG*' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; "+
				"Clear-DnsClientCache -ErrorAction SilentlyContinue",
			ewwoAGNRPTComment,
		)
		psErr = runNRPTPowerShell(psScript)
		_ = FlushDNSResolverCache()
	}
	if regErr != nil {
		return fmt.Errorf("cleanup EwwoNet AG NRPT: %w", regErr)
	}
	if psErr != nil {
		diag.Log("DNS", "CleanupEwwoAGNRPT PowerShell warning (registry cleaned): %v", psErr)
	}
	return nil
}

func cleanupEwwoAGNRPTInParent(root registry.Key, parentPath string) error {
	_, err := cleanupEwwoAGNRPTInParentCount(root, parentPath)
	return err
}

func cleanupEwwoAGNRPTInParentCount(root registry.Key, parentPath string) (int, error) {
	pk, err := registry.OpenKey(root, parentPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	subKeys, err := pk.ReadSubKeyNames(-1)
	_ = pk.Close()
	if err != nil {
		return 0, err
	}
	removed := 0
	var firstErr error
	for _, sub := range subKeys {
		fullPath := parentPath + `\` + sub
		if !isEwwoAGNRPTSubkey(root, fullPath) {
			continue
		}
		if delErr := registry.DeleteKey(root, fullPath); delErr != nil {
			if !errors.Is(delErr, registry.ErrNotExist) && firstErr == nil {
				firstErr = delErr
			}
			continue
		}
		removed++
	}
	return removed, firstErr
}

func isEwwoAGNRPTSubkey(root registry.Key, fullPath string) bool {
	lowPath := strings.ToLower(fullPath)
	if strings.HasSuffix(lowPath, `\{e7700001-4e57-4f4e-9090-000000000001}`) ||
		strings.HasSuffix(lowPath, `\{e7700002-4e57-4f4e-9090-000000000002}`) {
		return true
	}
	k, err := registry.OpenKey(root, fullPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	comment, _, _ := k.GetStringValue("Comment")
	displayName, _, _ := k.GetStringValue("DisplayName")
	return strings.EqualFold(strings.TrimSpace(comment), ewwoAGNRPTComment) ||
		strings.Contains(strings.ToLower(comment), strings.ToLower(ewwoAGNRPTComment)) ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(displayName)), ewwoAGNRPTDisplayPrefix)
}

// SetDNSDirty persists crash-recovery dirty flag under HKCU\Software\Ewwo\EwwoNet\State.
func SetDNSDirty(dirty bool) error {
	if !dirty {
		_ = registry.DeleteKey(registry.CURRENT_USER, regLegacyDNSStateKey)
	}
	return setDNSDirtyFlagAt(registry.CURRENT_USER, regDNSStateKey, dirty)
}

// IsDNSDirty returns true if a previous session left DnsDirty=1 in HKCU\Software\Ewwo\EwwoNet\State.
func IsDNSDirty() bool {
	return isDNSDirtyAt(registry.CURRENT_USER, regDNSStateKey) || isDNSDirtyAt(registry.CURRENT_USER, regLegacyDNSStateKey)
}

func setDNSDirtyFlagAt(root registry.Key, subKey string, dirty bool) error {
	k, _, err := registry.CreateKey(root, subKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	var val uint32
	if dirty {
		val = 1
	}
	return k.SetDWordValue("DnsDirty", val)
}

func isDNSDirtyAt(root registry.Key, subKey string) bool {
	k, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	v, _, err := k.GetIntegerValue("DnsDirty")
	return err == nil && v == 1
}

// IsEwwoNetDNSToken reports whether ip matches one of the local/tunnel DNS tokens
// used by EwwoNet or stale TUN/SmartDNS sessions (127.0.0.1, 198.18.0.2, 127.65.0.53, ::1).
func IsEwwoNetDNSToken(ip string) bool {
	s := strings.TrimSpace(ip)
	if s == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	switch strings.ToLower(s) {
	case "127.0.0.1", "198.18.0.2", "127.65.0.53", "::1":
		return true
	}
	parsed := net.ParseIP(s)
	if parsed == nil {
		return false
	}
	if ip4 := parsed.To4(); ip4 != nil {
		switch ip4.String() {
		case "127.0.0.1", "198.18.0.2", "127.65.0.53":
			return true
		}
		return false
	}
	return parsed.Equal(net.IPv6loopback)
}

func isProtectedAdapter(name, desc string) bool {
	combined := strings.ToLower(strings.TrimSpace(name + " " + desc))
	if combined == "" {
		return false
	}
	for _, tok := range protectedAdapterTokens {
		if strings.Contains(combined, tok) {
			return true
		}
	}
	return false
}

func parseDNSServerList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, tok := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		s := strings.TrimSpace(tok)
		if s == "" {
			continue
		}
		key := strings.ToLower(s)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	return out
}

func filterStaleDNSTokens(servers []string) (kept []string, hadStale bool) {
	seen := make(map[string]struct{}, len(servers))
	for _, raw := range servers {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if IsEwwoNetDNSToken(s) {
			hadStale = true
			continue
		}
		key := strings.ToLower(s)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		kept = append(kept, s)
	}
	return kept, hadStale
}

func hasStaleLoopbackByFamily(servers []string) (hasV4, hasV6 bool) {
	for _, raw := range servers {
		if !IsEwwoNetDNSToken(raw) {
			continue
		}
		s := strings.Trim(strings.TrimSpace(raw), "[]")
		if host, _, err := net.SplitHostPort(raw); err == nil {
			s = strings.Trim(host, "[]")
		}
		if idx := strings.IndexByte(s, '%'); idx >= 0 {
			s = s[:idx]
		}
		if ip := net.ParseIP(s); ip != nil && ip.To4() == nil {
			hasV6 = true
		} else {
			hasV4 = true
		}
	}
	return hasV4, hasV6
}

func adapterHasStaleLoopbackDNS(a physicalAdapterDNSState) bool {
	if isProtectedAdapter(a.AdapterName, a.Description) {
		return false
	}
	if _, staleV4 := filterStaleDNSTokens(a.NameServerV4); staleV4 {
		return true
	}
	if _, staleV6 := filterStaleDNSTokens(a.NameServerV6); staleV6 {
		return true
	}
	v4, v6 := hasStaleLoopbackByFamily(a.ActiveDNS)
	return v4 || v6
}

func nextProbeTxID() uint16 {
	v := uint16(0x4577 + probeTxSeq.Add(1))
	if v == 0 {
		return 0x4577
	}
	return v
}

func buildDNSProbePacket(txID uint16, host string) []byte {
	pkt := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1 standard query
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	for _, label := range strings.Split(strings.Trim(host, "."), ".") {
		if label != "" && len(label) <= 63 {
			pkt = append(append(pkt, byte(len(label))), label...)
		}
	}
	// Root label (0), QTYPE=A (1), QCLASS=IN (1)
	return append(pkt, 0, 0, 1, 0, 1)
}

func isValidDNSProbeResp(resp []byte, txID uint16) bool {
	return len(resp) >= 12 &&
		binary.BigEndian.Uint16(resp[0:2]) == txID &&
		(resp[2]&0x80) != 0
}

func normalizeDNSProbeTarget(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(trimmed); err == nil {
		return trimmed
	}
	cleanIP := strings.Trim(trimmed, "[]")
	if net.ParseIP(cleanIP) != nil {
		return net.JoinHostPort(cleanIP, "53")
	}
	return net.JoinHostPort(trimmed, "53")
}

// ProbeLocalDNSReady sends a real wire-DNS A-query for dns.msftncsi.com over UDP
// (with TCP DNS fallback) and validates the response transaction ID and QR bit.
func ProbeLocalDNSReady(addr string) bool {
	target := normalizeDNSProbeTarget(addr)
	if target == "" {
		return false
	}

	txID := nextProbeTxID()
	pkt := buildDNSProbePacket(txID, dnsProbeHost)

	if c, err := net.DialTimeout("udp", target, 150*time.Millisecond); err == nil {
		_ = c.SetDeadline(time.Now().Add(180 * time.Millisecond))
		buf := make([]byte, 512)
		if _, wErr := c.Write(pkt); wErr == nil {
			if n, rErr := c.Read(buf); rErr == nil && isValidDNSProbeResp(buf[:n], txID) {
				_ = c.Close()
				return true
			}
		}
		_ = c.Close()
	}

	c, err := net.DialTimeout("tcp", target, 150*time.Millisecond)
	if err != nil {
		return false
	}
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(180 * time.Millisecond))
	framed := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(pkt)))
	copy(framed[2:], pkt)

	if _, err = c.Write(framed); err != nil {
		return false
	}
	var lenBuf [2]byte
	if _, err = io.ReadFull(c, lenBuf[:]); err != nil {
		return false
	}
	rLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rLen < 12 || rLen > 4096 {
		return false
	}
	resp := make([]byte, rLen)
	if _, err = io.ReadFull(c, resp); err != nil {
		return false
	}
	return isValidDNSProbeResp(resp, txID)
}

func probeLocalDNSWithRetry(probeFn func() bool, maxWait, interval time.Duration) bool {
	if maxWait <= 0 {
		return probeFn()
	}
	if interval <= 0 {
		interval = 50 * time.Millisecond
	}
	deadline := time.Now().Add(maxWait)
	for {
		if probeFn() {
			return true
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return false
		}
		if rem < interval {
			time.Sleep(rem)
		} else {
			time.Sleep(interval)
		}
	}
}

// WaitForLocalSmartDNS waits up to maxWait for a local DNS listener to answer real wire-DNS queries.
func WaitForLocalSmartDNS(addr string, maxWait time.Duration) bool {
	return probeLocalDNSWithRetry(func() bool { return ProbeLocalDNSReady(addr) }, maxWait, 150*time.Millisecond)
}

// RecoverStaleDNSOnStartup inspects crash-dirty state and physical adapters on startup.
// EwwoNet normally uses clean NRPT without mutating physical NIC DNS; if DnsDirty=1 or any
// non-protected active physical adapter carries stale loopback DNS tokens, this restores backups,
// strips stale tokens via netsh, cleans orphaned NRPT when 127.0.0.1:53 is down, flushes cache,
// and resets DnsDirty=0.
func RecoverStaleDNSOnStartup() (bool, error) {
	return recoverStaleDNSWithEnv(defaultDNSRecoveryEnv())
}

func recoverStaleDNSWithEnv(env dnsRecoveryEnv) (bool, error) {
	dirty := isDNSDirtyAt(env.stateRoot, env.stateSubKey)

	var adapters []physicalAdapterDNSState
	var listErr error
	if env.listAdapters != nil {
		adapters, listErr = env.listAdapters()
		if listErr != nil {
			diag.Log("DNS", "Startup DNS inspection warning: %v", listErr)
		}
	}

	var staleAdapters []physicalAdapterDNSState
	for _, a := range adapters {
		if adapterHasStaleLoopbackDNS(a) {
			staleAdapters = append(staleAdapters, a)
		}
	}

	if !dirty && len(staleAdapters) == 0 {
		return false, listErr
	}

	diag.Log("DNS", "Startup DNS recovery started (dirty=%v stale_adapters=%d)", dirty, len(staleAdapters))

	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	// 1. Restore saved DNSBackup adapter settings (if present) and remove restored backup values.
	hadBackups, backupErr := restoreSavedDNSBackups(env)
	recordErr(backupErr)

	// Re-scan adapters after backup restoration so already-restored NICs do not receive redundant netsh calls.
	if hadBackups && env.listAdapters != nil {
		if refreshed, rErr := env.listAdapters(); rErr == nil {
			adapters = refreshed
		}
	}

	// 2. Strip stale EwwoNet loopback tokens from non-protected physical NICs ONLY when present.
	recordErr(stripStaleAdapterTokens(adapters, env.stripAdapterToken))

	// 3. Remove orphaned EwwoNet NRPT rule if local DNS (127.0.0.1:53) is NOT currently responding.
	if env.probeLocalDNS != nil && !env.probeLocalDNS("127.0.0.1:53") {
		if env.restoreNRPT != nil {
			if nErr := env.restoreNRPT(); nErr != nil {
				diag.Log("DNS", "Startup NRPT cleanup warning: %v", nErr)
				recordErr(nErr)
			}
		}
	}

	// 4. Flush Windows resolver cache and clear DnsDirty flag.
	if env.flushDNS != nil {
		if fErr := env.flushDNS(); fErr != nil {
			diag.Log("DNS", "Startup DNS cache flush warning: %v", fErr)
			recordErr(fErr)
		}
	}
	if firstErr == nil {
		if dErr := setDNSDirtyFlagAt(env.stateRoot, env.stateSubKey, false); dErr != nil {
			recordErr(dErr)
		}
	} else {
		diag.Log("DNS", "Startup DNS recovery incomplete (%v); keeping DnsDirty=true for retry", firstErr)
	}

	return true, firstErr
}

func restoreSavedDNSBackups(env dnsRecoveryEnv) (bool, error) {
	bk, err := registry.OpenKey(env.backupRoot, env.backupSubKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}

	names, err := bk.ReadValueNames(-1)
	if err != nil {
		_ = bk.Close()
		return false, err
	}
	if len(names) == 0 {
		_ = bk.Close()
		_ = registry.DeleteKey(env.backupRoot, env.backupSubKey)
		return false, nil
	}

	hadBackups := false
	allCleared := true
	var firstErr error

	for _, keyName := range names {
		val, _, vErr := bk.GetStringValue(keyName)
		if vErr != nil {
			continue
		}
		if strings.TrimSpace(val) == "" {
			_ = bk.DeleteValue(keyName)
			continue
		}
		hadBackups = true
		entry := parseStoredDNSBackupValue(keyName, val)
		if isProtectedAdapter(entry.AdapterName, "") {
			_ = bk.DeleteValue(keyName)
			continue
		}
		if env.restoreAdapter != nil {
			if rErr := env.restoreAdapter(entry); rErr != nil {
				allCleared = false
				if firstErr == nil {
					firstErr = rErr
				}
				diag.Log("DNS", "Restore DNSBackup entry %s warning: %v", keyName, rErr)
				continue
			}
		}
		if dErr := bk.DeleteValue(keyName); dErr != nil && !errors.Is(dErr, registry.ErrNotExist) {
			allCleared = false
			if firstErr == nil {
				firstErr = dErr
			}
		}
	}

	if allCleared {
		if rem, rErr := bk.ReadValueNames(-1); rErr == nil && len(rem) == 0 {
			_ = bk.Close()
			_ = registry.DeleteKey(env.backupRoot, env.backupSubKey)
			return hadBackups, firstErr
		}
	}
	_ = bk.Close()
	return hadBackups, firstErr
}

func parseStoredDNSBackupValue(keyName, val string) adapterDNSBackupEntry {
	trimmed := strings.TrimSpace(val)
	if strings.HasPrefix(trimmed, "{") {
		var entry adapterDNSBackupEntry
		if err := json.Unmarshal([]byte(trimmed), &entry); err == nil {
			cleanServers, _ := filterStaleDNSTokens(entry.OriginalServers)
			entry.OriginalServers = cleanServers
			if entry.OriginalMode == "" {
				if len(cleanServers) > 0 {
					entry.OriginalMode = "static"
				} else {
					entry.OriginalMode = "dhcp"
				}
			} else if strings.EqualFold(entry.OriginalMode, "static") && len(cleanServers) == 0 {
				entry.OriginalMode = "dhcp"
			}
			cleanV6, _ := filterStaleDNSTokens(entry.OriginalServersV6)
			entry.OriginalServersV6 = cleanV6
			if entry.OriginalModeV6 != "" && strings.EqualFold(entry.OriginalModeV6, "static") && len(cleanV6) == 0 {
				entry.OriginalModeV6 = "dhcp"
			}
			return entry
		}
	}

	if trimmed == "" || strings.EqualFold(trimmed, "dhcp") || IsEwwoNetDNSToken(trimmed) {
		return adapterDNSBackupEntry{
			AdapterName:  keyName,
			OriginalMode: "dhcp",
		}
	}

	cleanServers, _ := filterStaleDNSTokens(parseDNSServerList(trimmed))
	mode := "static"
	if len(cleanServers) == 0 {
		mode = "dhcp"
	}
	return adapterDNSBackupEntry{
		AdapterName:     keyName,
		OriginalMode:    mode,
		OriginalServers: cleanServers,
	}
}

func stripStaleAdapterTokens(
	adapters []physicalAdapterDNSState,
	stripFn func(a physicalAdapterDNSState, keepV4, keepV6 []string, fixV4, fixV6 bool) error,
) error {
	if stripFn == nil {
		return nil
	}
	var firstErr error
	for _, a := range adapters {
		if isProtectedAdapter(a.AdapterName, a.Description) {
			continue
		}
		keepV4, staleV4 := filterStaleDNSTokens(a.NameServerV4)
		keepV6, staleV6 := filterStaleDNSTokens(a.NameServerV6)
		activeV4, activeV6 := hasStaleLoopbackByFamily(a.ActiveDNS)
		fixV4 := staleV4 || activeV4
		fixV6 := staleV6 || activeV6
		if !fixV4 && !fixV6 {
			continue
		}
		if sErr := stripFn(a, keepV4, keepV6, fixV4, fixV6); sErr != nil {
			diag.Log("DNS", "Strip stale DNS tokens failed for %q (if=%d): %v", a.AdapterName, a.IfIndex, sErr)
			if firstErr == nil {
				firstErr = sErr
			}
		} else {
			diag.Log("DNS", "Stripped stale loopback DNS from %q (if=%d v4=%v v6=%v)", a.AdapterName, a.IfIndex, fixV4, fixV6)
		}
	}
	return firstErr
}

func discoverActivePhysicalAdaptersDNS() ([]physicalAdapterDNSState, error) {
	flags := uint32(windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST)
	size := uint32(16384)
	var pinner runtime.Pinner
	defer pinner.Unpin()

	var words []uint64
	const maxAttempts = 5 // initial attempt + up to 4 retries on ERROR_BUFFER_OVERFLOW
	for attempt := 0; attempt < maxAttempts; attempt++ {
		nWords := (uint64(size) + 7) / 8
		if nWords == 0 {
			nWords = 1
		}
		words = make([]uint64, nWords)
		pinner.Pin(&size)
		pinner.Pin(&words[0])
		err := windows.GetAdaptersAddresses(
			windows.AF_UNSPEC,
			flags,
			0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&words[0])),
			&size,
		)
		if err == nil {
			break
		}
		pinner.Unpin()
		if err != windows.ERROR_BUFFER_OVERFLOW || size == 0 || attempt == maxAttempts-1 {
			return nil, err
		}
	}
	if size == 0 || len(words) == 0 {
		return nil, nil
	}

	var out []physicalAdapterDNSState
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&words[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || aa.IfType == 131 {
			continue
		}
		name := windows.UTF16PtrToString(aa.FriendlyName)
		desc := windows.UTF16PtrToString(aa.Description)
		if isProtectedAdapter(name, desc) {
			continue
		}
		guid := strings.TrimSpace(windows.BytePtrToString(aa.AdapterName))
		v4Raw := readInterfaceNameServer(registry.LOCAL_MACHINE, regTcpipInterfacesKey, guid)
		v6Raw := readInterfaceNameServer(registry.LOCAL_MACHINE, regTcpip6InterfacesKey, guid)

		var activeDNS []string
		for dns := aa.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			if dns.Address.Sockaddr == nil {
				continue
			}
			if ip := dns.Address.IP(); ip != nil {
				activeDNS = append(activeDNS, ip.String())
			}
		}

		out = append(out, physicalAdapterDNSState{
			IfIndex:       aa.IfIndex,
			InterfaceGUID: guid,
			AdapterName:   name,
			Description:   desc,
			NameServerV4:  parseDNSServerList(v4Raw),
			NameServerV6:  parseDNSServerList(v6Raw),
			ActiveDNS:     activeDNS,
		})
	}
	return out, nil
}

func readInterfaceNameServer(root registry.Key, parentKey, guid string) string {
	guid = strings.TrimSpace(guid)
	if guid == "" {
		return ""
	}
	k, err := registry.OpenKey(root, parentKey+`\`+guid, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()

	val, _, _ := k.GetStringValue("NameServer")
	return strings.TrimSpace(val)
}

func adapterNetshTarget(ifIndex int, name string) string {
	if ifIndex > 0 {
		return strconv.Itoa(ifIndex)
	}
	return strings.TrimSpace(name)
}

func isAdapterPresentInOS(ifIndex int, name string) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return true // conservative: attempt restore if enumeration fails
	}
	trimmedName := strings.TrimSpace(name)
	for _, iface := range ifaces {
		if ifIndex > 0 && iface.Index == ifIndex {
			return true
		}
		if trimmedName != "" && strings.EqualFold(strings.TrimSpace(iface.Name), trimmedName) {
			return true
		}
	}
	return false
}

func restoreAdapterBackupNetsh(b adapterDNSBackupEntry) error {
	if !isAdapterPresentInOS(b.IfIndex, b.AdapterName) {
		diag.Log("DNS", "Skipping DNSBackup for absent adapter %q (if=%d)", b.AdapterName, b.IfIndex)
		return nil
	}
	target := adapterNetshTarget(b.IfIndex, b.AdapterName)
	if target == "" {
		return fmt.Errorf("missing adapter identifier in DNSBackup")
	}

	var servers []string
	if !strings.EqualFold(b.OriginalMode, "dhcp") {
		servers = b.OriginalServers
	}
	if err := applyNetshDNSServers("ipv4", target, servers); err != nil {
		return err
	}
	if b.OriginalModeV6 != "" {
		var serversV6 []string
		if !strings.EqualFold(b.OriginalModeV6, "dhcp") {
			serversV6 = b.OriginalServersV6
		}
		if errV6 := applyNetshDNSServers("ipv6", target, serversV6); errV6 != nil {
			diag.Log("DNS", "Restore IPv6 DNS warning for %s: %v", b.AdapterName, errV6)
		}
	}
	if len(b.OriginalDoH) > 0 {
		if dohErr := restoreDoHRegistryNative(b); dohErr != nil {
			diag.Log("DNS", "Restore DoH flags warning for %s: %v", b.AdapterName, dohErr)
		}
	}
	return nil
}

func readDoHBackupAt(root registry.Key, ifParamsKey, guid string) map[string]dohFlagBackupEntry {
	guid = strings.TrimSpace(guid)
	if root == 0 || strings.TrimSpace(ifParamsKey) == "" || guid == "" {
		return nil
	}
	doh := make(map[string]dohFlagBackupEntry, len(dohTrackedIPs))
	for _, ip := range dohTrackedIPs {
		subPath := ifParamsKey + `\` + guid + `\DohInterfaceSettings\Doh\` + ip
		k, err := registry.OpenKey(root, subPath, registry.QUERY_VALUE)
		if err != nil {
			doh[ip] = dohFlagBackupEntry{Existed: false}
			continue
		}
		val, _, gErr := k.GetIntegerValue("DohFlags")
		_ = k.Close()
		if gErr == nil {
			doh[ip] = dohFlagBackupEntry{Existed: true, Value: val}
		} else {
			doh[ip] = dohFlagBackupEntry{Existed: false}
		}
	}
	return doh
}

func restoreDoHRegistryNative(b adapterDNSBackupEntry) error {
	return restoreDoHRegistryAt(registry.LOCAL_MACHINE, regDnscacheIfParamsKey, b)
}

func restoreDoHRegistryAt(root registry.Key, ifParamsKey string, b adapterDNSBackupEntry) error {
	guid := strings.TrimSpace(b.InterfaceGUID)
	if root == 0 || strings.TrimSpace(ifParamsKey) == "" || guid == "" {
		return nil
	}
	for _, ip := range dohTrackedIPs {
		subPath := ifParamsKey + `\` + guid + `\DohInterfaceSettings\Doh\` + ip
		orig, has := b.OriginalDoH[ip]
		if has && orig.Existed {
			k, _, err := registry.CreateKey(root, subPath, registry.SET_VALUE)
			if err != nil {
				return err
			}
			sErr := k.SetQWordValue("DohFlags", orig.Value)
			_ = k.Close()
			if sErr != nil {
				return sErr
			}
		} else if k, err := registry.OpenKey(root, subPath, registry.SET_VALUE|registry.QUERY_VALUE); err == nil {
			dErr := k.DeleteValue("DohFlags")
			_ = k.Close()
			if dErr != nil && !errors.Is(dErr, registry.ErrNotExist) {
				return dErr
			}
		}
	}
	return nil
}

func stripAdapterTokensNetsh(a physicalAdapterDNSState, keepV4, keepV6 []string, fixV4, fixV6 bool) error {
	target := adapterNetshTarget(int(a.IfIndex), a.AdapterName)
	if target == "" {
		return fmt.Errorf("missing adapter identifier")
	}
	var firstErr error
	if fixV4 {
		if err := applyNetshDNSServers("ipv4", target, keepV4); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if fixV6 {
		if err := applyNetshDNSServers("ipv6", target, keepV6); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func runNetshDNSCommand(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), netshDNSRecoveryTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "netsh", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func applyNetshDNSServers(proto, target string, servers []string) error {
	if len(servers) == 0 {
		return runNetshDNSCommand("interface", proto, "set", "dnsservers", "name="+target, "source=dhcp")
	}
	if err := runNetshDNSCommand(
		"interface", proto, "set", "dnsservers",
		"name="+target, "source=static",
		"address="+servers[0], "register=none", "validate=no",
	); err != nil {
		return err
	}
	for idx, extraIP := range servers[1:] {
		if err := runNetshDNSCommand(
			"interface", proto, "add", "dnsservers",
			"name="+target, "address="+extraIP,
			fmt.Sprintf("index=%d", idx+2), "validate=no",
		); err != nil {
			return err
		}
	}
	return nil
}
