//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"ewwonet/internal/antigravity"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/diag"
	"ewwonet/internal/sysproxy"
	"ewwonet/internal/tun"
)

const (
	fullExitCleanupTimeout     = 12 * time.Second
	gracefulExitCleanupTimeout = 12 * time.Second
	routeCmdTimeout            = 1500 * time.Millisecond
	errRouteInsufficientBuf    = 122
)

var (
	modCleanupIphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procCleanupGetIpForwardTbl     = modCleanupIphlpapi.NewProc("GetIpForwardTable")
	procCleanupDeleteIpForward     = modCleanupIphlpapi.NewProc("DeleteIpForwardEntry")
	procCleanupGetIpInterfaceEntry = modCleanupIphlpapi.NewProc("GetIpInterfaceEntry")
	procCleanupConvertIfIdxToLuid  = modCleanupIphlpapi.NewProc("ConvertInterfaceIndexToLuid")
)

type cleanupMIBIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

type cleanupEnv struct {
	fullTimeout           time.Duration
	gracefulTimeout       time.Duration
	stopWinDivert         func() error
	disableSystemProxy    func() error
	cleanPortLoopbackEnv  func(proxyPort int) error
	cleanupBackupSubkeys  func()
	cleanupOwnedAGLSProxy func() (bool, error)
	cleanupDeadConflicts  func() error
	removeQUICPolicies    func() error
	restoreAutonomousDNS  func() error
	cleanupEwwoAGNRPT     func() error
	recoverStaleDNS       func() (bool, error)
	clearDNSDirty         func() error
	cleanupOrphanedTun    func() error
	cleanupStaleRoutes    func(ctx context.Context) error
	flushDNSCache         func() error
}

func defaultCleanupEnv() cleanupEnv {
	return cleanupEnv{
		fullTimeout:           fullExitCleanupTimeout,
		gracefulTimeout:       gracefulExitCleanupTimeout,
		stopWinDivert:         desync.StopWinDivertService,
		disableSystemProxy:    sysproxy.DisableSystemProxy,
		cleanPortLoopbackEnv:  cleanLoopbackProxyEnvForPort,
		cleanupBackupSubkeys:  func() { cleanupLeftoverBackupSubkeys(registry.CURRENT_USER) },
		cleanupOwnedAGLSProxy: sysproxy.CleanupOwnedAGLSProxyIfNoExternal,
		cleanupDeadConflicts: func() error {
			_, err := sysproxy.CleanupDeadConflictTails()
			return err
		},
		removeQUICPolicies:   sysproxy.RemoveBrowserQUICPolicies,
		restoreAutonomousDNS: sysproxy.RestoreAutonomousDNS,
		cleanupEwwoAGNRPT:    sysproxy.CleanupEwwoAGNRPT,
		recoverStaleDNS:      sysproxy.RecoverStaleDNSOnStartup,
		clearDNSDirty:        func() error { return sysproxy.SetDNSDirty(false) },
		cleanupOrphanedTun:   tun.CleanupOrphanedWintunAdapters,
		cleanupStaleRoutes:   cleanupEwwoStaleRoutes,
		flushDNSCache:        sysproxy.FlushDNSResolverCache,
	}
}

// RunFullExitCleanup performs a one-shot synchronous cleanup of all EwwoNet OS artifacts
// (WinINet, proxy env vars, owned AG_LS_PROXY, Chromium QuicAllowed policies, NRPT rules,
// stale adapter DNS recovery, orphaned ewwo-tun adapters, stale 198.18.0.*/127.65.71.* routes,
// and Windows DNS resolver cache), bounded strictly by an 8-second watchdog timer.
func RunFullExitCleanup(proxyPort int) error {
	return runFullExitCleanupWithEnv(defaultCleanupEnv(), proxyPort)
}

// RunGracefulExitCleanup performs deterministic clean shutdown restoration of autonomous &
// Antigravity NRPT/DNS rules first (before closing listeners or running secondary steps),
// followed by WinDivert, browser QUIC policies, owned AG_LS_PROXY, WinINet/proxy env vars,
// DnsDirty flag, and Windows DNS resolver cache.
func RunGracefulExitCleanup(proxyPort ...int) error {
	port := 9090
	if len(proxyPort) > 0 && proxyPort[0] > 0 && proxyPort[0] <= 65535 {
		port = proxyPort[0]
	}
	return runGracefulExitCleanupWithEnv(defaultCleanupEnv(), port)
}

func runBoundedCleanup(timeout time.Duration, label string, fn func(ctx context.Context) error) error {
	if timeout <= 0 {
		timeout = fullExitCleanupTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- fn(ctx)
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("%s timed out after %s: %w", label, timeout, ctx.Err())
	}
}

func runFullExitCleanupWithEnv(env cleanupEnv, proxyPort int) error {
	return runBoundedCleanup(env.fullTimeout, "full exit cleanup", func(ctx context.Context) error {
		var firstErr error
		dnsClean := true
		recordErr := func(step string, err error) {
			if err != nil {
				diag.Log("CLEANUP", "%s warning: %v", step, err)
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", step, err)
				}
			}
		}

		if ctx.Err() == nil && env.stopWinDivert != nil {
			recordErr("StopWinDivertService", env.stopWinDivert())
		}
		if ctx.Err() == nil && env.disableSystemProxy != nil {
			recordErr("DisableSystemProxy", env.disableSystemProxy())
		}
		if ctx.Err() == nil && env.cleanupBackupSubkeys != nil {
			env.cleanupBackupSubkeys()
		}
		if ctx.Err() == nil && proxyPort > 0 && env.cleanPortLoopbackEnv != nil {
			recordErr("cleanLoopbackProxyEnvForPort", env.cleanPortLoopbackEnv(proxyPort))
		}
		if ctx.Err() == nil && env.cleanupOwnedAGLSProxy != nil {
			if _, err := env.cleanupOwnedAGLSProxy(); err != nil {
				recordErr("CleanupOwnedAGLSProxyIfNoExternal", err)
			}
		}
		if ctx.Err() == nil && env.cleanupDeadConflicts != nil {
			recordErr("CleanupDeadConflictTails", env.cleanupDeadConflicts())
		}
		if ctx.Err() == nil && env.removeQUICPolicies != nil {
			recordErr("RemoveBrowserQUICPolicies", env.removeQUICPolicies())
		}
		if ctx.Err() == nil && env.restoreAutonomousDNS != nil {
			if err := env.restoreAutonomousDNS(); err != nil {
				dnsClean = false
				recordErr("RestoreAutonomousDNS", err)
			}
		}
		if ctx.Err() == nil && env.cleanupEwwoAGNRPT != nil {
			if err := env.cleanupEwwoAGNRPT(); err != nil {
				dnsClean = false
				recordErr("CleanupEwwoAGNRPT", err)
			}
		}
		if ctx.Err() == nil && env.recoverStaleDNS != nil {
			if _, err := env.recoverStaleDNS(); err != nil {
				dnsClean = false
				recordErr("RecoverStaleDNSOnStartup", err)
			}
		}
		if dnsClean && ctx.Err() == nil && env.clearDNSDirty != nil {
			recordErr("SetDNSDirty(false)", env.clearDNSDirty())
		}
		if ctx.Err() == nil && env.cleanupOrphanedTun != nil {
			recordErr("CleanupOrphanedWintunAdapters", env.cleanupOrphanedTun())
		}
		if ctx.Err() == nil && env.cleanupStaleRoutes != nil {
			recordErr("cleanupEwwoStaleRoutes", env.cleanupStaleRoutes(ctx))
		}
		if ctx.Err() == nil && env.flushDNSCache != nil {
			recordErr("FlushDNSResolverCache", env.flushDNSCache())
		}

		if ctx.Err() != nil && firstErr == nil {
			return ctx.Err()
		}
		return firstErr
	})
}

func runGracefulExitCleanupWithEnv(env cleanupEnv, proxyPort ...int) error {
	port := 9090
	if len(proxyPort) > 0 && proxyPort[0] > 0 && proxyPort[0] <= 65535 {
		port = proxyPort[0]
	}
	return runBoundedCleanup(env.gracefulTimeout, "graceful exit cleanup", func(ctx context.Context) error {
		var firstErr error
		dnsClean := true
		recordErr := func(step string, err error) {
			if err != nil {
				diag.Log("CLEANUP", "%s warning: %v", step, err)
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", step, err)
				}
			}
		}

		// Restore OS DNS and NRPT FIRST so a slow secondary cleanup step can never leave
		// physical NICs stranded on 127.0.0.1 / ::1.
		if ctx.Err() == nil && env.restoreAutonomousDNS != nil {
			if err := env.restoreAutonomousDNS(); err != nil {
				dnsClean = false
				recordErr("RestoreAutonomousDNS", err)
			}
		}
		if ctx.Err() == nil && env.cleanupEwwoAGNRPT != nil {
			if err := env.cleanupEwwoAGNRPT(); err != nil {
				dnsClean = false
				recordErr("CleanupEwwoAGNRPT", err)
			}
		}
		if ctx.Err() == nil && env.stopWinDivert != nil {
			recordErr("StopWinDivertService", env.stopWinDivert())
		}
		if ctx.Err() == nil && env.removeQUICPolicies != nil {
			recordErr("RemoveBrowserQUICPolicies", env.removeQUICPolicies())
		}
		if ctx.Err() == nil && env.cleanupOwnedAGLSProxy != nil {
			if _, err := env.cleanupOwnedAGLSProxy(); err != nil {
				recordErr("CleanupOwnedAGLSProxyIfNoExternal", err)
			}
		}
		if ctx.Err() == nil && env.cleanPortLoopbackEnv != nil {
			recordErr("cleanLoopbackProxyEnvForPort", env.cleanPortLoopbackEnv(port))
		}
		if ctx.Err() == nil && env.disableSystemProxy != nil {
			recordErr("DisableSystemProxy", env.disableSystemProxy())
		}
		if ctx.Err() == nil && env.cleanupBackupSubkeys != nil {
			env.cleanupBackupSubkeys()
		}
		if dnsClean && ctx.Err() == nil && env.clearDNSDirty != nil {
			recordErr("SetDNSDirty(false)", env.clearDNSDirty())
		}
		if ctx.Err() == nil && env.flushDNSCache != nil {
			recordErr("FlushDNSResolverCache", env.flushDNSCache())
		}

		if ctx.Err() != nil && firstErr == nil {
			return ctx.Err()
		}
		return firstErr
	})
}

func resolveCleanupProxyPort(configFlag, exeDir string, proxyPortFlag int) int {
	if proxyPortFlag > 0 && proxyPortFlag <= 65535 {
		return proxyPortFlag
	}
	cfgPath := filepath.Join(exeDir, "ewwonet_config.json")
	if strings.TrimSpace(configFlag) != "" {
		cfgPath = configFlag
	}
	// Read config strictly read-only so --cleanup never creates ewwonet_config.json if absent.
	if raw, err := os.ReadFile(cfgPath); err == nil {
		var partial struct {
			ProxyPort int `json:"proxy_port"`
		}
		if json.Unmarshal(raw, &partial) == nil && partial.ProxyPort > 0 && partial.ProxyPort <= 65535 {
			return partial.ProxyPort
		}
	}
	return config.DefaultConfig().ProxyPort
}

func cleanLoopbackProxyEnvForPort(proxyPort int) error {
	return cleanLoopbackProxyEnvInKey(registry.CURRENT_USER, `Environment`, proxyPort, true)
}

func cleanLoopbackProxyEnvInKey(root registry.Key, subKey string, proxyPort int, notify bool) error {
	if proxyPort <= 0 || proxyPort > 65535 {
		return nil
	}
	k, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()

	names, err := k.ReadValueNames(-1)
	if err != nil {
		return err
	}
	changed := false
	for _, name := range names {
		lower := strings.ToLower(strings.TrimSpace(name))
		switch lower {
		case "http_proxy", "https_proxy", "all_proxy", "ag_ls_proxy":
			val, _, gErr := k.GetStringValue(name)
			if gErr == nil && matchesLoopbackPort(val, proxyPort) {
				if dErr := k.DeleteValue(name); dErr == nil {
					changed = true
				}
			}
		case "no_proxy":
			val, _, gErr := k.GetStringValue(name)
			if gErr == nil && strings.TrimSpace(val) == sysproxy.DefaultNoProxy {
				if dErr := k.DeleteValue(name); dErr == nil {
					changed = true
				}
			}
		}
	}
	if changed && notify {
		antigravity.BroadcastEnvironmentChange()
	}
	return nil
}

func deleteRegistryTree(root registry.Key, subKey string) {
	k, err := registry.OpenKey(root, subKey, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	children, err := k.ReadSubKeyNames(-1)
	_ = k.Close()
	if err == nil {
		for _, child := range children {
			deleteRegistryTree(root, subKey+`\`+child)
		}
	}
	_ = registry.DeleteKey(root, subKey)
}

func cleanupLeftoverBackupSubkeys(root registry.Key) {
	if root == 0 {
		return
	}
	for _, subKey := range []string{
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings\EwwoNetBackup`,
		`Environment\EwwoNetBackup`,
		`Software\UpDate0909\EwwoNet`,
	} {
		deleteRegistryTree(root, subKey)
	}
	_ = registry.DeleteKey(root, `Software\UpDate0909`)
}

func matchesLoopbackPort(raw string, targetPort int) bool {
	if targetPort <= 0 {
		return false
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "http://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host != "127.0.0.1" && host != "localhost" && host != "::1" && !strings.HasPrefix(host, "127.") {
		return false
	}
	port, convErr := strconv.Atoi(u.Port())
	return convErr == nil && port == targetPort
}

func cleanupIPv4FromDWORD(v uint32) net.IP {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3]).To4()
}

func isEwwoStaleRoute(destIP, maskIP, nextHopIP net.IP) bool {
	d4 := destIP.To4()
	nh4 := nextHopIP.To4()
	_ = maskIP
	if d4 != nil {
		if d4[0] == 198 && d4[1] == 18 && (d4[2] == 0 || d4[2] == 1) {
			return true
		}
		if d4[0] == 127 && d4[1] == 65 {
			return true
		}
		if d4[0] == 127 && d4[1] == 0 && d4[2] == 0 && d4[3] == 53 {
			return true
		}
	}
	if nh4 != nil {
		if nh4[0] == 198 && nh4[1] == 18 && (nh4[2] == 0 || nh4[2] == 1) {
			return true
		}
		if nh4[0] == 127 && nh4[1] == 65 {
			return true
		}
	}
	return false
}

func isEwwoStaleBypassRow(destIP, maskIP, nextHopIP net.IP, proto, metric, ifaceMetric uint32) bool {
	if proto != 3 { // MIB_IPPROTO_NETMGMT + EwwoNet bypass metric 1 (+ ifaceMetric in MIB_IPFORWARDROW)
		return false
	}
	if metric != 1 && !(ifaceMetric > 0 && metric == 1+ifaceMetric) {
		return false
	}
	d4 := destIP.To4()
	m4 := maskIP.To4()
	nh4 := nextHopIP.To4()
	if d4 == nil || m4 == nil || nh4 == nil || !m4.Equal(net.IPv4(255, 255, 255, 255)) {
		return false
	}
	if d4.Equal(net.IPv4zero) || nh4.Equal(net.IPv4zero) || d4.Equal(nh4) {
		return false
	}
	if d4.IsLoopback() || d4.IsMulticast() || d4.IsLinkLocalUnicast() || d4.IsPrivate() || d4.Equal(net.IPv4bcast) {
		return false
	}
	return true
}

func cleanupInterfaceIPv4Metric(ifIndex uint32) uint32 {
	if ifIndex == 0 || procCleanupGetIpInterfaceEntry.Find() != nil || procCleanupConvertIfIdxToLuid.Find() != nil {
		return 0
	}
	var luid uint64
	if r, _, _ := procCleanupConvertIfIdxToLuid.Call(uintptr(ifIndex), uintptr(unsafe.Pointer(&luid))); r != 0 || luid == 0 {
		return 0
	}
	var ifRow windows.MibIpInterfaceRow
	ifRow.Family = windows.AF_INET
	ifRow.InterfaceLuid = luid
	if r, _, _ := procCleanupGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow))); r != 0 {
		return 0
	}
	return ifRow.Metric
}

func buildRouteDeleteArgs(destIP, maskIP, nextHopIP net.IP) []string {
	args := []string{"delete", destIP.String()}
	if mask4 := maskIP.To4(); mask4 != nil {
		args = append(args, "mask", mask4.String())
	}
	if nh4 := nextHopIP.To4(); nh4 != nil && !nh4.Equal(net.IPv4zero) {
		args = append(args, nh4.String())
	}
	return args
}

func cleanupEwwoStaleRoutes(ctx context.Context) error {
	if procCleanupGetIpForwardTbl.Find() != nil {
		return nil
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()

	var size uint32
	pinner.Pin(&size)
	ret, _, _ := procCleanupGetIpForwardTbl.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if ret != errRouteInsufficientBuf && ret != 0 {
		return fmt.Errorf("GetIpForwardTable size query failed: %d", ret)
	}
	if size < 4 {
		return nil
	}

	var words []uint64
	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		nWords := (uint64(size) + 7) / 8
		if nWords == 0 {
			nWords = 1
		}
		words = make([]uint64, nWords)
		pinner.Pin(&words[0])
		ret, _, _ = procCleanupGetIpForwardTbl.Call(uintptr(unsafe.Pointer(&words[0])), uintptr(unsafe.Pointer(&size)), 0)
		if ret == 0 {
			break
		}
		pinner.Unpin()
		if ret != errRouteInsufficientBuf || size < 4 || attempt == maxAttempts-1 {
			return fmt.Errorf("GetIpForwardTable failed: %d", ret)
		}
		pinner.Pin(&size)
	}
	bufLen := uintptr(len(words)) * 8
	if bufLen < 4 {
		return nil
	}
	basePtr := unsafe.Pointer(&words[0])
	numEntries := *(*uint32)(basePtr)
	rowSize := unsafe.Sizeof(cleanupMIBIPForwardRow{})
	maxRows := (bufLen - 4) / rowSize
	if uintptr(numEntries) > maxRows {
		numEntries = uint32(maxRows)
	}
	base := unsafe.Add(basePtr, 4)

	var staleRows []cleanupMIBIPForwardRow
	ifMetrics := make(map[uint32]uint32, 4)
	for i := uint32(0); i < numEntries; i++ {
		row := *(*cleanupMIBIPForwardRow)(unsafe.Add(base, uintptr(i)*rowSize))
		destIP := cleanupIPv4FromDWORD(row.ForwardDest)
		maskIP := cleanupIPv4FromDWORD(row.ForwardMask)
		nhIP := cleanupIPv4FromDWORD(row.ForwardNextHop)
		ifMetric, ok := ifMetrics[row.ForwardIfIndex]
		if !ok {
			ifMetric = cleanupInterfaceIPv4Metric(row.ForwardIfIndex)
			ifMetrics[row.ForwardIfIndex] = ifMetric
		}
		if isEwwoStaleRoute(destIP, maskIP, nhIP) || isEwwoStaleBypassRow(destIP, maskIP, nhIP, row.ForwardProto, row.ForwardMetric1, ifMetric) {
			staleRows = append(staleRows, row)
		}
	}
	if len(staleRows) == 0 {
		return nil
	}

	canWinAPIDel := procCleanupDeleteIpForward.Find() == nil
	var firstErr error
	for i := range staleRows {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		row := staleRows[i]
		if canWinAPIDel {
			var delPinner runtime.Pinner
			delPinner.Pin(&row)
			r, _, _ := procCleanupDeleteIpForward.Call(uintptr(unsafe.Pointer(&row)))
			delPinner.Unpin()
			if r == 0 {
				continue
			}
		}
		destIP := cleanupIPv4FromDWORD(row.ForwardDest)
		maskIP := cleanupIPv4FromDWORD(row.ForwardMask)
		nhIP := cleanupIPv4FromDWORD(row.ForwardNextHop)
		args := buildRouteDeleteArgs(destIP, maskIP, nhIP)
		cmdCtx, cancel := context.WithTimeout(ctx, routeCmdTimeout)
		cmd := exec.CommandContext(cmdCtx, "route", args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("route %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return firstErr
}
