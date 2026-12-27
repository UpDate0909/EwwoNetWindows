//go:build windows

package sysproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"ewwonet/internal/config"
	"ewwonet/internal/diag"
)

const (
	// DefaultProxyBypass is the WinINet bypass list preserving local, LAN, ZennoLab control-plane, and Russian domestic traffic.
	// Note: bare "::1" is omitted because WinHttpOpen rejects unbracketed IPv6 tokens with ERROR_INVALID_PARAMETER (87); "[::1]" is kept.
	DefaultProxyBypass = "<local>;localhost;*.localhost;127.0.0.1;127.*;[::1];0.0.0.0;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;*.local;*.ru;*.su;*.xn--p1ai;*.gosuslugi.ru;*.sberbank.ru;*.tbank.ru;ya.ru;*.ya.ru;vk.com;*.vk.com;mail.ru;*.mail.ru;dzen.ru;*.dzen.ru;zennolab.com;*.zennolab.com;zenno.services;*.zenno.services;zenno.club;*.zenno.club"

	// DefaultNoProxy is the standard NO_PROXY environment variable list matching DefaultProxyBypass.
	DefaultNoProxy = "localhost,.localhost,*.localhost,127.0.0.1,127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1,[::1],0.0.0.0,.local,.ru,.su,.xn--p1ai,.gosuslugi.ru,.sberbank.ru,.tbank.ru,ya.ru,.ya.ru,vk.com,.vk.com,mail.ru,.mail.ru,dzen.ru,.dzen.ru,zennolab.com,.zennolab.com,*.zennolab.com,zenno.services,.zenno.services,*.zenno.services,zenno.club,.zenno.club,*.zenno.club"

	internetSettingsKeyPath    = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	internetConnectionsKeyPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections`
	hkcuEnvironmentKeyPath     = `Environment`
	ntCurrentVersionKeyPath    = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

	internetOptionRefresh             = 37
	internetOptionSettingsChanged     = 39
	internetOptionPerConnectionOption = 75

	internetPerConnFlags       = 1
	internetPerConnProxyServer = 2
	internetPerConnProxyBypass = 3

	proxyTypeDirect = 0x00000001
	proxyTypeProxy  = 0x00000002

	connBlobVersion = 70

	hwndBroadcast   = 0xffff
	wmSettingChange = 0x001a
	smtoAbortIfHung = 0x0002
)

var managedEnvVarNames = []string{
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"NO_PROXY",
	"http_proxy",
	"https_proxy",
	"no_proxy",
}

var legacyCleanupEnvVars = []string{
	"ALL_PROXY",
	"all_proxy",
}

var (
	modWinINet              = syscall.NewLazyDLL("wininet.dll")
	modUser32               = syscall.NewLazyDLL("user32.dll")
	procInternetSetOptionW  = modWinINet.NewProc("InternetSetOptionW")
	procSendMessageTimeoutW = modUser32.NewProc("SendMessageTimeoutW")

	proxyMu sync.Mutex
)

// internetPerConnOption matches Windows INTERNET_PER_CONN_OPTIONW on 64-bit Windows.
type internetPerConnOption struct {
	dwOption uint32
	_        uint32
	value    uint64
}

// internetPerConnOptionList matches Windows INTERNET_PER_CONN_OPTION_LISTW on 64-bit Windows.
type internetPerConnOptionList struct {
	dwSize        uint32
	_             uint32
	pszConnection *uint16
	dwOptionCount uint32
	dwOptionError uint32
	pOptions      uintptr
}

// ApplyProxyState synchronizes WinINet system proxy and HKCU\Environment variables to cfg.
// Broadcasts WM_SETTINGCHANGE ONLY when HKCU\Environment proxy variables actually changed.
func ApplyProxyState(cfg config.AppConfig) error {
	proxyMu.Lock()
	defer proxyMu.Unlock()

	port := cfg.ProxyPort
	if port <= 0 || port > 65535 {
		port = 9090
	}

	enableWinINet := cfg.MasterEnabled && cfg.ProxyBrowsers
	winINetChanged, winErr := applyWinINetStateToKeys(
		registry.CURRENT_USER,
		internetSettingsKeyPath,
		internetConnectionsKeyPath,
		enableWinINet,
		port,
		true,
	)
	if winINetChanged && winErr == nil {
		diag.Log("SYSPROXY", "WinINet proxy updated (enabled=%v port=%d)", enableWinINet, port)
	}

	desiredEnv := DesiredEnvVars(cfg)
	envChanged, envErr := syncEnvVarsInKey(registry.CURRENT_USER, hkcuEnvironmentKeyPath, desiredEnv)
	if envErr == nil && envChanged {
		broadcastEnvironmentChange()
		diag.Log("SYSPROXY", "HKCU Environment proxy variables updated (enabled=%v port=%d)", cfg.MasterEnabled && cfg.ProxyApps, port)
	}

	if winErr != nil {
		return winErr
	}
	return envErr
}

// DisableSystemProxy cleanly disables WinINet proxy (PROXY_TYPE_DIRECT + ProxyEnable=0)
// and removes EwwoNet proxy environment variables from HKCU\Environment.
func DisableSystemProxy() error {
	proxyMu.Lock()
	defer proxyMu.Unlock()

	winChanged, winErr := applyWinINetStateToKeys(
		registry.CURRENT_USER,
		internetSettingsKeyPath,
		internetConnectionsKeyPath,
		false,
		0,
		true,
	)
	if winChanged && winErr == nil {
		diag.Log("SYSPROXY", "WinINet proxy disabled")
	}

	envChanged, envErr := syncEnvVarsInKey(registry.CURRENT_USER, hkcuEnvironmentKeyPath, nil)
	if envErr == nil && envChanged {
		broadcastEnvironmentChange()
		diag.Log("SYSPROXY", "HKCU Environment proxy variables cleared")
	}

	if winErr != nil {
		return winErr
	}
	return envErr
}

// IsSystemProxyEnabled reads HKCU Internet Settings and reports whether WinINet proxy is enabled and its server string.
func IsSystemProxyEnabled() (bool, string) {
	return isSystemProxyEnabledInKey(registry.CURRENT_USER, internetSettingsKeyPath)
}

func isSystemProxyEnabledInKey(root registry.Key, subKey string) (bool, string) {
	k, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE)
	if err != nil {
		return false, ""
	}
	defer k.Close()

	val, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil {
		return false, ""
	}
	srv, _, _ := k.GetStringValue("ProxyServer")
	return val != 0, strings.TrimSpace(srv)
}

// GetWindowsBuildNumber returns the Windows OS build number from HKLM CurrentBuildNumber (0 on failure).
func GetWindowsBuildNumber() int {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, ntCurrentVersionKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return 0
	}
	defer k.Close()

	for _, name := range []string{"CurrentBuildNumber", "CurrentBuild"} {
		raw, _, err := k.GetStringValue(name)
		if err != nil {
			continue
		}
		if n, convErr := strconv.Atoi(strings.TrimSpace(raw)); convErr == nil && n > 0 {
			return n
		}
	}
	return 0
}

// DesiredEnvVars computes the exact HKCU\Environment proxy variables expected for cfg.
func DesiredEnvVars(cfg config.AppConfig) map[string]string {
	if !cfg.MasterEnabled || !cfg.ProxyApps {
		return map[string]string{}
	}
	port := cfg.ProxyPort
	if port <= 0 || port > 65535 {
		port = 9090
	}
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	return map[string]string{
		"HTTP_PROXY":  proxyURL,
		"HTTPS_PROXY": proxyURL,
		"NO_PROXY":    DefaultNoProxy,
		"http_proxy":  proxyURL,
		"https_proxy": proxyURL,
		"no_proxy":    DefaultNoProxy,
	}
}

// BuildConnectionSettingsBlob encodes a Windows DefaultConnectionSettings / SavedLegacySettings binary blob.
func BuildConnectionSettingsBlob(enabled bool, proxyServer, proxyBypass string, counter uint32) []byte {
	if counter == 0 {
		counter = 5
	}
	flags := uint32(proxyTypeDirect)
	var srvBytes, bypassBytes []byte
	if enabled {
		flags = proxyTypeDirect | proxyTypeProxy
		srvBytes = []byte(proxyServer)
		bypassBytes = []byte(proxyBypass)
	}

	total := 12 + 4 + len(srvBytes) + 4 + len(bypassBytes) + 4 + 32
	buf := make([]byte, total)
	off := 0

	binary.LittleEndian.PutUint32(buf[off:off+4], connBlobVersion)
	off += 4
	binary.LittleEndian.PutUint32(buf[off:off+4], counter)
	off += 4
	binary.LittleEndian.PutUint32(buf[off:off+4], flags)
	off += 4

	binary.LittleEndian.PutUint32(buf[off:off+4], uint32(len(srvBytes)))
	off += 4
	copy(buf[off:], srvBytes)
	off += len(srvBytes)

	binary.LittleEndian.PutUint32(buf[off:off+4], uint32(len(bypassBytes)))
	off += 4
	copy(buf[off:], bypassBytes)
	off += len(bypassBytes)

	binary.LittleEndian.PutUint32(buf[off:off+4], 0) // PAC URL length = 0
	return buf
}

// ParseConnectionSettingsBlob decodes a Windows DefaultConnectionSettings binary blob.
func ParseConnectionSettingsBlob(blob []byte) (enabled bool, proxyServer, proxyBypass string, counter uint32, ok bool) {
	if len(blob) < 24 {
		return false, "", "", 0, false
	}
	ver := binary.LittleEndian.Uint32(blob[0:4])
	if ver != connBlobVersion {
		return false, "", "", 0, false
	}
	counter = binary.LittleEndian.Uint32(blob[4:8])
	flags := binary.LittleEndian.Uint32(blob[8:12])
	enabled = (flags & proxyTypeProxy) != 0

	off := 12
	readStr := func() (string, bool) {
		if off+4 > len(blob) {
			return "", false
		}
		n := int(binary.LittleEndian.Uint32(blob[off : off+4]))
		off += 4
		if n < 0 || off+n > len(blob) {
			return "", false
		}
		s := string(blob[off : off+n])
		off += n
		return s, true
	}

	srv, ok1 := readStr()
	if !ok1 {
		return false, "", "", 0, false
	}
	bypass, ok2 := readStr()
	if !ok2 {
		return false, "", "", 0, false
	}
	return enabled, srv, bypass, counter, true
}

func isEwwoLoopbackServer(srv string) bool {
	s := strings.ToLower(strings.TrimSpace(srv))
	return strings.HasPrefix(s, "127.0.0.1:") || strings.HasPrefix(s, "http=127.0.0.1:")
}

func isEwwoPACURL(pac string) bool {
	s := strings.ToLower(strings.TrimSpace(pac))
	return s == "" || strings.Contains(s, "127.0.0.1:")
}

func hasBackupKey(root registry.Key, backupPath string) bool {
	k, err := registry.OpenKey(root, backupPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	marker, _, err := k.GetIntegerValue("HasBackup")
	return err == nil && marker == 1
}

func saveWinINetBackup(
	root registry.Key,
	backupPath string,
	settingsKey, connKey registry.Key,
	connOK bool,
) {
	bk, _, err := registry.CreateKey(root, backupPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return
	}
	defer bk.Close()

	if val, _, gErr := settingsKey.GetIntegerValue("ProxyEnable"); gErr == nil {
		_ = bk.SetDWordValue("HasProxyEnable", 1)
		_ = bk.SetDWordValue("ProxyEnable", uint32(val))
	} else {
		_ = bk.SetDWordValue("HasProxyEnable", 0)
	}

	for _, name := range []string{"ProxyServer", "ProxyOverride", "AutoConfigURL"} {
		if val, _, gErr := settingsKey.GetStringValue(name); gErr == nil {
			_ = bk.SetDWordValue("Has"+name, 1)
			_ = bk.SetStringValue(name, val)
		} else {
			_ = bk.SetDWordValue("Has"+name, 0)
		}
	}

	if connOK {
		for _, bname := range []string{"DefaultConnectionSettings", "SavedLegacySettings"} {
			if raw, _, gErr := connKey.GetBinaryValue(bname); gErr == nil {
				_ = bk.SetDWordValue("Has"+bname, 1)
				_ = bk.SetBinaryValue(bname, raw)
			} else {
				_ = bk.SetDWordValue("Has"+bname, 0)
			}
		}
	}
	_ = bk.SetDWordValue("HasBackup", 1)
}

func restoreWinINetBackup(
	root registry.Key,
	backupPath string,
	settingsKey, connKey registry.Key,
	connOK bool,
) (restoredEnable bool, restoredServer, restoredBypass string, ok bool) {
	bk, err := registry.OpenKey(root, backupPath, registry.QUERY_VALUE)
	if err != nil {
		return false, "", "", false
	}
	marker, _, mErr := bk.GetIntegerValue("HasBackup")
	if mErr != nil || marker != 1 {
		_ = bk.Close()
		_ = registry.DeleteKey(root, backupPath)
		return false, "", "", false
	}

	if has, _, err := bk.GetIntegerValue("HasProxyEnable"); err == nil && has == 1 {
		if val, _, vErr := bk.GetIntegerValue("ProxyEnable"); vErr == nil {
			_ = settingsKey.SetDWordValue("ProxyEnable", uint32(val))
			restoredEnable = val != 0
		}
	} else {
		_ = settingsKey.SetDWordValue("ProxyEnable", 0)
	}

	for _, name := range []string{"ProxyServer", "ProxyOverride", "AutoConfigURL"} {
		if has, _, err := bk.GetIntegerValue("Has" + name); err == nil && has == 1 {
			if val, _, vErr := bk.GetStringValue(name); vErr == nil {
				_ = settingsKey.SetStringValue(name, val)
				if name == "ProxyServer" {
					restoredServer = val
				} else if name == "ProxyOverride" {
					restoredBypass = val
				}
			}
		} else {
			_ = settingsKey.DeleteValue(name)
		}
	}

	if connOK {
		for _, bname := range []string{"DefaultConnectionSettings", "SavedLegacySettings"} {
			if has, _, err := bk.GetIntegerValue("Has" + bname); err == nil && has == 1 {
				if raw, _, vErr := bk.GetBinaryValue(bname); vErr == nil {
					_ = connKey.SetBinaryValue(bname, raw)
				}
			}
		}
	}

	_ = bk.Close()
	_ = registry.DeleteKey(root, backupPath)
	return restoredEnable, restoredServer, restoredBypass, true
}

func applyWinINetStateToKeys(root registry.Key, settingsPath, connectionsPath string, enable bool, port int, notifyOS bool) (bool, error) {
	settingsKey, _, err := registry.CreateKey(root, settingsPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, fmt.Errorf("open %s: %w", settingsPath, err)
	}
	defer settingsKey.Close()

	connKey, _, connErr := registry.CreateKey(root, connectionsPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if connErr == nil {
		defer connKey.Close()
	}

	backupPath := settingsPath + `\EwwoNetBackup`

	curEnable, _, _ := settingsKey.GetIntegerValue("ProxyEnable")
	curServer, _, srvErr := settingsKey.GetStringValue("ProxyServer")
	curOverride, _, ovrErr := settingsKey.GetStringValue("ProxyOverride")
	curAutoConfigURL, _, autoErr := settingsKey.GetStringValue("AutoConfigURL")

	var curCounter uint32 = 4
	var blobEnabled, blobExists, blobOK bool
	var blobServer, blobBypass string
	var legacyEnabled, legacyExists, legacyOK bool
	var legacyServer, legacyBypass string
	if connErr == nil {
		if rawBlob, _, bErr := connKey.GetBinaryValue("DefaultConnectionSettings"); bErr == nil {
			blobExists = true
			blobEnabled, blobServer, blobBypass, curCounter, blobOK = ParseConnectionSettingsBlob(rawBlob)
		}
		if rawLegacy, _, lErr := connKey.GetBinaryValue("SavedLegacySettings"); lErr == nil {
			legacyExists = true
			legacyEnabled, legacyServer, legacyBypass, _, legacyOK = ParseConnectionSettingsBlob(rawLegacy)
		}
	}

	if enable {
		desiredServer := fmt.Sprintf("127.0.0.1:%d", port)
		if curEnable == 1 &&
			srvErr == nil && curServer == desiredServer &&
			ovrErr == nil && curOverride == DefaultProxyBypass &&
			(autoErr != nil || curAutoConfigURL == "") &&
			blobOK && blobEnabled && blobServer == desiredServer && blobBypass == DefaultProxyBypass &&
			legacyOK && legacyEnabled && legacyServer == desiredServer && legacyBypass == DefaultProxyBypass {
			return false, nil
		}

		if !hasBackupKey(root, backupPath) {
			hasUserProxy := (autoErr == nil && strings.TrimSpace(curAutoConfigURL) != "") ||
				(srvErr == nil && strings.TrimSpace(curServer) != "" && !isEwwoLoopbackServer(curServer)) ||
				(ovrErr == nil && strings.TrimSpace(curOverride) != "" && curOverride != DefaultProxyBypass) ||
				(blobOK && blobEnabled && !isEwwoLoopbackServer(blobServer)) ||
				(legacyOK && legacyEnabled && !isEwwoLoopbackServer(legacyServer))
			if hasUserProxy {
				saveWinINetBackup(root, backupPath, settingsKey, connKey, connErr == nil)
			}
		}

		if autoErr == nil {
			_ = settingsKey.DeleteValue("AutoConfigURL")
		}
		if err := settingsKey.SetDWordValue("ProxyEnable", 1); err != nil {
			return false, fmt.Errorf("set ProxyEnable=1: %w", err)
		}
		if err := settingsKey.SetStringValue("ProxyServer", desiredServer); err != nil {
			return false, fmt.Errorf("set ProxyServer: %w", err)
		}
		if err := settingsKey.SetStringValue("ProxyOverride", DefaultProxyBypass); err != nil {
			return false, fmt.Errorf("set ProxyOverride: %w", err)
		}

		nextCounter := curCounter + 1
		if nextCounter < 5 {
			nextCounter = 5
		}
		blob := BuildConnectionSettingsBlob(true, desiredServer, DefaultProxyBypass, nextCounter)
		if connErr == nil {
			_ = connKey.SetBinaryValue("DefaultConnectionSettings", blob)
			_ = connKey.SetBinaryValue("SavedLegacySettings", blob)
		}

		if notifyOS {
			applyWinINetPerConnOption(true, desiredServer, DefaultProxyBypass)
			refreshWinINetOptions()
		}
		return true, nil
	}

	// Disable path: restore pre-existing user WinINet settings if backed up.
	if hasBackupKey(root, backupPath) {
		restEnable, restSrv, restBypass, restored := restoreWinINetBackup(root, backupPath, settingsKey, connKey, connErr == nil)
		if restored {
			if notifyOS {
				applyWinINetPerConnOption(restEnable, restSrv, restBypass)
				refreshWinINetOptions()
			}
			return true, nil
		}
	}

	// Disable path without backup: skip only if already completely clean.
	blobClean := !blobExists || (blobOK && !blobEnabled && blobServer == "" && blobBypass == "")
	legacyClean := !legacyExists || (legacyOK && !legacyEnabled && legacyServer == "" && legacyBypass == "")
	autoClean := autoErr != nil || !isEwwoPACURL(curAutoConfigURL) || strings.TrimSpace(curAutoConfigURL) == ""
	alreadyDisabled := curEnable == 0 &&
		(srvErr != nil || curServer == "") &&
		(ovrErr != nil || curOverride == "") &&
		autoClean &&
		blobClean &&
		legacyClean
	if alreadyDisabled {
		return false, nil
	}

	if err := settingsKey.SetDWordValue("ProxyEnable", 0); err != nil {
		return false, fmt.Errorf("set ProxyEnable=0: %w", err)
	}
	if err := settingsKey.DeleteValue("ProxyServer"); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return false, fmt.Errorf("delete ProxyServer: %w", err)
	}
	if ovrErr == nil {
		_ = settingsKey.DeleteValue("ProxyOverride")
	}
	if autoErr == nil && isEwwoPACURL(curAutoConfigURL) {
		_ = settingsKey.DeleteValue("AutoConfigURL")
	}

	nextCounter := curCounter + 1
	if nextCounter < 5 {
		nextCounter = 5
	}
	blob := BuildConnectionSettingsBlob(false, "", "", nextCounter)
	if connErr == nil {
		_ = connKey.SetBinaryValue("DefaultConnectionSettings", blob)
		_ = connKey.SetBinaryValue("SavedLegacySettings", blob)
	}

	if notifyOS {
		applyWinINetPerConnOption(false, "", "")
		refreshWinINetOptions()
	}
	return true, nil
}

func applyWinINetPerConnOption(enable bool, proxyServer, proxyBypass string) {
	if procInternetSetOptionW.Find() != nil {
		return
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()

	if enable {
		srvPtr, err1 := syscall.UTF16PtrFromString(proxyServer)
		bypassPtr, err2 := syscall.UTF16PtrFromString(proxyBypass)
		if err1 != nil || err2 != nil {
			return
		}
		pinner.Pin(srvPtr)
		pinner.Pin(bypassPtr)
		opts := [3]internetPerConnOption{
			{dwOption: internetPerConnFlags, value: proxyTypeDirect | proxyTypeProxy},
			{dwOption: internetPerConnProxyServer, value: uint64(uintptr(unsafe.Pointer(srvPtr)))},
			{dwOption: internetPerConnProxyBypass, value: uint64(uintptr(unsafe.Pointer(bypassPtr)))},
		}
		pinner.Pin(&opts[0])
		list := internetPerConnOptionList{
			dwSize:        uint32(unsafe.Sizeof(internetPerConnOptionList{})),
			dwOptionCount: uint32(len(opts)),
			pOptions:      uintptr(unsafe.Pointer(&opts[0])),
		}
		pinner.Pin(&list)
		_, _, _ = procInternetSetOptionW.Call(0, internetOptionPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(list.dwSize))
		return
	}

	emptyPtr1, err1 := syscall.UTF16PtrFromString("")
	emptyPtr2, err2 := syscall.UTF16PtrFromString("")
	if err1 == nil && err2 == nil {
		pinner.Pin(emptyPtr1)
		pinner.Pin(emptyPtr2)
		opts := [3]internetPerConnOption{
			{dwOption: internetPerConnFlags, value: proxyTypeDirect},
			{dwOption: internetPerConnProxyServer, value: uint64(uintptr(unsafe.Pointer(emptyPtr1)))},
			{dwOption: internetPerConnProxyBypass, value: uint64(uintptr(unsafe.Pointer(emptyPtr2)))},
		}
		pinner.Pin(&opts[0])
		list := internetPerConnOptionList{
			dwSize:        uint32(unsafe.Sizeof(internetPerConnOptionList{})),
			dwOptionCount: uint32(len(opts)),
			pOptions:      uintptr(unsafe.Pointer(&opts[0])),
		}
		pinner.Pin(&list)
		_, _, _ = procInternetSetOptionW.Call(0, internetOptionPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(list.dwSize))
		return
	}

	opt := internetPerConnOption{
		dwOption: internetPerConnFlags,
		value:    proxyTypeDirect,
	}
	pinner.Pin(&opt)
	list := internetPerConnOptionList{
		dwSize:        uint32(unsafe.Sizeof(internetPerConnOptionList{})),
		dwOptionCount: 1,
		pOptions:      uintptr(unsafe.Pointer(&opt)),
	}
	pinner.Pin(&list)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(list.dwSize))
}

func refreshWinINetOptions() {
	if procInternetSetOptionW.Find() != nil {
		return
	}
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func isEwwoManagedEnvVar(name, val string) bool {
	lowerVal := strings.ToLower(strings.TrimSpace(val))
	switch strings.ToLower(name) {
	case "http_proxy", "https_proxy":
		return strings.HasPrefix(lowerVal, "http://127.0.0.1:")
	case "no_proxy":
		return strings.TrimSpace(val) == DefaultNoProxy ||
			(strings.Contains(lowerVal, "172.16.0.0/12") && strings.Contains(lowerVal, ".gosuslugi.ru"))
	default:
		return false
	}
}

func existingValueNameMap(k registry.Key) map[string]string {
	out := make(map[string]string)
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return out
	}
	for _, n := range names {
		out[strings.ToLower(n)] = n
	}
	return out
}

func syncEnvVarsInKey(root registry.Key, subKey string, desired map[string]string) (bool, error) {
	k, _, err := registry.CreateKey(root, subKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, fmt.Errorf("open %s: %w", subKey, err)
	}
	defer k.Close()

	backupPath := subKey + `\EwwoNetBackup`
	changed := false
	uniqueLowerVars := []string{"http_proxy", "https_proxy", "no_proxy"}

	if len(desired) > 0 {
		if !hasBackupKey(root, backupPath) {
			exactNames := existingValueNameMap(k)
			hasUserEnv := false
			for _, lowerName := range uniqueLowerVars {
				if origName, exists := exactNames[lowerName]; exists {
					if cur, _, gErr := k.GetStringValue(origName); gErr == nil && strings.TrimSpace(cur) != "" && !isEwwoManagedEnvVar(lowerName, cur) {
						hasUserEnv = true
						break
					}
				}
			}
			if hasUserEnv {
				if bk, _, bErr := registry.CreateKey(root, backupPath, registry.QUERY_VALUE|registry.SET_VALUE); bErr == nil {
					for _, lowerName := range uniqueLowerVars {
						if origName, exists := exactNames[lowerName]; exists {
							if cur, _, gErr := k.GetStringValue(origName); gErr == nil {
								_ = bk.SetDWordValue("Has_"+lowerName, 1)
								_ = bk.SetStringValue("Name_"+lowerName, origName)
								_ = bk.SetStringValue("Val_"+lowerName, cur)
								continue
							}
						}
						_ = bk.SetDWordValue("Has_"+lowerName, 0)
					}
					_ = bk.SetDWordValue("HasBackup", 1)
					_ = bk.Close()
				}
			}
		}

		for _, name := range managedEnvVarNames {
			want, shouldExist := desired[name]
			cur, _, getErr := k.GetStringValue(name)
			exists := getErr == nil
			if shouldExist {
				if !exists || cur != want {
					if err := k.SetStringValue(name, want); err != nil {
						return changed, fmt.Errorf("set env %s: %w", name, err)
					}
					changed = true
				}
			} else if exists && isEwwoManagedEnvVar(name, cur) {
				if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
					return changed, fmt.Errorf("delete env %s: %w", name, err)
				}
				changed = true
			}
		}
	} else {
		if hasBackupKey(root, backupPath) {
			if bk, bErr := registry.OpenKey(root, backupPath, registry.QUERY_VALUE); bErr == nil {
				exactNames := existingValueNameMap(k)
				for _, lowerName := range uniqueLowerVars {
					has, _, _ := bk.GetIntegerValue("Has_" + lowerName)
					origName, _, _ := bk.GetStringValue("Name_" + lowerName)
					if origName == "" {
						origName = lowerName
					}
					curName := exactNames[lowerName]
					var curVal string
					var curExists bool
					if curName != "" {
						if v, _, gErr := k.GetStringValue(curName); gErr == nil {
							curVal = v
							curExists = true
						}
					}

					if has == 1 {
						if prevVal, _, vErr := bk.GetStringValue("Val_" + lowerName); vErr == nil {
							if curExists && curName != origName {
								_ = k.DeleteValue(curName)
								curExists = false
							}
							if !curExists || curVal != prevVal {
								if sErr := k.SetStringValue(origName, prevVal); sErr == nil {
									changed = true
								}
							}
						}
					} else if curExists && isEwwoManagedEnvVar(lowerName, curVal) {
						if dErr := k.DeleteValue(curName); dErr == nil {
							changed = true
						}
					}
				}
				_ = bk.Close()
				_ = registry.DeleteKey(root, backupPath)
			}
		} else {
			for _, name := range managedEnvVarNames {
				cur, _, getErr := k.GetStringValue(name)
				if getErr == nil && isEwwoManagedEnvVar(name, cur) {
					if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
						return changed, fmt.Errorf("delete env %s: %w", name, err)
					}
					changed = true
				}
			}
		}
	}

	for _, legacyName := range legacyCleanupEnvVars {
		if _, _, getErr := k.GetStringValue(legacyName); getErr == nil {
			if err := k.DeleteValue(legacyName); err == nil {
				changed = true
			}
		}
	}

	return changed, nil
}

func broadcastEnvironmentChange() {
	if procSendMessageTimeoutW.Find() != nil {
		return
	}
	envPtr, err := syscall.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	var result uintptr
	_, _, _ = procSendMessageTimeoutW.Call(
		hwndBroadcast,
		wmSettingChange,
		0,
		uintptr(unsafe.Pointer(envPtr)),
		smtoAbortIfHung,
		1000,
		uintptr(unsafe.Pointer(&result)),
	)
	runtime.KeepAlive(envPtr)
	runtime.KeepAlive(&result)
}

type browserPolicyTarget struct {
	root   registry.Key
	subKey string
	access uint32
}

var browserPolicySubKeys = []string{
	`Software\Policies\Google\Chrome`,
	`Software\Policies\Microsoft\Edge`,
	`Software\Policies\YandexBrowser`,
}

// RemoveBrowserQUICPolicies removes the QuicAllowed value from HKCU and HKLM policies
// for Chrome, Edge, and YandexBrowser cleanly (no-op if absent).
func RemoveBrowserQUICPolicies() error {
	targets := make([]browserPolicyTarget, 0, len(browserPolicySubKeys)*3)
	for _, sub := range browserPolicySubKeys {
		targets = append(targets,
			browserPolicyTarget{root: registry.CURRENT_USER, subKey: sub},
			browserPolicyTarget{root: registry.LOCAL_MACHINE, subKey: sub, access: registry.WOW64_64KEY},
			browserPolicyTarget{root: registry.LOCAL_MACHINE, subKey: sub, access: registry.WOW64_32KEY},
		)
	}
	return removeBrowserQUICPoliciesFromTargets(targets)
}

func removeBrowserQUICPoliciesFromTargets(targets []browserPolicyTarget) error {
	var firstErr error
	for _, t := range targets {
		qk, err := registry.OpenKey(t.root, t.subKey, registry.QUERY_VALUE|t.access)
		if err != nil {
			if errors.Is(err, registry.ErrNotExist) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				continue
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("open policy key %s: %w", t.subKey, err)
			}
			continue
		}
		_, _, valErr := qk.GetValue("QuicAllowed", nil)
		_ = qk.Close()
		if valErr != nil {
			if errors.Is(valErr, registry.ErrNotExist) {
				continue
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("query QuicAllowed in %s: %w", t.subKey, valErr)
			}
			continue
		}

		wk, err := registry.OpenKey(t.root, t.subKey, registry.SET_VALUE|t.access)
		if err != nil {
			if errors.Is(err, registry.ErrNotExist) {
				continue
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("open policy key for delete %s: %w", t.subKey, err)
			}
			continue
		}
		delErr := wk.DeleteValue("QuicAllowed")
		_ = wk.Close()
		if delErr != nil && !errors.Is(delErr, registry.ErrNotExist) && firstErr == nil {
			firstErr = fmt.Errorf("delete QuicAllowed in %s: %w", t.subKey, delErr)
		}
	}
	return firstErr
}
