//go:build windows

package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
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
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"ewwonet/internal/config"
	"ewwonet/internal/diag"
)

const (
	agLSProxyEnvName   = "AG_LS_PROXY"
	agNRPTComment      = "AG_UNLOCKER_NRPT_V2"
	agNRPTDisplaySub   = "ag unlocker"
	nekoTunAdapterMark = "neko-tun"

	nekoHTTPPort          = 2080
	nekoAltPort           = 2081
	agDNSPort             = 53
	agDNSBindIPv4         = "127.0.0.53"
	agCompatPort          = 53129
	dpiServiceStopTimeout = 3 * time.Second

	processWaitTimeoutMs = 2000
	netshCmdTimeout      = 5 * time.Second

	afINET                = 2
	afINET6               = 23
	tcpTableOwnerPIDAll   = 5
	udpTableOwnerPID      = 1
	mibTCPStateListen     = 2
	winErrInsufficientBuf = 122
)

var (
	modConflictIphlpapi        = syscall.NewLazyDLL("iphlpapi.dll")
	procConflictGetExtendedTCP = modConflictIphlpapi.NewProc("GetExtendedTcpTable")
	procConflictGetExtendedUDP = modConflictIphlpapi.NewProc("GetExtendedUdpTable")

	externalConflictPorts           = []int{2080, 2081, 10808, 10809, 7890, 7897, 1080}
	conflictingDPIServiceNames      = []string{"zapret", "goodbyedpi", "WinDivert", "WinDivert1.4"}
	conflictingAGScheduledTaskNames = []string{"AG Unlocker DNS"}
	protectedProcessPrefixes        = []string{
		"zennobrowser",
		"zennolab",
		"zbe1",
		"antigravity-tools",
		"antigravity_tools",
		"ewwonet",
	}
	interferingVPNServicePrefixes = []string{
		"wireguardtunnel$",
		"amneziawgtunnel$",
		"amneziavpn",
		"amneziawg",
		"openvpnservice",
		"protonvpn",
		"proton.vpn",
	}
	interferingVPNExactServices = []string{
		"WireGuardManager",
		"Tailscale",
		"ZeroTierOneService",
		"OpenVPNService",
		"OpenVPNServiceInteractive",
		"OpenVPNServiceLegacy",
		"AmneziaVPN-service",
		"AmneziaVPN",
		"AmneziaWG",
		"ProtonVPN Service",
		"ProtonVPNService",
	}

	conflictStateMu     sync.RWMutex
	lastConflictStatus  = ConflictStatus{ActiveTools: []string{}}
	agClearedWatchPIDs  = make(map[uint32]string)
	agClearedWatchPort  int
	compatActiveChecker func() bool
)

// ConflictStatus reports active external proxy/VPN/DNS tools and stale OS leftovers.
type ConflictStatus struct {
	ActiveTools                []string `json:"active_tools"`
	DeadTailsPresent           bool     `json:"dead_tails_present"`
	HasAGLSProxy               bool     `json:"has_ag_ls_proxy"`
	HasAGNRPT                  bool     `json:"has_ag_nrpt"`
	HasNekoBoxLeftover         bool     `json:"has_neko_leftover"`
	AntigravityRestartRequired bool     `json:"antigravity_restart_required"`
	LastCleanupSummary         string   `json:"last_cleanup_summary"`
}

type processEntry struct {
	pid uint32
	exe string
}

type conflictEnv struct {
	envRoot            registry.Key
	envSubKey          string
	inetRoot           registry.Key
	inetSettingsKey    string
	inetConnKey        string
	nrptRoot           registry.Key
	nrptParentKey      string
	ewwoProxyPort      int
	notifyOS           bool
	trackGlobalState   bool
	listProcesses      func() ([]processEntry, error)
	isTCPPortOpen      func(port int) bool
	isUDP53AGActive    func() bool
	isCompatActive     func() bool
	findNekoTunNames    func() []string
	disableInterface    func(name string) error
	findActiveVPNServices func() []string
	stopServices        func([]string) error
	findScheduledTasks func() []string
	stopScheduledTasks func([]string) error
	terminatePID       func(pid uint32) error
	flushDNS           func() error
	broadcastEnv       func()
	notifyWinINet      func()
	removeNRPTPS       func() error
}

func defaultConflictEnv() conflictEnv {
	ewwoPort := config.Get().ProxyPort
	if ewwoPort <= 0 || ewwoPort > 65535 {
		ewwoPort = 9090
	}
	conflictStateMu.RLock()
	compatFn := compatActiveChecker
	conflictStateMu.RUnlock()
	return conflictEnv{
		envRoot:            registry.CURRENT_USER,
		envSubKey:          hkcuEnvironmentKeyPath,
		inetRoot:           registry.CURRENT_USER,
		inetSettingsKey:    internetSettingsKeyPath,
		inetConnKey:        internetConnectionsKeyPath,
		nrptRoot:           registry.LOCAL_MACHINE,
		nrptParentKey:      nrptPolicyParentPath,
		ewwoProxyPort:      ewwoPort,
		notifyOS:           true,
		trackGlobalState:   true,
		listProcesses:      snapshotRunningProcesses,
		isTCPPortOpen:      isLocalTCPPortReachable,
		isUDP53AGActive:    isAGDNSUDPActive,
		isCompatActive:     compatFn,
		findNekoTunNames:      findActiveExternalTunInterfaces,
		disableInterface:      disableNetworkInterface,
		findActiveVPNServices: discoverActiveVPNServices,
		stopServices:          stopConflictingDPIServices,
		findScheduledTasks: discoverConflictingAGScheduledTasks,
		stopScheduledTasks: stopAndDisableConflictingAGTasks,
		terminatePID:       terminatePIDCleanly,
		flushDNS:           FlushDNSResolverCache,
		broadcastEnv:       broadcastEnvironmentChange,
		notifyWinINet: func() {
			applyWinINetPerConnOption(false, "", "")
			refreshWinINetOptions()
		},
		removeNRPTPS: removeAGUnlockerNRPTViaPowerShell,
	}
}

func cloneConflictStatus(st ConflictStatus) ConflictStatus {
	out := st
	if len(st.ActiveTools) == 0 {
		out.ActiveTools = []string{}
	} else {
		out.ActiveTools = append([]string(nil), st.ActiveTools...)
	}
	return out
}

// SetCompatActiveChecker registers a callback reporting whether EwwoNet's local
// Antigravity compatibility listener (127.0.0.1:53129) is currently active.
func SetCompatActiveChecker(fn func() bool) {
	conflictStateMu.Lock()
	compatActiveChecker = fn
	conflictStateMu.Unlock()
}

func isSeamlessCompatPort(port int, env conflictEnv) bool {
	if port <= 0 {
		return false
	}
	if port != agCompatPort && (env.ewwoProxyPort <= 0 || port != env.ewwoProxyPort) {
		return false
	}
	return env.isCompatActive != nil && env.isCompatActive()
}

// reconcileClearedWatchLocked tracks IDE PIDs that still reference a cleared foreign AG_LS_PROXY
// port and clears the restart warning once EwwoNet's compat listener covers the same port.
// Caller must hold conflictStateMu.Lock().
func reconcileClearedWatchLocked(ideProcs []processEntry, clearedNow bool, clearedPort int, env conflictEnv) bool {
	if clearedNow {
		if isSeamlessCompatPort(clearedPort, env) {
			agClearedWatchPIDs = make(map[uint32]string)
			agClearedWatchPort = 0
			return false
		}
		agClearedWatchPort = clearedPort
		agClearedWatchPIDs = make(map[uint32]string, len(ideProcs))
		for _, p := range ideProcs {
			agClearedWatchPIDs[p.pid] = p.exe
		}
		return len(ideProcs) > 0
	}
	if len(agClearedWatchPIDs) == 0 {
		agClearedWatchPort = 0
		return false
	}
	if isSeamlessCompatPort(agClearedWatchPort, env) {
		agClearedWatchPIDs = make(map[uint32]string)
		agClearedWatchPort = 0
		return false
	}
	aliveIDE := make(map[uint32]struct{}, len(ideProcs))
	for _, p := range ideProcs {
		aliveIDE[p.pid] = struct{}{}
	}
	stillWatching := false
	for pid := range agClearedWatchPIDs {
		if _, ok := aliveIDE[pid]; ok {
			stillWatching = true
		} else {
			delete(agClearedWatchPIDs, pid)
		}
	}
	if !stillWatching {
		agClearedWatchPort = 0
	}
	return stillWatching
}

// LastConflictSummary returns a thread-safe snapshot of the most recent conflict status / cleanup summary.
func LastConflictSummary() ConflictStatus {
	conflictStateMu.RLock()
	defer conflictStateMu.RUnlock()
	return cloneConflictStatus(lastConflictStatus)
}

// DetectConflictStatus inspects running processes, local sockets, environment variables, NRPT rules,
// WinINet proxy/backup, and neko-tun adapters without mutating OS state.
func DetectConflictStatus() ConflictStatus {
	return detectConflictStatusWithEnv(defaultConflictEnv())
}

// CleanupExternalProxyConflicts cleans dead leftovers from external tools (AG Unlocker, NekoBox)
// when forceStopLive is false, or forcefully terminates live conflicting tools and strips all
// conflicting proxy/NRPT/interface rules when forceStopLive is true.
func CleanupExternalProxyConflicts(forceStopLive bool) (ConflictStatus, error) {
	return cleanupExternalProxyConflictsWithEnv(defaultConflictEnv(), forceStopLive)
}

// CleanupDeadConflictTails runs a fast read-only conflict pre-check and only invokes
// safe dead-only cleanup when dead leftovers (such as stale AG Unlocker NRPT rules after
// ag_dns exits, dead AG_LS_PROXY, or dead NekoBox leftovers) are actually detected.
func CleanupDeadConflictTails() (ConflictStatus, error) {
	return cleanupDeadConflictTailsWithEnv(defaultConflictEnv())
}

func cleanupDeadConflictTailsWithEnv(env conflictEnv) (ConflictStatus, error) {
	st := inspectConflictState(env)
	if !st.deadTails {
		return cloneConflictStatus(ConflictStatus{
			ActiveTools:        st.activeTools,
			DeadTailsPresent:   false,
			HasAGLSProxy:       st.hasAGLSProxy,
			HasAGNRPT:          st.hasAGNRPT,
			HasNekoBoxLeftover: st.hasNekoLeftover,
		}), nil
	}
	return cleanupExternalProxyConflictsWithEnvOpt(env, false, false)
}

// CleanupOwnedAGLSProxyIfNoExternal checks snapshotRunningProcesses for any external
// ag_dns / ag_* / antigravity_unlocker* process; ONLY when none are running AND AG_LS_PROXY
// points to loopback port 53129 (127.0.0.1:53129), deletes AG_LS_PROXY and broadcasts WM_SETTINGCHANGE.
func CleanupOwnedAGLSProxyIfNoExternal() (bool, error) {
	return cleanupOwnedAGLSProxyWithEnv(defaultConflictEnv())
}

func cleanupOwnedAGLSProxyWithEnv(env conflictEnv) (bool, error) {
	if env.listProcesses == nil {
		return false, errors.New("process snapshot function unavailable")
	}
	procs, err := env.listProcesses()
	if err != nil {
		return false, err
	}
	for _, p := range procs {
		if isAGUnlockerProcess(p.exe) {
			return false, nil
		}
	}

	exists, exactName, val := readAGLSProxy(env.envRoot, env.envSubKey)
	if !exists || parseLoopbackProxyPort(val) != agCompatPort {
		return false, nil
	}

	proxyMu.Lock()
	deleted, delErr := deleteAGLSProxy(env.envRoot, env.envSubKey, exactName)
	proxyMu.Unlock()
	if delErr != nil {
		return false, delErr
	}
	if deleted && env.notifyOS && env.broadcastEnv != nil {
		env.broadcastEnv()
	}
	return deleted, nil
}

type inspectedConflictState struct {
	procs           []processEntry
	agProcs         []processEntry
	nekoProcs       []processEntry
	dpiProcs        []processEntry
	vpnProcs        []processEntry
	vpnServices     []string
	ideProcs        []processEntry
	activeTools     []string
	hasAGLSProxy    bool
	agProxyExactKey string
	agProxyPort     int
	agPortOpen      bool
	agUDP53Active   bool
	agProcRunning   bool
	agLive          bool
	agDNSLive       bool
	hasAGNRPT       bool
	agNRPTSubkeys   []string
	nekoPortOpen    bool
	nekoProcRunning bool
	nekoLive        bool
	dpiProcRunning  bool
	vpnProcRunning  bool
	hasNekoWinINet  bool
	hasNekoBackup   bool
	nekoTunNames    []string
	hasNekoLeftover bool
	deadTails       bool
}

func inspectConflictState(env conflictEnv) inspectedConflictState {
	var state inspectedConflictState

	if env.listProcesses != nil {
		if procs, err := env.listProcesses(); err == nil {
			state.procs = procs
		}
	}

	toolSet := make(map[string]string)
	for _, p := range state.procs {
		switch {
		case isAntigravityIDEProcess(p.exe):
			state.ideProcs = append(state.ideProcs, p)
		case isProtectedProcess(p.exe):
			continue
		case isAGUnlockerProcess(p.exe):
			state.agProcs = append(state.agProcs, p)
			state.agProcRunning = true
			key := strings.ToLower(p.exe)
			if _, ok := toolSet[key]; !ok {
				toolSet[key] = p.exe
			}
		case isProxyClientProcess(p.exe):
			state.nekoProcs = append(state.nekoProcs, p)
			state.nekoProcRunning = true
			key := strings.ToLower(p.exe)
			if _, ok := toolSet[key]; !ok {
				toolSet[key] = p.exe
			}
		case isDPIBypassProcess(p.exe):
			state.dpiProcs = append(state.dpiProcs, p)
			state.dpiProcRunning = true
			key := strings.ToLower(p.exe)
			if _, ok := toolSet[key]; !ok {
				toolSet[key] = p.exe
			}
		case isInterferingVPNProcess(p.exe):
			state.vpnProcs = append(state.vpnProcs, p)
			state.vpnProcRunning = true
			key := strings.ToLower(p.exe)
			if _, ok := toolSet[key]; !ok {
				toolSet[key] = p.exe
			}
		}
	}

	if env.findActiveVPNServices != nil {
		state.vpnServices = filterSafeVPNServiceNames(env.findActiveVPNServices())
		for _, svcName := range state.vpnServices {
			key := "svc:" + strings.ToLower(svcName)
			if _, ok := toolSet[key]; !ok && !state.vpnProcRunning {
				toolSet[key] = svcName
			}
		}
	}

	if env.isUDP53AGActive != nil {
		state.agUDP53Active = env.isUDP53AGActive()
	}
	if state.agUDP53Active && !state.agProcRunning {
		toolSet["ag_dns(127.0.0.53:53)"] = "ag_dns(127.0.0.53:53)"
	}

	state.activeTools = make([]string, 0, len(toolSet))
	for _, name := range toolSet {
		state.activeTools = append(state.activeTools, name)
	}
	sort.Slice(state.activeTools, func(i, j int) bool {
		return strings.ToLower(state.activeTools[i]) < strings.ToLower(state.activeTools[j])
	})

	var agProxyVal string
	state.hasAGLSProxy, state.agProxyExactKey, agProxyVal = readAGLSProxy(env.envRoot, env.envSubKey)
	if state.hasAGLSProxy {
		state.agProxyPort = parseLoopbackProxyPort(agProxyVal)
		if state.agProxyPort > 0 && env.isTCPPortOpen != nil {
			state.agPortOpen = env.isTCPPortOpen(state.agProxyPort)
		}
	}
	state.agLive = state.agProcRunning || state.agPortOpen
	state.agDNSLive = state.agProcRunning || state.agUDP53Active

	state.agNRPTSubkeys = findAGNRPTSubkeys(env.nrptRoot, env.nrptParentKey)
	state.hasAGNRPT = len(state.agNRPTSubkeys) > 0

	if env.isTCPPortOpen != nil {
		for _, port := range externalConflictPorts {
			if env.ewwoProxyPort > 0 && port == env.ewwoProxyPort {
				continue
			}
			if env.isTCPPortOpen(port) {
				state.nekoPortOpen = true
				break
			}
		}
	}
	state.nekoLive = state.nekoProcRunning || state.nekoPortOpen

	state.hasNekoWinINet, state.hasNekoBackup = inspectExternalWinINet(env.inetRoot, env.inetSettingsKey, env.inetConnKey, env.ewwoProxyPort)
	if env.findNekoTunNames != nil {
		state.nekoTunNames = env.findNekoTunNames()
	}
	state.hasNekoLeftover = state.hasNekoWinINet || state.hasNekoBackup || len(state.nekoTunNames) > 0

	if (state.hasAGLSProxy && !state.agLive) ||
		(state.hasAGNRPT && !state.agDNSLive) ||
		((state.hasNekoWinINet || state.hasNekoBackup) && !state.nekoLive) ||
		(len(state.nekoTunNames) > 0 && !state.nekoProcRunning) {
		state.deadTails = true
	}

	return state
}

func detectConflictStatusWithEnv(env conflictEnv) ConflictStatus {
	st := inspectConflictState(env)

	var prevSummary string
	agCoveredByCompat := isSeamlessCompatPort(st.agProxyPort, env)
	restartReq := st.hasAGLSProxy && !st.agLive && !agCoveredByCompat && len(st.ideProcs) > 0

	if env.trackGlobalState {
		conflictStateMu.RLock()
		prevSummary = lastConflictStatus.LastCleanupSummary
		hasWatchedPIDs := len(agClearedWatchPIDs) > 0
		conflictStateMu.RUnlock()

		if hasWatchedPIDs {
			conflictStateMu.Lock()
			if reconcileClearedWatchLocked(st.ideProcs, false, 0, env) {
				restartReq = true
			}
			conflictStateMu.Unlock()
		}
	}

	status := ConflictStatus{
		ActiveTools:                st.activeTools,
		DeadTailsPresent:           st.deadTails,
		HasAGLSProxy:               st.hasAGLSProxy,
		HasAGNRPT:                  st.hasAGNRPT,
		HasNekoBoxLeftover:         st.hasNekoLeftover,
		AntigravityRestartRequired: restartReq,
		LastCleanupSummary:         prevSummary,
	}

	if env.trackGlobalState {
		conflictStateMu.Lock()
		lastConflictStatus = cloneConflictStatus(status)
		conflictStateMu.Unlock()
	}
	return cloneConflictStatus(status)
}

func cleanupExternalProxyConflictsWithEnv(env conflictEnv, forceStopLive bool) (ConflictStatus, error) {
	return cleanupExternalProxyConflictsWithEnvOpt(env, forceStopLive, true)
}

func cleanupExternalProxyConflictsWithEnvOpt(env conflictEnv, forceStopLive, preservePrevSummary bool) (ConflictStatus, error) {
	initial := inspectConflictState(env)
	actions := make([]string, 0, 6)
	skipped := make([]string, 0, 4)
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	agClearedNow := false
	agClearedProxyPort := 0
	envChanged := false
	needDNSFlush := false

	// 1. Force mode: stop WinDivert/DPI services, active third-party VPN services,
	// and conflicting AG Unlocker scheduled tasks BEFORE terminating processes so kernel
	// drivers / VPN services do not wedge networking or respawn after termination.
	// Third-party VPN files, installations, scheduled tasks, and virtual adapters remain untouched.
	if forceStopLive {
		var serviceTargets []string
		if hasWinDivertDPIProcess(initial.procs) {
			serviceTargets = append(serviceTargets, conflictingDPIServiceNames...)
		}
		if len(initial.vpnServices) > 0 {
			serviceTargets = append(serviceTargets, initial.vpnServices...)
		}
		if len(serviceTargets) > 0 && env.stopServices != nil {
			if sErr := env.stopServices(serviceTargets); sErr != nil {
				recordErr(sErr)
				diag.Log("SYSPROXY", "Conflict DPI/VPN service stop warning: %v", sErr)
			} else {
				actions = append(actions, "stopped DPI/VPN services")
			}
		}
		if env.stopScheduledTasks != nil {
			var taskTargets []string
			if env.findScheduledTasks != nil {
				taskTargets = filterSafeAGTaskTargets(env.findScheduledTasks())
			} else if initial.agDNSLive || initial.agLive || initial.hasAGNRPT || initial.hasAGLSProxy || len(initial.agProcs) > 0 {
				taskTargets = append([]string(nil), conflictingAGScheduledTaskNames...)
			}
			if len(taskTargets) > 0 {
				if tErr := env.stopScheduledTasks(taskTargets); tErr != nil {
					recordErr(tErr)
					diag.Log("SYSPROXY", "Conflict scheduled task stop warning: %v", tErr)
				} else {
					actions = append(actions, fmt.Sprintf("stopped scheduled task(s) [%s]", strings.Join(taskTargets, ", ")))
				}
			}
		}
		if env.terminatePID != nil {
			toStop := orderedTerminationTargets(initial.procs)
			selfPID := uint32(os.Getpid())
			stoppedNames := make([]string, 0, len(toStop))
			seenStopped := make(map[string]bool)
			for _, p := range toStop {
				if p.pid == 0 || p.pid == 4 || p.pid == selfPID {
					continue
				}
				if err := env.terminatePID(p.pid); err != nil {
					recordErr(err)
					diag.Log("SYSPROXY", "Conflict terminate warning (%s pid=%d): %v", p.exe, p.pid, err)
					continue
				}
				lower := strings.ToLower(p.exe)
				if !seenStopped[lower] {
					seenStopped[lower] = true
					stoppedNames = append(stoppedNames, p.exe)
				}
			}
			if len(stoppedNames) > 0 {
				actions = append(actions, fmt.Sprintf("stopped [%s]", strings.Join(stoppedNames, ", ")))
				// Allow Windows to tear down closed socket / Wintun handles briefly.
				time.Sleep(150 * time.Millisecond)
			}
		}
	}

	// Re-check process/listener state after any terminations before deciding dead-only deletions.
	current := initial
	if forceStopLive {
		current = inspectConflictState(env)
	}

	// 2. Clean AG_LS_PROXY (force mode, OR dead-only when AG Unlocker not running and port unreachable).
	// Preserve AG_LS_PROXY if it belongs to EwwoNet's own live ProxyPort with no external AG process running.
	ewwoOwnedLiveAG := env.ewwoProxyPort > 0 && current.agProxyPort == env.ewwoProxyPort && !current.agProcRunning && current.agPortOpen
	if current.hasAGLSProxy && !ewwoOwnedLiveAG {
		if forceStopLive || !current.agLive {
			proxyMu.Lock()
			deleted, delErr := deleteAGLSProxy(env.envRoot, env.envSubKey, current.agProxyExactKey)
			proxyMu.Unlock()
			if delErr != nil {
				recordErr(delErr)
			} else if deleted {
				agClearedNow = true
				agClearedProxyPort = current.agProxyPort
				if agClearedProxyPort > 0 && agClearedProxyPort != agCompatPort {
					RecordCapturedDeadCompatPort(agClearedProxyPort)
				}
				envChanged = true
				actions = append(actions, "cleared AG_LS_PROXY")
			}
		} else {
			skipped = append(skipped, agLSProxyEnvName)
		}
	}

	// 2b. Force mode: clean external loopback HTTP_PROXY / HTTPS_PROXY env vars (not EwwoNet's active ProxyPort).
	if forceStopLive {
		proxyMu.Lock()
		deletedEnvVars, envErr := deleteExternalLoopbackEnvVars(env.envRoot, env.envSubKey, env.ewwoProxyPort)
		proxyMu.Unlock()
		if envErr != nil {
			recordErr(envErr)
		} else if len(deletedEnvVars) > 0 {
			envChanged = true
			actions = append(actions, fmt.Sprintf("cleared external env [%s]", strings.Join(deletedEnvVars, ", ")))
		}
	}

	if envChanged && env.notifyOS && env.broadcastEnv != nil {
		env.broadcastEnv()
	}

	// 3. Clean AG_UNLOCKER_NRPT_V2 / "AG Unlocker" NRPT rules.
	if current.hasAGNRPT {
		if forceStopLive || !current.agDNSLive {
			psRan := false
			if env.notifyOS && env.removeNRPTPS != nil {
				_ = env.removeNRPTPS()
				psRan = true
			}
			removedCount, nrptErr := deleteNRPTSubkeys(env.nrptRoot, env.nrptParentKey, current.agNRPTSubkeys)
			if nrptErr != nil {
				recordErr(nrptErr)
			}
			if psRan && removedCount < len(current.agNRPTSubkeys) {
				remaining := findAGNRPTSubkeys(env.nrptRoot, env.nrptParentKey)
				if actualRemoved := len(current.agNRPTSubkeys) - len(remaining); actualRemoved > removedCount {
					removedCount = actualRemoved
				}
			}
			if removedCount > 0 {
				needDNSFlush = true
				actions = append(actions, fmt.Sprintf("removed %d AG Unlocker NRPT rule(s)", removedCount))
			}
		} else {
			skipped = append(skipped, "AG_UNLOCKER_NRPT")
		}
	}

	// 4. Clean external proxy WinINet overrides (2080, 2081, 10808, 10809, 7890, 7897, 1080) and EwwoNetBackup.
	if current.hasNekoWinINet || current.hasNekoBackup {
		if forceStopLive || !current.nekoLive {
			proxyMu.Lock()
			clearedActive, clearedBackup, inetErr := clearExternalWinINet(env.inetRoot, env.inetSettingsKey, env.inetConnKey, env.ewwoProxyPort)
			proxyMu.Unlock()
			if inetErr != nil {
				recordErr(inetErr)
			} else {
				if clearedActive {
					if env.notifyOS && env.notifyWinINet != nil {
						env.notifyWinINet()
					}
					actions = append(actions, "cleared external WinINet proxy")
				}
				if clearedBackup {
					actions = append(actions, "cleared stale external WinINet backup")
				}
			}
		} else {
			skipped = append(skipped, "external WinINet proxy")
		}
	}

	// 5. Disable leftover neko-tun / singbox_tun interface if force mode or owning proxy client is dead.
	if (forceStopLive || !current.nekoProcRunning) && len(current.nekoTunNames) > 0 && env.disableInterface != nil {
		disabledIfaces := make([]string, 0, len(current.nekoTunNames))
		for _, ifName := range current.nekoTunNames {
			if err := env.disableInterface(ifName); err != nil {
				recordErr(err)
			} else {
				disabledIfaces = append(disabledIfaces, ifName)
			}
		}
		if len(disabledIfaces) > 0 {
			needDNSFlush = true
			actions = append(actions, fmt.Sprintf("disabled interface [%s]", strings.Join(disabledIfaces, ", ")))
		}
	}

	if needDNSFlush && env.flushDNS != nil {
		if fErr := env.flushDNS(); fErr != nil {
			diag.Log("DNS", "FlushDNSResolverCache after conflict cleanup warning: %v", fErr)
		} else {
			actions = append(actions, "flushed DNS cache")
		}
	}

	after := inspectConflictState(env)

	var summaryParts []string
	if len(actions) > 0 {
		summaryParts = append(summaryParts, strings.Join(actions, "; "))
	}
	if !forceStopLive && (len(after.activeTools) > 0 || len(skipped) > 0) {
		if len(after.activeTools) > 0 {
			summaryParts = append(summaryParts, fmt.Sprintf("skipped live external tools [%s] (auto_takeover_conflicts=false)", strings.Join(after.activeTools, ", ")))
		} else {
			summaryParts = append(summaryParts, fmt.Sprintf("skipped live entries [%s] (auto_takeover_conflicts=false)", strings.Join(skipped, ", ")))
		}
	}
	summary := strings.Join(summaryParts, "; ")

	agClearedSeamless := agClearedNow && isSeamlessCompatPort(agClearedProxyPort, env)
	restartReq := (agClearedNow && !agClearedSeamless && len(after.ideProcs) > 0) ||
		(after.hasAGLSProxy && !after.agLive && !isSeamlessCompatPort(after.agProxyPort, env) && len(after.ideProcs) > 0)

	if env.trackGlobalState {
		conflictStateMu.Lock()
		if reconcileClearedWatchLocked(after.ideProcs, agClearedNow, agClearedProxyPort, env) {
			restartReq = true
		}
		storedSummary := summary
		if storedSummary == "" {
			storedSummary = lastConflictStatus.LastCleanupSummary
		}
		returnedSummary := storedSummary
		if !preservePrevSummary {
			returnedSummary = summary
		}
		status := ConflictStatus{
			ActiveTools:                after.activeTools,
			DeadTailsPresent:           after.deadTails,
			HasAGLSProxy:               after.hasAGLSProxy,
			HasAGNRPT:                  after.hasAGNRPT,
			HasNekoBoxLeftover:         after.hasNekoLeftover,
			AntigravityRestartRequired: restartReq,
			LastCleanupSummary:         storedSummary,
		}
		lastConflictStatus = cloneConflictStatus(status)
		conflictStateMu.Unlock()
		status.LastCleanupSummary = returnedSummary
		return cloneConflictStatus(status), firstErr
	}

	return cloneConflictStatus(ConflictStatus{
		ActiveTools:                after.activeTools,
		DeadTailsPresent:           after.deadTails,
		HasAGLSProxy:               after.hasAGLSProxy,
		HasAGNRPT:                  after.hasAGNRPT,
		HasNekoBoxLeftover:         after.hasNekoLeftover,
		AntigravityRestartRequired: restartReq,
		LastCleanupSummary:         summary,
	}), firstErr
}

func isProtectedProcess(exe string) bool {
	lower := strings.ToLower(strings.TrimSpace(exe))
	if lower == "" {
		return false
	}
	for _, pref := range protectedProcessPrefixes {
		if strings.HasPrefix(lower, pref) {
			return true
		}
	}
	return isAntigravityIDEProcess(lower)
}

func isAGUnlockerProcess(exe string) bool {
	lower := strings.ToLower(strings.TrimSpace(exe))
	if isProtectedProcess(lower) {
		return false
	}
	return lower == "ag_dns.exe" ||
		lower == "dns-ai.exe" ||
		(strings.HasPrefix(lower, "ag_") && strings.HasSuffix(lower, ".exe")) ||
		(strings.HasPrefix(lower, "antigravity_unlocker") && strings.HasSuffix(lower, ".exe"))
}

func isProxyClientProcess(exe string) bool {
	lower := strings.ToLower(strings.TrimSpace(exe))
	if isProtectedProcess(lower) {
		return false
	}
	switch lower {
	case "nekobox.exe",
		"nekobox_core.exe",
		"nekoray.exe",
		"sing-box.exe",
		"singbox.exe",
		"v2rayn.exe",
		"v2ray.exe",
		"xray.exe",
		"hiddify.exe",
		"hiddifycli.exe",
		"clash.exe",
		"clash-verge.exe",
		"clash-meta.exe",
		"mihomo.exe":
		return true
	default:
		return false
	}
}

func isDPIBypassProcess(exe string) bool {
	lower := strings.ToLower(strings.TrimSpace(exe))
	if isProtectedProcess(lower) {
		return false
	}
	switch lower {
	case "winws.exe", "goodbyedpi.exe", "byedpi.exe", "ciadpi.exe":
		return true
	default:
		return false
	}
}

func hasWinDivertDPIProcess(procs []processEntry) bool {
	for _, p := range procs {
		lower := strings.ToLower(strings.TrimSpace(p.exe))
		if lower == "winws.exe" || lower == "goodbyedpi.exe" {
			return true
		}
	}
	return false
}

func isInterferingVPNProcess(exe string) bool {
	lower := strings.ToLower(strings.TrimSpace(exe))
	if lower == "" || isProtectedProcess(lower) {
		return false
	}
	for _, pref := range []string{
		"wireguard",
		"amnezia",
		"openvpn",
		"tailscale",
		"zerotier",
		"protonvpn",
		"proton.vpn",
	} {
		if strings.HasPrefix(lower, pref) && strings.HasSuffix(lower, ".exe") {
			return true
		}
	}
	return false
}

func isAntigravityIDEProcess(exe string) bool {
	lower := strings.ToLower(strings.TrimSpace(exe))
	return lower == "antigravity.exe" ||
		lower == "language_server.exe" ||
		(strings.HasPrefix(lower, "language_server") && strings.HasSuffix(lower, ".exe"))
}

func isSupervisorConflictProcess(lower string) bool {
	if isProtectedProcess(lower) {
		return false
	}
	switch lower {
	case "nekobox.exe",
		"nekoray.exe",
		"v2rayn.exe",
		"hiddify.exe",
		"clash-verge.exe",
		"wireguard.exe",
		"amneziavpn.exe",
		"amneziawg.exe",
		"openvpn-gui.exe",
		"tailscale-ipn.exe",
		"zerotier-desktop-ui.exe",
		"protonvpn.exe",
		"protonvpn.client.exe":
		return true
	}
	return isAGUnlockerProcess(lower) && lower != "ag_dns.exe"
}

func isDaemonConflictProcess(lower string) bool {
	if isProtectedProcess(lower) {
		return false
	}
	switch lower {
	case "ag_dns.exe",
		"nekobox_core.exe",
		"sing-box.exe",
		"singbox.exe",
		"v2ray.exe",
		"xray.exe",
		"hiddifycli.exe",
		"clash.exe",
		"clash-meta.exe",
		"mihomo.exe",
		"winws.exe",
		"goodbyedpi.exe",
		"byedpi.exe",
		"ciadpi.exe",
		"tailscaled.exe",
		"tailscale.exe",
		"openvpn.exe",
		"openvpnserv.exe",
		"openvpnserv2.exe",
		"zerotier-one.exe",
		"zerotier-one_x64.exe",
		"zerotier-one_x86.exe",
		"amneziavpn-service.exe",
		"amneziawg-service.exe",
		"amnezia-service.exe",
		"protonvpnservice.exe",
		"protonvpn-service.exe",
		"protonvpn.service.exe":
		return true
	default:
		return isInterferingVPNProcess(lower) && !isSupervisorConflictProcess(lower)
	}
}

// orderedTerminationTargets kills GUI supervisors before child daemons/cores
// so watchdogs cannot respawn terminated engines.
func orderedTerminationTargets(procs []processEntry) []processEntry {
	var supervisors, daemons []processEntry
	for _, p := range procs {
		lower := strings.ToLower(strings.TrimSpace(p.exe))
		if isProtectedProcess(lower) {
			continue
		}
		switch {
		case isSupervisorConflictProcess(lower):
			supervisors = append(supervisors, p)
		case isDaemonConflictProcess(lower):
			daemons = append(daemons, p)
		}
	}
	out := make([]processEntry, 0, len(supervisors)+len(daemons))
	out = append(out, supervisors...)
	out = append(out, daemons...)
	return out
}

func isProtectedServiceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return true
	}
	for _, pref := range protectedProcessPrefixes {
		if strings.Contains(lower, pref) {
			return true
		}
	}
	return false
}

func isInterferingVPNServiceName(name string) bool {
	if isProtectedServiceName(name) {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, exact := range interferingVPNExactServices {
		if strings.EqualFold(lower, exact) {
			return true
		}
	}
	for _, pref := range interferingVPNServicePrefixes {
		if strings.HasPrefix(lower, pref) {
			return true
		}
	}
	return false
}

func filterSafeVPNServiceNames(services []string) []string {
	if len(services) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(services))
	out := make([]string, 0, len(services))
	for _, raw := range services {
		trimmed := strings.TrimSpace(raw)
		if !isInterferingVPNServiceName(trimmed) {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i]) < strings.ToLower(out[j])
	})
	return out
}

func discoverActiveVPNServices() []string {
	m, err := mgr.Connect()
	if err != nil {
		return nil
	}
	defer m.Disconnect()

	names, err := m.ListServices()
	if err != nil {
		return nil
	}
	var active []string
	for _, name := range names {
		if !isInterferingVPNServiceName(name) {
			continue
		}
		s, oErr := m.OpenService(name)
		if oErr != nil {
			continue
		}
		st, qErr := s.Query()
		_ = s.Close()
		if qErr == nil && (st.State == svc.Running || st.State == svc.StartPending || st.State == svc.ContinuePending) {
			active = append(active, name)
		}
	}
	return filterSafeVPNServiceNames(active)
}

func stopConflictingDPIServices(services []string) error {
	var firstErr error
	for _, svc := range services {
		name := strings.TrimSpace(svc)
		if name == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), dpiServiceStopTimeout)
		cmd := exec.CommandContext(ctx, "sc.exe", "stop", name)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code := exitErr.ExitCode()
				// 1060: ERROR_SERVICE_DOES_NOT_EXIST, 1062: ERROR_SERVICE_NOT_ACTIVE
				if code == 1060 || code == 1062 {
					continue
				}
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("sc.exe stop %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return firstErr
}

func isProtectedScheduledTask(taskName, taskToRun string) bool {
	for _, raw := range []string{taskName, taskToRun} {
		lower := strings.ToLower(strings.TrimSpace(raw))
		if lower == "" {
			continue
		}
		cleanName := strings.TrimPrefix(lower, `\`)
		for _, pref := range []string{
			"ewwonet",
			"ewwo",
			"zenno",
			"zbe1",
			"antigravity-tools",
			"antigravity_tools",
			"wireguard",
			"amnezia",
			"openvpn",
			"tailscale",
			"zerotier",
			"proton",
		} {
			if strings.HasPrefix(cleanName, pref) || strings.Contains(lower, pref) {
				return true
			}
		}
		if isAntigravityIDEProcess(cleanName) || strings.Contains(lower, "antigravity.exe") || strings.Contains(lower, "language_server") {
			return true
		}
	}
	return false
}

func isConflictingAGScheduledTask(taskName, taskToRun string) bool {
	if isProtectedScheduledTask(taskName, taskToRun) {
		return false
	}
	cleanName := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(taskName)), `\`)
	lowerRun := strings.ToLower(strings.TrimSpace(taskToRun))

	if cleanName == "ag unlocker dns" ||
		cleanName == "dns-ai" ||
		strings.Contains(cleanName, "ag unlocker") ||
		strings.Contains(cleanName, "ag_dns") ||
		strings.Contains(cleanName, "antigravity_unlocker") {
		return true
	}
	return strings.Contains(lowerRun, "ag_dns.exe") ||
		strings.Contains(lowerRun, "dns-ai.exe") ||
		strings.Contains(lowerRun, "ag unlocker") ||
		strings.Contains(lowerRun, "agunlocker") ||
		strings.Contains(lowerRun, "antigravity_unlocker")
}

func filterSafeAGTaskTargets(tasks []string) []string {
	if len(tasks) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tasks))
	out := make([]string, 0, len(tasks))
	for _, t := range tasks {
		trimmed := strings.TrimSpace(t)
		if trimmed == "" || isProtectedScheduledTask(trimmed, "") {
			continue
		}
		key := strings.ToLower(strings.TrimPrefix(trimmed, `\`))
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i]) < strings.ToLower(out[j])
	})
	return out
}

func splitSchtasksCSVRecord(line string) []string {
	trimmed := strings.TrimSpace(line)
	if len(trimmed) < 2 {
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) && strings.HasSuffix(trimmed, `"`) {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	return strings.Split(trimmed, `","`)
}

func parseConflictingAGScheduledTasksCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	// Default column positions in `schtasks /Query /FO CSV /V`:
	// 0=HostName, 1=TaskName, 3=Status, 8=Task To Run, 11=Scheduled Task State.
	nameIdx, statusIdx, runIdx, stateIdx := 1, 3, 8, 11

	var matched []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || !strings.HasPrefix(trimmed, `"`) {
			continue
		}
		cols := splitSchtasksCSVRecord(trimmed)
		if len(cols) <= nameIdx {
			continue
		}
		// Header detection (English or repeat headers emitted by schtasks)
		if strings.EqualFold(strings.TrimSpace(cols[nameIdx]), "TaskName") ||
			(len(cols) > 0 && strings.EqualFold(strings.TrimSpace(cols[0]), "HostName")) {
			for idx, h := range cols {
				switch strings.ToLower(strings.TrimSpace(h)) {
				case "taskname":
					nameIdx = idx
				case "status":
					statusIdx = idx
				case "task to run":
					runIdx = idx
				case "scheduled task state":
					stateIdx = idx
				}
			}
			continue
		}
		if len(cols) <= runIdx {
			continue
		}
		taskName := strings.TrimSpace(cols[nameIdx])
		taskToRun := strings.TrimSpace(cols[runIdx])
		status := ""
		if statusIdx >= 0 && statusIdx < len(cols) {
			status = strings.TrimSpace(cols[statusIdx])
		}
		taskState := ""
		if stateIdx >= 0 && stateIdx < len(cols) {
			taskState = strings.TrimSpace(cols[stateIdx])
		}

		if !isConflictingAGScheduledTask(taskName, taskToRun) {
			continue
		}
		// Skip tasks that are already disabled and not running so repeated takeovers stay clean.
		lowerState := strings.ToLower(taskState)
		lowerStatus := strings.ToLower(status)
		isRunning := lowerStatus == "running" || strings.Contains(lowerStatus, "работа") || strings.Contains(lowerStatus, "выполн")
		isDisabled := lowerState == "disabled" || strings.Contains(lowerState, "отключ")
		if isDisabled && !isRunning {
			continue
		}
		matched = append(matched, taskName)
	}
	return filterSafeAGTaskTargets(matched)
}

func discoverConflictingAGScheduledTasks() []string {
	ctx, cancel := context.WithTimeout(context.Background(), netshCmdTimeout)
	cmd := exec.CommandContext(ctx, "schtasks.exe", "/Query", "/FO", "CSV", "/V")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	cancel()
	if err == nil {
		return parseConflictingAGScheduledTasksCSV(string(out))
	}
	// Fallback direct query for known AG Unlocker DNS task if bulk /Query failed.
	for _, known := range conflictingAGScheduledTaskNames {
		qCtx, qCancel := context.WithTimeout(context.Background(), netshCmdTimeout)
		qCmd := exec.CommandContext(qCtx, "schtasks.exe", "/Query", "/TN", known, "/FO", "CSV", "/V")
		qCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		qOut, qErr := qCmd.CombinedOutput()
		qCancel()
		if qErr == nil {
			if parsed := parseConflictingAGScheduledTasksCSV(string(qOut)); len(parsed) > 0 {
				return parsed
			}
		}
	}
	return nil
}

func isSchtasksNotFoundOrStoppedError(out string) bool {
	lower := strings.ToLower(out)
	return strings.Contains(lower, "cannot find") ||
		strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "not currently running") ||
		strings.Contains(lower, "не удается найти") ||
		strings.Contains(lower, "не существует") ||
		strings.Contains(lower, "не выполняется")
}

func stopAndDisableConflictingAGTasks(tasks []string) error {
	var firstErr error
	for _, rawName := range filterSafeAGTaskTargets(tasks) {
		// Disable BEFORE stopping so Task Scheduler RestartCount policies cannot respawn ag_dns.exe.
		disCtx, disCancel := context.WithTimeout(context.Background(), netshCmdTimeout)
		disCmd := exec.CommandContext(disCtx, "schtasks.exe", "/Change", "/TN", rawName, "/DISABLE")
		disCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		disOut, disErr := disCmd.CombinedOutput()
		disCancel()
		if disErr != nil && !isSchtasksNotFoundOrStoppedError(string(disOut)) {
			if firstErr == nil {
				firstErr = fmt.Errorf("schtasks /Change /TN %q /DISABLE: %w (%s)", rawName, disErr, strings.TrimSpace(string(disOut)))
			}
		}

		endCtx, endCancel := context.WithTimeout(context.Background(), netshCmdTimeout)
		endCmd := exec.CommandContext(endCtx, "schtasks.exe", "/End", "/TN", rawName)
		endCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		endOut, endErr := endCmd.CombinedOutput()
		endCancel()
		if endErr != nil && !isSchtasksNotFoundOrStoppedError(string(endOut)) {
			if firstErr == nil {
				firstErr = fmt.Errorf("schtasks /End /TN %q: %w (%s)", rawName, endErr, strings.TrimSpace(string(endOut)))
			}
		}
	}
	return firstErr
}

func snapshotRunningProcesses() ([]processEntry, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, fmt.Errorf("Process32First: %w", err)
	}

	out := make([]processEntry, 0, 128)
	for {
		exe := strings.TrimSpace(windows.UTF16ToString(pe.ExeFile[:]))
		if exe != "" && pe.ProcessID != 0 {
			out = append(out, processEntry{
				pid: pe.ProcessID,
				exe: exe,
			})
		}
		pe.Size = uint32(unsafe.Sizeof(pe))
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return out, nil
}

func terminatePIDCleanly(pid uint32) error {
	if pid == 0 || pid == 4 {
		return nil
	}
	access := uint32(windows.PROCESS_TERMINATE | windows.SYNCHRONIZE)
	h, err := windows.OpenProcess(access, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer windows.CloseHandle(h)

	if err := windows.TerminateProcess(h, 1); err != nil {
		if ev, wErr := windows.WaitForSingleObject(h, 0); wErr == nil && ev == windows.WAIT_OBJECT_0 {
			return nil
		}
		return fmt.Errorf("TerminateProcess(%d): %w", pid, err)
	}
	ev, err := windows.WaitForSingleObject(h, processWaitTimeoutMs)
	if err != nil {
		return fmt.Errorf("WaitForSingleObject(%d): %w", pid, err)
	}
	if ev != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("WaitForSingleObject(%d) timed out (status=%d)", pid, ev)
	}
	return nil
}

type conflictMIBTCPRow struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type conflictMIBTCP6Row struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type conflictMIBUDPRow struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

func ntohsPortU32(raw uint32) uint16 {
	p := uint16(raw)
	return (p >> 8) | (p << 8)
}

func isLocalTCPPortReachable(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	listening, ok := hasLocalTCPListenerInTable(uint16(port))
	if ok {
		return listening
	}
	// Fallback probe only if GetExtendedTcpTable failed.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 120*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func hasLocalTCPListenerInTable(port uint16) (listening bool, ok bool) {
	if procConflictGetExtendedTCP.Find() != nil {
		return false, false
	}
	if found, tblOK := checkTCPListenerFamily(afINET, port); tblOK {
		if found {
			return true, true
		}
		found6, tbl6OK := checkTCPListenerFamily(afINET6, port)
		if tbl6OK {
			return found6, true
		}
		return false, true
	}
	return false, false
}

func queryIPHelperTable(pinner *runtime.Pinner, call func(bufPtr, sizePtr uintptr) uintptr) ([]uint64, bool) {
	var size uint32
	pinner.Pin(&size)
	ret := call(0, uintptr(unsafe.Pointer(&size)))
	if ret != winErrInsufficientBuf || size == 0 {
		return nil, false
	}

	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		nWords := (uint64(size) + 7) / 8
		if nWords == 0 {
			nWords = 1
		}
		words := make([]uint64, nWords)
		pinner.Pin(&words[0])
		ret = call(uintptr(unsafe.Pointer(&words[0])), uintptr(unsafe.Pointer(&size)))
		if ret == 0 {
			return words, true
		}
		pinner.Unpin()
		if ret != winErrInsufficientBuf || size == 0 || attempt == maxAttempts-1 {
			return nil, false
		}
		pinner.Pin(&size)
	}
	return nil, false
}

func checkTCPListenerFamily(af uint32, port uint16) (bool, bool) {
	var pinner runtime.Pinner
	defer pinner.Unpin()

	words, ok := queryIPHelperTable(&pinner, func(bufPtr, sizePtr uintptr) uintptr {
		ret, _, _ := procConflictGetExtendedTCP.Call(bufPtr, sizePtr, 0, uintptr(af), tcpTableOwnerPIDAll, 0)
		return ret
	})
	if !ok {
		return false, false
	}
	bufLen := uintptr(len(words)) * 8
	if bufLen < 4 {
		return false, false
	}
	basePtr := unsafe.Pointer(&words[0])
	count := *(*uint32)(basePtr)
	base := unsafe.Add(basePtr, 4)

	if af == afINET {
		rowSize := unsafe.Sizeof(conflictMIBTCPRow{})
		maxRows := (bufLen - 4) / rowSize
		if uintptr(count) > maxRows {
			count = uint32(maxRows)
		}
		var loopbackDWORD uint32
		*(*[4]byte)(unsafe.Pointer(&loopbackDWORD)) = [4]byte{127, 0, 0, 1}
		for i := uint32(0); i < count; i++ {
			row := (*conflictMIBTCPRow)(unsafe.Add(base, uintptr(i)*rowSize))
			if row.State != mibTCPStateListen || ntohsPortU32(row.LocalPort) != port {
				continue
			}
			if row.LocalAddr == loopbackDWORD || row.LocalAddr == 0 {
				return true, true
			}
		}
		return false, true
	}

	rowSize := unsafe.Sizeof(conflictMIBTCP6Row{})
	maxRows := (bufLen - 4) / rowSize
	if uintptr(count) > maxRows {
		count = uint32(maxRows)
	}
	var zero16 [16]byte
	loopback16 := [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	v4MappedLoop := [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}
	for i := uint32(0); i < count; i++ {
		row := (*conflictMIBTCP6Row)(unsafe.Add(base, uintptr(i)*rowSize))
		if row.State != mibTCPStateListen || ntohsPortU32(row.LocalPort) != port {
			continue
		}
		if row.LocalAddr == loopback16 || row.LocalAddr == zero16 || row.LocalAddr == v4MappedLoop {
			return true, true
		}
	}
	return false, true
}

func isAGDNSUDPActive() bool {
	if procConflictGetExtendedUDP.Find() != nil {
		return false
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()

	words, ok := queryIPHelperTable(&pinner, func(bufPtr, sizePtr uintptr) uintptr {
		ret, _, _ := procConflictGetExtendedUDP.Call(bufPtr, sizePtr, 0, afINET, udpTableOwnerPID, 0)
		return ret
	})
	if !ok {
		return false
	}
	bufLen := uintptr(len(words)) * 8
	if bufLen < 4 {
		return false
	}
	basePtr := unsafe.Pointer(&words[0])
	count := *(*uint32)(basePtr)
	rowSize := unsafe.Sizeof(conflictMIBUDPRow{})
	maxRows := (bufLen - 4) / rowSize
	if uintptr(count) > maxRows {
		count = uint32(maxRows)
	}
	var agDNSIP uint32
	*(*[4]byte)(unsafe.Pointer(&agDNSIP)) = [4]byte{127, 0, 0, 53}
	selfPID := uint32(os.Getpid())
	base := unsafe.Add(basePtr, 4)
	for i := uint32(0); i < count; i++ {
		row := (*conflictMIBUDPRow)(unsafe.Add(base, uintptr(i)*rowSize))
		if row.OwningPID == selfPID {
			continue
		}
		if ntohsPortU32(row.LocalPort) == agDNSPort && row.LocalAddr == agDNSIP {
			return true
		}
	}
	return false
}

func isExternalTunInterfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, protected := range []string{
		"ewwo", "wireguard", "amnezia", "openvpn", "tailscale", "zerotier", "proton", "zenno",
	} {
		if strings.Contains(lower, protected) {
			return false
		}
	}
	return strings.Contains(lower, nekoTunAdapterMark) ||
		strings.Contains(lower, "singbox_tun") ||
		strings.Contains(lower, "singbox-tun") ||
		strings.Contains(lower, "sing-tun")
}

func findActiveExternalTunInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var names []string
	for _, iface := range ifaces {
		if isExternalTunInterfaceName(iface.Name) && (iface.Flags&net.FlagUp) != 0 {
			names = append(names, iface.Name)
		}
	}
	return names
}

func disableNetworkInterface(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), netshCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "netsh", "interface", "set", "interface", "name="+trimmed, "admin=disabled")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("disable interface %q: %w (%s)", trimmed, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func parseLoopbackProxyPort(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Host == "" {
		return 0
	}
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host != "127.0.0.1" && host != "localhost" && host != "::1" && !strings.HasPrefix(host, "127.") {
		return 0
	}
	pStr := u.Port()
	if pStr == "" {
		return 0
	}
	port, convErr := strconv.Atoi(pStr)
	if convErr != nil || port <= 0 || port > 65535 {
		return 0
	}
	return port
}

func readAGLSProxy(root registry.Key, subKey string) (exists bool, exactName string, val string) {
	k, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE)
	if err != nil {
		return false, "", ""
	}
	defer k.Close()

	exactNames := existingValueNameMap(k)
	name, ok := exactNames[strings.ToLower(agLSProxyEnvName)]
	if !ok {
		name = agLSProxyEnvName
	}
	v, _, gErr := k.GetStringValue(name)
	if gErr != nil {
		return false, "", ""
	}
	return true, name, strings.TrimSpace(v)
}

func deleteAGLSProxy(root registry.Key, subKey, exactName string) (bool, error) {
	k, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("open env key %s: %w", subKey, err)
	}
	defer k.Close()

	target := exactName
	if target == "" {
		exactNames := existingValueNameMap(k)
		if found, ok := exactNames[strings.ToLower(agLSProxyEnvName)]; ok {
			target = found
		} else {
			target = agLSProxyEnvName
		}
	}
	if _, _, gErr := k.GetStringValue(target); gErr != nil {
		if errors.Is(gErr, registry.ErrNotExist) {
			return false, nil
		}
	}
	if err := k.DeleteValue(target); err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("delete %s: %w", target, err)
	}
	return true, nil
}

func deleteExternalLoopbackEnvVars(root registry.Key, subKey string, ewwoProxyPort int) ([]string, error) {
	k, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open env key %s: %w", subKey, err)
	}
	defer k.Close()

	exactNames := existingValueNameMap(k)
	var deleted []string
	var firstErr error
	for _, lowerTarget := range []string{"http_proxy", "https_proxy"} {
		exactName, exists := exactNames[lowerTarget]
		if !exists {
			continue
		}
		val, _, gErr := k.GetStringValue(exactName)
		if gErr != nil {
			continue
		}
		port := parseLoopbackProxyPort(val)
		if port <= 0 || (ewwoProxyPort > 0 && port == ewwoProxyPort) {
			continue
		}
		if dErr := k.DeleteValue(exactName); dErr != nil {
			if !errors.Is(dErr, registry.ErrNotExist) && firstErr == nil {
				firstErr = fmt.Errorf("delete external env %s: %w", exactName, dErr)
			}
			continue
		}
		if port != agCompatPort {
			RecordCapturedDeadCompatPort(port)
		}
		deleted = append(deleted, exactName)
	}
	return deleted, firstErr
}

func isAGNRPTSubkey(root registry.Key, fullPath string) bool {
	k, err := registry.OpenKey(root, fullPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	comment, _, _ := k.GetStringValue("Comment")
	displayName, _, _ := k.GetStringValue("DisplayName")
	return strings.EqualFold(strings.TrimSpace(comment), agNRPTComment) ||
		strings.Contains(strings.ToLower(displayName), agNRPTDisplaySub)
}

func findAGNRPTSubkeys(root registry.Key, parentPath string) []string {
	pk, err := registry.OpenKey(root, parentPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	subKeys, err := pk.ReadSubKeyNames(-1)
	_ = pk.Close()
	if err != nil {
		return nil
	}
	var matched []string
	for _, sub := range subKeys {
		fullPath := parentPath + `\` + sub
		if isAGNRPTSubkey(root, fullPath) {
			matched = append(matched, sub)
		}
	}
	return matched
}

func deleteNRPTSubkeys(root registry.Key, parentPath string, subKeys []string) (int, error) {
	if len(subKeys) == 0 {
		return 0, nil
	}
	removed := 0
	var firstErr error
	for _, sub := range subKeys {
		fullPath := parentPath + `\` + sub
		if err := registry.DeleteKey(root, fullPath); err != nil {
			if errors.Is(err, registry.ErrNotExist) {
				continue
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("delete NRPT %s: %w", sub, err)
			}
			continue
		}
		removed++
	}
	return removed, firstErr
}

func removeAGUnlockerNRPTViaPowerShell() error {
	psScript := fmt.Sprintf(
		"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '%s' -or $_.DisplayName -like '*AG Unlocker*' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; "+
			"Clear-DnsClientCache -ErrorAction SilentlyContinue",
		agNRPTComment,
	)
	return runNRPTPowerShell(psScript)
}

func isExternalConflictPort(port, ewwoProxyPort int) bool {
	if port <= 0 || (ewwoProxyPort > 0 && port == ewwoProxyPort) {
		return false
	}
	for _, p := range externalConflictPorts {
		if port == p {
			return true
		}
	}
	return false
}

func isExternalLoopbackProxyTarget(raw string, ewwoProxyPort int) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	for _, seg := range strings.Split(trimmed, ";") {
		tok := strings.TrimSpace(seg)
		if tok == "" {
			continue
		}
		if !strings.Contains(tok, "://") {
			if eq := strings.IndexByte(tok, '='); eq >= 0 {
				tok = strings.TrimSpace(tok[eq+1:])
			}
		}
		if port := parseLoopbackProxyPort(tok); isExternalConflictPort(port, ewwoProxyPort) {
			return true
		}
	}
	return false
}

func isNekoBoxProxyTarget(raw string) bool {
	return isExternalLoopbackProxyTarget(raw, 0)
}

func inspectExternalWinINet(root registry.Key, settingsPath, connPath string, ewwoProxyPort int) (hasActive bool, hasBackup bool) {
	if sk, err := registry.OpenKey(root, settingsPath, registry.QUERY_VALUE); err == nil {
		srv, _, srvErr := sk.GetStringValue("ProxyServer")
		pac, _, pacErr := sk.GetStringValue("AutoConfigURL")
		_ = sk.Close()
		if (srvErr == nil && isExternalLoopbackProxyTarget(srv, ewwoProxyPort)) || (pacErr == nil && isExternalLoopbackProxyTarget(pac, ewwoProxyPort)) {
			hasActive = true
		}
	}

	if !hasActive {
		if ck, err := registry.OpenKey(root, connPath, registry.QUERY_VALUE); err == nil {
			for _, bname := range []string{"DefaultConnectionSettings", "SavedLegacySettings"} {
				if raw, _, bErr := ck.GetBinaryValue(bname); bErr == nil {
					if _, blobSrv, _, _, ok := ParseConnectionSettingsBlob(raw); ok && isExternalLoopbackProxyTarget(blobSrv, ewwoProxyPort) {
						hasActive = true
						break
					}
				}
			}
			_ = ck.Close()
		}
	}

	backupPath := settingsPath + `\EwwoNetBackup`
	if bk, err := registry.OpenKey(root, backupPath, registry.QUERY_VALUE); err == nil {
		marker, _, mErr := bk.GetIntegerValue("HasBackup")
		if mErr == nil && marker == 1 {
			if srv, _, sErr := bk.GetStringValue("ProxyServer"); sErr == nil && isExternalLoopbackProxyTarget(srv, ewwoProxyPort) {
				hasBackup = true
			} else if pac, _, pErr := bk.GetStringValue("AutoConfigURL"); pErr == nil && isExternalLoopbackProxyTarget(pac, ewwoProxyPort) {
				hasBackup = true
			} else {
				for _, bname := range []string{"DefaultConnectionSettings", "SavedLegacySettings"} {
					if raw, _, bErr := bk.GetBinaryValue(bname); bErr == nil {
						if _, blobSrv, _, _, ok := ParseConnectionSettingsBlob(raw); ok && isExternalLoopbackProxyTarget(blobSrv, ewwoProxyPort) {
							hasBackup = true
							break
						}
					}
				}
			}
		}
		_ = bk.Close()
	}

	return hasActive, hasBackup
}

func clearExternalWinINet(root registry.Key, settingsPath, connPath string, ewwoProxyPort int) (clearedActive bool, clearedBackup bool, err error) {
	hasActive, hasBackup := inspectExternalWinINet(root, settingsPath, connPath, ewwoProxyPort)
	if !hasActive && !hasBackup {
		return false, false, nil
	}

	if hasBackup {
		backupPath := settingsPath + `\EwwoNetBackup`
		if delErr := registry.DeleteKey(root, backupPath); delErr == nil {
			clearedBackup = true
		} else if !errors.Is(delErr, registry.ErrNotExist) {
			return false, false, fmt.Errorf("delete external WinINet backup: %w", delErr)
		}
	}

	if hasActive {
		sawActiveExternal := false
		sk, openErr := registry.OpenKey(root, settingsPath, registry.QUERY_VALUE|registry.SET_VALUE)
		if openErr != nil {
			if !errors.Is(openErr, registry.ErrNotExist) {
				return false, clearedBackup, fmt.Errorf("open WinINet %s: %w", settingsPath, openErr)
			}
		} else {
			curEnable, _, enErr := sk.GetIntegerValue("ProxyEnable")
			srv, _, srvErr := sk.GetStringValue("ProxyServer")
			pac, _, pacErr := sk.GetStringValue("AutoConfigURL")
			if enErr != nil || curEnable != 0 {
				if sErr := sk.SetDWordValue("ProxyEnable", 0); sErr != nil {
					_ = sk.Close()
					return false, clearedBackup, fmt.Errorf("clear WinINet ProxyEnable: %w", sErr)
				}
				clearedActive = true
			}
			if srvErr == nil && isExternalLoopbackProxyTarget(srv, ewwoProxyPort) {
				sawActiveExternal = true
				if dErr := sk.DeleteValue("ProxyServer"); dErr != nil && !errors.Is(dErr, registry.ErrNotExist) {
					_ = sk.Close()
					return clearedActive, clearedBackup, fmt.Errorf("delete WinINet ProxyServer: %w", dErr)
				}
				_ = sk.DeleteValue("ProxyOverride")
				clearedActive = true
			}
			if pacErr == nil && isExternalLoopbackProxyTarget(pac, ewwoProxyPort) {
				sawActiveExternal = true
				if dErr := sk.DeleteValue("AutoConfigURL"); dErr != nil && !errors.Is(dErr, registry.ErrNotExist) {
					_ = sk.Close()
					return clearedActive, clearedBackup, fmt.Errorf("delete WinINet AutoConfigURL: %w", dErr)
				}
				clearedActive = true
			}
			_ = sk.Close()
		}

		if ck, cErr := registry.OpenKey(root, connPath, registry.QUERY_VALUE|registry.SET_VALUE); cErr == nil {
			var curCounter uint32 = 4
			needBlobReset := false
			for _, bname := range []string{"DefaultConnectionSettings", "SavedLegacySettings"} {
				if raw, _, bErr := ck.GetBinaryValue(bname); bErr == nil {
					if enabled, blobSrv, _, cnt, ok := ParseConnectionSettingsBlob(raw); ok {
						if cnt > curCounter {
							curCounter = cnt
						}
						if isExternalLoopbackProxyTarget(blobSrv, ewwoProxyPort) || (enabled && sawActiveExternal) {
							needBlobReset = true
						}
					}
				}
			}
			if needBlobReset {
				nextCounter := curCounter + 1
				if nextCounter < 5 {
					nextCounter = 5
				}
				blob := BuildConnectionSettingsBlob(false, "", "", nextCounter)
				_ = ck.SetBinaryValue("DefaultConnectionSettings", blob)
				_ = ck.SetBinaryValue("SavedLegacySettings", blob)
				clearedActive = true
			}
			_ = ck.Close()
		}
	}

	return clearedActive, clearedBackup, nil
}
