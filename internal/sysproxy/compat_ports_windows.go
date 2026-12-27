//go:build windows

package sysproxy

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const compatCmdScanTimeout = 3 * time.Second

type cimProcRow struct {
	Name        string `json:"Name"`
	CommandLine string `json:"CommandLine"`
}

func isAnyLiveAGUnlockerRunning() bool {
	procs, err := snapshotRunningProcesses()
	if err != nil {
		return false
	}
	for _, p := range procs {
		if isAGUnlockerProcess(p.exe) {
			return true
		}
	}
	return false
}

func scanProxyServerProcessCmdLines() []cimProcRow {
	ctx, cancel := context.WithTimeout(context.Background(), compatCmdScanTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		`Get-CimInstance Win32_Process -Filter "CommandLine LIKE '%proxy-server%'" -ErrorAction SilentlyContinue | Select-Object Name,CommandLine | ConvertTo-Json -Compress`)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var rows []cimProcRow
		if json.Unmarshal([]byte(trimmed), &rows) == nil {
			return rows
		}
		return nil
	}
	var single cimProcRow
	if json.Unmarshal([]byte(trimmed), &single) == nil && (single.Name != "" || single.CommandLine != "") {
		return []cimProcRow{single}
	}
	return nil
}

// DiscoverDeadLoopbackCompatPorts discovers stale loopback proxy ports from stopped AGUnlocker
// markers, previously cleared env vars, and running desktop apps passing --proxy-server.
// Caller must only invoke when AutoTakeoverConflicts is enabled.
func DiscoverDeadLoopbackCompatPorts(ownedPorts ...int) CompatDiscovery {
	res := CompatDiscovery{
		AppPorts: make(map[int][]string),
	}
	var candidates []int

	// 1. Read AGUnlocker marker files ONLY when no live AGUnlocker process is active.
	if !isAnyLiveAGUnlockerRunning() {
		candidates = append(candidates, DiscoverAGUnlockerMarkerPorts(os.Getenv("LOCALAPPDATA"))...)
	}

	// 2. Include ports captured when EwwoNet cleared stale env vars / proxy pointers.
	candidates = append(candidates, SnapshotCapturedDeadCompatPorts()...)

	// 3. Inspect command lines of running apps passing --proxy-server=http(s)/socks5://127.0.0.1:<port>.
	noDNSAppSeen := make(map[string]struct{})
	appPortSeen := make(map[int]map[string]struct{})
	for _, row := range scanProxyServerProcessCmdLines() {
		exe := strings.TrimSpace(row.Name)
		if exe == "" || isProtectedProcess(exe) || isProxyClientProcess(exe) || isAGUnlockerProcess(exe) {
			continue
		}
		ports := ParseCompatProxyPortFromCmdLine(row.CommandLine)
		if len(ports) == 0 {
			continue
		}
		strictNoDNS := HasStrictNoDNSFlag(row.CommandLine)
		for _, p := range ports {
			candidates = append(candidates, p)
			if appPortSeen[p] == nil {
				appPortSeen[p] = make(map[string]struct{})
			}
			if _, ok := appPortSeen[p][exe]; !ok {
				appPortSeen[p][exe] = struct{}{}
				res.AppPorts[p] = append(res.AppPorts[p], exe)
			}
		}
		if strictNoDNS {
			if _, ok := noDNSAppSeen[exe]; !ok {
				noDNSAppSeen[exe] = struct{}{}
				res.BlockedNoDNSApps = append(res.BlockedNoDNSApps, exe)
			}
		}
	}

	excluded := append([]int(nil), ownedPorts...)
	// Port 53129 is managed by internal/antigravity's dedicated compatibility proxy.
	excluded = append(excluded, agCompatPort, 9090, 9099)
	res.Ports = FilterSafeCompatPorts(candidates, excluded, MaxCompatRelayPorts)
	return res
}
