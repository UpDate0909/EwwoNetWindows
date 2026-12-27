package sysproxy

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// MaxCompatRelayPorts caps the number of dynamic loopback compatibility relay listeners.
const MaxCompatRelayPorts = 8

// CompatDiscovery summarizes dead loopback proxy ports discovered from stopped tools,
// captured env vars, and running desktop app command lines.
type CompatDiscovery struct {
	Ports            []int            `json:"ports"`
	AppPorts         map[int][]string `json:"app_ports,omitempty"`
	BlockedNoDNSApps []string         `json:"blocked_no_dns_apps,omitempty"`
}

// CompatRelayReport describes active dynamic compatibility relay ports and blocked apps.
type CompatRelayReport struct {
	ActivePorts []int    `json:"active_ports"`
	BlockedApps []string `json:"blocked_apps"`
}

var (
	capturedCompatMu    sync.Mutex
	capturedCompatPorts []int

	compatStatusMu sync.RWMutex
	compatStatus   CompatRelayReport
)

// RecordCapturedDeadCompatPort stores a foreign loopback proxy port that EwwoNet cleared
// from user/system settings so the dynamic compatibility relay can bridge apps still using it.
func RecordCapturedDeadCompatPort(port int) {
	if port < 1024 || port > 65535 {
		return
	}
	capturedCompatMu.Lock()
	defer capturedCompatMu.Unlock()
	for _, existing := range capturedCompatPorts {
		if existing == port {
			return
		}
	}
	if len(capturedCompatPorts) >= MaxCompatRelayPorts*2 {
		capturedCompatPorts = append(capturedCompatPorts[1:], port)
		return
	}
	capturedCompatPorts = append(capturedCompatPorts, port)
}

// SnapshotCapturedDeadCompatPorts returns a copy of captured dead loopback proxy ports.
func SnapshotCapturedDeadCompatPorts() []int {
	capturedCompatMu.Lock()
	defer capturedCompatMu.Unlock()
	if len(capturedCompatPorts) == 0 {
		return nil
	}
	out := make([]int, len(capturedCompatPorts))
	copy(out, capturedCompatPorts)
	return out
}

// ClearCapturedDeadCompatPorts clears recorded dead loopback proxy ports.
func ClearCapturedDeadCompatPorts() {
	capturedCompatMu.Lock()
	capturedCompatPorts = nil
	capturedCompatMu.Unlock()
}

// SetCompatRelayStatus updates the live status snapshot of dynamic compatibility relays.
func SetCompatRelayStatus(activePorts []int, blockedApps []string) {
	compatStatusMu.Lock()
	defer compatStatusMu.Unlock()
	compatStatus = CompatRelayReport{
		ActivePorts: append([]int(nil), activePorts...),
		BlockedApps: append([]string(nil), blockedApps...),
	}
}

// GetCompatRelayStatus returns a copy of the current dynamic compatibility relay status.
func GetCompatRelayStatus() CompatRelayReport {
	compatStatusMu.RLock()
	defer compatStatusMu.RUnlock()
	ports := append([]int(nil), compatStatus.ActivePorts...)
	if ports == nil {
		ports = []int{}
	}
	apps := append([]string(nil), compatStatus.BlockedApps...)
	if apps == nil {
		apps = []string{}
	}
	return CompatRelayReport{
		ActivePorts: ports,
		BlockedApps: apps,
	}
}

// HasStrictNoDNSFlag reports whether a Chromium/Electron command line enforces MAP * ~NOTFOUND.
func HasStrictNoDNSFlag(cmdLine string) bool {
	low := strings.ToLower(cmdLine)
	return strings.Contains(low, "--host-resolver-rules") &&
		strings.Contains(low, "map * ~notfound")
}

// ParseCompatProxyPortFromCmdLine extracts unique valid loopback proxy ports (1024..65535)
// from Chromium/Electron --proxy-server command-line arguments.
func ParseCompatProxyPortFromCmdLine(cmdLine string) []int {
	if cmdLine == "" {
		return nil
	}
	low := strings.ToLower(cmdLine)
	var out []int
	seen := make(map[int]struct{})
	add := func(p int) {
		if p < 1024 || p > 65535 {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}

	const flag = "--proxy-server"
	offset := 0
	for {
		idx := strings.Index(low[offset:], flag)
		if idx < 0 {
			break
		}
		pos := offset + idx + len(flag)
		offset = pos
		if pos >= len(cmdLine) {
			break
		}
		ch := cmdLine[pos]
		if ch != '=' && ch != ' ' && ch != '\t' {
			continue
		}
		pos++
		for pos < len(cmdLine) && (cmdLine[pos] == ' ' || cmdLine[pos] == '\t') {
			pos++
		}
		if pos >= len(cmdLine) {
			break
		}
		var val string
		if cmdLine[pos] == '"' || cmdLine[pos] == '\'' {
			quote := cmdLine[pos]
			pos++
			end := strings.IndexByte(cmdLine[pos:], quote)
			if end < 0 {
				val = cmdLine[pos:]
				offset = len(cmdLine)
			} else {
				val = cmdLine[pos : pos+end]
				offset = pos + end + 1
			}
		} else {
			end := pos
			for end < len(cmdLine) && cmdLine[end] != ' ' && cmdLine[end] != '\t' {
				end++
			}
			val = cmdLine[pos:end]
			offset = end
		}
		for _, p := range parseLoopbackPortsFromSpec(val) {
			add(p)
		}
	}
	return out
}

func parseLoopbackPortsFromSpec(raw string) []int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var ports []int
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == ' ' || r == '\t'
	})
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if eq := strings.IndexByte(token, '='); eq >= 0 && eq+1 < len(token) {
			token = strings.TrimSpace(token[eq+1:])
		}
		if strings.EqualFold(token, "direct://") || strings.EqualFold(token, "direct") {
			continue
		}
		cand := token
		if !strings.Contains(cand, "://") {
			cand = "http://" + cand
		}
		u, err := url.Parse(cand)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.Trim(strings.TrimSpace(u.Hostname()), "[]"))
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			continue
		}
		portStr := u.Port()
		if portStr == "" {
			continue
		}
		p, err := strconv.Atoi(portStr)
		if err == nil && p >= 1024 && p <= 65535 {
			ports = append(ports, p)
		}
	}
	return ports
}

// DiscoverAGUnlockerMarkerPorts reads stale proxy port markers from %LOCALAPPDATA%\AGUnlocker
// strictly read-only without mutating third-party files.
func DiscoverAGUnlockerMarkerPorts(localAppData string) []int {
	localAppData = strings.TrimSpace(localAppData)
	if localAppData == "" {
		return nil
	}
	dir := filepath.Join(localAppData, "AGUnlocker")
	var out []int
	seen := make(map[int]struct{})
	add := func(p int) {
		if p < 1024 || p > 65535 {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}

	// Plain integer file: proxy_port
	if data, err := os.ReadFile(filepath.Join(dir, "proxy_port")); err == nil {
		if p, pErr := strconv.Atoi(strings.TrimSpace(string(data))); pErr == nil {
			add(p)
		}
	}

	// JSON marker files: {"port": 43129, ...}
	for _, name := range []string{"free-gemini-enabled", "paid-wfp-state.json"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(data) == 0 {
			continue
		}
		var doc struct {
			Port int `json:"port"`
		}
		if json.Unmarshal(data, &doc) == nil {
			add(doc.Port)
		}
	}
	return out
}

// FilterSafeCompatPorts deduplicates candidate ports, enforces [1024..65535],
// drops excluded ports, and caps the result at maxPorts.
func FilterSafeCompatPorts(candidates, excluded []int, maxPorts int) []int {
	if maxPorts <= 0 {
		maxPorts = MaxCompatRelayPorts
	}
	excl := make(map[int]struct{}, len(excluded))
	for _, p := range excluded {
		if p > 0 {
			excl[p] = struct{}{}
		}
	}
	seen := make(map[int]struct{}, len(candidates))
	out := make([]int, 0, len(candidates))
	for _, p := range candidates {
		if p < 1024 || p > 65535 {
			continue
		}
		if _, skip := excl[p]; skip {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
		if len(out) >= maxPorts {
			break
		}
	}
	return out
}
