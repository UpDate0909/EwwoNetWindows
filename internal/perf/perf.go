package perf

import (
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Tier represents the coarse hardware capability class detected on startup.
type Tier string

const (
	TierEco      Tier = "eco"
	TierBalanced Tier = "balanced"
	TierTurbo    Tier = "turbo"

	minScaleMilli             = 450     // 0.45x floor under severe router NAT / ISP congestion
	maxScaleMilli             = 1000    // 1.00x baseline
	heavyUserTrafficThreshold = 250_000 // ~2 Mbps live user traffic triggers anti-stutter defer
	heavyDeferHoldWindow      = 6 * time.Second
)

// HardwareSnapshot holds real OS-measured CPU, free memory, physical NIC link, and gateway RTT metrics.
type HardwareSnapshot struct {
	CPULogical      int
	TotalRAMMB      uint64
	FreeRAMMB       uint64
	LinkSpeedMbps   uint64
	NICName         string
	LinkType        string // "wired", "wifi", "cellular", "unknown"
	RouterGatewayIP string
	RouterRTTMS     int64 // measured RTT in ms, -1 if unavailable
}

// GatewaySpecs holds physical NIC link classification and router gateway RTT probe results.
type GatewaySpecs struct {
	IfIndex         uint32
	NICName         string
	LinkType        string // "wired", "wifi", "cellular", "unknown"
	LinkSpeedMbps   uint64
	RouterGatewayIP string
	RouterRTTMS     int64 // measured RTT in ms, -1 if unavailable
}

var virtualAdapterTokens = []string{
	"wintun", "ewwo-tun", "ewwo", "neko", "sing", "wireguard", "tailscale",
	"amnezia", "clash", "proton", "hyper-v", "vethernet", "loopback", "vmware",
	"virtualbox", "zerotier", "openvpn", "tap-", "tap-windows", "virtual",
	"hamachi", "radmin", "isatap", "teredo", "utun",
}

func hasTokenWord(text, word string) bool {
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	}) {
		if tok == word {
			return true
		}
	}
	return false
}

func isVirtualAdapterName(names ...string) bool {
	for _, raw := range names {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" {
			continue
		}
		for _, tok := range virtualAdapterTokens {
			if strings.Contains(low, tok) {
				return true
			}
		}
		if hasTokenWord(low, "tun") {
			return true
		}
	}
	return false
}

func isVirtualTunnelIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return true
	}
	return (ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)) ||
		(ip4[0] == 172 && ip4[1] == 19) ||
		(ip4[0] == 10 && ip4[1] == 244)
}

func classifyLinkType(ifType, physMedium uint32, name, desc string) string {
	switch {
	case ifType == 71 || physMedium == 9 || physMedium == 1:
		return "wifi"
	case ifType == 243 || ifType == 244 || physMedium == 8:
		return "cellular"
	}
	c := strings.ToLower(name + " " + desc)
	if strings.Contains(c, "wi-fi") || strings.Contains(c, "wifi") || strings.Contains(c, "wlan") ||
		strings.Contains(c, "wireless") || strings.Contains(c, "802.11") || strings.Contains(c, "беспровод") {
		return "wifi"
	}
	if strings.Contains(c, "cellular") || strings.Contains(c, "wwan") ||
		strings.Contains(c, "rndis") || strings.Contains(c, "remote ndis") ||
		hasTokenWord(c, "lte") || hasTokenWord(c, "mobile") || hasTokenWord(c, "4g") || hasTokenWord(c, "5g") {
		return "cellular"
	}
	if physMedium == 14 || ifType == 6 || strings.Contains(c, "ethernet") || strings.Contains(c, "gigabit") || hasTokenWord(c, "gbe") {
		return "wired"
	}
	return "unknown"
}

// WorkerBudgets defines hardware-calibrated concurrency ceilings per subsystem.
type WorkerBudgets struct {
	TCPPing     int
	E2E         int
	Fetch       int
	DNSHealth   int
	DNSDiscover int
	DesyncBench int
	AutoDetect  int
	CapProbe    int
	SpeedProbe  int
}

// ComputeTierAndBudgets classifies hw into Eco / Balanced / Turbo and returns bounded
// network-safe concurrency ceilings (never uncapped so routers and remote APIs don't 429).
func ComputeTierAndBudgets(hw HardwareSnapshot) (Tier, WorkerBudgets) {
	cpus := hw.CPULogical
	if cpus <= 0 {
		cpus = 1
	}

	var tier Tier
	var b WorkerBudgets

	isLowMem := (hw.TotalRAMMB > 0 && hw.TotalRAMMB < 4096) || (hw.FreeRAMMB > 0 && hw.FreeRAMMB < 1800)
	isHighSpec := cpus >= 12 &&
		(hw.TotalRAMMB == 0 || hw.TotalRAMMB >= 12288) &&
		(hw.FreeRAMMB == 0 || hw.FreeRAMMB >= 6144) &&
		(hw.LinkSpeedMbps == 0 || hw.LinkSpeedMbps >= 500)

	switch {
	case cpus <= 2 || isLowMem:
		tier = TierEco
		b = WorkerBudgets{
			TCPPing:     28,
			E2E:         18,
			Fetch:       6,
			DNSHealth:   6,
			DNSDiscover: 4,
			DesyncBench: 3,
			AutoDetect:  4,
			CapProbe:    6,
			SpeedProbe:  2,
		}
	case isHighSpec:
		tier = TierTurbo
		b = WorkerBudgets{
			TCPPing:     88,
			E2E:         56,
			Fetch:       20,
			DNSHealth:   14,
			DNSDiscover: 8,
			DesyncBench: 8,
			AutoDetect:  12,
			CapProbe:    8,
			SpeedProbe:  4,
		}
		if hw.LinkSpeedMbps >= 900 {
			b.SpeedProbe = 5
		}
	default:
		tier = TierBalanced
		b = WorkerBudgets{
			TCPPing:     68,
			E2E:         48,
			Fetch:       16,
			DNSHealth:   12,
			DNSDiscover: 6,
			DesyncBench: 6,
			AutoDetect:  10,
			CapProbe:    8,
			SpeedProbe:  3,
		}
	}

	// Bandwidth-aware clamp for SpeedProbe downloads so 100 Mbps links never choke during benchmarking.
	if hw.LinkSpeedMbps > 0 && hw.LinkSpeedMbps <= 150 && b.SpeedProbe > 3 {
		b.SpeedProbe = 3
	}
	if hw.LinkSpeedMbps > 0 && hw.LinkSpeedMbps <= 40 && b.SpeedProbe > 2 {
		b.SpeedProbe = 2
	}

	// Gateway-aware clamp for cellular uplinks or congested/high-latency physical routers (RTT >= 150ms).
	// Unmeasured zero-value snapshots (LinkType=="" / RouterRTTMS<=0) are left untouched.
	if hw.LinkType == "cellular" || hw.RouterRTTMS >= 150 {
		if b.TCPPing > 42 {
			b.TCPPing = 42
		}
		if b.E2E > 28 {
			b.E2E = 28
		}
		if b.Fetch > 12 {
			b.Fetch = 12
		}
		if b.DNSHealth > 8 {
			b.DNSHealth = 8
		}
		if b.DNSDiscover > 4 {
			b.DNSDiscover = 4
		}
		if b.DesyncBench > 4 {
			b.DesyncBench = 4
		}
		if b.AutoDetect > 6 {
			b.AutoDetect = 6
		}
		if b.CapProbe > 6 {
			b.CapProbe = 6
		}
		if b.SpeedProbe > 2 {
			b.SpeedProbe = 2
		}
	}

	if runtime.GOOS == "android" {
		if b.TCPPing > 36 {
			b.TCPPing = 36
		}
		if b.E2E > 20 {
			b.E2E = 20
		}
		if b.Fetch > 10 {
			b.Fetch = 10
		}
		if b.DNSHealth > 8 {
			b.DNSHealth = 8
		}
		if b.DNSDiscover > 4 {
			b.DNSDiscover = 4
		}
		if b.DesyncBench > 4 {
			b.DesyncBench = 4
		}
		if b.AutoDetect > 6 {
			b.AutoDetect = 6
		}
		if b.CapProbe > 6 {
			b.CapProbe = 6
		}
		if b.SpeedProbe > 2 {
			b.SpeedProbe = 2
		}
	}

	return tier, b
}

// AutoTuner adapts subsystem concurrency to real host hardware, router/ISP congestion (AIMD),
// and active foreground user throughput without exposing manual tuning knobs.
type AutoTuner struct {
	mu   sync.RWMutex
	hw   HardwareSnapshot
	tier Tier
	base WorkerBudgets

	scaleMilli        atomic.Int32
	lastTrafficBytes  atomic.Uint64
	lastTrafficNano   atomic.Int64
	userThroughputBps atomic.Uint64
	heavyDeferUntilNs atomic.Int64
}

var (
	globalMu    sync.Mutex
	globalTuner *AutoTuner
)

// Global returns the process-wide AutoTuner, initializing lazily on first call.
func Global() *AutoTuner {
	globalMu.Lock()
	defer globalMu.Unlock()
	if globalTuner == nil {
		globalTuner = NewAutoTuner(DetectHardware(0))
	}
	return globalTuner
}

// InitForInterface probes hardware including physical NIC ifIndex (0 = default route NIC),
// installs the calibrated AutoTuner as Global(), and returns it.
func InitForInterface(physIfIndex uint32) *AutoTuner {
	hw := DetectHardware(physIfIndex)
	globalMu.Lock()
	defer globalMu.Unlock()
	if globalTuner == nil {
		globalTuner = NewAutoTuner(hw)
	} else {
		globalTuner.Reconfigure(hw)
	}
	return globalTuner
}

// NewAutoTuner builds an isolated AutoTuner for a given HardwareSnapshot (used by Global and unit tests).
func NewAutoTuner(hw HardwareSnapshot) *AutoTuner {
	if hw.CPULogical <= 0 {
		hw.CPULogical = runtime.NumCPU()
		if hw.CPULogical <= 0 {
			hw.CPULogical = 4
		}
	}
	tier, budgets := ComputeTierAndBudgets(hw)
	t := &AutoTuner{
		hw:   hw,
		tier: tier,
		base: budgets,
	}
	t.scaleMilli.Store(maxScaleMilli)
	return t
}

// Reconfigure updates hardware metrics on an existing AutoTuner instance.
func (t *AutoTuner) Reconfigure(hw HardwareSnapshot) {
	if t == nil {
		return
	}
	if hw.CPULogical <= 0 {
		hw.CPULogical = runtime.NumCPU()
	}
	tier, budgets := ComputeTierAndBudgets(hw)
	t.mu.Lock()
	t.hw = hw
	t.tier = tier
	t.base = budgets
	t.mu.Unlock()
}

// Snapshot returns current hardware info, tier, budgets, and active AIMD scale factor.
func (t *AutoTuner) Snapshot() (hw HardwareSnapshot, tier Tier, base WorkerBudgets, scale float64) {
	if t == nil {
		def := HardwareSnapshot{CPULogical: 4, LinkType: "unknown", RouterRTTMS: -1}
		defTier, defB := ComputeTierAndBudgets(def)
		return def, defTier, defB, 1.0
	}
	t.mu.RLock()
	hw = t.hw
	tier = t.tier
	base = t.base
	t.mu.RUnlock()
	scale = float64(t.scaleMilli.Load()) / 1000.0
	return hw, tier, base, scale
}

// SummaryString formats a concise single-line diagnostic summary for runtime logs.
func (t *AutoTuner) SummaryString() string {
	hw, tier, _, scale := t.Snapshot()
	linkType := hw.LinkType
	if linkType == "" {
		linkType = "unknown"
	}
	nic := hw.NICName
	if nic == "" {
		nic = "-"
	}
	gw := hw.RouterGatewayIP
	if gw == "" {
		gw = "-"
	}
	rttStr := "n/a"
	if hw.RouterRTTMS > 0 || (hw.RouterRTTMS == 0 && hw.RouterGatewayIP != "") {
		rttStr = fmt.Sprintf("%dms", hw.RouterRTTMS)
	}
	return fmt.Sprintf(
		"tier=%s cpu=%d ram_free=%d/%dMB link=%dMbps(%s nic=%q gw=%s rtt=%s) scale=%.2f [tcp=%d e2e=%d fetch=%d dns=%d/%d desync=%d ad=%d cap=%d spd=%d]",
		tier, hw.CPULogical, hw.FreeRAMMB, hw.TotalRAMMB, hw.LinkSpeedMbps,
		linkType, nic, gw, rttStr, scale,
		t.TCPPingConcurrency(), t.E2EConcurrency(), t.FetchConcurrency(),
		t.DNSHealthConcurrency(), t.DNSDiscoverConcurrency(),
		t.DesyncBenchConcurrency(), t.AutoDetectWorkers(),
		t.CapProbeConcurrency(), t.SpeedProbeConcurrency(),
	)
}

// StatusSummary returns the single-line hardware, gateway link, RTT, and budget summary.
func (t *AutoTuner) StatusSummary() string {
	return t.SummaryString()
}

func (t *AutoTuner) scaled(baseVal, minVal, maxVal int) int {
	milli := int(t.scaleMilli.Load())
	if milli <= 0 {
		milli = maxScaleMilli
	}
	v := (baseVal*milli + 500) / 1000
	if v < minVal {
		v = minVal
	}
	if v > maxVal {
		v = maxVal
	}
	return v
}

func (t *AutoTuner) TCPPingConcurrency() int {
	_, _, b, _ := t.Snapshot()
	return t.scaled(b.TCPPing, 16, 96)
}

func (t *AutoTuner) E2EConcurrency() int {
	_, _, b, _ := t.Snapshot()
	return t.scaled(b.E2E, 12, 64)
}

func (t *AutoTuner) FetchConcurrency() int {
	_, _, b, _ := t.Snapshot()
	return t.scaled(b.Fetch, 4, 20)
}

func (t *AutoTuner) DNSHealthConcurrency() int {
	_, _, b, _ := t.Snapshot()
	return t.scaled(b.DNSHealth, 4, 16)
}

func (t *AutoTuner) DNSDiscoverConcurrency() int {
	_, _, b, _ := t.Snapshot()
	return t.scaled(b.DNSDiscover, 3, 8)
}

func (t *AutoTuner) DesyncBenchConcurrency() int {
	_, _, b, _ := t.Snapshot()
	return t.scaled(b.DesyncBench, 2, 8)
}

func (t *AutoTuner) AutoDetectWorkers() int {
	_, _, b, _ := t.Snapshot()
	return t.scaled(b.AutoDetect, 4, 12)
}

func (t *AutoTuner) CapProbeConcurrency() int {
	_, _, b, _ := t.Snapshot()
	return t.scaled(b.CapProbe, 4, 10)
}

func (t *AutoTuner) SpeedProbeConcurrency() int {
	_, _, b, _ := t.Snapshot()
	if t.ShouldDeferHeavyProbes() {
		return 1
	}
	return t.scaled(b.SpeedProbe, 1, 5)
}

// RecordBatch applies AIMD congestion control using real network probe outcomes:
//   - isCleanTarget == true (DoH, SmartDNS, Stage-1 cached proxies, Desync targets):
//     backs off when failure rate >= 65% (router NAT or ISP stall), recovers cleanly when loss < 20%.
//   - isCleanTarget == false (raw unvetted public proxy lists):
//     backs off ONLY on near-total blackout (attempted >= 32 && succeeded == 0) so noisy free lists never false-trigger.
func (t *AutoTuner) RecordBatch(attempted, succeeded int, isCleanTarget bool) {
	if t == nil || attempted <= 0 {
		return
	}
	if succeeded < 0 {
		succeeded = 0
	}
	if succeeded > attempted {
		succeeded = attempted
	}
	failRate := float64(attempted-succeeded) / float64(attempted)

	shouldBackoff := false
	shouldRecover := false
	if isCleanTarget {
		if attempted >= 6 && failRate >= 0.65 {
			shouldBackoff = true
		} else if attempted >= 4 && failRate <= 0.20 {
			shouldRecover = true
		}
	} else {
		if attempted >= 32 && succeeded == 0 {
			shouldBackoff = true
		} else if attempted >= 16 && succeeded >= 2 {
			shouldRecover = true
		}
	}

	if !shouldBackoff && !shouldRecover {
		return
	}

	for {
		cur := t.scaleMilli.Load()
		var next int32
		if shouldBackoff {
			next = (cur * 72) / 100
			if next < minScaleMilli {
				next = minScaleMilli
			}
		} else {
			next = cur + 120
			if next > maxScaleMilli {
				next = maxScaleMilli
			}
		}
		if next == cur {
			return
		}
		if t.scaleMilli.CompareAndSwap(cur, next) {
			return
		}
	}
}

// SampleTrafficBytes records cumulative foreground byte counters (TUN + Desync) to detect
// active user games/streaming/downloads and automatically defer heavy background speed benchmarks.
func (t *AutoTuner) SampleTrafficBytes(totalBytes uint64, now time.Time) uint64 {
	if t == nil {
		return 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowNs := now.UnixNano()
	prevNs := t.lastTrafficNano.Swap(nowNs)
	prevBytes := t.lastTrafficBytes.Swap(totalBytes)

	if prevNs <= 0 || nowNs <= prevNs || totalBytes < prevBytes {
		t.userThroughputBps.Store(0)
		return 0
	}
	elapsedNs := nowNs - prevNs
	if elapsedNs < 250*int64(time.Millisecond) {
		return t.userThroughputBps.Load()
	}
	delta := totalBytes - prevBytes
	bps := uint64((float64(delta) * float64(time.Second)) / float64(elapsedNs))
	t.userThroughputBps.Store(bps)

	if bps >= heavyUserTrafficThreshold {
		t.heavyDeferUntilNs.Store(now.Add(heavyDeferHoldWindow).UnixNano())
	}
	return bps
}

// ParseProcMemInfo extracts total and available/free RAM in MiB from Linux/Android /proc/meminfo contents.
func ParseProcMemInfo(data []byte) (totalMB, freeMB uint64) {
	var memTotalKB, memAvailKB, memFreeKB, buffersKB, cachedKB uint64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			memTotalKB = val
		case "MemAvailable:":
			memAvailKB = val
		case "MemFree:":
			memFreeKB = val
		case "Buffers:":
			buffersKB = val
		case "Cached:":
			cachedKB = val
		}
	}
	availKB := memAvailKB
	if availKB == 0 {
		availKB = memFreeKB + buffersKB + cachedKB
	}
	return memTotalKB / 1024, availKB / 1024
}

// ShouldDeferHeavyProbes returns true when live user traffic has recently exceeded
// heavyUserTrafficThreshold (~2 Mbps) so background bandwidth probing won't cause stutter.
func (t *AutoTuner) ShouldDeferHeavyProbes() bool {
	if t == nil {
		return false
	}
	until := t.heavyDeferUntilNs.Load()
	return until > 0 && time.Now().UnixNano() < until
}
