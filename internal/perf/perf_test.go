package perf

import (
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestComputeTierAndBudgetsCalibration(t *testing.T) {
	// 1. Weak / low-RAM device -> TierEco
	ecoTier, eco := ComputeTierAndBudgets(HardwareSnapshot{CPULogical: 2, TotalRAMMB: 3584, FreeRAMMB: 900, LinkSpeedMbps: 50})
	if ecoTier != TierEco || eco.TCPPing >= 40 || eco.DesyncBench > 4 || eco.SpeedProbe > 2 {
		t.Fatalf("unexpected TierEco calibration: tier=%s budgets=%+v", ecoTier, eco)
	}

	// 2. Host-like i7-2600 (8 logical, 16GB RAM, 100 Mbps NIC) -> TierBalanced + SpeedProbe capped <=3
	balTier, bal := ComputeTierAndBudgets(HardwareSnapshot{CPULogical: 8, TotalRAMMB: 16384, FreeRAMMB: 7500, LinkSpeedMbps: 100})
	if balTier != TierBalanced || bal.TCPPing != 68 || bal.E2E != 48 || bal.Fetch != 16 || bal.DNSHealth != 12 || bal.DesyncBench != 6 || bal.SpeedProbe != 3 {
		t.Fatalf("unexpected TierBalanced calibration: tier=%s budgets=%+v", balTier, bal)
	}

	// 3. High-spec workstation + 1 Gbps NIC -> TierTurbo, capped safe anti-ban bounds
	turboTier, turbo := ComputeTierAndBudgets(HardwareSnapshot{CPULogical: 16, TotalRAMMB: 32768, FreeRAMMB: 20000, LinkSpeedMbps: 1000})
	if turboTier != TierTurbo || turbo.TCPPing != 88 || turbo.E2E != 56 || turbo.Fetch != 20 || turbo.SpeedProbe != 5 {
		t.Fatalf("unexpected TierTurbo calibration: tier=%s budgets=%+v", turboTier, turbo)
	}
}

func TestAutoTunerAIMDBackoffRecoveryAndAntiStutter(t *testing.T) {
	tuner := NewAutoTuner(HardwareSnapshot{CPULogical: 8, TotalRAMMB: 16384, FreeRAMMB: 7500, LinkSpeedMbps: 100})
	initTCP := tuner.TCPPingConcurrency()
	if initTCP != 68 {
		t.Fatalf("initial TCPPingConcurrency = %d, want 68", initTCP)
	}

	// Unvetted noisy proxy list with 2/40 alive MUST NOT trigger AIMD backoff.
	tuner.RecordBatch(40, 2, false)
	if got := tuner.TCPPingConcurrency(); got != 68 {
		t.Fatalf("noisy proxy wave falsely backed off: %d", got)
	}

	// Severe clean-target drop (1/10 alive) MUST trigger AIMD backoff (~0.72x).
	tuner.RecordBatch(10, 1, true)
	backedOff := tuner.TCPPingConcurrency()
	if backedOff >= initTCP || backedOff < 16 {
		t.Fatalf("expected AIMD backoff from %d, got %d", initTCP, backedOff)
	}

	// Subsequent healthy clean batches recover back to 1.0x.
	for i := 0; i < 4; i++ {
		tuner.RecordBatch(10, 10, true)
	}
	if recovered := tuner.TCPPingConcurrency(); recovered != initTCP {
		t.Fatalf("expected AIMD recovery to %d, got %d", initTCP, recovered)
	}

	// Active high user throughput triggers ShouldDeferHeavyProbes and caps SpeedProbeConcurrency=1.
	t0 := time.Now()
	tuner.SampleTrafficBytes(1_000_000, t0)
	bps := tuner.SampleTrafficBytes(3_000_000, t0.Add(time.Second))
	if bps < heavyUserTrafficThreshold {
		t.Fatalf("expected ~2 MB/s throughput, got %d", bps)
	}
	if !tuner.ShouldDeferHeavyProbes() || tuner.SpeedProbeConcurrency() != 1 {
		t.Fatalf("expected heavy probes deferred & SpeedProbeConcurrency=1 under heavy traffic (defer=%v spd=%d)",
			tuner.ShouldDeferHeavyProbes(), tuner.SpeedProbeConcurrency())
	}
}

func TestDetectHardwareLiveOS(t *testing.T) {
	hw := DetectHardware(0)
	if hw.CPULogical < 1 || hw.TotalRAMMB < 512 || hw.FreeRAMMB == 0 {
		t.Fatalf("unexpected live OS hardware snapshot: %+v", hw)
	}
	if hw.LinkType == "" {
		t.Fatalf("expected non-empty LinkType from DetectHardware, got %+v", hw)
	}
	t.Logf("Live OS Hardware: %+v -> %s", hw, Global().SummaryString())
}

func TestVirtualAdapterNameAndTunnelIPFiltering(t *testing.T) {
	virtualCases := [][2]string{
		{"ewwo-tun", "Wintun Userspace Tunnel"},
		{"neko-tun", "sing-tun Tunnel"},
		{"WireGuard Tunnel", "WireGuard"},
		{"Tailscale", "Tailscale Tunnel"},
		{"AmneziaWG", "AmneziaVPN"},
		{"Clash", "Clash Meta"},
		{"ProtonVPN", "Proton Tunnel"},
		{"vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"},
		{"VMware Network Adapter VMnet8", ""},
		{"VirtualBox Host-Only Network", ""},
		{"TAP-Windows Adapter V9", ""},
		{"Loopback Pseudo-Interface 1", ""},
	}
	for _, tc := range virtualCases {
		if !isVirtualAdapterName(tc[0], tc[1]) {
			t.Fatalf("isVirtualAdapterName(%q, %q) = false, want true", tc[0], tc[1])
		}
	}

	physicalCases := [][2]string{
		{"Ethernet", "Realtek PCIe GbE Family Controller"},
		{"Беспроводная сеть", "Intel(R) Wi-Fi 6 AX201 160MHz"},
		{"Fortune Ethernet", "Broadcom NetXtreme Gigabit Ethernet"},
		{"USB-C LAN", "ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter"},
	}
	for _, tc := range physicalCases {
		if isVirtualAdapterName(tc[0], tc[1]) {
			t.Fatalf("isVirtualAdapterName(%q, %q) = true, want false", tc[0], tc[1])
		}
	}

	blockedIPs := []string{"0.0.0.0", "127.0.0.1", "169.254.10.1", "198.18.0.1", "198.19.1.1", "172.19.0.1", "10.244.0.1", "224.0.0.1"}
	for _, ipStr := range blockedIPs {
		if !isVirtualTunnelIP(net.ParseIP(ipStr)) {
			t.Fatalf("isVirtualTunnelIP(%s) = false, want true", ipStr)
		}
	}
	validGateways := []string{"192.168.1.1", "192.168.2.1", "10.0.0.1", "172.16.0.1", "100.64.0.1"}
	for _, ipStr := range validGateways {
		if isVirtualTunnelIP(net.ParseIP(ipStr)) {
			t.Fatalf("isVirtualTunnelIP(%s) = true, want false", ipStr)
		}
	}
}

func TestClassifyLinkType(t *testing.T) {
	cases := []struct {
		name       string
		ifType     uint32
		physMedium uint32
		ifaceName  string
		desc       string
		want       string
	}{
		{"Ethernet_NDIS802_3", 6, 14, "Ethernet", "Realtek PCIe GbE Family Controller", "wired"},
		{"Ethernet_ByIfType", 6, 0, "Local Area Connection", "Intel Ethernet Connection", "wired"},
		{"WiFi_ByIfType", 71, 0, "Ethernet 2", "Generic Adapter", "wifi"},
		{"WiFi_ByPhysMed", 6, 9, "WLAN", "802.11ax Adapter", "wifi"},
		{"WiFi_ByCyrillicName", 0, 0, "Беспроводная сеть", "Realtek Wireless LAN", "wifi"},
		{"Cellular_ByIfType", 243, 8, "Cellular", "Fibocom L850-GL", "cellular"},
		{"Cellular_RNDIS_Tether", 6, 14, "Ethernet 4", "Remote NDIS based Internet Sharing Device", "cellular"},
		{"Cellular_LTE_Token", 0, 0, "USB Modem", "Qualcomm LTE Mobile Broadband", "cellular"},
		{"Unknown", 0, 0, "Custom Link", "Generic Bus", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyLinkType(tc.ifType, tc.physMedium, tc.ifaceName, tc.desc)
			if got != tc.want {
				t.Fatalf("classifyLinkType(%d, %d, %q, %q) = %q, want %q",
					tc.ifType, tc.physMedium, tc.ifaceName, tc.desc, got, tc.want)
			}
		})
	}
}

func TestComputeTierAndBudgetsGatewayAndCellularClamp(t *testing.T) {
	// Unmeasured/normal wired & wifi snapshots must NOT be clamped.
	_, normalWired := ComputeTierAndBudgets(HardwareSnapshot{
		CPULogical: 16, TotalRAMMB: 32768, FreeRAMMB: 20000, LinkSpeedMbps: 1000,
		LinkType: "wired", RouterGatewayIP: "192.168.1.1", RouterRTTMS: 1,
	})
	if normalWired.TCPPing != 88 || normalWired.E2E != 56 || normalWired.SpeedProbe != 5 {
		t.Fatalf("fast wired link unexpectedly clamped: %+v", normalWired)
	}

	_, unavailRTT := ComputeTierAndBudgets(HardwareSnapshot{
		CPULogical: 8, TotalRAMMB: 16384, FreeRAMMB: 7500, LinkSpeedMbps: 100,
		LinkType: "wifi", RouterRTTMS: -1,
	})
	if unavailRTT.TCPPing != 68 || unavailRTT.E2E != 48 || unavailRTT.SpeedProbe != 3 {
		t.Fatalf("unavailable RTT (-1) unexpectedly clamped: %+v", unavailRTT)
	}

	// Cellular link must clamp even when CPU/RAM are high and RTT is low/unavailable.
	_, cell := ComputeTierAndBudgets(HardwareSnapshot{
		CPULogical: 16, TotalRAMMB: 32768, FreeRAMMB: 20000, LinkSpeedMbps: 300,
		LinkType: "cellular", RouterGatewayIP: "192.168.42.129", RouterRTTMS: 25,
	})
	if cell.TCPPing > 42 || cell.E2E > 28 || cell.SpeedProbe > 2 {
		t.Fatalf("cellular link not clamped properly: %+v", cell)
	}

	// Congested Wi-Fi / high gateway RTT >= 150ms must clamp.
	_, highRTT := ComputeTierAndBudgets(HardwareSnapshot{
		CPULogical: 16, TotalRAMMB: 32768, FreeRAMMB: 20000, LinkSpeedMbps: 1000,
		LinkType: "wifi", RouterGatewayIP: "192.168.1.1", RouterRTTMS: 150,
	})
	if highRTT.TCPPing > 42 || highRTT.E2E > 28 || highRTT.SpeedProbe > 2 {
		t.Fatalf("high gateway RTT >= 150ms not clamped properly: %+v", highRTT)
	}
}

func TestAutoTunerStatusSummaryAndSnapshotIncludesGatewayMetrics(t *testing.T) {
	hw := HardwareSnapshot{
		CPULogical:      8,
		TotalRAMMB:      16384,
		FreeRAMMB:       8192,
		LinkSpeedMbps:   1000,
		NICName:         "Ethernet",
		LinkType:        "wired",
		RouterGatewayIP: "192.168.2.1",
		RouterRTTMS:     2,
	}
	tuner := NewAutoTuner(hw)
	gotHW, tier, _, scale := tuner.Snapshot()
	if tier != TierBalanced || scale != 1.0 || gotHW.NICName != "Ethernet" || gotHW.LinkType != "wired" ||
		gotHW.RouterGatewayIP != "192.168.2.1" || gotHW.RouterRTTMS != 2 {
		t.Fatalf("unexpected Snapshot: hw=%+v tier=%s scale=%.2f", gotHW, tier, scale)
	}

	summary := tuner.StatusSummary()
	if summary != tuner.SummaryString() {
		t.Fatalf("StatusSummary != SummaryString: %q vs %q", summary, tuner.SummaryString())
	}
	for _, wantSub := range []string{"wired", `nic="Ethernet"`, "gw=192.168.2.1", "rtt=2ms"} {
		if !strings.Contains(summary, wantSub) {
			t.Fatalf("summary %q missing %q", summary, wantSub)
		}
	}
}

func TestProbeGatewayRTTLiveOS(t *testing.T) {
	start := time.Now()
	gw := ProbeGatewayRTT(0, 450*time.Millisecond)
	elapsed := time.Since(start)

	if runtime.GOOS == "windows" {
		if elapsed > 900*time.Millisecond {
			t.Fatalf("ProbeGatewayRTT exceeded budget bounds: took %v", elapsed)
		}
		if gw.LinkType == "" {
			t.Fatalf("expected non-empty LinkType, got %+v", gw)
		}
		if gw.NICName != "" && isVirtualAdapterName(gw.NICName) {
			t.Fatalf("ProbeGatewayRTT selected virtual adapter %q: %+v", gw.NICName, gw)
		}
		if gw.RouterGatewayIP != "" {
			ip := net.ParseIP(gw.RouterGatewayIP)
			if ip == nil || isVirtualTunnelIP(ip) {
				t.Fatalf("ProbeGatewayRTT returned invalid/virtual gateway IP %q", gw.RouterGatewayIP)
			}
		}
		if gw.IfIndex != 0 {
			gwByIdx := ProbeGatewayRTT(gw.IfIndex, 450*time.Millisecond)
			if gwByIdx.NICName != gw.NICName || gwByIdx.RouterGatewayIP != gw.RouterGatewayIP {
				t.Fatalf("ProbeGatewayRTT(%d) mismatch: got %+v, want nic=%q gw=%q",
					gw.IfIndex, gwByIdx, gw.NICName, gw.RouterGatewayIP)
			}
		}
		t.Logf("Live Gateway Probe (%v): %+v", elapsed.Round(time.Millisecond), gw)
	} else {
		if gw.LinkType != "unknown" || gw.RouterRTTMS != -1 {
			t.Fatalf("non-Windows ProbeGatewayRTT unexpected: %+v", gw)
		}
	}
}

func TestParseProcMemInfo(t *testing.T) {
	sample := []byte("MemTotal:        3801088 kB\nMemFree:          210000 kB\nMemAvailable:    1454080 kB\n")
	tot, free := ParseProcMemInfo(sample)
	if tot != 3712 || free != 1420 {
		t.Fatalf("ParseProcMemInfo(MemAvailable) = (%d, %d), want (3712, 1420)", tot, free)
	}
	tier, _ := ComputeTierAndBudgets(HardwareSnapshot{CPULogical: 8, TotalRAMMB: tot, FreeRAMMB: free})
	if tier != TierEco {
		t.Fatalf("expected 3.7GB/1.4GB Android device to classify TierEco, got %s", tier)
	}

	legacy := []byte("MemTotal:        4096000 kB\nMemFree:          512000 kB\nBuffers:          128000 kB\nCached:           384000 kB\n")
	tot2, free2 := ParseProcMemInfo(legacy)
	if tot2 != 4000 || free2 != 1000 {
		t.Fatalf("ParseProcMemInfo(legacy fallback) = (%d, %d), want (4000, 1000)", tot2, free2)
	}
}
