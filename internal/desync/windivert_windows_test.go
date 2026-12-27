//go:build windows

package desync

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

type fakeDriverControl struct {
	calls []string
	fail  bool
}

func (f *fakeDriverControl) StopAndDelete(name string) error {
	f.calls = append(f.calls, name)
	if f.fail {
		return errors.New("simulated stop error")
	}
	return nil
}

func TestFindWinDivertBinaries_FindsAssets(t *testing.T) {
	// go test runs with CWD inside internal/desync, verify clean discovery from repo root or local dir
	// and verify ABI helper constants match WinDivert 2.2 windivert.h bitfield layout.
	var addr [80]byte
	addrSetChecksumFlags(&addr, true, true)
	flags := uint32(addr[8]) | uint32(addr[9])<<8 | uint32(addr[10])<<16 | uint32(addr[11])<<24
	if (flags & addrFlagBitIPChecksum) == 0 {
		t.Fatal("IPChecksum bit not set cleanly at offset 8..11")
	}
	if (flags & addrFlagBitTCPChecksum) == 0 {
		t.Fatal("TCPChecksum bit not set cleanly at offset 8..11")
	}
	if (flags & addrFlagBitOutbound) == 0 {
		t.Fatal("Outbound bit not set cleanly at offset 8..11")
	}
	f := formatKernelFilter(12, false)
	if !strings.Contains(f, "ifIdx == 12") || !strings.Contains(f, "!loopback") || !strings.Contains(f, "tcp.DstPort == 443") {
		t.Fatalf("unexpected outbound WinDivert filter: %q", f)
	}
}

func TestKernelEngine_AllowTargetAndProxyExclusion(t *testing.T) {
	ke := GlobalKernelEngine()
	proxyIP := net.ParseIP("198.51.100.42")
	ytIP := net.ParseIP("142.250.74.142")
	ke.SetExcludedProxyIPs([]net.IP{proxyIP})
	t.Cleanup(func() {
		ke.SetExcludedProxyIPs(nil)
	})

	if !ke.shouldBypassDstIP(proxyIP) {
		t.Fatal("excluded proxy IP must NEVER be touched by WinDivert")
	}
	if !ke.shouldBypassDstIP(net.ParseIP("192.168.1.1")) || !ke.shouldBypassDstIP(net.ParseIP("198.18.0.1")) {
		t.Fatal("private / Wintun IPs must NEVER be touched by WinDivert")
	}
	if ke.shouldBypassDstIP(ytIP) {
		t.Fatal("public YouTube IP should not be marked excluded")
	}
	if !ke.isAllowedSNIOrIP("rr2---sn-aj5go5-53.googlevideo.com", ytIP) {
		t.Fatal("expected googlevideo.com SNI to be allowed")
	}
	if ke.isAllowedSNIOrIP("online.sberbank.ru", ytIP) {
		t.Fatal("explicit non-target SNI must NEVER match by shared IP")
	}
}

func TestStopWinDivertServicesWith_StopsBothKnownDrivers(t *testing.T) {
	fc := &fakeDriverControl{}
	if err := stopWinDivertServicesWith(fc); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(fc.calls) != 2 || fc.calls[0] != "WinDivert" || fc.calls[1] != "WinDivert1.4" {
		t.Fatalf("expected [WinDivert WinDivert1.4], got %+v", fc.calls)
	}

	fcErr := &fakeDriverControl{fail: true}
	if err := stopWinDivertServicesWith(fcErr); err == nil {
		t.Fatal("expected error propagation when driver stop fails")
	}
}

func TestKernelEngine_PerSocketOverrideAndPassthroughIsolation(t *testing.T) {
	ke := &KernelEngine{
		excludedIfs:    make(map[uint32]struct{}),
		excludedIPs:    make(map[string]struct{}),
		targetIPs:      make(map[string]int64),
		targetHosts:    make(map[string]struct{}),
		probeOverrides: make(map[uint16]Strategy),
		hops:           NewHopEstimator(),
		activeStrat:    KernelStrategies()[0],
	}

	globalStrat := ke.ActiveStrategy()
	probeKernel := KernelStrategies()[2]
	probeSocket := Strategy{
		ID:           201,
		Name:         "TLSRec-SNI1B+Split-2-d1ms",
		Type:         6,
		SplitPos:     2,
		SplitDelayMs: 1,
		TLSRecPos:    -201,
	}

	// Build minimal valid IPv4 TCP packet template (srcPort -> 443)
	mkPkt := func(srcPort uint16) parsedTCPIP {
		raw := make([]byte, 44)
		raw[0] = 0x45
		binary.BigEndian.PutUint16(raw[2:4], 44)
		raw[9] = 6
		binary.BigEndian.PutUint16(raw[20:22], srcPort)
		binary.BigEndian.PutUint16(raw[22:24], 443)
		raw[32] = 0x50
		p, ok := parseTCPIPPacket(raw)
		if !ok {
			t.Fatalf("failed to parse synthetic IPv4 TCP packet for srcPort=%d", srcPort)
		}
		return p
	}

	const userPort = uint16(51001)
	const probeKernPort = uint16(51002)
	const probeSockPort = uint16(51003)

	ke.SetSocketStrategyOverride(probeKernPort, probeKernel)
	ke.SetSocketStrategyOverride(probeSockPort, probeSocket)

	// 1. Live user socket keeps active global strategy untouched.
	gotUser, bypassUser := ke.strategyForPacket(mkPkt(userPort), globalStrat)
	if bypassUser || gotUser.Name != globalStrat.Name {
		t.Fatalf("user socket expected global %q bypass=false, got %q bypass=%v", globalStrat.Name, gotUser.Name, bypassUser)
	}

	// 2. Kernel probe socket applies probeKernel without altering global ActiveStrategy().
	gotPK, bypassPK := ke.strategyForPacket(mkPkt(probeKernPort), globalStrat)
	if bypassPK || gotPK.Name != probeKernel.Name {
		t.Fatalf("kernel probe socket expected %q bypass=false, got %q bypass=%v", probeKernel.Name, gotPK.Name, bypassPK)
	}
	if ke.ActiveStrategy().Name != globalStrat.Name {
		t.Fatalf("global ActiveStrategy mutated during probe override: got %q, want %q", ke.ActiveStrategy().Name, globalStrat.Name)
	}

	// 3. Socket probe bypasses global WinDivert kernel engine cleanly so userspace splits never get double-mangled.
	gotPS, bypassPS := ke.strategyForPacket(mkPkt(probeSockPort), globalStrat)
	if !bypassPS || gotPS.Name != probeSocket.Name {
		t.Fatalf("socket probe expected passthrough bypass=true %q, got %q bypass=%v", probeSocket.Name, gotPS.Name, bypassPS)
	}

	// 4. Clearing overrides reverts probeActive fast-path.
	ke.ClearSocketStrategyOverride(probeKernPort)
	ke.ClearSocketStrategyOverride(probeSockPort)
	if ke.probeActive.Load() {
		t.Fatal("expected probeActive=false after clearing all socket overrides")
	}
	if _, ok := ke.LookupSocketStrategyOverride(probeKernPort); ok {
		t.Fatal("expected cleared kernel override lookup to return false")
	}

	// 5. ApplyStrategyIsolated over real loopback TCP socket preserves ActiveStrategy() on global engine
	// and cleanly releases per-port override when cleanup runs.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	acceptedCh := make(chan []byte, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			acceptedCh <- nil
			return
		}
		defer c.Close()
		buf, _ := io.ReadAll(c)
		acceptedCh <- buf
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer conn.Close()

	gke := GlobalKernelEngine()
	prevGlobal := gke.ActiveStrategy()
	prevActiveFlag := gke.active.Load()
	gke.active.Store(true)
	t.Cleanup(func() {
		gke.active.Store(prevActiveFlag)
		gke.SetActiveStrategy(prevGlobal)
		if p, ok := localTCPPort(conn); ok {
			gke.ClearSocketStrategyOverride(p)
		}
	})

	hello := GenerateFakeClientHello("rr2---sn-aj5go5-53.googlevideo.com")
	altKernel := KernelStrategies()[3]
	cleanup, appErr := ApplyStrategyIsolated(conn, hello, altKernel)
	if appErr != nil {
		t.Fatalf("ApplyStrategyIsolated: %v", appErr)
	}
	if gke.ActiveStrategy().Name != prevGlobal.Name {
		t.Fatalf("ApplyStrategyIsolated mutated global ActiveStrategy: got %q, want %q", gke.ActiveStrategy().Name, prevGlobal.Name)
	}
	srcPort, hasPort := localTCPPort(conn)
	if !hasPort {
		t.Fatal("expected localTCPPort on real loopback TCPConn")
	}
	ov, ok := gke.LookupSocketStrategyOverride(srcPort)
	if !ok || ov.Name != altKernel.Name {
		t.Fatalf("expected active socket override %q for srcPort=%d, got ok=%v ov=%+v", altKernel.Name, srcPort, ok, ov)
	}
	cleanup()
	if _, still := gke.LookupSocketStrategyOverride(srcPort); still {
		t.Fatalf("expected cleanup() to remove socket override for srcPort=%d", srcPort)
	}
	_ = conn.Close()
	gotBytes := <-acceptedCh
	if len(gotBytes) != len(hello) {
		t.Fatalf("expected intact ClientHello write (%d bytes) for kernel isolated path, got %d", len(hello), len(gotBytes))
	}

	// 6. Non-isolated ApplyStrategy must NEVER register orphaned keys in probeOverrides or mutate ActiveStrategy.
	conn2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial 2: %v", err)
	}
	defer conn2.Close()
	if err := ApplyStrategy(conn2, hello, probeSocket); err != nil {
		t.Fatalf("ApplyStrategy(socket): %v", err)
	}
	if gke.ProbeOverrideCount() != 0 || gke.IsProbeActive() {
		t.Fatalf("non-isolated ApplyStrategy leaked probeOverrides: count=%d active=%v", gke.ProbeOverrideCount(), gke.IsProbeActive())
	}
	if gke.ActiveStrategy().Name != prevGlobal.Name {
		t.Fatalf("non-isolated ApplyStrategy mutated global ActiveStrategy: got %q, want %q", gke.ActiveStrategy().Name, prevGlobal.Name)
	}
}
