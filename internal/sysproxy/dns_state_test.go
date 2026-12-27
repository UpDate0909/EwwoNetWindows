//go:build windows

package sysproxy

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

func TestDNSDirtyFlagInEphemeralStateSubkey(t *testing.T) {
	subKey := fmt.Sprintf(`Software\Ewwo\EwwoNet\StateTest_%d_%d`, os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, subKey)
	})

	if isDNSDirtyAt(registry.CURRENT_USER, subKey) {
		t.Fatal("expected isDNSDirtyAt=false before key exists")
	}
	if err := setDNSDirtyFlagAt(registry.CURRENT_USER, subKey, true); err != nil {
		t.Fatalf("setDNSDirtyFlagAt(true) failed: %v", err)
	}
	if !isDNSDirtyAt(registry.CURRENT_USER, subKey) {
		t.Fatal("expected isDNSDirtyAt=true after setting dirty")
	}
	if err := setDNSDirtyFlagAt(registry.CURRENT_USER, subKey, false); err != nil {
		t.Fatalf("setDNSDirtyFlagAt(false) failed: %v", err)
	}
	if isDNSDirtyAt(registry.CURRENT_USER, subKey) {
		t.Fatal("expected isDNSDirtyAt=false after clearing dirty")
	}
}

func TestIsEwwoNetDNSTokenAndAdapterFiltering(t *testing.T) {
	staleTokens := []string{
		"127.0.0.1",
		" 198.18.0.2 ",
		"127.65.0.53",
		"::1",
		"0:0:0:0:0:0:0:1",
		"127.0.0.1:53",
		"[::1]:53",
	}
	for _, tok := range staleTokens {
		if !IsEwwoNetDNSToken(tok) {
			t.Fatalf("IsEwwoNetDNSToken(%q) = false, want true", tok)
		}
	}

	safeTokens := []string{
		"",
		"192.168.1.1",
		"1.1.1.1",
		"8.8.8.8",
		"127.0.0.53",
		"198.18.0.1",
		"2606:4700:4700::1111",
		"::2",
	}
	for _, tok := range safeTokens {
		if IsEwwoNetDNSToken(tok) {
			t.Fatalf("IsEwwoNetDNSToken(%q) = true, want false", tok)
		}
	}

	kept, hadStale := filterStaleDNSTokens([]string{"127.0.0.1", "8.8.8.8", "198.18.0.2", "1.1.1.1", "8.8.8.8", "::1", "127.65.0.53"})
	if !hadStale {
		t.Fatal("expected hadStale=true")
	}
	wantKept := []string{"8.8.8.8", "1.1.1.1"}
	if !reflect.DeepEqual(kept, wantKept) {
		t.Fatalf("filterStaleDNSTokens kept = %v, want %v", kept, wantKept)
	}

	protectedNames := []struct {
		name string
		desc string
	}{
		{"ewwo-tun", "Wintun Userspace Tunnel"},
		{"neko-tun", "sing-tun Tunnel"},
		{"WireGuard Tunnel", "WireGuard Tunnel"},
		{"Tailscale", "Tailscale Tunnel"},
		{"AmneziaWG", "AmneziaWG Tunnel"},
		{"Clash", "Clash Meta Tunnel"},
		{"ProtonVPN", "ProtonVPN Tunnel"},
		{"VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter"},
		{"VirtualBox Host-Only Network", "VirtualBox Host-Only Ethernet Adapter"},
		{"vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter"},
	}
	for _, tc := range protectedNames {
		if !isProtectedAdapter(tc.name, tc.desc) {
			t.Fatalf("expected protected adapter (%q, %q) to be skipped", tc.name, tc.desc)
		}
	}

	physicalNames := []struct {
		name string
		desc string
	}{
		{"Ethernet", "Realtek PCIe GbE Family Controller"},
		{"Беспроводная сеть", "Intel(R) Wi-Fi 6 AX201 160MHz"},
		{"USB Ethernet 2", "ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter"},
	}
	for _, tc := range physicalNames {
		if isProtectedAdapter(tc.name, tc.desc) {
			t.Fatalf("unexpected protected match for physical adapter (%q, %q)", tc.name, tc.desc)
		}
	}
}

func TestProbeLocalDNSReadyAndWait(t *testing.T) {
	// 1. Live UDP DNS responder
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	defer pc.Close()

	var rejectMismatched atomic.Bool
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			if rejectMismatched.Load() {
				// Flip txID so client must reject invalid response
				resp[0] ^= 0xff
				resp[2] = 0x81
				resp[3] = 0x80
			} else {
				resp[2] = 0x81
				resp[3] = 0x80
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	if !ProbeLocalDNSReady(pc.LocalAddr().String()) {
		t.Fatalf("expected ProbeLocalDNSReady=true against live UDP DNS socket %s", pc.LocalAddr())
	}

	// Invalid txID must fail both UDP and closed TCP fallback
	rejectMismatched.Store(true)
	if ProbeLocalDNSReady(pc.LocalAddr().String()) {
		t.Fatal("expected ProbeLocalDNSReady=false when txID mismatches")
	}

	// 2. Live TCP DNS responder (with UDP closed)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lBuf [2]byte
				if _, rErr := io.ReadFull(c, lBuf[:]); rErr != nil {
					return
				}
				qLen := int(binary.BigEndian.Uint16(lBuf[:]))
				if qLen < 12 || qLen > 4096 {
					return
				}
				q := make([]byte, qLen)
				if _, rErr := io.ReadFull(c, q); rErr != nil {
					return
				}
				q[2] = 0x81
				q[3] = 0x80
				_, _ = c.Write(lBuf[:])
				_, _ = c.Write(q)
			}(conn)
		}
	}()

	if !ProbeLocalDNSReady(ln.Addr().String()) {
		t.Fatalf("expected ProbeLocalDNSReady=true against live TCP DNS listener %s", ln.Addr())
	}

	// 3. Closed loopback port must fail quickly and WaitForLocalSmartDNS returns false
	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen closed port probe: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	if ProbeLocalDNSReady(closedAddr) {
		t.Fatalf("expected ProbeLocalDNSReady=false on closed port %s", closedAddr)
	}
	if WaitForLocalSmartDNS(closedAddr, 60*time.Millisecond) {
		t.Fatalf("expected WaitForLocalSmartDNS=false on closed port %s", closedAddr)
	}

	// 4. Live WaitForLocalSmartDNS recovers once real UDP socket begins answering after initial dropped query
	var udpCount atomic.Int32
	pcRetry, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket retry failed: %v", err)
	}
	defer pcRetry.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rErr := pcRetry.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n < 12 || udpCount.Add(1) == 1 {
				continue // simulate DNS server still warming up on first packet
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			resp[2] = 0x81
			resp[3] = 0x80
			_, _ = pcRetry.WriteTo(resp, addr)
		}
	}()
	if !WaitForLocalSmartDNS(pcRetry.LocalAddr().String(), 900*time.Millisecond) {
		t.Fatalf("expected WaitForLocalSmartDNS=true on retry against live UDP socket")
	}

	// 5. Retry helper succeeds once readiness flips true
	attempts := 0
	ok := probeLocalDNSWithRetry(func() bool {
		attempts++
		return attempts >= 3
	}, 250*time.Millisecond, 5*time.Millisecond)
	if !ok || attempts != 3 {
		t.Fatalf("expected probeLocalDNSWithRetry to succeed on attempt 3, got ok=%v attempts=%d", ok, attempts)
	}
}

func TestRecoverStaleDNSWithEnvLifecycle(t *testing.T) {
	base := fmt.Sprintf(`Software\Ewwo\EwwoNet\StateTest_%d_%d`, os.Getpid(), time.Now().UnixNano())
	stateSub := base + `\State`
	backupSub := base + `\DNSBackup`
	t.Cleanup(func() {
		deleteRegistryTree(registry.CURRENT_USER, base)
	})

	// Case 1: Clean startup (DnsDirty=0, no stale adapter tokens) -> no-op, returns false, nil
	var nrptRestored, cacheFlushed, stripCalled, backupCalled int
	cleanEnv := dnsRecoveryEnv{
		stateRoot:    registry.CURRENT_USER,
		stateSubKey:  stateSub,
		backupRoot:   registry.CURRENT_USER,
		backupSubKey: backupSub,
		listAdapters: func() ([]physicalAdapterDNSState, error) {
			return []physicalAdapterDNSState{
				{
					IfIndex:      8,
					AdapterName:  "Ethernet",
					Description:  "Realtek PCIe GbE Family Controller",
					NameServerV4: []string{"192.168.1.1"},
					ActiveDNS:    []string{"192.168.1.1"},
				},
				{
					IfIndex:      7,
					AdapterName:  "ewwo-tun",
					Description:  "Wintun Userspace Tunnel",
					NameServerV4: []string{"127.0.0.1"},
					ActiveDNS:    []string{"198.18.0.2"},
				},
			}, nil
		},
		restoreAdapter: func(b adapterDNSBackupEntry) error {
			backupCalled++
			return nil
		},
		stripAdapterToken: func(a physicalAdapterDNSState, keepV4, keepV6 []string, fixV4, fixV6 bool) error {
			stripCalled++
			return nil
		},
		probeLocalDNS: func(string) bool { return false },
		restoreNRPT: func() error {
			nrptRestored++
			return nil
		},
		flushDNS: func() error {
			cacheFlushed++
			return nil
		},
	}

	recovered, err := recoverStaleDNSWithEnv(cleanEnv)
	if err != nil || recovered {
		t.Fatalf("clean startup: got (%v, %v), want (false, nil)", recovered, err)
	}
	if nrptRestored != 0 || cacheFlushed != 0 || stripCalled != 0 || backupCalled != 0 {
		t.Fatalf("clean startup invoked unexpected mutators: nrpt=%d flush=%d strip=%d backup=%d",
			nrptRestored, cacheFlushed, stripCalled, backupCalled)
	}

	// Case 2: DnsDirty=1 + saved DNSBackup + stale physical adapter + local DNS NOT ready
	if err := setDNSDirtyFlagAt(registry.CURRENT_USER, stateSub, true); err != nil {
		t.Fatalf("setDNSDirtyFlagAt(true): %v", err)
	}
	bk, _, err := registry.CreateKey(registry.CURRENT_USER, backupSub, registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey(%s): %v", backupSub, err)
	}
	rawBackup, _ := json.Marshal(adapterDNSBackupEntry{
		IfIndex:         8,
		InterfaceGUID:   "{51F26272-0000-0000-0000-000000000008}",
		AdapterName:     "Ethernet",
		OriginalMode:    "static",
		OriginalServers: []string{"127.0.0.1", "8.8.8.8"},
	})
	_ = bk.SetStringValue("if_8", string(rawBackup))
	_ = bk.Close()

	var restoredEntries []adapterDNSBackupEntry
	type stripCall struct {
		ifIndex uint32
		keepV4  []string
		keepV6  []string
		fixV4   bool
		fixV6   bool
	}
	var stripCalls []stripCall

	dirtyEnv := cleanEnv
	adapterPass := 0
	dirtyEnv.listAdapters = func() ([]physicalAdapterDNSState, error) {
		adapterPass++
		if adapterPass == 1 {
			return []physicalAdapterDNSState{
				{
					IfIndex:      8,
					AdapterName:  "Ethernet",
					Description:  "Realtek PCIe GbE Family Controller",
					NameServerV4: []string{"127.0.0.1", "8.8.8.8"},
				},
				{
					IfIndex:      12,
					AdapterName:  "Wi-Fi",
					Description:  "Intel(R) Wi-Fi 6 AX201",
					NameServerV4: []string{"198.18.0.2", "1.1.1.1"},
					NameServerV6: []string{"::1"},
				},
				{
					IfIndex:      99,
					AdapterName:  "ProtonVPN",
					Description:  "ProtonVPN Tunnel",
					NameServerV4: []string{"127.0.0.1"},
				},
			}, nil
		}
		// After DNSBackup restored if_8, only if_12 still needs stale token stripping
		return []physicalAdapterDNSState{
			{
				IfIndex:      8,
				AdapterName:  "Ethernet",
				Description:  "Realtek PCIe GbE Family Controller",
				NameServerV4: []string{"8.8.8.8"},
			},
			{
				IfIndex:      12,
				AdapterName:  "Wi-Fi",
				Description:  "Intel(R) Wi-Fi 6 AX201",
				NameServerV4: []string{"198.18.0.2", "1.1.1.1"},
				NameServerV6: []string{"::1"},
			},
			{
				IfIndex:      99,
				AdapterName:  "ProtonVPN",
				Description:  "ProtonVPN Tunnel",
				NameServerV4: []string{"127.0.0.1"},
			},
		}, nil
	}
	dirtyEnv.restoreAdapter = func(b adapterDNSBackupEntry) error {
		restoredEntries = append(restoredEntries, b)
		return nil
	}
	dirtyEnv.stripAdapterToken = func(a physicalAdapterDNSState, keepV4, keepV6 []string, fixV4, fixV6 bool) error {
		stripCalls = append(stripCalls, stripCall{a.IfIndex, keepV4, keepV6, fixV4, fixV6})
		return nil
	}

	recovered, err = recoverStaleDNSWithEnv(dirtyEnv)
	if err != nil || !recovered {
		t.Fatalf("dirty recovery failed: (%v, %v)", recovered, err)
	}
	if len(restoredEntries) != 1 || !reflect.DeepEqual(restoredEntries[0].OriginalServers, []string{"8.8.8.8"}) {
		t.Fatalf("unexpected restored backup entries (must filter 127.0.0.1): %+v", restoredEntries)
	}
	if len(stripCalls) != 1 || stripCalls[0].ifIndex != 12 || !stripCalls[0].fixV4 || !stripCalls[0].fixV6 ||
		!reflect.DeepEqual(stripCalls[0].keepV4, []string{"1.1.1.1"}) || len(stripCalls[0].keepV6) != 0 {
		t.Fatalf("unexpected strip calls (expected only Wi-Fi if=12, skipping restored if=8 and protected ProtonVPN): %+v", stripCalls)
	}
	if nrptRestored != 1 || cacheFlushed != 1 {
		t.Fatalf("expected nrptRestored=1 cacheFlushed=1, got %d / %d", nrptRestored, cacheFlushed)
	}
	if isDNSDirtyAt(registry.CURRENT_USER, stateSub) {
		t.Fatal("expected DnsDirty cleared to 0 after recovery")
	}
	if _, openErr := registry.OpenKey(registry.CURRENT_USER, backupSub, registry.QUERY_VALUE); !errors.Is(openErr, registry.ErrNotExist) {
		t.Fatalf("expected DNSBackup key deleted after clearing all entries, openErr=%v", openErr)
	}

	// Case 3: DnsDirty=0, but stale 127.65.0.53 on physical NIC while 127.0.0.1:53 IS ready -> skip RestoreAutonomousDNS
	nrptRestored = 0
	cacheFlushed = 0
	stripCalls = nil
	staleActiveLocalEnv := cleanEnv
	staleActiveLocalEnv.listAdapters = func() ([]physicalAdapterDNSState, error) {
		return []physicalAdapterDNSState{
			{
				IfIndex:      8,
				AdapterName:  "Ethernet",
				Description:  "Realtek PCIe GbE Family Controller",
				NameServerV4: []string{"127.65.0.53"},
			},
		}, nil
	}
	staleActiveLocalEnv.stripAdapterToken = func(a physicalAdapterDNSState, keepV4, keepV6 []string, fixV4, fixV6 bool) error {
		stripCalls = append(stripCalls, stripCall{a.IfIndex, keepV4, keepV6, fixV4, fixV6})
		return nil
	}
	staleActiveLocalEnv.probeLocalDNS = func(addr string) bool {
		return addr == "127.0.0.1:53"
	}

	recovered, err = recoverStaleDNSWithEnv(staleActiveLocalEnv)
	if err != nil || !recovered {
		t.Fatalf("stale NIC with active local DNS: got (%v, %v), want (true, nil)", recovered, err)
	}
	if len(stripCalls) != 1 || !stripCalls[0].fixV4 || stripCalls[0].fixV6 {
		t.Fatalf("expected single IPv4 strip call, got %+v", stripCalls)
	}
	if nrptRestored != 0 {
		t.Fatalf("expected RestoreAutonomousDNS NOT called while 127.0.0.1:53 is responding, got %d", nrptRestored)
	}
	if cacheFlushed != 1 {
		t.Fatalf("expected FlushDNSResolverCache called once, got %d", cacheFlushed)
	}
}

func TestAutonomousDNSBackupIncludesAndRestoresIPv6(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping registry test in short mode")
	}
	prefix := fmt.Sprintf(`Software\EwwoNet_DNSV6_Test_%d_%d`, os.Getpid(), time.Now().UnixNano())
	stateSub := prefix + `\State`
	backupSub := prefix + `\DNSBackup`
	nrptSub := prefix + `\NRPT`
	dohSub := prefix + `\DoH`
	t.Cleanup(func() {
		for _, sub := range []string{stateSub, backupSub, nrptSub, dohSub, prefix} {
			_ = registry.DeleteKey(registry.CURRENT_USER, sub)
		}
	})

	adapters := []physicalAdapterDNSState{
		{
			IfIndex:       7,
			InterfaceGUID: "{TEST-V6-GUID}",
			AdapterName:   "Ethernet",
			Description:   "Realtek PCIe",
			NameServerV4:  []string{"192.168.1.1"},
			NameServerV6:  []string{"2001:4860:4860::8888"},
		},
	}

	var applied []string
	var restored []adapterDNSBackupEntry
	env := autonomousDNSEnv{
		stateRoot:      registry.CURRENT_USER,
		stateSubKey:    stateSub,
		backupRoot:     registry.CURRENT_USER,
		backupSubKey:   backupSub,
		nrptRoot:       registry.CURRENT_USER,
		nrptParentKey:  nrptSub,
		dohRoot:        registry.CURRENT_USER,
		dohIfParamsKey: dohSub,
		listAdapters: func() ([]physicalAdapterDNSState, error) {
			return append([]physicalAdapterDNSState(nil), adapters...), nil
		},
		ipv6LoopbackReady: func() bool { return true },
		applyNetshDNS: func(proto, target string, servers []string) error {
			applied = append(applied, fmt.Sprintf("%s:%s=%s", proto, target, strings.Join(servers, ",")))
			if proto == "ipv4" {
				adapters[0].NameServerV4 = servers
			} else {
				adapters[0].NameServerV6 = servers
			}
			return nil
		},
		restoreAdapter: func(b adapterDNSBackupEntry) error {
			restored = append(restored, b)
			return nil
		},
		flushDNS: func() error { return nil },
	}

	if err := configureAutonomousDNSWithEnv("127.0.0.1:53", env); err != nil {
		t.Fatalf("configureAutonomousDNSWithEnv: %v", err)
	}
	if len(applied) != 2 || applied[0] != "ipv4:7=127.0.0.1" || applied[1] != "ipv6:7=::1" {
		t.Fatalf("applied = %v, want [ipv4:7=127.0.0.1 ipv6:7=::1]", applied)
	}
	if err := restoreAutonomousDNSWithEnv(env); err != nil {
		t.Fatalf("restoreAutonomousDNSWithEnv: %v", err)
	}
	if len(restored) != 1 || restored[0].OriginalModeV6 != "static" || !reflect.DeepEqual(restored[0].OriginalServersV6, []string{"2001:4860:4860::8888"}) {
		t.Fatalf("unexpected restored IPv6 backup: %+v", restored)
	}
}
