//go:build windows

package tun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/windows"

	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
)

// Manager orchestrates the lifecycle of the ephemeral ewwo-tun Wintun device,
// OS bypass routes, and gVisor userspace Netstack.
type Manager struct {
	opMu          sync.Mutex // serializes Start/Stop without blocking Stats() or config updates
	routeUpdateMu sync.Mutex // serializes OS bypass route updates to prevent out-of-order overwrites
	mu            sync.Mutex

	socksAddr       string
	dnsClient       *dns.DoHClient
	dialTarget            DialTargetFunc
	dialUDPTarget         DialUDPTargetFunc
	shouldBypassUDP       ShouldBypassUDPFunc
	shouldBypassUDPForApp ShouldBypassUDPForAppFunc

	proxyIPs    []net.IP
	proxyGen    uint64
	physGW      net.IP
	physIfIndex uint32

	dev      *WintunDevice
	netstack atomic.Pointer[Netstack]

	runCancel context.CancelFunc
	watchStop func() bool
	wg        sync.WaitGroup
	running   atomic.Bool
}

// NewManager creates a TUN Manager wired to the local SOCKS5 listener and DoHClient.
func NewManager(socksAddr string, dnsClient *dns.DoHClient) *Manager {
	if socksAddr == "" {
		socksAddr = "127.0.0.1:9090"
	}
	return &Manager{
		socksAddr: socksAddr,
		dnsClient: dnsClient,
	}
}

// SetDialTarget optionally sets a direct Go DialTargetFunc callback instead of dialing via SOCKS5.
func (m *Manager) SetDialTarget(fn DialTargetFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialTarget = fn
}

// SetDialUDPTarget sets the outbound UDP dialer callback used by gVisor's TUN UDP NAT.
func (m *Manager) SetDialUDPTarget(fn DialUDPTargetFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialUDPTarget = fn
}

// SetShouldBypassUDP sets the predicate used to reject/bypass specific UDP flows (e.g. YouTube QUIC).
func (m *Manager) SetShouldBypassUDP(fn ShouldBypassUDPFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.shouldBypassUDP = fn
}

// SetShouldBypassUDPForApp sets the app-aware predicate used to reject/bypass specific UDP flows
// (e.g. YouTube, Antigravity, AI, and strict overseas QUIC UDP:443).
func (m *Manager) SetShouldBypassUDPForApp(fn ShouldBypassUDPForAppFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.shouldBypassUDPForApp = fn
}

// IsAdmin returns true if the current process is running with Windows Administrator privileges.
func IsAdmin() bool {
	var adminSID *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&adminSID,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(adminSID)

	member, err := windows.Token(0).IsMember(adminSID)
	if err != nil {
		return false
	}
	return member
}

// IsAdmin returns true if the current process is elevated as Windows Administrator.
func (m *Manager) IsAdmin() bool {
	return IsAdmin()
}

// IsRunning returns true when the Wintun adapter and gVisor stack are actively pumping packets.
func (m *Manager) IsRunning() bool {
	return m.running.Load()
}

// RegisterProxyIPs stores active proxy server IPs for /32 physical bypass routing.
func (m *Manager) RegisterProxyIPs(ips []net.IP) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxyIPs = dedupIPv4(ips)
	m.proxyGen++
}

// UpdateProxyBypasses updates registered proxy IPs and refreshes live /32 bypass routes if TUN is active.
func (m *Manager) UpdateProxyBypasses(ips []net.IP) {
	if m == nil {
		return
	}
	clean := dedupIPv4(ips)

	m.mu.Lock()
	if ipSlicesEqual(m.proxyIPs, clean) {
		m.mu.Unlock()
		return
	}
	m.proxyIPs = clean
	m.proxyGen++
	active := m.dev != nil && m.physIfIndex != 0
	m.mu.Unlock()

	if active {
		m.applyLatestBypassRoutes("updating")
	}
}

// AddProxyBypassIPs merges additional proxy/endpoint IPs into the registered bypass list
// without discarding previously registered bypasses, refreshing live /32 routes if TUN is active.
func (m *Manager) AddProxyBypassIPs(ips []net.IP) {
	if m == nil {
		return
	}
	clean := dedupIPv4(ips)
	if len(clean) == 0 {
		return
	}

	m.mu.Lock()
	combined := make([]net.IP, 0, len(m.proxyIPs)+len(clean))
	combined = append(combined, m.proxyIPs...)
	combined = append(combined, clean...)
	deduped := dedupIPv4(combined)
	if ipSlicesEqual(m.proxyIPs, deduped) {
		m.mu.Unlock()
		return
	}
	m.proxyIPs = deduped
	m.proxyGen++
	active := m.dev != nil && m.physIfIndex != 0
	m.mu.Unlock()

	if active {
		m.applyLatestBypassRoutes("adding")
	}
}

func (m *Manager) applyLatestBypassRoutes(action string) {
	m.routeUpdateMu.Lock()
	defer m.routeUpdateMu.Unlock()

	m.mu.Lock()
	dev := m.dev
	gw := m.physGW
	ifIdx := m.physIfIndex
	ipCopy := append([]net.IP(nil), m.proxyIPs...)
	m.mu.Unlock()

	if dev != nil && ifIdx != 0 {
		if err := dev.UpdateBypassRoutes(gw, ifIdx, ipCopy); err != nil {
			diag.Log("TUN", "Failed %s proxy bypass routes: %v", action, err)
		}
	}
}

// Start creates ewwo-tun, installs bypass + split-default routes, and starts the gVisor packet pump.
// Slow OS adapter and route creation runs without holding m.mu so Stats() and config updates never stall.
func (m *Manager) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if m.running.Load() {
		return nil
	}
	if !IsAdmin() {
		return errors.New("administrator privileges required to create Wintun adapter")
	}
	if !IsWintunAvailable() {
		return errors.New("wintun.dll not available")
	}

	_ = CleanupOrphanedWintunAdapters()
	if err := ctx.Err(); err != nil {
		return err
	}

	physGW, physIf, err := GetPhysicalDefaultGateway()
	if err != nil {
		return fmt.Errorf("discover physical gateway: %w", err)
	}
	SetPhysicalInterfaceIndex(physIf)

	dev, err := OpenOrCreateWintunWithContext(ctx, TunDefaultMTU)
	if err != nil {
		return err
	}

	m.mu.Lock()
	appliedGen := m.proxyGen
	ipCopy := append([]net.IP(nil), m.proxyIPs...)
	socksAddr := m.socksAddr
	dnsClient := m.dnsClient
	dialTarget := m.dialTarget
	dialUDP := m.dialUDPTarget
	shouldBypassUDP := m.shouldBypassUDP
	shouldBypassUDPForApp := m.shouldBypassUDPForApp
	m.mu.Unlock()

	if err := dev.ConfigureRoutes(physGW, physIf, ipCopy); err != nil {
		_ = dev.Close()
		return err
	}
	if err := ctx.Err(); err != nil {
		_ = dev.Close()
		return err
	}

	ns, err := NewNetstack(NetstackConfig{
		MTU:                   TunDefaultMTU,
		TunnelIP:              net.ParseIP(TunIPv4Addr),
		SOCKSAddr:             socksAddr,
		DNSClient:             dnsClient,
		DialTarget:            dialTarget,
		DialUDP:               dialUDP,
		ShouldBypassUDP:       shouldBypassUDP,
		ShouldBypassUDPForApp: shouldBypassUDPForApp,
		WritePacket:           dev.SendPacket,
	})
	if err != nil {
		_ = dev.Close()
		return err
	}
	if err := ctx.Err(); err != nil {
		_ = ns.Close()
		_ = dev.Close()
		return err
	}

	runCtx, cancel := context.WithCancel(context.Background())

	m.mu.Lock()
	m.physGW = physGW
	m.physIfIndex = physIf
	m.dev = dev
	m.runCancel = cancel
	m.netstack.Store(ns)
	m.running.Store(true)
	latestGen := m.proxyGen
	m.mu.Unlock()

	// Track context cancellation via context.AfterFunc so Stop() can cancel the hook cleanly
	// without spawning a lingering watcher goroutine.
	stopWatch := context.AfterFunc(ctx, func() {
		_ = m.Stop()
	})
	m.mu.Lock()
	if m.runCancel != nil && m.dev == dev {
		m.watchStop = stopWatch
	} else {
		stopWatch()
	}
	m.mu.Unlock()

	if latestGen != appliedGen && physIf != 0 {
		m.applyLatestBypassRoutes("applying queued")
	}

	m.wg.Add(1)
	go m.pumpInbound(runCtx, dev, ns)

	diag.Log("TUN", "EwwoNet TUN started (adapter=%s, physIf=%d, physGW=%s, socks=%s)", TunAdapterName, physIf, physGW, socksAddr)
	return nil
}

func (m *Manager) pumpInbound(ctx context.Context, dev *WintunDevice, ns *Netstack) {
	defer m.wg.Done()
	for {
		if ctx.Err() != nil {
			return
		}
		pkt, err := dev.ReceivePacket(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			diag.Log("TUN", "Wintun ReceivePacket stopped: %v", err)
			return
		}
		if len(pkt) > 0 {
			ns.InjectInboundPacket(pkt)
		}
	}
}

// Stop shuts down the packet pump, closes gVisor Netstack, waits for active packet reads
// to exit, and only then removes ewwo-tun and its Wintun session.
func (m *Manager) Stop() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	nsCurrent := m.netstack.Load()
	if !m.running.Load() && m.dev == nil && nsCurrent == nil {
		m.mu.Unlock()
		return nil
	}

	cancel := m.runCancel
	stopWatch := m.watchStop
	dev := m.dev
	ns := m.netstack.Swap(nil)
	m.runCancel = nil
	m.watchStop = nil
	m.dev = nil
	m.running.Store(false)
	m.mu.Unlock()

	if stopWatch != nil {
		stopWatch()
	}
	if cancel != nil {
		cancel()
	}
	if dev != nil {
		dev.SignalStop()
	}
	if ns != nil {
		_ = ns.Close()
	}
	m.wg.Wait()
	if dev != nil {
		_ = dev.Close()
	}

	diag.Log("TUN", "EwwoNet TUN stopped")
	return nil
}

// CloseFDNow is a no-op on Windows because Wintun adapter teardown is serialized in Stop().
func (m *Manager) CloseFDNow() {}

// SynchronizeTunState reconciles the live TUN state with enabled and returns the actual running state.
// If non-admin or Wintun is unavailable, it logs a warning and gracefully falls back to false without crashing.
func (m *Manager) SynchronizeTunState(ctx context.Context, enabled bool) bool {
	if !enabled {
		if m.IsRunning() {
			_ = m.Stop()
		}
		return false
	}
	if m.IsRunning() {
		return true
	}
	if !IsAdmin() {
		diag.Log("TUN", "TUN mode requested but process is not elevated; falling back gracefully")
		return false
	}
	if !IsWintunAvailable() {
		diag.Log("TUN", "TUN mode requested but wintun.dll is unavailable; falling back gracefully")
		return false
	}
	if err := m.Start(ctx); err != nil {
		diag.Log("TUN", "TUN mode start failed (graceful fallback): %v", err)
		return false
	}
	return true
}

// Stats returns live measured Netstack counters (zeroed when TUN is stopped) without locking m.mu or m.opMu.
func (m *Manager) Stats() NetstackStats {
	ns := m.netstack.Load()
	if ns == nil {
		return NetstackStats{}
	}
	return ns.Stats()
}

// UDPStats returns live measured (ActiveUDP, TotalUDP) counters (zeroed when TUN is stopped).
func (m *Manager) UDPStats() (active, total int64) {
	st := m.Stats()
	return st.ActiveUDP, st.TotalUDP
}

func dedupIPv4(ips []net.IP) []net.IP {
	if len(ips) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ips))
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsUnspecified() || ip4.IsLoopback() {
			continue
		}
		k := ip4.String()
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		cp := make(net.IP, 4)
		copy(cp, ip4)
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b net.IP) int {
		return bytes.Compare(a, b)
	})
	return out
}

func ipSlicesEqual(a, b []net.IP) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}
