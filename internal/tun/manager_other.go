//go:build !windows

package tun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
)

const maxTunPacketSize = 65535

var tunPumpWaitTimeout = 1000 * time.Millisecond

// Manager orchestrates the userspace gVisor Netstack over an Android/Unix TUN file descriptor.
type Manager struct {
	opMu sync.Mutex
	mu   sync.Mutex

	socksAddr             string
	dnsClient             *dns.DoHClient
	dialTarget            DialTargetFunc
	dialUDPTarget         DialUDPTargetFunc
	shouldBypassUDP       ShouldBypassUDPFunc
	shouldBypassUDPForApp ShouldBypassUDPForAppFunc

	proxyIPs []net.IP
	proxyGen uint64

	tunFile      *os.File
	tunFD        int
	closeTunFile func()
	netstack     atomic.Pointer[Netstack]

	runCancel context.CancelFunc
	watchStop func() bool
	wg        sync.WaitGroup
	running   atomic.Bool
}

// NewManager creates a non-Windows TUN Manager wired to the local SOCKS5 address and DoHClient.
func NewManager(socksAddr string, dnsClient *dns.DoHClient) *Manager {
	if socksAddr == "" {
		socksAddr = "127.0.0.1:9090"
	}
	return &Manager{
		socksAddr: socksAddr,
		dnsClient: dnsClient,
	}
}

// SetDialTarget sets the direct TCP target dialer for captured TUN flows.
func (m *Manager) SetDialTarget(fn DialTargetFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialTarget = fn
}

// SetDialUDPTarget sets the outbound UDP PacketConn dialer for gVisor's TUN UDP NAT.
func (m *Manager) SetDialUDPTarget(fn DialUDPTargetFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialUDPTarget = fn
}

// SetShouldBypassUDP sets the predicate used to bypass specific UDP flows (e.g. YouTube QUIC).
func (m *Manager) SetShouldBypassUDP(fn ShouldBypassUDPFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.shouldBypassUDP = fn
}

// SetShouldBypassUDPForApp sets the app-aware predicate used to bypass specific UDP flows.
func (m *Manager) SetShouldBypassUDPForApp(fn ShouldBypassUDPForAppFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.shouldBypassUDPForApp = fn
}

// IsAdmin reports whether OS-level TUN permissions exist. On Android this maps to active VpnService state.
func IsAdmin() bool {
	return false
}

// IsAdmin returns true while the Android VpnService TUN FD session is active.
func (m *Manager) IsAdmin() bool {
	return m != nil && m.IsRunning()
}

// IsRunning reports whether packets are actively being pumped through gVisor Netstack.
func (m *Manager) IsRunning() bool {
	return m != nil && m.running.Load()
}

// RegisterProxyIPs stores active proxy server IPs for diagnostics and consistency with Windows.
func (m *Manager) RegisterProxyIPs(ips []net.IP) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxyIPs = dedupIPv4(ips)
	m.proxyGen++
}

// UpdateProxyBypasses updates stored proxy IPs (Android VpnService bypasses self UID sockets natively).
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
	m.mu.Unlock()
}

// AddProxyBypassIPs merges additional proxy IPs without removing existing entries.
func (m *Manager) AddProxyBypassIPs(ips []net.IP) {
	if m == nil {
		return
	}
	clean := dedupIPv4(ips)
	if len(clean) == 0 {
		return
	}
	m.mu.Lock()
	combined := append(append([]net.IP(nil), m.proxyIPs...), clean...)
	m.proxyIPs = dedupIPv4(combined)
	m.proxyGen++
	m.mu.Unlock()
}

// Start is unsupported without a VpnService file descriptor on non-Windows platforms.
func (m *Manager) Start(_ context.Context) error {
	return errors.New("non-Windows TUN requires Android VpnService FD via StartWithFD")
}

// StartWithFD attaches exclusively to a detached Android/Unix TUN file descriptor (tunFD)
// and starts pumping packets through gVisor Netstack. Go takes sole ownership of tunFD.
func (m *Manager) StartWithFD(ctx context.Context, tunFD int, mtu int) error {
	if m == nil {
		return errors.New("nil TUN manager")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if tunFD < 0 {
		return errors.New("invalid TUN file descriptor")
	}
	if mtu <= 0 || mtu > maxTunPacketSize {
		mtu = TunDefaultMTU
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	if err := m.stopLocked(); err != nil {
		diag.Log("TUN", "Previous TUN session cleanup warning: %v", err)
	}
	if err := ctx.Err(); err != nil {
		_ = unix.Close(tunFD)
		return err
	}

	// Non-blocking mode lets Go's runtime netpoller interrupt Read cleanly on Close().
	if err := unix.SetNonblock(tunFD, true); err != nil {
		_ = unix.Close(tunFD)
		return fmt.Errorf("failed to set TUN FD %d non-blocking: %w", tunFD, err)
	}
	tunFile := os.NewFile(uintptr(tunFD), "ewwonet-tun")
	if tunFile == nil {
		_ = unix.Close(tunFD)
		return errors.New("failed to wrap TUN FD as os.File")
	}

	m.mu.Lock()
	socksAddr := m.socksAddr
	dnsClient := m.dnsClient
	dialTarget := m.dialTarget
	dialUDP := m.dialUDPTarget
	shouldBypassUDP := m.shouldBypassUDP
	shouldBypassUDPForApp := m.shouldBypassUDPForApp
	m.mu.Unlock()

	var writeMu sync.Mutex
	var closeFileOnce sync.Once
	closeTunFile := func() {
		closeFileOnce.Do(func() {
			cErr := tunFile.Close()
			diag.Log("TUN", "Android/Unix TUN FD %d closed (err=%v)", tunFD, cErr)
		})
	}

	ns, err := NewNetstack(NetstackConfig{
		MTU:                   uint32(mtu),
		TunnelIP:              net.ParseIP(TunIPv4Addr),
		SOCKSAddr:             socksAddr,
		DNSClient:             dnsClient,
		DialTarget:            dialTarget,
		DialUDP:               dialUDP,
		ShouldBypassUDP:       shouldBypassUDP,
		ShouldBypassUDPForApp: shouldBypassUDPForApp,
		WritePacket: func(pkt []byte) error {
			if len(pkt) == 0 {
				return nil
			}
			writeMu.Lock()
			defer writeMu.Unlock()
			_, wErr := tunFile.Write(pkt)
			return wErr
		},
	})
	if err != nil {
		closeTunFile()
		return err
	}
	if err := ctx.Err(); err != nil {
		_ = ns.Close()
		closeTunFile()
		return err
	}

	runCtx, cancel := context.WithCancel(context.Background())

	m.mu.Lock()
	m.tunFile = tunFile
	m.tunFD = tunFD
	m.closeTunFile = closeTunFile
	m.runCancel = cancel
	m.netstack.Store(ns)
	m.running.Store(true)
	m.mu.Unlock()

	stopWatch := context.AfterFunc(ctx, func() {
		_ = m.Stop()
	})
	m.mu.Lock()
	if m.runCancel != nil && m.tunFile == tunFile {
		m.watchStop = stopWatch
	} else {
		stopWatch()
	}
	m.mu.Unlock()

	m.wg.Add(1)
	go m.pumpInbound(runCtx, tunFile, ns, closeTunFile)

	diag.Log("TUN", "Android/Unix TUN started (fd=%d, mtu=%d, socks=%s)", tunFD, mtu, socksAddr)
	return nil
}

func (m *Manager) pumpInbound(ctx context.Context, tunFile *os.File, ns *Netstack, closeTunFile func()) {
	defer m.wg.Done()
	buf := make([]byte, maxTunPacketSize)
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := tunFile.Read(buf)
		if n > 0 {
			ns.InjectInboundPacket(buf[:n])
		}
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF) {
				return
			}
			diag.Log("TUN", "Android TUN read stopped: %v", err)
			closeTunFile()
			m.mu.Lock()
			same := m.tunFile == tunFile
			m.mu.Unlock()
			if same {
				// Asynchronously tear down gVisor Netstack and clear running state (cannot call Stop inline inside wg).
				go func() {
					m.opMu.Lock()
					defer m.opMu.Unlock()
					m.mu.Lock()
					stillSame := m.tunFile == tunFile
					m.mu.Unlock()
					if stillSame {
						_ = m.stopLocked()
					}
				}()
			}
			return
		}
	}
}

// CloseFDNow immediately cancels the inbound pump and closes the TUN FD without waiting on opMu or Netstack drain.
// Safe to call concurrently with StartWithFD or Stop; each session's FD is closed at most once via sync.Once.
func (m *Manager) CloseFDNow() {
	if m == nil {
		return
	}
	m.mu.Lock()
	cancel := m.runCancel
	stopWatch := m.watchStop
	closeTunFile := m.closeTunFile
	m.runCancel = nil
	m.watchStop = nil
	m.tunFile = nil
	m.tunFD = -1
	m.closeTunFile = nil
	m.running.Store(false)
	m.mu.Unlock()

	if stopWatch != nil {
		stopWatch()
	}
	if cancel != nil {
		cancel()
	}
	if closeTunFile != nil {
		closeTunFile()
	}
}

// Stop shuts down the TUN packet pump, closes gVisor Netstack (bounded), and closes the TUN FD immediately.
func (m *Manager) Stop() error {
	if m == nil {
		return nil
	}
	m.CloseFDNow()
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.stopLocked()
}

func (m *Manager) stopLocked() error {
	m.mu.Lock()
	nsCurrent := m.netstack.Load()
	if !m.running.Load() && m.tunFile == nil && m.closeTunFile == nil && nsCurrent == nil {
		m.mu.Unlock()
		return nil
	}

	cancel := m.runCancel
	stopWatch := m.watchStop
	closeTunFile := m.closeTunFile
	ns := m.netstack.Swap(nil)
	m.runCancel = nil
	m.watchStop = nil
	m.tunFile = nil
	m.tunFD = -1
	m.closeTunFile = nil
	m.running.Store(false)
	m.mu.Unlock()

	if stopWatch != nil {
		stopWatch()
	}
	if cancel != nil {
		cancel()
	}
	if closeTunFile != nil {
		closeTunFile()
	}
	if ns != nil {
		_ = ns.Close()
	}

	pumpDone := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(pumpDone)
	}()
	select {
	case <-pumpDone:
	case <-time.After(tunPumpWaitTimeout):
		diag.Log("TUN", "Android/Unix TUN pump wait timed out after %v — continuing teardown", tunPumpWaitTimeout)
	}

	diag.Log("TUN", "Android/Unix TUN stopped")
	return nil
}

// SynchronizeTunState stops active TUN when disabled; enabling requires an active VpnService FD.
func (m *Manager) SynchronizeTunState(_ context.Context, enabled bool) bool {
	if m == nil {
		return false
	}
	if !enabled {
		if m.IsRunning() {
			_ = m.Stop()
		}
		return false
	}
	return m.IsRunning()
}

// Stats returns live measured Netstack counters.
func (m *Manager) Stats() NetstackStats {
	if m == nil {
		return NetstackStats{}
	}
	ns := m.netstack.Load()
	if ns == nil {
		return NetstackStats{}
	}
	return ns.Stats()
}

// UDPStats returns live measured (ActiveUDP, TotalUDP) counters.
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
