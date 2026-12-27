//go:build !windows

package tun

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// TunIPv4Addr is the local IPv4 address assigned to the TUN interface.
	TunIPv4Addr = "198.18.0.2"
	// TunIPv4Gateway is the virtual gateway IPv4 address for the TUN subnet.
	TunIPv4Gateway = "198.18.0.1"
	// TunDefaultMTU is the default MTU for the TUN interface.
	TunDefaultMTU = 1500
)

var (
	physIfIndex   atomic.Uint32
	protectFuncMu sync.RWMutex
	protectFunc   func(fd int) bool
)

// SetSocketProtectFunc registers an optional Android VpnService.protect(fd) callback
// invoked whenever physical outbound sockets are created on non-Windows platforms.
func SetSocketProtectFunc(fn func(fd int) bool) {
	protectFuncMu.Lock()
	protectFunc = fn
	protectFuncMu.Unlock()
}

// ProtectSocketFD invokes any registered OS VPN socket-protection hook on fd.
func ProtectSocketFD(fd uintptr) bool {
	protectFuncMu.RLock()
	fn := protectFunc
	protectFuncMu.RUnlock()
	if fn == nil {
		return true
	}
	return fn(int(fd))
}

// HasSocketProtectFunc reports whether a platform socket-protection callback (Android VpnService.protect) is installed.
func HasSocketProtectFunc() bool {
	protectFuncMu.RLock()
	fn := protectFunc
	protectFuncMu.RUnlock()
	return fn != nil
}

// ShouldDialPhysical reports whether DialPhysicalOrDirect should use tun.DialPhysical
// (true whenever a physical NIC index or Android SocketProtector is registered).
func ShouldDialPhysical() bool {
	return GetPhysicalInterfaceIndex() != 0 || HasSocketProtectFunc()
}

// GetPhysicalInterfaceIndex returns the tracked interface index on non-Windows platforms.
func GetPhysicalInterfaceIndex() uint32 {
	return physIfIndex.Load()
}

// SetPhysicalInterfaceIndex sets the tracked interface index on non-Windows platforms.
func SetPhysicalInterfaceIndex(ifIndex uint32) {
	physIfIndex.Store(ifIndex)
}

// ResolvePhysicalInterfaceIndex returns 0 on non-Windows platforms.
func ResolvePhysicalInterfaceIndex() uint32 {
	return physIfIndex.Load()
}

// GetTunInterfaceIndex returns 0 on non-Windows platforms.
func GetTunInterfaceIndex() uint32 {
	return 0
}

// GetPhysicalDefaultGateway returns an unsupported notice on non-Windows platforms
// so callers gracefully fall back to OS routing + ProtectSocketFD.
func GetPhysicalDefaultGateway() (net.IP, uint32, error) {
	return nil, 0, errors.New("physical gateway probing is Windows-specific")
}

// BindPacketConnToPhysicalNIC protects an existing socket descriptor on Android when applicable.
func BindPacketConnToPhysicalNIC(fd uintptr, _ string) error {
	if !ProtectSocketFD(fd) {
		return errors.New("vpn socket protection rejected")
	}
	return nil
}

// BindSocketControlPhysical protects raw socket fds via the registered platform protector.
func BindSocketControlPhysical(_ string, c syscall.RawConn) error {
	if c == nil {
		return nil
	}
	var ctrlErr error
	if err := c.Control(func(fd uintptr) {
		if !ProtectSocketFD(fd) {
			ctrlErr = errors.New("vpn socket protection rejected")
		}
	}); err != nil {
		return err
	}
	return ctrlErr
}

// BindSocketControl returns a net.Dialer / net.ListenConfig Control hook that protects sockets
// against Android VpnService routing loops via ProtectSocketFD when registered.
func BindSocketControl(_ context.Context) func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		return BindSocketControlPhysical(network, c)
	}
}

// DialPhysical dials network/addr directly using the OS physical stack protected from VPN loops.
func DialPhysical(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	d := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 15 * time.Second,
		Control:   BindSocketControl(ctx),
	}
	return d.DialContext(ctx, network, addr)
}

// ListenPacketPhysical creates an outbound PacketConn protected from VPN loops.
func ListenPacketPhysical(ctx context.Context, network string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lc := net.ListenConfig{
		Control: BindSocketControl(ctx),
	}
	return lc.ListenPacket(ctx, network, ":0")
}

// ListenLANPacketPhysical creates an unprivileged LAN PacketConn on non-Windows platforms.
func ListenLANPacketPhysical(ctx context.Context, network string) (net.PacketConn, error) {
	return ListenPacketPhysical(ctx, network)
}

// GetPhysicalLANEndpoints returns nil on non-Windows platforms where OS multicast/LAN hints differ.
func GetPhysicalLANEndpoints() ([]string, net.IP, net.IP) {
	return nil, nil, nil
}
