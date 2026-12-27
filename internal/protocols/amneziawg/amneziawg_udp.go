package amneziawg

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// awgPacketConn wraps a connected userspace UDP socket so callers using net.PacketConn
// (such as internal/tun.Netstack) can call ReadFrom/WriteTo without type-asserting *net.UDPAddr
// or tripping over connected UDP socket destination restrictions.
type awgPacketConn struct {
	conn   net.Conn
	remote *net.UDPAddr
}

var (
	_ net.PacketConn = (*awgPacketConn)(nil)
	_ net.Conn       = (*awgPacketConn)(nil)
)

func (c *awgPacketConn) Read(p []byte) (int, error) {
	return c.conn.Read(p)
}

func (c *awgPacketConn) Write(p []byte) (int, error) {
	return c.conn.Write(p)
}

func (c *awgPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.conn.Read(p)
	if err != nil {
		return n, nil, err
	}
	return n, c.RemoteAddr(), nil
}

func (c *awgPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.conn.Write(p)
}

func (c *awgPacketConn) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *awgPacketConn) LocalAddr() net.Addr {
	if c.conn != nil {
		if la := c.conn.LocalAddr(); la != nil {
			return la
		}
	}
	return &net.UDPAddr{}
}

func (c *awgPacketConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	if c.conn != nil {
		return c.conn.RemoteAddr()
	}
	return &net.UDPAddr{}
}

func (c *awgPacketConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *awgPacketConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *awgPacketConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func (m *AwgManager) dialRawUDP(targetHost string, targetPort int, timeout time.Duration) (*gonet.UDPConn, *net.UDPAddr, error) {
	if m == nil {
		return nil, nil, fmt.Errorf("amneziawg manager is nil")
	}
	if targetPort <= 0 || targetPort > 65535 {
		return nil, nil, fmt.Errorf("amneziawg udp invalid target port: %d", targetPort)
	}
	tnet, err := m.activeNet()
	if err != nil {
		return nil, nil, err
	}
	if timeout <= 0 {
		timeout = defaultAWGDialTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	_, dialHost, resErr := resolveAwgTargetHost(ctx, targetHost)
	if resErr != nil {
		m.recordDialFailure()
		return nil, nil, resErr
	}

	ip, parseErr := netip.ParseAddr(dialHost)
	if parseErr != nil {
		m.recordDialFailure()
		return nil, nil, fmt.Errorf("amneziawg invalid resolved UDP IP %q: %w", dialHost, parseErr)
	}
	ip = ip.Unmap()
	if (ip.Is4() && !tnet.hasV4) || (ip.Is6() && !tnet.hasV6) {
		m.recordDialFailure()
		return nil, nil, fmt.Errorf("amneziawg udp address family unavailable for %s", ip)
	}

	raddr := netip.AddrPortFrom(ip, uint16(targetPort))
	uConn, dialErr := tnet.DialUDPAddrPort(netip.AddrPort{}, raddr)
	if dialErr != nil {
		m.recordDialFailure()
		return nil, nil, dialErr
	}
	m.recordDialSuccess()
	remoteUDP := &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: targetPort}
	return uConn, remoteUDP, nil
}

// DialUDP opens a connected UDP socket to targetHost:targetPort through the userspace AmneziaWG netstack.
func (m *AwgManager) DialUDP(targetHost string, targetPort int) (net.Conn, error) {
	return m.dialUDPWithTimeout(targetHost, targetPort, defaultAWGDialTimeout)
}

func (m *AwgManager) dialUDPWithTimeout(targetHost string, targetPort int, timeout time.Duration) (net.Conn, error) {
	uConn, _, err := m.dialRawUDP(targetHost, targetPort, timeout)
	if err != nil {
		return nil, err
	}
	return uConn, nil
}

// DialPacket opens a UDP net.PacketConn to targetHost:targetPort through the userspace AmneziaWG netstack.
func (m *AwgManager) DialPacket(targetHost string, targetPort int) (net.PacketConn, error) {
	return m.dialPacketWithTimeout(targetHost, targetPort, defaultAWGDialTimeout)
}

func (m *AwgManager) dialPacketWithTimeout(targetHost string, targetPort int, timeout time.Duration) (net.PacketConn, error) {
	uConn, remoteUDP, err := m.dialRawUDP(targetHost, targetPort, timeout)
	if err != nil {
		return nil, err
	}
	return &awgPacketConn{conn: uConn, remote: remoteUDP}, nil
}

// DialNodeConfigUDP dials a connected UDP socket using node-specific AmneziaWG keys via the cached netstack tunnel.
func DialNodeConfigUDP(cfg AwgNodeConfig, targetHost string, targetPort int, timeout time.Duration) (net.Conn, error) {
	if cfg.PrivateKey == "" || cfg.PeerPublicKey == "" || cfg.Endpoint == "" {
		if inst := getGlobalInstance(); inst != nil {
			return inst.dialUDPWithTimeout(targetHost, targetPort, timeout)
		}
		return nil, fmt.Errorf("amneziawg node keys missing and global instance not initialized")
	}

	mgr, key, err := getOrCreateNodeManager(cfg)
	if err != nil {
		return nil, err
	}
	conn, err := mgr.dialUDPWithTimeout(targetHost, targetPort, timeout)
	if err != nil && (mgr.cooldownUntil.Load() > 0 || !mgr.hasActiveTunnel()) {
		retireFailingNodeManager(key, mgr)
	}
	return conn, err
}

// DialPacketConfig dials a UDP net.PacketConn using node-specific AmneziaWG keys via the cached netstack tunnel.
func DialPacketConfig(cfg AwgNodeConfig, targetHost string, targetPort int, timeout time.Duration) (net.PacketConn, error) {
	if cfg.PrivateKey == "" || cfg.PeerPublicKey == "" || cfg.Endpoint == "" {
		if inst := getGlobalInstance(); inst != nil {
			return inst.dialPacketWithTimeout(targetHost, targetPort, timeout)
		}
		return nil, fmt.Errorf("amneziawg node keys missing and global instance not initialized")
	}

	mgr, key, err := getOrCreateNodeManager(cfg)
	if err != nil {
		return nil, err
	}
	pc, err := mgr.dialPacketWithTimeout(targetHost, targetPort, timeout)
	if err != nil && (mgr.cooldownUntil.Load() > 0 || !mgr.hasActiveTunnel()) {
		retireFailingNodeManager(key, mgr)
	}
	return pc, err
}
