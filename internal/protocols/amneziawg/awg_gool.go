package amneziawg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

type chainedEndpoint struct {
	addrPort netip.AddrPort
}

func (e *chainedEndpoint) ClearSrc()           {}
func (e *chainedEndpoint) SrcToString() string { return "" }
func (e *chainedEndpoint) DstToString() string { return e.addrPort.String() }
func (e *chainedEndpoint) DstToBytes() []byte  { b, _ := e.addrPort.MarshalBinary(); return b }
func (e *chainedEndpoint) DstIP() netip.Addr   { return e.addrPort.Addr() }
func (e *chainedEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// chainedBind implements wireguard/conn.Bind over a Hop-1 userspace gVisor *Net
// UDP socket so Hop-2 WireGuard/AmneziaWG packets ride inside Hop-1 ("WARP-in-WARP" / Gool).
type chainedBind struct {
	outerNet *Net

	mu       sync.Mutex
	udpConn  *gonet.UDPConn
	remoteAP netip.AddrPort
	closed   bool
}

func newChainedBind(outerNet *Net, endpoint string) (*chainedBind, error) {
	if outerNet == nil {
		return nil, errors.New("amneziawg: nil outer userspace netstack for WARP-in-WARP")
	}
	resolved, err := resolveAwgEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(resolved)
	if err != nil {
		return nil, fmt.Errorf("amneziawg: parse hop-2 endpoint %q: %w", resolved, err)
	}
	return &chainedBind{
		outerNet: outerNet,
		remoteAP: ap,
	}, nil
}

func (b *chainedBind) Open(_ uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udpConn != nil {
		_ = b.udpConn.Close()
		b.udpConn = nil
	}
	c, err := b.outerNet.DialUDPAddrPort(netip.AddrPort{}, b.remoteAP)
	if err != nil {
		return nil, 0, fmt.Errorf("amneziawg: open chained UDP via hop-1 netstack: %w", err)
	}
	b.udpConn = c
	b.closed = false

	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, _, err := c.ReadFrom(packets[0])
		if err != nil {
			b.mu.Lock()
			wasClosed := b.closed
			b.mu.Unlock()
			if wasClosed || errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		sizes[0] = n
		eps[0] = &chainedEndpoint{addrPort: b.remoteAP}
		return 1, nil
	}

	var port uint16
	if laddr, ok := c.LocalAddr().(*net.UDPAddr); ok && laddr != nil {
		port = uint16(laddr.Port)
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

func (b *chainedBind) Close() error {
	b.mu.Lock()
	b.closed = true
	c := b.udpConn
	b.udpConn = nil
	b.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

func (b *chainedBind) SetMark(_ uint32) error { return nil }
func (b *chainedBind) BatchSize() int         { return 1 }

func (b *chainedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		resolved, rErr := resolveAwgEndpoint(s)
		if rErr != nil {
			return nil, err
		}
		ap, err = netip.ParseAddrPort(resolved)
		if err != nil {
			return nil, err
		}
	}
	return &chainedEndpoint{addrPort: ap}, nil
}

func (b *chainedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.udpConn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	for _, pkt := range bufs {
		if _, err := c.Write(pkt); err != nil {
			return err
		}
	}
	_ = ep
	return nil
}

func waitForManagerHandshake(mgr *AwgManager, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		mgr.mu.RLock()
		dev := mgr.dev
		running := mgr.isRunning
		mgr.mu.RUnlock()
		if !running || dev == nil {
			return errors.New("amneziawg: hop-1 tunnel stopped while awaiting handshake")
		}
		if ipc, err := dev.IpcGet(); err == nil {
			for _, line := range strings.Split(ipc, "\n") {
				if strings.HasPrefix(line, "last_handshake_time_sec=") {
					val := strings.TrimSpace(strings.TrimPrefix(line, "last_handshake_time_sec="))
					if sec, pErr := strconv.ParseInt(val, 10, 64); pErr == nil && sec > 0 {
						return nil
					}
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	return errors.New("amneziawg: timed out waiting for hop-1 handshake")
}

func getOrCreateChainedNodeManager(hop1, hop2 AwgNodeConfig) (*AwgManager, string, error) {
	hop1Mgr, key1, err := getOrCreateNodeManager(hop1)
	if err != nil {
		return nil, "", fmt.Errorf("amneziawg: hop-1 tunnel: %w", err)
	}
	if err := waitForManagerHandshake(hop1Mgr, 2500*time.Millisecond); err != nil {
		retireFailingNodeManager(key1, hop1Mgr)
		return nil, "", err
	}
	outerNet, err := hop1Mgr.activeNet()
	if err != nil {
		retireFailingNodeManager(key1, hop1Mgr)
		return nil, "", fmt.Errorf("amneziawg: hop-1 netstack: %w", err)
	}

	chainKey := "gool>>" + key1 + ">>" + makeNodeKey(hop2)
	nodeManagersMu.Lock()
	if existing, ok := nodeManagers[chainKey]; ok && existing.hasActiveTunnel() {
		nodeManagersMu.Unlock()
		return existing, chainKey, nil
	}
	nodeManagersMu.Unlock()

	bind2, err := newChainedBind(outerNet, hop2.Endpoint)
	if err != nil {
		return nil, "", err
	}

	mgr2 := Init(0)
	if err := mgr2.startEmbeddedWithOptions(
		hop2.PrivateKey, hop2.PeerPublicKey, hop2.Endpoint,
		hop2.Jc, hop2.Jmin, hop2.Jmax,
		hop2.H1, hop2.H2, hop2.H3, hop2.H4,
		hop2.S1, hop2.S2, hop2.S3, hop2.S4,
		hop2.I1, hop2.I2, hop2.I3, hop2.I4, hop2.I5,
		"172.16.0.2", bind2,
	); err != nil {
		_ = bind2.Close()
		mgr2.Stop()
		return nil, "", fmt.Errorf("amneziawg: start hop-2 WARP-in-WARP tunnel: %w", err)
	}

	nodeManagersMu.Lock()
	if existing, ok := nodeManagers[chainKey]; ok && existing.hasActiveTunnel() {
		nodeManagersMu.Unlock()
		mgr2.Stop()
		return existing, chainKey, nil
	}
	evicted := evictExcessNodeManagersLocked(maxCachedNodeManagers)
	nodeManagers[chainKey] = mgr2
	nodeManagersMu.Unlock()
	for _, old := range evicted {
		old.Stop()
	}
	return mgr2, chainKey, nil
}

// DialChainedNodeConfigs dials targetHost:targetPort through a nested dual-hop
// AmneziaWG/WARP-in-WARP tunnel (Gool mode: Hop-2 WireGuard inside Hop-1 tunnel)
// without creating an OS TUN adapter.
func DialChainedNodeConfigs(hop1, hop2 AwgNodeConfig, targetHost string, targetPort int, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = defaultAWGDialTimeout
	}
	mgr2, key, err := getOrCreateChainedNodeManager(hop1, hop2)
	if err != nil {
		return nil, err
	}
	conn, err := mgr2.dialTCPWithTimeout(targetHost, targetPort, timeout)
	if err != nil && (mgr2.cooldownUntil.Load() > 0 || !mgr2.hasActiveTunnel()) {
		retireFailingNodeManager(key, mgr2)
	}
	return conn, err
}
