package amneziawg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/amnezia-vpn/amneziawg-go/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	awgNetNICID          tcpip.NICID = 1
	awgNetChannelSize                = 1024
	awgNetInboundBufSize             = 256
	defaultAWGMtu                    = 1280
)

type netTun struct {
	ep             *channel.Endpoint
	stack          *stack.Stack
	events         chan tun.Event
	incomingPacket chan []byte
	notifyHandle   *channel.NotificationHandle
	mtu            int
	dnsServers     []netip.Addr
	hasV4, hasV6   bool

	closeOnce sync.Once
	closed    chan struct{}
	closedBit atomic.Bool
}

// Net wraps a userspace gVisor TCP/IP stack attached to an AmneziaWG tun.Device.
type Net netTun

// CreateNetTUN builds an in-process gVisor userspace TUN device compatible with gVisor 2026
// and amneziawg-go/device.
func CreateNetTUN(localAddresses, dnsServers []netip.Addr, mtu int) (tun.Device, *Net, error) {
	if mtu < 0 {
		return nil, nil, fmt.Errorf("invalid MTU: %d", mtu)
	}
	if mtu == 0 {
		mtu = defaultAWGMtu
	}

	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
		HandleLocal:        true,
	}

	s := stack.New(opts)
	ep := channel.New(awgNetChannelSize, uint32(mtu), "")

	dev := &netTun{
		ep:             ep,
		stack:          s,
		events:         make(chan tun.Event, 10),
		incomingPacket: make(chan []byte, awgNetInboundBufSize),
		dnsServers:     append([]netip.Addr(nil), dnsServers...),
		mtu:            mtu,
		closed:         make(chan struct{}),
	}

	sackEnabledOpt := tcpip.TCPSACKEnabled(true)
	if tcpipErr := dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabledOpt); tcpipErr != nil {
		_ = dev.Close()
		return nil, nil, fmt.Errorf("could not enable TCP SACK: %v", tcpipErr)
	}

	dev.notifyHandle = dev.ep.AddNotify(dev)

	if tcpipErr := dev.stack.CreateNIC(awgNetNICID, dev.ep); tcpipErr != nil {
		_ = dev.Close()
		return nil, nil, fmt.Errorf("CreateNIC: %v", tcpipErr)
	}

	for _, rawIP := range localAddresses {
		if !rawIP.IsValid() {
			_ = dev.Close()
			return nil, nil, fmt.Errorf("invalid local address: %v", rawIP)
		}
		ip := rawIP.Unmap()
		var protoNumber tcpip.NetworkProtocolNumber
		if ip.Is4() {
			protoNumber = ipv4.ProtocolNumber
		} else if ip.Is6() {
			protoNumber = ipv6.ProtocolNumber
		} else {
			_ = dev.Close()
			return nil, nil, fmt.Errorf("unsupported local address: %v", ip)
		}
		protoAddr := tcpip.ProtocolAddress{
			Protocol:          protoNumber,
			AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix(),
		}
		if tcpipErr := dev.stack.AddProtocolAddress(awgNetNICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
			_ = dev.Close()
			return nil, nil, fmt.Errorf("AddProtocolAddress(%v): %v", ip, tcpipErr)
		}
		if ip.Is4() {
			dev.hasV4 = true
		} else if ip.Is6() {
			dev.hasV6 = true
		}
	}

	if dev.hasV4 {
		dev.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: awgNetNICID})
	}
	if dev.hasV6 {
		dev.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: awgNetNICID})
	}

	dev.events <- tun.EventUp
	return dev, (*Net)(dev), nil
}

func (t *netTun) Name() (string, error) {
	return "awg-net", nil
}

func (t *netTun) File() *os.File {
	return nil
}

func (t *netTun) Events() <-chan tun.Event {
	return t.events
}

func (t *netTun) MTU() (int, error) {
	return t.mtu, nil
}

func (t *netTun) BatchSize() int {
	return 1
}

func (t *netTun) Read(buf [][]byte, sizes []int, offset int) (int, error) {
	if len(buf) == 0 || len(sizes) == 0 {
		return 0, nil
	}
	if t.closedBit.Load() {
		return 0, os.ErrClosed
	}

	select {
	case <-t.closed:
		return 0, os.ErrClosed
	case data := <-t.incomingPacket:
		if t.closedBit.Load() {
			return 0, os.ErrClosed
		}
		if offset < 0 || offset >= len(buf[0]) || len(data) > len(buf[0])-offset {
			return 0, io.ErrShortBuffer
		}
		n := copy(buf[0][offset:], data)
		sizes[0] = n
		return 1, nil
	}
}

func (t *netTun) Write(buf [][]byte, offset int) (int, error) {
	if t.closedBit.Load() {
		return 0, os.ErrClosed
	}

	for _, b := range buf {
		if offset < 0 || offset > len(b) {
			return 0, io.ErrShortBuffer
		}
		packet := b[offset:]
		if len(packet) == 0 {
			continue
		}

		switch packet[0] >> 4 {
		case 4:
			if len(packet) < header.IPv4MinimumSize {
				continue
			}
			pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(packet),
			})
			t.ep.InjectInbound(ipv4.ProtocolNumber, pkb)
			pkb.DecRef()
		case 6:
			if len(packet) < header.IPv6MinimumSize {
				continue
			}
			pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(packet),
			})
			t.ep.InjectInbound(ipv6.ProtocolNumber, pkb)
			pkb.DecRef()
		default:
			return 0, syscall.EAFNOSUPPORT
		}
	}
	return len(buf), nil
}

func (t *netTun) WriteNotify() {
	for {
		if t.closedBit.Load() {
			return
		}
		pkt := t.ep.Read()
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		pkt.DecRef()
		if v == nil {
			continue
		}
		data := append([]byte(nil), v.AsSlice()...)
		v.Release()
		if len(data) == 0 {
			continue
		}
		select {
		case t.incomingPacket <- data:
		case <-t.closed:
			return
		}
	}
}

func (t *netTun) Close() error {
	if t == nil {
		return nil
	}
	t.closeOnce.Do(func() {
		t.closedBit.Store(true)
		close(t.closed)
		if t.ep != nil && t.notifyHandle != nil {
			t.ep.RemoveNotify(t.notifyHandle)
		}
		if t.ep != nil {
			t.ep.Close()
		}
		if t.stack != nil {
			_ = t.stack.RemoveNIC(awgNetNICID)
			t.stack.Close()
			t.stack.Wait()
		}
		if t.events != nil {
			close(t.events)
		}
	})
	return nil
}

// Close shuts down the underlying netstack TUN device and gVisor stack.
func (n *Net) Close() error {
	return (*netTun)(n).Close()
}

func netIPToAddr(ip net.IP) (netip.Addr, bool) {
	if len(ip) == 0 {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func convertToFullAddr(endpoint netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	addr := endpoint.Addr().Unmap()
	var protoNumber tcpip.NetworkProtocolNumber
	if addr.Is4() {
		protoNumber = ipv4.ProtocolNumber
	} else {
		protoNumber = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{
		NIC:  awgNetNICID,
		Addr: tcpip.AddrFromSlice(addr.AsSlice()),
		Port: endpoint.Port(),
	}, protoNumber
}

func (n *Net) ensureOpen() error {
	if n == nil || n.stack == nil || n.closedBit.Load() {
		return os.ErrClosed
	}
	return nil
}

// DialContextTCPAddrPort opens a TCP connection through the userspace gVisor stack.
func (n *Net) DialContextTCPAddrPort(ctx context.Context, addr netip.AddrPort) (*gonet.TCPConn, error) {
	if err := n.ensureOpen(); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	fa, pn := convertToFullAddr(addr)
	return gonet.DialContextTCP(ctx, n.stack, fa, pn)
}

// DialContextTCP opens a TCP connection to addr through the userspace gVisor stack.
func (n *Net) DialContextTCP(ctx context.Context, addr *net.TCPAddr) (*gonet.TCPConn, error) {
	if addr == nil {
		return n.DialContextTCPAddrPort(ctx, netip.AddrPort{})
	}
	ip, ok := netIPToAddr(addr.IP)
	if !ok {
		return nil, fmt.Errorf("invalid TCP IP address: %v", addr.IP)
	}
	if addr.Port < 0 || addr.Port > 65535 {
		return nil, fmt.Errorf("invalid TCP port: %d", addr.Port)
	}
	return n.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ip, uint16(addr.Port)))
}

// DialTCPAddrPort opens a TCP connection without a caller-supplied context.
func (n *Net) DialTCPAddrPort(addr netip.AddrPort) (*gonet.TCPConn, error) {
	return n.DialContextTCPAddrPort(context.Background(), addr)
}

// DialTCP opens a TCP connection to addr without a caller-supplied context.
func (n *Net) DialTCP(addr *net.TCPAddr) (*gonet.TCPConn, error) {
	return n.DialContextTCP(context.Background(), addr)
}

// ListenTCPAddrPort opens a listening TCP socket inside the userspace gVisor stack.
func (n *Net) ListenTCPAddrPort(addr netip.AddrPort) (*gonet.TCPListener, error) {
	if err := n.ensureOpen(); err != nil {
		return nil, err
	}
	fa, pn := convertToFullAddr(addr)
	return gonet.ListenTCP(n.stack, fa, pn)
}

// ListenTCP opens a listening TCP socket inside the userspace gVisor stack.
func (n *Net) ListenTCP(addr *net.TCPAddr) (*gonet.TCPListener, error) {
	if addr == nil {
		return n.ListenTCPAddrPort(netip.AddrPort{})
	}
	ip, ok := netIPToAddr(addr.IP)
	if !ok {
		return nil, fmt.Errorf("invalid TCP listen IP address: %v", addr.IP)
	}
	return n.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(addr.Port)))
}

// DialUDPAddrPort opens a connected (if raddr is valid) or bound UDP socket inside the userspace stack.
func (n *Net) DialUDPAddrPort(laddr, raddr netip.AddrPort) (*gonet.UDPConn, error) {
	if err := n.ensureOpen(); err != nil {
		return nil, err
	}
	var lfa, rfa *tcpip.FullAddress
	var pn tcpip.NetworkProtocolNumber
	if laddr.IsValid() || laddr.Port() > 0 {
		addr, p := convertToFullAddr(laddr)
		lfa = &addr
		pn = p
	}
	if raddr.IsValid() || raddr.Port() > 0 {
		addr, p := convertToFullAddr(raddr)
		rfa = &addr
		pn = p
	}
	if pn == 0 {
		return nil, errors.New("udp dial: missing valid local or remote address")
	}
	return gonet.DialUDP(n.stack, lfa, rfa, pn)
}

// ListenUDPAddrPort opens an unconnected UDP socket bound to laddr inside the userspace stack.
func (n *Net) ListenUDPAddrPort(laddr netip.AddrPort) (*gonet.UDPConn, error) {
	return n.DialUDPAddrPort(laddr, netip.AddrPort{})
}

// DialUDP opens a UDP socket through the userspace gVisor stack.
func (n *Net) DialUDP(laddr, raddr *net.UDPAddr) (*gonet.UDPConn, error) {
	var la, ra netip.AddrPort
	if laddr != nil {
		if laddr.Port < 0 || laddr.Port > 65535 {
			return nil, fmt.Errorf("invalid UDP local port: %d", laddr.Port)
		}
		if len(laddr.IP) > 0 {
			ip, ok := netIPToAddr(laddr.IP)
			if !ok {
				return nil, fmt.Errorf("invalid UDP local IP: %v", laddr.IP)
			}
			la = netip.AddrPortFrom(ip, uint16(laddr.Port))
		} else {
			la = netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(laddr.Port))
		}
	}
	if raddr != nil {
		if raddr.Port < 0 || raddr.Port > 65535 {
			return nil, fmt.Errorf("invalid UDP remote port: %d", raddr.Port)
		}
		ip, ok := netIPToAddr(raddr.IP)
		if !ok {
			return nil, fmt.Errorf("invalid UDP remote IP: %v", raddr.IP)
		}
		ra = netip.AddrPortFrom(ip, uint16(raddr.Port))
	}
	return n.DialUDPAddrPort(la, ra)
}

// ListenUDP opens an unconnected UDP socket bound to laddr inside the userspace stack.
func (n *Net) ListenUDP(laddr *net.UDPAddr) (*gonet.UDPConn, error) {
	return n.DialUDP(laddr, nil)
}

// DialContext dials TCP or UDP targets through the userspace stack without OS DNS fallback.
func (n *Net) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	if err := n.ensureOpen(); err != nil {
		return nil, err
	}

	var proto string
	var acceptV4, acceptV6 bool
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "tcp":
		proto, acceptV4, acceptV6 = "tcp", true, true
	case "tcp4":
		proto, acceptV4, acceptV6 = "tcp", true, false
	case "tcp6":
		proto, acceptV4, acceptV6 = "tcp", false, true
	case "udp":
		proto, acceptV4, acceptV6 = "udp", true, true
	case "udp4":
		proto, acceptV4, acceptV6 = "udp", true, false
	case "udp6":
		proto, acceptV4, acceptV6 = "udp", false, true
	default:
		return nil, &net.OpError{Op: "dial", Err: net.UnknownNetworkError(network)}
	}

	host, sport, err := net.SplitHostPort(address)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Err: err}
	}
	port, err := strconv.Atoi(sport)
	if err != nil || port < 0 || port > 65535 {
		return nil, &net.OpError{Op: "dial", Err: errors.New("port must be numeric")}
	}

	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if cleanHost == "" {
		return nil, &net.OpError{Op: "dial", Err: errors.New("empty host")}
	}

	if zoneIdx := strings.LastIndexByte(cleanHost, '%'); zoneIdx != -1 && strings.IndexByte(cleanHost, ':') != -1 {
		cleanHost = cleanHost[:zoneIdx]
	}

	ip, parseErr := netip.ParseAddr(cleanHost)
	if parseErr != nil {
		resolvedIP, resErr := resolveHostWithDoH(ctx, cleanHost)
		if resErr != nil {
			return nil, &net.OpError{Op: "dial", Err: resErr}
		}
		ip, parseErr = netip.ParseAddr(resolvedIP)
		if parseErr != nil {
			return nil, &net.OpError{Op: "dial", Err: parseErr}
		}
	}
	ip = ip.Unmap()

	if (ip.Is4() && (!acceptV4 || !n.hasV4)) || (ip.Is6() && (!acceptV6 || !n.hasV6)) {
		return nil, &net.OpError{Op: "dial", Err: errors.New("no suitable address found")}
	}

	ap := netip.AddrPortFrom(ip, uint16(port))
	switch proto {
	case "tcp":
		return n.DialContextTCPAddrPort(ctx, ap)
	case "udp":
		return n.DialUDPAddrPort(netip.AddrPort{}, ap)
	default:
		return nil, &net.OpError{Op: "dial", Err: net.UnknownNetworkError(network)}
	}
}

// Dial dials TCP or UDP targets through the userspace stack using context.Background().
func (n *Net) Dial(network, address string) (net.Conn, error) {
	return n.DialContext(context.Background(), network, address)
}
