package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/procmon"
)

type (
	clientAppContextKey     struct{}
	clientAppPathContextKey struct{}
	selfProcessContextKey   struct{}
)

// WithClientApp attaches the resolved client executable name to ctx for downstream routing.
func WithClientApp(ctx context.Context, app string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, clientAppContextKey{}, strings.TrimSpace(app))
}

// ClientAppFromContext extracts the client executable name attached via WithClientApp, or "".
func ClientAppFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(clientAppContextKey{}).(string); ok {
		return v
	}
	return ""
}

// WithClientAppPath attaches the resolved client full executable path to ctx for downstream routing.
func WithClientAppPath(ctx context.Context, fullPath string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, clientAppPathContextKey{}, strings.TrimSpace(fullPath))
}

// ClientAppPathFromContext extracts the client executable full path attached via WithClientAppPath, or "".
func ClientAppPathFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(clientAppPathContextKey{}).(string); ok {
		return v
	}
	return ""
}

func resolveTUNProcess(proto string, srcPort uint16) (app, appPath string, isSelf bool) {
	pid, resolvedApp, resolvedPath := procmon.GetProcessDetailsByPort(proto, srcPort)
	selfPID := uint32(os.Getpid())
	isSelf = (pid != 0 && pid == selfPID) || isSelfProcessExeName(resolvedApp)
	if isSelf && strings.TrimSpace(resolvedApp) == "" {
		resolvedApp = "ewwonet_core.exe"
	}
	return resolvedApp, resolvedPath, isSelf
}

// WithSelfProcess marks ctx as originating from the current EwwoNet Core process
// so downstream TUN dialers bypass overseas/auto-heal lanes and never self-loop.
func WithSelfProcess(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, selfProcessContextKey{}, true)
}

// IsSelfProcessFromContext reports whether ctx was marked via WithSelfProcess.
func IsSelfProcessFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, ok := ctx.Value(selfProcessContextKey{}).(bool)
	return ok && v
}

func isSelfProcessExeName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(trimmed, `\`, `/`)))
	return base == "ewwonet_core.exe" || base == "ewwonet_core"
}

const (
	defaultStackNICID        tcpip.NICID = 1
	channelQueueSize                     = 512
	clientHelloPeekWait                  = 80 * time.Millisecond
	androidTLSPeekExtendWait             = 180 * time.Millisecond
	tcpDialTimeout                       = 12 * time.Second
	udpDialTimeout                       = 10 * time.Second
	udpIdleTimeout                       = 75 * time.Second
	dnsUDPTimeout                        = 6 * time.Second
)

var netstackCloseTimeout = 1500 * time.Millisecond

var udpRelayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

// DialTargetFunc dials an outbound TCP connection for a captured TUN flow.
// sni may be empty if the connection is not TLS or the client has not sent a ClientHello.
type DialTargetFunc func(ctx context.Context, network, dstAddr, sni string) (net.Conn, error)

// DialUDPTargetFunc dials an outbound UDP PacketConn for a captured TUN flow.
// domainHint may be populated from the DNS reverse cache if known.
type DialUDPTargetFunc func(ctx context.Context, dstAddr, domainHint string) (net.PacketConn, error)

// ShouldBypassUDPFunc reports whether a UDP flow should be rejected/bypassed
// (e.g. YouTube QUIC UDP:443 so browsers fall back to TCP TLS Desync).
type ShouldBypassUDPFunc func(dstAddr, domainHint string) bool

// ShouldBypassUDPForAppFunc reports whether a UDP flow from a specific client process
// should be rejected/bypassed (e.g. YouTube, Antigravity, or AI QUIC UDP:443).
type ShouldBypassUDPForAppFunc func(dstAddr, domainHint, appName string) bool

type ipDomainResolver interface {
	GetDomainForIP(ip string) string
}

type udpTargetAddr string

func (a udpTargetAddr) Network() string { return "udp" }
func (a udpTargetAddr) String() string  { return string(a) }

// NetstackConfig configures the userspace gVisor TCP/IP stack.
type NetstackConfig struct {
	MTU                   uint32
	TunnelIP              net.IP
	SOCKSAddr             string
	DNSClient             *dns.DoHClient
	DialTarget            DialTargetFunc
	DialUDP               DialUDPTargetFunc
	ShouldBypassUDP       ShouldBypassUDPFunc
	ShouldBypassUDPForApp ShouldBypassUDPForAppFunc
	WritePacket           func(pkt []byte) error
}

// NetstackStats holds real measured packet/flow counters for the TUN stack.
type NetstackStats struct {
	ActiveTCP   int64
	TotalTCP    int64
	ActiveUDP   int64
	TotalUDP    int64
	DNSQueries  int64
	DroppedIPv6 int64
	BytesUp     int64
	BytesDown   int64
}

// Netstack wraps gVisor's TCP/IP stack over an L3 packet channel endpoint.
type Netstack struct {
	cfg               NetstackConfig
	stack             *stack.Stack
	linkEP            *channel.Endpoint
	dnsClient         *dns.DoHClient
	restoreFilterAAAA bool
	dialFn            DialTargetFunc

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup

	activeTCP   atomic.Int64
	totalTCP    atomic.Int64
	activeUDP         atomic.Int64
	totalUDP          atomic.Int64
	dnsQueries        atomic.Int64
	droppedIPv6       atomic.Int64
	bytesUp           atomic.Int64
	bytesDown         atomic.Int64
	dnsMalformedLogAt atomic.Int64
}

// NewNetstack initializes and starts a gVisor userspace TCP/IP stack for EwwoNet TUN.
func NewNetstack(cfg NetstackConfig) (*Netstack, error) {
	if cfg.MTU == 0 {
		cfg.MTU = 1500
	}
	tunIP := cfg.TunnelIP.To4()
	if tunIP == nil {
		tunIP = net.ParseIP("198.18.0.2").To4()
	}

	restoreFilterAAAA := false
	if cfg.DNSClient != nil {
		// Enforce AAAA suppression inside TUN DNS handling to prevent IPv6 leaks without altering OS NIC bindings.
		if !cfg.DNSClient.FilterAAAA() {
			restoreFilterAAAA = true
		}
		cfg.DNSClient.SetFilterAAAA(true)
	}

	dialFn := cfg.DialTarget
	if dialFn == nil && strings.TrimSpace(cfg.SOCKSAddr) != "" {
		socksAddr := strings.TrimSpace(cfg.SOCKSAddr)
		dialFn = func(ctx context.Context, network, dstAddr, sni string) (net.Conn, error) {
			return DialSOCKS5(ctx, socksAddr, dstAddr, sni)
		}
	}
	if dialFn == nil {
		dialFn = func(ctx context.Context, network, dstAddr, sni string) (net.Conn, error) {
			return nil, errors.New("no TUN outbound dialer configured")
		}
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})

	linkEP := channel.New(channelQueueSize, cfg.MTU, "")
	if tcpipErr := s.CreateNIC(defaultStackNICID, linkEP); tcpipErr != nil {
		s.Close()
		return nil, fmt.Errorf("gvisor CreateNIC: %s", tcpipErr)
	}

	var addrBytes [4]byte
	copy(addrBytes[:], tunIP)
	protoAddr := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(addrBytes),
			PrefixLen: 24,
		},
	}
	if tcpipErr := s.AddProtocolAddress(defaultStackNICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
		linkEP.Close()
		s.Close()
		return nil, fmt.Errorf("gvisor AddProtocolAddress: %s", tcpipErr)
	}

	if tcpipErr := s.SetPromiscuousMode(defaultStackNICID, true); tcpipErr != nil {
		linkEP.Close()
		s.Close()
		return nil, fmt.Errorf("gvisor SetPromiscuousMode: %s", tcpipErr)
	}
	if tcpipErr := s.SetSpoofing(defaultStackNICID, true); tcpipErr != nil {
		linkEP.Close()
		s.Close()
		return nil, fmt.Errorf("gvisor SetSpoofing: %s", tcpipErr)
	}

	// Route only IPv4 through gVisor; IPv6 traffic is cleanly dropped without touching OS IPv6 bindings.
	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         defaultStackNICID,
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	ns := &Netstack{
		cfg:               cfg,
		stack:             s,
		linkEP:            linkEP,
		dnsClient:         cfg.DNSClient,
		restoreFilterAAAA: restoreFilterAAAA,
		dialFn:            dialFn,
		ctx:               ctx,
		cancel:            cancel,
	}

	tcpFwd := tcp.NewForwarder(s, 0, 1024, ns.handleTCPForward)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, ns.handleUDPForward)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	if cfg.WritePacket != nil {
		ns.wg.Add(1)
		go ns.runOutboundLoop()
	}

	return ns, nil
}

// InjectInboundPacket feeds a raw L3 IP packet (e.g. from Wintun) into gVisor.
// IPv6 packets are dropped cleanly without touching OS IPv6 settings.
func (ns *Netstack) InjectInboundPacket(raw []byte) {
	if len(raw) < 1 || ns.ctx.Err() != nil {
		return
	}
	version := raw[0] >> 4
	if version == 6 {
		ns.droppedIPv6.Add(1)
		if ns.cfg.WritePacket != nil && len(raw) >= header.IPv6MinimumSize {
			rejectIPv6Packet(raw, ns.cfg.WritePacket)
		}
		return
	}
	if version != 4 || len(raw) < header.IPv4MinimumSize {
		return
	}

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	defer pkt.DecRef()
	ns.linkEP.InjectInbound(ipv4.ProtocolNumber, pkt)
}

func (ns *Netstack) runOutboundLoop() {
	defer ns.wg.Done()
	for {
		pkt := ns.linkEP.ReadContext(ns.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		if v != nil {
			if data := v.AsSlice(); len(data) > 0 && ns.cfg.WritePacket != nil {
				_ = ns.cfg.WritePacket(data)
			}
			v.Release()
		}
		pkt.DecRef()
	}
}

func shouldResetAndroidDoTPort(goos string, dstPort uint16) bool {
	return goos == "android" && dstPort == 853
}

func shouldDropTunDoQPort(goos string, dstPort uint16, hasDNSClient bool) bool {
	return dstPort == 853 && (goos == "android" || hasDNSClient)
}

func (ns *Netstack) handleTCPForward(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstSlice := id.LocalAddress.AsSlice()
	if len(dstSlice) != 4 {
		ns.droppedIPv6.Add(1)
		r.Complete(true)
		return
	}
	if shouldResetAndroidDoTPort(runtime.GOOS, id.LocalPort) {
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)

	clientConn := gonet.NewTCPConn(&wq, ep)
	if id.LocalPort == 53 {
		ns.wg.Add(1)
		go func() {
			defer ns.wg.Done()
			defer clientConn.Close()
			ns.handleDNSStream(clientConn)
		}()
		return
	}

	dstIP := net.IP(dstSlice).String()
	dstPort := strconv.Itoa(int(id.LocalPort))
	dstAddr := net.JoinHostPort(dstIP, dstPort)

	ns.wg.Add(1)
	go func(srcPort uint16) {
		defer ns.wg.Done()
		defer clientConn.Close()
		ns.relayTCP(clientConn, dstAddr, dstIP, srcPort)
	}(id.RemotePort)
}

func (ns *Netstack) relayTCP(clientConn *gonet.TCPConn, dstAddr, dstIP string, srcPort uint16) {
	ns.totalTCP.Add(1)
	ns.activeTCP.Add(1)
	defer ns.activeTCP.Add(-1)

	// Peek initial payload (up to 4096 bytes / complete TLS record within 80ms)
	// so large Post-Quantum ML-KEM ClientHellos are not truncated before SNI extraction.
	var firstBuf [4096]byte
	var firstN int
	var sni string

	peekDeadline := time.Now().Add(clientHelloPeekWait)
	tlsExtended := false
	for firstN < len(firstBuf) {
		_ = clientConn.SetReadDeadline(peekDeadline)
		n, err := clientConn.Read(firstBuf[firstN:])
		if n > 0 {
			firstN += n
			sni = ExtractSNI(firstBuf[:firstN])
			if sni != "" {
				break
			}
			if firstN >= 5 && firstBuf[0] == 0x16 {
				if runtime.GOOS == "android" && !tlsExtended {
					tlsExtended = true
					peekDeadline = time.Now().Add(androidTLSPeekExtendWait)
				}
				recLen := int(binary.BigEndian.Uint16(firstBuf[3:5]))
				target := 5 + recLen
				if target > len(firstBuf) {
					target = len(firstBuf)
				}
				if firstN >= target {
					break
				}
				continue
			}
			if firstBuf[0] != 0x16 {
				break
			}
			continue
		}
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				break
			}
			if firstN == 0 {
				return
			}
			break
		}
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	if sni == "" {
		sni = ns.resolveDomainHint(dstIP)
	}

	clientApp, clientAppPath, isSelf := resolveTUNProcess("tcp", srcPort)
	dialCtx, cancel := context.WithTimeout(ns.ctx, tcpDialTimeout)
	if clientApp != "" {
		dialCtx = WithClientApp(dialCtx, clientApp)
	}
	if clientAppPath != "" {
		dialCtx = WithClientAppPath(dialCtx, clientAppPath)
	}
	if isSelf {
		dialCtx = WithSelfProcess(dialCtx)
	}
	remoteConn, err := ns.dialFn(dialCtx, "tcp", dstAddr, sni)
	cancel()
	if err != nil {
		diag.Log("TUN", "TCP dial %s (sni=%q app=%q) failed: %v", dstAddr, sni, clientApp, err)
		return
	}

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = clientConn.Close()
			_ = remoteConn.Close()
		})
	}
	defer closeBoth()

	stopWatch := context.AfterFunc(ns.ctx, closeBoth)
	defer stopWatch()

	isChunkStream := isMediaStreamHost(sni)
	isYTControl := !isChunkStream && isHTTP2MediaControlHost(sni)
	isMediaTarget := isChunkStream || isYTControl
	var (
		downBytes            atomic.Int64
		pendingRespSinceNano atomic.Int64
		lastMediaActivity    atomic.Int64
	)
	nowNano := time.Now().UnixNano()
	lastMediaActivity.Store(nowNano)

	if firstN > 0 {
		nw, werr := remoteConn.Write(firstBuf[:firstN])
		if nw > 0 {
			ns.bytesUp.Add(int64(nw))
			if isMediaTarget {
				pendingRespSinceNano.CompareAndSwap(0, nowNano)
			}
		}
		if werr != nil {
			return
		}
	}

	var relayWG sync.WaitGroup
	relayWG.Add(2)

	// Client -> Remote
	go func() {
		defer relayWG.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rErr := clientConn.Read(buf)
			if n > 0 {
				nw, wErr := remoteConn.Write(buf[:n])
				if nw > 0 {
					ns.bytesUp.Add(int64(nw))
					if isMediaTarget {
						ts := time.Now().UnixNano()
						pendingRespSinceNano.CompareAndSwap(0, ts)
						lastMediaActivity.Store(ts)
					}
				}
				if wErr != nil {
					closeBoth()
					return
				}
			}
			if rErr != nil {
				if !errors.Is(rErr, io.EOF) {
					closeBoth()
					return
				}
				break
			}
		}
		if cw, ok := remoteConn.(interface{ CloseWrite() error }); ok {
			if cwErr := cw.CloseWrite(); cwErr != nil {
				_ = remoteConn.SetReadDeadline(time.Now().Add(10 * time.Second))
			}
		} else {
			_ = remoteConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		}
	}()

	// Remote -> Client
	go func() {
		defer relayWG.Done()
		buf := make([]byte, 32*1024)
		for {
			if isMediaTarget {
				// Use a 2s read window on active googlevideo/Shorts streaming chunks AFTER
				// initial bytes arrive, or a gentler 5s window on HTTP/2 control sockets
				// (youtubei, youtube.com, ytimg, redirector) so idle pooled connections are not killed early.
				stepDeadline := mediaProbeStepTimeout
				if !isChunkStream {
					stepDeadline = http2ControlStepTimeout
				}
				if downBytes.Load() == 0 {
					stepDeadline = mediaInitialByteWaitTimeout
				}
				_ = remoteConn.SetReadDeadline(time.Now().Add(stepDeadline))
			}
			n, rErr := remoteConn.Read(buf)
			if n > 0 {
				downBytes.Add(int64(n))
				if isMediaTarget {
					pendingRespSinceNano.Store(0)
					lastMediaActivity.Store(time.Now().UnixNano())
				}
				nw, wErr := clientConn.Write(buf[:n])
				if nw > 0 {
					ns.bytesDown.Add(int64(nw))
				}
				if wErr != nil {
					closeBoth()
					return
				}
			}
			if rErr != nil {
				if isMediaTarget && isNetReadTimeoutErr(rErr) && ns.ctx.Err() == nil {
					now := time.Now()
					pendingSince := pendingRespSinceNano.Load()
					stallLimit := mediaActiveStallTimeout
					idleLimit := mediaIdleTimeout
					if !isChunkStream {
						stallLimit = http2ControlStallTimeout
						idleLimit = http2ControlIdleTimeout
					} else if downBytes.Load() < 24*1024 {
						stallLimit = mediaInitialStallTimeout
					}
					if pendingSince > 0 {
						if now.Sub(time.Unix(0, pendingSince)) < stallLimit {
							continue
						}
						diag.Log("TUN", "Aborting stalled media TCP flow %s (sni=%q down=%d wait=%s)",
							dstAddr, sni, downBytes.Load(), now.Sub(time.Unix(0, pendingSince)).Round(time.Millisecond))
					} else if lastAct := lastMediaActivity.Load(); lastAct > 0 && now.Sub(time.Unix(0, lastAct)) < idleLimit {
						continue
					}
				}
				if !errors.Is(rErr, io.EOF) {
					closeBoth()
					return
				}
				break
			}
		}
		if isMediaTarget {
			_ = remoteConn.SetReadDeadline(time.Time{})
		}
		_ = clientConn.CloseWrite()
	}()

	relayWG.Wait()
}

var (
	mediaProbeStepTimeout       = 2 * time.Second
	mediaInitialByteWaitTimeout = 12 * time.Second
	mediaInitialStallTimeout    = 8 * time.Second
	mediaActiveStallTimeout     = 12 * time.Second
	mediaIdleTimeout            = 90 * time.Second

	http2ControlStepTimeout  = 5 * time.Second
	http2ControlStallTimeout = 45 * time.Second
	http2ControlIdleTimeout  = 180 * time.Second
)

func isMediaStreamHost(sni string) bool {
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), "."), "[]")
	if clean == "" || clean == "redirector.googlevideo.com" {
		return false
	}
	return dns.IsGoogleVideoDomain(clean)
}

func isHTTP2MediaControlHost(sni string) bool {
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), "."), "[]")
	if clean == "" {
		return false
	}
	return clean == "redirector.googlevideo.com" || dns.IsYouTubeDomain(clean)
}

func isNetReadTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var te interface{ Timeout() bool }
	return errors.As(err, &te) && te.Timeout()
}

func (ns *Netstack) resolveDomainHint(dstIP string) string {
	if ns.dnsClient != nil {
		if rev, ok := any(ns.dnsClient).(ipDomainResolver); ok {
			return rev.GetDomainForIP(dstIP)
		}
	}
	return ""
}

func shouldDropNonRoutableUDPDest(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return true
	}
	if ip4.IsUnspecified() || ip4.IsMulticast() || ip4.Equal(net.IPv4bcast) {
		return true
	}
	// Drop ewwo-tun local IP (198.18.0.2) and subnet broadcast (198.18.0.255 in 198.18.0.0/24)
	// so NetBIOS (137/138), mDNS, SSDP, and LLMNR broadcast spam never triggers TUN dials.
	if ip4[0] == 198 && ip4[1] == 18 && ip4[2] == 0 && (ip4[3] == 255 || ip4[3] == 2) {
		return true
	}
	return false
}

func (ns *Netstack) handleUDPForward(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dstSlice := id.LocalAddress.AsSlice()
	if len(dstSlice) != 4 {
		ns.droppedIPv6.Add(1)
		return true
	}
	if shouldDropNonRoutableUDPDest(net.IP(dstSlice)) {
		return false
	}

	// Intercept UDP port 53 DNS queries and resolve via internal/dns DoHClient with FilterAAAA=true.
	if id.LocalPort == 53 {
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		conn := gonet.NewUDPConn(&wq, ep)
		ns.wg.Add(1)
		go func() {
			defer ns.wg.Done()
			defer conn.Close()
			ns.handleDNSQuery(conn)
		}()
		return true
	}

	if shouldDropTunDoQPort(runtime.GOOS, id.LocalPort, ns.dnsClient != nil) {
		return false
	}

	if ns.cfg.DialUDP == nil {
		return false
	}

	dstIP := net.IP(dstSlice).String()
	dstAddr := net.JoinHostPort(dstIP, strconv.Itoa(int(id.LocalPort)))
	domainHint := ns.resolveDomainHint(dstIP)

	var (
		clientApp     string
		clientAppPath string
		isSelf        bool
		appResolved   bool
	)
	if ns.cfg.ShouldBypassUDPForApp != nil {
		if id.LocalPort == 443 {
			clientApp, clientAppPath, isSelf = resolveTUNProcess("udp", id.RemotePort)
			appResolved = true
		}
		if !dns.IsDirectGameDomain(domainHint) && !dns.IsBuiltInDirectApp(clientApp, clientAppPath) &&
			ns.cfg.ShouldBypassUDPForApp(dstAddr, domainHint, clientApp) {
			return false
		}
	} else if ns.cfg.ShouldBypassUDP != nil && !dns.IsDirectGameDomain(domainHint) && ns.cfg.ShouldBypassUDP(dstAddr, domainHint) {
		// Reject bypassed UDP (e.g. YouTube QUIC UDP:443) so browsers cleanly fall back to TCP TLS Desync.
		return false
	}

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		diag.Log("TUN", "UDP CreateEndpoint %s failed: %v", dstAddr, tcpipErr)
		return true
	}
	localConn := gonet.NewUDPConn(&wq, ep)

	ns.wg.Add(1)
	go func(srcPort uint16, app, appPath string, selfFlag, resolved bool) {
		defer ns.wg.Done()
		ns.bridgeUDPFlow(localConn, dstAddr, domainHint, srcPort, app, appPath, selfFlag, resolved)
	}(id.RemotePort, clientApp, clientAppPath, isSelf, appResolved)
	return true
}

func (ns *Netstack) bridgeUDPFlow(localConn *gonet.UDPConn, dstAddr, domainHint string, srcPort uint16, clientApp, clientAppPath string, isSelf, appResolved bool) {
	ns.totalUDP.Add(1)
	ns.activeUDP.Add(1)
	defer ns.activeUDP.Add(-1)
	defer localConn.Close()

	if ns.ctx.Err() != nil {
		return
	}

	if !appResolved {
		clientApp, clientAppPath, isSelf = resolveTUNProcess("udp", srcPort)
	}
	dialCtx, cancel := context.WithTimeout(ns.ctx, udpDialTimeout)
	if clientApp != "" {
		dialCtx = WithClientApp(dialCtx, clientApp)
	}
	if clientAppPath != "" {
		dialCtx = WithClientAppPath(dialCtx, clientAppPath)
	}
	if isSelf {
		dialCtx = WithSelfProcess(dialCtx)
	}
	remoteConn, err := ns.cfg.DialUDP(dialCtx, dstAddr, domainHint)
	cancel()
	if err != nil {
		diag.Log("TUN", "UDP dial %s (domain=%q app=%q) failed: %v", dstAddr, domainHint, clientApp, err)
		return
	}

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = localConn.Close()
			_ = remoteConn.Close()
		})
	}
	defer closeBoth()

	stopWatch := context.AfterFunc(ns.ctx, closeBoth)
	defer stopWatch()

	var targetAddr net.Addr = udpTargetAddr(dstAddr)
	if udpAddr, resErr := net.ResolveUDPAddr("udp", dstAddr); resErr == nil {
		targetAddr = udpAddr
	}

	var pumpWG sync.WaitGroup
	pumpWG.Add(1)

	// Local (TUN) -> Remote (Proxy/Direct)
	go func() {
		defer pumpWG.Done()
		defer closeBoth()
		bufPtr := udpRelayBufPool.Get().(*[]byte)
		defer udpRelayBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			_ = localConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			n, rerr := localConn.Read(buf)
			if n > 0 {
				_ = remoteConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
				_ = remoteConn.SetWriteDeadline(time.Now().Add(udpIdleTimeout))
				nw, werr := remoteConn.WriteTo(buf[:n], targetAddr)
				if nw > 0 {
					ns.bytesUp.Add(int64(nw))
				}
				if werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Remote (Proxy/Direct) -> Local (TUN)
	bufPtr := udpRelayBufPool.Get().(*[]byte)
	defer udpRelayBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		_ = remoteConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		n, _, rerr := remoteConn.ReadFrom(buf)
		if n > 0 {
			_ = localConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			_ = localConn.SetWriteDeadline(time.Now().Add(udpIdleTimeout))
			nw, werr := localConn.Write(buf[:n])
			if nw > 0 {
				ns.bytesDown.Add(int64(nw))
			}
			if werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}

	closeBoth()
	pumpWG.Wait()
}

func (ns *Netstack) logMalformedDNS(proto, dstAddr string, pkt []byte, err error) {
	now := time.Now().UnixNano()
	prev := ns.dnsMalformedLogAt.Load()
	if prev > 0 && now-prev < int64(30*time.Second) {
		return
	}
	if !ns.dnsMalformedLogAt.CompareAndSwap(prev, now) {
		return
	}
	headLen := len(pkt)
	if headLen > 16 {
		headLen = 16
	}
	diag.Log("TUN", "Ignoring malformed/non-DNS payload on %s:53 (dst=%s len=%d head=%x): %v",
		proto, dstAddr, len(pkt), pkt[:headLen], err)
}

func (ns *Netstack) exchangeDNSPacket(query []byte) []byte {
	var resp []byte
	if ns.dnsClient != nil {
		if !ns.dnsClient.FilterAAAA() {
			ns.dnsClient.SetFilterAAAA(true)
		}
		qCtx, cancel := context.WithTimeout(ns.ctx, dnsUDPTimeout)
		var exErr error
		resp, exErr = ns.dnsClient.Exchange(qCtx, query)
		cancel()
		if exErr != nil {
			diag.Log("TUN", "DNS exchange failed: %v", exErr)
			resp = nil
		}
	}
	if len(resp) == 0 {
		if sf, sfErr := dns.BuildServFailResponse(query); sfErr == nil {
			resp = sf
		}
	}
	return resp
}

func (ns *Netstack) handleDNSQuery(conn *gonet.UDPConn) {
	stopWatch := context.AfterFunc(ns.ctx, func() { _ = conn.Close() })
	defer stopWatch()

	var (
		writeMu sync.Mutex
		dnsWG   sync.WaitGroup
	)
	sem := make(chan struct{}, 16)
	defer dnsWG.Wait()

	buf := make([]byte, 4096)
	for ns.ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(dnsUDPTimeout))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		if _, parseErr := dns.ParseDNSQuestion(buf[:n]); parseErr != nil {
			dst := ""
			if la := conn.LocalAddr(); la != nil {
				dst = la.String()
			}
			ns.logMalformedDNS("udp", dst, buf[:n], parseErr)
			continue
		}
		ns.dnsQueries.Add(1)
		query := append([]byte(nil), buf[:n]...)

		select {
		case sem <- struct{}{}:
		case <-ns.ctx.Done():
			return
		}
		dnsWG.Add(1)
		go func(q []byte) {
			defer dnsWG.Done()
			defer func() { <-sem }()
			resp := ns.exchangeDNSPacket(q)
			if len(resp) > 0 {
				maxUDP := dns.ExtractEDNS0MaxUDPSize(q)
				if len(resp) > maxUDP {
					resp = dns.BuildTruncatedResponse(q, resp, maxUDP)
				}
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(dnsUDPTimeout))
				_, _ = conn.Write(resp)
				writeMu.Unlock()
			}
		}(query)
	}
}

func (ns *Netstack) handleDNSStream(conn *gonet.TCPConn) {
	stopWatch := context.AfterFunc(ns.ctx, func() { _ = conn.Close() })
	defer stopWatch()

	var (
		writeMu sync.Mutex
		dnsWG   sync.WaitGroup
	)
	sem := make(chan struct{}, 16)
	defer dnsWG.Wait()

	for ns.ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(dnsUDPTimeout))
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 || msgLen > 65535 {
			return
		}
		query := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		if _, parseErr := dns.ParseDNSQuestion(query); parseErr != nil {
			dst := ""
			if la := conn.LocalAddr(); la != nil {
				dst = la.String()
			}
			ns.logMalformedDNS("tcp", dst, query, parseErr)
			return
		}
		ns.dnsQueries.Add(1)

		select {
		case sem <- struct{}{}:
		case <-ns.ctx.Done():
			return
		}
		dnsWG.Add(1)
		go func(q []byte) {
			defer dnsWG.Done()
			defer func() { <-sem }()
			resp := ns.exchangeDNSPacket(q)
			if len(resp) == 0 || len(resp) > 65535 {
				return
			}
			frame := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
			copy(frame[2:], resp)

			writeMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(dnsUDPTimeout))
			_, wErr := conn.Write(frame)
			writeMu.Unlock()
			if wErr != nil {
				_ = conn.Close()
			}
		}(query)
	}
}

// Stats returns a snapshot of real measured counters on the Netstack.
func (ns *Netstack) Stats() NetstackStats {
	return NetstackStats{
		ActiveTCP:   ns.activeTCP.Load(),
		TotalTCP:    ns.totalTCP.Load(),
		ActiveUDP:   ns.activeUDP.Load(),
		TotalUDP:    ns.totalUDP.Load(),
		DNSQueries:  ns.dnsQueries.Load(),
		DroppedIPv6: ns.droppedIPv6.Load(),
		BytesUp:     ns.bytesUp.Load(),
		BytesDown:   ns.bytesDown.Load(),
	}
}

// Close shuts down the gVisor stack and waits for background pumps to stop (bounded so VPN teardown never hangs).
func (ns *Netstack) Close() error {
	ns.closeOnce.Do(func() {
		ns.cancel()
		if ns.linkEP != nil {
			ns.linkEP.Close()
		}
		if ns.stack != nil {
			ns.stack.Close()
		}
		waitDone := make(chan struct{})
		go func() {
			defer close(waitDone)
			if ns.stack != nil {
				ns.stack.Wait()
			}
			ns.wg.Wait()
		}()
		select {
		case <-waitDone:
		case <-time.After(netstackCloseTimeout):
			diag.Log("TUN", "Netstack close drain timed out after %v — continuing teardown", netstackCloseTimeout)
		}
		if ns.restoreFilterAAAA && ns.dnsClient != nil {
			ns.dnsClient.SetFilterAAAA(false)
		}
	})
	return nil
}

// ExtractSNI parses a TLS ClientHello packet and returns the Server Name Indication (SNI) hostname if present.
func ExtractSNI(data []byte) string {
	// TLS record header (5 bytes): ContentType=0x16 (Handshake), Version(2), Length(2)
	if len(data) < 5 || data[0] != 0x16 {
		return ""
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recordLen <= 0 || 5+recordLen > len(data) {
		// Allow partial/fragmented tail if full ClientHello is still within len(data)
		if len(data) < 43 {
			return ""
		}
	}
	limit := len(data)
	if 5+recordLen <= len(data) {
		limit = 5 + recordLen
	}

	// Handshake header (4 bytes): MsgType=0x01 (ClientHello), Length(3)
	pos := 5
	if pos+4 > limit || data[pos] != 0x01 {
		return ""
	}
	pos += 4

	// ClientHello: ClientVersion(2) + Random(32) = 34 bytes
	if pos+34 > limit {
		return ""
	}
	pos += 34

	// SessionID length (1 byte)
	if pos+1 > limit {
		return ""
	}
	sessLen := int(data[pos])
	pos += 1 + sessLen

	// CipherSuites length (2 bytes)
	if pos+2 > limit {
		return ""
	}
	cipherLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + cipherLen

	// CompressionMethods length (1 byte)
	if pos+1 > limit {
		return ""
	}
	compLen := int(data[pos])
	pos += 1 + compLen

	// Extensions length (2 bytes)
	if pos+2 > limit {
		return ""
	}
	extTotalLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > limit {
		extEnd = limit
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 { // server_name extension
			if extLen < 5 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			sPos := pos + 2
			sEnd := sPos + listLen
			if sEnd > pos+extLen {
				sEnd = pos + extLen
			}
			for sPos+3 <= sEnd {
				nameType := data[sPos]
				nameLen := int(binary.BigEndian.Uint16(data[sPos+1 : sPos+3]))
				sPos += 3
				if sPos+nameLen > sEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					return strings.ToLower(string(data[sPos : sPos+nameLen]))
				}
				sPos += nameLen
			}
			return ""
		}
		pos += extLen
	}
	return ""
}

// DialSOCKS5 connects to a local SOCKS5 proxy at socksAddr and requests CONNECT to sni (if set) or dstAddr.
func DialSOCKS5(ctx context.Context, socksAddr, dstAddr, sni string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial %s: %w", socksAddr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		defer conn.SetDeadline(time.Time{})
	}

	// Greeting: VER=5, NMETHODS=1, METHOD=0 (No Auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(conn, authResp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if authResp[0] != 0x05 || authResp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 auth rejected: %v", authResp)
	}

	host, portStr, err := net.SplitHostPort(dstAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		_ = conn.Close()
		return nil, fmt.Errorf("invalid port in %q", dstAddr)
	}

	req := make([]byte, 0, 32)
	req = append(req, 0x05, 0x01, 0x00) // VER=5, CMD=CONNECT, RSV=0

	targetHost := host
	if sni != "" && net.ParseIP(sni) == nil && len(sni) <= 255 {
		targetHost = sni
	}

	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, targetHost...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed: reply=0x%02x", hdr[1])
	}

	var addrLen int
	switch hdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		addrLen = int(lb[0])
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 invalid atyp 0x%02x", hdr[3])
	}
	discard := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, discard); err != nil {
		_ = conn.Close()
		return nil, err
	}

	return conn, nil
}
