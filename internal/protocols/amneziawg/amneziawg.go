package amneziawg

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ewwonet/internal/dns"
	"ewwonet/internal/tun"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
)

const (
	defaultAWGDialTimeout    = 2200 * time.Millisecond
	defaultAWGResolveTimeout = 2500 * time.Millisecond
	maxAwgJunkSize           = 65535
	maxAwgCPSSpecLen         = 2048
)

// AwgManager manages an in-process AmneziaWG / WireGuard tunnel backed by a userspace gVisor netstack.
type AwgManager struct {
	startMu       sync.Mutex
	mu            sync.RWMutex
	dev           *device.Device
	tnet          *Net
	listener      net.Listener
	port          int
	isRunning     bool
	endpointIP    string
	stopChan      chan struct{}
	cancelCtx     context.Context
	cancelFn      context.CancelFunc
	wg            sync.WaitGroup
	failStreak    atomic.Int32
	cooldownUntil atomic.Int64
}

var (
	instanceMu sync.RWMutex
	// Instance holds the global embedded AmneziaWG manager initialized by Init.
	Instance *AwgManager

	resolverMu       sync.RWMutex
	customResolver   func(ctx context.Context, host string) (string, error)
	defaultDoHOnce   sync.Once
	defaultDoHClient *dns.DoHClient

	endpointHookMu   sync.RWMutex
	notifyEndpointFn func(endpointIP string)
)

// Init initializes the global AwgManager instance configured to optionally listen for SOCKS5 on port.
func Init(port int) *AwgManager {
	mgr := &AwgManager{
		port:     port,
		stopChan: make(chan struct{}),
	}
	instanceMu.Lock()
	Instance = mgr
	instanceMu.Unlock()
	return mgr
}

func getGlobalInstance() *AwgManager {
	instanceMu.RLock()
	inst := Instance
	instanceMu.RUnlock()
	return inst
}

// SetResolver overrides hostname resolution for AmneziaWG endpoints and targets.
// Passing nil restores the built-in DoH resolver (never OS DNS).
func SetResolver(fn func(ctx context.Context, host string) (string, error)) {
	resolverMu.Lock()
	customResolver = fn
	resolverMu.Unlock()
}

// SetNotifyEndpointHook registers an optional callback invoked with the resolved endpoint IP
// before an embedded AmneziaWG device is brought up so TUN bypass routes can be installed first.
func SetNotifyEndpointHook(fn func(endpointIP string)) {
	endpointHookMu.Lock()
	notifyEndpointFn = fn
	endpointHookMu.Unlock()
}

func notifyEndpointBypass(endpointIP string) {
	if strings.TrimSpace(endpointIP) == "" {
		return
	}
	endpointHookMu.RLock()
	fn := notifyEndpointFn
	endpointHookMu.RUnlock()
	if fn != nil {
		fn(endpointIP)
	}
}

func isLoopbackEndpointHost(host string) bool {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	if clean == "" {
		return false
	}
	if strings.EqualFold(clean, "localhost") {
		return true
	}
	if ip := net.ParseIP(clean); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// physicalBoundBind wraps a wireguard/amneziawg conn.Bind so outbound UDP packets
// bind directly to the active physical NIC via IP_UNICAST_IF / IPV6_UNICAST_IF
// (skipping loopback test endpoints) and never self-loop into ewwo-tun.
type physicalBoundBind struct {
	inner        conn.Bind
	endpointHost string
	bindMu       sync.Mutex
	boundIfIndex atomic.Uint32
}

var (
	_ conn.Bind                  = (*physicalBoundBind)(nil)
	_ conn.BindSocketToInterface = (*physicalBoundBind)(nil)
)

func newPhysicalBoundBind(endpointHost string) conn.Bind {
	return wrapPhysicalBoundBind(conn.NewStdNetBind(), endpointHost)
}

func wrapPhysicalBoundBind(inner conn.Bind, endpointHost string) conn.Bind {
	if inner == nil {
		inner = conn.NewStdNetBind()
	}
	return &physicalBoundBind{
		inner:        inner,
		endpointHost: strings.Trim(strings.TrimSpace(endpointHost), "[]"),
	}
}

func safeCallBind4(binder conn.BindSocketToInterface, ifIndex uint32, blackhole bool) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("bind v4 socket panic: %v", r)
		}
	}()
	return binder.BindSocketToInterface4(ifIndex, blackhole)
}

func safeCallBind6(binder conn.BindSocketToInterface, ifIndex uint32, blackhole bool) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("bind v6 socket panic: %v", r)
		}
	}()
	return binder.BindSocketToInterface6(ifIndex, blackhole)
}

func safePeekSocketFd4(peeker conn.PeekLookAtSocketFd) (fd int, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("peek v4 socket fd panic: %v", r)
		}
	}()
	return peeker.PeekLookAtSocketFd4()
}

func safePeekSocketFd6(peeker conn.PeekLookAtSocketFd) (fd int, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("peek v6 socket fd panic: %v", r)
		}
	}()
	return peeker.PeekLookAtSocketFd6()
}

func (b *physicalBoundBind) bindSocketsToPhysical(ifIndex uint32) error {
	if isLoopbackEndpointHost(b.endpointHost) {
		return nil
	}
	b.bindMu.Lock()
	defer b.bindMu.Unlock()

	if ifIndex == 0 {
		ifIndex = tun.ResolvePhysicalInterfaceIndex()
	}
	hasProtect := tun.HasSocketProtectFunc()
	if ifIndex == 0 && !hasProtect {
		if tun.GetTunInterfaceIndex() != 0 {
			return fmt.Errorf("amneziawg: no physical interface available while TUN is active")
		}
		return nil
	}

	epIP := net.ParseIP(b.endpointHost)
	needV4 := epIP == nil || epIP.To4() != nil
	needV6 := epIP == nil || epIP.To4() == nil

	var boundAny bool
	var err4, err6 error

	if fdPeeker, ok := b.inner.(conn.PeekLookAtSocketFd); ok {
		if fd4, fErr := safePeekSocketFd4(fdPeeker); fErr == nil && fd4 >= 0 {
			if e := tun.BindPacketConnToPhysicalNIC(uintptr(fd4), "udp4"); e != nil {
				err4 = e
			} else {
				boundAny = true
			}
		} else if fErr != nil {
			err4 = fErr
		}
		if fd6, fErr := safePeekSocketFd6(fdPeeker); fErr == nil && fd6 >= 0 {
			if e := tun.BindPacketConnToPhysicalNIC(uintptr(fd6), "udp6"); e != nil {
				err6 = e
			} else {
				boundAny = true
			}
		} else if fErr != nil {
			err6 = fErr
		}
	}

	if ifIndex != 0 {
		if ifBinder, ok := b.inner.(conn.BindSocketToInterface); ok {
			if e := safeCallBind4(ifBinder, ifIndex, false); e != nil {
				if err4 == nil {
					err4 = e
				}
			} else {
				err4 = nil
				boundAny = true
			}
			if e := safeCallBind6(ifBinder, ifIndex, false); e != nil {
				if err6 == nil {
					err6 = e
				}
			} else {
				err6 = nil
				boundAny = true
			}
		}
	}

	if epIP != nil {
		if needV4 && err4 != nil {
			return fmt.Errorf("amneziawg: bind v4 socket to physical ifIndex=%d: %w", ifIndex, err4)
		}
		if needV6 && !needV4 && err6 != nil {
			return fmt.Errorf("amneziawg: bind v6 socket to physical ifIndex=%d: %w", ifIndex, err6)
		}
	} else if !boundAny && (err4 != nil || err6 != nil) {
		if err4 != nil {
			return fmt.Errorf("amneziawg: bind socket to physical ifIndex=%d: %w", ifIndex, err4)
		}
		return fmt.Errorf("amneziawg: bind socket to physical ifIndex=%d: %w", ifIndex, err6)
	}

	b.boundIfIndex.Store(ifIndex)
	return nil
}

func (b *physicalBoundBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	if err := b.bindSocketsToPhysical(0); err != nil {
		_ = b.inner.Close()
		return nil, 0, err
	}
	return fns, actualPort, nil
}

func (b *physicalBoundBind) Close() error {
	b.boundIfIndex.Store(0)
	return b.inner.Close()
}

func (b *physicalBoundBind) SetMark(mark uint32) error {
	return b.inner.SetMark(mark)
}

func (b *physicalBoundBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if ep != nil && !ep.DstIP().IsLoopback() && !isLoopbackEndpointHost(b.endpointHost) {
		if cur := tun.GetPhysicalInterfaceIndex(); cur != 0 && cur != b.boundIfIndex.Load() {
			_ = b.bindSocketsToPhysical(cur)
		}
	}
	return b.inner.Send(bufs, ep)
}

func (b *physicalBoundBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return b.inner.ParseEndpoint(s)
}

func (b *physicalBoundBind) BatchSize() int {
	return b.inner.BatchSize()
}

func (b *physicalBoundBind) BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error {
	if ifBinder, ok := b.inner.(conn.BindSocketToInterface); ok {
		err := safeCallBind4(ifBinder, interfaceIndex, blackhole)
		if err == nil {
			b.boundIfIndex.Store(interfaceIndex)
		}
		return err
	}
	return nil
}

func (b *physicalBoundBind) BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error {
	if ifBinder, ok := b.inner.(conn.BindSocketToInterface); ok {
		err := safeCallBind6(ifBinder, interfaceIndex, blackhole)
		if err == nil && b.boundIfIndex.Load() == 0 {
			b.boundIfIndex.Store(interfaceIndex)
		}
		return err
	}
	return nil
}

func getDefaultDoHClient() *dns.DoHClient {
	defaultDoHOnce.Do(func() {
		defaultDoHClient = dns.NewDoHClient(nil)
	})
	return defaultDoHClient
}

func resolveHostWithDoH(ctx context.Context, host string) (string, error) {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	if clean == "" {
		return "", fmt.Errorf("empty host")
	}
	if ip := net.ParseIP(clean); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String(), nil
		}
		return ip.String(), nil
	}

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), defaultAWGResolveTimeout)
		defer cancel()
	}

	resolverMu.RLock()
	fn := customResolver
	resolverMu.RUnlock()

	if fn != nil {
		resolved, err := fn(ctx, clean)
		if err != nil {
			return "", err
		}
		parsed := net.ParseIP(strings.Trim(strings.TrimSpace(resolved), "[]"))
		if parsed == nil {
			return "", fmt.Errorf("custom resolver returned invalid IP %q for %s", resolved, clean)
		}
		if ip4 := parsed.To4(); ip4 != nil {
			return ip4.String(), nil
		}
		return parsed.String(), nil
	}

	ips, err := getDefaultDoHClient().ResolveA(ctx, clean)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil && !ip4.IsUnspecified() {
			return ip4.String(), nil
		}
		if ip != nil && !ip.IsUnspecified() {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("doh returned no usable IP for %s", clean)
}

func base64ToHex(b64 string) (string, error) {
	b64 = strings.TrimSpace(b64)
	if b64 == "" {
		return "", fmt.Errorf("empty base64 key")
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if raw, err := enc.DecodeString(b64); err == nil {
			return hex.EncodeToString(raw), nil
		}
	}
	return "", fmt.Errorf("invalid base64 key")
}

func resolveAwgEndpoint(endpoint string) (string, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return "", fmt.Errorf("invalid amneziawg endpoint %q: %w", endpoint, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return "", fmt.Errorf("invalid amneziawg endpoint port %q", portStr)
	}
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	if clean == "" {
		return "", fmt.Errorf("empty amneziawg endpoint host")
	}
	if ip := net.ParseIP(clean); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return net.JoinHostPort(ip4.String(), strconv.Itoa(portNum)), nil
		}
		return net.JoinHostPort(ip.String(), strconv.Itoa(portNum)), nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultAWGResolveTimeout)
	defer cancel()
	ipStr, err := resolveHostWithDoH(ctx, clean)
	if err != nil {
		return "", fmt.Errorf("amneziawg endpoint resolve failed for %s without OS DNS fallback: %w", clean, err)
	}
	return net.JoinHostPort(ipStr, strconv.Itoa(portNum)), nil
}

func resolveAwgTargetHost(ctx context.Context, targetHost string) (string, string, error) {
	cleanTarget := strings.Trim(strings.TrimSpace(targetHost), "[]")
	if cleanTarget == "" {
		return "", "", fmt.Errorf("amneziawg empty target host")
	}
	if ip := net.ParseIP(cleanTarget); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return cleanTarget, ip4.String(), nil
		}
		return cleanTarget, ip.String(), nil
	}
	ipStr, err := resolveHostWithDoH(ctx, cleanTarget)
	if err != nil {
		return cleanTarget, "", err
	}
	return cleanTarget, ipStr, nil
}

func validateAwgParams(jc, jmin, jmax, h1, h2, h3, h4, s1, s2, s3, s4 int, i1, i2, i3, i4, i5 string) ([5]string, error) {
	var trimmedI [5]string
	if jc < 0 || jmin < 0 || jmax < 0 || (jmax > 0 && jmin > jmax) {
		return trimmedI, fmt.Errorf("invalid amneziawg junk parameters jc=%d jmin=%d jmax=%d", jc, jmin, jmax)
	}
	for _, hv := range []int{h1, h2, h3, h4} {
		if hv < 0 || int64(hv) > math.MaxUint32 {
			return trimmedI, fmt.Errorf("invalid amneziawg magic header value %d", hv)
		}
	}
	for idx, sv := range []int{s1, s2, s3, s4} {
		if sv < 0 || sv > maxAwgJunkSize {
			return trimmedI, fmt.Errorf("invalid amneziawg s%d value %d: must be in [0..%d]", idx+1, sv, maxAwgJunkSize)
		}
	}
	rawI := [5]string{i1, i2, i3, i4, i5}
	for idx, raw := range rawI {
		if strings.ContainsAny(raw, "\r\n") || strings.IndexByte(raw, 0) >= 0 {
			return trimmedI, fmt.Errorf("invalid amneziawg i%d CPS spec: control/newline characters not allowed", idx+1)
		}
		trimmed := strings.TrimSpace(raw)
		if len(trimmed) > maxAwgCPSSpecLen {
			return trimmedI, fmt.Errorf("invalid amneziawg i%d CPS spec length %d exceeds max %d", idx+1, len(trimmed), maxAwgCPSSpecLen)
		}
		trimmedI[idx] = trimmed
	}
	return trimmedI, nil
}

func buildAwgUAPIConfig(
	privHex, pubHex, resolvedEndpoint string,
	jc, jmin, jmax, h1, h2, h3, h4, s1, s2, s3, s4 int,
	i1, i2, i3, i4, i5 string,
) (string, error) {
	trimmedI, err := validateAwgParams(jc, jmin, jmax, h1, h2, h3, h4, s1, s2, s3, s4, i1, i2, i3, i4, i5)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)

	hasAWG := jc != 0 || jmin != 0 || jmax != 0 ||
		h1 != 0 || h2 != 0 || h3 != 0 || h4 != 0 ||
		s1 != 0 || s2 != 0 || s3 != 0 || s4 != 0 ||
		trimmedI[0] != "" || trimmedI[1] != "" || trimmedI[2] != "" || trimmedI[3] != "" || trimmedI[4] != ""
	if hasAWG {
		fmt.Fprintf(&b, "jc=%d\njmin=%d\njmax=%d\ns1=%d\ns2=%d\n", jc, jmin, jmax, s1, s2)
		if s3 != 0 {
			fmt.Fprintf(&b, "s3=%d\n", s3)
		}
		if s4 != 0 {
			fmt.Fprintf(&b, "s4=%d\n", s4)
		}
		fmt.Fprintf(&b, "h1=%d\nh2=%d\nh3=%d\nh4=%d\n", h1, h2, h3, h4)
		for idx, spec := range trimmedI {
			if spec != "" {
				fmt.Fprintf(&b, "i%d=%s\n", idx+1, spec)
			}
		}
	}

	fmt.Fprintf(&b, "public_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
		pubHex, resolvedEndpoint)
	return b.String(), nil
}

// StartEmbedded launches an in-process AmneziaWG / WireGuard tunnel using the userspace netstack.
// StartEmbedded brings up an in-process AmneziaWG tunnel bound to the physical NIC.
func (m *AwgManager) StartEmbedded(
	privateKeyB64, peerPubKeyB64, endpoint string,
	jc, jmin, jmax, h1, h2, h3, h4, s1, s2, s3, s4 int,
	i1, i2, i3, i4, i5 string,
) error {
	return m.startEmbeddedWithOptions(
		privateKeyB64, peerPubKeyB64, endpoint,
		jc, jmin, jmax, h1, h2, h3, h4, s1, s2, s3, s4,
		i1, i2, i3, i4, i5, "172.16.0.2", nil,
	)
}

func (m *AwgManager) startEmbeddedWithOptions(
	privateKeyB64, peerPubKeyB64, endpoint string,
	jc, jmin, jmax, h1, h2, h3, h4, s1, s2, s3, s4 int,
	i1, i2, i3, i4, i5, localAddrStr string, customBind conn.Bind,
) error {
	if m == nil {
		return fmt.Errorf("amneziawg manager is nil")
	}
	if _, err := validateAwgParams(jc, jmin, jmax, h1, h2, h3, h4, s1, s2, s3, s4, i1, i2, i3, i4, i5); err != nil {
		return err
	}

	m.startMu.Lock()
	defer m.startMu.Unlock()

	if m.hasActiveTunnel() {
		return nil
	}

	privHex, err := base64ToHex(privateKeyB64)
	if err != nil {
		return fmt.Errorf("invalid private key base64: %w", err)
	}
	pubHex, err := base64ToHex(peerPubKeyB64)
	if err != nil {
		return fmt.Errorf("invalid peer public key base64: %w", err)
	}
	resolvedEndpoint, err := resolveAwgEndpoint(endpoint)
	if err != nil {
		return err
	}
	epHost, _, splitErr := net.SplitHostPort(resolvedEndpoint)
	if splitErr != nil {
		return splitErr
	}
	epHost = strings.Trim(epHost, "[]")

	uapiConf, err := buildAwgUAPIConfig(privHex, pubHex, resolvedEndpoint, jc, jmin, jmax, h1, h2, h3, h4, s1, s2, s3, s4, i1, i2, i3, i4, i5)
	if err != nil {
		return err
	}

	// Notify TUN bypass routes ONLY when using physical-NIC direct bind (custom chained bind rides inside hop-1).
	if customBind == nil {
		notifyEndpointBypass(epHost)
	}

	if strings.TrimSpace(localAddrStr) == "" {
		localAddrStr = "172.16.0.2"
	}
	localIP, parseErr := netip.ParseAddr(strings.TrimSpace(localAddrStr))
	if parseErr != nil || !localIP.IsValid() {
		localIP = netip.MustParseAddr("172.16.0.2")
	}
	dnsIP, _ := netip.ParseAddr("1.1.1.1")
	tunDev, tnet, err := CreateNetTUN([]netip.Addr{localIP}, []netip.Addr{dnsIP}, defaultAWGMtu)
	if err != nil {
		return fmt.Errorf("failed to create netstack NetTUN: %w", err)
	}

	bind := customBind
	if bind == nil {
		bind = newPhysicalBoundBind(epHost)
	}
	logger := device.NewLogger(device.LogLevelSilent, "[AWG] ")
	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(uapiConf); err != nil {
		dev.Close()
		return fmt.Errorf("failed to set AWG IPC configuration: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("failed to bring AWG device up: %w", err)
	}

	m.mu.Lock()
	if m.isRunning {
		m.mu.Unlock()
		dev.Close()
		return nil
	}
	stopCh := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	m.dev = dev
	m.tnet = tnet
	m.isRunning = true
	m.endpointIP = epHost
	m.stopChan = stopCh
	m.cancelCtx = ctx
	m.cancelFn = cancel
	m.failStreak.Store(0)
	m.cooldownUntil.Store(0)
	port := m.port
	m.mu.Unlock()

	if port > 0 {
		m.wg.Add(1)
		go m.startSocks5Server(port, stopCh, ctx)
	}
	log.Printf("[AmneziaWG] Нативный in-process AmneziaWG туннель активен (порт %d, endpoint %s, zero-driver)", port, epHost)
	return nil
}

// ActiveEndpointIPs returns the resolved endpoint IP currently used by this manager for TUN anti-loop bypass routes.
func (m *AwgManager) ActiveEndpointIPs() []string {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	running := m.isRunning
	epIP := m.endpointIP
	m.mu.RUnlock()
	if !running || epIP == "" {
		return nil
	}
	return []string{epIP}
}

// CollectActiveEndpointIPs returns deduplicated sorted endpoint IPs for all active AmneziaWG managers
// (global Instance plus all cached node managers) so Wintun can install host bypass routes.
func CollectActiveEndpointIPs() []string {
	seen := make(map[string]struct{})
	addFrom := func(mgr *AwgManager) {
		if mgr == nil {
			return
		}
		for _, ip := range mgr.ActiveEndpointIPs() {
			if ip != "" {
				seen[ip] = struct{}{}
			}
		}
	}

	addFrom(getGlobalInstance())

	nodeManagersMu.Lock()
	snapshot := make([]*AwgManager, 0, len(nodeManagers))
	for _, mgr := range nodeManagers {
		snapshot = append(snapshot, mgr)
	}
	nodeManagersMu.Unlock()

	for _, mgr := range snapshot {
		addFrom(mgr)
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func (m *AwgManager) activeNet() (*Net, error) {
	if m == nil {
		return nil, fmt.Errorf("amneziawg manager is nil")
	}
	if until := m.cooldownUntil.Load(); until > 0 && time.Now().Unix() < until {
		return nil, fmt.Errorf("amneziawg in cooldown after TSPU drops")
	}

	m.mu.RLock()
	tnet := m.tnet
	running := m.isRunning
	m.mu.RUnlock()

	if !running || tnet == nil {
		return nil, fmt.Errorf("amneziawg engine not running")
	}
	return tnet, nil
}

func (m *AwgManager) recordDialSuccess() {
	m.failStreak.Store(0)
}

func (m *AwgManager) recordDialFailure() {
	if m.failStreak.Add(1) >= 4 {
		m.cooldownUntil.Store(time.Now().Add(30 * time.Second).Unix())
		m.failStreak.Store(0)
	}
}

// Dial connects to targetHost:targetPort over TCP through the userspace AmneziaWG netstack.
func (m *AwgManager) Dial(targetHost string, targetPort int) (net.Conn, error) {
	return m.dialTCPWithTimeout(targetHost, targetPort, defaultAWGDialTimeout)
}

func (m *AwgManager) dialTCPWithTimeout(targetHost string, targetPort int, timeout time.Duration) (net.Conn, error) {
	if m == nil {
		return nil, fmt.Errorf("amneziawg manager is nil")
	}
	if targetPort <= 0 || targetPort > 65535 {
		return nil, fmt.Errorf("amneziawg invalid target port: %d", targetPort)
	}
	tnet, err := m.activeNet()
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultAWGDialTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	_, dialHost, resErr := resolveAwgTargetHost(ctx, targetHost)
	if resErr != nil {
		m.recordDialFailure()
		return nil, resErr
	}

	addrIP := net.JoinHostPort(dialHost, strconv.Itoa(targetPort))
	c, dialErr := tnet.DialContext(ctx, "tcp", addrIP)
	if dialErr == nil && c != nil {
		m.recordDialSuccess()
		return c, nil
	}
	m.recordDialFailure()
	return nil, dialErr
}

// Stop shuts down the embedded AmneziaWG device, netstack, SOCKS5 listener, and active relay goroutines.
func (m *AwgManager) Stop() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if !m.isRunning {
		cancelFn := m.cancelFn
		stopCh := m.stopChan
		m.cancelFn = nil
		m.stopChan = nil
		m.mu.Unlock()
		if cancelFn != nil {
			cancelFn()
		}
		if stopCh != nil {
			select {
			case <-stopCh:
			default:
				close(stopCh)
			}
		}
		m.wg.Wait()
		return
	}

	m.isRunning = false
	stopCh := m.stopChan
	cancelFn := m.cancelFn
	ln := m.listener
	dev := m.dev
	tnet := m.tnet
	m.stopChan = nil
	m.cancelFn = nil
	m.cancelCtx = nil
	m.listener = nil
	m.dev = nil
	m.tnet = nil
	m.endpointIP = ""
	m.mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	if stopCh != nil {
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
	}
	if ln != nil {
		_ = ln.Close()
	}
	if dev != nil {
		dev.Close()
	} else if tnet != nil {
		_ = tnet.Close()
	}

	m.wg.Wait()

	if m == getGlobalInstance() {
		StopNodeManagers()
	}
	log.Println("[AmneziaWG] Нативный движок AmneziaWG остановлен.")
}

func (m *AwgManager) startSocks5Server(port int, stopCh <-chan struct{}, ctx context.Context) {
	defer m.wg.Done()

	laddr := fmt.Sprintf("127.0.0.1:%d", port)
	l, err := net.Listen("tcp", laddr)
	if err != nil {
		log.Printf("[AmneziaWG] Ошибка прослушивания SOCKS5 на %s: %v", laddr, err)
		return
	}

	m.mu.Lock()
	if !m.isRunning || m.stopChan != stopCh {
		m.mu.Unlock()
		_ = l.Close()
		return
	}
	m.listener = l
	m.mu.Unlock()

	for {
		conn, err := l.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			default:
				return
			}
		}
		m.wg.Add(1)
		go func(c net.Conn) {
			defer m.wg.Done()
			m.handleSocks5(c)
		}(conn)
	}
}

func (m *AwgManager) handleSocks5(client net.Conn) {
	defer client.Close()

	m.mu.RLock()
	ctx := m.cancelCtx
	m.mu.RUnlock()
	if ctx == nil {
		ctx = context.Background()
	}

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(client)
	ver, err := reader.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nmethods, err := reader.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, int(nmethods))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	// Reply: No auth (0x05, 0x00)
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(reader, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] != 0x01 { // Only TCP CONNECT
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var targetHost string
	switch hdr[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(reader, ip); err != nil {
			return
		}
		targetHost = net.IP(ip).String()
	case 0x03: // Domain
		dlen, err := reader.ReadByte()
		if err != nil {
			return
		}
		domain := make([]byte, int(dlen))
		if _, err := io.ReadFull(reader, domain); err != nil {
			return
		}
		targetHost = string(domain)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(reader, ip); err != nil {
			return
		}
		targetHost = net.IP(ip).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(reader, portBuf); err != nil {
		return
	}
	targetPort := int(portBuf[0])<<8 | int(portBuf[1])
	if targetPort <= 0 || targetPort > 65535 {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	upstream, err := m.Dial(targetHost, targetPort)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = client.Close()
			_ = upstream.Close()
		})
	}
	defer closeBoth()

	stopWatch := context.AfterFunc(ctx, closeBoth)
	defer stopWatch()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer closeBoth()
		buf := make([]byte, 32768)
		_, _ = io.CopyBuffer(upstream, client, buf)
	}()
	go func() {
		defer wg.Done()
		defer closeBoth()
		buf := make([]byte, 32768)
		_, _ = io.CopyBuffer(client, upstream, buf)
	}()
	wg.Wait()
}
