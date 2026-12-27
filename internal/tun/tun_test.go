//go:build windows

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"ewwonet/internal/desync"
	"ewwonet/internal/dns"
)

func TestEwwoTunAdapterGUIDAndSubnet(t *testing.T) {
	want := windows.GUID{
		Data1: 0x4577776F,
		Data2: 0x4E65,
		Data3: 0x7401,
		Data4: [8]byte{0x55, 0x70, 0x44, 0x61, 0x74, 0x65, 0x09, 0x09},
	}
	if ewwoTunAdapterGUID != want {
		t.Fatalf("ewwoTunAdapterGUID = %+v, want %+v", ewwoTunAdapterGUID, want)
	}
	if got, wantStr := ewwoTunAdapterGUID.String(), "{4577776F-4E65-7401-5570-446174650909}"; !strings.EqualFold(got, wantStr) {
		t.Fatalf("ewwoTunAdapterGUID.String() = %q, want %q", got, wantStr)
	}

	tunIP := net.ParseIP(TunIPv4Addr).To4()
	gwIP := net.ParseIP(TunIPv4Gateway).To4()
	if tunIP == nil || gwIP == nil {
		t.Fatalf("invalid TUN IPv4 config addr=%q gw=%q", TunIPv4Addr, TunIPv4Gateway)
	}
	if gwIP.String() != "198.18.0.1" || tunIP.String() != "198.18.0.2" {
		t.Fatalf("unexpected TUN IP config addr=%s gw=%s", tunIP, gwIP)
	}
	mask := net.CIDRMask(TunIPv4Prefix, 32)
	if !(&net.IPNet{IP: tunIP.Mask(mask), Mask: mask}).Contains(gwIP) {
		t.Fatalf("gateway %s must be on-link inside %s/%d", gwIP, tunIP, TunIPv4Prefix)
	}
}

func TestAdapterProtectionFilters(t *testing.T) {
	shouldMatch := []string{
		"ewwo-tun",
		"ewwo-tun 2",
		"EwwoNet Tunnel",
		"EwwoNet Wintun Adapter",
	}
	for _, name := range shouldMatch {
		if !IsEwwoAdapterOnly(name) {
			t.Fatalf("expected IsEwwoAdapterOnly(%q) = true", name)
		}
	}

	mustProtect := []string{
		"Wintun Userspace Tunnel",
		"NekoBox Wintun",
		"neko-tun",
		"sing-tun",
		"singbox",
		"WireGuard Tunnel",
		"Tailscale",
		"AmneziaWG",
		"ewwo-nekobox-test",
		"ewwo-singbox",
		"ewwo-wireguard",
		"ewwo-tailscale",
		"ewwo-amnezia",
		"ewwo-clash",
		"ewwo-proton",
		"Clash Meta Tunnel",
		"ProtonVPN",
	}
	for _, name := range mustProtect {
		if IsEwwoAdapterOnly(name) {
			t.Fatalf("expected IsEwwoAdapterOnly(%q) = false (must not touch non-ewwo or protected VPN adapters)", name)
		}
	}
	for _, kw := range []string{"neko", "sing", "wireguard", "tailscale", "amnezia", "clash", "proton"} {
		if !IsProtectedVPNAdapter("test-" + kw + "-adapter") {
			t.Fatalf("expected IsProtectedVPNAdapter to detect keyword %q", kw)
		}
		if IsEwwoAdapterOnly("ewwo-" + kw) {
			t.Fatalf("expected IsEwwoAdapterOnly to reject protected keyword %q", kw)
		}
	}
}

func TestNetworkListProfileAndPnPCleanupFilters(t *testing.T) {
	profileMatch := [][2]string{
		{"ewwo-tun", ""},
		{"ewwo-tun 2", ""},
		{"EWWO-TUN #3", "Wintun Tunnel"},
		{"", "EwwoNet"},
		{"Network 4", "EwwoNet Tunnel"},
		{"ewwonet 2", "Wintun Tunnel"},
	}
	for _, tc := range profileMatch {
		if !isEwwoNetworkListProfile(tc[0], tc[1]) {
			t.Fatalf("expected isEwwoNetworkListProfile(%q, %q) = true", tc[0], tc[1])
		}
	}

	profileSkip := [][2]string{
		{"", ""},
		{"Ethernet", "Realtek PCIe GbE Family Controller"},
		{"Network 2", "Wintun Tunnel"},
		{"ewwo-tun neko", ""},
		{"ewwo-tun", "sing-box tunnel"},
		{"EwwoNet", "WireGuard Tunnel"},
		{"ewwo-tun", "Tailscale"},
		{"ewwo-tun", "AmneziaWG"},
		{"ewwo-tun", "Clash Meta"},
		{"ewwo-tun", "ProtonVPN"},
		{"NekoBox", "ewwo-tun"},
	}
	for _, tc := range profileSkip {
		if isEwwoNetworkListProfile(tc[0], tc[1]) {
			t.Fatalf("expected isEwwoNetworkListProfile(%q, %q) = false", tc[0], tc[1])
		}
	}

	if !shouldCleanupPnPAdapter("Wintun Tunnel", "Wintun Tunnel", "ewwo-tun 2") {
		t.Fatal("expected shouldCleanupPnPAdapter to match Wintun Tunnel with ewwo-tun 2 alias")
	}
	if !shouldCleanupPnPAdapter("", "EwwoNet Tunnel", "") {
		t.Fatal("expected shouldCleanupPnPAdapter to match EwwoNet Tunnel description")
	}
	if shouldCleanupPnPAdapter("Wintun Tunnel", "Wintun Tunnel", "") {
		t.Fatal("must NOT match generic Wintun Tunnel without ewwo alias/desc")
	}
	for _, kw := range []string{"neko", "sing", "wireguard", "tailscale", "amnezia", "clash", "proton"} {
		if shouldCleanupPnPAdapter("Wintun Tunnel", "EwwoNet", kw+"-tun") {
			t.Fatalf("must NOT cleanup PnP adapter with protected keyword %q in alias", kw)
		}
		if shouldCleanupPnPAdapter(kw, "EwwoNet", "ewwo-tun") {
			t.Fatalf("must NOT cleanup PnP adapter with protected keyword %q in friendlyName", kw)
		}
	}
}

func TestRegistryCleanupAndNameServerHelpers(t *testing.T) {
	sanitized := strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(t.Name())
	base := fmt.Sprintf(`Software\EwwoNet_Test_%d_%s`, os.Getpid(), sanitized)
	t.Cleanup(func() {
		_ = deleteRegTree(registry.CURRENT_USER, base)
	})

	profilesPath := base + `\NetworkList\Profiles`
	unmanagedPath := base + `\NetworkList\Signatures\Unmanaged`

	writeVals := func(path string, vals map[string]string) {
		t.Helper()
		k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			t.Fatalf("CreateKey(%s): %v", path, err)
		}
		defer k.Close()
		for name, val := range vals {
			if err := k.SetStringValue(name, val); err != nil {
				t.Fatalf("SetStringValue(%s, %s): %v", path, name, err)
			}
		}
	}

	writeVals(profilesPath+`\{11111111-1111-1111-1111-111111111111}`, map[string]string{
		"ProfileName": "ewwo-tun 2",
		"Description": "ewwo-tun 2",
	})
	writeVals(profilesPath+`\{22222222-2222-2222-2222-222222222222}`, map[string]string{
		"ProfileName": "Home Wi-Fi",
		"Description": "Intel Wi-Fi",
	})
	writeVals(profilesPath+`\{33333333-3333-3333-3333-333333333333}`, map[string]string{
		"ProfileName": "ewwo-neko",
		"Description": "NekoBox",
	})
	writeVals(profilesPath+`\{44444444-4444-4444-4444-444444444444}`, map[string]string{
		"ProfileName": "Network 7",
		"Description": "EwwoNet Tunnel",
	})

	writeVals(unmanagedPath+`\sig-ewwo`, map[string]string{
		"FirstNetwork": "ewwo-tun 2",
		"Description":  "Wintun Tunnel",
		"ProfileGuid":  "{11111111-1111-1111-1111-111111111111}",
	})
	writeVals(unmanagedPath+`\sig-wifi`, map[string]string{
		"FirstNetwork": "Home Wi-Fi",
		"Description":  "Home Wi-Fi",
		"ProfileGuid":  "{22222222-2222-2222-2222-222222222222}",
	})
	writeVals(unmanagedPath+`\sig-linked`, map[string]string{
		"FirstNetwork": "Network 7",
		"Description":  "Wintun Tunnel",
		"ProfileGuid":  "{44444444-4444-4444-4444-444444444444}",
	})
	writeVals(unmanagedPath+`\sig-protected`, map[string]string{
		"FirstNetwork": "sing-box",
		"Description":  "EwwoNet",
		"ProfileGuid":  "{55555555-5555-5555-5555-555555555555}",
	})

	removed := cleanupNetworkListProfilesInRoot(registry.CURRENT_USER, profilesPath, unmanagedPath)
	if removed != 4 {
		t.Fatalf("cleanupNetworkListProfilesInRoot removed = %d, want 4", removed)
	}

	assertKeyExists := func(path string, want bool) {
		t.Helper()
		k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
		if err == nil {
			_ = k.Close()
		}
		if want && err != nil {
			t.Fatalf("expected key %s to remain, open err: %v", path, err)
		}
		if !want && err == nil {
			t.Fatalf("expected key %s to be deleted", path)
		}
	}

	assertKeyExists(profilesPath+`\{11111111-1111-1111-1111-111111111111}`, false)
	assertKeyExists(profilesPath+`\{44444444-4444-4444-4444-444444444444}`, false)
	assertKeyExists(profilesPath+`\{22222222-2222-2222-2222-222222222222}`, true)
	assertKeyExists(profilesPath+`\{33333333-3333-3333-3333-333333333333}`, true)

	assertKeyExists(unmanagedPath+`\sig-ewwo`, false)
	assertKeyExists(unmanagedPath+`\sig-linked`, false)
	assertKeyExists(unmanagedPath+`\sig-wifi`, true)
	assertKeyExists(unmanagedPath+`\sig-protected`, true)

	ifacesPath := base + `\Tcpip\Interfaces`
	if err := setInterfaceNameServerInRoot(registry.CURRENT_USER, ifacesPath, ewwoTunAdapterGUID.String(), TunIPv4Gateway); err != nil {
		t.Fatalf("setInterfaceNameServerInRoot failed: %v", err)
	}
	ik, err := registry.OpenKey(registry.CURRENT_USER, ifacesPath+`\`+ewwoTunAdapterGUID.String(), registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open interface key: %v", err)
	}
	defer ik.Close()
	gotNS, _, err := ik.GetStringValue("NameServer")
	if err != nil || gotNS != TunIPv4Gateway {
		t.Fatalf("NameServer = (%q, %v), want %q", gotNS, err, TunIPv4Gateway)
	}
}

func TestExtractSNI(t *testing.T) {
	hello := desync.GenerateFakeClientHello("gemini.google.com")
	if got := ExtractSNI(hello); got != "gemini.google.com" {
		t.Fatalf("ExtractSNI() = %q, want %q", got, "gemini.google.com")
	}
	if got := ExtractSNI([]byte("GET / HTTP/1.1\r\nHost: ya.ru\r\n\r\n")); got != "" {
		t.Fatalf("ExtractSNI(HTTP) = %q, want empty", got)
	}
}

func TestNetstackIPv6DropAndManagerLifecycle(t *testing.T) {
	doh := dns.NewDoHClient(nil)
	ns, err := NewNetstack(NetstackConfig{
		MTU:       1500,
		TunnelIP:  net.ParseIP(TunIPv4Addr),
		DNSClient: doh,
		WritePacket: func(pkt []byte) error {
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack() failed: %v", err)
	}
	defer ns.Close()

	if !doh.FilterAAAA() {
		t.Fatal("expected Netstack to enable DNS FilterAAAA to prevent IPv6 leaks")
	}

	// Minimal 40-byte IPv6 header (version=6 in upper nibble).
	ipv6Pkt := make([]byte, 40)
	ipv6Pkt[0] = 0x60
	ns.InjectInboundPacket(ipv6Pkt)

	stats := ns.Stats()
	if stats.DroppedIPv6 != 1 {
		t.Fatalf("DroppedIPv6 = %d, want 1", stats.DroppedIPv6)
	}

	m := NewManager("127.0.0.1:9090", doh)
	if m.IsRunning() {
		t.Fatal("new manager should not be running")
	}
	if m.SynchronizeTunState(context.Background(), false) {
		t.Fatal("SynchronizeTunState(false) should return false")
	}

	deduped := dedupIPv4([]net.IP{
		net.ParseIP("127.0.0.1"),
		net.ParseIP("0.0.0.0"),
		net.ParseIP("1.1.1.1"),
		net.ParseIP("1.1.1.1"),
		net.ParseIP("8.8.8.8"),
	})
	if len(deduped) != 2 {
		t.Fatalf("dedupIPv4 len = %d, want 2", len(deduped))
	}
}

func buildTestIPv4UDPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)
	pkt := make([]byte, totalLen)

	ipHdr := header.IPv4(pkt[:header.IPv4MinimumSize])
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		ID:          1,
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4Slice(srcIP.To4()),
		DstAddr:     tcpip.AddrFrom4Slice(dstIP.To4()),
	})
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())

	udpHdr := header.UDP(pkt[header.IPv4MinimumSize:])
	udpHdr.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(pkt[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)

	xsum := header.PseudoHeaderChecksum(
		header.UDPProtocolNumber,
		ipHdr.SourceAddress(),
		ipHdr.DestinationAddress(),
		uint16(header.UDPMinimumSize+len(payload)),
	)
	xsum = checksum.Checksum(pkt[header.IPv4MinimumSize+header.UDPMinimumSize:], xsum)
	udpHdr.SetChecksum(^udpHdr.CalculateChecksum(xsum))
	return pkt
}

type redirectPacketConn struct {
	net.PacketConn
	echoAddr net.Addr
}

func (c *redirectPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.PacketConn.WriteTo(p, c.echoAddr)
}

func TestNetstackUDPBidirectionalNAT(t *testing.T) {
	echoSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket echo server: %v", err)
	}
	defer echoSrv.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := echoSrv.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = echoSrv.WriteTo(buf[:n], addr)
		}
	}()

	outCh := make(chan []byte, 32)
	var dialCount atomic.Int64

	ns, err := NewNetstack(NetstackConfig{
		MTU:      1500,
		TunnelIP: net.ParseIP(TunIPv4Addr),
		DialUDP: func(ctx context.Context, dstAddr, domainHint string) (net.PacketConn, error) {
			dialCount.Add(1)
			if dstAddr != "8.8.8.8:443" {
				return nil, errors.New("unexpected dstAddr: " + dstAddr)
			}
			pc, lerr := net.ListenPacket("udp4", "127.0.0.1:0")
			if lerr != nil {
				return nil, lerr
			}
			return &redirectPacketConn{PacketConn: pc, echoAddr: echoSrv.LocalAddr()}, nil
		},
		WritePacket: func(pkt []byte) error {
			cp := append([]byte(nil), pkt...)
			select {
			case outCh <- cp:
			default:
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}

	srcIP := net.ParseIP(TunIPv4Addr).To4()
	dstIP := net.IPv4(8, 8, 8, 8).To4()
	payload1 := []byte("hello-udp-tun")
	payload2 := []byte("second-udp-datagram")

	ns.InjectInboundPacket(buildTestIPv4UDPPacket(srcIP, dstIP, 45123, 443, payload1))

	readEcho := func(want []byte) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case pkt := <-outCh:
				if len(pkt) < header.IPv4MinimumSize {
					continue
				}
				ipHdr := header.IPv4(pkt)
				if ipHdr.Protocol() != uint8(header.UDPProtocolNumber) {
					continue
				}
				ihl := int(ipHdr.HeaderLength())
				if len(pkt) < ihl+header.UDPMinimumSize {
					continue
				}
				udpHdr := header.UDP(pkt[ihl:])
				if udpHdr.SourcePort() != 443 || udpHdr.DestinationPort() != 45123 {
					continue
				}
				got := pkt[ihl+header.UDPMinimumSize:]
				if !bytes.Equal(got, want) {
					t.Fatalf("echoed UDP payload = %q, want %q", got, want)
				}
				return
			case <-deadline:
				t.Fatalf("timed out waiting for echoed UDP packet %q", want)
			}
		}
	}

	readEcho(payload1)

	ns.InjectInboundPacket(buildTestIPv4UDPPacket(srcIP, dstIP, 45123, 443, payload2))
	readEcho(payload2)

	if dialCount.Load() != 1 {
		t.Fatalf("DialUDP called %d times, want 1 (same 4-tuple flow)", dialCount.Load())
	}

	st := ns.Stats()
	if st.TotalUDP != 1 {
		t.Fatalf("TotalUDP = %d, want 1", st.TotalUDP)
	}
	if st.ActiveUDP != 1 {
		t.Fatalf("ActiveUDP = %d, want 1", st.ActiveUDP)
	}
	wantBytes := int64(len(payload1) + len(payload2))
	if st.BytesUp != wantBytes {
		t.Fatalf("BytesUp = %d, want %d", st.BytesUp, wantBytes)
	}
	if st.BytesDown != wantBytes {
		t.Fatalf("BytesDown = %d, want %d", st.BytesDown, wantBytes)
	}

	closeDone := make(chan struct{})
	go func() {
		_ = ns.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("ns.Close() blocked instead of cancelling active UDP NAT flows cleanly")
	}

	if active := ns.Stats().ActiveUDP; active != 0 {
		t.Fatalf("ActiveUDP after Close = %d, want 0", active)
	}
}

func TestNetstackUDPShouldBypassAndDialError(t *testing.T) {
	outCh := make(chan []byte, 16)
	var dialCalled atomic.Int64

	ns, err := NewNetstack(NetstackConfig{
		MTU:      1500,
		TunnelIP: net.ParseIP(TunIPv4Addr),
		ShouldBypassUDP: func(dstAddr, domainHint string) bool {
			return dstAddr == "142.250.74.14:443"
		},
		DialUDP: func(ctx context.Context, dstAddr, domainHint string) (net.PacketConn, error) {
			dialCalled.Add(1)
			return nil, errors.New("dial blocked")
		},
		WritePacket: func(pkt []byte) error {
			cp := append([]byte(nil), pkt...)
			select {
			case outCh <- cp:
			default:
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	defer ns.Close()

	srcIP := net.ParseIP(TunIPv4Addr).To4()
	ytIP := net.IPv4(142, 250, 74, 14).To4()
	ns.InjectInboundPacket(buildTestIPv4UDPPacket(srcIP, ytIP, 50001, 443, []byte("quic-initial")))

	// Expect ICMP Destination Unreachable (Type 3, Code 3) and zero DialUDP calls.
	deadline := time.After(2 * time.Second)
	gotICMP := false
	for !gotICMP {
		select {
		case pkt := <-outCh:
			if len(pkt) < header.IPv4MinimumSize+header.ICMPv4MinimumSize {
				continue
			}
			ipHdr := header.IPv4(pkt)
			if ipHdr.Protocol() != uint8(header.ICMPv4ProtocolNumber) {
				continue
			}
			icmpHdr := header.ICMPv4(pkt[int(ipHdr.HeaderLength()):])
			if icmpHdr.Type() == header.ICMPv4DstUnreachable && icmpHdr.Code() == header.ICMPv4PortUnreachable {
				gotICMP = true
			}
		case <-deadline:
			t.Fatal("expected ICMP Port Unreachable when ShouldBypassUDP returns true")
		}
	}

	if dialCalled.Load() != 0 {
		t.Fatalf("DialUDP was called %d times for bypassed UDP flow, want 0", dialCalled.Load())
	}
	if st := ns.Stats(); st.TotalUDP != 0 || st.ActiveUDP != 0 {
		t.Fatalf("unexpected UDP stats for bypassed flow: %+v", st)
	}

	// Verify DialUDP error cleans up activeUDP promptly.
	ns.InjectInboundPacket(buildTestIPv4UDPPacket(srcIP, net.IPv4(1, 1, 1, 1).To4(), 50002, 443, []byte("test")))
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		st := ns.Stats()
		if st.TotalUDP == 1 && st.ActiveUDP == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := ns.Stats()
	if st.TotalUDP != 1 || st.ActiveUDP != 0 {
		t.Fatalf("after DialUDP error: TotalUDP=%d ActiveUDP=%d, want 1 and 0", st.TotalUDP, st.ActiveUDP)
	}
}

func TestListenPacketPhysicalAndManagerUDPConfig(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	for _, netw := range []string{"udp", "udp4", "udp6"} {
		pc, err := ListenPacketPhysical(ctx, netw)
		if err != nil {
			if netw == "udp6" && strings.Contains(err.Error(), "IPV6_UNICAST_IF") {
				t.Logf("skipping udp6 check on host without IPv6 enabled on physical NIC: %v", err)
				continue
			}
			t.Fatalf("ListenPacketPhysical(%q) failed: %v", netw, err)
		}
		if pc.LocalAddr() == nil {
			_ = pc.Close()
			t.Fatalf("ListenPacketPhysical(%q) returned nil LocalAddr", netw)
		}
		_ = pc.Close()
	}

	m := NewManager("127.0.0.1:9090", nil)
	m.SetDialUDPTarget(func(ctx context.Context, dstAddr, domainHint string) (net.PacketConn, error) {
		return nil, errors.New("unused")
	})
	m.SetShouldBypassUDP(func(dstAddr, domainHint string) bool {
		return true
	})

	active, total := m.UDPStats()
	if active != 0 || total != 0 {
		t.Fatalf("stopped Manager UDPStats = (%d, %d), want (0, 0)", active, total)
	}
}

func TestClientAppContextManagerLockFreeStatsAndBypassPlan(t *testing.T) {
	if got := ClientAppFromContext(nil); got != "" {
		t.Fatalf("ClientAppFromContext(nil) = %q, want empty", got)
	}
	baseCtx := context.Background()
	if got := ClientAppFromContext(WithClientApp(baseCtx, "")); got != "" {
		t.Fatalf("ClientAppFromContext(empty) = %q, want empty", got)
	}
	appCtx := WithClientApp(baseCtx, "chrome.exe")
	if got := ClientAppFromContext(appCtx); got != "chrome.exe" {
		t.Fatalf("ClientAppFromContext(chrome.exe) = %q, want chrome.exe", got)
	}

	// Verify Manager.Stats() does not take m.mu or m.opMu (lock-free atomic.Pointer read).
	m := NewManager("127.0.0.1:9090", nil)
	doh := dns.NewDoHClient(nil)
	ns, err := NewNetstack(NetstackConfig{
		MTU:       1500,
		TunnelIP:  net.ParseIP(TunIPv4Addr),
		DNSClient: doh,
		WritePacket: func(pkt []byte) error {
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	defer ns.Close()
	m.netstack.Store(ns)

	m.opMu.Lock()
	m.mu.Lock()
	done := make(chan NetstackStats, 1)
	go func() {
		done <- m.Stats()
	}()
	select {
	case <-done:
	case <-time.After(150 * time.Millisecond):
		m.mu.Unlock()
		m.opMu.Unlock()
		t.Fatal("Manager.Stats() blocked while Manager locks were held")
	}
	m.mu.Unlock()
	m.opMu.Unlock()

	// Verify /32 bypass planning never uses 0.0.0.0 NextHop for remote proxy IPs.
	for _, badGW := range []net.IP{nil, net.IPv4zero, net.ParseIP("127.0.0.1"), net.ParseIP("224.0.0.1")} {
		if _, ok := resolveBypassNextHop(badGW); ok {
			t.Fatalf("resolveBypassNextHop(%v) = true, want false", badGW)
		}
		specs := planBypassRoutes(badGW, []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")})
		if len(specs) != 0 {
			t.Fatalf("planBypassRoutes(%v) returned %d routes, want 0 (must not install 0.0.0.0 NextHop for remote IPs)", badGW, len(specs))
		}
	}

	specs := planBypassRoutes(net.ParseIP("192.168.1.1"), []net.IP{
		net.ParseIP("192.168.1.1"),
		net.ParseIP("1.1.1.1"),
		net.ParseIP("1.1.1.1"),
		net.ParseIP("127.0.0.1"),
		net.ParseIP("224.0.0.1"),
		net.ParseIP("8.8.4.4"),
	})
	if len(specs) != 3 {
		t.Fatalf("planBypassRoutes valid len = %d, want 3 (%+v)", len(specs), specs)
	}
	if !specs[0].dest.Equal(net.IPv4(192, 168, 1, 1)) || !specs[0].nextHop.Equal(net.IPv4zero) {
		t.Fatalf("gateway route = %+v, want 192.168.1.1 -> 0.0.0.0", specs[0])
	}
	if !specs[1].dest.Equal(net.IPv4(1, 1, 1, 1)) || !specs[1].nextHop.Equal(net.IPv4(192, 168, 1, 1)) {
		t.Fatalf("remote route 1 = %+v, want 1.1.1.1 -> 192.168.1.1", specs[1])
	}
	if !specs[2].dest.Equal(net.IPv4(8, 8, 4, 4)) || !specs[2].nextHop.Equal(net.IPv4(192, 168, 1, 1)) {
		t.Fatalf("remote route 2 = %+v, want 8.8.4.4 -> 192.168.1.1", specs[2])
	}
}

func TestNetstackFilterAAAARestoreAndWintunSafeClose(t *testing.T) {
	doh := dns.NewDoHClient(nil)
	if doh.FilterAAAA() {
		t.Fatal("fresh DoHClient should have FilterAAAA=false")
	}
	ns1, err := NewNetstack(NetstackConfig{
		MTU:         1500,
		TunnelIP:    net.ParseIP(TunIPv4Addr),
		DNSClient:   doh,
		WritePacket: func([]byte) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewNetstack 1: %v", err)
	}
	if !doh.FilterAAAA() {
		_ = ns1.Close()
		t.Fatal("expected NewNetstack to enable FilterAAAA")
	}
	_ = ns1.Close()
	if doh.FilterAAAA() {
		t.Fatal("expected ns.Close() to restore FilterAAAA back to false")
	}

	// If caller enabled FilterAAAA beforehand, ns.Close() must preserve it.
	doh.SetFilterAAAA(true)
	ns2, err := NewNetstack(NetstackConfig{
		MTU:         1500,
		TunnelIP:    net.ParseIP(TunIPv4Addr),
		DNSClient:   doh,
		WritePacket: func([]byte) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewNetstack 2: %v", err)
	}
	_ = ns2.Close()
	if !doh.FilterAAAA() {
		t.Fatal("expected ns.Close() to preserve caller-enabled FilterAAAA=true")
	}

	// Zero-session WintunDevice safe stop/close checks.
	dev := &WintunDevice{}
	dev.SignalStop()
	if err := dev.SendPacket([]byte{0x45, 0x00}); err != nil {
		t.Fatalf("SendPacket after SignalStop = %v, want nil", err)
	}
	if _, err := dev.ReceivePacket(context.Background()); err == nil {
		t.Fatal("ReceivePacket on stopped zero-session device expected error, got nil")
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("first dev.Close() = %v, want nil", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("second dev.Close() = %v, want nil", err)
	}
}

func buildTestIPv4TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags header.TCPFlags, payload []byte) []byte {
	totalLen := header.IPv4MinimumSize + header.TCPMinimumSize + len(payload)
	pkt := make([]byte, totalLen)

	ipHdr := header.IPv4(pkt[:header.IPv4MinimumSize])
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		ID:          2,
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4Slice(srcIP.To4()),
		DstAddr:     tcpip.AddrFrom4Slice(dstIP.To4()),
	})
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())

	tcpHdr := header.TCP(pkt[header.IPv4MinimumSize:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	copy(pkt[header.IPv4MinimumSize+header.TCPMinimumSize:], payload)

	xsum := header.PseudoHeaderChecksum(
		header.TCPProtocolNumber,
		ipHdr.SourceAddress(),
		ipHdr.DestinationAddress(),
		uint16(header.TCPMinimumSize+len(payload)),
	)
	xsum = checksum.Checksum(pkt[header.IPv4MinimumSize+header.TCPMinimumSize:], xsum)
	tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(xsum))
	return pkt
}

func buildTestPQClientHello(serverName string, keySharePadLen int) []byte {
	var ext bytes.Buffer
	// Extension 0x0033 (key_share padding simulating ML-KEM ClientHello >1600B)
	ext.Write([]byte{0x00, 0x33})
	binary.Write(&ext, binary.BigEndian, uint16(keySharePadLen))
	ext.Write(bytes.Repeat([]byte{0xAA}, keySharePadLen))

	// Extension 0x0000 (SNI) AFTER the big key_share extension
	nameBytes := []byte(serverName)
	listLen := 1 + 2 + len(nameBytes)
	extLen := 2 + listLen
	ext.Write([]byte{0x00, 0x00})
	binary.Write(&ext, binary.BigEndian, uint16(extLen))
	binary.Write(&ext, binary.BigEndian, uint16(listLen))
	ext.WriteByte(0x00)
	binary.Write(&ext, binary.BigEndian, uint16(len(nameBytes)))
	ext.Write(nameBytes)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // TLS 1.2 legacy version
	body.Write(make([]byte, 32))   // random
	body.WriteByte(0x00)           // session ID len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00})
	extBytes := ext.Bytes()
	binary.Write(&body, binary.BigEndian, uint16(len(extBytes)))
	body.Write(extBytes)

	bodyBytes := body.Bytes()
	recLen := 4 + len(bodyBytes)
	out := make([]byte, 5+recLen)
	out[0] = 0x16
	out[1] = 0x03
	out[2] = 0x01
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))
	out[5] = 0x01
	out[6] = byte(len(bodyBytes) >> 16)
	out[7] = byte(len(bodyBytes) >> 8)
	out[8] = byte(len(bodyBytes))
	copy(out[9:], bodyBytes)
	return out
}

func TestNetstackPQClientHelloDNSOverTCPAndShutdown(t *testing.T) {
	// Loopback server holds connections open indefinitely to verify ns.Close() unblocks relayTCP cleanly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	var (
		srvMu     sync.Mutex
		srvConns  []net.Conn
		srvRecvd  atomic.Int64
		gotSNI    atomic.Value
		dialedCh  = make(chan struct{}, 1)
	)
	defer func() {
		srvMu.Lock()
		for _, c := range srvConns {
			_ = c.Close()
		}
		srvMu.Unlock()
	}()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvMu.Lock()
			srvConns = append(srvConns, c)
			srvMu.Unlock()
			go func(conn net.Conn) {
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						srvRecvd.Add(int64(n))
					}
					if err != nil && !errors.Is(err, io.EOF) {
						return
					}
					if err == io.EOF {
						time.Sleep(5 * time.Second)
						return
					}
				}
			}(c)
		}
	}()

	outCh := make(chan []byte, 256)
	doh := dns.NewDoHClient(nil)
	ns, err := NewNetstack(NetstackConfig{
		MTU:       1500,
		TunnelIP:  net.ParseIP(TunIPv4Addr),
		DNSClient: doh,
		DialTarget: func(ctx context.Context, network, dstAddr, sni string) (net.Conn, error) {
			gotSNI.Store(sni)
			select {
			case dialedCh <- struct{}{}:
			default:
			}
			return net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		},
		WritePacket: func(pkt []byte) error {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			select {
			case outCh <- cp:
			default:
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	closedExplicitly := false
	defer func() {
		if !closedExplicitly {
			_ = ns.Close()
		}
	}()

	srcIP := net.ParseIP(TunIPv4Addr).To4()

	// 1. Test >1800B split Post-Quantum ClientHello SNI extraction over TCP.
	pqHello := buildTestPQClientHello("pq.gemini.google.com", 1700)
	if len(pqHello) <= 1600 || len(pqHello) >= 4096 {
		t.Fatalf("unexpected pqHello length %d", len(pqHello))
	}

	const clientPort uint16 = 41234
	dstTLSIP := net.IPv4(1, 1, 1, 1).To4()
	const clientISN uint32 = 1000
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstTLSIP, clientPort, 443, clientISN, 0, header.TCPFlagSyn, nil))

	readSYNACK := func(dstPort, matchClientPort uint16) uint32 {
		deadline := time.After(2 * time.Second)
		for {
			select {
			case pkt := <-outCh:
				if len(pkt) < header.IPv4MinimumSize+header.TCPMinimumSize {
					continue
				}
				ipHdr := header.IPv4(pkt)
				if ipHdr.Protocol() != uint8(header.TCPProtocolNumber) {
					continue
				}
				tcpHdr := header.TCP(pkt[int(ipHdr.HeaderLength()):])
				if tcpHdr.SourcePort() == dstPort && tcpHdr.DestinationPort() == matchClientPort &&
					tcpHdr.Flags().Contains(header.TCPFlagSyn|header.TCPFlagAck) {
					return tcpHdr.SequenceNumber()
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SYN-ACK on port %d -> %d", dstPort, matchClientPort)
				return 0
			}
		}
	}

	srvISN := readSYNACK(443, clientPort)
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstTLSIP, clientPort, 443, clientISN+1, srvISN+1, header.TCPFlagAck, nil))

	splitAt := 900
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstTLSIP, clientPort, 443, clientISN+1, srvISN+1, header.TCPFlagAck|header.TCPFlagPsh, pqHello[:splitAt]))
	time.Sleep(10 * time.Millisecond)
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstTLSIP, clientPort, 443, clientISN+1+uint32(splitAt), srvISN+1, header.TCPFlagAck|header.TCPFlagPsh, pqHello[splitAt:]))

	select {
	case <-dialedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DialTarget on split PQ ClientHello")
	}
	if sni, _ := gotSNI.Load().(string); sni != "pq.gemini.google.com" {
		t.Fatalf("DialTarget sni = %q, want %q", sni, "pq.gemini.google.com")
	}

	waitBytesDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitBytesDeadline) {
		if srvRecvd.Load() >= int64(len(pqHello)) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if srvRecvd.Load() < int64(len(pqHello)) {
		t.Fatalf("server received %d bytes, want at least %d", srvRecvd.Load(), len(pqHello))
	}

	// 2. Test DNS-over-TCP (198.18.0.1:53, 2-byte big-endian length prefix).
	// AAAA query is answered locally by FilterAAAA without external network access.
	dnsQuery := buildTestAAAAQuery("tcp-dns.example.com", 0xBEEF)
	dnsFrame := make([]byte, 2+len(dnsQuery))
	binary.BigEndian.PutUint16(dnsFrame[0:2], uint16(len(dnsQuery)))
	copy(dnsFrame[2:], dnsQuery)

	const dnsClientPort uint16 = 41235
	gwIP := net.ParseIP(TunIPv4Gateway).To4()
	const dnsISN uint32 = 2000
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, gwIP, dnsClientPort, 53, dnsISN, 0, header.TCPFlagSyn, nil))
	dnsSrvISN := readSYNACK(53, dnsClientPort)
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, gwIP, dnsClientPort, 53, dnsISN+1, dnsSrvISN+1, header.TCPFlagAck|header.TCPFlagPsh, dnsFrame))

	dnsDeadline := time.After(2 * time.Second)
	gotDNSOverTCP := false
	for !gotDNSOverTCP {
		select {
		case pkt := <-outCh:
			if len(pkt) < header.IPv4MinimumSize+header.TCPMinimumSize {
				continue
			}
			ipHdr := header.IPv4(pkt)
			if ipHdr.Protocol() != uint8(header.TCPProtocolNumber) {
				continue
			}
			iphLen := int(ipHdr.HeaderLength())
			tcpHdr := header.TCP(pkt[iphLen:])
			if tcpHdr.SourcePort() != 53 || tcpHdr.DestinationPort() != dnsClientPort {
				continue
			}
			dataOff := int(tcpHdr.DataOffset())
			if iphLen+dataOff >= len(pkt) {
				continue
			}
			payload := pkt[iphLen+dataOff:]
			if len(payload) < 2+12 {
				continue
			}
			respLen := int(binary.BigEndian.Uint16(payload[:2]))
			dnsResp := payload[2:]
			if respLen != len(dnsResp) || len(dnsResp) < 12 {
				continue
			}
			if binary.BigEndian.Uint16(dnsResp[:2]) == 0xBEEF && (dnsResp[2]&0x80) != 0 {
				gotDNSOverTCP = true
			}
		case <-dnsDeadline:
			t.Fatal("timed out waiting for DNS-over-TCP response frame on port 53")
		}
	}
	if ns.Stats().DNSQueries < 1 {
		t.Fatalf("DNSQueries = %d, want >= 1", ns.Stats().DNSQueries)
	}

	// 3. Verify ns.Close() unblocks active relayTCP promptly without waiting on remote EOF.
	closeDone := make(chan struct{})
	go func() {
		_ = ns.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
		closedExplicitly = true
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("ns.Close() blocked while relayTCP connection was held open")
	}
	if st := ns.Stats(); st.ActiveTCP != 0 {
		t.Fatalf("ActiveTCP after ns.Close() = %d, want 0", st.ActiveTCP)
	}
}

func buildTestAAAAQuery(domain string, txID uint16) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, txID)
	binary.Write(&b, binary.BigEndian, uint16(0x0100)) // RD=1
	binary.Write(&b, binary.BigEndian, uint16(1))      // QDCOUNT=1
	b.Write([]byte{0, 0, 0, 0, 0, 0})                  // AN/NS/AR=0
	for _, lbl := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		b.WriteByte(byte(len(lbl)))
		b.WriteString(lbl)
	}
	b.WriteByte(0)
	binary.Write(&b, binary.BigEndian, uint16(dns.TypeAAAA))
	binary.Write(&b, binary.BigEndian, uint16(1)) // IN
	return b.Bytes()
}

func TestIsVirtualTunnelInterfaceName(t *testing.T) {
	virtuals := []string{
		"ewwo-tun",
		"neko-tun",
		"sing-tun",
		"WireGuard Tunnel",
		"AmneziaWG",
		"Clash Meta",
		"Tailscale",
		"Wintun Userspace Tunnel",
		"tun0",
		"wg-quick",
		"vEthernet (Default Switch)",
	}
	for _, name := range virtuals {
		if !isVirtualTunnelInterfaceName(name) {
			t.Fatalf("isVirtualTunnelInterfaceName(%q) = false, want true", name)
		}
	}

	physicals := []string{
		"Ethernet",
		"Ethernet 2",
		"Wi-Fi",
		"Беспроводная сеть",
		"Realtek PCIe GbE Family Controller",
	}
	for _, name := range physicals {
		if isVirtualTunnelInterfaceName(name) {
			t.Fatalf("isVirtualTunnelInterfaceName(%q) = true, want false", name)
		}
	}
}

func TestSelfProcessContextAndPhysicalBindingHelpers(t *testing.T) {
	if IsSelfProcessFromContext(nil) {
		t.Fatal("IsSelfProcessFromContext(nil) = true, want false")
	}
	ctx := context.Background()
	if IsSelfProcessFromContext(ctx) {
		t.Fatal("IsSelfProcessFromContext(background) = true, want false")
	}
	selfCtx := WithSelfProcess(ctx)
	if !IsSelfProcessFromContext(selfCtx) {
		t.Fatal("IsSelfProcessFromContext(WithSelfProcess) = false, want true")
	}
	for _, exe := range []string{"ewwonet_core.exe", "EwwoNet_Core.EXE", `C:\Program Files\EwwoNet\ewwonet_core.exe`, "ewwonet_core"} {
		if !isSelfProcessExeName(exe) {
			t.Fatalf("isSelfProcessExeName(%q) = false, want true", exe)
		}
	}
	for _, other := range []string{"", "chrome.exe", "ag_dns.exe", "ewwonet_ui.exe"} {
		if isSelfProcessExeName(other) {
			t.Fatalf("isSelfProcessExeName(%q) = true, want false", other)
		}
	}

	// Verify BindSocketControl skips loopback and binds non-loopback via BindSocketControlPhysical.
	ctrl := BindSocketControl(context.Background())
	if err := ctrl("tcp4", "127.0.0.1:443", nil); err != nil {
		t.Fatalf("BindSocketControl(loopback) unexpected error with nil RawConn: %v", err)
	}
	if err := BindSocketControlPhysical("udp4", nil); err == nil {
		t.Fatal("expected error for nil RawConn")
	}

	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			return BindSocketControlPhysical(network, c)
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		t.Fatalf("ListenPacket with BindSocketControlPhysical failed: %v", err)
	}
	_ = pc.Close()

	// Verify concurrent SendPacket calls on zero-session WintunDevice do not deadlock or panic.
	dev := &WintunDevice{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = dev.SendPacket([]byte{0x45, 0x00, 0x00, 0x14})
			}
		}()
	}
	wg.Wait()

	// Verify Manager.AddProxyBypassIPs merges and deduplicates without clobbering existing IPs.
	m := NewManager("127.0.0.1:9090", nil)
	m.RegisterProxyIPs([]net.IP{net.ParseIP("1.1.1.1")})
	m.AddProxyBypassIPs([]net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8"), net.ParseIP("127.0.0.1")})
	m.mu.Lock()
	gotIPs := append([]net.IP(nil), m.proxyIPs...)
	genAfterAdd := m.proxyGen
	m.mu.Unlock()
	if len(gotIPs) != 2 || !gotIPs[0].Equal(net.IPv4(1, 1, 1, 1)) || !gotIPs[1].Equal(net.IPv4(8, 8, 8, 8)) {
		t.Fatalf("AddProxyBypassIPs result = %v, want [1.1.1.1 8.8.8.8]", gotIPs)
	}

	// Order-insensitive deduplicated equality must skip redundant updates (no proxyGen bump).
	m.UpdateProxyBypasses([]net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("1.1.1.1"), net.ParseIP("1.1.1.1")})
	m.AddProxyBypassIPs([]net.IP{net.ParseIP("8.8.8.8")})
	m.mu.Lock()
	genAfterNoOp := m.proxyGen
	m.mu.Unlock()
	if genAfterNoOp != genAfterAdd {
		t.Fatalf("expected unchanged proxyGen=%d on identical bypass set, got %d", genAfterAdd, genAfterNoOp)
	}
}

func makeTestBypassRow(entry bypassRouteEntry) windows.MibIpForwardRow2 {
	var row windows.MibIpForwardRow2
	row.InterfaceIndex = entry.ifIndex
	row.DestinationPrefix.PrefixLength = entry.prefixLen
	saDest := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
	saDest.Family = windows.AF_INET
	copy(saDest.Addr[:], entry.dest[:])
	saNH := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
	saNH.Family = windows.AF_INET
	copy(saNH.Addr[:], entry.nextHop[:])
	return row
}

func TestAtomicBypassRoutePlanningAndDiff(t *testing.T) {
	gw := net.ParseIP("192.168.1.1")
	const ifIdx uint32 = 12

	// 1. Initial plan without AG subnets.
	initial := planBypassRouteEntries(gw, ifIdx, []net.IP{
		net.ParseIP("1.1.1.1"),
		net.ParseIP("8.8.8.8"),
	}, false)
	if len(initial) != 3 {
		t.Fatalf("initial planned entries = %d, want 3", len(initial))
	}

	existing := make([]windows.MibIpForwardRow2, 0, len(initial))
	for _, e := range initial {
		existing = append(existing, makeTestBypassRow(e))
	}

	// 2. Identical desired set produces zero missing and zero obsolete rows.
	kept, obsolete, missing := diffBypassRoutes(existing, initial)
	if len(kept) != 3 || len(obsolete) != 0 || len(missing) != 0 {
		t.Fatalf("identical diff = (kept=%d, obsolete=%d, missing=%d), want (3, 0, 0)", len(kept), len(obsolete), len(missing))
	}

	// 3. setBypassRoutesLocked on zero-syscall match must succeed without Admin privileges.
	resetAGCoexistForTest(t)
	SetExternalAGDetector(func() bool { return false })
	SetInternalAGCompatActiveFn(func() bool { return true })
	dev := &WintunDevice{bypassRoutes: existing}
	if err := dev.setBypassRoutesLocked(gw, ifIdx, []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("1.1.1.1")}); err != nil {
		t.Fatalf("setBypassRoutesLocked no-op failed: %v", err)
	}
	if len(dev.bypassRoutes) != 3 {
		t.Fatalf("bypassRoutes len after no-op = %d, want 3", len(dev.bypassRoutes))
	}

	// 4. Adding an AmneziaWG endpoint IP preserves all existing routes and only marks the new IP missing.
	added := planBypassRouteEntries(gw, ifIdx, []net.IP{
		net.ParseIP("1.1.1.1"),
		net.ParseIP("8.8.8.8"),
		net.ParseIP("9.9.9.9"),
	}, false)
	kept, obsolete, missing = diffBypassRoutes(existing, added)
	if len(kept) != 3 || len(obsolete) != 0 || len(missing) != 1 {
		t.Fatalf("add IP diff = (kept=%d, obsolete=%d, missing=%d), want (3, 0, 1)", len(kept), len(obsolete), len(missing))
	}
	if net.IP(missing[0].dest[:]).String() != "9.9.9.9" || missing[0].prefixLen != 32 {
		t.Fatalf("unexpected missing route on add: %+v", missing[0])
	}

	// 5. Replacing 8.8.8.8 with 9.9.9.9 keeps gw + 1.1.1.1, adds 9.9.9.9, obsoletes only 8.8.8.8.
	replaced := planBypassRouteEntries(gw, ifIdx, []net.IP{
		net.ParseIP("1.1.1.1"),
		net.ParseIP("9.9.9.9"),
	}, false)
	kept, obsolete, missing = diffBypassRoutes(existing, replaced)
	if len(kept) != 2 || len(obsolete) != 1 || len(missing) != 1 {
		t.Fatalf("replace diff = (kept=%d, obsolete=%d, missing=%d), want (2, 1, 1)", len(kept), len(obsolete), len(missing))
	}
	obsEntry, ok := bypassRouteEntryFromRow(obsolete[0])
	if !ok || net.IP(obsEntry.dest[:]).String() != "8.8.8.8" {
		t.Fatalf("unexpected obsolete row: %+v (ok=%v)", obsEntry, ok)
	}
	if net.IP(missing[0].dest[:]).String() != "9.9.9.9" {
		t.Fatalf("unexpected missing row: %+v", missing[0])
	}

	// 6. Changing interface index invalidates old rows and plans all routes on new ifIndex.
	moved := planBypassRouteEntries(gw, ifIdx+1, []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")}, false)
	kept, obsolete, missing = diffBypassRoutes(existing, moved)
	if len(kept) != 0 || len(obsolete) != 3 || len(missing) != 3 {
		t.Fatalf("ifIndex change diff = (kept=%d, obsolete=%d, missing=%d), want (0, 3, 3)", len(kept), len(obsolete), len(missing))
	}

	// 7. Including AGServerSubnets adds /24 routes without disturbing existing /32 routes.
	withAG := planBypassRouteEntries(gw, ifIdx, []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")}, true)
	kept, obsolete, missing = diffBypassRoutes(existing, withAG)
	if len(kept) != 3 || len(obsolete) != 0 || len(missing) != len(AGServerSubnets) {
		t.Fatalf("AG subnets diff = (kept=%d, obsolete=%d, missing=%d), want (3, 0, %d)", len(kept), len(obsolete), len(missing), len(AGServerSubnets))
	}
	for _, mEntry := range missing {
		if mEntry.prefixLen != 24 {
			t.Fatalf("expected /24 prefix for AG subnet route, got /%d", mEntry.prefixLen)
		}
	}
}

func TestShouldDropNonRoutableUDPDestAndNetstackFilter(t *testing.T) {
	shouldDrop := []net.IP{
		nil,
		net.IPv4zero,
		net.IPv4bcast,
		net.ParseIP("224.0.0.1"),
		net.ParseIP("224.0.0.251"),
		net.ParseIP("224.0.0.252"),
		net.ParseIP("239.255.255.250"),
		net.ParseIP("198.18.0.255"),
		net.ParseIP("198.18.0.2"),
	}
	for _, ip := range shouldDrop {
		if !shouldDropNonRoutableUDPDest(ip) {
			t.Fatalf("shouldDropNonRoutableUDPDest(%v) = false, want true", ip)
		}
	}

	shouldAllow := []net.IP{
		net.ParseIP("198.18.0.1"),
		net.ParseIP("1.1.1.1"),
		net.ParseIP("8.8.8.8"),
		net.ParseIP("192.168.1.100"),
	}
	for _, ip := range shouldAllow {
		if shouldDropNonRoutableUDPDest(ip) {
			t.Fatalf("shouldDropNonRoutableUDPDest(%v) = true, want false", ip)
		}
	}

	var dialCalls atomic.Int64
	dialedCh := make(chan string, 4)
	ns, err := NewNetstack(NetstackConfig{
		MTU:      1500,
		TunnelIP: net.ParseIP(TunIPv4Addr),
		DialUDP: func(ctx context.Context, dstAddr, domainHint string) (net.PacketConn, error) {
			dialCalls.Add(1)
			select {
			case dialedCh <- dstAddr:
			default:
			}
			return nil, errors.New("test dial stop")
		},
		WritePacket: func(pkt []byte) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	defer ns.Close()

	srcIP := net.ParseIP(TunIPv4Addr).To4()
	for idx, dst := range []net.IP{
		net.IPv4(198, 18, 0, 255),
		net.IPv4(198, 18, 0, 2),
		net.IPv4(255, 255, 255, 255),
		net.IPv4(224, 0, 0, 251),
		net.IPv4(0, 0, 0, 0),
	} {
		ns.InjectInboundPacket(buildTestIPv4UDPPacket(srcIP, dst, uint16(30000+idx), 137, []byte("netbios-nbns")))
	}

	// Send a valid routable UDP packet afterward to synchronize the packet pump.
	ns.InjectInboundPacket(buildTestIPv4UDPPacket(srcIP, net.IPv4(8, 8, 8, 8), 31000, 443, []byte("quic")))
	select {
	case got := <-dialedCh:
		if got != "8.8.8.8:443" {
			t.Fatalf("unexpected dialed UDP addr = %q, want 8.8.8.8:443", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for valid routable UDP packet to reach DialUDP")
	}

	if dialCalls.Load() != 1 {
		t.Fatalf("DialUDP called %d times, want 1 (non-routable broadcast/multicast UDP must be dropped)", dialCalls.Load())
	}
}

func TestWintunBoundsAndAlignedRoutingTableQuery(t *testing.T) {
	dev := &WintunDevice{}
	oversized := make([]byte, maxWintunPacketSize+1)
	if err := dev.SendPacket(oversized); err == nil {
		t.Fatal("expected SendPacket to reject packet > 65535 bytes")
	}
	if got := cBufToSlice(0, 10); got != nil {
		t.Fatalf("cBufToSlice(0, 10) = %v, want nil", got)
	}
	if got := cBufToSlice(0x1000, 0); got != nil {
		t.Fatalf("cBufToSlice(0x1000, 0) = %v, want nil", got)
	}

	// Exercise aligned/pinned GetIpForwardTable calls under -d=checkptr.
	_, _ = fetchIPv4ForwardTable(true)
	_, _, _ = GetPhysicalDefaultGateway()
	deleteInterfaceMulticastRoutes(0)
}

func TestManagerBypassUpdatesSerializedAndDeduplicated(t *testing.T) {
	m := NewManager("127.0.0.1:9090", nil)
	dev := &WintunDevice{}
	dev.closed.Store(true) // exercises full routeUpdateMu -> mu -> dev.UpdateBypassRoutes path without Admin OS route mutation

	m.mu.Lock()
	m.dev = dev
	m.physGW = net.ParseIP("192.168.1.1")
	m.physIfIndex = 12
	m.mu.Unlock()

	if !ipSlicesEqual(dedupIPv4([]net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("1.1.1.1")}), dedupIPv4([]net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")})) {
		t.Fatal("expected dedupIPv4 to produce canonical sorted order")
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				ipA := net.IPv4(203, 0, 113, byte(1+(id+i)%10))
				ipB := net.IPv4(198, 51, 100, byte(1+(i)%5))
				if i%2 == 0 {
					m.UpdateProxyBypasses([]net.IP{ipB, ipA})
				} else {
					m.AddProxyBypassIPs([]net.IP{ipA, ipB})
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestNetstackShouldBypassUDPForAppAndManagerSetter(t *testing.T) {
	// Bind a real local UDP socket owned by this test process so procmon.GetProcessInfoByPort("udp", srcPort)
	// resolves a genuine Windows process name when handleUDPForward inspects LocalPort == 443.
	localSock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer localSock.Close()
	srcPort := uint16(localSock.LocalAddr().(*net.UDPAddr).Port)

	outCh := make(chan []byte, 32)
	var dialCalls atomic.Int64
	var seenApp atomic.Value
	var seenBypassCalls atomic.Int64

	ns, err := NewNetstack(NetstackConfig{
		MTU:      1500,
		TunnelIP: net.ParseIP(TunIPv4Addr),
		ShouldBypassUDP: func(dstAddr, domainHint string) bool {
			t.Fatal("ShouldBypassUDP fallback must not run when ShouldBypassUDPForApp is set")
			return false
		},
		ShouldBypassUDPForApp: func(dstAddr, domainHint, appName string) bool {
			seenBypassCalls.Add(1)
			seenApp.Store(appName)
			return strings.HasPrefix(dstAddr, "142.250.74.14:443") && appName != ""
		},
		DialUDP: func(ctx context.Context, dstAddr, domainHint string) (net.PacketConn, error) {
			dialCalls.Add(1)
			return nil, errors.New("not bypassed")
		},
		WritePacket: func(pkt []byte) error {
			cp := append([]byte(nil), pkt...)
			select {
			case outCh <- cp:
			default:
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	defer ns.Close()

	tunSrcIP := net.ParseIP(TunIPv4Addr).To4()
	agIP := net.IPv4(142, 250, 74, 14).To4()
	ns.InjectInboundPacket(buildTestIPv4UDPPacket(tunSrcIP, agIP, srcPort, 443, []byte("quic-ag")))

	deadline := time.After(2 * time.Second)
	gotICMP := false
	for !gotICMP {
		select {
		case pkt := <-outCh:
			if len(pkt) < header.IPv4MinimumSize+header.ICMPv4MinimumSize {
				continue
			}
			ipHdr := header.IPv4(pkt)
			if ipHdr.Protocol() != uint8(header.ICMPv4ProtocolNumber) {
				continue
			}
			icmpHdr := header.ICMPv4(pkt[int(ipHdr.HeaderLength()):])
			if icmpHdr.Type() == header.ICMPv4DstUnreachable && icmpHdr.Code() == header.ICMPv4PortUnreachable {
				gotICMP = true
			}
		case <-deadline:
			t.Fatal("expected ICMP Port Unreachable when ShouldBypassUDPForApp returns true")
		}
	}

	if seenBypassCalls.Load() != 1 {
		t.Fatalf("ShouldBypassUDPForApp calls = %d, want 1", seenBypassCalls.Load())
	}
	gotApp, _ := seenApp.Load().(string)
	if strings.TrimSpace(gotApp) == "" {
		t.Fatalf("expected resolved appName from real UDP socket port %d, got empty string", srcPort)
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("DialUDP called %d times for bypassed UDP:443 flow, want 0", dialCalls.Load())
	}

	// Non-443 flow must NOT trigger bypass and should proceed to DialUDP.
	ns.InjectInboundPacket(buildTestIPv4UDPPacket(tunSrcIP, net.IPv4(1, 1, 1, 1).To4(), srcPort, 8443, []byte("non-443")))
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) && dialCalls.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if dialCalls.Load() != 1 {
		t.Fatalf("expected DialUDP called once for non-443 flow, got %d", dialCalls.Load())
	}

	// Verify Manager.SetShouldBypassUDPForApp stores callback cleanly.
	m := NewManager("127.0.0.1:9090", nil)
	m.SetShouldBypassUDPForApp(func(dstAddr, domainHint, appName string) bool {
		return appName == "language_server.exe"
	})
	m.mu.Lock()
	fn := m.shouldBypassUDPForApp
	m.mu.Unlock()
	if fn == nil || !fn("142.250.74.14:443", "", "language_server.exe") || fn("142.250.74.14:443", "", "chrome.exe") {
		t.Fatal("Manager.SetShouldBypassUDPForApp did not wire expected predicate")
	}

	pathCtx := WithClientAppPath(WithClientApp(context.Background(), "game.exe"), `C:\Users\FEDMAN\AppData\Roaming\37games\Puzzles & Survival\v17\ztmslg\game.exe`)
	if ClientAppFromContext(pathCtx) != "game.exe" || !strings.Contains(ClientAppPathFromContext(pathCtx), `\37games\`) {
		t.Fatalf("unexpected context app metadata: app=%q path=%q", ClientAppFromContext(pathCtx), ClientAppPathFromContext(pathCtx))
	}
}

func TestPlanTunIPv6SplitRoutesCoversAllGlobalIPv6Space(t *testing.T) {
	specs := planTunIPv6SplitRoutes()
	if len(specs) != 2 {
		t.Fatalf("planTunIPv6SplitRoutes len = %d, want 2", len(specs))
	}
	if specs[0].cidr != "::/1" || specs[0].prefixLen != 1 || !specs[0].dest.Equal(net.ParseIP("::")) {
		t.Fatalf("unexpected first IPv6 split route: %+v", specs[0])
	}
	if specs[1].cidr != "8000::/1" || specs[1].prefixLen != 1 || !specs[1].dest.Equal(net.ParseIP("8000::")) {
		t.Fatalf("unexpected second IPv6 split route: %+v", specs[1])
	}
}

func TestNetstackDropsMalformedNonDNSPort53WithoutUpstreamDoH(t *testing.T) {
	dohCalls := atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dohCalls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	doh := dns.NewDoHClient(nil)
	doh.SetEndpoints([]string{srv.URL})
	ns, err := NewNetstack(NetstackConfig{
		MTU:       1500,
		TunnelIP:  net.ParseIP("198.18.0.2"),
		DNSClient: doh,
		DialTarget: func(ctx context.Context, network, dstAddr, sni string) (net.Conn, error) {
			return nil, errors.New("unexpected dial")
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	defer ns.Close()

	// Send non-DNS binary payload (0x80 label bits -> invalid dns label bits) to UDP:53.
	badDNS := make([]byte, 24)
	badDNS[0] = 0x12
	badDNS[1] = 0x34
	badDNS[5] = 0x01 // QDCOUNT = 1
	badDNS[12] = 0x80 // invalid label bits (0b10xxxxxx)
	ns.InjectInboundPacket(buildTestIPv4UDPPacket(net.IPv4(198, 18, 0, 2).To4(), net.IPv4(198, 18, 0, 1).To4(), 55123, 53, badDNS))
	time.Sleep(150 * time.Millisecond)

	if got := ns.Stats().DNSQueries; got != 0 {
		t.Fatalf("expected malformed non-DNS UDP:53 payload ignored before DNSQueries increment, got %d", got)
	}
	if dohCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream DoH queries for malformed payload, got %d", dohCalls.Load())
	}
}

func TestShouldResetAndroidDoTPort853(t *testing.T) {
	cases := []struct {
		goos    string
		dstPort uint16
		want    bool
	}{
		{goos: "android", dstPort: 853, want: true},
		{goos: "android", dstPort: 443, want: false},
		{goos: "android", dstPort: 53, want: false},
		{goos: "android", dstPort: 0, want: false},
		{goos: "windows", dstPort: 853, want: false},
		{goos: "linux", dstPort: 853, want: false},
		{goos: "darwin", dstPort: 853, want: false},
		{goos: "", dstPort: 853, want: false},
	}
	for _, tc := range cases {
		if got := shouldResetAndroidDoTPort(tc.goos, tc.dstPort); got != tc.want {
			t.Fatalf("shouldResetAndroidDoTPort(%q, %d) = %v, want %v", tc.goos, tc.dstPort, got, tc.want)
		}
	}

	// Verify non-android hosts (e.g. windows) do NOT reset TCP:853 in handleTCPForward.
	if runtime.GOOS != "android" {
		outCh := make(chan []byte, 32)
		ns, err := NewNetstack(NetstackConfig{
			MTU:      1500,
			TunnelIP: net.ParseIP(TunIPv4Addr),
			DialTarget: func(ctx context.Context, network, dstAddr, sni string) (net.Conn, error) {
				return nil, errors.New("test stop")
			},
			WritePacket: func(pkt []byte) error {
				cp := append([]byte(nil), pkt...)
				select {
				case outCh <- cp:
				default:
				}
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewNetstack: %v", err)
		}
		defer ns.Close()

		srcIP := net.ParseIP(TunIPv4Addr).To4()
		dstIP := net.IPv4(1, 1, 1, 1).To4()
		const clientPort uint16 = 45853
		ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstIP, clientPort, 853, 5000, 0, header.TCPFlagSyn, nil))

		deadline := time.After(2 * time.Second)
		for {
			select {
			case pkt := <-outCh:
				if len(pkt) < header.IPv4MinimumSize+header.TCPMinimumSize {
					continue
				}
				ipHdr := header.IPv4(pkt)
				if ipHdr.Protocol() != uint8(header.TCPProtocolNumber) {
					continue
				}
				tcpHdr := header.TCP(pkt[int(ipHdr.HeaderLength()):])
				if tcpHdr.SourcePort() != 853 || tcpHdr.DestinationPort() != clientPort {
					continue
				}
				if tcpHdr.Flags().Contains(header.TCPFlagRst) {
					t.Fatalf("unexpected TCP RST for port 853 on GOOS=%s", runtime.GOOS)
				}
				if tcpHdr.Flags().Contains(header.TCPFlagSyn | header.TCPFlagAck) {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SYN-ACK on port 853 on GOOS=%s", runtime.GOOS)
			}
		}
	}
}

func TestNetstackRelayTCP_AbortsStalledMediaFlowQuickly(t *testing.T) {
	origStep := mediaProbeStepTimeout
	origInitWait := mediaInitialByteWaitTimeout
	origInitStall := mediaInitialStallTimeout
	origActStall := mediaActiveStallTimeout
	origIdle := mediaIdleTimeout
	mediaProbeStepTimeout = 20 * time.Millisecond
	mediaInitialByteWaitTimeout = 80 * time.Millisecond
	mediaInitialStallTimeout = 80 * time.Millisecond
	mediaActiveStallTimeout = 100 * time.Millisecond
	mediaIdleTimeout = 500 * time.Millisecond
	defer func() {
		mediaProbeStepTimeout = origStep
		mediaInitialByteWaitTimeout = origInitWait
		mediaInitialStallTimeout = origInitStall
		mediaActiveStallTimeout = origActStall
		mediaIdleTimeout = origIdle
	}()

	srvClosed := make(chan struct{})
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer srvLn.Close()

	go func() {
		c, aErr := srvLn.Accept()
		if aErr != nil {
			return
		}
		defer func() {
			_ = c.Close()
			close(srvClosed)
		}()
		buf := make([]byte, 2048)
		// Read initial ClientHello and reply with synthetic ServerHello bytes, then hang silently
		// after client sends follow-up GET /videoplayback (simulating TSPU mid-stream drop).
		if _, rErr := c.Read(buf); rErr != nil {
			return
		}
		_, _ = c.Write([]byte("SYNTH_TLS_SERVER_HELLO"))
		// Block until relayTCP's stall watchdog closes the remote socket.
		_, _ = c.Read(buf)
		_, _ = c.Read(buf)
	}()

	outCh := make(chan []byte, 64)
	ns, err := NewNetstack(NetstackConfig{
		MTU:      1500,
		TunnelIP: net.ParseIP(TunIPv4Addr),
		DialTarget: func(ctx context.Context, network, dstAddr, sni string) (net.Conn, error) {
			return net.DialTimeout("tcp", srvLn.Addr().String(), 2*time.Second)
		},
		WritePacket: func(pkt []byte) error {
			cp := append([]byte(nil), pkt...)
			select {
			case outCh <- cp:
			default:
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	defer ns.Close()

	srcIP := net.ParseIP(TunIPv4Addr).To4()
	dstIP := net.IPv4(142, 251, 72, 115).To4()
	const clientPort uint16 = 45991
	const isn uint32 = 2000
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstIP, clientPort, 443, isn, 0, header.TCPFlagSyn, nil))

	var srvSeq uint32
	deadline := time.After(2 * time.Second)
	for srvSeq == 0 {
		select {
		case pkt := <-outCh:
			if len(pkt) < header.IPv4MinimumSize+header.TCPMinimumSize {
				continue
			}
			ipHdr := header.IPv4(pkt)
			if ipHdr.Protocol() != uint8(header.TCPProtocolNumber) {
				continue
			}
			tcpHdr := header.TCP(pkt[int(ipHdr.HeaderLength()):])
			if tcpHdr.SourcePort() == 443 && tcpHdr.DestinationPort() == clientPort &&
				tcpHdr.Flags().Contains(header.TCPFlagSyn|header.TCPFlagAck) {
				srvSeq = tcpHdr.SequenceNumber()
			}
		case <-deadline:
			t.Fatal("timed out waiting for SYN-ACK")
		}
	}

	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstIP, clientPort, 443, isn+1, srvSeq+1, header.TCPFlagAck, nil))
	hello := buildTestPQClientHello("rr5---sn-test.googlevideo.com", 400)
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstIP, clientPort, 443, isn+1, srvSeq+1, header.TCPFlagAck|header.TCPFlagPsh, hello))

	// Wait for synthetic ServerHello before sending follow-up request so pendingRespSince triggers post-handshake stall check.
	gotHelloResp := false
	respDeadline := time.After(2 * time.Second)
	for !gotHelloResp {
		select {
		case pkt := <-outCh:
			if len(pkt) <= header.IPv4MinimumSize+header.TCPMinimumSize {
				continue
			}
			ipHdr := header.IPv4(pkt)
			tcpHdr := header.TCP(pkt[int(ipHdr.HeaderLength()):])
			if tcpHdr.SourcePort() == 443 && len(tcpHdr.Payload()) > 0 {
				gotHelloResp = true
				srvSeq += uint32(len(tcpHdr.Payload()))
			}
		case <-respDeadline:
			t.Fatal("timed out waiting for synthetic server response")
		}
	}

	req := []byte("GET /videoplayback HTTP/1.1\r\nHost: rr5---sn-test.googlevideo.com\r\n\r\n")
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstIP, clientPort, 443, isn+1+uint32(len(hello)), srvSeq+1, header.TCPFlagAck|header.TCPFlagPsh, req))

	select {
	case <-srvClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected stalled media TCP flow to be aborted quickly by stall watchdog")
	}
}

func TestNetstackRelayTCP_DoesNotAbortHTTP2ControlHostAtShortIdle(t *testing.T) {
	origStep := mediaProbeStepTimeout
	origInitWait := mediaInitialByteWaitTimeout
	origInitStall := mediaInitialStallTimeout
	origActStall := mediaActiveStallTimeout
	origH2Step := http2ControlStepTimeout
	origH2Stall := http2ControlStallTimeout
	origH2Idle := http2ControlIdleTimeout

	mediaProbeStepTimeout = 20 * time.Millisecond
	mediaInitialByteWaitTimeout = 60 * time.Millisecond
	mediaInitialStallTimeout = 50 * time.Millisecond
	mediaActiveStallTimeout = 60 * time.Millisecond
	http2ControlStepTimeout = 30 * time.Millisecond
	http2ControlStallTimeout = 450 * time.Millisecond
	http2ControlIdleTimeout = 900 * time.Millisecond
	defer func() {
		mediaProbeStepTimeout = origStep
		mediaInitialByteWaitTimeout = origInitWait
		mediaInitialStallTimeout = origInitStall
		mediaActiveStallTimeout = origActStall
		http2ControlStepTimeout = origH2Step
		http2ControlStallTimeout = origH2Stall
		http2ControlIdleTimeout = origH2Idle
	}()

	srvClosed := make(chan struct{})
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer srvLn.Close()

	go func() {
		c, aErr := srvLn.Accept()
		if aErr != nil {
			return
		}
		defer func() {
			_ = c.Close()
			close(srvClosed)
		}()
		buf := make([]byte, 2048)
		if _, rErr := c.Read(buf); rErr != nil {
			return
		}
		_, _ = c.Write([]byte("SYNTH_TLS_H2_SETTINGS"))
		_, _ = c.Read(buf)
		// Hold open without immediate server push beyond mediaInitialStallTimeout (50ms),
		// verifying youtubei.googleapis.com HTTP/2 control socket is NOT killed at short idle.
		time.Sleep(180 * time.Millisecond)
	}()

	outCh := make(chan []byte, 64)
	ns, err := NewNetstack(NetstackConfig{
		MTU:      1500,
		TunnelIP: net.ParseIP(TunIPv4Addr),
		DialTarget: func(ctx context.Context, network, dstAddr, sni string) (net.Conn, error) {
			return net.DialTimeout("tcp", srvLn.Addr().String(), 2*time.Second)
		},
		WritePacket: func(pkt []byte) error {
			cp := append([]byte(nil), pkt...)
			select {
			case outCh <- cp:
			default:
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	defer ns.Close()

	srcIP := net.ParseIP(TunIPv4Addr).To4()
	dstIP := net.IPv4(172, 217, 115, 4).To4()
	const clientPort uint16 = 45992
	const isn uint32 = 3000
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstIP, clientPort, 443, isn, 0, header.TCPFlagSyn, nil))

	var srvSeq uint32
	deadline := time.After(2 * time.Second)
	for srvSeq == 0 {
		select {
		case pkt := <-outCh:
			if len(pkt) < header.IPv4MinimumSize+header.TCPMinimumSize {
				continue
			}
			ipHdr := header.IPv4(pkt)
			if ipHdr.Protocol() != uint8(header.TCPProtocolNumber) {
				continue
			}
			tcpHdr := header.TCP(pkt[int(ipHdr.HeaderLength()):])
			if tcpHdr.SourcePort() == 443 && tcpHdr.DestinationPort() == clientPort &&
				tcpHdr.Flags().Contains(header.TCPFlagSyn|header.TCPFlagAck) {
				srvSeq = tcpHdr.SequenceNumber()
			}
		case <-deadline:
			t.Fatal("timed out waiting for SYN-ACK")
		}
	}

	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstIP, clientPort, 443, isn+1, srvSeq+1, header.TCPFlagAck, nil))
	hello := buildTestPQClientHello("youtubei.googleapis.com", 400)
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstIP, clientPort, 443, isn+1, srvSeq+1, header.TCPFlagAck|header.TCPFlagPsh, hello))

	gotHelloResp := false
	respDeadline := time.After(2 * time.Second)
	for !gotHelloResp {
		select {
		case pkt := <-outCh:
			if len(pkt) <= header.IPv4MinimumSize+header.TCPMinimumSize {
				continue
			}
			ipHdr := header.IPv4(pkt)
			tcpHdr := header.TCP(pkt[int(ipHdr.HeaderLength()):])
			if tcpHdr.SourcePort() == 443 && len(tcpHdr.Payload()) > 0 {
				gotHelloResp = true
				srvSeq += uint32(len(tcpHdr.Payload()))
			}
		case <-respDeadline:
			t.Fatal("timed out waiting for synthetic server response")
		}
	}

	req := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	ns.InjectInboundPacket(buildTestIPv4TCPPacket(srcIP, dstIP, clientPort, 443, isn+1+uint32(len(hello)), srvSeq+1, header.TCPFlagAck|header.TCPFlagPsh, req))

	select {
	case <-srvClosed:
		t.Fatal("HTTP/2 control host youtubei.googleapis.com was aborted prematurely during short idle (< http2ControlStallTimeout)")
	case <-time.After(120 * time.Millisecond):
	}
	<-srvClosed
}
