//go:build windows

package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"ewwonet/internal/diag"
)

const (
	// TunAdapterName is the Windows Wintun adapter name managed by EwwoNet.
	TunAdapterName = "ewwo-tun"
	// TunTunnelType is the Windows Wintun tunnel type registered by EwwoNet.
	TunTunnelType = "EwwoNet"

	// TunIPv4Addr is the local IPv4 address assigned to ewwo-tun.
	TunIPv4Addr = "198.18.0.2"
	// TunIPv4Gateway is the virtual gateway IPv4 address for the TUN subnet.
	TunIPv4Gateway = "198.18.0.1"
	// TunIPv4Prefix is the subnet prefix length for ewwo-tun.
	TunIPv4Prefix = 24
	// TunDefaultMTU is the default MTU for ewwo-tun.
	TunDefaultMTU = 1500

	wintunRingCapacity  = 0x400000 // 4 MiB ring buffer
	maxWintunPacketSize = 65535
	wintunDLLName       = "wintun.dll"

	ipProtoIP     = 0
	ipProtoIPv6   = 41
	ipUnicastIF   = 31
	ipv6UnicastIF = 31
	ipMulticastIF = 9
	solSocket     = 0xffff
	soBroadcast   = 0x0020

	errorInsufficientBuffer  = 122
	errorNoMoreItems         = 259
	errorObjectAlreadyExists = 0x80071392

	spdrpDeviceDesc   = 0x00000000
	spdrpFriendlyName = 0x0000000C
	difRemove         = 0x00000005

	networkListProfilesKeyPath  = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles`
	networkListUnmanagedKeyPath = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Unmanaged`
	controlNetworkClassKeyPath  = `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}`
	tcpipInterfacesKeyPath      = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`
	netbtInterfacesKeyPath      = `SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces`
)

var (
	// Deterministic adapter GUID prevents Windows NLA profile proliferation across restarts.
	// Canonical string: {4577776F-4E65-7401-5570-446174650909}
	ewwoTunAdapterGUID = windows.GUID{
		Data1: 0x4577776F,
		Data2: 0x4E65,
		Data3: 0x7401,
		Data4: [8]byte{0x55, 0x70, 0x44, 0x61, 0x74, 0x65, 0x09, 0x09},
	}

	guidDevClassNet = windows.GUID{
		Data1: 0x4d36e972,
		Data2: 0xe325,
		Data3: 0x11ce,
		Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18},
	}

	protectedVPNKeywords = []string{
		"neko",
		"sing",
		"wireguard",
		"tailscale",
		"amnezia",
		"clash",
		"proton",
	}

	physIfIndex       atomic.Uint32
	physIfUpdatedNano atomic.Int64
	physRefreshMu     sync.Mutex
	tunIfIndex        atomic.Uint32

	modIphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")
	modWs2_32   = windows.NewLazySystemDLL("ws2_32.dll")
	modSetupapi = windows.NewLazySystemDLL("setupapi.dll")

	procGetBestInterface            = modIphlpapi.NewProc("GetBestInterface")
	procGetIpForwardTable           = modIphlpapi.NewProc("GetIpForwardTable")
	procDeleteIpForwardEntry        = modIphlpapi.NewProc("DeleteIpForwardEntry")
	procConvertInterfaceIndexToLuid = modIphlpapi.NewProc("ConvertInterfaceIndexToLuid")
	procConvertInterfaceLuidToIndex = modIphlpapi.NewProc("ConvertInterfaceLuidToIndex")
	procConvertInterfaceLuidToGuid  = modIphlpapi.NewProc("ConvertInterfaceLuidToGuid")
	procInitializeUnicastIpAddress  = modIphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddressEntry = modIphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteUnicastIpAddressEntry = modIphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procInitializeIpForwardEntry    = modIphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2       = modIphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2       = modIphlpapi.NewProc("DeleteIpForwardEntry2")
	procGetIpInterfaceEntry         = modIphlpapi.NewProc("GetIpInterfaceEntry")
	procSetIpInterfaceEntry         = modIphlpapi.NewProc("SetIpInterfaceEntry")
	procSetsockopt                  = modWs2_32.NewProc("setsockopt")

	procSetupDiGetClassDevsW          = modSetupapi.NewProc("SetupDiGetClassDevsW")
	procSetupDiDestroyDeviceInfoList  = modSetupapi.NewProc("SetupDiDestroyDeviceInfoList")
	procSetupDiEnumDeviceInfo         = modSetupapi.NewProc("SetupDiEnumDeviceInfo")
	procSetupDiGetDeviceRegistryPropW = modSetupapi.NewProc("SetupDiGetDeviceRegistryPropertyW")
	procSetupDiGetDeviceInstanceIdW   = modSetupapi.NewProc("SetupDiGetDeviceInstanceIdW")
	procSetupDiCallClassInstaller     = modSetupapi.NewProc("SetupDiCallClassInstaller")
)

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

type spDevInfoData struct {
	cbSize    uint32
	classGuid windows.GUID
	devInst   uint32
	reserved  uintptr
}

const physIfCacheTTL = 10 * time.Second

// SetPhysicalInterfaceIndex records the active physical NIC interface index for DialPhysical.
func SetPhysicalInterfaceIndex(ifIndex uint32) {
	physIfIndex.Store(ifIndex)
	if ifIndex != 0 {
		physIfUpdatedNano.Store(time.Now().UnixNano())
	} else {
		physIfUpdatedNano.Store(0)
	}
}

// GetPhysicalInterfaceIndex returns the configured physical NIC interface index.
func GetPhysicalInterfaceIndex() uint32 {
	return physIfIndex.Load()
}

// ShouldDialPhysical reports whether DialPhysicalOrDirect should bind via tun.DialPhysical.
func ShouldDialPhysical() bool {
	return GetPhysicalInterfaceIndex() != 0
}

// HasSocketProtectFunc reports false on Windows because physical routing uses IP_UNICAST_IF bindings.
func HasSocketProtectFunc() bool {
	return false
}

// ResolvePhysicalInterfaceIndex returns the cached physical NIC interface index or discovers it
// from the Windows IPv4 routing table when absent or stale.
func ResolvePhysicalInterfaceIndex() uint32 {
	return resolvePhysicalInterfaceIndex(false)
}

func resolvePhysicalInterfaceIndex(force bool) uint32 {
	idx := physIfIndex.Load()
	ts := physIfUpdatedNano.Load()
	if !force && idx != 0 && ts > 0 && time.Since(time.Unix(0, ts)) < physIfCacheTTL {
		return idx
	}

	physRefreshMu.Lock()
	defer physRefreshMu.Unlock()

	idx = physIfIndex.Load()
	ts = physIfUpdatedNano.Load()
	if !force && idx != 0 && ts > 0 && time.Since(time.Unix(0, ts)) < physIfCacheTTL {
		return idx
	}

	if _, newIdx, err := GetPhysicalDefaultGateway(); err == nil && newIdx != 0 {
		SetPhysicalInterfaceIndex(newIdx)
		return newIdx
	}
	return physIfIndex.Load()
}

// SetTunInterfaceIndex records the active TUN adapter interface index so gateway discovery skips it.
func SetTunInterfaceIndex(ifIndex uint32) {
	tunIfIndex.Store(ifIndex)
}

// GetTunInterfaceIndex returns the active TUN adapter interface index.
func GetTunInterfaceIndex() uint32 {
	return tunIfIndex.Load()
}

func ipv4FromDWORD(v uint32) net.IP {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3]).To4()
}

func dwordFromIPv4(ip net.IP) uint32 {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0
	}
	return binary.NativeEndian.Uint32(ip4)
}

func fetchIPv4ForwardTable(sorted bool) ([]mibIPForwardRow, error) {
	if err := procGetIpForwardTable.Find(); err != nil {
		return nil, err
	}
	orderFlag := uintptr(0)
	if sorted {
		orderFlag = 1
	}

	var size uint32
	var sizePinner runtime.Pinner
	sizePinner.Pin(&size)
	ret, _, _ := procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), orderFlag)
	sizePinner.Unpin()
	if ret != errorInsufficientBuffer && ret != 0 {
		return nil, fmt.Errorf("GetIpForwardTable size query failed: %d", ret)
	}
	if size < 4 {
		return nil, errors.New("GetIpForwardTable returned empty buffer")
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()

	for attempt := 0; attempt < 5; attempt++ {
		if size < 4 {
			return nil, errors.New("GetIpForwardTable returned empty buffer")
		}
		words := make([]uint64, (size+7)/8)
		if len(words) == 0 {
			return nil, errors.New("GetIpForwardTable returned empty buffer")
		}
		pinner.Unpin()
		pinner.Pin(&words[0])
		pinner.Pin(&size)
		ret, _, _ = procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&words[0])), uintptr(unsafe.Pointer(&size)), orderFlag)
		if ret == 0 {
			byteLen := uintptr(len(words) * 8)
			if byteLen < 4 {
				return nil, nil
			}
			numEntries := *(*uint32)(unsafe.Pointer(&words[0]))
			rowSize := unsafe.Sizeof(mibIPForwardRow{})
			maxRows := (byteLen - 4) / rowSize
			if uintptr(numEntries) > maxRows {
				numEntries = uint32(maxRows)
			}
			rows := make([]mibIPForwardRow, numEntries)
			base := unsafe.Add(unsafe.Pointer(&words[0]), 4)
			for i := uint32(0); i < numEntries; i++ {
				rows[i] = *(*mibIPForwardRow)(unsafe.Add(base, uintptr(i)*rowSize))
			}
			return rows, nil
		}
		if ret != errorInsufficientBuffer || attempt == 4 {
			return nil, fmt.Errorf("GetIpForwardTable failed: %d", ret)
		}
	}
	return nil, errors.New("GetIpForwardTable failed after retries")
}

// GetPhysicalDefaultGateway queries the Windows IPv4 routing table and returns the lowest-metric
// physical default gateway IP and its interface index, skipping any active ewwo-tun interface.
func GetPhysicalDefaultGateway() (net.IP, uint32, error) {
	rows, err := fetchIPv4ForwardTable(true)
	if err != nil {
		return nil, 0, err
	}

	skipTun := tunIfIndex.Load()
	virtualIndices := collectVirtualTunnelInterfaceIndices()
	var (
		bestGW        net.IP
		bestIf        uint32
		bestMetric    uint32 = ^uint32(0)
		anyBestGW     net.IP
		anyBestIf     uint32
		anyBestMetric uint32 = ^uint32(0)
	)

	for i := range rows {
		row := &rows[i]
		if row.ForwardDest != 0 || row.ForwardMask != 0 {
			continue
		}
		if skipTun != 0 && row.ForwardIfIndex == skipTun {
			continue
		}
		if row.ForwardIfIndex == 0 {
			continue
		}
		gw := ipv4FromDWORD(row.ForwardNextHop)
		if gw == nil || gw.IsUnspecified() || gw.IsLoopback() {
			continue
		}
		// Never treat EwwoNet's 198.18.0.0/16 TUN subnet as physical gateway.
		if gw[0] == 198 && gw[1] == 18 {
			continue
		}
		if row.ForwardMetric1 < anyBestMetric {
			anyBestMetric = row.ForwardMetric1
			anyBestGW = gw
			anyBestIf = row.ForwardIfIndex
		}
		if virtualIndices[row.ForwardIfIndex] {
			continue
		}
		if row.ForwardMetric1 < bestMetric {
			bestMetric = row.ForwardMetric1
			bestGW = gw
			bestIf = row.ForwardIfIndex
		}
	}

	if bestIf != 0 && bestGW != nil {
		return bestGW, bestIf, nil
	}
	if anyBestIf != 0 && anyBestGW != nil {
		return anyBestGW, anyBestIf, nil
	}

	// Fallback to GetBestInterface for 1.1.1.1 if no explicit 0.0.0.0/0 gateway row matched.
	if err := procGetBestInterface.Find(); err == nil {
		dest := dwordFromIPv4(net.IPv4(1, 1, 1, 1))
		var idx uint32
		var idxPinner runtime.Pinner
		idxPinner.Pin(&idx)
		r, _, _ := procGetBestInterface.Call(uintptr(dest), uintptr(unsafe.Pointer(&idx)))
		idxPinner.Unpin()
		if r == 0 && idx != 0 && idx != skipTun && !virtualIndices[idx] {
			// Scan the routing table we already fetched for a real next-hop gateway on idx.
			var fallbackGW net.IP
			var fallbackMetric uint32 = ^uint32(0)
			for i := range rows {
				row := &rows[i]
				if row.ForwardIfIndex != idx {
					continue
				}
				gw := ipv4FromDWORD(row.ForwardNextHop)
				if gw == nil || gw.IsUnspecified() || gw.IsLoopback() || (gw[0] == 198 && gw[1] == 18) {
					continue
				}
				if row.ForwardMetric1 < fallbackMetric {
					fallbackMetric = row.ForwardMetric1
					fallbackGW = gw
				}
			}
			if fallbackGW != nil {
				return fallbackGW, idx, nil
			}
			return net.IPv4zero, idx, nil
		}
	}

	return nil, 0, errors.New("no physical IPv4 default gateway found")
}

func isVirtualTunnelInterfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, kw := range []string{
		"ewwo-tun", "neko-tun", "sing-tun", "singbox", "sing-box",
		"wintun", "wireguard", "amnezia", "clash", "mihomo",
		"tailscale", "zerotier", "proton", "mullvad", "nordlynx",
		"tap-windows", "vethernet", "radmin", "hamachi",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return strings.HasPrefix(lower, "tun") || strings.HasSuffix(lower, "-tun") || strings.HasPrefix(lower, "wg")
}

func collectVirtualTunnelInterfaceIndices() map[uint32]bool {
	out := make(map[uint32]bool)
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if ifc.Index <= 0 {
			continue
		}
		if ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagPointToPoint != 0 || ifc.Flags&net.FlagBroadcast == 0 || isVirtualTunnelInterfaceName(ifc.Name) {
			out[uint32(ifc.Index)] = true
		}
	}
	return out
}

func dialPhysicalWithIndex(ctx context.Context, network, addr string, ifIndex uint32) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(netw, address string, c syscall.RawConn) error {
			if ifIndex == 0 {
				return nil
			}
			host, _, splitErr := net.SplitHostPort(address)
			if splitErr == nil {
				if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
					return nil
				}
			}
			var sockErr error
			ctrlErr := c.Control(func(fd uintptr) {
				sockErr = bindSocketToInterface(fd, netw, ifIndex)
			})
			if ctrlErr != nil {
				return ctrlErr
			}
			return sockErr
		},
	}
	return d.DialContext(ctx, network, addr)
}

// DialPhysical dials network/addr directly over the physical NIC using ws2_32.dll IP_UNICAST_IF,
// refreshing the cached physical interface index periodically or upon dial failure so outbound proxy
// and direct traffic never loops back into ewwo-tun.
func DialPhysical(ctx context.Context, network, addr string) (net.Conn, error) {
	ifIndex := resolvePhysicalInterfaceIndex(false)
	conn, err := dialPhysicalWithIndex(ctx, network, addr, ifIndex)
	if err == nil {
		return conn, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, err
	}
	if refreshed := resolvePhysicalInterfaceIndex(true); refreshed != 0 && refreshed != ifIndex {
		if retryConn, retryErr := dialPhysicalWithIndex(ctx, network, addr, refreshed); retryErr == nil {
			return retryConn, nil
		}
	}
	return nil, err
}

// ListenPacketPhysical opens a UDP PacketConn bound to the physical NIC via ws2_32.dll
// IP_UNICAST_IF / IPV6_UNICAST_IF so outbound UDP proxy traffic never loops back into ewwo-tun.
func ListenPacketPhysical(ctx context.Context, network string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	netw := strings.ToLower(strings.TrimSpace(network))
	switch netw {
	case "":
		netw = "udp"
	case "udp", "udp4", "udp6":
	default:
		netw = "udp4"
	}

	ifIndex := resolvePhysicalInterfaceIndex(false)
	// Never silently fall back into an unbound socket while ewwo-tun owns the default route.
	if ifIndex == 0 && tunIfIndex.Load() != 0 {
		return nil, errors.New("no physical interface available while TUN is active")
	}

	listenWithIndex := func(idx uint32) (net.PacketConn, error) {
		lc := net.ListenConfig{
			Control: func(ctrlNet, address string, c syscall.RawConn) error {
				if idx == 0 {
					return nil
				}
				var sockErr error
				ctrlErr := c.Control(func(fd uintptr) {
					sockErr = bindSocketToInterfaceMode(fd, ctrlNet, idx, netw == "udp")
				})
				if ctrlErr != nil {
					return ctrlErr
				}
				return sockErr
			},
		}
		return lc.ListenPacket(ctx, netw, ":0")
	}

	pc, err := listenWithIndex(ifIndex)
	if err == nil {
		return pc, nil
	}
	if ctx.Err() == nil {
		if refreshed := resolvePhysicalInterfaceIndex(true); refreshed != 0 && refreshed != ifIndex {
			if retryPC, retryErr := listenWithIndex(refreshed); retryErr == nil {
				return retryPC, nil
			}
		}
	}
	return nil, err
}

// ListenLANPacketPhysical opens an IPv4 UDP PacketConn bound to the physical NIC with
// IP_UNICAST_IF, SO_BROADCAST, and IP_MULTICAST_IF so router DNS, LLMNR, mDNS, and NetBIOS
// queries always traverse the physical LAN interface rather than ewwo-tun.
func ListenLANPacketPhysical(ctx context.Context, network string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ifIndex := resolvePhysicalInterfaceIndex(false)
	if ifIndex == 0 && tunIfIndex.Load() != 0 {
		return nil, errors.New("no physical interface available for LAN packet")
	}

	localIP, _ := physicalIPv4AndBroadcast(ifIndex)
	lc := net.ListenConfig{
		Control: func(ctrlNet, address string, c syscall.RawConn) error {
			var sockErr error
			ctrlErr := c.Control(func(fd uintptr) {
				if ifIndex != 0 {
					if err := bindSocketToInterface(fd, "udp4", ifIndex); err != nil {
						sockErr = err
						return
					}
				}
				sockErr = configureLANBroadcastAndMulticast(fd, ifIndex, localIP)
			})
			if ctrlErr != nil {
				return ctrlErr
			}
			return sockErr
		},
	}
	return lc.ListenPacket(ctx, "udp4", ":0")
}

// GetPhysicalLANEndpoints inspects the active physical interface and returns LAN DNS servers
// (including the physical gateway), local IPv4 address, and subnet broadcast address.
func GetPhysicalLANEndpoints() (dnsServers []string, localIP net.IP, broadcastIP net.IP) {
	gw, ifIndex, err := GetPhysicalDefaultGateway()
	if err != nil || ifIndex == 0 {
		ifIndex = physIfIndex.Load()
	}
	if ifIndex == 0 {
		return nil, nil, nil
	}

	localIP, broadcastIP = physicalIPv4AndBroadcast(ifIndex)

	seen := make(map[string]struct{})
	addDNS := func(raw string) {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ' ' || r == ',' || r == ';' || r == '\t'
		}) {
			ip := net.ParseIP(strings.TrimSpace(tok))
			if ip == nil {
				continue
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
				continue
			}
			if ip4[0] == 198 && ip4[1] == 18 {
				continue
			}
			addr := net.JoinHostPort(ip4.String(), "53")
			if _, ok := seen[addr]; !ok {
				seen[addr] = struct{}{}
				dnsServers = append(dnsServers, addr)
			}
		}
	}

	if guidStr := interfaceGUIDByIndex(ifIndex); guidStr != "" {
		keyPath := tcpipInterfacesKeyPath + `\` + guidStr
		if k, openErr := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE); openErr == nil {
			ns, _, _ := k.GetStringValue("NameServer")
			dhcpNS, _, _ := k.GetStringValue("DhcpNameServer")
			_ = k.Close()
			addDNS(ns)
			addDNS(dhcpNS)
		}
	}
	if gw4 := gw.To4(); gw4 != nil && !gw4.IsUnspecified() {
		addDNS(gw4.String())
	}
	return dnsServers, localIP, broadcastIP
}

func physicalIPv4AndBroadcast(ifIndex uint32) (net.IP, net.IP) {
	if ifIndex == 0 {
		return nil, nil
	}
	iface, err := net.InterfaceByIndex(int(ifIndex))
	if err != nil {
		return nil, nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, nil
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet == nil {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
			continue
		}
		if ip4[0] == 198 && ip4[1] == 18 {
			continue
		}
		mask := ipNet.Mask
		if len(mask) == 16 {
			mask = mask[12:]
		}
		var bcast net.IP
		if len(mask) == 4 {
			b := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				b[i] = ip4[i] | ^mask[i]
			}
			bcast = b
		}
		return ip4, bcast
	}
	return nil, nil
}

func interfaceGUIDByIndex(ifIndex uint32) string {
	if ifIndex == 0 || procConvertInterfaceIndexToLuid.Find() != nil || procConvertInterfaceLuidToGuid.Find() != nil {
		return ""
	}
	var luid uint64
	if r, _, _ := procConvertInterfaceIndexToLuid.Call(uintptr(ifIndex), uintptr(unsafe.Pointer(&luid))); r != 0 || luid == 0 {
		return ""
	}
	var guid windows.GUID
	if r, _, _ := procConvertInterfaceLuidToGuid.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&guid))); r != 0 || guid == (windows.GUID{}) {
		return ""
	}
	return guid.String()
}

func configureLANBroadcastAndMulticast(fd uintptr, ifIndex uint32, localIP net.IP) error {
	if err := procSetsockopt.Find(); err != nil {
		return err
	}
	bcastFlag := int32(1)
	r0, _, e1 := procSetsockopt.Call(
		fd,
		solSocket,
		soBroadcast,
		uintptr(unsafe.Pointer(&bcastFlag)),
		unsafe.Sizeof(bcastFlag),
	)
	if int32(r0) == -1 {
		return fmt.Errorf("setsockopt SO_BROADCAST: %w", e1)
	}

	var mcastIF [4]byte
	if ip4 := localIP.To4(); ip4 != nil {
		copy(mcastIF[:], ip4)
	} else if ifIndex != 0 {
		binary.BigEndian.PutUint32(mcastIF[:], ifIndex)
	} else {
		return nil
	}
	r1, _, e2 := procSetsockopt.Call(
		fd,
		ipProtoIP,
		ipMulticastIF,
		uintptr(unsafe.Pointer(&mcastIF[0])),
		uintptr(len(mcastIF)),
	)
	if int32(r1) == -1 {
		return fmt.Errorf("setsockopt IP_MULTICAST_IF(%d): %w", ifIndex, e2)
	}
	return nil
}

func bindSocketToInterface(fd uintptr, network string, ifIndex uint32) error {
	return bindSocketToInterfaceMode(fd, network, ifIndex, false)
}

func bindSocketToInterfaceMode(fd uintptr, network string, ifIndex uint32, dualStack bool) error {
	if err := procSetsockopt.Find(); err != nil {
		return err
	}
	bindIPv6 := func() error {
		val := ifIndex // Windows IPV6_UNICAST_IF uses host byte order.
		r0, _, e1 := procSetsockopt.Call(
			fd,
			ipProtoIPv6,
			ipv6UnicastIF,
			uintptr(unsafe.Pointer(&val)),
			unsafe.Sizeof(val),
		)
		if int32(r0) == -1 {
			return fmt.Errorf("setsockopt IPV6_UNICAST_IF(%d): %w", ifIndex, e1)
		}
		return nil
	}
	bindIPv4 := func() error {
		// Windows IP_UNICAST_IF expects interface index in network byte order (big-endian).
		var netOrder [4]byte
		binary.BigEndian.PutUint32(netOrder[:], ifIndex)
		r0, _, e1 := procSetsockopt.Call(
			fd,
			ipProtoIP,
			ipUnicastIF,
			uintptr(unsafe.Pointer(&netOrder[0])),
			uintptr(len(netOrder)),
		)
		if int32(r0) == -1 {
			return fmt.Errorf("setsockopt IP_UNICAST_IF(%d): %w", ifIndex, e1)
		}
		return nil
	}

	if strings.HasSuffix(network, "6") {
		err6 := bindIPv6()
		if dualStack {
			err4 := bindIPv4()
			if err4 == nil || err6 == nil {
				return nil
			}
			return err4
		}
		return err6
	}
	return bindIPv4()
}

// BindPacketConnToPhysicalNIC binds a raw Windows socket handle (UDP/TCP) to the active
// physical NIC using IP_UNICAST_IF / IPV6_UNICAST_IF so outbound traffic bypasses ewwo-tun.
func BindPacketConnToPhysicalNIC(fd uintptr, network string) error {
	ifIndex := resolvePhysicalInterfaceIndex(false)
	if ifIndex == 0 {
		if tunIfIndex.Load() != 0 {
			return errors.New("no physical interface available while TUN is active")
		}
		return nil
	}

	netw := strings.ToLower(strings.TrimSpace(network))
	dualStack := false
	switch netw {
	case "", "udp", "tcp":
		netw = "udp6"
		dualStack = true
	case "udp4", "udp6", "tcp4", "tcp6":
	default:
		netw = "udp4"
	}
	return bindSocketToInterfaceMode(fd, netw, ifIndex, dualStack)
}

// BindSocketControlPhysical binds a syscall.RawConn socket directly to the active physical NIC
// using ws2_32.dll IP_UNICAST_IF / IPV6_UNICAST_IF.
func BindSocketControlPhysical(network string, c syscall.RawConn) error {
	if c == nil {
		return errors.New("nil RawConn")
	}
	var sockErr error
	if ctrlErr := c.Control(func(fd uintptr) {
		sockErr = BindPacketConnToPhysicalNIC(fd, network)
	}); ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}

// BindSocketControl returns a net.Dialer / net.ListenConfig Control hook that binds outbound
// sockets to the active physical NIC while leaving loopback targets unbound.
func BindSocketControl(ctx context.Context) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if host, _, splitErr := net.SplitHostPort(address); splitErr == nil {
			if ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]")); ip != nil && ip.IsLoopback() {
				return nil
			}
		}
		return BindSocketControlPhysical(network, c)
	}
}

// IsProtectedVPNAdapter returns true if adapterName belongs to another VPN product that must NEVER be touched.
func IsProtectedVPNAdapter(adapterName string) bool {
	lower := strings.ToLower(strings.TrimSpace(adapterName))
	if lower == "" {
		return false
	}
	for _, kw := range protectedVPNKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// IsEwwoAdapterOnly returns true strictly for EwwoNet's own TUN adapters while protecting all other VPNs.
func IsEwwoAdapterOnly(adapterName string) bool {
	lower := strings.ToLower(strings.TrimSpace(adapterName))
	if !strings.Contains(lower, "ewwo") {
		return false
	}
	return !IsProtectedVPNAdapter(lower)
}

// isEwwoNetworkListProfile returns true strictly for Windows NetworkList Profiles or Signatures
// whose ProfileName or Description starts with "ewwo-tun" or "EwwoNet" (case-insensitive),
// while protecting all third-party VPN profiles.
func isEwwoNetworkListProfile(profileName, description string) bool {
	if IsProtectedVPNAdapter(profileName) || IsProtectedVPNAdapter(description) {
		return false
	}
	for _, candidate := range []string{profileName, description} {
		lower := strings.ToLower(strings.TrimSpace(candidate))
		if lower == "" {
			continue
		}
		if strings.HasPrefix(lower, "ewwo-tun") || strings.HasPrefix(lower, "ewwonet") {
			return true
		}
	}
	return false
}

// shouldCleanupPnPAdapter evaluates PnP friendly name, description, and NetCfg interface alias
// using IsEwwoAdapterOnly while never matching any protected third-party VPN adapter.
func shouldCleanupPnPAdapter(friendly, desc, connAlias string) bool {
	if IsProtectedVPNAdapter(friendly) || IsProtectedVPNAdapter(desc) || IsProtectedVPNAdapter(connAlias) {
		return false
	}
	return IsEwwoAdapterOnly(friendly) || IsEwwoAdapterOnly(desc) || IsEwwoAdapterOnly(connAlias)
}

// wintunDLL holds dynamically resolved wintun.dll entry points.
type wintunDLL struct {
	mu     sync.Mutex
	loaded bool
	handle windows.Handle
	path   string

	createAdapter        uintptr
	openAdapter          uintptr
	closeAdapter         uintptr
	deleteDriver         uintptr
	getAdapterLUID       uintptr
	getRunningVersion    uintptr
	startSession         uintptr
	endSession           uintptr
	getReadWaitEvent     uintptr
	receivePacket        uintptr
	releaseReceivePacket uintptr
	allocateSendPacket   uintptr
	sendPacket           uintptr
}

var wtDLL wintunDLL

func findWintunDLLPath() (string, error) {
	candidates := make([]string, 0, 8)
	if exePath, err := os.Executable(); err == nil && exePath != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(exePath), wintunDLLName))
	}
	if wd, err := os.Getwd(); err == nil && wd != "" {
		candidates = append(candidates, filepath.Join(wd, wintunDLLName))
		candidates = append(candidates, filepath.Join(wd, "assets", wintunDLLName))
		cur := wd
		for i := 0; i < 3; i++ {
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			candidates = append(candidates, filepath.Join(parent, "assets", wintunDLLName))
			cur = parent
		}
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found in executable or working directory", wintunDLLName)
}

func (d *wintunDLL) ensureLoaded() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.loaded {
		return nil
	}

	dllPath, err := findWintunDLLPath()
	if err != nil {
		// Final fallback to standard Windows loader search path.
		h, loadErr := windows.LoadLibrary(wintunDLLName)
		if loadErr != nil {
			return err
		}
		d.handle = h
		d.path = wintunDLLName
	} else {
		h, loadErr := windows.LoadLibrary(dllPath)
		if loadErr != nil {
			return fmt.Errorf("load %s: %w", dllPath, loadErr)
		}
		d.handle = h
		d.path = dllPath
	}

	resolve := func(name string) (uintptr, error) {
		addr, err := windows.GetProcAddress(d.handle, name)
		if err != nil {
			return 0, fmt.Errorf("wintun.dll missing export %s: %w", name, err)
		}
		return addr, nil
	}

	if d.createAdapter, err = resolve("WintunCreateAdapter"); err != nil {
		return err
	}
	if d.openAdapter, err = resolve("WintunOpenAdapter"); err != nil {
		return err
	}
	if d.closeAdapter, err = resolve("WintunCloseAdapter"); err != nil {
		return err
	}
	if d.deleteDriver, err = resolve("WintunDeleteDriver"); err != nil {
		return err
	}
	if d.getAdapterLUID, err = resolve("WintunGetAdapterLUID"); err != nil {
		return err
	}
	if d.getRunningVersion, err = resolve("WintunGetRunningDriverVersion"); err != nil {
		return err
	}
	if d.startSession, err = resolve("WintunStartSession"); err != nil {
		return err
	}
	if d.endSession, err = resolve("WintunEndSession"); err != nil {
		return err
	}
	if d.getReadWaitEvent, err = resolve("WintunGetReadWaitEvent"); err != nil {
		return err
	}
	if d.receivePacket, err = resolve("WintunReceivePacket"); err != nil {
		return err
	}
	if d.releaseReceivePacket, err = resolve("WintunReleaseReceivePacket"); err != nil {
		return err
	}
	if d.allocateSendPacket, err = resolve("WintunAllocateSendPacket"); err != nil {
		return err
	}
	if d.sendPacket, err = resolve("WintunSendPacket"); err != nil {
		return err
	}

	d.loaded = true
	return nil
}

// IsWintunAvailable checks whether wintun.dll is present and loadable.
func IsWintunAvailable() bool {
	return wtDLL.ensureLoaded() == nil
}

// CleanupOrphanedWintunAdapters removes stale ewwo-tun / EwwoNet Tunnel adapters and NetworkList
// profiles left by crashes, strictly ignoring any adapter belonging to neko, sing, wireguard,
// tailscale, amnezia, clash, or proton.
func CleanupOrphanedWintunAdapters() error {
	closeOrphanedWintunHandles()
	removedPnP, err := cleanupOrphanedPnPEwwoAdapters()
	removedProfiles := cleanupEwwoNetworkListProfiles()
	if removedPnP > 0 || removedProfiles > 0 {
		// Give Windows PnP/NLM a brief window to finish releasing the adapter alias.
		time.Sleep(150 * time.Millisecond)
	}
	return err
}

func closeOrphanedWintunHandles() {
	if err := wtDLL.ensureLoaded(); err != nil {
		return
	}

	candidates := []string{TunAdapterName, "ewwo-tun 2", "ewwo-tun #2", "EwwoNet Tunnel"}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if IsEwwoAdapterOnly(iface.Name) {
				candidates = append(candidates, iface.Name)
			}
		}
	}

	seen := make(map[string]struct{}, len(candidates))
	for _, name := range candidates {
		if !IsEwwoAdapterOnly(name) {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(name))
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}

		if name16, convErr := windows.UTF16PtrFromString(name); convErr == nil {
			h, _, _ := syscall.SyscallN(wtDLL.openAdapter, uintptr(unsafe.Pointer(name16)))
			if h != 0 {
				_, _, _ = syscall.SyscallN(wtDLL.closeAdapter, h)
				diag.Log("TUN", "Closed orphaned Wintun adapter %q", name)
			}
		}
	}
}

func loadNetCfgAliasByPnPInstance() map[string]string {
	aliases := make(map[string]string)
	rootKey, err := registry.OpenKey(registry.LOCAL_MACHINE, controlNetworkClassKeyPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return aliases
	}
	defer rootKey.Close()

	subKeys, err := rootKey.ReadSubKeyNames(-1)
	if err != nil {
		return aliases
	}
	for _, sub := range subKeys {
		connPath := controlNetworkClassKeyPath + `\` + sub + `\Connection`
		ck, openErr := registry.OpenKey(registry.LOCAL_MACHINE, connPath, registry.QUERY_VALUE)
		if openErr != nil {
			continue
		}
		name, _, _ := ck.GetStringValue("Name")
		pnpID, _, _ := ck.GetStringValue("PnPInstanceId")
		_ = ck.Close()
		if pnpID != "" && name != "" {
			aliases[strings.ToUpper(strings.TrimSpace(pnpID))] = name
		}
	}
	return aliases
}

func cleanupOrphanedPnPEwwoAdapters() (int, error) {
	if procSetupDiGetClassDevsW.Find() != nil ||
		procSetupDiDestroyDeviceInfoList.Find() != nil ||
		procSetupDiEnumDeviceInfo.Find() != nil ||
		procSetupDiGetDeviceRegistryPropW.Find() != nil ||
		procSetupDiCallClassInstaller.Find() != nil {
		return 0, nil
	}

	// Enumerate all GUID_DEVCLASS_NET devices (flags=0 catches both present and disconnected ghost devices).
	hDevInfo, _, _ := procSetupDiGetClassDevsW.Call(
		uintptr(unsafe.Pointer(&guidDevClassNet)),
		0,
		0,
		0,
	)
	if hDevInfo == 0 || hDevInfo == uintptr(windows.InvalidHandle) {
		return 0, nil
	}
	defer procSetupDiDestroyDeviceInfoList.Call(hDevInfo)

	pnpToAlias := loadNetCfgAliasByPnPInstance()
	ownGUIDUpper := strings.ToUpper(ewwoTunAdapterGUID.String())
	removed := 0

	var devInfo spDevInfoData
	for idx := uint32(0); ; idx++ {
		devInfo = spDevInfoData{cbSize: uint32(unsafe.Sizeof(spDevInfoData{}))}
		ok, _, _ := procSetupDiEnumDeviceInfo.Call(
			hDevInfo,
			uintptr(idx),
			uintptr(unsafe.Pointer(&devInfo)),
		)
		if ok == 0 {
			break
		}

		friendly := queryDeviceRegString(hDevInfo, &devInfo, spdrpFriendlyName)
		desc := queryDeviceRegString(hDevInfo, &devInfo, spdrpDeviceDesc)
		instanceID := queryDeviceInstanceID(hDevInfo, &devInfo)
		connAlias := pnpToAlias[strings.ToUpper(strings.TrimSpace(instanceID))]

		if IsProtectedVPNAdapter(friendly) || IsProtectedVPNAdapter(desc) || IsProtectedVPNAdapter(connAlias) {
			continue
		}
		isOwnGUID := ownGUIDUpper != "" && strings.Contains(strings.ToUpper(instanceID), ownGUIDUpper)
		if !shouldCleanupPnPAdapter(friendly, desc, connAlias) && !isOwnGUID {
			continue
		}

		r, _, _ := procSetupDiCallClassInstaller.Call(
			difRemove,
			hDevInfo,
			uintptr(unsafe.Pointer(&devInfo)),
		)
		if r != 0 {
			removed++
			diag.Log("TUN", "Removed orphaned EwwoNet PnP adapter (alias=%q friendly=%q desc=%q)", connAlias, friendly, desc)
		}
	}
	return removed, nil
}

func cleanupEwwoNetworkListProfiles() int {
	return cleanupNetworkListProfilesInRoot(registry.LOCAL_MACHINE, networkListProfilesKeyPath, networkListUnmanagedKeyPath)
}

func cleanupNetworkListProfilesInRoot(root registry.Key, profilesPath, unmanagedPath string) int {
	removed := 0
	deletedProfileGUIDs := make(map[string]struct{})

	if pk, err := registry.OpenKey(root, profilesPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE); err == nil {
		subKeys, _ := pk.ReadSubKeyNames(-1)
		_ = pk.Close()
		for _, sub := range subKeys {
			fullPath := profilesPath + `\` + sub
			sk, openErr := registry.OpenKey(root, fullPath, registry.QUERY_VALUE)
			if openErr != nil {
				continue
			}
			profileName, _, _ := sk.GetStringValue("ProfileName")
			desc, _, _ := sk.GetStringValue("Description")
			_ = sk.Close()

			if isEwwoNetworkListProfile(profileName, desc) {
				if delErr := deleteRegTree(root, fullPath); delErr == nil {
					deletedProfileGUIDs[strings.ToUpper(strings.TrimSpace(sub))] = struct{}{}
					removed++
					diag.Log("TUN", "Removed stale NetworkList profile %s (ProfileName=%q Description=%q)", sub, profileName, desc)
				}
			}
		}
	}

	if uk, err := registry.OpenKey(root, unmanagedPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE); err == nil {
		subKeys, _ := uk.ReadSubKeyNames(-1)
		_ = uk.Close()
		for _, sub := range subKeys {
			fullPath := unmanagedPath + `\` + sub
			sk, openErr := registry.OpenKey(root, fullPath, registry.QUERY_VALUE)
			if openErr != nil {
				continue
			}
			profileName, _, _ := sk.GetStringValue("ProfileName")
			desc, _, _ := sk.GetStringValue("Description")
			firstNet, _, _ := sk.GetStringValue("FirstNetwork")
			profileGUID, _, _ := sk.GetStringValue("ProfileGuid")
			_ = sk.Close()

			if IsProtectedVPNAdapter(profileName) || IsProtectedVPNAdapter(desc) || IsProtectedVPNAdapter(firstNet) {
				continue
			}
			_, linkedDeleted := deletedProfileGUIDs[strings.ToUpper(strings.TrimSpace(profileGUID))]
			if isEwwoNetworkListProfile(profileName, desc) || isEwwoNetworkListProfile(firstNet, desc) || linkedDeleted {
				if delErr := deleteRegTree(root, fullPath); delErr == nil {
					removed++
					diag.Log("TUN", "Removed stale NetworkList unmanaged signature %s (FirstNetwork=%q Description=%q)", sub, firstNet, desc)
				}
			}
		}
	}

	return removed
}

func deleteRegTree(root registry.Key, path string) error {
	if k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE); err == nil {
		names, _ := k.ReadSubKeyNames(-1)
		_ = k.Close()
		for _, sub := range names {
			_ = deleteRegTree(root, path+`\`+sub)
		}
	}
	return registry.DeleteKey(root, path)
}

func queryDeviceRegString(hDevInfo uintptr, devInfo *spDevInfoData, prop uint32) string {
	var buf [260]uint16
	var regType uint32
	var reqSize uint32
	ok, _, _ := procSetupDiGetDeviceRegistryPropW.Call(
		hDevInfo,
		uintptr(unsafe.Pointer(devInfo)),
		uintptr(prop),
		uintptr(unsafe.Pointer(&regType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&reqSize)),
	)
	if ok == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:])
}

func queryDeviceInstanceID(hDevInfo uintptr, devInfo *spDevInfoData) string {
	if procSetupDiGetDeviceInstanceIdW.Find() != nil {
		return ""
	}
	var buf [260]uint16
	var reqSize uint32
	ok, _, _ := procSetupDiGetDeviceInstanceIdW.Call(
		hDevInfo,
		uintptr(unsafe.Pointer(devInfo)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&reqSize)),
	)
	if ok == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:])
}

// WintunDevice wraps a Windows Wintun virtual network interface, IPv4 configuration, and OS routes.
type WintunDevice struct {
	mu        sync.Mutex
	sessionMu sync.RWMutex
	txMu      sync.Mutex
	rxWG      sync.WaitGroup

	adapterHandle uintptr
	sessionHandle uintptr
	readEvent     windows.Handle
	luid          uint64
	ifIndex       uint32
	mtu           uint32

	tunRoutes    []windows.MibIpForwardRow2
	bypassRoutes []windows.MibIpForwardRow2
	addrRow      *windows.MibUnicastIpAddressRow
	ipv6AddrRow  *windows.MibUnicastIpAddressRow

	stopping atomic.Bool
	closed   atomic.Bool
}

// OpenOrCreateWintun loads wintun.dll, cleans stale ewwo* adapters and NetworkList profiles,
// creates the ephemeral "ewwo-tun" adapter, assigns 198.18.0.2/24, configures static DNS 198.18.0.1,
// sets metric/MTU, and starts a Wintun packet ring session.
func OpenOrCreateWintun(mtu uint32) (*WintunDevice, error) {
	return OpenOrCreateWintunWithContext(context.Background(), mtu)
}

// OpenOrCreateWintunWithContext creates and configures the ephemeral "ewwo-tun" adapter
// using ctx to bound OS configuration subprocesses and abort early on shutdown.
func OpenOrCreateWintunWithContext(ctx context.Context, mtu uint32) (*WintunDevice, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if mtu == 0 {
		mtu = TunDefaultMTU
	}
	if err := wtDLL.ensureLoaded(); err != nil {
		return nil, err
	}

	// Pre-create cleanup strictly removes orphaned ewwo* PnP devices and stale NetworkList entries
	// BEFORE WintunCreateAdapter so Windows creates a clean "ewwo-tun" instead of "ewwo-tun 2".
	_ = CleanupOrphanedWintunAdapters()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	name16, err := windows.UTF16PtrFromString(TunAdapterName)
	if err != nil {
		return nil, err
	}
	type16, err := windows.UTF16PtrFromString(TunTunnelType)
	if err != nil {
		return nil, err
	}

	guidCopy := ewwoTunAdapterGUID
	adapterHandle, _, e1 := syscall.SyscallN(
		wtDLL.createAdapter,
		uintptr(unsafe.Pointer(name16)),
		uintptr(unsafe.Pointer(type16)),
		uintptr(unsafe.Pointer(&guidCopy)),
	)
	if adapterHandle == 0 {
		return nil, fmt.Errorf("WintunCreateAdapter(%q) failed: %w", TunAdapterName, e1)
	}

	cleanupAdapter := true
	defer func() {
		if cleanupAdapter {
			_, _, _ = syscall.SyscallN(wtDLL.closeAdapter, adapterHandle)
		}
	}()

	var luid uint64
	_, _, _ = syscall.SyscallN(wtDLL.getAdapterLUID, adapterHandle, uintptr(unsafe.Pointer(&luid)))
	if luid == 0 {
		return nil, errors.New("WintunGetAdapterLUID returned 0")
	}

	if err := procConvertInterfaceLuidToIndex.Find(); err != nil {
		return nil, err
	}
	var ifIdx uint32
	if r, _, _ := procConvertInterfaceLuidToIndex.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&ifIdx))); r != 0 {
		return nil, fmt.Errorf("ConvertInterfaceLuidToIndex failed: %d", r)
	}

	ifaceAlias := ensureInterfaceAlias(ifIdx, TunAdapterName)

	dev := &WintunDevice{
		adapterHandle: adapterHandle,
		luid:          luid,
		ifIndex:       ifIdx,
		mtu:           mtu,
	}

	if err := dev.configureIPv4Interface(); err != nil {
		return nil, err
	}

	sessionHandle, _, e2 := syscall.SyscallN(wtDLL.startSession, adapterHandle, wintunRingCapacity)
	if sessionHandle == 0 {
		return nil, fmt.Errorf("WintunStartSession failed: %w", e2)
	}
	dev.sessionHandle = sessionHandle

	ev, _, _ := syscall.SyscallN(wtDLL.getReadWaitEvent, sessionHandle)
	dev.readEvent = windows.Handle(ev)

	dev.configureInterfaceDNS(ctx, ifaceAlias)
	if err := ctx.Err(); err != nil {
		cleanupAdapter = false
		_ = dev.Close()
		return nil, err
	}

	SetTunInterfaceIndex(ifIdx)
	cleanupAdapter = false
	diag.Log("TUN", "Created Wintun adapter %q (alias=%q ifIndex=%d ip=%s/%d dns=%s mtu=%d)", TunAdapterName, ifaceAlias, ifIdx, TunIPv4Addr, TunIPv4Prefix, TunIPv4Gateway, mtu)
	return dev, nil
}

func ensureInterfaceAlias(ifIdx uint32, desiredAlias string) string {
	iface, err := net.InterfaceByIndex(int(ifIdx))
	if err != nil {
		diag.Log("TUN", "Interface lookup by index %d warning: %v", ifIdx, err)
		return desiredAlias
	}
	if iface.Name == desiredAlias {
		return iface.Name
	}

	diag.Log("TUN", "Adapter ifIndex=%d created with alias %q; enforcing %q", ifIdx, iface.Name, desiredAlias)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "netsh", "interface", "set", "interface", "name="+iface.Name, "newname="+desiredAlias)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, netshErr := cmd.CombinedOutput(); netshErr != nil {
		diag.Log("TUN", "netsh rename %q -> %q warning: %v (%s)", iface.Name, desiredAlias, netshErr, strings.TrimSpace(string(out)))
	}

	if updated, uErr := net.InterfaceByIndex(int(ifIdx)); uErr == nil && updated.Name == desiredAlias {
		diag.Log("TUN", "Renamed adapter alias to %q via netsh", desiredAlias)
		return updated.Name
	}

	psCtx, psCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer psCancel()
	psScript := fmt.Sprintf("Rename-NetAdapter -InterfaceIndex %d -NewName '%s' -ErrorAction Stop", ifIdx, strings.ReplaceAll(desiredAlias, "'", "''"))
	psCmd := exec.CommandContext(psCtx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psScript)
	psCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, psErr := psCmd.CombinedOutput(); psErr != nil {
		diag.Log("TUN", "Rename-NetAdapter ifIndex=%d -> %q warning: %v (%s)", ifIdx, desiredAlias, psErr, strings.TrimSpace(string(out)))
	}

	if updated, uErr := net.InterfaceByIndex(int(ifIdx)); uErr == nil {
		if updated.Name == desiredAlias {
			diag.Log("TUN", "Renamed adapter alias to %q via Rename-NetAdapter", desiredAlias)
		}
		return updated.Name
	}
	return iface.Name
}

func (d *WintunDevice) interfaceGUIDString() string {
	if procConvertInterfaceLuidToGuid.Find() == nil {
		var guid windows.GUID
		luid := d.luid
		if r, _, _ := procConvertInterfaceLuidToGuid.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&guid))); r == 0 && guid != (windows.GUID{}) {
			return guid.String()
		}
	}
	return ewwoTunAdapterGUID.String()
}

func setInterfaceNameServerInRoot(root registry.Key, interfacesBasePath, guidStr, dnsIP string) error {
	keyPath := interfacesBasePath + `\` + guidStr
	k, _, err := registry.CreateKey(root, keyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open %s: %w", keyPath, err)
	}
	defer k.Close()

	if err := k.SetStringValue("NameServer", dnsIP); err != nil {
		return fmt.Errorf("set NameServer=%s: %w", dnsIP, err)
	}
	return nil
}

func (d *WintunDevice) configureInterfaceDNS(parentCtx context.Context, ifaceAlias string) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	guidStr := d.interfaceGUIDString()
	if err := setInterfaceNameServerInRoot(registry.LOCAL_MACHINE, tcpipInterfacesKeyPath, guidStr, TunIPv4Gateway); err != nil {
		diag.Log("TUN", "Tcpip registry NameServer warning (guid=%s): %v", guidStr, err)
	}
	disableInterfaceNetBIOS(guidStr)

	targetName := strings.TrimSpace(ifaceAlias)
	if targetName == "" {
		targetName = TunAdapterName
	}
	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "netsh", "interface", "ipv4", "set", "dnsservers", "name="+targetName, "static", TunIPv4Gateway, "primary", "validate=no")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := cmd.CombinedOutput(); err != nil {
		diag.Log("TUN", "netsh static DNS warning (interface=%q dns=%s): %v (%s)", targetName, TunIPv4Gateway, err, strings.TrimSpace(string(out)))
	} else {
		diag.Log("TUN", "Configured static IPv4 DNS %s on %q (%s)", TunIPv4Gateway, targetName, guidStr)
	}

	ensureSmartNameResolutionForLAN()

	if parentCtx.Err() != nil {
		return
	}
	// Run synchronously under a bounded 4s timeout tied to parentCtx so SMB bindings are disabled
	// before traffic routes into ewwo-tun without spawning an unmonitored background goroutine.
	escaped := strings.ReplaceAll(targetName, "'", "''")
	psCtx, psCancel := context.WithTimeout(parentCtx, 4*time.Second)
	defer psCancel()
	psCmd := exec.CommandContext(psCtx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf("Disable-NetAdapterBinding -Name '%s' -ComponentID 'ms_msclient','ms_server' -ErrorAction SilentlyContinue", escaped))
	psCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := psCmd.CombinedOutput(); err != nil && parentCtx.Err() == nil {
		diag.Log("TUN", "Disable-NetAdapterBinding warning (%q): %v (%s)", escaped, err, strings.TrimSpace(string(out)))
	}
}

func ensureSmartNameResolutionForLAN() {
	const dnsPolicyPath = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, dnsPolicyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	if val, _, err := k.GetIntegerValue("DisableSmartNameResolution"); err == nil && val != 0 {
		if err := k.SetDWordValue("DisableSmartNameResolution", 0); err == nil {
			diag.Log("DNS", "Cleared DisableSmartNameResolution=1 policy for LAN multi-homed resolution")
		}
	}
}

func disableInterfaceNetBIOS(guidStr string) {
	if strings.TrimSpace(guidStr) == "" {
		return
	}
	keyPath := netbtInterfacesKeyPath + `\Tcpip_` + guidStr
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		diag.Log("TUN", "NetBT registry warning (guid=%s): %v", guidStr, err)
		return
	}
	defer k.Close()
	if err := k.SetDWordValue("NetbiosOptions", 2); err != nil {
		diag.Log("TUN", "Set NetbiosOptions=2 warning (guid=%s): %v", guidStr, err)
	}
}

func (d *WintunDevice) configureIPv4Interface() error {
	for _, proc := range []*windows.LazyProc{
		procInitializeUnicastIpAddress,
		procCreateUnicastIpAddressEntry,
		procGetIpInterfaceEntry,
		procSetIpInterfaceEntry,
	} {
		if err := proc.Find(); err != nil {
			return err
		}
	}

	var addrRow windows.MibUnicastIpAddressRow
	_, _, _ = procInitializeUnicastIpAddress.Call(uintptr(unsafe.Pointer(&addrRow)))
	addrRow.InterfaceLuid = d.luid
	addrRow.InterfaceIndex = d.ifIndex
	addrRow.OnLinkPrefixLength = TunIPv4Prefix
	addrRow.DadState = 4 // IpDadStatePreferred

	ip4 := net.ParseIP(TunIPv4Addr).To4()
	sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&addrRow.Address))
	sa4.Family = windows.AF_INET
	copy(sa4.Addr[:], ip4)

	ret, _, _ := procCreateUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&addrRow)))
	if ret != 0 && uint32(ret) != errorObjectAlreadyExists {
		return fmt.Errorf("CreateUnicastIpAddressEntry(%s/%d) failed: 0x%x", TunIPv4Addr, TunIPv4Prefix, ret)
	}
	d.addrRow = &addrRow

	var ifRow windows.MibIpInterfaceRow
	ifRow.Family = windows.AF_INET
	ifRow.InterfaceLuid = d.luid
	if r, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow))); r == 0 {
		ifRow.SitePrefixLength = 0
		ifRow.UseAutomaticMetric = 0
		ifRow.Metric = 5
		ifRow.NlMtu = d.mtu
		_, _, _ = procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow)))
	}
	return nil
}

// ConfigureRoutes installs 0.0.0.0/1 and 128.0.0.0/1 split default routes via ewwo-tun
// with NextHop 198.18.0.1 (TunIPv4Gateway) so Windows NCSI recognizes an active gateway,
// plus /32 bypass routes for physical gateway and active proxy server IPs via physIfIndex.
func (d *WintunDevice) ConfigureRoutes(physGateway net.IP, physIfIndex uint32, bypassIPs []net.IP) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed.Load() {
		return errors.New("wintun device closed")
	}

	// When physIfIndex != 0, core sockets bind directly to the physical NIC via IP_UNICAST_IF.
	// Purge any stale /32 NetMgmt Metric=1 routes left by older sessions/versions first so apps cannot bypass ewwo-tun.
	osBypassIPs := bypassIPs
	if physIfIndex != 0 {
		deleteStalePhysicalBypassRoutes(physIfIndex, physGateway)
		osBypassIPs = nil
	}
	if err := d.setBypassRoutesLocked(physGateway, physIfIndex, osBypassIPs); err != nil {
		return err
	}

	tunGW := net.ParseIP(TunIPv4Gateway).To4()
	if tunGW == nil {
		return fmt.Errorf("invalid TunIPv4Gateway %q", TunIPv4Gateway)
	}

	splitCIDRs := []struct {
		ip     net.IP
		prefix uint8
	}{
		{net.IPv4(0, 0, 0, 0), 1},
		{net.IPv4(128, 0, 0, 0), 1},
	}

	for _, sc := range splitCIDRs {
		row, err := createIPv4Route(d.luid, d.ifIndex, sc.ip, sc.prefix, tunGW, 5)
		if err != nil {
			d.cleanupRoutesLocked()
			return fmt.Errorf("install TUN route %s/%d: %w", sc.ip, sc.prefix, err)
		}
		d.tunRoutes = append(d.tunRoutes, row)
	}
	deleteInterfaceMulticastRoutes(d.ifIndex)
	d.configureIPv6LeakBlockLocked()
	return nil
}

// deleteInterfaceMulticastRoutes removes Windows auto-created multicast (224.0.0.0/4) and
// limited broadcast (255.255.255.255/32) routes from ewwo-tun so LLMNR/mDNS/NetBIOS
// always stay strictly on the physical LAN interface.
func deleteInterfaceMulticastRoutes(ifIndex uint32) {
	if ifIndex == 0 || procDeleteIpForwardEntry.Find() != nil {
		return
	}
	rows, err := fetchIPv4ForwardTable(false)
	if err != nil {
		return
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	removed := 0
	for i := range rows {
		row := &rows[i]
		if row.ForwardIfIndex != ifIndex {
			continue
		}
		dest := ipv4FromDWORD(row.ForwardDest)
		if dest == nil {
			continue
		}
		if dest.IsMulticast() || dest.Equal(net.IPv4(255, 255, 255, 255)) {
			rowCopy := *row
			pinner.Unpin()
			pinner.Pin(&rowCopy)
			if r, _, _ := procDeleteIpForwardEntry.Call(uintptr(unsafe.Pointer(&rowCopy))); r == 0 {
				removed++
			}
		}
	}
	if removed > 0 {
		diag.Log("TUN", "Removed %d multicast/broadcast routes from ewwo-tun (ifIndex=%d) to preserve LAN/SMB", removed, ifIndex)
	}
}

func isStalePhysicalBypassRow(destIP, maskIP, nextHopIP net.IP, proto, metric, ifaceMetric uint32, physGateway net.IP) bool {
	if proto != 3 { // 3 = MIB_IPPROTO_NETMGMT
		return false
	}
	if metric != 1 && !(ifaceMetric > 0 && metric == 1+ifaceMetric) {
		return false
	}
	m4 := maskIP.To4()
	if m4 == nil || !m4.Equal(net.IPv4(255, 255, 255, 255)) {
		return false
	}
	d4 := destIP.To4()
	nh4 := nextHopIP.To4()
	if d4 == nil || nh4 == nil || d4.Equal(net.IPv4zero) || nh4.Equal(net.IPv4zero) {
		return false
	}
	if d4.IsLoopback() || d4.IsMulticast() || d4.IsLinkLocalUnicast() || d4.IsPrivate() || d4.Equal(net.IPv4bcast) {
		return false
	}
	if d4.Equal(nh4) {
		return false
	}
	if gw4, hasGW := resolveBypassNextHop(physGateway); hasGW {
		if !nh4.Equal(gw4) || d4.Equal(gw4) {
			return false
		}
	}
	return true
}

// deleteStalePhysicalBypassRoutes purges leftover /32 NetMgmt Metric=1 bypass routes from prior
// sessions or pre-2.10.227 versions on the physical NIC now that IP_UNICAST_IF isolates core traffic.
func deleteStalePhysicalBypassRoutes(physIfIndex uint32, physGateway net.IP) {
	if physIfIndex == 0 || procDeleteIpForwardEntry.Find() != nil {
		return
	}
	rows, err := fetchIPv4ForwardTable(false)
	if err != nil {
		return
	}
	var ifaceMetric uint32
	if procGetIpInterfaceEntry.Find() == nil {
		if luid := interfaceLuidFromIndex(physIfIndex); luid != 0 {
			var ifRow windows.MibIpInterfaceRow
			ifRow.Family = windows.AF_INET
			ifRow.InterfaceLuid = luid
			if r, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow))); r == 0 {
				ifaceMetric = ifRow.Metric
			}
		}
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	removed := 0
	for i := range rows {
		row := &rows[i]
		if row.ForwardIfIndex != physIfIndex {
			continue
		}
		dest := ipv4FromDWORD(row.ForwardDest)
		mask := ipv4FromDWORD(row.ForwardMask)
		nh := ipv4FromDWORD(row.ForwardNextHop)
		if !isStalePhysicalBypassRow(dest, mask, nh, row.ForwardProto, row.ForwardMetric1, ifaceMetric, physGateway) {
			continue
		}
		rowCopy := *row
		pinner.Unpin()
		pinner.Pin(&rowCopy)
		if r, _, _ := procDeleteIpForwardEntry.Call(uintptr(unsafe.Pointer(&rowCopy))); r == 0 {
			removed++
		}
	}
	if removed > 0 {
		diag.Log("TUN", "Removed %d stale physical /32 bypass route(s) (ifIndex=%d) from prior sessions", removed, physIfIndex)
	}
}

// UpdateBypassRoutes updates OS bypass state (omitting remote /32 routes when IP_UNICAST_IF is active).
func (d *WintunDevice) UpdateBypassRoutes(physGateway net.IP, physIfIndex uint32, bypassIPs []net.IP) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed.Load() {
		return errors.New("wintun device closed")
	}
	osBypassIPs := bypassIPs
	if physIfIndex != 0 {
		osBypassIPs = nil
	}
	return d.setBypassRoutesLocked(physGateway, physIfIndex, osBypassIPs)
}

type bypassRouteSpec struct {
	dest    net.IP
	nextHop net.IP
}

func interfaceLuidFromIndex(ifIdx uint32) uint64 {
	if ifIdx == 0 || procConvertInterfaceIndexToLuid.Find() != nil {
		return 0
	}
	var luid uint64
	if r, _, _ := procConvertInterfaceIndexToLuid.Call(uintptr(ifIdx), uintptr(unsafe.Pointer(&luid))); r == 0 {
		return luid
	}
	return 0
}

// resolveBypassNextHop validates the physical next-hop IPv4 gateway for remote /32 bypass routes.
// Remote proxy IPs must never be installed with a 0.0.0.0 on-link NextHop (which breaks routing via LAN ARP).
func resolveBypassNextHop(physGateway net.IP) (net.IP, bool) {
	gw4 := physGateway.To4()
	if gw4 == nil || gw4.IsUnspecified() || gw4.IsLoopback() || gw4.IsMulticast() {
		return nil, false
	}
	return gw4, true
}

func planBypassRoutes(physGateway net.IP, bypassIPs []net.IP) []bypassRouteSpec {
	gw4, hasValidGW := resolveBypassNextHop(physGateway)
	if !hasValidGW {
		return nil
	}
	seen := make(map[string]struct{}, len(bypassIPs)+1)
	specs := make([]bypassRouteSpec, 0, len(bypassIPs)+1)
	addIP := func(ip net.IP, nextHop net.IP) {
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsUnspecified() || ip4.IsLoopback() || ip4.IsMulticast() {
			return
		}
		key := ip4.String()
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		nhCopy := make(net.IP, net.IPv4len)
		copy(nhCopy, nextHop.To4())
		destCopy := make(net.IP, net.IPv4len)
		copy(destCopy, ip4)
		specs = append(specs, bypassRouteSpec{dest: destCopy, nextHop: nhCopy})
	}

	addIP(gw4, net.IPv4zero) // physical gateway itself is on-link
	for _, ip := range bypassIPs {
		addIP(ip, gw4)
	}
	return specs
}

type bypassRouteEntry struct {
	ifIndex   uint32
	dest      [4]byte
	prefixLen uint8
	nextHop   [4]byte
}

func planBypassRouteEntries(physGateway net.IP, physIfIndex uint32, bypassIPs []net.IP, includeAGSubnets bool) []bypassRouteEntry {
	if physIfIndex == 0 {
		return nil
	}
	specs := planBypassRoutes(physGateway, bypassIPs)
	if len(specs) == 0 {
		return nil
	}

	entries := make([]bypassRouteEntry, 0, len(specs)+len(AGServerSubnets))
	seen := make(map[bypassRouteEntry]struct{}, len(specs)+len(AGServerSubnets))
	addEntry := func(destIP net.IP, prefixLen uint8, nextHopIP net.IP) {
		d4 := destIP.To4()
		if d4 == nil {
			return
		}
		nh4 := nextHopIP.To4()
		if nh4 == nil {
			nh4 = net.IPv4zero.To4()
		}
		var entry bypassRouteEntry
		entry.ifIndex = physIfIndex
		entry.prefixLen = prefixLen
		copy(entry.dest[:], d4)
		copy(entry.nextHop[:], nh4)
		if _, dup := seen[entry]; dup {
			return
		}
		seen[entry] = struct{}{}
		entries = append(entries, entry)
	}

	for _, spec := range specs {
		addEntry(spec.dest, 32, spec.nextHop)
	}

	if includeAGSubnets {
		if gw4, hasGW := resolveBypassNextHop(physGateway); hasGW {
			for _, sub := range AGServerSubnets {
				subIP := net.ParseIP(sub.IP).To4()
				if subIP == nil {
					continue
				}
				prefixLen := uint8(24)
				if maskIP := net.ParseIP(sub.Mask).To4(); maskIP != nil {
					if ones, bits := net.IPMask(maskIP).Size(); bits == 32 && ones > 0 {
						prefixLen = uint8(ones)
					}
				}
				addEntry(subIP, prefixLen, gw4)
			}
		}
	}
	return entries
}

func bypassRouteEntryFromRow(row windows.MibIpForwardRow2) (bypassRouteEntry, bool) {
	if row.InterfaceIndex == 0 {
		return bypassRouteEntry{}, false
	}
	if row.DestinationPrefix.Prefix.Family != windows.AF_INET || row.NextHop.Family != windows.AF_INET {
		return bypassRouteEntry{}, false
	}
	saDest := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
	saNH := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
	return bypassRouteEntry{
		ifIndex:   row.InterfaceIndex,
		dest:      saDest.Addr,
		prefixLen: row.DestinationPrefix.PrefixLength,
		nextHop:   saNH.Addr,
	}, true
}

func diffBypassRoutes(existing []windows.MibIpForwardRow2, desired []bypassRouteEntry) (keptRows []windows.MibIpForwardRow2, obsoleteRows []windows.MibIpForwardRow2, missing []bypassRouteEntry) {
	desiredSet := make(map[bypassRouteEntry]struct{}, len(desired))
	for _, entry := range desired {
		desiredSet[entry] = struct{}{}
	}

	keptSet := make(map[bypassRouteEntry]struct{}, len(existing))
	for _, row := range existing {
		key, ok := bypassRouteEntryFromRow(row)
		if ok {
			if _, wanted := desiredSet[key]; wanted {
				if _, dup := keptSet[key]; !dup {
					keptSet[key] = struct{}{}
					keptRows = append(keptRows, row)
					continue
				}
			}
		}
		obsoleteRows = append(obsoleteRows, row)
	}

	for _, entry := range desired {
		if _, ok := keptSet[entry]; !ok {
			keptSet[entry] = struct{}{}
			missing = append(missing, entry)
		}
	}
	return keptRows, obsoleteRows, missing
}

func deleteIPv4Routes(rows []windows.MibIpForwardRow2) {
	if len(rows) == 0 || procDeleteIpForwardEntry2.Find() != nil {
		return
	}
	for i := range rows {
		if rows[i].InterfaceLuid == 0 && rows[i].InterfaceIndex != 0 {
			rows[i].InterfaceLuid = interfaceLuidFromIndex(rows[i].InterfaceIndex)
		}
		_, _, _ = procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&rows[i])))
	}
}

func (d *WintunDevice) setBypassRoutesLocked(physGateway net.IP, physIfIndex uint32, bypassIPs []net.IP) error {
	desired := planBypassRouteEntries(physGateway, physIfIndex, bypassIPs, IsExternalAGToolActive())
	if len(desired) == 0 && physIfIndex != 0 && len(bypassIPs) > 0 {
		diag.Log("TUN", "Skipped %d /32 bypass route(s) on ifIndex=%d: physical gateway %v invalid/unspecified", len(bypassIPs), physIfIndex, physGateway)
	}

	keptRows, obsoleteRows, missing := diffBypassRoutes(d.bypassRoutes, desired)
	if len(missing) == 0 && len(obsoleteRows) == 0 {
		return nil
	}

	// Install missing routes FIRST so active connections never lose bypasses mid-transition.
	if len(missing) > 0 && physIfIndex != 0 {
		physLuid := interfaceLuidFromIndex(physIfIndex)
		for _, entry := range missing {
			destIP := net.IPv4(entry.dest[0], entry.dest[1], entry.dest[2], entry.dest[3])
			nextHopIP := net.IPv4(entry.nextHop[0], entry.nextHop[1], entry.nextHop[2], entry.nextHop[3])
			row, err := createIPv4Route(physLuid, physIfIndex, destIP, entry.prefixLen, nextHopIP, 1)
			if err == nil {
				keptRows = append(keptRows, row)
			}
		}
	}

	// Delete obsolete routes ONLY AFTER new routes are installed.
	deleteIPv4Routes(obsoleteRows)

	d.bypassRoutes = keptRows
	return nil
}

func createIPv4Route(luid uint64, ifIndex uint32, dest net.IP, prefixLen uint8, nextHop net.IP, metric uint32) (windows.MibIpForwardRow2, error) {
	var row windows.MibIpForwardRow2
	if err := procInitializeIpForwardEntry.Find(); err != nil {
		return row, err
	}
	if err := procCreateIpForwardEntry2.Find(); err != nil {
		return row, err
	}

	if luid == 0 && ifIndex != 0 {
		luid = interfaceLuidFromIndex(ifIndex)
	}

	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	row.InterfaceIndex = ifIndex
	row.DestinationPrefix.PrefixLength = prefixLen
	row.Metric = metric

	if dest4 := dest.To4(); dest4 != nil {
		sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
		sa.Family = windows.AF_INET
		copy(sa.Addr[:], dest4)
	}
	nh4 := nextHop.To4()
	if nh4 == nil {
		nh4 = net.IPv4zero.To4()
	}
	saNH := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
	saNH.Family = windows.AF_INET
	copy(saNH.Addr[:], nh4)

	ret, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if ret != 0 && uint32(ret) != errorObjectAlreadyExists {
		return row, fmt.Errorf("CreateIpForwardEntry2 returned 0x%x", ret)
	}
	return row, nil
}

type tunIPv6SplitRouteSpec struct {
	cidr      string
	dest      net.IP
	prefixLen uint8
}

func planTunIPv6SplitRoutes() []tunIPv6SplitRouteSpec {
	return []tunIPv6SplitRouteSpec{
		{cidr: "::/1", dest: net.ParseIP("::").To16(), prefixLen: 1},
		{cidr: "8000::/1", dest: net.ParseIP("8000::").To16(), prefixLen: 1},
	}
}

func createIPv6Route(luid uint64, ifIndex uint32, dest net.IP, prefixLen uint8, metric uint32) (windows.MibIpForwardRow2, error) {
	var row windows.MibIpForwardRow2
	if err := procInitializeIpForwardEntry.Find(); err != nil {
		return row, err
	}
	if err := procCreateIpForwardEntry2.Find(); err != nil {
		return row, err
	}
	if luid == 0 && ifIndex != 0 {
		luid = interfaceLuidFromIndex(ifIndex)
	}
	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	row.InterfaceIndex = ifIndex
	row.DestinationPrefix.PrefixLength = prefixLen
	row.Metric = metric

	dest16 := dest.To16()
	if dest16 == nil || dest.To4() != nil {
		return row, fmt.Errorf("invalid IPv6 route destination %v", dest)
	}
	sa := (*windows.RawSockaddrInet6)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
	sa.Family = windows.AF_INET6
	copy(sa.Addr[:], dest16)

	saNH := (*windows.RawSockaddrInet6)(unsafe.Pointer(&row.NextHop))
	saNH.Family = windows.AF_INET6

	ret, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if ret != 0 && uint32(ret) != errorObjectAlreadyExists {
		return row, fmt.Errorf("CreateIpForwardEntry2(v6) returned 0x%x", ret)
	}
	return row, nil
}

func (d *WintunDevice) configureIPv6LeakBlockLocked() {
	if procInitializeUnicastIpAddress.Find() != nil || procCreateUnicastIpAddressEntry.Find() != nil {
		return
	}
	ulaIP := net.ParseIP("fdfe:ed10:9090::2").To16()
	if ulaIP != nil {
		var addrRow windows.MibUnicastIpAddressRow
		_, _, _ = procInitializeUnicastIpAddress.Call(uintptr(unsafe.Pointer(&addrRow)))
		addrRow.InterfaceLuid = d.luid
		addrRow.InterfaceIndex = d.ifIndex
		addrRow.OnLinkPrefixLength = 64
		addrRow.DadState = 4 // IpDadStatePreferred
		sa6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(&addrRow.Address))
		sa6.Family = windows.AF_INET6
		copy(sa6.Addr[:], ulaIP)
		ret, _, _ := procCreateUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&addrRow)))
		if ret == 0 || uint32(ret) == errorObjectAlreadyExists {
			rowCopy := addrRow
			d.ipv6AddrRow = &rowCopy
		} else {
			diag.Log("TUN", "IPv6 ULA assign info (non-fatal): 0x%x", ret)
		}
	}
	var ifRow6 windows.MibIpInterfaceRow
	ifRow6.Family = windows.AF_INET6
	ifRow6.InterfaceLuid = d.luid
	if procGetIpInterfaceEntry.Find() == nil && procSetIpInterfaceEntry.Find() == nil {
		if r, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow6))); r == 0 {
			ifRow6.UseAutomaticMetric = 0
			ifRow6.Metric = 5
			ifRow6.NlMtu = d.mtu
			_, _, _ = procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ifRow6)))
		}
	}
	v6Routes := 0
	for _, spec := range planTunIPv6SplitRoutes() {
		row, err := createIPv6Route(d.luid, d.ifIndex, spec.dest, spec.prefixLen, 5)
		if err != nil {
			diag.Log("TUN", "IPv6 split-route %s warning (non-fatal): %v", spec.cidr, err)
			continue
		}
		d.tunRoutes = append(d.tunRoutes, row)
		v6Routes++
	}
	if v6Routes > 0 {
		diag.Log("TUN", "Installed %d IPv6 anti-leak split routes (::/1, 8000::/1) on ewwo-tun", v6Routes)
	}
}

func (d *WintunDevice) cleanupRoutesLocked() {
	deleteIPv4Routes(d.tunRoutes)
	deleteIPv4Routes(d.bypassRoutes)
	d.tunRoutes = nil
	d.bypassRoutes = nil
}

// wakeReader pulses the Wintun read wait event safely under sessionMu.RLock.
func (d *WintunDevice) wakeReader() {
	if d == nil {
		return
	}
	d.sessionMu.RLock()
	ev := d.readEvent
	closed := d.closed.Load()
	if !closed && ev != 0 {
		_ = windows.SetEvent(ev)
	}
	d.sessionMu.RUnlock()
}

// SignalStop marks the Wintun ring as stopping and wakes any blocked ReceivePacket
// without prematurely freeing sessionHandle while packet reads/writes unwind.
func (d *WintunDevice) SignalStop() {
	if d == nil {
		return
	}
	d.sessionMu.Lock()
	d.stopping.Store(true)
	ev := d.readEvent
	closed := d.closed.Load()
	if !closed && ev != 0 {
		_ = windows.SetEvent(ev)
	}
	d.sessionMu.Unlock()
}

// ReceivePacket blocks until an inbound IP packet is available from Wintun or ctx is cancelled.
func (d *WintunDevice) ReceivePacket(ctx context.Context) ([]byte, error) {
	if d == nil {
		return nil, errors.New("wintun device closed")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	d.sessionMu.RLock()
	if d.stopping.Load() || d.closed.Load() || d.sessionHandle == 0 {
		d.sessionMu.RUnlock()
		return nil, errors.New("wintun device closed")
	}
	d.rxWG.Add(1)
	d.sessionMu.RUnlock()
	defer d.rxWG.Done()

	stopWake := context.AfterFunc(ctx, d.wakeReader)
	defer stopWake()

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		var packetSize uint32
		var r0 uintptr
		var e1 syscall.Errno
		var readEv windows.Handle

		d.sessionMu.RLock()
		if d.stopping.Load() || d.closed.Load() || d.sessionHandle == 0 {
			d.sessionMu.RUnlock()
			return nil, errors.New("wintun device closed")
		}
		sess := d.sessionHandle
		readEv = d.readEvent
		r0, _, e1 = syscall.SyscallN(
			wtDLL.receivePacket,
			sess,
			uintptr(unsafe.Pointer(&packetSize)),
		)
		if r0 != 0 {
			if packetSize == 0 || packetSize > maxWintunPacketSize {
				_, _, _ = syscall.SyscallN(wtDLL.releaseReceivePacket, sess, r0)
				d.sessionMu.RUnlock()
				return nil, fmt.Errorf("WintunReceivePacket: invalid packet size %d", packetSize)
			}
			src := cBufToSlice(r0, int(packetSize))
			out := make([]byte, packetSize)
			copy(out, src)
			_, _, _ = syscall.SyscallN(wtDLL.releaseReceivePacket, sess, r0)
			d.sessionMu.RUnlock()
			return out, nil
		}
		d.sessionMu.RUnlock()

		if e1 != syscall.Errno(errorNoMoreItems) {
			return nil, fmt.Errorf("WintunReceivePacket: %w", e1)
		}
		if d.stopping.Load() || d.closed.Load() {
			return nil, errors.New("wintun device closed")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		// Wait outside sessionMu so SignalStop/Close can acquire sessionMu without stalling on WaitForSingleObject.
		if readEv != 0 {
			_, _ = windows.WaitForSingleObject(readEv, 100)
		} else {
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// SendPacket writes a raw IP packet out through the Wintun ring buffer.
func (d *WintunDevice) SendPacket(pkt []byte) error {
	if d == nil || len(pkt) == 0 {
		return nil
	}
	if len(pkt) > maxWintunPacketSize {
		return fmt.Errorf("WintunSendPacket: packet size %d exceeds max %d", len(pkt), maxWintunPacketSize)
	}
	d.txMu.Lock()
	defer d.txMu.Unlock()

	d.sessionMu.RLock()
	defer d.sessionMu.RUnlock()

	if d.stopping.Load() || d.closed.Load() || d.sessionHandle == 0 {
		return nil
	}
	r0, _, e1 := syscall.SyscallN(
		wtDLL.allocateSendPacket,
		d.sessionHandle,
		uintptr(len(pkt)),
	)
	if r0 == 0 {
		return fmt.Errorf("WintunAllocateSendPacket(%d): %w", len(pkt), e1)
	}
	dst := cBufToSlice(r0, len(pkt))
	copy(dst, pkt)
	_, _, _ = syscall.SyscallN(wtDLL.sendPacket, d.sessionHandle, r0)
	return nil
}

// cBufToSlice views a C-allocated Wintun ring buffer pointer as a byte slice.
// Wintun ring memory is unmanaged OS memory and never moves under Go's GC.
func cBufToSlice(addr uintptr, n int) []byte {
	if addr == 0 || n <= 0 {
		return nil
	}
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&addr)), n)
}

// InterfaceIndex returns the Windows IPv4 interface index of ewwo-tun.
func (d *WintunDevice) InterfaceIndex() uint32 {
	return d.ifIndex
}

// LUID returns the Windows interface LUID of ewwo-tun.
func (d *WintunDevice) LUID() uint64 {
	return d.luid
}

// Close removes installed routes, ends the Wintun session, and closes/deletes the ephemeral adapter.
func (d *WintunDevice) Close() error {
	if d == nil {
		return nil
	}
	if !d.closed.CompareAndSwap(false, true) {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	d.sessionMu.Lock()
	d.stopping.Store(true)
	if d.readEvent != 0 {
		_ = windows.SetEvent(d.readEvent)
	}
	d.sessionMu.Unlock()

	// Wait for all active ReceivePacket loops to unwind before ending the Wintun session.
	d.rxWG.Wait()

	d.cleanupRoutesLocked()

	if d.addrRow != nil && procDeleteUnicastIpAddressEntry.Find() == nil {
		_, _, _ = procDeleteUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(d.addrRow)))
		d.addrRow = nil
	}
	if d.ipv6AddrRow != nil && procDeleteUnicastIpAddressEntry.Find() == nil {
		_, _, _ = procDeleteUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(d.ipv6AddrRow)))
		d.ipv6AddrRow = nil
	}

	d.sessionMu.Lock()
	d.readEvent = 0
	if d.sessionHandle != 0 {
		_, _, _ = syscall.SyscallN(wtDLL.endSession, d.sessionHandle)
		d.sessionHandle = 0
	}
	d.sessionMu.Unlock()

	if d.adapterHandle != 0 {
		_, _, _ = syscall.SyscallN(wtDLL.closeAdapter, d.adapterHandle)
		d.adapterHandle = 0
	}
	if d.ifIndex != 0 {
		tunIfIndex.CompareAndSwap(d.ifIndex, 0)
	}

	diag.Log("TUN", "Closed and removed ephemeral Wintun adapter %q", TunAdapterName)
	return nil
}
