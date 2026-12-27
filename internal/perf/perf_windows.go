//go:build windows

package perf

import (
	"net"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32              = windows.NewLazySystemDLL("kernel32.dll")
	modIphlpapi              = windows.NewLazySystemDLL("iphlpapi.dll")
	procGlobalMemoryStatusEx = modKernel32.NewProc("GlobalMemoryStatusEx")
	procGetBestInterface     = modIphlpapi.NewProc("GetBestInterface")
	procGetIfEntry           = modIphlpapi.NewProc("GetIfEntry")
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

// mibIfRow mirrors Win32 MIB_IFROW (fixed non-pointer layout, 860 bytes).
type mibIfRow struct {
	Name            [256]uint16
	Index           uint32
	Type            uint32
	Mtu             uint32
	Speed           uint32
	PhysAddrLen     uint32
	PhysAddr        [8]byte
	AdminStatus     uint32
	OperStatus      uint32
	LastChange      uint32
	InOctets        uint32
	InUcastPkts     uint32
	InNUcastPkts    uint32
	InDiscards      uint32
	InErrors        uint32
	InUnknownProtos uint32
	OutOctets       uint32
	OutUcastPkts    uint32
	OutNUcastPkts   uint32
	OutDiscards     uint32
	OutErrors       uint32
	OutQLen         uint32
	DescrLen        uint32
	Descr           [256]byte
}

// DetectHardware reads real CPU logical count, free/total RAM, active physical NIC, link type, and router gateway RTT via WinAPI.
func DetectHardware(physIfIndex uint32) HardwareSnapshot {
	hw := HardwareSnapshot{
		CPULogical:  runtime.NumCPU(),
		LinkType:    "unknown",
		RouterRTTMS: -1,
	}
	hw.TotalRAMMB, hw.FreeRAMMB = queryMemoryMB()

	gw := ProbeGatewayRTT(physIfIndex, 400*time.Millisecond)
	hw.NICName = gw.NICName
	if gw.LinkType != "" {
		hw.LinkType = gw.LinkType
	}
	hw.RouterGatewayIP = gw.RouterGatewayIP
	hw.RouterRTTMS = gw.RouterRTTMS
	if gw.LinkSpeedMbps > 0 {
		hw.LinkSpeedMbps = gw.LinkSpeedMbps
	} else {
		hw.LinkSpeedMbps = queryInterfaceSpeedMbps(physIfIndex)
	}
	return hw
}

func queryMemoryMB() (totalMB, freeMB uint64) {
	var st memoryStatusEx
	st.Length = uint32(unsafe.Sizeof(st))
	r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&st)))
	if r == 0 {
		return 0, 0
	}
	return st.TotalPhys / (1024 * 1024), st.AvailPhys / (1024 * 1024)
}

func readPhysicalRowSpeedMbps(ifIndex uint32) (uint64, bool) {
	if ifIndex == 0 {
		return 0, false
	}
	var row mibIfRow
	row.Index = ifIndex
	ret, _, _ := procGetIfEntry.Call(uintptr(unsafe.Pointer(&row)))
	if ret != 0 || row.Speed == 0 || row.Speed == 0xFFFFFFFF {
		return 0, false
	}
	// Reject loopback (24) and virtual/tunnel adapters (53 = IF_TYPE_PROP_VIRTUAL, 131 = IF_TYPE_TUNNEL).
	if row.Type == 24 || row.Type == 53 || row.Type == 131 {
		return 0, false
	}
	descLen := int(row.DescrLen)
	if descLen > len(row.Descr) {
		descLen = len(row.Descr)
	}
	if descLen > 0 {
		desc := strings.ToLower(string(row.Descr[:descLen]))
		if isVirtualAdapterName(desc) {
			return 0, false
		}
	}
	mbps := uint64(row.Speed) / 1_000_000
	if mbps == 0 {
		mbps = 1
	}
	return mbps, true
}

func queryInterfaceSpeedMbps(ifIndex uint32) uint64 {
	if ifIndex != 0 {
		if mbps, ok := readPhysicalRowSpeedMbps(ifIndex); ok {
			return mbps
		}
	}
	// Check best route interface (skipped when virtual tunnel adapter is active).
	var bestIdx uint32
	ret, _, _ := procGetBestInterface.Call(uintptr(0x01010101), uintptr(unsafe.Pointer(&bestIdx)))
	if ret == 0 && bestIdx != 0 {
		if mbps, ok := readPhysicalRowSpeedMbps(bestIdx); ok {
			return mbps
		}
	}
	// Fallback: inspect active non-virtual OS interfaces to identify real Ethernet/Wi-Fi link speed.
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	var bestMbps uint64
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		if isVirtualAdapterName(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}
		if mbps, ok := readPhysicalRowSpeedMbps(uint32(iface.Index)); ok && mbps > bestMbps {
			bestMbps = mbps
		}
	}
	return bestMbps
}
