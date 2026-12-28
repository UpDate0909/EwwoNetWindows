//go:build windows

package procmon

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	afINET  = 2
	afINET6 = 23

	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1

	tcpStateClosed    = 1
	tcpStateListen    = 2
	tcpStateSynSent   = 3
	tcpStateSynRcvd   = 4
	tcpStateEstab     = 5
	tcpStateFinWait1  = 6
	tcpStateFinWait2  = 7
	tcpStateCloseWait = 8
	tcpStateClosing   = 9
	tcpStateLastAck   = 10
	tcpStateTimeWait  = 11
	tcpStateDeleteTCB = 12

	th32csSnapProcess = 0x00000002

	errorInsufficientBuffer = 122
	errorMoreData           = 234
	noError                 = 0

	processQueryLimitedInformation = 0x1000

	minSnapshotRefreshInterval = 3 * time.Second
)

var (
	modIphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procGetExtendedTcpTable        = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable        = modIphlpapi.NewProc("GetExtendedUdpTable")
	procCreateToolhelp32Snapshot   = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW            = modKernel32.NewProc("Process32FirstW")
	procProcess32NextW             = modKernel32.NewProc("Process32NextW")
	procOpenProcess                = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procGetProcessTimes            = modKernel32.NewProc("GetProcessTimes")
	procCloseHandle                = modKernel32.NewProc("CloseHandle")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

type mibUDP6RowOwnerPID struct {
	LocalAddr    [16]byte
	LocalScopeID uint32
	LocalPort    uint32
	OwningPID    uint32
}

type processEntry32W struct {
	Size            uint32
	Usage           uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	Threads         uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [260]uint16
}

type pidCacheEntry struct {
	exe          string
	fullPath     string
	creationTime uint64
}

var (
	cacheMu         sync.RWMutex
	refreshMu       sync.Mutex
	pidExeCache     = make(map[uint32]pidCacheEntry)
	lastRefreshTime time.Time
)

func ntohsPort(raw uint32) uint16 {
	p := uint16(raw)
	return (p >> 8) | (p << 8)
}

func tcpStateRank(state uint32) int {
	switch state {
	case tcpStateClosed, tcpStateTimeWait, tcpStateDeleteTCB:
		return 0 // ignore dead/time-wait sockets
	case tcpStateEstab, tcpStateSynSent, tcpStateSynRcvd, tcpStateCloseWait:
		return 3 // active live flows
	case tcpStateFinWait1, tcpStateFinWait2, tcpStateClosing, tcpStateLastAck:
		return 2 // closing flows
	case tcpStateListen:
		return 1 // listening socket fallback
	default:
		return 1
	}
}

func ipv4ToNetDWORD(ip net.IP) uint32 {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0
	}
	return binary.NativeEndian.Uint32(ip4)
}

func fetchExtendedIPTable(proc *syscall.LazyProc, af, tableClass uint32) ([]uint64, bool) {
	if proc == nil || proc.Find() != nil {
		return nil, false
	}

	var size uint32
	var sizePinner runtime.Pinner
	sizePinner.Pin(&size)
	ret, _, _ := proc.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(af),
		uintptr(tableClass),
		0,
	)
	sizePinner.Unpin()
	if (ret != errorInsufficientBuffer && ret != errorMoreData) || size < 4 {
		return nil, false
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()

	for attempt := 0; attempt < 8; attempt++ {
		if size < 4 {
			return nil, false
		}
		// Add generous headroom so bursty cross-process socket churn between probe and fill never starves the call.
		allocSize := size + size/2 + 8192
		if allocSize < size {
			return nil, false
		}
		words := make([]uint64, (allocSize+7)/8)
		if len(words) == 0 {
			return nil, false
		}
		size = allocSize
		pinner.Unpin()
		pinner.Pin(&words[0])
		pinner.Pin(&size)
		ret, _, _ = proc.Call(
			uintptr(unsafe.Pointer(&words[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(af),
			uintptr(tableClass),
			0,
		)
		if ret == noError {
			return words, true
		}
		if (ret != errorInsufficientBuffer && ret != errorMoreData) || attempt == 7 {
			return nil, false
		}
	}
	return nil, false
}

func findTCPOwnerPID(af uint32, localIP net.IP, localPort uint16) uint32 {
	words, ok := fetchExtendedIPTable(procGetExtendedTcpTable, af, tcpTableOwnerPIDAll)
	if !ok || len(words) == 0 {
		return 0
	}
	defer runtime.KeepAlive(words)

	byteLen := uintptr(len(words) * 8)
	if byteLen < 4 {
		return 0
	}

	count := *(*uint32)(unsafe.Pointer(&words[0]))
	base := unsafe.Add(unsafe.Pointer(&words[0]), 4)
	if af == afINET {
		rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
		maxRows := (byteLen - 4) / rowSize
		if uintptr(count) > maxRows {
			count = uint32(maxRows)
		}
		var filterAddr uint32
		hasFilter := false
		if localIP != nil {
			if ip4 := localIP.To4(); ip4 != nil {
				filterAddr = ipv4ToNetDWORD(ip4)
				hasFilter = true
			}
		}

		var bestPID uint32
		bestScore := 0
		for i := uint32(0); i < count; i++ {
			row := (*mibTCPRowOwnerPID)(unsafe.Add(base, uintptr(i)*rowSize))
			if ntohsPort(row.LocalPort) != localPort || row.OwningPID == 0 {
				continue
			}
			rank := tcpStateRank(row.State)
			if rank == 0 {
				continue
			}
			addrMatch := 1
			if hasFilter {
				if row.LocalAddr == filterAddr {
					addrMatch = 2
				} else if row.LocalAddr != 0 {
					continue
				}
			}
			score := rank*10 + addrMatch
			if score > bestScore {
				bestScore = score
				bestPID = row.OwningPID
			}
		}
		return bestPID
	}

	rowSize := unsafe.Sizeof(mibTCP6RowOwnerPID{})
	maxRows := (byteLen - 4) / rowSize
	if uintptr(count) > maxRows {
		count = uint32(maxRows)
	}
	var filter16 [16]byte
	hasFilter := false
	if localIP != nil {
		if ip16 := localIP.To16(); ip16 != nil {
			copy(filter16[:], ip16)
			hasFilter = true
		}
	}
	var zero16 [16]byte

	var bestPID uint32
	bestScore := 0
	for i := uint32(0); i < count; i++ {
		row := (*mibTCP6RowOwnerPID)(unsafe.Add(base, uintptr(i)*rowSize))
		if ntohsPort(row.LocalPort) != localPort || row.OwningPID == 0 {
			continue
		}
		rank := tcpStateRank(row.State)
		if rank == 0 {
			continue
		}
		addrMatch := 1
		if hasFilter {
			if row.LocalAddr == filter16 {
				addrMatch = 2
			} else if row.LocalAddr != zero16 {
				continue
			}
		}
		score := rank*10 + addrMatch
		if score > bestScore {
			bestScore = score
			bestPID = row.OwningPID
		}
	}
	return bestPID
}

func findUDPOwnerPID(af uint32, localIP net.IP, localPort uint16) uint32 {
	words, ok := fetchExtendedIPTable(procGetExtendedUdpTable, af, udpTableOwnerPID)
	if !ok || len(words) == 0 {
		return 0
	}
	defer runtime.KeepAlive(words)

	byteLen := uintptr(len(words) * 8)
	if byteLen < 4 {
		return 0
	}

	count := *(*uint32)(unsafe.Pointer(&words[0]))
	base := unsafe.Add(unsafe.Pointer(&words[0]), 4)
	if af == afINET {
		rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
		maxRows := (byteLen - 4) / rowSize
		if uintptr(count) > maxRows {
			count = uint32(maxRows)
		}
		var filterAddr uint32
		hasFilter := false
		if localIP != nil {
			if ip4 := localIP.To4(); ip4 != nil {
				filterAddr = ipv4ToNetDWORD(ip4)
				hasFilter = true
			}
		}

		var wildcardPID uint32
		for i := uint32(0); i < count; i++ {
			row := (*mibUDPRowOwnerPID)(unsafe.Add(base, uintptr(i)*rowSize))
			if ntohsPort(row.LocalPort) != localPort || row.OwningPID == 0 {
				continue
			}
			if !hasFilter || row.LocalAddr == filterAddr {
				return row.OwningPID
			}
			if row.LocalAddr == 0 && wildcardPID == 0 {
				wildcardPID = row.OwningPID
			}
		}
		return wildcardPID
	}

	rowSize := unsafe.Sizeof(mibUDP6RowOwnerPID{})
	maxRows := (byteLen - 4) / rowSize
	if uintptr(count) > maxRows {
		count = uint32(maxRows)
	}
	var filter16 [16]byte
	hasFilter := false
	if localIP != nil {
		if ip16 := localIP.To16(); ip16 != nil {
			copy(filter16[:], ip16)
			hasFilter = true
		}
	}
	var zero16 [16]byte

	var wildcardPID uint32
	for i := uint32(0); i < count; i++ {
		row := (*mibUDP6RowOwnerPID)(unsafe.Add(base, uintptr(i)*rowSize))
		if ntohsPort(row.LocalPort) != localPort || row.OwningPID == 0 {
			continue
		}
		if !hasFilter || row.LocalAddr == filter16 {
			return row.OwningPID
		}
		if row.LocalAddr == zero16 && wildcardPID == 0 {
			wildcardPID = row.OwningPID
		}
	}
	return wildcardPID
}

func queryProcessCreationTime(h uintptr) uint64 {
	if h == 0 || procGetProcessTimes.Find() != nil {
		return 0
	}
	var createFT, exitFT, kernelFT, userFT syscall.Filetime
	ret, _, _ := procGetProcessTimes.Call(
		h,
		uintptr(unsafe.Pointer(&createFT)),
		uintptr(unsafe.Pointer(&exitFT)),
		uintptr(unsafe.Pointer(&kernelFT)),
		uintptr(unsafe.Pointer(&userFT)),
	)
	if ret == 0 {
		return 0
	}
	return (uint64(createFT.HighDateTime) << 32) | uint64(createFT.LowDateTime)
}

func querySingleProcessMeta(pid uint32) (exe, fullPath string, creationTime uint64) {
	if pid == 0 {
		return "", "", 0
	}
	if pid == 4 {
		return "System", "", 0
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return "", "", 0
	}
	defer procCloseHandle.Call(h)

	creationTime = queryProcessCreationTime(h)

	var buf [520]uint16
	size := uint32(len(buf))
	ret, _, _ := procQueryFullProcessImageNameW.Call(
		h,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if ret == 0 || size == 0 || int(size) > len(buf) {
		return "", "", creationTime
	}
	fullPath = syscall.UTF16ToString(buf[:size])
	return filepath.Base(fullPath), fullPath, creationTime
}

func buildProcessSnapshot() map[uint32]pidCacheEntry {
	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == 0 || snap == uintptr(^uintptr(0)) {
		return nil
	}
	defer procCloseHandle.Call(snap)

	var pe processEntry32W
	pe.Size = uint32(unsafe.Sizeof(pe))

	ret, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&pe)))
	if ret == 0 {
		return nil
	}

	next := make(map[uint32]pidCacheEntry, 128)
	for {
		exe := syscall.UTF16ToString(pe.ExeFile[:])
		if exe != "" {
			next[pe.ProcessID] = pidCacheEntry{exe: exe}
		}
		pe.Size = uint32(unsafe.Sizeof(pe))
		r, _, _ := procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe)))
		if r == 0 {
			break
		}
	}
	return next
}

func maybeRefreshProcessSnapshot() {
	cacheMu.RLock()
	need := time.Since(lastRefreshTime) >= minSnapshotRefreshInterval
	cacheMu.RUnlock()
	if !need {
		return
	}
	if !refreshMu.TryLock() {
		return
	}
	defer refreshMu.Unlock()

	cacheMu.RLock()
	need = time.Since(lastRefreshTime) >= minSnapshotRefreshInterval
	cacheMu.RUnlock()
	if !need {
		return
	}

	next := buildProcessSnapshot()
	if next == nil {
		return
	}

	cacheMu.Lock()
	// Preserve previously recorded creation times and full paths when exe name matches to avoid extra OpenProcess syscalls.
	for pid, entry := range next {
		if prev, ok := pidExeCache[pid]; ok && strings.EqualFold(prev.exe, entry.exe) {
			if prev.creationTime != 0 {
				entry.creationTime = prev.creationTime
			}
			if prev.fullPath != "" {
				entry.fullPath = prev.fullPath
			}
			next[pid] = entry
		}
	}
	pidExeCache = next
	lastRefreshTime = time.Now()
	cacheMu.Unlock()
}

// GetExeByPID resolves a PID to its executable basename using a lock-free snapshot refresh
// and process creation-time verification to eliminate PID reuse bugs.
func GetExeByPID(pid uint32) string {
	exe, _ := GetProcessDetailsByPID(pid)
	return exe
}

// GetProcessDetailsByPID resolves a PID to both its executable basename and full image path
// using a lock-free snapshot refresh and process creation-time verification.
func GetProcessDetailsByPID(pid uint32) (exe, fullPath string) {
	if pid == 0 {
		return "", ""
	}
	if pid == 4 {
		return "System", ""
	}

	maybeRefreshProcessSnapshot()

	cacheMu.RLock()
	entry, ok := pidExeCache[pid]
	cacheMu.RUnlock()

	if ok && entry.exe != "" {
		// Verify creation time against OS to catch rapid PID reuse cleanly.
		if entry.creationTime != 0 {
			h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
			if h != 0 {
				ct := queryProcessCreationTime(h)
				_, _, _ = procCloseHandle.Call(h)
				if ct == 0 || ct == entry.creationTime {
					if entry.fullPath != "" {
						return entry.exe, entry.fullPath
					}
				} else {
					entry.fullPath = ""
				}
			} else if entry.fullPath != "" {
				return entry.exe, entry.fullPath
			}
		}
		if exe, path, ct := querySingleProcessMeta(pid); exe != "" {
			cacheMu.Lock()
			pidExeCache[pid] = pidCacheEntry{exe: exe, fullPath: path, creationTime: ct}
			cacheMu.Unlock()
			return exe, path
		}
		return entry.exe, entry.fullPath
	}

	if exe, path, ct := querySingleProcessMeta(pid); exe != "" {
		cacheMu.Lock()
		pidExeCache[pid] = pidCacheEntry{exe: exe, fullPath: path, creationTime: ct}
		cacheMu.Unlock()
		return exe, path
	}
	return "", ""
}

// GetProcessInfoByPort returns the owning PID and executable name for a local TCP/UDP port.
func GetProcessInfoByPort(proto string, localPort uint16) (uint32, string) {
	return GetProcessInfoByAddr(proto, "", localPort)
}

// GetProcessDetailsByPort returns the owning PID, executable basename, and full image path
// for a local TCP/UDP port.
func GetProcessDetailsByPort(proto string, localPort uint16) (uint32, string, string) {
	return GetProcessDetailsByAddr(proto, "", localPort)
}

// GetProcessInfoByAddr returns the owning PID and executable name filtered by protocol,
// optional local IP family/address, and local port.
func GetProcessInfoByAddr(proto, localIP string, localPort uint16) (uint32, string) {
	pid, exe, _ := GetProcessDetailsByAddr(proto, localIP, localPort)
	return pid, exe
}

// GetProcessDetailsByAddr returns the owning PID, executable basename, and full image path
// filtered by protocol, optional local IP family/address, and local port.
func GetProcessDetailsByAddr(proto, localIP string, localPort uint16) (uint32, string, string) {
	if localPort == 0 {
		return 0, "", ""
	}

	var parsedIP net.IP
	if s := strings.Trim(strings.TrimSpace(localIP), "[]"); s != "" {
		parsedIP = net.ParseIP(s)
	}

	p := strings.ToLower(strings.TrimSpace(proto))
	if parsedIP != nil {
		if parsedIP.To4() != nil {
			if p == "" || p == "tcp" {
				p = "tcp4"
			} else if p == "udp" {
				p = "udp4"
			}
		} else {
			if p == "" || p == "tcp" {
				p = "tcp6"
			} else if p == "udp" {
				p = "udp6"
			}
		}
	}

	var pid uint32
	switch p {
	case "tcp", "":
		pid = findTCPOwnerPID(afINET, parsedIP, localPort)
		if pid == 0 {
			pid = findTCPOwnerPID(afINET6, parsedIP, localPort)
		}
	case "tcp4":
		pid = findTCPOwnerPID(afINET, parsedIP, localPort)
		if pid == 0 && parsedIP != nil {
			// Check dual-stack IPv6 sockets (::ffff:ipv4 or ::) if IPv4 table had no match.
			pid = findTCPOwnerPID(afINET6, parsedIP, localPort)
		}
	case "tcp6":
		pid = findTCPOwnerPID(afINET6, parsedIP, localPort)
	case "udp":
		pid = findUDPOwnerPID(afINET, parsedIP, localPort)
		if pid == 0 {
			pid = findUDPOwnerPID(afINET6, parsedIP, localPort)
		}
	case "udp4":
		pid = findUDPOwnerPID(afINET, parsedIP, localPort)
		if pid == 0 && parsedIP != nil {
			pid = findUDPOwnerPID(afINET6, parsedIP, localPort)
		}
	case "udp6":
		pid = findUDPOwnerPID(afINET6, parsedIP, localPort)
	}

	if pid == 0 {
		return 0, "", ""
	}
	exe, fullPath := GetProcessDetailsByPID(pid)
	return pid, exe, fullPath
}
