//go:build windows

package perf

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const maxGatewayProbeBudget = 450 * time.Millisecond

var (
	procGetIpForwardTable = modIphlpapi.NewProc("GetIpForwardTable")
	procGetIfEntry2       = modIphlpapi.NewProc("GetIfEntry2")
	procIcmpCreateFile    = modIphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho      = modIphlpapi.NewProc("IcmpSendEcho")
	procIcmpCloseHandle   = modIphlpapi.NewProc("IcmpCloseHandle")
)

type mibIPForwardRow struct {
	ForwardDest, ForwardMask, ForwardPolicy, ForwardNextHop, ForwardIfIndex uint32
	ForwardType, ForwardProto, ForwardAge, ForwardNextHopAS, ForwardMetric1 uint32
	ForwardMetric2, ForwardMetric3, ForwardMetric4, ForwardMetric5          uint32
}

type icmpEchoReply struct {
	Address, Status, RoundTripTime uint32
	DataSize, Reserved             uint16
	Data                           uintptr
	TTL, TOS, Flags, OptionsSize   byte
	OptionsData                    uintptr
}

type physicalNICInfo struct {
	IfIndex   uint32
	Name      string
	LinkType  string
	GW        string
	SpeedMbps uint64
}

// ProbeGatewayRTT detects the active physical network interface, link type, default gateway IP,
// and measures router RTT via ICMP echo (with bounded TCP 80/443/53 fallback) within budget <= 450ms.
func ProbeGatewayRTT(physIfIndex uint32, budget time.Duration) GatewaySpecs {
	if budget <= 0 {
		budget = 400 * time.Millisecond
	} else if budget > maxGatewayProbeBudget {
		budget = maxGatewayProbeBudget
	}
	deadline := time.Now().Add(budget)

	specs := GatewaySpecs{
		LinkType:    "unknown",
		RouterRTTMS: -1,
	}

	nics := readPhysicalAdapters()
	gwIP, gwIdx := selectPhysicalGateway(nics, physIfIndex)

	var active *physicalNICInfo
	for i := range nics {
		if gwIdx != 0 && nics[i].IfIndex == gwIdx {
			active = &nics[i]
			break
		}
	}
	if active == nil && physIfIndex != 0 {
		for i := range nics {
			if nics[i].IfIndex == physIfIndex {
				active = &nics[i]
				break
			}
		}
	}
	if active == nil && len(nics) > 0 {
		active = &nics[0]
	}

	if active != nil {
		specs.IfIndex = active.IfIndex
		specs.NICName = active.Name
		specs.LinkType = active.LinkType
		specs.LinkSpeedMbps = active.SpeedMbps
		if gwIP == "" {
			gwIP = active.GW
		}
	} else if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp != 0 &&
				iface.Flags&net.FlagLoopback == 0 &&
				iface.Flags&net.FlagPointToPoint == 0 &&
				!isVirtualAdapterName(iface.Name) {
				specs.IfIndex = uint32(iface.Index)
				specs.NICName = iface.Name
				specs.LinkType = classifyLinkType(0, 0, iface.Name, "")
				break
			}
		}
	}

	specs.RouterGatewayIP = gwIP
	if gwIP != "" {
		if rem := time.Until(deadline); rem >= 10*time.Millisecond {
			specs.RouterRTTMS = measureRouterRTT(gwIP, rem)
		}
	}
	return specs
}

func readPhysicalAdapters() []physicalNICInfo {
	var size uint32 = 16384
	words := make([]uint64, (size+7)/8)
	flags := uint32(windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST)

	var pinner runtime.Pinner
	defer pinner.Unpin()

	ok := false
	for i := 0; i < 5; i++ {
		if len(words) == 0 {
			return nil
		}
		pinner.Unpin()
		pinner.Pin(&words[0])
		pinner.Pin(&size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&words[0])), &size)
		if err == nil {
			ok = true
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || size == 0 || i == 4 {
			return nil
		}
		words = make([]uint64, (size+7)/8)
	}
	if !ok || len(words) == 0 {
		return nil
	}

	var out []physicalNICInfo
	for cur := (*windows.IpAdapterAddresses)(unsafe.Pointer(&words[0])); cur != nil; cur = cur.Next {
		if cur.OperStatus != windows.IfOperStatusUp ||
			cur.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK ||
			cur.IfType == 53 ||
			cur.IfType == 131 {
			continue
		}
		name := windows.UTF16PtrToString(cur.FriendlyName)
		desc := windows.UTF16PtrToString(cur.Description)
		if isVirtualAdapterName(name, desc) {
			continue
		}

		physMed, tx2, rx2, _ := queryIfEntry2(cur.IfIndex, cur.Luid)
		speedBps := pickValidSpeed(cur.TransmitLinkSpeed, cur.ReceiveLinkSpeed, tx2, rx2)
		var speedMbps uint64
		if speedBps > 0 {
			speedMbps = speedBps / 1_000_000
			if speedMbps == 0 {
				speedMbps = 1
			}
		}

		gwIP := ""
		for gw := cur.FirstGatewayAddress; gw != nil && gwIP == ""; gw = gw.Next {
			if raw := gw.Address.Sockaddr; raw != nil && gw.Address.SockaddrLength >= int32(unsafe.Sizeof(syscall.RawSockaddrInet4{})) && raw.Addr.Family == syscall.AF_INET {
				sa := (*syscall.RawSockaddrInet4)(unsafe.Pointer(raw))
				if ip := net.IPv4(sa.Addr[0], sa.Addr[1], sa.Addr[2], sa.Addr[3]); !isVirtualTunnelIP(ip) {
					gwIP = ip.String()
				}
			}
		}

		out = append(out, physicalNICInfo{
			IfIndex:   cur.IfIndex,
			Name:      name,
			LinkType:  classifyLinkType(cur.IfType, physMed, name, desc),
			GW:        gwIP,
			SpeedMbps: speedMbps,
		})
	}
	return out
}

func queryIfEntry2(ifIndex uint32, luid uint64) (physMedium uint32, txSpeed, rxSpeed uint64, ok bool) {
	if procGetIfEntry2.Find() != nil {
		return 0, 0, 0, false
	}
	// MIB_IF_ROW2 aligned 8-byte buffer (2048 bytes >= 1360): PhysicalMediumType=1140, TxSpeed=1192, RxSpeed=1200.
	row := make([]uint64, 256)
	var pinner runtime.Pinner
	pinner.Pin(&row[0])
	defer pinner.Unpin()

	row[0] = luid
	*(*uint32)(unsafe.Add(unsafe.Pointer(&row[0]), 8)) = ifIndex
	if r1, _, _ := procGetIfEntry2.Call(uintptr(unsafe.Pointer(&row[0]))); r1 != 0 {
		return 0, 0, 0, false
	}
	physMedium = *(*uint32)(unsafe.Add(unsafe.Pointer(&row[0]), 1140))
	txSpeed = *(*uint64)(unsafe.Add(unsafe.Pointer(&row[0]), 1192))
	rxSpeed = *(*uint64)(unsafe.Add(unsafe.Pointer(&row[0]), 1200))
	return physMedium, txSpeed, rxSpeed, true
}

func pickValidSpeed(values ...uint64) uint64 {
	for _, v := range values {
		if v > 0 && v != ^uint64(0) {
			return v
		}
	}
	return 0
}

func selectPhysicalGateway(nics []physicalNICInfo, preferredIfIndex uint32) (string, uint32) {
	if len(nics) == 0 {
		return "", 0
	}
	nicByIdx := make(map[uint32]physicalNICInfo, len(nics))
	for _, n := range nics {
		nicByIdx[n.IfIndex] = n
	}

	var bestGW string
	var bestIdx, bestMetric uint32

	var size uint32
	if procGetIpForwardTable.Find() == nil {
		var sizePinner runtime.Pinner
		sizePinner.Pin(&size)
		r1, _, _ := procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
		sizePinner.Unpin()
		if r1 != 0 && r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			size = 0
		}
	}
	if size >= 4 {
		var pinner runtime.Pinner
		defer pinner.Unpin()
		for attempt := 0; attempt < 4; attempt++ {
			words := make([]uint64, (size+7)/8)
			if len(words) == 0 {
				break
			}
			pinner.Unpin()
			pinner.Pin(&words[0])
			pinner.Pin(&size)
			r2, _, _ := procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&words[0])), uintptr(unsafe.Pointer(&size)), 0)
			if r2 == 0 {
				byteLen := uintptr(len(words) * 8)
				num := *(*uint32)(unsafe.Pointer(&words[0]))
				rowSize := unsafe.Sizeof(mibIPForwardRow{})
				base := unsafe.Add(unsafe.Pointer(&words[0]), 4)
				var prefGW string
				var prefMetric uint32
				for i := uint32(0); i < num && 4+uintptr(i)*rowSize+rowSize <= byteLen; i++ {
					row := (*mibIPForwardRow)(unsafe.Add(base, uintptr(i)*rowSize))
					if _, ok := nicByIdx[row.ForwardIfIndex]; !ok || row.ForwardDest != 0 || row.ForwardMask != 0 {
						continue
					}
					nh := row.ForwardNextHop
					ip := net.IPv4(byte(nh), byte(nh>>8), byte(nh>>16), byte(nh>>24))
					if isVirtualTunnelIP(ip) {
						continue
					}
					ipStr := ip.String()
					if preferredIfIndex != 0 && row.ForwardIfIndex == preferredIfIndex {
						if prefGW == "" || row.ForwardMetric1 < prefMetric {
							prefGW, prefMetric = ipStr, row.ForwardMetric1
						}
					}
					if bestGW == "" || row.ForwardMetric1 < bestMetric {
						bestGW, bestIdx, bestMetric = ipStr, row.ForwardIfIndex, row.ForwardMetric1
					}
				}
				if prefGW != "" {
					return prefGW, preferredIfIndex
				}
				break
			}
			if r2 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size < 4 {
				break
			}
		}
	}

	if preferredIfIndex != 0 {
		if prefNIC, ok := nicByIdx[preferredIfIndex]; ok && prefNIC.GW != "" {
			return prefNIC.GW, prefNIC.IfIndex
		}
	}
	if bestGW != "" {
		return bestGW, bestIdx
	}
	for _, n := range nics {
		if n.GW != "" {
			return n.GW, n.IfIndex
		}
	}
	return "", 0
}

func measureRouterRTT(gatewayIP string, budget time.Duration) int64 {
	if budget <= 0 {
		return -1
	}
	deadline := time.Now().Add(budget)

	icmpTimeout := budget
	if icmpTimeout > 220*time.Millisecond {
		icmpTimeout = 220 * time.Millisecond
	}
	if rtt, ok := icmpEchoRTT(gatewayIP, icmpTimeout); ok {
		return rtt
	}

	rem := time.Until(deadline)
	if rem < 15*time.Millisecond {
		return -1
	}

	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	ports := []string{"80", "443", "53"}
	resCh := make(chan int64, len(ports))
	var wg sync.WaitGroup
	dialer := &net.Dialer{}

	for _, port := range ports {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			start := time.Now()
			conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(gatewayIP, p))
			elapsed := time.Since(start).Milliseconds()
			if conn != nil {
				_ = conn.Close()
				select {
				case resCh <- elapsed:
				default:
				}
				cancel()
				return
			}
			if err != nil && ctx.Err() == nil && isTCPActiveRefusal(err) {
				select {
				case resCh <- elapsed:
				default:
				}
				cancel()
			}
		}(port)
	}

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case rtt := <-resCh:
		cancel()
		<-doneCh
		return rtt
	case <-doneCh:
		select {
		case rtt := <-resCh:
			return rtt
		default:
			return -1
		}
	case <-ctx.Done():
		<-doneCh
		select {
		case rtt := <-resCh:
			return rtt
		default:
			return -1
		}
	}
}

func isTCPActiveRefusal(err error) bool {
	if errors.Is(err, windows.WSAECONNREFUSED) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "refused")
}

func icmpEchoRTT(ipStr string, timeout time.Duration) (int64, bool) {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil ||
		procIcmpCreateFile.Find() != nil ||
		procIcmpSendEcho.Find() != nil ||
		procIcmpCloseHandle.Find() != nil {
		return -1, false
	}

	handle, _, _ := procIcmpCreateFile.Call()
	if handle == 0 || handle == ^uintptr(0) {
		return -1, false
	}
	defer procIcmpCloseHandle.Call(handle)

	sendData := []byte("ewwo")
	replyWords := make([]uint64, 64) // 512 bytes >= ICMP_ECHO_REPLY + payload + IO_STATUS_BLOCK
	var pinner runtime.Pinner
	pinner.Pin(&replyWords[0])
	pinner.Pin(&sendData[0])
	defer pinner.Unpin()

	timeoutMs := timeout.Milliseconds()
	if timeoutMs < 20 {
		timeoutMs = 20
	}

	dstAddr := binary.LittleEndian.Uint32(ip)
	r1, _, _ := procIcmpSendEcho.Call(
		handle,
		uintptr(dstAddr),
		uintptr(unsafe.Pointer(&sendData[0])),
		uintptr(len(sendData)),
		0,
		uintptr(unsafe.Pointer(&replyWords[0])),
		uintptr(len(replyWords)*8),
		uintptr(uint32(timeoutMs)),
	)
	if r1 == 0 {
		return -1, false
	}

	reply := (*icmpEchoReply)(unsafe.Pointer(&replyWords[0]))
	return int64(reply.RoundTripTime), reply.Status == 0
}
