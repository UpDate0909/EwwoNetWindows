//go:build windows

package desync

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	winDivertLayerNetwork   = 0
	winDivertFlagSniff      = 0x0001
	winDivertFlagNoInstall  = 0x0010
	winDivertShutdownBoth   = 0x3
	winDivertInvalidHandle  = ^uintptr(0)
	winDivertParamQueueLen  = 0
	winDivertParamQueueTime = 1

	addrFlagBitIPChecksum  uint32 = 1 << 21
	addrFlagBitTCPChecksum uint32 = 1 << 22
	addrFlagBitOutbound    uint32 = 1 << 17
)

type winDivertDLL struct {
	mu           sync.Mutex
	loaded       bool
	dllPath      string
	sysPath      string
	dll          *windows.LazyDLL
	openProc     *windows.LazyProc
	recvProc     *windows.LazyProc
	sendProc     *windows.LazyProc
	shutdownProc *windows.LazyProc
	closeProc    *windows.LazyProc
	setParamProc *windows.LazyProc
	calcCksProc  *windows.LazyProc
}

var wdDLL winDivertDLL

func findWinDivertBinaries() (dllPath, sysPath string, err error) {
	candidates := make([]string, 0, 5)
	if exe, exeErr := os.Executable(); exeErr == nil && strings.TrimSpace(exe) != "" {
		candidates = append(candidates, filepath.Dir(exe))
	}
	if wd, wdErr := os.Getwd(); wdErr == nil && strings.TrimSpace(wd) != "" {
		candidates = append(candidates, wd, filepath.Join(wd, "assets"))
	}
	for _, dir := range candidates {
		dp := filepath.Join(dir, "WinDivert.dll")
		sp := filepath.Join(dir, "WinDivert64.sys")
		dInfo, dErr := os.Stat(dp)
		sInfo, sErr := os.Stat(sp)
		if dErr == nil && sErr == nil && !dInfo.IsDir() && !sInfo.IsDir() && dInfo.Size() > 1024 && sInfo.Size() > 1024 {
			return dp, sp, nil
		}
	}
	return "", "", errors.New("WinDivert 2.2 binaries (WinDivert.dll + WinDivert64.sys) not found in application root or assets")
}

func (w *winDivertDLL) ensureLoaded() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.loaded && w.dll != nil {
		return nil
	}
	dllPath, sysPath, err := findWinDivertBinaries()
	if err != nil {
		return err
	}
	// Ensure directory containing WinDivert.dll/WinDivert64.sys is checked cleanly.
	d := windows.NewLazyDLL(dllPath)
	if err := d.Load(); err != nil {
		return fmt.Errorf("load %s: %w", dllPath, err)
	}
	openP := d.NewProc("WinDivertOpen")
	recvP := d.NewProc("WinDivertRecv")
	sendP := d.NewProc("WinDivertSend")
	shutP := d.NewProc("WinDivertShutdown")
	closeP := d.NewProc("WinDivertClose")
	setParamP := d.NewProc("WinDivertSetParam")
	calcP := d.NewProc("WinDivertHelperCalcChecksums")
	for _, p := range []*windows.LazyProc{openP, recvP, sendP, shutP, closeP, setParamP, calcP} {
		if fErr := p.Find(); fErr != nil {
			return fmt.Errorf("resolve WinDivert export %s: %w", p.Name, fErr)
		}
	}
	w.dllPath = dllPath
	w.sysPath = sysPath
	w.dll = d
	w.openProc = openP
	w.recvProc = recvP
	w.sendProc = sendP
	w.shutdownProc = shutP
	w.closeProc = closeP
	w.setParamProc = setParamP
	w.calcCksProc = calcP
	w.loaded = true
	return nil
}

func (w *winDivertDLL) open(filter string, layer uint32, priority int16, flags uint64) (uintptr, error) {
	if err := w.ensureLoaded(); err != nil {
		return 0, err
	}
	fBytes := append([]byte(filter), 0)
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&fBytes[0])

	r1, _, callErr := w.openProc.Call(
		uintptr(unsafe.Pointer(&fBytes[0])),
		uintptr(layer),
		uintptr(int32(priority)),
		uintptr(flags),
	)
	if r1 == 0 || r1 == winDivertInvalidHandle {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return 0, fmt.Errorf("WinDivertOpen(%q): %w", filter, callErr)
		}
		return 0, fmt.Errorf("WinDivertOpen(%q) returned invalid handle", filter)
	}
	return r1, nil
}

func (w *winDivertDLL) recv(handle uintptr, pktBuf []byte, addr *[80]byte) (int, error) {
	if len(pktBuf) == 0 || addr == nil {
		return 0, errors.New("invalid recv buffer")
	}
	var recvLen uint32
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&pktBuf[0])
	pinner.Pin(&recvLen)
	pinner.Pin(&addr[0])

	r1, _, callErr := w.recvProc.Call(
		handle,
		uintptr(unsafe.Pointer(&pktBuf[0])),
		uintptr(uint32(len(pktBuf))),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(&addr[0])),
	)
	if r1 == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return 0, callErr
		}
		return 0, errors.New("WinDivertRecv failed")
	}
	return int(recvLen), nil
}

func (w *winDivertDLL) send(handle uintptr, pkt []byte, addr *[80]byte) error {
	if len(pkt) == 0 || addr == nil {
		return nil
	}
	var sendLen uint32
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&pkt[0])
	pinner.Pin(&sendLen)
	pinner.Pin(&addr[0])

	r1, _, callErr := w.sendProc.Call(
		handle,
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(uint32(len(pkt))),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(&addr[0])),
	)
	if r1 == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return callErr
		}
		return errors.New("WinDivertSend failed")
	}
	return nil
}

func (w *winDivertDLL) setParam(handle uintptr, param uint32, val uint64) {
	if w.setParamProc == nil {
		return
	}
	_, _, _ = w.setParamProc.Call(handle, uintptr(param), uintptr(val))
}

func (w *winDivertDLL) shutdown(handle uintptr) {
	if w.shutdownProc == nil || handle == 0 || handle == winDivertInvalidHandle {
		return
	}
	_, _, _ = w.shutdownProc.Call(handle, uintptr(winDivertShutdownBoth))
}

func (w *winDivertDLL) close(handle uintptr) {
	if w.closeProc == nil || handle == 0 || handle == winDivertInvalidHandle {
		return
	}
	_, _, _ = w.closeProc.Call(handle)
}

func addrIfIdx(addr *[80]byte) uint32 {
	return binary.LittleEndian.Uint32(addr[16:20])
}

func addrSetChecksumFlags(addr *[80]byte, ipValid, tcpValid bool) {
	flags := binary.LittleEndian.Uint32(addr[8:12])
	if ipValid {
		flags |= addrFlagBitIPChecksum
	} else {
		flags &^= addrFlagBitIPChecksum
	}
	if tcpValid {
		flags |= addrFlagBitTCPChecksum
	} else {
		flags &^= addrFlagBitTCPChecksum
	}
	flags |= addrFlagBitOutbound
	binary.LittleEndian.PutUint32(addr[8:12], flags)
}

// KernelEngine manages an elevated WinDivert 2.2 kernel packet engine for real TTL/badsum/seq/multisplit DPI bypass.
type KernelEngine struct {
	mu             sync.RWMutex
	lifeMu         sync.Mutex
	active         atomic.Bool
	activeStrat    Strategy
	probeMu        sync.RWMutex
	probeOverrides map[uint16]Strategy
	probeActive    atomic.Bool
	physIfIdx      uint32
	excludedIfs  map[uint32]struct{}
	excludedIPs  map[string]struct{}
	targetIPs    map[string]int64 // ip -> expiresUnix
	targetHosts  map[string]struct{}
	hops         *HopEstimator
	outHandle    uintptr
	inHandle     uintptr
	wg           sync.WaitGroup
	lastErr      string
	pktsSeen     atomic.Int64
	pktsApplied  atomic.Int64
	fakesSent    atomic.Int64
	splitsSent   atomic.Int64
	synackSeen   atomic.Int64
}

var (
	globalKernelOnce sync.Once
	globalKernelInst *KernelEngine
)

// GlobalKernelEngine returns the singleton WinDivert kernel DPI engine.
func GlobalKernelEngine() *KernelEngine {
	globalKernelOnce.Do(func() {
		globalKernelInst = &KernelEngine{
			excludedIfs:    make(map[uint32]struct{}),
			excludedIPs:    make(map[string]struct{}),
			targetIPs:      make(map[string]int64),
			targetHosts:    make(map[string]struct{}),
			probeOverrides: make(map[uint16]Strategy),
			hops:           NewHopEstimator(),
			activeStrat:    KernelStrategies()[0],
		}
	})
	return globalKernelInst
}

// IsActive reports whether the WinDivert 2.2 handles are currently open and processing packets.
func (k *KernelEngine) IsActive() bool {
	return k != nil && k.active.Load()
}

// LastError returns the most recent kernel engine error (empty when healthy).
func (k *KernelEngine) LastError() string {
	if k == nil {
		return ""
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.lastErr
}

// Stats returns live kernel packet counters and configuration snapshot.
func (k *KernelEngine) Stats() KernelStats {
	if k == nil {
		return KernelStats{}
	}
	k.mu.RLock()
	stratName := k.activeStrat.Name
	physIf := k.physIfIdx
	errMsg := k.lastErr
	k.mu.RUnlock()
	return KernelStats{
		Active:         k.active.Load(),
		PhysicalIfIdx:  physIf,
		ActiveStrategy: stratName,
		LastError:      errMsg,
		PacketsSeen:    k.pktsSeen.Load(),
		PacketsApplied: k.pktsApplied.Load(),
		FakesInjected:  k.fakesSent.Load(),
		SplitsInjected: k.splitsSent.Load(),
		SYNACKObserved: k.synackSeen.Load(),
	}
}

// ObservedHops returns the latest observed ISP hop distance for remoteIP (or median across recent targets).
func (k *KernelEngine) ObservedHops(remoteIP string) int {
	if k == nil || k.hops == nil {
		return 0
	}
	return k.hops.MedianHops(remoteIP)
}

// SetActiveStrategy updates the kernel DPI strategy atomically without reopening handles.
func (k *KernelEngine) SetActiveStrategy(s Strategy) {
	if k == nil {
		return
	}
	k.mu.Lock()
	k.activeStrat = s
	k.mu.Unlock()
}

// ActiveStrategy returns the currently active global kernel DPI strategy.
func (k *KernelEngine) ActiveStrategy() Strategy {
	if k == nil {
		return Strategy{}
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.activeStrat
}

// SetSocketStrategyOverride attaches an isolated per-local-port strategy for background probes
// so candidate testing never alters active user connections or global ActiveStrategy.
func (k *KernelEngine) SetSocketStrategyOverride(srcPort uint16, s Strategy) {
	if k == nil || srcPort == 0 {
		return
	}
	k.probeMu.Lock()
	if k.probeOverrides == nil {
		k.probeOverrides = make(map[uint16]Strategy)
	}
	k.probeOverrides[srcPort] = s
	k.probeActive.Store(true)
	k.probeMu.Unlock()
}

// ClearSocketStrategyOverride removes an isolated background probe override for srcPort.
func (k *KernelEngine) ClearSocketStrategyOverride(srcPort uint16) {
	if k == nil || srcPort == 0 {
		return
	}
	k.probeMu.Lock()
	delete(k.probeOverrides, srcPort)
	k.probeActive.Store(len(k.probeOverrides) > 0)
	k.probeMu.Unlock()
}

// LookupSocketStrategyOverride returns any active per-socket probe override for srcPort.
func (k *KernelEngine) LookupSocketStrategyOverride(srcPort uint16) (Strategy, bool) {
	if k == nil || srcPort == 0 || !k.probeActive.Load() {
		return Strategy{}, false
	}
	k.probeMu.RLock()
	s, ok := k.probeOverrides[srcPort]
	k.probeMu.RUnlock()
	return s, ok
}

// ProbeOverrideCount returns the number of currently active per-socket probe overrides.
func (k *KernelEngine) ProbeOverrideCount() int {
	if k == nil || !k.probeActive.Load() {
		return 0
	}
	k.probeMu.RLock()
	n := len(k.probeOverrides)
	k.probeMu.RUnlock()
	return n
}

// IsProbeActive reports whether any per-socket WinDivert override is currently registered.
func (k *KernelEngine) IsProbeActive() bool {
	return k != nil && k.probeActive.Load()
}

// SetActiveForTest temporarily overrides the active flag for cross-package tests and returns a restore func.
func (k *KernelEngine) SetActiveForTest(active bool) func() {
	if k == nil {
		return func() {}
	}
	prev := k.active.Swap(active)
	return func() {
		k.active.Store(prev)
	}
}

func (k *KernelEngine) strategyForPacket(p parsedTCPIP, globalStrat Strategy) (strat Strategy, bypassGlobalKernel bool) {
	if override, ok := k.LookupSocketStrategyOverride(p.srcPort); ok {
		if !override.IsKernelStrategy() {
			return override, true
		}
		return override, false
	}
	return globalStrat, false
}

// SetExcludedProxyIPs registers proxy server IP addresses so kernel desync never modifies proxy tunnels.
func (k *KernelEngine) SetExcludedProxyIPs(ips []net.IP) {
	if k == nil {
		return
	}
	m := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		m[ip.String()] = struct{}{}
	}
	k.mu.Lock()
	k.excludedIPs = m
	k.mu.Unlock()
}

// AllowTargetIP registers a remote public IP as an active DPI bypass target for 15 minutes.
func (k *KernelEngine) AllowTargetIP(ip net.IP) {
	if k == nil || ip == nil || isPrivateOrLANIP(ip) {
		return
	}
	exp := time.Now().Add(15 * time.Minute).Unix()
	key := ip.String()
	k.mu.Lock()
	if _, ex := k.excludedIPs[key]; !ex {
		k.targetIPs[key] = exp
		if len(k.targetIPs) > 4096 {
			now := time.Now().Unix()
			for tk, tv := range k.targetIPs {
				if tv < now || len(k.targetIPs) > 3072 {
					delete(k.targetIPs, tk)
				}
			}
		}
	}
	k.mu.Unlock()
}

// AllowTargetDomain adds host (plus YouTube/GoogleVideo subdomains) to the runtime SNI allowlist.
func (k *KernelEngine) AllowTargetDomain(host string) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || net.ParseIP(h) != nil {
		if ip := net.ParseIP(h); ip != nil {
			k.AllowTargetIP(ip)
		}
		return
	}
	k.mu.Lock()
	k.targetHosts[h] = struct{}{}
	k.mu.Unlock()
}

func (k *KernelEngine) shouldBypassDstIP(ip net.IP) bool {
	if ip == nil || isPrivateOrLANIP(ip) {
		return true
	}
	key := ip.String()
	k.mu.RLock()
	_, ex := k.excludedIPs[key]
	k.mu.RUnlock()
	return ex
}

func (k *KernelEngine) isAllowedSNIOrIP(sni string, dstIP net.IP) bool {
	if sni != "" {
		clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), ".")
		if IsYouTubeKernelDomain(clean) {
			return true
		}
		k.mu.RLock()
		_, exact := k.targetHosts[clean]
		k.mu.RUnlock()
		if exact {
			return true
		}
		// Never match unknown TLS ClientHello by shared CDN IP if explicit non-target SNI is present!
		return false
	}
	if dstIP == nil {
		return false
	}
	key := dstIP.String()
	now := time.Now().Unix()
	k.mu.RLock()
	exp, ok := k.targetIPs[key]
	k.mu.RUnlock()
	return ok && exp >= now
}

// Start opens WinDivert 2.2 handles bound safely away from LAN/ewwo-tun/proxy IPs and begins packet bypass.
func (k *KernelEngine) Start(physIf uint32, active Strategy) error {
	if k == nil {
		return errors.New("nil kernel engine")
	}
	k.lifeMu.Lock()
	defer k.lifeMu.Unlock()

	k.mu.Lock()
	if active.Name != "" {
		k.activeStrat = active
	}
	prevIf := k.physIfIdx
	k.mu.Unlock()

	if k.active.Load() && prevIf == physIf && k.outHandle != 0 {
		return nil
	}
	if k.active.Load() {
		k.stopLocked(false)
	}

	outFilter := formatKernelFilter(physIf, false)
	outH, err := wdDLL.open(outFilter, winDivertLayerNetwork, 0, 0)
	if err != nil {
		k.mu.Lock()
		k.lastErr = err.Error()
		k.mu.Unlock()
		return err
	}
	wdDLL.setParam(outH, winDivertParamQueueLen, 8192)
	wdDLL.setParam(outH, winDivertParamQueueTime, 2000)

	inFilter := formatKernelFilter(physIf, true)
	inH, inErr := wdDLL.open(inFilter, winDivertLayerNetwork, -100, winDivertFlagSniff)
	if inErr != nil {
		// AutoTTL SYN-ACK sniffing is an enhancement; outbound manipulation still operates cleanly.
		inH = 0
	}

	k.mu.Lock()
	k.physIfIdx = physIf
	k.outHandle = outH
	k.inHandle = inH
	k.lastErr = ""
	k.mu.Unlock()
	k.active.Store(true)

	k.wg.Add(1)
	go k.runOutboundLoop(outH)

	if inH != 0 {
		k.wg.Add(1)
		go k.runInboundSniffLoop(inH)
	}
	return nil
}

// Stop deterministically shuts down WinDivert handles, waits for workers, and unloads the driver service.
func (k *KernelEngine) Stop() error {
	if k == nil {
		return StopWinDivertService()
	}
	k.lifeMu.Lock()
	defer k.lifeMu.Unlock()
	return k.stopLocked(true)
}

func (k *KernelEngine) stopLocked(unloadDriver bool) error {
	k.active.Store(false)
	k.mu.Lock()
	outH := k.outHandle
	inH := k.inHandle
	k.outHandle = 0
	k.inHandle = 0
	k.mu.Unlock()

	if outH != 0 {
		wdDLL.shutdown(outH)
	}
	if inH != 0 {
		wdDLL.shutdown(inH)
	}
	if outH != 0 {
		wdDLL.close(outH)
	}
	if inH != 0 {
		wdDLL.close(inH)
	}
	k.wg.Wait()

	if unloadDriver {
		return StopWinDivertService()
	}
	return nil
}

func (k *KernelEngine) runOutboundLoop(handle uintptr) {
	defer k.wg.Done()
	pktBuf := make([]byte, 65536)
	var addr [80]byte

	for k.active.Load() {
		n, err := wdDLL.recv(handle, pktBuf, &addr)
		if err != nil {
			if !k.active.Load() {
				return
			}
			// Transient error or handle closing
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if n <= 0 || n > len(pktBuf) {
			continue
		}
		k.pktsSeen.Add(1)
		raw := pktBuf[:n]

		p, ok := parseTCPIPPacket(raw)
		if !ok || k.shouldBypassDstIP(p.dstIP) {
			_ = wdDLL.send(handle, raw, &addr)
			continue
		}

		// If physical NIC index is bound, verify packet interface matches to never disturb ewwo-tun.
		k.mu.RLock()
		targetPhys := k.physIfIdx
		globalStrat := k.activeStrat
		k.mu.RUnlock()
		if targetPhys != 0 {
			if idx := addrIfIdx(&addr); idx != 0 && idx != targetPhys {
				_ = wdDLL.send(handle, raw, &addr)
				continue
			}
		}

		strat, bypassKernel := k.strategyForPacket(p, globalStrat)
		if bypassKernel {
			_ = wdDLL.send(handle, raw, &addr)
			continue
		}

		payload := raw[p.payloadOff:p.totalLen]
		sni := ""
		if len(payload) > 0 {
			if IsTLSClientHello(payload) {
				_, _, sni = FindSNIOffset(payload)
			} else if p.dstPort == 80 {
				sni = ExtractHTTPRequestHost(payload)
			} else {
				_ = wdDLL.send(handle, raw, &addr)
				continue
			}
		}

		if !k.isAllowedSNIOrIP(sni, p.dstIP) {
			_ = wdDLL.send(handle, raw, &addr)
			continue
		}
		if sni != "" {
			k.AllowTargetIP(p.dstIP)
		}

		specs, modified := BuildKernelDesyncPackets(raw, strat, k.hops)
		if !modified || len(specs) == 0 {
			_ = wdDLL.send(handle, raw, &addr)
			continue
		}

		k.pktsApplied.Add(1)
		for _, spec := range specs {
			var sendAddr [80]byte
			copy(sendAddr[:], addr[:])
			// For BadSum fake packets we set TCPChecksum=1 alongside corrupted checksum so
			// WinDivert/NDIS does not recalculate and fix our intentional badsum!
			addrSetChecksumFlags(&sendAddr, true, true)
			if err := wdDLL.send(handle, spec.Raw, &sendAddr); err == nil {
				if spec.IsFake {
					k.fakesSent.Add(1)
				} else {
					k.splitsSent.Add(1)
				}
			}
		}
	}
}

func (k *KernelEngine) runInboundSniffLoop(handle uintptr) {
	defer k.wg.Done()
	pktBuf := make([]byte, 2048)
	var addr [80]byte

	for k.active.Load() {
		n, err := wdDLL.recv(handle, pktBuf, &addr)
		if err != nil {
			if !k.active.Load() {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n <= 0 || n > len(pktBuf) {
			continue
		}
		p, ok := parseTCPIPPacket(pktBuf[:n])
		if !ok || isPrivateOrLANIP(p.srcIP) {
			continue
		}
		if (p.flags & 0x12) == 0x12 && p.ttl > 0 { // SYN+ACK
			k.hops.ObserveSYNACKTTL(p.srcIP.String(), p.ttl)
			k.synackSeen.Add(1)
		}
	}
}

type driverServiceControl interface {
	StopAndDelete(name string) error
}

type windowsSCMServiceControl struct{}

func (windowsSCMServiceControl) StopAndDelete(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()

	s, err := m.OpenService(name)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return err
	}
	defer func() { _ = s.Close() }()

	st, qErr := s.Query()
	if qErr == nil && st.State != svc.Stopped {
		if _, cErr := s.Control(svc.Stop); cErr != nil && !errors.Is(cErr, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("stop service %s: %w", name, cErr)
		}
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			cur, err := s.Query()
			if err != nil || cur.State == svc.Stopped {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if dErr := s.Delete(); dErr != nil && !errors.Is(dErr, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return fmt.Errorf("delete service %s: %w", name, dErr)
	}
	return nil
}

// StopWinDivertService cleanly stops and unregisters any active WinDivert kernel driver service.
func StopWinDivertService() error {
	return stopWinDivertServicesWith(windowsSCMServiceControl{})
}

func stopWinDivertServicesWith(ctrl driverServiceControl) error {
	if ctrl == nil {
		return nil
	}
	var firstErr error
	for _, svcName := range []string{"WinDivert", "WinDivert1.4"} {
		if err := ctrl.StopAndDelete(svcName); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
