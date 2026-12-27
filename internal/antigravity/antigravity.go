package antigravity

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/tun"
)

const (
	agCompatAddr             = "127.0.0.1:53129"
	agDNSAddr                = "127.0.0.53:53"
	agSNIDefaultAddr         = "127.65.0.1:443"
	agHTTPRedirectAddr       = "127.65.0.1:80"
	agCloudCodeAddr          = "127.65.71.1:443"
	agDailyCloudCodeAddr     = "127.65.71.2:443"
	agAICodeAddr             = "127.65.71.3:443"
	defaultSupervisorTick    = 2 * time.Second
	maxClientHelloBufSize    = 20480
	defaultHelloContWait     = 350 * time.Millisecond
	defaultCompatDialTimeout = 12 * time.Second
)

// EngineDeps injects routing, DNS, SNI, and telemetry dependencies into the Antigravity engine
// without creating package import cycles against router or protocol managers.
type EngineDeps struct {
	// DialAI dials an outbound connection for target host:port. When len(initialHello) > 0,
	// DialAI is responsible for delivering initialHello (and performing any Anti-EOF retry)
	// before returning the upstream connection.
	DialAI             func(ctx context.Context, host string, port int, initialHello []byte, isGoogleAI bool) (net.Conn, string, error)
	LookupDNS          func(query []byte) []byte
	ExtractSNI         func(hello []byte) string
	ExternalAGActive   func() bool
	IsGoogleAITarget   func(host string) bool
	ShouldEnableShield func() bool
	ShouldManageEnv    func() bool
	OnTelemetry        func(host string, port int, lane, egress string, client net.Conn, upstream net.Conn)
}

// Engine manages EwwoNet's native Antigravity SNI dispatchers, local DNS responder,
// 127.0.0.1:53129 HTTP compatibility proxy, and peaceful coexistence with external ag_dns.exe.
type Engine struct {
	opMu                 sync.Mutex
	mu                   sync.Mutex
	stateMu              sync.Mutex
	isRunning            bool
	isShieldActive       bool
	compatActive         bool
	shouldServeShieldDNS atomic.Bool
	proxyPort            int
	deps                 EngineDeps

	dnsConn   *net.UDPConn
	tcpSNI    net.Listener
	tcpHTTP   net.Listener
	tcpCloud  net.Listener
	tcpDaily  net.Listener
	tcpAICode net.Listener
	tcpCompat net.Listener

	engineCtx        context.Context
	engineCancel     context.CancelFunc
	shutdownChan     chan struct{}
	engineWg         *sync.WaitGroup
	supervisorStopCh chan struct{}
	supervisorWg     *sync.WaitGroup

	shieldCtx        context.Context
	shieldCancel     context.CancelFunc
	shieldNRPTCancel context.CancelFunc
	shieldStopCh     chan struct{}
	shieldWg         *sync.WaitGroup

	envMu            sync.Mutex
	shieldManagedEnv bool
	antigravityPlatformState

	// Optional test overrides (production defaults used when empty/zero).
	addrSNI443         string
	addrHTTP80         string
	addrCloud443       string
	addrDaily443       string
	addrAICode443      string
	addrCompat         string
	addrDNS53          string
	supervisorTick     time.Duration
	compatProbeFn      func(addr string) bool
	disableOSNRPT      bool
	disableBroadcast   bool
	onAfterEnvCleanup  func()
	onBeforeStopShield func()
}

// GlobalEngine is the singleton Antigravity engine managed by StartEngine / StopEngine.
var GlobalEngine = NewEngine()

// NewEngine constructs an isolated Antigravity Engine instance with production defaults.
func NewEngine() *Engine {
	return &Engine{}
}

func normalizeEngineDeps(deps EngineDeps) EngineDeps {
	if deps.ExtractSNI == nil {
		deps.ExtractSNI = tun.ExtractSNI
	}
	if deps.IsGoogleAITarget == nil {
		deps.IsGoogleAITarget = func(host string) bool {
			return dns.IsAIRegionRestrictedHost(host) || dns.IsAIDomain(host) || isAIDomain(host) || dns.IsGoogleIP(host)
		}
	}
	if deps.ShouldEnableShield == nil {
		deps.ShouldEnableShield = func() bool {
			cfg := config.Get()
			return cfg.MasterEnabled && cfg.OverseasEnabled && cfg.AIRouting
		}
	}
	if deps.ShouldManageEnv == nil {
		deps.ShouldManageEnv = func() bool {
			cfg := config.Get()
			return cfg.MasterEnabled && (cfg.AIRouting || cfg.ProxyApps)
		}
	}
	return deps
}

func (e *Engine) compatAddrLocked() string {
	if strings.TrimSpace(e.addrCompat) != "" {
		return strings.TrimSpace(e.addrCompat)
	}
	return agCompatAddr
}

func (e *Engine) isCompatListenerActiveLocked() bool {
	return e.compatActive || (e.isRunning && e.isShieldActive && e.tcpCompat != nil)
}

// IsCompatListenerActive reports whether this Engine's own compat proxy listener is currently bound.
func (e *Engine) IsCompatListenerActive() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.isCompatListenerActiveLocked()
}

// IsRunning reports whether the engine is started.
func (e *Engine) IsRunning() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.isRunning
}

// IsShieldActive reports whether the internal Antigravity shield (DNS + 127.65.71.x + 53129 compat) is active.
func (e *Engine) IsShieldActive() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.isShieldActive
}

// IsExternalToolPresent checks if an external Antigravity unlocker or ag_dns.exe is active.
// It calls the injected ExternalAGActive detector and ONLY falls back to probing 127.0.0.1:53129
// when this engine's own compat listener is NOT active, preventing self-detection loops.
func (e *Engine) IsExternalToolPresent() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	extFn := e.deps.ExternalAGActive
	compatActive := e.isCompatListenerActiveLocked()
	customCompatAddr := strings.TrimSpace(e.addrCompat) != ""
	probeAddr := e.compatAddrLocked()
	probeFn := e.compatProbeFn
	e.mu.Unlock()

	if extFn != nil && extFn() {
		return true
	}
	if compatActive {
		return false
	}
	if probeFn != nil {
		return probeFn(probeAddr)
	}
	// When an Engine uses an isolated test listener address (e.g. "127.0.0.1:0"),
	// do not probe host-wide 127.0.0.1:53129 so external tools on the dev PC never break unit tests.
	if customCompatAddr {
		if probeAddr == "127.0.0.1:0" {
			return false
		}
		conn, err := net.DialTimeout("tcp4", probeAddr, 60*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		return false
	}
	if tun.IsExternalAGToolActive() {
		return true
	}
	conn, err := net.DialTimeout("tcp4", probeAddr, 60*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return true
	}
	return false
}

// IsExternalToolPresent checks if an external Antigravity tool (ag_dns.exe) is active.
func IsExternalToolPresent() bool {
	return GlobalEngine.IsExternalToolPresent()
}

// StartEngine launches Antigravity support and the autonomous AI SNI dispatcher using GlobalEngine.
func StartEngine(proxyPort int, deps EngineDeps) {
	tun.SetInternalAGCompatActiveFn(GlobalEngine.IsCompatListenerActive)
	if deps.ExternalAGActive != nil {
		tun.SetExternalAGDetector(deps.ExternalAGActive)
	}
	GlobalEngine.Start(proxyPort, deps)
}

// StopEngine stops GlobalEngine, waits for all goroutines cleanly, and restores environment/NRPT if managed.
func StopEngine() {
	GlobalEngine.Stop()
}

// Reconcile immediately evaluates the current runtime config & shield state without waiting for the supervisor ticker.
func (e *Engine) Reconcile() {
	if e == nil {
		return
	}
	e.mu.Lock()
	running := e.isRunning
	proxyPort := e.proxyPort
	e.mu.Unlock()
	if !running {
		return
	}
	e.evaluateState(proxyPort)
}

// Start launches the Antigravity engine with injected dependencies.
func (e *Engine) Start(proxyPort int, deps EngineDeps) {
	if e == nil {
		return
	}
	normalized := normalizeEngineDeps(deps)

	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.isRunning {
		return
	}

	stopCh := make(chan struct{})
	wg := &sync.WaitGroup{}
	ctx, cancel := context.WithCancel(context.Background())

	supStopCh := make(chan struct{})
	supWg := &sync.WaitGroup{}
	supWg.Add(1)

	e.isRunning = true
	e.proxyPort = proxyPort
	e.deps = normalized
	e.shutdownChan = stopCh
	e.engineWg = wg
	e.engineCtx = ctx
	e.engineCancel = cancel
	e.supervisorStopCh = supStopCh
	e.supervisorWg = supWg

	sniAddr := agSNIDefaultAddr
	if strings.TrimSpace(e.addrSNI443) != "" {
		sniAddr = strings.TrimSpace(e.addrSNI443)
	}
	httpAddr := agHTTPRedirectAddr
	if strings.TrimSpace(e.addrHTTP80) != "" {
		httpAddr = strings.TrimSpace(e.addrHTTP80)
	}

	wg.Add(2)
	go e.startSNIDispatcher(ctx, sniAddr, "chatgpt.com", stopCh, wg)
	go e.startHTTPRedirector(ctx, httpAddr, stopCh, wg)
	go e.supervisorLoop(proxyPort, supStopCh, supWg)

	diag.Log("ANTIGRAVITY", "Antigravity support and AI SNI dispatcher started (proxyPort=%d)", proxyPort)
}

func (e *Engine) supervisorLoop(proxyPort int, stopCh <-chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	e.mu.Lock()
	tickDur := e.supervisorTick
	e.mu.Unlock()
	if tickDur <= 0 {
		tickDur = defaultSupervisorTick
	}

	ticker := time.NewTicker(tickDur)
	defer ticker.Stop()

	e.evaluateState(proxyPort)

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			e.evaluateState(proxyPort)
		}
	}
}

func (e *Engine) evaluateState(proxyPort int) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	e.mu.Lock()
	if !e.isRunning {
		e.mu.Unlock()
		return
	}
	shouldEnableFn := e.deps.ShouldEnableShield
	e.mu.Unlock()

	shieldEnabled := true
	if shouldEnableFn != nil {
		shieldEnabled = shouldEnableFn()
	}
	if !shieldEnabled {
		e.mu.Lock()
		wasShieldActive := e.isShieldActive
		disableNRPT := e.disableOSNRPT
		e.shouldServeShieldDNS.Store(false)
		nrptCancel := e.shieldNRPTCancel
		e.shieldNRPTCancel = nil
		e.mu.Unlock()

		if nrptCancel != nil {
			nrptCancel()
		}

		// Clear NRPT (and flush OS DNS cache) + managed env BEFORE closing shield listeners,
		// so Windows/clients never dial closing 127.65.71.x sockets during disable.
		if !e.IsExternalToolPresent() {
			if wasShieldActive && !disableNRPT {
				e.removeNRPTRules()
			}
			if wasShieldActive || (e.IsShieldManagedEnv() && !e.shouldManageEnv()) {
				e.cleanupEnvironment()
			}
		}

		var waitFn func()
		e.mu.Lock()
		if e.isShieldActive {
			diag.Log("ANTIGRAVITY", "Shield disabled by runtime config; stopping internal Antigravity shield.")
			if hook := e.onBeforeStopShield; hook != nil {
				e.mu.Unlock()
				hook()
				e.mu.Lock()
			}
			if e.isShieldActive {
				waitFn = e.stopShieldInternalLocked()
			}
		}
		e.mu.Unlock()
		if waitFn != nil {
			waitFn()
		}
		return
	}

	externalActive := e.IsExternalToolPresent()

	e.mu.Lock()
	if !e.isRunning {
		e.mu.Unlock()
		return
	}

	if externalActive {
		if e.isShieldActive {
			diag.Log("ANTIGRAVITY", "External ag_dns detected; releasing shield ports for peaceful coexistence.")
			waitFn := e.stopShieldInternalLocked()
			e.mu.Unlock()
			waitFn()
			// External ag_dns now owns AG_LS_PROXY / NRPT; relinquish env ownership so Stop() never wipes it.
			e.envMu.Lock()
			e.shieldManagedEnv = false
			e.envMu.Unlock()
			return
		}
		e.mu.Unlock()
		return
	}

	if !e.isShieldActive {
		diag.Log("ANTIGRAVITY", "No external ag_dns detected; activating autonomous internal Antigravity shield.")
		e.startShieldInternalLocked(proxyPort)
	}
	e.mu.Unlock()
}

func (e *Engine) startShieldInternalLocked(proxyPort int) {
	stopCh := make(chan struct{})
	wg := &sync.WaitGroup{}
	ctx, cancel := context.WithCancel(context.Background())
	nrptCtx, nrptCancel := context.WithCancel(ctx)

	e.isShieldActive = true
	e.shouldServeShieldDNS.Store(true)
	e.shieldStopCh = stopCh
	e.shieldWg = wg
	e.shieldCtx = ctx
	e.shieldCancel = cancel
	e.shieldNRPTCancel = nrptCancel

	cloudAddr := agCloudCodeAddr
	if strings.TrimSpace(e.addrCloud443) != "" {
		cloudAddr = strings.TrimSpace(e.addrCloud443)
	}
	dailyAddr := agDailyCloudCodeAddr
	if strings.TrimSpace(e.addrDaily443) != "" {
		dailyAddr = strings.TrimSpace(e.addrDaily443)
	}
	aiCodeAddr := agAICodeAddr
	if strings.TrimSpace(e.addrAICode443) != "" {
		aiCodeAddr = strings.TrimSpace(e.addrAICode443)
	}
	disableNRPT := e.disableOSNRPT

	// Configure environment & NRPT outside e.mu without blocking across slow PowerShell.
	wg.Add(5)
	go func() {
		if !disableNRPT && !e.IsExternalToolPresent() && nrptCtx.Err() == nil && e.shouldServeShieldDNS.Load() {
			e.removeNRPTRulesWithContext(nrptCtx)
		}
		e.configureShieldEnvironment(nrptCtx, proxyPort)
		e.startDNSResponder(ctx, nrptCtx, stopCh, wg)
	}()
	go e.startSNIDispatcher(ctx, cloudAddr, "cloudcode-pa.googleapis.com", stopCh, wg)
	go e.startSNIDispatcher(ctx, dailyAddr, "daily-cloudcode-pa.googleapis.com", stopCh, wg)
	go e.startSNIDispatcher(ctx, aiCodeAddr, "aicode.googleapis.com", stopCh, wg)
	go e.startCompatListener(ctx, stopCh, wg)
}

func (e *Engine) stopShieldInternalLocked() func() {
	e.isShieldActive = false
	e.shouldServeShieldDNS.Store(false)
	e.compatActive = false

	nrptCancel := e.shieldNRPTCancel
	e.shieldNRPTCancel = nil
	stopCh := e.shieldStopCh
	e.shieldStopCh = nil
	cancel := e.shieldCancel
	e.shieldCancel = nil
	e.shieldCtx = nil
	wg := e.shieldWg
	e.shieldWg = nil

	dnsConn := e.dnsConn
	e.dnsConn = nil
	tcpCloud := e.tcpCloud
	e.tcpCloud = nil
	tcpDaily := e.tcpDaily
	e.tcpDaily = nil
	tcpAICode := e.tcpAICode
	e.tcpAICode = nil
	tcpCompat := e.tcpCompat
	e.tcpCompat = nil

	if nrptCancel != nil {
		nrptCancel()
	}
	if cancel != nil {
		cancel()
	}
	if stopCh != nil {
		close(stopCh)
	}
	if dnsConn != nil {
		_ = dnsConn.Close()
	}
	if tcpCloud != nil {
		_ = tcpCloud.Close()
	}
	if tcpDaily != nil {
		_ = tcpDaily.Close()
	}
	if tcpAICode != nil {
		_ = tcpAICode.Close()
	}
	if tcpCompat != nil {
		_ = tcpCompat.Close()
	}

	return func() {
		if wg != nil {
			wg.Wait()
		}
	}
}

// Stop stops the engine, cleans NRPT/environment before closing listeners so clients never race
// against closing 127.65.71.x sockets, and waits on all goroutines cleanly with zero leaks.
func (e *Engine) Stop() {
	if e == nil {
		return
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if !e.isRunning {
		e.mu.Unlock()
		return
	}
	e.isRunning = false
	e.shouldServeShieldDNS.Store(false)

	nrptCancel := e.shieldNRPTCancel
	e.shieldNRPTCancel = nil
	supStop := e.supervisorStopCh
	e.supervisorStopCh = nil
	supWg := e.supervisorWg
	e.supervisorWg = nil
	disableNRPT := e.disableOSNRPT
	e.mu.Unlock()

	if nrptCancel != nil {
		nrptCancel()
	}
	if supStop != nil {
		close(supStop)
	}
	if supWg != nil {
		supWg.Wait()
	}

	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	if !e.IsExternalToolPresent() {
		if !disableNRPT {
			e.removeNRPTRules()
		}
		e.cleanupEnvironment()
	}

	e.mu.Lock()
	hook := e.onBeforeStopShield
	e.mu.Unlock()
	if hook != nil {
		hook()
	}

	e.mu.Lock()
	engineStop := e.shutdownChan
	e.shutdownChan = nil
	engineCancel := e.engineCancel
	e.engineCancel = nil
	e.engineCtx = nil
	engineWg := e.engineWg
	e.engineWg = nil

	tcpSNI := e.tcpSNI
	e.tcpSNI = nil
	tcpHTTP := e.tcpHTTP
	e.tcpHTTP = nil

	waitShield := e.stopShieldInternalLocked()
	e.mu.Unlock()

	if engineCancel != nil {
		engineCancel()
	}
	if engineStop != nil {
		close(engineStop)
	}
	if tcpSNI != nil {
		_ = tcpSNI.Close()
	}
	if tcpHTTP != nil {
		_ = tcpHTTP.Close()
	}

	waitShield()
	if engineWg != nil {
		engineWg.Wait()
	}

	diag.Log("ANTIGRAVITY", "Antigravity support and AI SNI dispatcher stopped cleanly")
}

func isChannelClosed(stopCh <-chan struct{}) bool {
	select {
	case <-stopCh:
		return true
	default:
		return false
	}
}

func (e *Engine) forwardNonAIQuery(query []byte, remoteAddr net.Addr, outConn *net.UDPConn) {
	e.mu.Lock()
	lookupFn := e.deps.LookupDNS
	e.mu.Unlock()

	var resp []byte
	if lookupFn != nil {
		resp = lookupFn(query)
	}
	if len(resp) == 0 {
		if sf, err := dns.BuildServFailResponse(query); err == nil {
			resp = sf
		}
	}
	if len(resp) > 0 {
		_, _ = outConn.WriteTo(resp, remoteAddr)
	}
}

func (e *Engine) startDNSResponder(ctx, nrptCtx context.Context, stopCh <-chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	if nrptCtx == nil {
		nrptCtx = ctx
	}

	e.mu.Lock()
	listenAddr := agDNSAddr
	if strings.TrimSpace(e.addrDNS53) != "" {
		listenAddr = strings.TrimSpace(e.addrDNS53)
	}
	e.mu.Unlock()

	addr, err := net.ResolveUDPAddr("udp4", listenAddr)
	if err != nil {
		return
	}
	var conn *net.UDPConn
	for i := 0; i < 30; i++ {
		if isChannelClosed(stopCh) || !e.shouldServeShieldDNS.Load() {
			return
		}
		conn, err = net.ListenUDP("udp4", addr)
		if err == nil {
			break
		}
		select {
		case <-stopCh:
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err != nil || conn == nil {
		diag.Log("ANTIGRAVITY", "UDP DNS responder %s unavailable: %v", listenAddr, err)
		return
	}

	e.mu.Lock()
	if isChannelClosed(stopCh) || !e.isRunning || !e.isShieldActive || !e.shouldServeShieldDNS.Load() {
		e.mu.Unlock()
		_ = conn.Close()
		return
	}
	e.dnsConn = conn
	disableNRPT := e.disableOSNRPT
	e.mu.Unlock()

	var nrptWG sync.WaitGroup
	defer nrptWG.Wait()

	if !disableNRPT && !e.IsExternalToolPresent() && !isChannelClosed(stopCh) && nrptCtx.Err() == nil && e.shouldServeShieldDNS.Load() {
		nrptWG.Add(1)
		go func() {
			defer nrptWG.Done()
			e.ensureNRPTRulesWithContext(nrptCtx)
		}()
	}

	defer func() {
		_ = conn.Close()
		e.mu.Lock()
		if e.dnsConn == conn {
			e.dnsConn = nil
		}
		e.mu.Unlock()
	}()

	e.serveDNSPackets(ctx, conn, stopCh)
}

func (e *Engine) serveDNSPackets(ctx context.Context, conn *net.UDPConn, stopCh <-chan struct{}) {
	if ctx == nil {
		ctx = context.Background()
	}
	var packetWG sync.WaitGroup
	defer packetWG.Wait()

	sem := make(chan struct{}, 32)
	buf := make([]byte, 4096)

	for {
		if isChannelClosed(stopCh) || ctx.Err() != nil {
			return
		}

		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, remoteAddr, err := conn.ReadFrom(buf)
		if err != nil {
			if isChannelClosed(stopCh) || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if n < 12 {
			continue
		}

		pkt := append([]byte(nil), buf[:n]...)
		q, err := dns.ParseDNSQuestion(pkt)
		if err != nil {
			continue
		}

		if !e.shouldServeShieldDNS.Load() || !isAIDomain(q.Name) {
			select {
			case sem <- struct{}{}:
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			}
			packetWG.Add(1)
			go func(query []byte, dst net.Addr) {
				defer packetWG.Done()
				defer func() { <-sem }()
				e.forwardNonAIQuery(query, dst, conn)
			}(pkt, remoteAddr)
			continue
		}

		switch q.QType {
		case dns.TypeA:
			// Handled below with local 127.65.x.x SNI dispatcher synthesis.
		case dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
			// Immediately suppress AAAA/HTTPS/SVCB (ipv6hint, alpn=h3) locally (0ms NODATA) without calling LookupDNS.
			if nodata, err := dns.BuildEmptyDNSResponse(pkt); err == nil && len(nodata) > 0 {
				_, _ = conn.WriteTo(nodata, remoteAddr)
			}
			continue
		default:
			if nodata, err := dns.BuildEmptyDNSResponse(pkt); err == nil && len(nodata) > 0 {
				_, _ = conn.WriteTo(nodata, remoteAddr)
			}
			continue
		}

		qClean := strings.ToLower(strings.Trim(q.Name, "."))
		var targetIP net.IP
		switch {
		case matchAnchored(qClean, "daily-cloudcode-pa.googleapis.com"):
			targetIP = net.ParseIP("127.65.71.2")
		case matchAnchored(qClean, "cloudcode-pa.googleapis.com"):
			targetIP = net.ParseIP("127.65.71.1")
		case matchAnchored(qClean, "aicode.googleapis.com"):
			targetIP = net.ParseIP("127.65.71.3")
		default:
			targetIP = net.ParseIP("127.65.0.1")
		}

		if resp, err := dns.BuildDNSResponseA(pkt, targetIP, 1); err == nil && len(resp) > 0 {
			_, _ = conn.WriteTo(resp, remoteAddr)
		}
	}
}

func (e *Engine) startSNIDispatcher(ctx context.Context, listenAddr, defaultTargetHost string, stopCh <-chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	if ctx == nil {
		ctx = context.Background()
	}

	var l net.Listener
	var err error
	for i := 0; i < 30; i++ {
		if isChannelClosed(stopCh) {
			return
		}
		l, err = net.Listen("tcp4", listenAddr)
		if err == nil {
			break
		}
		select {
		case <-stopCh:
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err != nil || l == nil {
		diag.Log("ANTIGRAVITY", "SNI dispatcher failed to listen on %s: %v", listenAddr, err)
		return
	}

	isShieldListener := defaultTargetHost != "chatgpt.com"
	e.mu.Lock()
	if isChannelClosed(stopCh) || !e.isRunning || (isShieldListener && !e.isShieldActive) {
		e.mu.Unlock()
		_ = l.Close()
		return
	}
	switch defaultTargetHost {
	case "chatgpt.com":
		e.tcpSNI = l
	case "cloudcode-pa.googleapis.com":
		e.tcpCloud = l
	case "daily-cloudcode-pa.googleapis.com":
		e.tcpDaily = l
	case "aicode.googleapis.com":
		e.tcpAICode = l
	}
	e.mu.Unlock()

	var connWG sync.WaitGroup
	defer func() {
		_ = l.Close()
		connWG.Wait()
	}()

	for {
		if isChannelClosed(stopCh) || ctx.Err() != nil {
			return
		}
		client, err := l.Accept()
		if err != nil {
			if isChannelClosed(stopCh) || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-stopCh:
				return
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}

		connWG.Add(1)
		go func(c net.Conn) {
			defer connWG.Done()
			defer c.Close()
			e.handleSNIConn(ctx, c, defaultTargetHost)
		}(client)
	}
}

func (e *Engine) handleSNIConn(ctx context.Context, c net.Conn, defaultTargetHost string) {
	stopClose := context.AfterFunc(ctx, func() {
		_ = c.Close()
	})
	defer stopClose()

	initialData, err := readCompleteClientHello(c, 10*time.Second, defaultHelloContWait)
	if err != nil || len(initialData) == 0 {
		return
	}

	e.mu.Lock()
	deps := e.deps
	e.mu.Unlock()

	extractSNI := deps.ExtractSNI
	if extractSNI == nil {
		extractSNI = tun.ExtractSNI
	}
	targetHost := extractSNI(initialData)
	if targetHost == "" {
		targetHost = defaultTargetHost
	}
	if targetHost == "" || deps.DialAI == nil {
		return
	}

	isGoogleAITarget := deps.IsGoogleAITarget
	if isGoogleAITarget == nil {
		isGoogleAITarget = func(host string) bool {
			return dns.IsAIRegionRestrictedHost(host) || dns.IsAIDomain(host) || isAIDomain(host) || dns.IsGoogleIP(host)
		}
	}
	isGoogleAI := isGoogleAITarget(targetHost)

	shieldEnabled := true
	if deps.ShouldEnableShield != nil {
		shieldEnabled = deps.ShouldEnableShield()
	} else {
		cfg := config.Get()
		shieldEnabled = cfg.MasterEnabled && cfg.OverseasEnabled && cfg.AIRouting
	}
	if !shieldEnabled {
		diag.Log("ANTIGRAVITY", "SNI dispatcher dial rejected: shield/master disabled (%s -> %s:443, googleAI=%v)", c.RemoteAddr(), targetHost, isGoogleAI)
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, defaultCompatDialTimeout)
	upstream, egressLabel, dErr := deps.DialAI(dialCtx, targetHost, 443, initialData, isGoogleAI)
	cancel()
	if dErr != nil || upstream == nil {
		diag.Log("ANTIGRAVITY", "SNI dispatcher dial %s:443 failed: %v", targetHost, dErr)
		return
	}
	defer upstream.Close()

	laneLabel := "Overseas-Direct"
	if isGoogleAI {
		laneLabel = "Google-Dedicated"
	}
	diag.Log("SNI-DISPATCH", "%s -> %s:443 [%s googleAI=%v] via %s", c.RemoteAddr(), targetHost, laneLabel, isGoogleAI, egressLabel)

	if deps.OnTelemetry != nil {
		deps.OnTelemetry(targetHost, 443, laneLabel, egressLabel, c, upstream)
		return
	}
	pipeBidirectional(ctx, c, upstream)
}

func (e *Engine) startHTTPRedirector(ctx context.Context, listenAddr string, stopCh <-chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	if ctx == nil {
		ctx = context.Background()
	}

	l, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return
	}

	e.mu.Lock()
	if isChannelClosed(stopCh) || !e.isRunning {
		e.mu.Unlock()
		_ = l.Close()
		return
	}
	e.tcpHTTP = l
	e.mu.Unlock()

	var connWG sync.WaitGroup
	defer func() {
		_ = l.Close()
		connWG.Wait()
	}()

	for {
		if isChannelClosed(stopCh) || ctx.Err() != nil {
			return
		}
		client, err := l.Accept()
		if err != nil {
			if isChannelClosed(stopCh) || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-stopCh:
				return
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}

		connWG.Add(1)
		go func(c net.Conn) {
			defer connWG.Done()
			defer c.Close()
			stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stopClose()

			buf := make([]byte, 2048)
			_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
			n, _ := c.Read(buf)
			if n > 0 {
				reqStr := string(buf[:n])
				host := "chatgpt.com"
				for _, line := range strings.Split(reqStr, "\r\n") {
					if strings.HasPrefix(strings.ToLower(line), "host:") {
						if h := strings.TrimSpace(line[5:]); h != "" {
							host = h
						}
						break
					}
				}
				resp := fmt.Sprintf("HTTP/1.1 301 Moved Permanently\r\nLocation: https://%s/\r\nConnection: close\r\n\r\n", host)
				_, _ = c.Write([]byte(resp))
			}
		}(client)
	}
}

func (e *Engine) startCompatListener(ctx context.Context, stopCh <-chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	if ctx == nil {
		ctx = context.Background()
	}

	e.mu.Lock()
	listenAddr := e.compatAddrLocked()
	e.mu.Unlock()

	l, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		diag.Log("ANTIGRAVITY", "Compat proxy listener %s unavailable: %v", listenAddr, err)
		return
	}

	e.mu.Lock()
	if isChannelClosed(stopCh) || !e.isRunning || !e.isShieldActive {
		e.mu.Unlock()
		_ = l.Close()
		return
	}
	e.tcpCompat = l
	e.compatActive = true
	e.mu.Unlock()

	compatPort := 53129
	if _, pStr, sErr := net.SplitHostPort(l.Addr().String()); sErr == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			compatPort = p
		}
	}

	var connWG sync.WaitGroup
	defer func() {
		_ = l.Close()
		e.mu.Lock()
		if e.tcpCompat == l {
			e.tcpCompat = nil
			e.compatActive = false
		}
		e.mu.Unlock()
		connWG.Wait()
	}()

	for {
		if isChannelClosed(stopCh) || ctx.Err() != nil {
			return
		}
		client, err := l.Accept()
		if err != nil {
			if isChannelClosed(stopCh) || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-stopCh:
				return
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}

		connWG.Add(1)
		go func(c net.Conn) {
			defer connWG.Done()
			defer c.Close()
			e.handleCompatConn(ctx, c, compatPort)
		}(client)
	}
}

func (e *Engine) handleCompatConn(ctx context.Context, rawConn net.Conn, compatPort int) {
	stopClose := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})
	defer stopClose()

	_ = rawConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(rawConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = rawConn.SetReadDeadline(time.Time{})

	e.mu.Lock()
	deps := e.deps
	proxyPort := e.proxyPort
	e.mu.Unlock()

	isConnect := strings.EqualFold(req.Method, http.MethodConnect)
	if !isConnect {
		defer req.Body.Close()
	}

	targetAddr := strings.TrimSpace(req.Host)
	if targetAddr == "" && req.URL != nil {
		targetAddr = strings.TrimSpace(req.URL.Host)
	}
	if targetAddr == "" {
		_, _ = io.WriteString(rawConn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}

	defaultPort := 80
	if isConnect || (req.URL != nil && strings.EqualFold(req.URL.Scheme, "https")) {
		defaultPort = 443
	}
	host, port, err := parseCompatHostPort(targetAddr, defaultPort)
	if err != nil || host == "" {
		_, _ = io.WriteString(rawConn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}

	// Remap virtual 127.65.71.x IPs back to their real CloudCode domains instead of looping.
	if remapped, ok := remapVirtualAIHost(host); ok {
		host = remapped
	}

	// Prevent self-looping back onto compat listener, proxy port, or virtual SNI listener IPs.
	if isCompatSelfTarget(host, port, compatPort, proxyPort) {
		_, _ = io.WriteString(rawConn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		return
	}

	// Reject IPv6 non-loopback literal targets to prevent OS IPv6 leaks.
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil && !ip.IsLoopback() {
		_, _ = io.WriteString(rawConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}

	if deps.DialAI == nil {
		_, _ = io.WriteString(rawConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}

	shieldEnabled := true
	if deps.ShouldEnableShield != nil {
		shieldEnabled = deps.ShouldEnableShield()
	} else {
		cfg := config.Get()
		shieldEnabled = cfg.MasterEnabled && cfg.OverseasEnabled && cfg.AIRouting
	}
	if !shieldEnabled {
		diag.Log("ANTIGRAVITY", "Compat proxy dial rejected: shield/master disabled (%s:%d)", host, port)
		_, _ = io.WriteString(rawConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}

	isGoogleAI := deps.IsGoogleAITarget != nil && deps.IsGoogleAITarget(host)
	dialCtx, cancel := context.WithTimeout(ctx, defaultCompatDialTimeout)
	upstream, egressLabel, dErr := deps.DialAI(dialCtx, host, port, nil, isGoogleAI)
	cancel()
	if dErr != nil || upstream == nil {
		diag.Log("ANTIGRAVITY", "Compat proxy dial %s:%d failed: %v", host, port, dErr)
		_, _ = io.WriteString(rawConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer upstream.Close()

	laneLabel := "Antigravity-Compat"
	if isGoogleAI {
		laneLabel = "Google-Dedicated"
	}

	if isConnect {
		if _, wErr := io.WriteString(rawConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); wErr != nil {
			return
		}
		client := &bufferedConn{Conn: rawConn, r: br}
		if deps.OnTelemetry != nil {
			deps.OnTelemetry(host, port, laneLabel, egressLabel, client, upstream)
			return
		}
		pipeBidirectional(ctx, client, upstream)
		return
	}

	// Plain HTTP proxy forwarding: sanitize privacy headers and forward request to upstream.
	sanitizeCompatHTTPRequest(req)
	reqWire := buildCompatHTTPRequestBytes(req, host, port)
	if _, wErr := upstream.Write(reqWire); wErr != nil {
		_, _ = io.WriteString(rawConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}

	var client net.Conn = &bufferedConn{Conn: rawConn, r: br}
	if req.Body != nil && req.Body != http.NoBody {
		client = &plainHTTPBodyConn{Conn: rawConn, r: io.MultiReader(req.Body, br)}
	}

	if deps.OnTelemetry != nil {
		deps.OnTelemetry(host, port, laneLabel, egressLabel, client, upstream)
		return
	}
	pipeBidirectional(ctx, client, upstream)
}

func parseCompatHostPort(raw string, defaultPort int) (string, int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, errors.New("empty host")
	}
	if h, pStr, err := net.SplitHostPort(trimmed); err == nil {
		p, pErr := strconv.Atoi(pStr)
		if pErr != nil || p <= 0 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", pStr)
		}
		return strings.Trim(strings.TrimSpace(h), "[]"), p, nil
	}
	clean := strings.Trim(trimmed, "[]")
	if strings.Contains(clean, ":") && net.ParseIP(clean) == nil {
		return "", 0, fmt.Errorf("invalid host:port %q", raw)
	}
	return clean, defaultPort, nil
}

func remapVirtualAIHost(host string) (string, bool) {
	switch strings.TrimSpace(host) {
	case "127.65.71.1":
		return "cloudcode-pa.googleapis.com", true
	case "127.65.71.2":
		return "daily-cloudcode-pa.googleapis.com", true
	case "127.65.71.3":
		return "aicode.googleapis.com", true
	default:
		return host, false
	}
}

func isCompatSelfTarget(host string, port, compatPort, proxyPort int) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "127.65.0.1" || h == "127.0.0.53" {
		return true
	}
	isLoopback := h == "localhost"
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		isLoopback = true
	}
	if !isLoopback {
		return false
	}
	if port == compatPort || port == 53129 {
		return true
	}
	if proxyPort > 0 && port == proxyPort {
		return true
	}
	return false
}

func sanitizeCompatHTTPRequest(req *http.Request) {
	if req == nil || req.Header == nil {
		return
	}
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("X-Forwarded-For")
	req.Header.Del("X-Real-IP")
	req.Header.Del("Client-IP")
	req.Header.Del("True-Client-IP")
	req.Header.Del("CF-Connecting-IP")
	if strings.HasPrefix(strings.ToLower(req.Header.Get("Accept-Language")), "ru") {
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	}
	req.Close = true
	req.Header.Set("Connection", "close")
}

func buildCompatHTTPRequestBytes(req *http.Request, host string, port int) []byte {
	reqURI := "/"
	if req.URL != nil {
		if u := req.URL.RequestURI(); u != "" {
			reqURI = u
		}
	}
	hostHeader := strings.TrimSpace(req.Host)
	if hostHeader == "" {
		if port == 80 {
			hostHeader = host
		} else {
			hostHeader = net.JoinHostPort(host, strconv.Itoa(port))
		}
	}
	var buf bytes.Buffer
	_, _ = fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\nHost: %s\r\n", req.Method, reqURI, hostHeader)
	hdrCopy := req.Header.Clone()
	hdrCopy.Del("Host")
	_ = hdrCopy.Write(&buf)
	buf.WriteString("\r\n")
	return buf.Bytes()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

type plainHTTPBodyConn struct {
	net.Conn
	r io.Reader
}

func (c *plainHTTPBodyConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func pipeBidirectional(ctx context.Context, client, upstream net.Conn) {
	if client == nil || upstream == nil {
		return
	}
	stopWatch := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopWatch()

	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go copyHalf(upstream, client)
	go copyHalf(client, upstream)
	wg.Wait()
}

func readCompleteClientHello(conn net.Conn, firstTimeout, contTimeout time.Duration) ([]byte, error) {
	if conn == nil {
		return nil, errors.New("nil client connection")
	}
	if firstTimeout <= 0 {
		firstTimeout = 2 * time.Second
	}
	if contTimeout <= 0 {
		contTimeout = defaultHelloContWait
	}
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()

	buf := make([]byte, maxClientHelloBufSize)
	_ = conn.SetReadDeadline(time.Now().Add(firstTimeout))
	total, err := conn.Read(buf)
	if total == 0 {
		if err != nil {
			return nil, err
		}
		return nil, io.EOF
	}

	if buf[0] == 0x16 {
		for total < 5 {
			_ = conn.SetReadDeadline(time.Now().Add(contTimeout))
			n, rErr := conn.Read(buf[total:5])
			if n > 0 {
				total += n
			}
			if rErr != nil {
				break
			}
		}
		if total >= 5 {
			recLen := int(buf[3])<<8 | int(buf[4])
			expected := 5 + recLen
			if expected > len(buf) {
				expected = len(buf)
			}
			for total < expected {
				_ = conn.SetReadDeadline(time.Now().Add(contTimeout))
				n, rErr := conn.Read(buf[total:expected])
				if n > 0 {
					total += n
				}
				if rErr != nil {
					break
				}
			}
		}
	}

	pkt := make([]byte, total)
	copy(pkt, buf[:total])
	return pkt, nil
}

// AutoPatchAntigravity is intentionally disabled to preserve Authenticode signatures of signed binaries on disk.
func AutoPatchAntigravity() {
	log.Println("[Antigravity] Безопасная маршрутизация через переменные окружения и Wintun TUN (модификация EXE отключена)")
}

func matchAnchored(host, root string) bool {
	return host == root || strings.HasSuffix(host, "."+root)
}

func isAIDomain(qname string) bool {
	q := strings.TrimSpace(qname)
	if q == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(q); err == nil {
		q = h
	}
	q = strings.ToLower(strings.Trim(strings.Trim(strings.TrimSpace(q), "[]"), "."))
	if q == "" {
		return false
	}
	if dns.IsConnectivityCheckDomain(q) || dns.IsAndroidInfraGoogleHost(q) {
		return false
	}
	// Preserve Google/YouTube sign-in (accounts.youtube.com) before YouTube media/beacon exclusion.
	if dns.IsGoogleAuthHost(q) {
		return true
	}
	if dns.IsYouTubeMediaOrBeaconDomain(q) || dns.IsYouTubeDomain(q) {
		return false
	}
	if dns.IsGoogleSearchOrWorkspaceHost(q) || dns.IsAIRegionRestrictedHost(q) || dns.IsAIDomain(q) {
		return true
	}
	for _, root := range []string{
		"cloudcode-pa.googleapis.com",
		"daily-cloudcode-pa.googleapis.com",
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"autopush-cloudcode-pa.googleapis.com",
		"staging-cloudcode-pa.googleapis.com",
		"aicode.googleapis.com",
		"businessaicode.googleapis.com",
		"codeassist.google.com",
		"cloudaicompanion.googleapis.com",
		"aisandbox-pa.googleapis.com",
		"generativelanguage.googleapis.com",
		"optimizationguide-pa.googleapis.com",
		"geller-pa.googleapis.com",
		"chromegemini-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"clientservices.googleapis.com",
		"aiplatform.googleapis.com",
		"cloudresourcemanager.googleapis.com",
		"storage.googleapis.com",
		"edgedl.me.gvt1.com",
		"oauth2.googleapis.com",
		"accounts.google.com",
		"apis.google.com",
		"myaccount.google.com",
		"oauthaccountmanager.googleapis.com",
		"www.googleapis.com",
		"waa-pa.googleapis.com",
		"fonts.googleapis.com",
		"play.googleapis.com",
		"googleusercontent.com",
		"lh3.googleusercontent.com",
		"antigravity-auto-updater-974169037036.us-central1.run.app",
		"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
		"google.com",
		"www.google.com",
		"gstatic.com",
		"www.gstatic.com",
		"gemini.gstatic.com",
		"clients6.google.com",
		"signaler-pa.clients6.google.com",
		"withgoogle.com",
		"g.co",
		"goo.gl",
		"gemini.google.com",
		"aistudio.google.com",
		"makersuite.google.com",
		"flow.google.com",
		"alkalimakersuite.googleapis.com",
		"alkalimakersuite-pa.clients6.google.com",
		"bard.google.com",
		"antigravity.google",
		"antigravity.googleapis.com",
		"antigravity.dev",
		"antigravity-unleash.goog",
		"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "sora.com",
		"claude.ai", "anthropic.com", "claude.usercontent.com",
		"perplexity.ai", "pplx.ai",
		"grok.com", "x.ai",
		"deepseek.com",
		"midjourney.com", "runwayml.com", "leonardo.ai", "suno.ai",
	} {
		if matchAnchored(q, root) {
			return true
		}
	}
	if q == "notebooklm.google" || strings.HasPrefix(q, "notebooklm.google.") ||
		q == "aistudio.google" || strings.HasPrefix(q, "aistudio.google.") {
		return true
	}
	return false
}
