package router

import (
	"context"
	"errors"
	"ewwonet/internal/autodetect"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols"
	"ewwonet/internal/protocols/amneziawg"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/protocols/masque"
	"ewwonet/internal/protocols/tgws"
	"ewwonet/internal/tun"
	"fmt"
	"net"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultDialTimeout               = 8 * time.Second
	desyncInitialReadTimeout         = 1500 * time.Millisecond
	overseasInitialReadTimeout       = 2000 * time.Millisecond
	overseasReplayReadTimeout        = 4000 * time.Millisecond
	aiInitialReadTimeout             = 5500 * time.Millisecond
	overseasPostHandshakeReadTimeout = 6 * time.Second
	maxOverseasFirstReadRetries      = 1
	maxFirstWriteCaptureBytes        = 16384
	helloCoalesceWindow              = 15 * time.Millisecond
	clientHandshakeTimeout           = 10 * time.Second
	clientFirstPeekTimeout           = 400 * time.Millisecond
	probeResponseWaitTimeout         = 1600 * time.Millisecond
	videoProbeWaitTimeout            = 850 * time.Millisecond
	videoStandbyProbeWaitTimeout     = 900 * time.Millisecond
	videoDesyncCooldownTTL           = 60 * time.Second
	videoDesyncFailThreshold         = 1
	youtubeMediaOverseasTTL          = 10 * time.Minute
	androidYouTubeOverseasTTL        = 30 * time.Minute
	youtubeGlobalFailWindow          = 60 * time.Second
	youtubeGlobalFailThreshold       = 2
	subscriptionFetchTimeout         = 20 * time.Second
	maxSubscriptionCheckCap          = 3200
	targetVerifiedCountries          = 20
	maxVerifiedPoolSave              = 160
	maxCountryHuntWaves              = 10
)

// Router implements EwwoNet's mixed SOCKS5 + HTTP CONNECT + HTTP proxy listener
// and TUN target dialer using smart multi-lane routing with real DPI desync, SmartDNS, and auto-detect.
type Router struct {
	pm        *manager.ProtocolManager
	tunMgr    *tun.Manager
	dnsClient *dns.DoHClient
	smartDNS  *dns.DoHClient
	dnsHealth *dns.DNSHealthManager
	detector  *autodetect.Detector
	baseDir   string

	mu              sync.RWMutex
	listenAddr      string
	ln              net.Listener
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	compatMu        sync.Mutex
	compatListeners map[int]net.Listener

	strategyMu     sync.RWMutex
	activeStrategy desync.Strategy
	strategyPool   *desync.StrategyPoolManager

	yt4kCapable    atomic.Bool
	ytSpeedBits    atomic.Uint64
	ytStrategyName atomic.Value

	warmupMu         sync.RWMutex
	isScanning       bool
	warmupDone       bool
	warmupProgress   int
	warmupStatus     string
	lastFullWarmupAt time.Time

	scanningAtom              atomic.Bool
	hasCompletedInitialWarmup atomic.Bool
	backgroundHunting         atomic.Bool
	scanMu                    sync.Mutex
	curator                   *poolCurator
	curatorOnce               sync.Once
	agMaintainInFlight        atomic.Bool
	agReplenishInFlight       atomic.Bool
	agLastReplenishUnix       atomic.Int64

	overseasConsecFails atomic.Int32
	aiConsecFails       atomic.Int32
	agConsecFails       atomic.Int32
	stopping            atomic.Bool
	manageKernelDPI     atomic.Bool
	kernelSyncMu        sync.Mutex

	videoDesyncCooldownMu sync.RWMutex
	videoDesyncCooldown   map[string]videoCooldownEntry

	youtubeMediaOverseasUntil   atomic.Int64
	androidYouTubeOverseasUntil atomic.Int64
	androidYTProbeRunning       atomic.Bool
	androidYTProbeLastUnix      atomic.Int64
	youtubeGlobalFailMu         sync.Mutex
	youtubeGlobalFails          []time.Time

	agColdStartMu       sync.Mutex
	agColdStartDoneCh   chan struct{}
	agColdStartCooldown map[string]time.Time
	agColdStartProbeFn  func(ctx context.Context, candidates []harvester.ProxyNode, maxNodes int, timeout time.Duration) int

	smartDNSBackoffUntil atomic.Int64
	smartDNSTargetDialFn func(ctx context.Context, network, addr string) (net.Conn, error)

	tgwsRelay                *tgws.Relay
	masqueMgr                *masque.Manager
	masqueProbeFailStreak    atomic.Int32
	masqueProbeNextUnixNanos atomic.Int64
	channelSelector          *ChannelToolSelector
}

type fastMediaCapable interface {
	HasFastMediaNodes(minMbps float64) bool
}

type eligibleUDPOverseasChecker interface {
	HasEligibleOverseasUDP() bool
}

type bidirectionalSpeedSummaryProvider interface {
	BidirectionalSpeedSummary() (tier0Count, emergencyCount, measuredCount int)
}

type videoCooldownEntry struct {
	fails int
	until time.Time
}

// NewRouter constructs a Router bound to pm, optional tunMgr, optional dnsClient, and baseDir.
func NewRouter(pm *manager.ProtocolManager, tunMgr *tun.Manager, dnsClient *dns.DoHClient, baseDir string) *Router {
	if pm == nil {
		pm = manager.NewManager(DialPhysicalOrDirect)
	}
	if strings.TrimSpace(baseDir) == "" {
		baseDir = "."
	}

	cfg := config.Get()
	desyncPoolPath := filepath.Join(baseDir, "data", "working_desync_strategies.json")
	stratPath := filepath.Join(baseDir, "data", "working_desync_strategy.json")
	strategyPool := desync.NewStrategyPoolManager(desyncPoolPath, stratPath, dialPhysicalCancelAware)
	if dnsClient != nil {
		strategyPool.SetDNSResolver(dnsClient.ResolveA)
	}
	strategyPool.SetShouldRunBackgroundProbe(func() bool {
		cfgNow := config.Get()
		// Keep background WinDivert / ByeDPI strategy pool warmup and evolution active
		// whenever YouTube DPI desync is enabled (even while OverseasEnabled hides IP elsewhere).
		return cfgNow.MasterEnabled && cfgNow.YouTubeDesync
	})
	strat := strategyPool.Active()
	if strat.Name == "" {
		if loaded, err := desync.LoadActiveStrategy(stratPath); err == nil && loaded.Name != "" {
			strat = loaded
		} else {
			strat = desync.PresetToStrategy(cfg.DesyncPreset)
		}
	}

	smartDNS := dns.NewDoHClient(DialPhysicalOrDirect)
	if trimmed := strings.TrimSpace(cfg.SmartDNSURL); trimmed != "" {
		smartDNS.SetEndpoints([]string{trimmed})
	} else {
		smartDNS.SetEndpoints(nil)
	}
	dnsHealth := dns.NewDNSHealthManager(dnsClient, DialPhysicalOrDirect)
	dnsHealth.SetPoolPath(filepath.Join(baseDir, "data", "working_dns_pool.json"))

	tgwsRelay := tgws.NewRelay(DialPhysicalOrDirect)
	if dnsClient != nil {
		tgwsRelay.SetDNSResolver(dnsClient.ResolveA)
	}
	r := &Router{
		pm:                  pm,
		tunMgr:              tunMgr,
		dnsClient:           dnsClient,
		smartDNS:            smartDNS,
		dnsHealth:           dnsHealth,
		baseDir:             baseDir,
		curator:             newPoolCurator(),
		activeStrategy:      strat,
		strategyPool:        strategyPool,
		warmupStatus:        "Ожидание инициализации",
		videoDesyncCooldown: make(map[string]videoCooldownEntry),
		agColdStartCooldown: make(map[string]time.Time),
		tgwsRelay:           tgwsRelay,
		masqueMgr:           masque.NewManager(filepath.Join(baseDir, "data", "warp_credentials.json")),
		channelSelector:     NewChannelToolSelector(),
	}
	dnsHealth.SetOnSmartDNSChanged(func(u string, _ int64) {
		r.ApplyEffectiveSmartDNS(u)
	})
	r.ytStrategyName.Store(strat.Name)
	if strategyPool != nil {
		strategyPool.SetOnActiveChanged(func(s desync.Strategy) {
			if s.Name != "" {
				r.ytStrategyName.Store(s.Name)
			}
		})
	}
	r.detector = autodetect.NewDetector(autodetect.Config{
		PM:                pm,
		SmartDNS:          smartDNS,
		DirectDial:        DialPhysicalOrDirect,
		DesyncDial:        r.desyncProbeDial,
		ListDesyncDialers: r.listAlternativeDesyncDialers,
	})
	var resolveEntryHost func(ctx context.Context, host string) ([]net.IP, error)
	if dnsClient != nil {
		resolveEntryHost = dnsClient.ResolveA
	}
	checker.SetDefaultEntryIPLookupNetwork(DialPhysicalOrDirect, resolveEntryHost)
	if r.masqueMgr != nil {
		var masqueProxyFallback protocols.DialFunc
		if pm != nil {
			var masqueRegCursor atomic.Uint64
			masqueProxyFallback = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
				bc, _ := pm.ReadinessCounts()
				if (pm.GetActiveNode() == nil && bc == 0) || r.hasOnlyLoopbackTestPool() {
					return nil, errors.New("no overseas node available yet for MASQUE registration fallback")
				}
				candidates := pm.ListCandidateNodesDiverse(10, nil)
				if len(candidates) > 0 {
					startIdx := int(masqueRegCursor.Add(1)-1) % len(candidates)
					var lastDialErr error
					for off := 0; off < len(candidates); off++ {
						cand := candidates[(startIdx+off)%len(candidates)]
						attCtx, attCancel := context.WithTimeout(dialCtx, 2500*time.Millisecond)
						conn, err := pm.DialNode(attCtx, cand, addr)
						attCancel()
						if err == nil {
							return conn, nil
						}
						lastDialErr = err
					}
					if lastDialErr != nil {
						return nil, lastDialErr
					}
				}
				conn, _, err := pm.DialOverseasForHost(dialCtx, addr, "api.cloudflareclient.com")
				return conn, err
			}
		}
		r.masqueMgr.SetPhysicalBinders(DialPhysicalOrDirect, tun.ListenPacketPhysical, resolveEntryHost, masqueProxyFallback)
	}
	return r
}

// DialPhysicalOrDirect dials via tun.DialPhysical when a physical NIC index is configured,
// and cleanly falls back to a standard net.Dialer otherwise.
func DialPhysicalOrDirect(ctx context.Context, network, addr string) (net.Conn, error) {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			d := &net.Dialer{Timeout: defaultDialTimeout, KeepAlive: 30 * time.Second}
			return d.DialContext(ctx, network, addr)
		}
	}
	if tun.ShouldDialPhysical() {
		return tun.DialPhysical(ctx, network, addr)
	}
	d := &net.Dialer{Timeout: defaultDialTimeout, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, network, addr)
}

type ctxCancelConn struct {
	net.Conn
	stop func()
}

func (c *ctxCancelConn) NetConn() net.Conn {
	return c.Conn
}

func (c *ctxCancelConn) Close() error {
	if c.stop != nil {
		c.stop()
	}
	return c.Conn.Close()
}

// dialPhysicalCancelAware wraps DialPhysicalOrDirect so any active socket read/write
// unblocks immediately when ctx is canceled during Router.Stop().
func dialPhysicalCancelAware(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := DialPhysicalOrDirect(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}
	if ctx == nil || ctx.Done() == nil {
		return conn, nil
	}
	stopFn := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	return &ctxCancelConn{
		Conn: conn,
		stop: func() { _ = stopFn() },
	}, nil
}

// SetListenAddr overrides the local proxy listener address (e.g. "127.0.0.1:0" for tests).
func (r *Router) SetListenAddr(addr string) {
	r.mu.Lock()
	r.listenAddr = strings.TrimSpace(addr)
	r.mu.Unlock()
}

// Addr returns the bound listener address, or empty string if not started.
func (r *Router) Addr() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.ln != nil {
		return r.ln.Addr().String()
	}
	return r.listenAddr
}

func (r *Router) isSelfListenTarget(targetAddr string) bool {
	listenAddr := strings.TrimSpace(r.Addr())
	if listenAddr == "" {
		return false
	}
	_, listenPort, err := net.SplitHostPort(listenAddr)
	if err != nil || listenPort == "" {
		return false
	}
	host, port, err := net.SplitHostPort(targetAddr)
	if err != nil || port != listenPort {
		return false
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(cleanHost, "localhost") {
		return true
	}
	if ip := net.ParseIP(cleanHost); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// Start begins listening for mixed SOCKS5 + HTTP CONNECT + HTTP proxy connections on 127.0.0.1:<ProxyPort>.
func (r *Router) Start(ctx context.Context) error {
	r.mu.Lock()
	if r.ln != nil {
		r.mu.Unlock()
		return nil
	}
	addr := r.listenAddr
	if addr == "" {
		port := config.Get().ProxyPort
		if port <= 0 || port > 65535 {
			port = 9090
		}
		addr = fmt.Sprintf("127.0.0.1:%d", port)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		r.mu.Unlock()
		return fmt.Errorf("router listen %s: %w", addr, err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	r.stopping.Store(false)
	r.ln = ln
	r.listenAddr = ln.Addr().String()
	r.ctx = runCtx
	r.cancel = cancel
	dh := r.dnsHealth
	sp := r.strategyPool
	r.mu.Unlock()

	// Preload verified overseas pool + custom proxies and reconcile WinDivert Kernel DPI
	// (setting sp.SetKernelEnabled) BEFORE sp.Start() launches its startup audit/replenish goroutine.
	r.preloadVerifiedPool(runCtx)
	r.ReconcileKernelDPI(config.Get())

	if dh != nil {
		dh.Start(runCtx)
	}
	if sp != nil {
		sp.Start(runCtx)
	}

	if config.Get().OverseasEnabled && !r.hasOnlyLoopbackTestPool() {
		r.wg.Add(1)
		go r.probeTransportsLoop(runCtx)
	}

	if ctx != nil {
		r.wg.Add(1)
		go func() {
			defer recoverAndLogRouter("Start.ctxWatcher")
			select {
			case <-ctx.Done():
				// Decrement r.wg BEFORE stopping so r.Stop()->r.wg.Wait() never self-deadlocks.
				r.wg.Done()
				r.stopForContext(runCtx)
			case <-runCtx.Done():
				r.wg.Done()
			}
		}()
	}

	r.wg.Add(1)
	go r.acceptLoop(runCtx, ln)

	diag.Log("ROUTER", "Mixed SOCKS5/HTTP proxy listening on %s", ln.Addr().String())
	return nil
}

func recoverAndLogRouter(scope string) {
	if rec := recover(); rec != nil {
		diag.Log("PANIC", "router[%s]: %v\n%s", scope, rec, debug.Stack())
	}
}

// stopForContext shuts down the router only if targetCtx is still the active run context.
func (r *Router) stopForContext(targetCtx context.Context) {
	r.mu.RLock()
	sameRun := r.ctx == targetCtx
	r.mu.RUnlock()
	if sameRun {
		_ = r.Stop()
	}
}

// Stop closes the proxy listener and waits for active handlers and background workers to terminate.
func (r *Router) Stop() error {
	r.stopping.Store(true)
	r.mu.Lock()
	ln := r.ln
	cancel := r.cancel
	det := r.detector
	dh := r.dnsHealth
	sp := r.strategyPool
	r.ln = nil
	r.cancel = nil
	r.ctx = nil
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if dh != nil {
		dh.Stop()
	}
	if sp != nil {
		sp.Stop()
	}
	if r.manageKernelDPI.Load() {
		if err := desync.GlobalKernelEngine().Stop(); err != nil {
			diag.Log("ROUTER", "WinDivert 2.2 shutdown warning: %v", err)
		}
	}
	if det != nil {
		det.Stop()
	}
	var closeErr error
	if ln != nil {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			closeErr = err
		}
	}
	r.StopCompatRelays()
	if r.masqueMgr != nil {
		_ = r.masqueMgr.Close()
	}
	r.wg.Wait()
	amneziawg.StopNodeManagers()
	if inst := amneziawg.Instance; inst != nil {
		inst.Stop()
	}
	diag.Log("ROUTER", "Router stopped")
	return closeErr
}
