//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ewwonet/internal/antigravity"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/kb"
	"ewwonet/internal/perf"
	"ewwonet/internal/protocols/amneziawg"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/router"
	"ewwonet/internal/sysproxy"
	"ewwonet/internal/tun"
	"ewwonet/internal/updater"
	"ewwonet/internal/web"
)

const (
	coreMutexName           = `Global\EwwoNet_Core_Mutex_v1`
	subscriptionRefreshFreq = 3 * time.Minute
	gracefulStopTimeout     = 5 * time.Second
)

func singleInstanceMutexName(isolated bool) string {
	if isolated {
		return ""
	}
	return coreMutexName
}

func globalMutexSecurityAttributes() *windows.SecurityAttributes {
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;WD)")
	if err != nil {
		return nil
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
}

func main() {
	if code := mainExit(); code != 0 {
		os.Exit(code)
	}
}

func mainExit() int {
	configFlag := flag.String("config", "", "Optional path to ewwonet_config.json")
	proxyPortFlag := flag.Int("proxy-port", 0, "Optional override for local proxy port")
	dashboardPortFlag := flag.Int("dashboard-port", 0, "Optional override for dashboard API port")
	isolatedFlag := flag.Bool("isolated", false, "Run isolated without global mutex or OS sysproxy/DNS mutations")
	cleanupFlag := flag.Bool("cleanup", false, "Run one-shot OS proxy, DNS, route, policy, and TUN cleanup and exit")
	flag.Parse()

	exeDir := resolveExeDir()
	workDir := exeDir
	if *configFlag != "" {
		workDir = filepath.Dir(*configFlag)
	}

	if *cleanupFlag {
		if err := diag.Init(workDir); err != nil {
			fmt.Fprintf(os.Stderr, "diag.Init warning: %v\n", err)
		}
		defer func() { _ = diag.Close() }()

		cleanupPort := resolveCleanupProxyPort(*configFlag, exeDir, *proxyPortFlag)
		diag.Log("CORE", "Running one-shot --cleanup for EwwoNet Core v%s (proxyPort=%d)", config.Version, cleanupPort)
		if err := RunFullExitCleanup(cleanupPort); err != nil {
			diag.Log("CORE", "One-shot --cleanup completed with warning: %v", err)
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		} else {
			diag.Log("CORE", "One-shot --cleanup completed cleanly")
		}
		return 0
	}

	// Single-instance guard across all Windows sessions (skipped in -isolated smoke/test mode)
	if mutexName := singleInstanceMutexName(*isolatedFlag); mutexName != "" {
		mutexPtr, err := windows.UTF16PtrFromString(mutexName)
		if err == nil {
			handle, mErr := windows.CreateMutex(globalMutexSecurityAttributes(), false, mutexPtr)
			if handle != 0 {
				defer windows.CloseHandle(handle)
			}
			if errors.Is(mErr, windows.ERROR_ALREADY_EXISTS) {
				return 0
			}
		}
	}

	if err := diag.Init(workDir); err != nil {
		fmt.Fprintf(os.Stderr, "diag.Init warning: %v\n", err)
	}

	var stderrFile *os.File
	if f, sErr := diag.OpenStderrCrashFile(workDir); sErr != nil {
		diag.Log("CORE", "OpenStderrCrashFile warning: %v", sErr)
	} else {
		_, _ = fmt.Fprintf(f, "=== ewwonet_core v%s started %s ===\n", config.Version, time.Now().Format(time.RFC3339))
		os.Stderr = f
		log.SetOutput(f)
		if hErr := windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd())); hErr != nil {
			diag.Log("CORE", "SetStdHandle(STD_ERROR_HANDLE) warning: %v", hErr)
		}
		stderrFile = f
	}
	defer func() {
		_ = diag.Close()
		if stderrFile != nil {
			_ = stderrFile.Sync()
			_ = stderrFile.Close()
		}
	}()

	return runCore(exeDir, workDir, *configFlag, *proxyPortFlag, *dashboardPortFlag, *isolatedFlag)
}

func runCore(exeDir, workDir, configPathFlag string, proxyPortOverride, dashboardPortOverride int, isolated bool) (exitCode int) {
	defer func() {
		if r := recover(); r != nil {
			diag.LogPanic("runCore", r)
			_, _ = fmt.Fprintf(os.Stderr, "%s [PANIC] runCore panic: %v\n%s\n", time.Now().Format(time.RFC3339), r, debug.Stack())
			if !isolated {
				if cleanErr := RunGracefulExitCleanup(); cleanErr != nil {
					diag.Log("CORE", "Fatal panic exit cleanup warning: %v", cleanErr)
				}
			}
			exitCode = 1
		}
	}()

	diag.Log("CORE", "Starting EwwoNet Core v%s (Ewwo) in %s (isolated=%v)", config.Version, workDir, isolated)

	cfgPath := filepath.Join(exeDir, "ewwonet_config.json")
	if configPathFlag != "" {
		cfgPath = configPathFlag
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		diag.Log("CORE", "Config load warning (%s): %v — using defaults", cfgPath, err)
		config.SetConfigPath(cfgPath)
		cfg = config.DefaultConfig()
	}
	if proxyPortOverride > 0 || dashboardPortOverride > 0 {
		_ = config.Update(func(c *config.AppConfig) {
			if proxyPortOverride > 0 {
				c.ProxyPort = proxyPortOverride
			}
			if dashboardPortOverride > 0 {
				c.DashboardPort = dashboardPortOverride
			}
		})
		cfg = config.Get()
	}

	kbPath := filepath.Join(workDir, "data", "knowledge_base.json")
	if err := kb.Init(kbPath); err != nil {
		diag.Log("CORE", "KB init warning (%s): %v", kbPath, err)
	}

	// Stop/clean conflicting external tools BEFORE RecoverStaleDNSOnStartup, Wintun orphan cleanup,
	// gateway discovery, and binding local ports 53 / 53129 / TUN.
	var physIf uint32
	if !isolated {
		if cfg.MasterEnabled {
			cStatus, cErr := sysproxy.CleanupExternalProxyConflicts(cfg.AutoTakeoverConflicts)
			if cStatus.LastCleanupSummary != "" {
				diag.Log("SYSPROXY", "Startup external proxy conflict check: %s", cStatus.LastCleanupSummary)
			}
			if cStatus.AntigravityRestartRequired {
				diag.Log("SYSPROXY", "Antigravity/language_server is active with cleared/stale AG_LS_PROXY; restart Antigravity IDE to apply updated proxy env")
			}
			if cErr != nil {
				diag.Log("SYSPROXY", "Startup external proxy conflict cleanup warning: %v", cErr)
			}
		}

		if tun.IsAdmin() {
			if recovered, recErr := sysproxy.RecoverStaleDNSOnStartup(); recErr != nil {
				diag.Log("DNS", "Startup DNS recovery warning: %v", recErr)
			} else if recovered {
				diag.Log("DNS", "Recovered stale DNS backup/dirty state from previous session")
			}
			if err := tun.CleanupOrphanedWintunAdapters(); err != nil {
				diag.Log("TUN", "Orphan cleanup warning: %v", err)
			}
		}

		if _, gwIf, gwErr := tun.GetPhysicalDefaultGateway(); gwErr == nil && gwIf != 0 {
			physIf = gwIf
			tun.SetPhysicalInterfaceIndex(physIf)
			diag.Log("CORE", "Physical interface index detected: %d", physIf)
		}
	} else {
		if _, gwIf, gwErr := tun.GetPhysicalDefaultGateway(); gwErr == nil && gwIf != 0 {
			physIf = gwIf
			tun.SetPhysicalInterfaceIndex(physIf)
		}
	}
	tuner := perf.InitForInterface(physIf)
	diag.Log("PERF", "Hardware & network auto-tuner: %s", tuner.SummaryString())

	dns.SetBootstrapIPBlacklistChecker(func(ctx context.Context, ips []string) map[string]bool {
		countries := checker.LookupEntryIPCountriesBatch(ctx, ips, router.DialPhysicalOrDirect)
		if len(countries) == 0 {
			return nil
		}
		banned := make(map[string]bool)
		for ip, cc := range countries {
			if config.IsCountryBanned(cc) {
				banned[ip] = true
			}
		}
		return banned
	})

	// Start local DNS forwarder when privileged/available; always clean stale NRPT rules if disabled or port 53 bind fails.
	var (
		dnsSrv    *dns.Server
		dnsClient *dns.DoHClient
	)
	if !isolated && tun.IsAdmin() {
		if srv, dnsErr := dns.StartServer("127.0.0.1:53", router.DialPhysicalOrDirect); dnsErr == nil {
			dnsSrv = srv
			dnsClient = srv.Client()
			dnsClient.SetOnResolveHook(func(domain string, ips []net.IP) {
				if !config.Get().YouTubeDesync {
					return
				}
				if !dns.IsYouTubeDomain(domain) && !dns.IsGoogleVideoDomain(domain) {
					return
				}
				k := desync.GlobalKernelEngine()
				if k == nil || !k.IsActive() {
					return
				}
				k.AllowTargetDomain(domain)
				for _, ip := range ips {
					k.AllowTargetIP(ip)
				}
			})
			diag.Log("DNS", "Local DoH DNS server listening on %s", srv.Addr())
			if cfg.MasterEnabled {
				if dirtyErr := sysproxy.SetDNSDirty(true); dirtyErr != nil {
					diag.Log("DNS", "SetDNSDirty warning: %v", dirtyErr)
				}
				if !sysproxy.WaitForLocalSmartDNS("127.0.0.1:53", 2*time.Second) {
					diag.Log("DNS", "Local SmartDNS readiness probe timed out; skipping physical NIC DNS redirection")
					if nrptErr := sysproxy.RestoreAutonomousDNS(); nrptErr != nil {
						diag.Log("DNS", "NRPT restore warning: %v", nrptErr)
					} else {
						_ = sysproxy.SetDNSDirty(false)
					}
				} else if nrptErr := sysproxy.ConfigureAutonomousDNS("127.0.0.1"); nrptErr != nil {
					diag.Log("DNS", "NRPT config warning: %v", nrptErr)
				}
			} else {
				if nrptErr := sysproxy.RestoreAutonomousDNS(); nrptErr != nil {
					diag.Log("DNS", "NRPT restore warning: %v", nrptErr)
				}
				_ = sysproxy.SetDNSDirty(false)
			}
		} else {
			diag.Log("DNS", "Local DNS port 53 unavailable (%v); restoring stale NRPT and using embedded DoH client", dnsErr)
			if nrptErr := sysproxy.RestoreAutonomousDNS(); nrptErr != nil {
				diag.Log("DNS", "NRPT cleanup warning: %v", nrptErr)
			}
			_ = sysproxy.SetDNSDirty(false)
		}
	}
	if dnsClient == nil {
		dnsClient = dns.NewDoHClient(router.DialPhysicalOrDirect)
	}
	if !isolated {
		dnsClient.SetLocalLANResolver(tun.ListenLANPacketPhysical, tun.GetPhysicalLANEndpoints)
	}
	amneziawg.SetResolver(func(resCtx context.Context, host string) (string, error) {
		ips, rErr := dnsClient.ResolveA(resCtx, host)
		if rErr != nil {
			return "", rErr
		}
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil {
				return ip4.String(), nil
			}
		}
		return "", fmt.Errorf("no IPv4 A record for %s", host)
	})

	pm := manager.NewManager(router.DialPhysicalOrDirect)
	pm.SetPacketListener(tun.ListenPacketPhysical)
	socksAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	tunMgr := tun.NewManager(socksAddr, dnsClient)
	rtr := router.NewRouter(pm, tunMgr, dnsClient, workDir)
	rtr.SetManageKernelDPI(!isolated && tun.IsAdmin())
	tunMgr.SetDialTarget(rtr.TunDialTarget)
	tunMgr.SetShouldBypassUDP(rtr.TunShouldBypassUDP)
	tunMgr.SetShouldBypassUDPForApp(rtr.TunShouldBypassUDPForApp)
	tunMgr.SetDialUDPTarget(rtr.TunDialUDPTarget)
	amneziawg.SetNotifyEndpointHook(func(endpointIP string) {
		if ip := net.ParseIP(strings.Trim(strings.TrimSpace(endpointIP), "[]")); ip != nil {
			tunMgr.AddProxyBypassIPs([]net.IP{ip})
		}
	})
	defer amneziawg.SetNotifyEndpointHook(nil)

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancelRoot := context.WithCancel(sigCtx)
	defer cancelRoot()

	shutdownCh := make(chan struct{}, 1)
	cleanupDone := make(chan struct{})
	finishCleanup := sync.OnceFunc(func() { close(cleanupDone) })
	triggerShutdown := func() {
		cancelRoot()
		select {
		case shutdownCh <- struct{}{}:
		default:
		}
	}

	stopShutdownMonitor := startShutdownMonitor(triggerShutdown, cleanupDone)
	defer func() {
		finishCleanup()
		stopShutdownMonitor()
	}()

	if err := rtr.Start(ctx); err != nil {
		diag.Log("CORE", "Fatal: failed to start router: %v", err)
		if !isolated {
			if cleanErr := RunGracefulExitCleanup(cfg.ProxyPort); cleanErr != nil {
				diag.Log("CORE", "Startup abort cleanup warning: %v", cleanErr)
			}
		}
		if dnsSrv != nil {
			_ = dnsSrv.Stop()
		}
		return 1
	}

	if !isolated && tun.IsAdmin() {
		antigravity.CleanupStaleLoopbackProxyEnv(cfg.ProxyPort)
		reconcileConflictTakeover(cfg, "Startup pre-engine")
		syncCompatRelays(ctx, rtr, cfg)
		antigravity.StartEngine(cfg.ProxyPort, antigravity.EngineDeps{
			DialAI: rtr.DialForAntigravityEngine,
			LookupDNS: func(query []byte) []byte {
				dCtx, dCancel := context.WithTimeout(ctx, 3*time.Second)
				defer dCancel()
				resp, dErr := dnsClient.Exchange(dCtx, query)
				if dErr != nil {
					return nil
				}
				return resp
			},
			ExternalAGActive: func() bool {
				st := sysproxy.DetectConflictStatus()
				shieldActive := antigravity.GlobalEngine.IsShieldActive()
				for _, t := range st.ActiveTools {
					low := strings.ToLower(strings.TrimSpace(t))
					if shieldActive && strings.Contains(low, "127.0.0.53:53") {
						continue
					}
					if strings.Contains(low, "ag_dns") || strings.Contains(low, "ag_") || strings.Contains(low, "antigravity_unlocker") {
						return true
					}
				}
				return false
			},
		})
		sysproxy.SetCompatActiveChecker(antigravity.GlobalEngine.IsCompatListenerActive)
		defer sysproxy.SetCompatActiveChecker(nil)
		web.SetRuntimeApplyHook(func(curCfg config.AppConfig) {
			reconcileConflictTakeover(curCfg, "Runtime apply")
			syncCompatRelays(ctx, rtr, curCfg)
			rtr.ReconcileKernelDPI(curCfg)
			antigravity.GlobalEngine.Reconcile()
			_ = sysproxy.DetectConflictStatus()
		})
		defer web.SetRuntimeApplyHook(nil)
	}

	web.SetConflictHandlers(
		func() web.ConflictStatusSnapshot {
			return toWebConflictSnapshot(sysproxy.DetectConflictStatus())
		},
		func(force bool) (web.ConflictStatusSnapshot, error) {
			st, err := sysproxy.CleanupExternalProxyConflicts(force)
			return toWebConflictSnapshot(st), err
		},
		func() string {
			return sysproxy.LastConflictSummary().LastCleanupSummary
		},
	)
	webSrv := web.NewServer(pm, rtr, tunMgr, dnsClient, shutdownCh)
	webSrv.SetManageSystemDNS(!isolated && tun.IsAdmin() && dnsSrv != nil)
	webSrv.SetManageSystemProxy(!isolated)
	updFallbackDial, updOnFail := pm.NewRotatingFallbackDialer(true)
	updMgr := updater.NewManager(updater.Config{
		CurrentVersion: config.Version,
		WorkDir:        workDir,
		LatestURL:      updater.DefaultLatestAPIURL,
		Disabled:       isolated,
		DialContext:    router.DialPhysicalOrDirect,
		FallbackDialContext: func(dialCtx context.Context, network string, addr string) (net.Conn, error) {
			curCfg := config.Get()
			if !curCfg.MasterEnabled || !curCfg.OverseasEnabled {
				return nil, errors.New("updater fallback disabled while master/overseas tunnel is off")
			}
			return updFallbackDial(dialCtx, network, addr)
		},
		OnBackupFailureFn: updOnFail,
		PreferFallbackFn: func() bool {
			curCfg := config.Get()
			return curCfg.MasterEnabled && curCfg.OverseasEnabled && pm.GetActiveNode() != nil
		},
		LogFn: func(format string, args ...any) {
			diag.Log("UPDATER", format, args...)
		},
		TriggerShutdownFn: triggerShutdown,
	})
	webSrv.SetUpdater(updMgr)
	if err := webSrv.Start(ctx); err != nil {
		diag.Log("CORE", "Fatal: failed to start web dashboard: %v", err)
		_ = rtr.Stop()
		_ = tunMgr.Stop()
		if !isolated {
			if tun.IsAdmin() {
				antigravity.StopEngine()
			}
			if cleanErr := RunGracefulExitCleanup(cfg.ProxyPort); cleanErr != nil {
				diag.Log("CORE", "Web startup abort cleanup warning: %v", cleanErr)
			}
		}
		if dnsSrv != nil {
			_ = dnsSrv.Stop()
		}
		return 1
	}

	// Bring up Web API BEFORE potentially slow Wintun/Netsh/SysProxy initialization so GUI never times out.
	tunRunning := false
	if ctx.Err() == nil && !isolated && cfg.MasterEnabled && cfg.TunMode {
		tunRunning = tunMgr.SynchronizeTunState(ctx, true)
	}
	if ctx.Err() == nil && !isolated {
		if !tunRunning || cfg.ProxyBrowsers || cfg.ProxyApps {
			if err := sysproxy.ApplyProxyState(cfg); err != nil {
				diag.Log("SYSPROXY", "Initial ApplyProxyState warning: %v", err)
			}
		} else {
			// Ensure stale proxy flags are cleaned if TUN is active and browser/app proxying is disabled.
			_ = sysproxy.ApplyProxyState(cfg)
		}
	}

	// Background node warmup, traffic anti-stutter sampler, & 3-minute adaptive pool maintenance loop.
	bgCtx, bgCancel := context.WithCancel(ctx)
	var bgWG sync.WaitGroup
	var bgPanicked atomic.Bool
	if ctx.Err() == nil {
		updMgr.Start(bgCtx)
		handleBgPanic := func(loopName string, r any) {
			bgPanicked.Store(true)
			diag.LogPanic(loopName, r)
			_, _ = fmt.Fprintf(os.Stderr, "%s [PANIC] %s panic: %v\n%s\n", time.Now().Format(time.RFC3339), loopName, r, debug.Stack())
			if !isolated {
				if tun.IsAdmin() {
					antigravity.StopEngine()
				}
				if cleanErr := RunGracefulExitCleanup(cfg.ProxyPort); cleanErr != nil {
					diag.Log("CORE", "%s panic cleanup warning: %v", loopName, cleanErr)
				}
			}
			triggerShutdown()
		}

		bgWG.Add(2)
		go func() {
			defer bgWG.Done()
			defer func() {
				if r := recover(); r != nil {
					handleBgPanic("warmupLoop", r)
				}
			}()
			rtr.WarmupNodes(bgCtx)
			updMgr.TriggerAsyncCheckIfPending(bgCtx)

			ticker := time.NewTicker(subscriptionRefreshFreq)
			defer ticker.Stop()
			for {
				select {
				case <-bgCtx.Done():
					return
				case <-ticker.C:
					rtr.MaintainPoolOrWarmup(bgCtx)
					updMgr.TriggerAsyncCheckIfPending(bgCtx)
					_ = kb.Save()
				}
			}
		}()

		go func() {
			defer bgWG.Done()
			defer func() {
				if r := recover(); r != nil {
					handleBgPanic("bgLoop", r)
				}
			}()

			trafficTicker := time.NewTicker(2 * time.Second)
			conflictTicker := time.NewTicker(15 * time.Second)
			defer trafficTicker.Stop()
			defer conflictTicker.Stop()
			for {
				select {
				case <-bgCtx.Done():
					return
				case nowTs := <-trafficTicker.C:
					var totalBytes uint64
					if dUp := desync.GetBytesUp(); dUp > 0 {
						totalBytes += uint64(dUp)
					}
					if dDown := desync.GetBytesDown(); dDown > 0 {
						totalBytes += uint64(dDown)
					}
					if tunMgr != nil {
						tStats := tunMgr.Stats()
						if tStats.BytesUp > 0 {
							totalBytes += uint64(tStats.BytesUp)
						}
						if tStats.BytesDown > 0 {
							totalBytes += uint64(tStats.BytesDown)
						}
					}
					tuner.SampleTrafficBytes(totalBytes, nowTs)
				case <-conflictTicker.C:
					if !isolated {
						curCfg := config.Get()
						if reconcileConflictTakeover(curCfg, "Auto-takeover") && tun.IsAdmin() {
							antigravity.GlobalEngine.Reconcile()
							_ = sysproxy.DetectConflictStatus()
						}
						syncCompatRelays(bgCtx, rtr, curCfg)
					}
				}
			}
		}()
	}

	// Wait for OS termination signal, Windows session end, or /api/shutdown request.
	select {
	case <-ctx.Done():
		diag.Log("CORE", "Shutdown requested via OS signal")
	case <-shutdownCh:
		diag.Log("CORE", "Shutdown requested via dashboard or OS shutdown monitor")
	}

	// Deterministic clean shutdown sequence:
	// Web -> Router -> TUN -> DNS -> SysProxy/NRPT cleanup -> FlushDNS -> bgWG.Wait -> KB Save -> Diag Close
	bgCancel()

	stopCtx, stopCancel := context.WithTimeout(context.Background(), gracefulStopTimeout)
	if err := webSrv.Stop(stopCtx); err != nil {
		diag.Log("WEB", "Web shutdown warning: %v", err)
	}
	stopCancel()
	updMgr.Stop()

	if !isolated && tun.IsAdmin() {
		antigravity.StopEngine()
	}
	if err := rtr.Stop(); err != nil {
		diag.Log("ROUTER", "Router shutdown warning: %v", err)
	}
	amneziawg.StopNodeManagers()
	if err := tunMgr.Stop(); err != nil {
		diag.Log("TUN", "TUN shutdown warning: %v", err)
	}
	if !isolated {
		// Restore OS DNS and proxy settings BEFORE stopping local DNS port 53 so
		// adapters are never pointed at a closed loopback socket during shutdown.
		if err := RunGracefulExitCleanup(cfg.ProxyPort); err != nil {
			diag.Log("CORE", "Graceful exit cleanup warning: %v", err)
		}
	}
	if dnsSrv != nil {
		if err := dnsSrv.Stop(); err != nil {
			diag.Log("DNS", "DNS server shutdown warning: %v", err)
		}
	}

	bgDone := make(chan struct{})
	go func() {
		bgWG.Wait()
		close(bgDone)
	}()
	select {
	case <-bgDone:
	case <-time.After(1500 * time.Millisecond):
		diag.Log("CORE", "Background warmup still unwinding on shutdown; exiting cleanly")
	}
	_ = kb.Save()
	finishCleanup()
	stopShutdownMonitor()
	diag.Log("CORE", "EwwoNet Core stopped cleanly")
	if bgPanicked.Load() {
		return 1
	}
	return 0
}

type conflictTakeoverEnv struct {
	detectConflicts  func() sysproxy.ConflictStatus
	cleanupActive    func(force bool) (sysproxy.ConflictStatus, error)
	cleanupDeadTails func() (sysproxy.ConflictStatus, error)
}

func defaultConflictTakeoverEnv() conflictTakeoverEnv {
	return conflictTakeoverEnv{
		detectConflicts:  sysproxy.DetectConflictStatus,
		cleanupActive:    sysproxy.CleanupExternalProxyConflicts,
		cleanupDeadTails: sysproxy.CleanupDeadConflictTails,
	}
}

func reconcileConflictTakeover(cfg config.AppConfig, stage string) bool {
	return reconcileConflictTakeoverWithEnv(defaultConflictTakeoverEnv(), cfg, stage)
}

func reconcileConflictTakeoverWithEnv(env conflictTakeoverEnv, cfg config.AppConfig, stage string) bool {
	if !cfg.MasterEnabled || env.detectConflicts == nil {
		return false
	}
	if strings.TrimSpace(stage) == "" {
		stage = "Reconcile"
	}
	det := env.detectConflicts()
	if cfg.AutoTakeoverConflicts && len(det.ActiveTools) > 0 {
		if env.cleanupActive == nil {
			return false
		}
		cStatus, cErr := env.cleanupActive(true)
		if cStatus.LastCleanupSummary != "" {
			diag.Log("SYSPROXY", "%s conflict cleanup: %s", stage, cStatus.LastCleanupSummary)
		}
		if cErr != nil {
			diag.Log("SYSPROXY", "%s conflict cleanup warning: %v", stage, cErr)
		}
		return true
	}
	if det.DeadTailsPresent {
		if env.cleanupDeadTails == nil {
			return false
		}
		cStatus, cErr := env.cleanupDeadTails()
		if cStatus.LastCleanupSummary != "" {
			diag.Log("SYSPROXY", "%s dead tail cleanup: %s", stage, cStatus.LastCleanupSummary)
		}
		if cErr != nil {
			diag.Log("SYSPROXY", "%s dead tail cleanup warning: %v", stage, cErr)
		}
		return cStatus.LastCleanupSummary != ""
	}
	return false
}

func resolveExeDir() string {
	exe, err := os.Executable()
	if err == nil && exe != "" {
		return filepath.Dir(exe)
	}
	wd, err := os.Getwd()
	if err == nil && wd != "" {
		return wd
	}
	return "."
}

func syncCompatRelays(ctx context.Context, rtr *router.Router, cfg config.AppConfig) {
	if rtr == nil {
		return
	}
	if !cfg.MasterEnabled || !cfg.AutoTakeoverConflicts {
		rtr.StopCompatRelays()
		sysproxy.SetCompatRelayStatus(nil, nil)
		return
	}
	disc := sysproxy.DiscoverDeadLoopbackCompatPorts(cfg.ProxyPort, cfg.DashboardPort)
	active, failed := rtr.SyncCompatRelays(ctx, disc.Ports, disc.AppPorts)
	var blockedApps []string
	if len(failed) > 0 && len(disc.BlockedNoDNSApps) > 0 {
		noDNSSet := make(map[string]struct{}, len(disc.BlockedNoDNSApps))
		for _, a := range disc.BlockedNoDNSApps {
			noDNSSet[strings.ToLower(a)] = struct{}{}
		}
		seen := make(map[string]struct{})
		for p := range failed {
			for _, app := range disc.AppPorts[p] {
				low := strings.ToLower(app)
				if _, strict := noDNSSet[low]; !strict {
					continue
				}
				if _, dup := seen[low]; dup {
					continue
				}
				seen[low] = struct{}{}
				blockedApps = append(blockedApps, app)
				diag.Log("COMPAT", "App %s uses --host-resolver-rules MAP * ~NOTFOUND with unavailable proxy port %d", app, p)
			}
		}
	}
	sysproxy.SetCompatRelayStatus(active, blockedApps)
}

func toWebConflictSnapshot(st sysproxy.ConflictStatus) web.ConflictStatusSnapshot {
	tools := append([]string(nil), st.ActiveTools...)
	if tools == nil {
		tools = []string{}
	}
	compat := sysproxy.GetCompatRelayStatus()
	return web.ConflictStatusSnapshot{
		ActiveTools:                tools,
		DeadTailsPresent:           st.DeadTailsPresent,
		HasAGLSProxy:               st.HasAGLSProxy,
		HasAGNRPT:                  st.HasAGNRPT,
		HasNekoBoxLeftover:         st.HasNekoBoxLeftover,
		AntigravityRestartRequired: st.AntigravityRestartRequired,
		LastCleanupSummary:         st.LastCleanupSummary,
		CompatRelayPorts:           compat.ActivePorts,
		CompatBlockedApps:          compat.BlockedApps,
	}
}
