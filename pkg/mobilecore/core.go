package mobilecore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/kb"
	"ewwonet/internal/perf"
	"ewwonet/internal/protocols/amneziawg"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/router"
	"ewwonet/internal/tun"
	"ewwonet/internal/updater"
	"ewwonet/internal/web"
)

const subscriptionRefreshFreq = 3 * time.Minute

// SocketProtector wraps Android VpnService.protect(int socketFd) so outbound
// sockets opened by EwwoNet never loop back into the active Android VPN TUN.
type SocketProtector interface {
	Protect(fd int32) bool
}

type androidCore struct {
	opMu  sync.Mutex
	vpnMu sync.Mutex

	workDir       string
	enableWarmup  bool
	rootCtx       context.Context
	cancelRoot    context.CancelFunc
	bgWG          sync.WaitGroup
	dnsClient     *dns.DoHClient
	pm            *manager.ProtocolManager
	tunMgr        *tun.Manager
	rtr           *router.Router
	updMgr        *updater.Manager
	webSrv        *web.Server
	webHandler    http.Handler
	shutdownCh    chan struct{}
	initialized   bool
	vpnActive     atomic.Bool
	stopGen       atomic.Uint64
}

var (
	core        atomic.Pointer[androidCore]
	lifecycleMu sync.Mutex
)

// InitCore initializes all EwwoNet core subsystems inside writable Android app storage workDir
// and starts background subscription warmup/maintenance without blocking the UI thread.
func InitCore(workDir string) error {
	return initCoreInternal(workDir, true)
}

func initCoreInternal(workDir string, enableWarmup bool) error {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	dir := strings.TrimSpace(workDir)
	if dir == "" {
		return errors.New("workDir is required")
	}
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	_ = os.Chdir(dir)

	if prev := core.Load(); prev != nil && prev.IsInitialized() {
		return nil
	}

	inst := &androidCore{
		workDir:      dir,
		enableWarmup: enableWarmup,
		shutdownCh:   make(chan struct{}, 1),
	}
	if err := inst.start(); err != nil {
		return err
	}
	if !core.CompareAndSwap(nil, inst) {
		_ = inst.stop()
	}
	return nil
}

func (c *androidCore) IsInitialized() bool {
	if c == nil {
		return false
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.initialized
}

func (c *androidCore) start() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if c.initialized {
		return nil
	}

	if err := diag.Init(c.workDir); err != nil {
		diag.Log("CORE", "diag.Init warning (%s): %v", c.workDir, err)
	}
	diag.Log("CORE", "Starting EwwoNet Android Core v%s (Ewwo) in %s", config.Version, c.workDir)

	cfgPath := filepath.Join(c.workDir, "ewwonet_config.json")
	if _, err := config.Load(cfgPath); err != nil {
		diag.Log("CORE", "Config load warning (%s): %v — using defaults", cfgPath, err)
		config.SetConfigPath(cfgPath)
	}
	_ = config.Update(func(cfg *config.AppConfig) {
		cfg.TunMode = true
		cfg.ProxyBrowsers = false
		cfg.ProxyApps = false
		cfg.AutoStart = false
		if !c.vpnActive.Load() {
			cfg.MasterEnabled = false
		}
	})

	kbPath := filepath.Join(c.workDir, "data", "knowledge_base.json")
	if err := kb.Init(kbPath); err != nil {
		diag.Log("CORE", "KB init warning (%s): %v", kbPath, err)
	}

	tuner := perf.InitForInterface(0)
	diag.Log("PERF", "Android auto-tuner initialized: %s", tuner.SummaryString())

	dns.SetBootstrapIPBlacklistChecker(func(ctx context.Context, ips []string) map[string]bool {
		countries := checker.LookupEntryIPCountriesBatch(ctx, ips, router.DialPhysicalOrDirect)
		if len(countries) == 0 {
			return nil
		}
		banned := make(map[string]bool, len(countries))
		for ip, cc := range countries {
			if config.IsCountryBanned(cc) {
				banned[ip] = true
			}
		}
		return banned
	})

	c.dnsClient = dns.NewDoHClient(router.DialPhysicalOrDirect)
	c.dnsClient.SetLocalLANResolver(tun.ListenLANPacketPhysical, tun.GetPhysicalLANEndpoints)
	amneziawg.SetResolver(func(resCtx context.Context, host string) (string, error) {
		ips, rErr := c.dnsClient.ResolveA(resCtx, host)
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

	bootstrapDial := dns.NewPhysicalBootstrapDialer(router.DialPhysicalOrDirect)
	c.pm = manager.NewManager(bootstrapDial)
	c.pm.SetPacketListener(tun.ListenPacketPhysical)

	socksAddr := fmt.Sprintf("127.0.0.1:%d", config.Get().ProxyPort)
	c.tunMgr = tun.NewManager(socksAddr, c.dnsClient)
	c.rtr = router.NewRouter(c.pm, c.tunMgr, c.dnsClient, c.workDir)
	// Android routes TUN flows directly via DialTarget; bind an ephemeral loopback port
	// so InitCore never fails if another app already occupies port 9090.
	c.rtr.SetListenAddr("127.0.0.1:0")
	c.rtr.SetManageKernelDPI(false)
	c.tunMgr.SetDialTarget(c.rtr.TunDialTarget)
	c.tunMgr.SetShouldBypassUDP(c.rtr.TunShouldBypassUDP)
	c.tunMgr.SetShouldBypassUDPForApp(c.rtr.TunShouldBypassUDPForApp)
	c.tunMgr.SetDialUDPTarget(c.rtr.TunDialUDPTarget)

	c.rootCtx, c.cancelRoot = context.WithCancel(context.Background())
	if err := c.rtr.Start(c.rootCtx); err != nil {
		c.cancelRoot()
		return fmt.Errorf("router start: %w", err)
	}

	c.webSrv = web.NewServer(c.pm, c.rtr, c.tunMgr, c.dnsClient, c.shutdownCh)
	c.webSrv.SetManageSystemDNS(false)
	c.webSrv.SetManageSystemProxy(false)
	updFallbackDial, updOnFail := c.pm.NewRotatingFallbackDialer(true)
	c.updMgr = updater.NewManager(updater.Config{
		Platform:            updater.PlatformAndroid,
		CurrentVersion:      config.Version,
		WorkDir:             c.workDir,
		LatestURL:           updater.DefaultLatestAPIURL,
		Disabled:            !c.enableWarmup,
		DialContext:         router.DialPhysicalOrDirect,
		FallbackDialContext: updFallbackDial,
		OnBackupFailureFn:   updOnFail,
		PreferFallbackFn: func() bool {
			if c.pm == nil {
				return false
			}
			if c.pm.GetActiveNode() != nil {
				return true
			}
			browserCnt, _ := c.pm.ReadinessCounts()
			return browserCnt > 0
		},
		LogFn: func(format string, args ...any) {
			diag.Log("UPDATER", format, args...)
		},
	})
	c.webSrv.SetUpdater(c.updMgr)
	c.webHandler = c.webSrv.Handler()

	if c.enableWarmup {
		c.updMgr.Start(c.rootCtx)
		c.bgWG.Add(1)
		go c.backgroundWarmupLoop()
	}

	c.initialized = true
	return nil
}

func (c *androidCore) backgroundWarmupLoop() {
	defer c.bgWG.Done()
	c.rtr.WarmupNodes(c.rootCtx)
	if c.updMgr != nil {
		c.updMgr.TriggerAsyncCheckIfPending(c.rootCtx)
	}

	ticker := time.NewTicker(subscriptionRefreshFreq)
	defer ticker.Stop()
	for {
		select {
		case <-c.rootCtx.Done():
			return
		case <-ticker.C:
			c.rtr.MaintainPoolOrWarmup(c.rootCtx)
			if c.updMgr != nil {
				c.updMgr.TriggerAsyncCheckIfPending(c.rootCtx)
			}
		}
	}
}

func (c *androidCore) stop() error {
	c.stopGen.Add(1)
	c.vpnActive.Store(false)
	c.opMu.Lock()
	tunPre := c.tunMgr
	c.opMu.Unlock()
	if tunPre != nil {
		tunPre.CloseFDNow()
	}

	c.vpnMu.Lock()
	defer c.vpnMu.Unlock()

	c.opMu.Lock()
	if !c.initialized {
		c.opMu.Unlock()
		return nil
	}
	c.initialized = false
	cancel := c.cancelRoot
	tunMgr := c.tunMgr
	updMgr := c.updMgr
	rtr := c.rtr
	webSrv := c.webSrv
	dnsClient := c.dnsClient
	c.opMu.Unlock()

	c.vpnActive.Store(false)
	_ = config.Update(func(cfg *config.AppConfig) {
		cfg.MasterEnabled = false
	})

	if cancel != nil {
		cancel()
	}
	if updMgr != nil {
		updMgr.Stop()
	}
	if tunMgr != nil {
		_ = tunMgr.Stop()
	}
	// Clear socket protector only AFTER TUN FD is closed so concurrent dials never loop unprotected.
	clearSocketProtectPlatform()
	if webSrv != nil {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = webSrv.Stop(stopCtx)
		stopCancel()
	}
	if rtr != nil {
		_ = rtr.Stop()
	}
	if dnsClient != nil {
		dnsClient.Close()
	}

	done := make(chan struct{})
	go func() {
		c.bgWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}

	_ = diag.Close()
	return nil
}

// StartVPNWithFD is wired per-platform in start_vpn_android.go / start_vpn_other.go.
func StartVPNWithFD(tunFD int32, mtu int32, protector SocketProtector) error {
	return startVPNWithFDPlatform(tunFD, mtu, protector)
}

// StopVPN stops the Android TUN packet pump cleanly and marks MasterEnabled=false while keeping the proxy pool cached.
func StopVPN() error {
	inst := core.Load()
	if inst == nil {
		clearSocketProtectPlatform()
		return nil
	}
	inst.stopGen.Add(1)
	inst.vpnActive.Store(false)
	inst.opMu.Lock()
	tunPre := inst.tunMgr
	inst.opMu.Unlock()
	// Close the TUN FD immediately without waiting on vpnMu/opMu/Netstack drain.
	if tunPre != nil {
		tunPre.CloseFDNow()
	}

	inst.vpnMu.Lock()
	defer inst.vpnMu.Unlock()

	inst.vpnActive.Store(false)
	_ = config.Update(func(cfg *config.AppConfig) {
		cfg.MasterEnabled = false
	})
	inst.opMu.Lock()
	tunMgr := inst.tunMgr
	inst.opMu.Unlock()
	var err error
	if tunMgr != nil {
		err = tunMgr.Stop()
	}
	// Clear socket protector strictly AFTER the TUN descriptor has been closed.
	clearSocketProtectPlatform()
	return err
}

// IsVPNRunning reports whether the Android TUN Netstack session is currently active.
func IsVPNRunning() bool {
	inst := core.Load()
	if inst == nil || inst.tunMgr == nil {
		return false
	}
	return inst.vpnActive.Load() && inst.tunMgr.IsRunning()
}

// StopCore gracefully tears down the Android VPN, router, warmup goroutines, and log files.
func StopCore() error {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	inst := core.Swap(nil)
	if inst == nil {
		clearSocketProtectPlatform()
		return nil
	}
	return inst.stop()
}

// CoreVersion returns the EwwoNet Go core version string.
func CoreVersion() string {
	return config.Version
}
