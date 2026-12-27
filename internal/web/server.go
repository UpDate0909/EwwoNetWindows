package web

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/router"
	"ewwonet/internal/tun"
	"ewwonet/internal/updater"
)

//go:embed static/*
var staticFS embed.FS

// ConflictStatusSnapshot describes external proxy/DNS conflicts (AG Tool, NekoBox)
// and whether Antigravity IDE / Language Server must be restarted after cleanup.
type ConflictStatusSnapshot struct {
	ActiveTools                []string `json:"active_tools"`
	DeadTailsPresent           bool     `json:"dead_tails_present"`
	HasAGLSProxy               bool     `json:"has_ag_ls_proxy"`
	HasAGNRPT                  bool     `json:"has_ag_nrpt"`
	HasNekoBoxLeftover         bool     `json:"has_neko_leftover"`
	AntigravityRestartRequired bool     `json:"antigravity_restart_required"`
	LastCleanupSummary         string   `json:"last_cleanup_summary"`
	CompatRelayPorts           []int    `json:"compat_relay_ports"`
	CompatBlockedApps          []string `json:"compat_blocked_apps"`
}

// Default conflict handlers remain safe no-ops in isolated tests; cmd/ewwonet binds live
// sysproxy.DetectConflictStatus, sysproxy.CleanupExternalProxyConflicts, and sysproxy.LastConflictSummary via SetConflictHandlers.
var (
	conflictHandlersMu sync.RWMutex
	detectConflictsFn  = func() ConflictStatusSnapshot {
		return ConflictStatusSnapshot{ActiveTools: []string{}}
	}
	cleanupConflictsFn = func(force bool) (ConflictStatusSnapshot, error) {
		return ConflictStatusSnapshot{ActiveTools: []string{}}, nil
	}
	lastConflictsFn = func() string {
		return ""
	}

	runtimeApplyHookMu sync.RWMutex
	runtimeApplyHookFn func(config.AppConfig)
)

// SetRuntimeApplyHook registers a callback invoked during applyRuntimeConfigState
// so toggling MasterEnabled or routing state reconciles external engines immediately.
func SetRuntimeApplyHook(fn func(config.AppConfig)) {
	runtimeApplyHookMu.Lock()
	runtimeApplyHookFn = fn
	runtimeApplyHookMu.Unlock()
}

// SetConflictHandlers installs custom external proxy conflict inspection and cleanup hooks.
func SetConflictHandlers(
	detect func() ConflictStatusSnapshot,
	cleanup func(force bool) (ConflictStatusSnapshot, error),
	last func() string,
) {
	conflictHandlersMu.Lock()
	defer conflictHandlersMu.Unlock()
	if detect != nil {
		detectConflictsFn = detect
	} else {
		detectConflictsFn = func() ConflictStatusSnapshot {
			return ConflictStatusSnapshot{ActiveTools: []string{}}
		}
	}
	if cleanup != nil {
		cleanupConflictsFn = cleanup
	} else {
		cleanupConflictsFn = func(force bool) (ConflictStatusSnapshot, error) {
			return ConflictStatusSnapshot{ActiveTools: []string{}}, nil
		}
	}
	if last != nil {
		lastConflictsFn = last
	} else {
		lastConflictsFn = func() string {
			return ""
		}
	}
}

// UpdaterProvider supplies verified background auto-update status and actions to the web API.
type UpdaterProvider interface {
	StatusSnapshot() updater.Status
	CheckNow(ctx context.Context) updater.Status
	TriggerInstall() error
}

// Server exposes EwwoNet's embedded web dashboard and HTTP JSON control API on 127.0.0.1:<DashboardPort>.
type Server struct {
	pm         *manager.ProtocolManager
	router     *router.Router
	tunMgr     *tun.Manager
	dnsClient  *dns.DoHClient
	shutdownCh chan<- struct{}
	updater    UpdaterProvider
	updaterMu  sync.RWMutex

	mu         sync.Mutex
	listenAddr string
	ln         net.Listener
	httpSrv    *http.Server
	bgCtx      context.Context
	bgCancel   context.CancelFunc
	wg         sync.WaitGroup

	applyMu       sync.Mutex
	reconcileCh   chan struct{}
	reconcileOnce sync.Once
	started       atomic.Bool

	egressMu      sync.RWMutex
	egressIP      string
	egressCountry string
	egressFlag    string

	manageSystemDNS       atomic.Bool
	manageSystemProxy     atomic.Bool
	autoTakeoverConflicts atomic.Bool

	applyProxyStateFn   func(config.AppConfig) error
	disableProxyStateFn func() error

	ytRouteProvider youtubeMediaRouteProvider
}

// NewServer creates a web dashboard & API Server bound to EwwoNet subsystems.
func NewServer(
	pm *manager.ProtocolManager,
	rtr *router.Router,
	tunMgr *tun.Manager,
	dnsClient *dns.DoHClient,
	shutdownCh chan<- struct{},
) *Server {
	if pm == nil {
		pm = manager.NewManager(router.DialPhysicalOrDirect)
	}
	if rtr == nil {
		rtr = router.NewRouter(pm, tunMgr, dnsClient, ".")
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	return &Server{
		pm:          pm,
		router:      rtr,
		tunMgr:      tunMgr,
		dnsClient:   dnsClient,
		shutdownCh:  shutdownCh,
		bgCtx:       bgCtx,
		bgCancel:    bgCancel,
		reconcileCh: make(chan struct{}, 1),
	}
}

// SetListenAddr overrides the dashboard listen address (defaults to 127.0.0.1:<DashboardPort>).
func (s *Server) SetListenAddr(addr string) {
	s.mu.Lock()
	s.listenAddr = strings.TrimSpace(addr)
	s.mu.Unlock()
}

// SetManageSystemDNS enables or disables syncing the Windows NRPT autonomous DNS rule on master toggle.
func (s *Server) SetManageSystemDNS(enabled bool) {
	s.manageSystemDNS.Store(enabled)
}

// SetManageSystemProxy enables or disables syncing WinINet and HKCU proxy env vars on runtime apply/calibrate.
func (s *Server) SetManageSystemProxy(enabled bool) {
	s.manageSystemProxy.Store(enabled)
}

// SetUpdater attaches the background auto-update manager to expose verified update status and install triggers.
func (s *Server) SetUpdater(u UpdaterProvider) {
	s.updaterMu.Lock()
	s.updater = u
	s.updaterMu.Unlock()
}

func (s *Server) getUpdater() UpdaterProvider {
	s.updaterMu.RLock()
	u := s.updater
	s.updaterMu.RUnlock()
	return u
}

// Addr returns the bound listener address, if started.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.ln.Addr().String()
	}
	return s.listenAddr
}

// Handler builds the HTTP router for all static assets and /api/* endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Embedded static dashboard files
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/style.css", s.serveStatic("static/style.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/app.js", s.serveStatic("static/app.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("/favicon.ico", s.serveStatic("static/favicon.ico", "image/x-icon"))

	// Status & toggles
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/toggle", s.handleToggleMaster)
	mux.HandleFunc("/api/toggle-overseas", s.handleToggleOverseas)
	mux.HandleFunc("/api/toggle-tun", s.handleToggleTun)
	mux.HandleFunc("/api/toggle-browsers", s.handleToggleBrowsers)
	mux.HandleFunc("/api/toggle-apps", s.handleToggleApps)
	mux.HandleFunc("/api/toggle-autostart", s.handleToggleAutoStart)
	mux.HandleFunc("/api/toggle-autoarm", s.handleToggleAutoArm)
	mux.HandleFunc("/api/toggle-service", s.handleToggleService)
	mux.HandleFunc("/api/set-smart-dns", s.handleSetSmartDNS)
	mux.HandleFunc("/api/dns/health", s.handleDNSHealth)
	mux.HandleFunc("/api/dns/probe", s.handleDNSProbe)
	mux.HandleFunc("/api/dns/custom/add", s.handleDNSCustomAdd)
	mux.HandleFunc("/api/dns/custom/remove", s.handleDNSCustomRemove)
	mux.HandleFunc("/api/autodetect/probe", s.handleAutoDetectProbe)

	// Country routing (strictly Blacklist + Priority; NO whitelist or set-allowed-countries)
	mux.HandleFunc("/api/select-country", s.handleSelectCountry)
	mux.HandleFunc("/api/set-priority-countries", s.handleSetPriorityCountries)
	mux.HandleFunc("/api/set-blacklist-countries", s.handleSetBlacklistCountries)
	mux.HandleFunc("/api/top-countries", s.handleTopCountries)

	// Direct applications
	mux.HandleFunc("/api/direct-apps", s.handleDirectApps)
	mux.HandleFunc("/api/add-direct-app", s.handleAddDirectApp)
	mux.HandleFunc("/api/remove-direct-app", s.handleRemoveDirectApp)

	// Custom proxies
	mux.HandleFunc("/api/custom-proxies", s.handleCustomProxies)
	mux.HandleFunc("/api/custom-proxies/add", s.handleCustomProxiesAdd)
	mux.HandleFunc("/api/custom-proxies/remove", s.handleCustomProxiesRemove)

	// Subscription sources
	mux.HandleFunc("/api/sources", s.handleSources)
	mux.HandleFunc("/api/sources/add", s.handleSourcesAdd)
	mux.HandleFunc("/api/sources/remove", s.handleSourcesRemove)

	// Operations
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/calibrate", s.handleCalibrate)
	mux.HandleFunc("/api/shutdown", s.handleShutdown)
	mux.HandleFunc("/api/update/check", s.handleUpdateCheck)
	mux.HandleFunc("/api/update/install", s.handleUpdateInstall)

	// External proxy conflicts & Antigravity takeover
	mux.HandleFunc("/api/conflicts/status", s.handleConflictsStatus)
	mux.HandleFunc("/api/conflicts/cleanup", s.handleConflictsCleanup)
	mux.HandleFunc("/api/toggle-takeover", s.handleToggleTakeover)

	// Diagnostics, logs, KB & telemetry
	mux.HandleFunc("/api/egress-ip", s.handleEgressIP)
	mux.HandleFunc("/api/diagnostics", s.handleDiagnostics)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/kb", s.handleKB)
	mux.HandleFunc("/api/telemetry/events", s.handleTelemetryEvents)
	mux.HandleFunc("/api/telemetry/stats", s.handleTelemetryStats)

	return s.withSecurityMiddleware(mux)
}

// Start binds strictly on 127.0.0.1:<DashboardPort> (default 9099) and serves HTTP requests.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.ln != nil {
		s.mu.Unlock()
		return nil
	}
	addr := s.listenAddr
	if addr == "" {
		port := config.Get().DashboardPort
		if port <= 0 || port > 65535 {
			port = 9099
		}
		addr = fmt.Sprintf("127.0.0.1:%d", port)
	}
	// Enforce loopback-only binding.
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("invalid dashboard listen addr %q: %w", addr, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		addr = net.JoinHostPort("127.0.0.1", port)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("web listen %s: %w", addr, err)
	}

	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.httpSrv = httpSrv
	s.started.Store(true)
	s.mu.Unlock()

	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = s.Stop(stopCtx)
			case <-s.bgCtx.Done():
			}
		}()
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			diag.Log("WEB", "HTTP server error: %v", err)
		}
	}()

	diag.Log("WEB", "Dashboard & API listening on http://%s", ln.Addr().String())
	return nil
}

// Stop gracefully shuts down the HTTP server and cancels/waits for background tasks.
func (s *Server) Stop(ctx context.Context) error {
	s.bgCancel()
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.ln
	s.httpSrv = nil
	s.ln = nil
	s.mu.Unlock()

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
	}

	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
	} else if ln != nil {
		err = ln.Close()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return err
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.serveStatic("static/index.html", "text/html; charset=utf-8")(w, r)
}

func (s *Server) serveStatic(assetPath, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		data, err := staticFS.ReadFile(assetPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}
	}
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1024*1024))
	return dec.Decode(dst)
}

func decodeOptionalJSON(r *http.Request, dst any) error {
	if r == nil || r.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1024*1024))
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] != '{' {
		return errors.New("expected JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected trailing JSON content")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"status": "error",
		"error":  msg,
	})
}
