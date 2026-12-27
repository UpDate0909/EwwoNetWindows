package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/sysproxy"
)

func (s *Server) scheduleRuntimeApply() {
	if s == nil {
		return
	}
	s.reconcileOnce.Do(func() {
		s.wg.Add(1)
		go s.runtimeApplyWorker()
	})
	select {
	case s.reconcileCh <- struct{}{}:
	default:
	}
}

func (s *Server) runtimeApplyWorker() {
	defer s.wg.Done()
	for {
		select {
		case <-s.bgCtx.Done():
			return
		case <-s.reconcileCh:
			if s.bgCtx.Err() != nil {
				return
			}
			s.applyMu.Lock()
			s.applyRuntimeConfigState(config.Get())
			s.applyMu.Unlock()
		}
	}
}

func (s *Server) applyRuntimeConfigState(cfg config.AppConfig) {
	if s.manageSystemDNS.Load() {
		if cfg.MasterEnabled {
			if err := sysproxy.ConfigureAutonomousDNS("127.0.0.1"); err != nil {
				diag.Log("DNS", "NRPT config warning: %v", err)
			}
		} else {
			if err := sysproxy.RestoreAutonomousDNS(); err != nil {
				diag.Log("DNS", "NRPT restore warning: %v", err)
			}
		}
	}
	if s.tunMgr != nil {
		_ = s.tunMgr.SynchronizeTunState(s.bgCtx, cfg.MasterEnabled && cfg.TunMode)
	}
	if s.manageSystemProxy.Load() {
		applyFn := s.applyProxyStateFn
		if applyFn == nil {
			applyFn = sysproxy.ApplyProxyState
		}
		if err := applyFn(cfg); err != nil {
			diag.Log("SYSPROXY", "ApplyProxyState warning: %v", err)
		}
	}
	runtimeApplyHookMu.RLock()
	hookFn := runtimeApplyHookFn
	runtimeApplyHookMu.RUnlock()
	if hookFn != nil {
		hookFn(cfg)
	}
}

func (s *Server) handleToggleMaster(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = !c.MasterEnabled
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := config.Get()
	s.scheduleRuntimeApply()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"master_enabled": cfg.MasterEnabled,
	})
}

func (s *Server) handleToggleOverseas(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.OverseasEnabled = !c.OverseasEnabled
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := config.Get()
	s.scheduleRuntimeApply()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"overseas_enabled": cfg.OverseasEnabled,
	})
}

func (s *Server) handleToggleTun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.TunMode = !c.TunMode
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := config.Get()
	s.scheduleRuntimeApply()
	tunRunning := s.tunMgr != nil && s.tunMgr.IsRunning()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"tun_mode":    cfg.TunMode,
		"tun_running": tunRunning,
	})
}

func (s *Server) handleToggleBrowsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.ProxyBrowsers = !c.ProxyBrowsers
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := config.Get()
	s.scheduleRuntimeApply()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"proxy_browsers": cfg.ProxyBrowsers,
	})
}

func (s *Server) handleToggleApps(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.ProxyApps = !c.ProxyApps
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := config.Get()
	s.scheduleRuntimeApply()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"proxy_apps": cfg.ProxyApps,
	})
}

func (s *Server) handleToggleAutoStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.AutoStart = !c.AutoStart
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := config.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"auto_start": cfg.AutoStart,
	})
}

func (s *Server) handleToggleAutoArm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.AutoArm = !c.AutoArm
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := config.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"auto_arm": cfg.AutoArm,
	})
}

func (s *Server) handleToggleService(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Service string `json:"service"`
		Enabled *bool  `json:"enabled"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &body)
	}
	svc := strings.ToLower(strings.TrimSpace(body.Service))
	if svc == "" {
		svc = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("service")))
	}
	if body.Enabled == nil {
		if q := strings.TrimSpace(r.URL.Query().Get("enabled")); q != "" {
			if parsed, err := strconv.ParseBool(q); err == nil {
				body.Enabled = &parsed
			}
		}
	}

	var (
		newVal       bool
		unknown      bool
		syncProx     bool
		syncTun      bool
		syncSmartDNS bool
	)
	if err := config.Update(func(c *config.AppConfig) {
		pick := func(cur bool) bool {
			if body.Enabled != nil {
				return *body.Enabled
			}
			return !cur
		}
		switch svc {
		case "youtube":
			c.YouTubeDesync = pick(c.YouTubeDesync)
			newVal = c.YouTubeDesync
		case "discord":
			c.DiscordDesync = pick(c.DiscordDesync)
			newVal = c.DiscordDesync
		case "ai":
			c.AIRouting = pick(c.AIRouting)
			newVal = c.AIRouting
			syncProx = true
		case "autodetect":
			c.SmartAutoDetect = pick(c.SmartAutoDetect)
			newVal = c.SmartAutoDetect
		case "autosmartdns":
			c.AutoSmartDNS = pick(c.AutoSmartDNS)
			newVal = c.AutoSmartDNS
			syncSmartDNS = true
		case "overseas":
			c.OverseasEnabled = pick(c.OverseasEnabled)
			newVal = c.OverseasEnabled
			syncProx = true
		case "tun":
			c.TunMode = pick(c.TunMode)
			newVal = c.TunMode
			syncTun = true
		case "autoarm":
			c.AutoArm = pick(c.AutoArm)
			newVal = c.AutoArm
		case "autostart":
			c.AutoStart = pick(c.AutoStart)
			newVal = c.AutoStart
		case "browsers":
			c.ProxyBrowsers = pick(c.ProxyBrowsers)
			newVal = c.ProxyBrowsers
			syncProx = true
		case "apps":
			c.ProxyApps = pick(c.ProxyApps)
			newVal = c.ProxyApps
			syncProx = true
		default:
			unknown = true
		}
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if unknown {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unknown service %q", svc))
		return
	}
	cfg := config.Get()
	if syncTun || syncProx {
		s.scheduleRuntimeApply()
	}
	if syncSmartDNS && s.router != nil {
		s.router.UpdateSmartDNS(cfg.SmartDNSURL)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": svc,
		"enabled": newVal,
	})
}

func (s *Server) handleSetSmartDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		URL string `json:"url"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	cleanURL, err := config.ValidateSmartDNSURL(body.URL)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if cleanURL != "" {
		if err := validatePublicRemoteURL(cleanURL); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if u, uErr := url.Parse(cleanURL); uErr == nil && config.IsBlacklistedDNSHost(u.Hostname()) {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("rejected blacklisted country DNS hostname %q", u.Hostname()))
			return
		}
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.SmartDNSURL = cleanURL
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.router != nil {
		s.router.UpdateSmartDNS(cleanURL)
		if dh := s.router.DNSHealth(); dh != nil {
			if syncer, ok := any(dh).(interface{ SyncConfiguredSmartDNS(string) }); ok {
				syncer.SyncConfiguredSmartDNS(cleanURL)
			}
			if refresher, ok := any(dh).(interface{ RefreshConfiguredEndpointsFromConfig() }); ok {
				refresher.RefreshConfiguredEndpointsFromConfig()
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"smart_dns_url": cleanURL,
	})
}

func (s *Server) handleDNSHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.router != nil && s.router.DNSHealth() != nil {
		writeJSON(w, http.StatusOK, s.router.DNSHealth().Summary())
		return
	}
	writeJSON(w, http.StatusOK, dns.DNSHealthSummary{
		Endpoints: []dns.DNSEndpointStatus{},
	})
}

func (s *Server) handleDNSProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.router == nil || s.router.DNSHealth() == nil {
		writeJSONError(w, http.StatusInternalServerError, "dns health manager is not initialized")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	sum := s.router.ProbeDNSHealth(ctx)
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleDNSCustomAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		URL  string `json:"url"`
		Kind string `json:"kind"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rawURL := strings.TrimSpace(body.URL)
	if rawURL == "" {
		writeJSONError(w, http.StatusBadRequest, "url is required")
		return
	}
	candidate := rawURL
	if kind := strings.TrimSpace(body.Kind); kind != "" {
		candidate = strings.ToLower(kind) + "|" + rawURL
	}
	normKind, cleanURL, err := config.NormalizeCustomDNSEntry(candidate)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validatePublicRemoteURL(cleanURL); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	entry := normKind + "|" + cleanURL

	if err := config.Update(func(c *config.AppConfig) {
		for _, existing := range c.CustomDNSURLs {
			_, existingURL, nErr := config.NormalizeCustomDNSEntry(existing)
			if nErr == nil && strings.EqualFold(existingURL, cleanURL) {
				return
			}
		}
		c.CustomDNSURLs = append(c.CustomDNSURLs, entry)
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.router != nil && s.router.DNSHealth() != nil {
		if refresher, ok := any(s.router.DNSHealth()).(interface{ RefreshConfiguredEndpointsFromConfig() }); ok {
			refresher.RefreshConfiguredEndpointsFromConfig()
		}
	}

	cfg := config.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"custom_dns_urls": cfg.CustomDNSURLs,
	})
}

func (s *Server) handleDNSCustomRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		URL string `json:"url"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	target := strings.TrimSpace(body.URL)
	if target == "" {
		writeJSONError(w, http.StatusBadRequest, "url is required")
		return
	}

	hasKindPrefix := strings.Contains(target, "|")
	targetKind, targetCleanURL, targetErr := config.NormalizeCustomDNSEntry(target)
	if targetErr != nil {
		targetCleanURL = target
	}

	clearedSmartDNS := false
	if err := config.Update(func(c *config.AppConfig) {
		filtered := make([]string, 0, len(c.CustomDNSURLs))
		for _, existing := range c.CustomDNSURLs {
			if strings.EqualFold(strings.TrimSpace(existing), target) {
				continue
			}
			exKind, exCleanURL, exErr := config.NormalizeCustomDNSEntry(existing)
			if exErr == nil {
				if hasKindPrefix {
					if targetErr == nil && exKind == targetKind && strings.EqualFold(exCleanURL, targetCleanURL) {
						continue
					}
				} else if strings.EqualFold(exCleanURL, targetCleanURL) {
					continue
				}
			}
			filtered = append(filtered, existing)
		}
		c.CustomDNSURLs = filtered

		if c.SmartDNSURL != "" && (strings.EqualFold(strings.TrimSpace(c.SmartDNSURL), targetCleanURL) ||
			strings.EqualFold(strings.TrimSpace(c.SmartDNSURL), target)) {
			c.SmartDNSURL = ""
			clearedSmartDNS = true
		}
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.router != nil {
		if clearedSmartDNS {
			s.router.UpdateSmartDNS("")
		}
		if dh := s.router.DNSHealth(); dh != nil {
			if clearedSmartDNS {
				if syncer, ok := any(dh).(interface{ SyncConfiguredSmartDNS(string) }); ok {
					syncer.SyncConfiguredSmartDNS("")
				}
			}
			if refresher, ok := any(dh).(interface{ RefreshConfiguredEndpointsFromConfig() }); ok {
				refresher.RefreshConfiguredEndpointsFromConfig()
			}
		}
	}

	cfg := config.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"custom_dns_urls": cfg.CustomDNSURLs,
		"smart_dns_url":   cfg.SmartDNSURL,
	})
}

func (s *Server) handleAutoDetectProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Domain string `json:"domain"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	domain := strings.TrimSpace(body.Domain)
	if domain == "" {
		writeJSONError(w, http.StatusBadRequest, "domain is required")
		return
	}
	if s.router == nil {
		writeJSONError(w, http.StatusInternalServerError, "router is not initialized")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	report, err := s.router.ProbeDomain(ctx, domain)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleSelectCountry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Country string `json:"country"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	code := strings.ToUpper(strings.TrimSpace(body.Country))
	if code == "" {
		code = "AUTO"
	}
	if code != "AUTO" && config.IsCountryBanned(code) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("country %s is blacklisted", code))
		return
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = code
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := config.Get()
	s.pm.SelectBestNode(cfg.SelectedCountry)
	s.clearCachedEgress()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"selected_country": cfg.SelectedCountry,
	})
}

func (s *Server) handleSetPriorityCountries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Countries []string `json:"countries"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.PriorityCountries = body.Countries
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := config.Get()
	s.pm.SelectBestNode(cfg.SelectedCountry)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "ok",
		"priority_countries": cfg.PriorityCountries,
	})
}

func (s *Server) handleSetBlacklistCountries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Countries []string `json:"countries"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.Update(func(c *config.AppConfig) {
		c.BlacklistCountries = body.Countries
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := config.Get()
	// Re-sanitize active pool against updated blacklist.
	s.pm.SwitchPool(s.pm.GetNodes())
	s.clearCachedEgress()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":              "ok",
		"blacklist_countries": cfg.BlacklistCountries,
	})
}

func (s *Server) handleTopCountries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	list := s.pm.GetTopCountries()
	if list == nil {
		list = []checker.CountrySummary{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleDirectApps(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	apps := config.Get().DirectApps
	if apps == nil {
		apps = []string{}
	}
	writeJSON(w, http.StatusOK, apps)
}

func (s *Server) handleAddDirectApp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Path string `json:"path"`
		App  string `json:"app"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	raw := strings.TrimSpace(body.Path)
	if raw == "" {
		raw = strings.TrimSpace(body.App)
	}
	if raw == "" {
		writeJSONError(w, http.StatusBadRequest, "path or app is required")
		return
	}
	if err := config.AddDirectApp(raw); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	added := config.CanonicalAppName(raw)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"added":       added,
		"direct_apps": config.Get().DirectApps,
	})
}

func (s *Server) handleRemoveDirectApp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Path string `json:"path"`
		App  string `json:"app"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	raw := strings.TrimSpace(body.Path)
	if raw == "" {
		raw = strings.TrimSpace(body.App)
	}
	if raw == "" {
		writeJSONError(w, http.StatusBadRequest, "path or app is required")
		return
	}
	if err := config.RemoveDirectApp(raw); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"removed":     config.CanonicalAppName(raw),
		"direct_apps": config.Get().DirectApps,
	})
}
