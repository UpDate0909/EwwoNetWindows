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
	"ewwonet/internal/harvester"
	"ewwonet/internal/router"
	"ewwonet/internal/sysproxy"
	"ewwonet/internal/updater"
)

type customProxyItem struct {
	Key          string `json:"key"`
	URL          string `json:"url"`
	Protocol     string `json:"protocol"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	PingMs       int    `json:"ping_ms"`
	CountryCode  string `json:"country_code"`
	CountryName  string `json:"country_name,omitempty"`
	Flag         string `json:"flag"`
	IsAlive      bool   `json:"is_alive"`
	ParseError   bool   `json:"parse_error,omitempty"`
	UDPSupported bool   `json:"udp_supported,omitempty"`
	IsActive     bool   `json:"is_active"`
}

func normalizeProxyProtoAlias(proto string) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "hy2":
		return "hysteria2"
	case "ss":
		return "shadowsocks"
	case "socks", "socks5h":
		return "socks5"
	default:
		return strings.ToLower(strings.TrimSpace(proto))
	}
}

func canonicalProxyKey(proto, host string, port int) string {
	return fmt.Sprintf("%s_%s:%d", normalizeProxyProtoAlias(proto), strings.ToLower(strings.TrimSpace(host)), port)
}

func normalizeTargetProxyKey(target string) string {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		if node, err := harvester.ParseProxyLine(trimmed); err == nil && node != nil {
			return canonicalProxyKey(node.Protocol, node.Host, node.Port)
		}
		if u, err := url.Parse(trimmed); err == nil && u.Hostname() != "" {
			if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
				return canonicalProxyKey(u.Scheme, u.Hostname(), p)
			}
		}
	}
	idx := strings.IndexByte(trimmed, '_')
	if idx <= 0 {
		return strings.ToLower(trimmed)
	}
	return normalizeProxyProtoAlias(trimmed[:idx]) + "_" + strings.ToLower(strings.TrimSpace(trimmed[idx+1:]))
}

func (s *Server) handleCustomProxies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	cfg := config.Get()
	pool := s.pm.GetNodes()
	poolByHostPort := make(map[string]harvester.ProxyNode, len(pool))
	poolByKey := make(map[string]harvester.ProxyNode, len(pool))
	for _, n := range pool {
		hp := fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(n.Host)), n.Port)
		poolByHostPort[hp] = n
		poolByKey[canonicalProxyKey(n.Protocol, n.Host, n.Port)] = n
	}
	active := s.pm.GetActiveNode()
	activeKey := ""
	activeHP := ""
	if active != nil {
		activeKey = canonicalProxyKey(active.Protocol, active.Host, active.Port)
		activeHP = fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(active.Host)), active.Port)
	}

	items := make([]customProxyItem, 0, len(cfg.CustomProxies))
	for _, raw := range cfg.CustomProxies {
		item := customProxyItem{URL: raw}
		if node, err := harvester.ParseProxyLine(raw); err == nil && node != nil {
			item.Protocol = node.Protocol
			item.Host = node.Host
			item.Port = node.Port
			item.Key = fmt.Sprintf("%s_%s:%d", strings.ToLower(node.Protocol), node.Host, node.Port)
			item.CountryCode = node.CountryCode
			item.Flag = node.Flag
			canonKey := canonicalProxyKey(node.Protocol, node.Host, node.Port)
			hp := fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(node.Host)), node.Port)
			matched, ok := poolByKey[canonKey]
			if !ok {
				matched, ok = poolByHostPort[hp]
			}
			if ok {
				item.PingMs = matched.PingMs
				item.IsAlive = matched.IsAlive
				item.UDPSupported = matched.UDPSupported != nil && *matched.UDPSupported
				if matched.CountryCode != "" {
					item.CountryCode = matched.CountryCode
				}
				if matched.Flag != "" {
					item.Flag = matched.Flag
				}
			}
			if active != nil && (canonKey == activeKey || hp == activeHP) {
				item.IsActive = true
				if active.IsAlive {
					item.IsAlive = true
				}
				if item.PingMs == 0 && active.PingMs > 0 {
					item.PingMs = active.PingMs
				}
				if active.UDPSupported != nil && *active.UDPSupported {
					item.UDPSupported = true
				}
				if item.CountryCode == "" && active.CountryCode != "" {
					item.CountryCode = active.CountryCode
				}
				if item.Flag == "" && active.Flag != "" {
					item.Flag = active.Flag
				}
			}
		} else {
			item.Key = raw
			item.ParseError = true
		}
		if item.CountryCode != "" {
			item.CountryName = checker.GetCountryName(item.CountryCode)
		}
		if item.Flag == "" {
			item.Flag = checker.CountryCodeToFlag(item.CountryCode)
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count":   len(items),
		"proxies": items,
	})
}

func (s *Server) handleCustomProxiesAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Proxy   string `json:"proxy"`
		Proxies string `json:"proxies"`
		URL     string `json:"url"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	rawInput := strings.TrimSpace(body.Proxies)
	if rawInput == "" {
		rawInput = strings.TrimSpace(body.Proxy)
	}
	if rawInput == "" {
		rawInput = strings.TrimSpace(body.URL)
	}
	if rawInput == "" {
		writeJSONError(w, http.StatusBadRequest, "proxy, proxies, or url is required")
		return
	}

	lines := splitCustomProxyTokens(rawInput)
	var parsed []harvester.ProxyNode
	added := 0
	for _, trimmed := range lines {
		node, err := harvester.ParseProxyLine(trimmed)
		if err != nil || node == nil {
			continue
		}
		if config.IsCountryBanned(node.CountryCode) || checker.IsBannedNode(node.CountryCode, node.Host, node.Remark) {
			continue
		}
		if err := config.AddCustomProxy(trimmed); err == nil {
			node.SourceURL = "custom"
			parsed = append(parsed, *node)
			added++
		}
	}

	if added == 0 {
		writeJSONError(w, http.StatusBadRequest, "no valid non-banned proxy URLs found")
		return
	}

	s.pm.AddCustomNodes(parsed)
	if s.bgCtx.Err() == nil {
		s.wg.Add(1)
		go func(nodes []harvester.ProxyNode) {
			defer s.wg.Done()
			ctx, cancel := context.WithTimeout(s.bgCtx, 12*time.Second)
			defer cancel()
			alive := checker.CheckNodesParallelWithDialer(ctx, nodes, 8, 2*time.Second, router.DialPhysicalOrDirect)
			if len(alive) == 0 || s.bgCtx.Err() != nil {
				return
			}
			e2e := s.pm.ProbeNodesE2E(ctx, alive, 8, 5*time.Second)
			if s.bgCtx.Err() != nil {
				return
			}
			updated := e2e
			if len(updated) == 0 {
				updated = alive
			}
			s.pm.AddCustomNodes(updated)
			if s.pm.GetActiveNode() == nil {
				s.pm.SelectBestNode(config.Get().SelectedCountry)
			}
		}(parsed)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"added":  added,
		"count":  len(config.Get().CustomProxies),
	})
}

func splitCustomProxyTokens(raw string) []string {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(lines))
	schemes := []string{
		"vless://", "vmess://", "trojan://", "hysteria2://", "hy2://", "tuic://", "anytls://",
		"shadowsocks://", "ss://", "socks5h://", "socks5://", "socks://",
		"https://", "http://", "amneziawg://", "awg://", "wireguard://", "wg://",
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, semi := range strings.Split(line, ";") {
			for _, field := range strings.Fields(semi) {
				tok := strings.TrimSpace(field)
				if tok == "" {
					continue
				}
				// Split comma-joined proxy URIs like "vless://a,trojan://b" without breaking ",http/1.1" query params.
				start := 0
				low := strings.ToLower(tok)
				for i := 0; i < len(tok); i++ {
					if tok[i] != ',' {
						continue
					}
					rest := low[i+1:]
					splitHere := false
					for _, sch := range schemes {
						if strings.HasPrefix(rest, sch) {
							splitHere = true
							break
						}
					}
					if splitHere {
						if seg := strings.TrimSpace(tok[start:i]); seg != "" {
							out = append(out, seg)
						}
						start = i + 1
					}
				}
				if seg := strings.TrimSpace(tok[start:]); seg != "" {
					out = append(out, seg)
				}
			}
		}
	}
	return out
}

func (s *Server) handleCustomProxiesRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Key string `json:"key"`
		URL string `json:"url"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	target := strings.TrimSpace(body.URL)
	if target == "" {
		target = strings.TrimSpace(body.Key)
	}
	if target == "" {
		writeJSONError(w, http.StatusBadRequest, "key or url is required")
		return
	}

	normTargetKey := normalizeTargetProxyKey(target)
	normBodyKey := normalizeTargetProxyKey(strings.TrimSpace(body.Key))
	var matchedURLs []string
	var matchedKeys []string
	for _, raw := range config.Get().CustomProxies {
		if raw == target {
			matchedURLs = append(matchedURLs, raw)
		}
		if node, err := harvester.ParseProxyLine(raw); err == nil && node != nil {
			canonKey := canonicalProxyKey(node.Protocol, node.Host, node.Port)
			hp := strings.ToLower(fmt.Sprintf("%s:%d", node.Host, node.Port))
			if canonKey == normTargetKey || (normBodyKey != "" && canonKey == normBodyKey) || hp == strings.ToLower(target) {
				matchedURLs = append(matchedURLs, raw)
				matchedKeys = append(matchedKeys, canonKey, fmt.Sprintf("%s_%s:%d", strings.ToLower(node.Protocol), node.Host, node.Port), hp)
			}
		}
	}

	if err := config.RemoveCustomProxy(target); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, u := range matchedURLs {
		_ = config.RemoveCustomProxy(u)
	}

	if remover, ok := any(s.pm).(interface{ RemoveCustomNode(string) bool }); ok {
		removed := remover.RemoveCustomNode(target)
		if !removed && strings.TrimSpace(body.Key) != "" {
			removed = remover.RemoveCustomNode(strings.TrimSpace(body.Key))
		}
		for _, k := range matchedKeys {
			if remover.RemoveCustomNode(k) {
				removed = true
			}
		}
		for _, u := range matchedURLs {
			if node, err := harvester.ParseProxyLine(u); err == nil && node != nil {
				if remover.RemoveCustomNode(fmt.Sprintf("%s_%s:%d", strings.ToLower(node.Protocol), node.Host, node.Port)) {
					removed = true
				}
			}
		}
		_ = removed
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"count":  len(config.Get().CustomProxies),
	})
}

func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sources := config.Get().SubscriptionURLs
	if sources == nil {
		sources = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sources": sources,
		"count":   len(sources),
	})
}

func (s *Server) handleSourcesAdd(w http.ResponseWriter, r *http.Request) {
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
	if err := validatePublicRemoteURL(body.URL); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.AddSubscriptionURL(body.URL); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"sources": config.Get().SubscriptionURLs,
	})
}

func (s *Server) handleSourcesRemove(w http.ResponseWriter, r *http.Request) {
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
	if err := config.RemoveSubscriptionURL(body.URL); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"sources": config.Get().SubscriptionURLs,
	})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	scanning, _, _, _ := s.router.GetWarmupState()
	if !scanning && s.bgCtx.Err() == nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.router.WarmupNodes(s.bgCtx)
		}()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"started": !scanning,
	})
}

func (s *Server) handleCalibrate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	for _, entry := range checker.Tombstones.List() {
		if !entry.Permanent {
			checker.Tombstones.Remove(entry.Key)
		}
	}
	s.pm.ResetEgressCache()
	s.clearCachedEgress()

	if s.bgCtx.Err() == nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.applyMu.Lock()
			if s.tunMgr != nil && s.tunMgr.IsRunning() {
				_ = s.tunMgr.Stop()
			}
			if s.manageSystemProxy.Load() {
				disableFn := s.disableProxyStateFn
				if disableFn == nil {
					disableFn = sysproxy.DisableSystemProxy
					_ = disableFn()
					_ = sysproxy.FlushDNSResolverCache()
				} else {
					_ = disableFn()
				}
			} else if s.manageSystemDNS.Load() {
				_ = sysproxy.FlushDNSResolverCache()
			}
			if s.bgCtx.Err() == nil {
				s.applyRuntimeConfigState(config.Get())
			}
			s.applyMu.Unlock()
			if s.bgCtx.Err() == nil && s.router != nil {
				s.router.WarmupNodes(s.bgCtx)
			}
		}()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"message": "Калибровка сетевых шлюзов запущена",
	})
}

func (s *Server) getAutoTakeoverConflicts() bool {
	return config.Get().AutoTakeoverConflicts
}

func (s *Server) normalizeConflictSnapshot(snap ConflictStatusSnapshot, lastFn func() string) ConflictStatusSnapshot {
	if snap.ActiveTools == nil {
		snap.ActiveTools = []string{}
	}
	if snap.LastCleanupSummary == "" && lastFn != nil {
		snap.LastCleanupSummary = lastFn()
	}
	return snap
}

func (s *Server) getConflictStatus() ConflictStatusSnapshot {
	conflictHandlersMu.RLock()
	detectFn := detectConflictsFn
	lastFn := lastConflictsFn
	conflictHandlersMu.RUnlock()
	if detectFn == nil {
		return s.normalizeConflictSnapshot(ConflictStatusSnapshot{}, lastFn)
	}
	return s.normalizeConflictSnapshot(detectFn(), lastFn)
}

func (s *Server) runConflictCleanup(force bool) (ConflictStatusSnapshot, error) {
	conflictHandlersMu.RLock()
	cleanupFn := cleanupConflictsFn
	lastFn := lastConflictsFn
	conflictHandlersMu.RUnlock()
	if cleanupFn == nil {
		return s.normalizeConflictSnapshot(ConflictStatusSnapshot{}, lastFn), nil
	}
	snap, err := cleanupFn(force)
	return s.normalizeConflictSnapshot(snap, lastFn), err
}

func (s *Server) handleConflictsStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	snap := s.getConflictStatus()
	writeJSON(w, http.StatusOK, struct {
		ConflictStatusSnapshot
		AutoTakeoverConflicts bool `json:"auto_takeover_conflicts"`
	}{
		ConflictStatusSnapshot: snap,
		AutoTakeoverConflicts:  s.getAutoTakeoverConflicts(),
	})
}

func (s *Server) handleConflictsCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Force bool `json:"force"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	snap, err := s.runConflictCleanup(body.Force)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
		Force  bool   `json:"force"`
		ConflictStatusSnapshot
		AutoTakeoverConflicts bool `json:"auto_takeover_conflicts"`
	}{
		Status:                 "ok",
		Force:                  body.Force,
		ConflictStatusSnapshot: snap,
		AutoTakeoverConflicts:  s.getAutoTakeoverConflicts(),
	})
}

func (s *Server) handleToggleTakeover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	var nextVal bool
	if err := config.Update(func(c *config.AppConfig) {
		if body.Enabled != nil {
			nextVal = *body.Enabled
		} else {
			nextVal = !c.AutoTakeoverConflicts
		}
		c.AutoTakeoverConflicts = nextVal
		s.autoTakeoverConflicts.Store(nextVal)
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var (
		snap     ConflictStatusSnapshot
		cleanErr error
	)
	if nextVal {
		snap, cleanErr = s.runConflictCleanup(true)
		if cleanErr != nil {
			diag.Log("SYSPROXY", "Auto-takeover cleanup warning: %v", cleanErr)
		}
	} else {
		snap = s.getConflictStatus()
	}

	resp := map[string]any{
		"status":                       "ok",
		"auto_takeover_conflicts":      nextVal,
		"active_tools":                 snap.ActiveTools,
		"dead_tails_present":           snap.DeadTailsPresent,
		"has_ag_ls_proxy":              snap.HasAGLSProxy,
		"has_ag_nrpt":                  snap.HasAGNRPT,
		"has_neko_leftover":            snap.HasNekoBoxLeftover,
		"antigravity_restart_required": snap.AntigravityRestartRequired,
		"last_cleanup_summary":         snap.LastCleanupSummary,
	}
	if cleanErr != nil {
		resp["cleanup_error"] = cleanErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	u := s.getUpdater()
	if u == nil {
		writeJSON(w, http.StatusOK, updater.Status{})
		return
	}

	baseCtx := context.WithoutCancel(r.Context())
	detCtx, cancel := context.WithTimeout(baseCtx, 5*time.Minute)
	defer cancel()
	if s.bgCtx != nil {
		if s.bgCtx.Err() != nil {
			cancel()
		} else {
			stopLink := context.AfterFunc(s.bgCtx, cancel)
			defer stopLink()
		}
	}

	asyncParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("async")))
	if asyncParam == "1" || asyncParam == "true" {
		parentCtx := s.bgCtx
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		if parentCtx.Err() == nil {
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				asyncCtx, asyncCancel := context.WithTimeout(parentCtx, 5*time.Minute)
				defer asyncCancel()
				_ = u.CheckNow(asyncCtx)
			}()
		}
		writeJSON(w, http.StatusOK, u.StatusSnapshot())
		return
	}

	st := u.CheckNow(detCtx)
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleUpdateInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	u := s.getUpdater()
	if u == nil {
		writeJSONError(w, http.StatusConflict, "auto-updater unavailable")
		return
	}
	st := u.StatusSnapshot()
	if err := u.TriggerInstall(); err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"installing": true,
		"version":    st.Version,
		"file_name":  st.FileName,
	})
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"shutting_down": true,
	})
	if s.shutdownCh != nil {
		select {
		case s.shutdownCh <- struct{}{}:
		default:
		}
	}
}
