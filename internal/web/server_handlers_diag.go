package web

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/diag"
	"ewwonet/internal/kb"
	"ewwonet/internal/router"
	"ewwonet/internal/telemetry"
)

func (s *Server) handleEgressIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ip, cc, flag, err := s.pm.ProbeEgressIP(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"online":       false,
			"ip":           "",
			"country_code": "",
			"country":      "",
			"country_name": "",
			"error":        err.Error(),
		})
		return
	}

	s.egressMu.Lock()
	s.egressIP = ip
	s.egressCountry = cc
	s.egressFlag = flag
	s.egressMu.Unlock()

	cName := checker.GetCountryName(cc)
	writeJSON(w, http.StatusOK, map[string]any{
		"online":       true,
		"ip":           ip,
		"country_code": cc,
		"countryCode":  cc,
		"country":      cName,
		"country_name": cName,
		"flag":         flag,
	})
}

func (s *Server) clearCachedEgress() {
	s.egressMu.Lock()
	s.egressIP = ""
	s.egressCountry = ""
	s.egressFlag = ""
	s.egressMu.Unlock()
}

type diagnosticProbeResult struct {
	Target    string `json:"target"`
	Lane      string `json:"lane"`
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	targets := []struct {
		host     string
		lane     string
		overseas bool
	}{
		{"ya.ru", "direct", false},
		{"vk.com", "direct", false},
		{"gosuslugi.ru", "direct", false},
		{"youtube.com", "desync", false},
		{"gemini.google.com", "overseas", true},
		{"chatgpt.com", "overseas", true},
		{"api.ipify.org", "overseas", true},
	}

	results := make([]diagnosticProbeResult, len(targets))
	var wg sync.WaitGroup
	cfg := config.Get()

	for i, t := range targets {
		wg.Add(1)
		go func(idx int, host, lane string, overseas bool) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
			defer cancel()

			useOverseas := overseas || (host == "youtube.com" && !cfg.YouTubeDesync && cfg.OverseasEnabled && s.pm != nil && s.pm.GetActiveNode() != nil)
			effectiveLane := lane
			if useOverseas {
				effectiveLane = "overseas"
			}

			if effectiveLane == "desync" && cfg.YouTubeDesync {
				strat := desync.PresetToStrategy(cfg.DesyncPreset)
				if s.router != nil && s.router.StrategyPool() != nil {
					if active := s.router.StrategyPool().Active(); active.Name != "" {
						strat = active
					}
				} else if s.router != nil {
					stratName, _, _ := s.router.GetYouTubeStats()
					if stratName != "" {
						for _, cand := range desync.GenerateCandidateStrategies() {
							if strings.EqualFold(cand.Name, stratName) {
								strat = cand
								break
							}
						}
					}
				}
				ms, derr := desync.BenchmarkStrategyWithSNIDialer(ctx, host, 443, host, strat, router.DialPhysicalOrDirect)
				if derr != nil {
					results[idx] = diagnosticProbeResult{
						Target:    host,
						Lane:      effectiveLane,
						OK:        false,
						LatencyMs: 0,
						Error:     derr.Error(),
					}
					return
				}
				results[idx] = diagnosticProbeResult{
					Target:    host,
					Lane:      effectiveLane,
					OK:        true,
					LatencyMs: ms,
				}
				return
			}

			addr := net.JoinHostPort(host, "443")
			start := time.Now()
			var (
				conn net.Conn
				err  error
			)
			if useOverseas && cfg.OverseasEnabled && s.pm != nil && s.pm.GetActiveNode() != nil {
				conn, _, err = s.pm.DialOverseas(ctx, addr)
			} else {
				conn, err = router.DialPhysicalOrDirect(ctx, "tcp", addr)
			}
			if err != nil {
				results[idx] = diagnosticProbeResult{
					Target:    host,
					Lane:      effectiveLane,
					OK:        false,
					LatencyMs: 0,
					Error:     err.Error(),
				}
				return
			}
			_ = conn.Close()
			ms := time.Since(start).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			results[idx] = diagnosticProbeResult{
				Target:    host,
				Lane:      effectiveLane,
				OK:        true,
				LatencyMs: ms,
			}
		}(i, t.host, t.lane, t.overseas)
	}
	wg.Wait()

	writeJSON(w, http.StatusOK, map[string]any{
		"timestamp": time.Now().Format(time.RFC3339),
		"probes":    results,
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	lines := diag.GetLines()
	if lines == nil {
		lines = []string{}
	}
	writeJSON(w, http.StatusOK, lines)
}

func (s *Server) handleKB(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	recs := kb.GetAllRecords()
	if recs == nil {
		recs = []kb.KBRecord{}
	}
	writeJSON(w, http.StatusOK, recs)
}

type uiTelemetryEvent struct {
	telemetry.Event
	Process string `json:"process,omitempty"`
	Host    string `json:"host,omitempty"`
	Status  string `json:"status,omitempty"`
}

func (s *Server) handleTelemetryEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	events := telemetry.GetRecentEvents(200)
	out := make([]uiTelemetryEvent, 0, len(events))
	for _, ev := range events {
		var status string
		if !ev.Success {
			status = "FAIL"
		} else if strings.EqualFold(ev.Type, "auto_heal") {
			laneUpper := strings.ToUpper(strings.TrimSpace(ev.Lane))
			if laneUpper != "" {
				status = "AUTO_HEAL • " + laneUpper
			} else {
				status = "AUTO_HEAL"
			}
		} else {
			status = strings.ToUpper(strings.TrimSpace(ev.Lane))
			if status == "" {
				status = strings.ToUpper(strings.TrimSpace(ev.Type))
			}
		}
		out = append(out, uiTelemetryEvent{
			Event:   ev,
			Process: ev.App,
			Host:    ev.Target,
			Status:  status,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleTelemetryStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	st := telemetry.GetStats()
	writeJSON(w, http.StatusOK, map[string]any{
		"total_connections":  st.TotalConnections,
		"active_connections": st.ActiveConnections,
		"completed_count":    st.CompletedCount,
		"success_count":      st.SuccessCount,
		"failure_count":      st.FailureCount,
		"auto_heal_count":    st.AutoHealCount,
		"avg_latency_ms":     st.AvgLatencyMs,
		"total_bytes_up":     st.TotalBytesUp,
		"total_bytes_down":   st.TotalBytesDown,
		"uptime_seconds":     st.UptimeSeconds,
		// UI aliases consumed by app.js
		"total_conns":    st.TotalConnections,
		"active_streams": st.ActiveConnections,
		"auto_healed":    st.AutoHealCount,
		"anomalies":      st.FailureCount,
	})
}
