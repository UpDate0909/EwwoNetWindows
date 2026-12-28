package mobilecore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type memoryResponseWriter struct {
	header http.Header
	code   int
	buf    bytes.Buffer
}

func newMemoryResponseWriter() *memoryResponseWriter {
	return &memoryResponseWriter{
		header: make(http.Header),
		code:   http.StatusOK,
	}
}

func (w *memoryResponseWriter) Header() http.Header {
	return w.header
}

func (w *memoryResponseWriter) Write(p []byte) (int, error) {
	return w.buf.Write(p)
}

func (w *memoryResponseWriter) WriteHeader(statusCode int) {
	w.code = statusCode
}

// InvokeAPI dispatches a virtual HTTP request directly against EwwoNet's in-process
// web.Server handler with zero open TCP ports or cleartext network overhead.
func InvokeAPI(method, path, jsonBody string) (string, error) {
	inst := core.Load()
	if inst == nil || inst.webHandler == nil {
		return "", fmt.Errorf("core not initialized")
	}

	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = http.MethodGet
	}
	p := strings.TrimSpace(path)
	if p == "" || p[0] != '/' {
		p = "/" + p
	}

	var bodyReader *bytes.Reader
	if strings.TrimSpace(jsonBody) != "" {
		bodyReader = bytes.NewReader([]byte(jsonBody))
	} else {
		bodyReader = bytes.NewReader(nil)
	}

	req, err := http.NewRequest(m, "http://127.0.0.1:9099"+p, bodyReader)
	if err != nil {
		return "", err
	}
	req.Host = "127.0.0.1:9099"
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Origin", "http://127.0.0.1:9099")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if m != http.MethodGet && m != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
	}

	rec := newMemoryResponseWriter()
	inst.webHandler.ServeHTTP(rec, req)
	if rec.code >= 400 {
		msg := strings.TrimSpace(rec.buf.String())
		if msg == "" {
			msg = http.StatusText(rec.code)
		}
		return "", fmt.Errorf("api %s %s (%d): %s", m, p, rec.code, msg)
	}
	return rec.buf.String(), nil
}

// ProxyAddr returns the active local mixed HTTP/SOCKS5 listener address (e.g. "127.0.0.1:41234"),
// or "" if the core is not initialized. Clients excluded from VpnService (such as the TV OTA updater)
// can fall back through this proxy when the ISP throttles Cloudflare Workers or GitHub.
func ProxyAddr() string {
	inst := core.Load()
	if inst == nil || inst.rtr == nil {
		return ""
	}
	return inst.rtr.Addr()
}

// GetStatusJSON returns the real Zero-Mock EwwoNet status JSON payload.
func GetStatusJSON() (string, error) {
	return InvokeAPI(http.MethodGet, "/api/status", "")
}

// GetLogsJSON returns recent diagnostic log entries as JSON.
func GetLogsJSON() (string, error) {
	return InvokeAPI(http.MethodGet, "/api/logs", "")
}

// TriggerScan launches an on-demand proxy scan/warmup wave and resets the cached
// Android YouTube desync fallback so a new ISP/Wi-Fi is freshly re-probed.
func TriggerScan() (string, error) {
	if inst := core.Load(); inst != nil && inst.rtr != nil {
		inst.rtr.ClearAndroidYouTubeOverseas()
	}
	return InvokeAPI(http.MethodPost, "/api/scan", "")
}

// GetCustomProxiesJSON returns user-added custom proxies with live health status.
func GetCustomProxiesJSON() (string, error) {
	return InvokeAPI(http.MethodGet, "/api/custom-proxies", "")
}

// AddCustomProxies imports one or multiple custom proxy links (newlines/spaces/semicolons).
func AddCustomProxies(rawText string) (string, error) {
	payload, err := json.Marshal(map[string]string{"proxies": rawText})
	if err != nil {
		return "", err
	}
	return InvokeAPI(http.MethodPost, "/api/custom-proxies/add", string(payload))
}

// RemoveCustomProxy deletes a custom proxy by key or URL.
func RemoveCustomProxy(target string) (string, error) {
	payload, err := json.Marshal(map[string]string{"key": target, "url": target})
	if err != nil {
		return "", err
	}
	return InvokeAPI(http.MethodPost, "/api/custom-proxies/remove", string(payload))
}

// SelectCountry sets the preferred active proxy country code (or "" for auto priority routing).
func SelectCountry(countryCode string) (string, error) {
	payload, err := json.Marshal(map[string]string{"country": strings.ToUpper(strings.TrimSpace(countryCode))})
	if err != nil {
		return "", err
	}
	return InvokeAPI(http.MethodPost, "/api/select-country", string(payload))
}

// ToggleSetting switches a named EwwoNet routing feature.
func ToggleSetting(feature string) (string, error) {
	payload, err := json.Marshal(map[string]string{"service": feature})
	if err != nil {
		return "", err
	}
	return InvokeAPI(http.MethodPost, "/api/toggle-service", string(payload))
}

// SetSetting sets an explicit boolean value for a named EwwoNet routing feature
// ("overseas", "youtube", "ai", "autodetect", "autosmartdns").
func SetSetting(feature string, enabled bool) (string, error) {
	payload, err := json.Marshal(map[string]any{
		"service": feature,
		"enabled": enabled,
	})
	if err != nil {
		return "", err
	}
	return InvokeAPI(http.MethodPost, "/api/toggle-service", string(payload))
}

// GetSourcesJSON returns current proxy subscription feeds and health counts.
func GetSourcesJSON() (string, error) {
	return InvokeAPI(http.MethodGet, "/api/sources", "")
}

// GetDNSHealthJSON returns live DoH & SmartDNS endpoint health and RTTs.
func GetDNSHealthJSON() (string, error) {
	return InvokeAPI(http.MethodGet, "/api/dns/health", "")
}

// TriggerUpdateCheck triggers an Android APK release check against the EwwoNet site.
// When async is true, the check+download runs in the core background lifecycle and progress is exposed via /api/status.
func TriggerUpdateCheck(async bool) (string, error) {
	inst := core.Load()
	if inst == nil || inst.updMgr == nil {
		return "", fmt.Errorf("core updater not initialized")
	}
	inst.opMu.Lock()
	if !inst.initialized || inst.rootCtx == nil || inst.rootCtx.Err() != nil {
		inst.opMu.Unlock()
		return "", fmt.Errorf("core not initialized")
	}
	rootCtx := inst.rootCtx
	updMgr := inst.updMgr
	if async {
		inst.bgWG.Add(1)
		inst.opMu.Unlock()
		go func() {
			defer inst.bgWG.Done()
			ctx, cancel := context.WithTimeout(rootCtx, 5*time.Minute)
			defer cancel()
			_ = updMgr.CheckNow(ctx)
		}()
		raw, err := json.Marshal(updMgr.StatusSnapshot())
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
	inst.opMu.Unlock()

	ctx, cancel := context.WithTimeout(rootCtx, 5*time.Minute)
	defer cancel()
	st := updMgr.CheckNow(ctx)
	raw, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// VerifiedUpdateFilePath re-verifies the downloaded APK on disk (size, ZIP/AndroidManifest, SHA-256)
// and returns its absolute file path when ready for installation.
func VerifiedUpdateFilePath() (string, error) {
	inst := core.Load()
	if inst == nil || inst.updMgr == nil {
		return "", fmt.Errorf("core updater not initialized")
	}
	return inst.updMgr.VerifiedFilePath()
}
