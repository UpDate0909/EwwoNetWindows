package autodetect

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Verdict represents the deterministic classification of an HTTP probe response.
type Verdict string

const (
	VerdictAccessible   Verdict = "accessible"
	VerdictGeoBlocked   Verdict = "geo_blocked"
	VerdictAntiBot      Verdict = "anti_bot"
	VerdictDPIBlockPage Verdict = "dpi_block_page"
)

// ProbeClassification holds the weighted classification verdict, reason code,
// confidence score (0-100), and matched signals.
type ProbeClassification struct {
	Verdict    Verdict  `json:"verdict"`
	Reason     string   `json:"reason"`
	Confidence int      `json:"confidence"`
	Signals    []string `json:"signals,omitempty"`
}

const maxClassifyBodyBytes = 64 * 1024

// ClassifyHTTPResponse deterministically classifies an HTTP response using
// multi-signal weighted scoring without external dependencies.
func ClassifyHTTPResponse(statusCode int, headers http.Header, finalURL string, bodyPrefix []byte) ProbeClassification {
	if len(bodyPrefix) > maxClassifyBodyBytes {
		bodyPrefix = bodyPrefix[:maxClassifyBodyBytes]
	}

	bodyLower := strings.ToLower(string(bodyPrefix))
	urlLower := strings.ToLower(strings.TrimSpace(finalURL))

	var urlPathLower string
	if urlLower != "" {
		if u, err := url.Parse(urlLower); err == nil {
			urlPathLower = u.Path
		} else {
			urlPathLower = urlLower
		}
	}

	var signals []string
	var geoScore, antiBotScore, dpiScore int
	var hasGeoRedirect bool

	// 1. Explicit legal/geo block status code HTTP 451.
	if statusCode == http.StatusUnavailableForLegalReasons {
		signals = append(signals, "status:451")
		return ProbeClassification{
			Verdict:    VerdictGeoBlocked,
			Reason:     "geo_451",
			Confidence: 100,
			Signals:    signals,
		}
	}

	// 2. Inspect HTTP headers for Cloudflare / Anti-Bot / Geo signals.
	var hasCFServer bool
	if headers != nil {
		if cfMit := strings.ToLower(strings.TrimSpace(headers.Get("CF-Mitigated"))); strings.Contains(cfMit, "challenge") {
			antiBotScore += 90
			signals = append(signals, "header:cf-mitigated=challenge")
		}
		serverHdr := strings.ToLower(strings.Join(headers.Values("Server"), " "))
		if strings.Contains(serverHdr, "cloudflare") {
			hasCFServer = true
			antiBotScore += 25
			signals = append(signals, "header:server=cloudflare")
		}
		if strings.Contains(serverHdr, "ddos-guard") {
			antiBotScore += 45
			signals = append(signals, "header:server=ddos-guard")
		}
		if loc := strings.ToLower(strings.TrimSpace(headers.Get("Location"))); loc != "" {
			if hasGeoBlockPath(loc) {
				geoScore += 75
				hasGeoRedirect = true
				signals = append(signals, "header:location_geo_redirect")
			}
		}
	}

	// 3. Final URL path redirect checks.
	if urlPathLower != "" && hasGeoBlockPath(urlPathLower) {
		geoScore += 75
		hasGeoRedirect = true
		signals = append(signals, "url:geo_redirect")
	}

	// 4. Russian DPI / provider block stub page markers.
	dpiMarkers := []struct {
		phrase string
		weight int
		signal string
	}{
		{"доступ к информационному ресурсу ограничен", 75, "body:rkn_access_restricted"},
		{"eais.rkn.gov.ru", 85, "body:eais_rkn"},
		{"warning.rt.ru", 85, "body:warning_rt"},
		{"запрещенной информации", 55, "body:forbidden_info"},
		{"единый реестр", 45, "body:unified_registry"},
	}
	for _, m := range dpiMarkers {
		if strings.Contains(bodyLower, m.phrase) || strings.Contains(urlLower, m.phrase) {
			dpiScore += m.weight
			signals = append(signals, m.signal)
		}
	}

	// 5. Anti-Bot / Challenge markers (evaluated on challenge status codes or strong CF signatures).
	isChallengeStatus := statusCode == http.StatusForbidden ||
		statusCode == http.StatusTooManyRequests ||
		statusCode == http.StatusServiceUnavailable ||
		statusCode == http.StatusOK

	if isChallengeStatus {
		strongAntiBot := []struct {
			phrase string
			weight int
			signal string
		}{
			{"cf-browser-verification", 75, "body:cf_browser_verification"},
			{"/cdn-cgi/challenge-platform", 75, "body:cf_challenge_platform"},
			{"_cf_chl_opt", 75, "body:cf_chl_opt"},
			{"ddos-guard", 65, "body:ddos_guard"},
		}
		for _, m := range strongAntiBot {
			if strings.Contains(bodyLower, m.phrase) {
				antiBotScore += m.weight
				signals = append(signals, m.signal)
			}
		}

		// Contextual challenge phrases (require CF server header or 403/429/503 status to avoid prose false positives).
		contextualAntiBot := []struct {
			phrase string
			weight int
			signal string
		}{
			{"checking your browser", 55, "body:checking_browser"},
			{"just a moment", 45, "body:just_a_moment"},
			{"attention required", 45, "body:attention_required"},
			{"enable javascript and cookies to continue", 50, "body:enable_js_cookies"},
		}
		for _, m := range contextualAntiBot {
			if strings.Contains(bodyLower, m.phrase) {
				w := m.weight
				if hasCFServer || statusCode != http.StatusOK {
					w += 20
				} else {
					// On plain 200 OK without Server: cloudflare, dampen weight below threshold.
					w -= 20
				}
				if w > 0 {
					antiBotScore += w
					signals = append(signals, m.signal)
				}
			}
		}
	}

	// 6. Geo-block body phrases.
	geoMarkers := []struct {
		phrase string
		weight int
		signal string
	}{
		{"service is not available in your country", 85, "body:service_not_available_country"},
		{"not available in your country", 75, "body:not_available_country"},
		{"not available in your region", 75, "body:not_available_region"},
		{"unavailable in your country", 75, "body:unavailable_country"},
		{"access from your country", 65, "body:access_from_country"},
		{"geo-restricted", 70, "body:geo_restricted"},
		{"country_blocked", 75, "body:country_blocked"},
		{"blocked in your country", 75, "body:blocked_in_country"},
		{"not supported in your country", 65, "body:not_supported_country"},
	}
	for _, m := range geoMarkers {
		if strings.Contains(bodyLower, m.phrase) {
			geoScore += m.weight
			signals = append(signals, m.signal)
		}
	}
	if statusCode == http.StatusForbidden && geoScore > 0 {
		geoScore += 15
		signals = append(signals, "status:403")
	}

	// 7. Resolve highest-confidence block verdict if any threshold is met.
	if dpiScore >= 60 && dpiScore >= geoScore && dpiScore >= antiBotScore {
		return ProbeClassification{
			Verdict:    VerdictDPIBlockPage,
			Reason:     "dpi_block_page",
			Confidence: clampConfidence(dpiScore),
			Signals:    signals,
		}
	}

	if antiBotScore >= 65 && antiBotScore >= geoScore {
		return ProbeClassification{
			Verdict:    VerdictAntiBot,
			Reason:     "antibot_cf",
			Confidence: clampConfidence(antiBotScore),
			Signals:    signals,
		}
	}

	if geoScore >= 60 {
		reason := "geo_403"
		if hasGeoRedirect {
			reason = "geo_redirect"
		}
		return ProbeClassification{
			Verdict:    VerdictGeoBlocked,
			Reason:     reason,
			Confidence: clampConfidence(geoScore),
			Signals:    signals,
		}
	}

	// 8. Anti-false-positive guard: auth 403 (/login, /signin, oauth) without block markers remains accessible.
	isAuthPage := strings.Contains(urlLower, "/login") ||
		strings.Contains(urlLower, "/signin") ||
		strings.Contains(urlLower, "oauth") ||
		strings.Contains(bodyLower, "/login") ||
		strings.Contains(bodyLower, "/signin") ||
		strings.Contains(bodyLower, "oauth")
	if statusCode == http.StatusForbidden && isAuthPage {
		signals = append(signals, "guard:auth_page_403")
		return ProbeClassification{
			Verdict:    VerdictAccessible,
			Reason:     "direct_ok",
			Confidence: 80,
			Signals:    signals,
		}
	}

	// Reject unresolved HTTP 403 / 429 / 5xx gateway blocks rather than classifying them direct_ok.
	switch statusCode {
	case http.StatusForbidden:
		signals = append(signals, "status:403")
		return ProbeClassification{
			Verdict:    VerdictGeoBlocked,
			Reason:     "http_403",
			Confidence: 75,
			Signals:    signals,
		}
	case http.StatusTooManyRequests:
		signals = append(signals, "status:429")
		return ProbeClassification{
			Verdict:    VerdictAntiBot,
			Reason:     "http_429",
			Confidence: 80,
			Signals:    signals,
		}
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		signals = append(signals, fmt.Sprintf("status:%d", statusCode))
		return ProbeClassification{
			Verdict:    VerdictAntiBot,
			Reason:     fmt.Sprintf("http_%d", statusCode),
			Confidence: 70,
			Signals:    signals,
		}
	}

	conf := 90
	switch statusCode {
	case http.StatusOK, http.StatusMovedPermanently, http.StatusFound, http.StatusUnauthorized, http.StatusNotFound:
		conf = 95
	}

	return ProbeClassification{
		Verdict:    VerdictAccessible,
		Reason:     "direct_ok",
		Confidence: conf,
		Signals:    signals,
	}
}

func hasGeoBlockPath(raw string) bool {
	return strings.Contains(raw, "/unavailable") ||
		strings.Contains(raw, "/geo-block") ||
		strings.Contains(raw, "/country-block") ||
		strings.Contains(raw, "/not-available")
}

func clampConfidence(score int) int {
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}
