package checker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols"

	utls "github.com/refraction-networking/utls"
)

const (
	defaultGoogleSearchProbeURL = "https://www.google.com/search?q=1+1&hl=ru&gbv=1"
	defaultGeminiGeoProbeURL    = "https://gemini.google.com/?hl=ru"
	googleChromeUserAgent       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
	googleProbeAcceptHeader     = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	googleProbeAcceptLanguage   = "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"
	googleConsentCookie         = "SOCS=CAISNQgDEitib3FfaWRlbnRpdHlmcm9udGVuZHVpc2VydmVyXzIwMjQwODE1LjA1X3AxGgJlbiADGgYIgP_gtgY"
	maxGoogleProbeBodyBytes     = 512 * 1024
)

// ErrGoogleSearchBlocked indicates a Google Search /sorry/index redirect, CAPTCHA, RU IP-Geo, or Gemini geo-block response.
var ErrGoogleSearchBlocked = errors.New("google search blocked or sorry captcha")

// ErrGeminiGeoBlocked indicates Gemini explicitly rejected the exit IP's country/region.
var ErrGeminiGeoBlocked = errors.New("gemini geo blocked")

// ErrGoogleGeoBanned indicates Google Search / YouTube explicitly classified the exit IP as a banned or unsupported region.
var ErrGoogleGeoBanned = errors.New("google geo-ip reports banned or unsupported region")

const (
	defaultGoogleHomeGeoProbeURL  = "https://www.google.com/"
	defaultYouTubeHomeGeoProbeURL = "https://www.youtube.com/"
)

// ProbeNodeGeminiClean checks whether a proxy node can access https://gemini.google.com/?hl=ru
// without country geo-blocks or Google /sorry/ CAPTCHAs. Unlike ProbeNodeGoogleSearchClean,
// www.google.com/search CAPTCHAs do not cause false negatives here.
func ProbeNodeGeminiClean(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration) error {
	return probeGeminiGeoWithTarget(ctx, node, dialFn, timeout, defaultGeminiGeoProbeURL, nil)
}

func probeGeminiGeoWithTarget(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, geminiURL string, rootCAs *x509.CertPool) error {
	if dialFn == nil {
		return errors.New("gemini clean probe: nil dialFn")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 9 * time.Second
	}
	target := strings.TrimSpace(geminiURL)
	if target == "" {
		target = defaultGeminiGeoProbeURL
	}
	geminiParsed, err := url.Parse(target)
	if err != nil || !strings.EqualFold(geminiParsed.Scheme, "https") || strings.TrimSpace(geminiParsed.Host) == "" {
		return fmt.Errorf("gemini clean probe: invalid https target %q", geminiURL)
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := newGoogleProbeTransport("gemini clean probe", node, dialFn, rootCAs)
	defer tr.CloseIdleConnections()

	return probeGeminiClientWithTransport(probeCtx, tr, geminiParsed, "gemini clean probe")
}

func newGoogleProbeTransport(label string, node harvester.ProxyNode, dialFn E2EDialFunc, rootCAs *x509.CertPool) *http.Transport {
	if rootCAs != nil {
		return &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
				conn, err := dialFn(dCtx, node, addr)
				if err != nil {
					return nil, err
				}
				if conn == nil {
					return nil, fmt.Errorf("%s: nil connection returned by dialFn", label)
				}
				return conn, nil
			},
			TLSClientConfig: &tls.Config{
				RootCAs: rootCAs,
			},
		}
	}
	return &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext: func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
			conn, err := dialFn(dCtx, node, addr)
			if err != nil {
				return nil, err
			}
			if conn == nil {
				return nil, fmt.Errorf("%s: nil connection returned by dialFn", label)
			}
			host := addr
			if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil && h != "" {
				host = h
			}
			uConn, tlsErr := protocols.DialUTLS(dCtx, conn, host, false, []string{"http/1.1"}, utls.HelloChrome_Auto)
			if tlsErr != nil {
				_ = conn.Close()
				return nil, tlsErr
			}
			return uConn, nil
		},
	}
}

func probeGeminiClientWithTransport(ctx context.Context, tr *http.Transport, geminiParsed *url.URL, probeLabel string) error {
	geminiHost := geminiParsed.Hostname()
	geminiClient := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			nextLoc := strings.ToLower(req.URL.String())
			if strings.Contains(nextLoc, "/sorry/") || strings.Contains(nextLoc, "sorry.google.com") {
				return http.ErrUseLastResponse
			}
			if len(via) >= 3 || !strings.EqualFold(req.URL.Hostname(), geminiHost) {
				return http.ErrUseLastResponse
			}
			setGoogleProbeHeaders(req)
			return nil
		},
	}

	gStatus, gLocation, gBody, gReadErr := fetchGoogleGeoProbe(ctx, geminiClient, geminiParsed.String())
	if gReadErr != nil && gStatus == 0 {
		return fmt.Errorf("%s %s failed: %w", probeLabel, geminiParsed.Host, gReadErr)
	}
	gLowerBody := strings.ToLower(gBody)
	if isGeminiCountryUnsupportedBody(gLowerBody) {
		return fmt.Errorf("%w: %s returned geo-unsupported body", ErrGeminiGeoBlocked, geminiParsed.Host)
	}
	if err := checkGoogleBlockedResponse(geminiParsed.Host, gStatus, gLocation, gLowerBody); err != nil {
		return err
	}
	if gStatus < 200 || gStatus >= 300 {
		return fmt.Errorf("%s %s returned HTTP %d", probeLabel, geminiParsed.Host, gStatus)
	}
	if gReadErr != nil {
		return fmt.Errorf("%s %s read failed: %w", probeLabel, geminiParsed.Host, gReadErr)
	}
	return nil
}

// ProbeNodeGoogleSearchClean performs real HTTPS GET probes to Google Search and Gemini through node via
// dialFn (without following /sorry/ redirects), rejecting HTTP 403/429/503, /sorry/ redirects,
// unusual-traffic / reCAPTCHA body markers, Google IP-location Russia indicators, and Gemini
// unsupported-country responses with ErrGoogleSearchBlocked.
func ProbeNodeGoogleSearchClean(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration) error {
	return probeGoogleAndGeminiWithTargets(ctx, node, dialFn, timeout, defaultGoogleSearchProbeURL, defaultGeminiGeoProbeURL, nil)
}

func probeNodeGoogleSearchCleanWithTarget(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, rawURL string, rootCAs *x509.CertPool) error {
	return probeGoogleAndGeminiWithTargets(ctx, node, dialFn, timeout, rawURL, "", rootCAs)
}

func probeGoogleAndGeminiWithTargets(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, searchURL, geminiURL string, rootCAs *x509.CertPool) error {
	if dialFn == nil {
		return errors.New("google search clean probe: nil dialFn")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 9 * time.Second
	}

	target := strings.TrimSpace(searchURL)
	if target == "" {
		target = defaultGoogleSearchProbeURL
	}
	searchParsed, parseErr := url.Parse(target)
	if parseErr != nil || !strings.EqualFold(searchParsed.Scheme, "https") || strings.TrimSpace(searchParsed.Host) == "" {
		return fmt.Errorf("google search clean probe: invalid https target %q", searchURL)
	}

	var geminiParsed *url.URL
	if trimmedGemini := strings.TrimSpace(geminiURL); trimmedGemini != "" {
		gu, gErr := url.Parse(trimmedGemini)
		if gErr != nil || !strings.EqualFold(gu.Scheme, "https") || strings.TrimSpace(gu.Host) == "" {
			return fmt.Errorf("google search clean probe: invalid gemini https target %q", geminiURL)
		}
		geminiParsed = gu
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := newGoogleProbeTransport("google search clean probe", node, dialFn, rootCAs)
	defer tr.CloseIdleConnections()

	searchClient := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			nextLoc := strings.ToLower(req.URL.String())
			if strings.Contains(nextLoc, "/sorry/") || strings.Contains(nextLoc, "sorry.google.com") {
				return http.ErrUseLastResponse
			}
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			setGoogleProbeHeaders(req)
			return nil
		},
	}

	statusCode, location, rawBody, readErr := fetchGoogleGeoProbe(probeCtx, searchClient, searchParsed.String())
	if readErr != nil && statusCode == 0 {
		return fmt.Errorf("google search clean probe %s failed: %w", searchParsed.Host, readErr)
	}
	lowerBody := strings.ToLower(rawBody)
	if err := checkGoogleBlockedResponse(searchParsed.Host, statusCode, location, lowerBody); err != nil {
		return err
	}
	if isGoogleSearchRussiaLocation(rawBody) {
		return fmt.Errorf("%w: %s resolved Russian IP geo-location", ErrGoogleSearchBlocked, searchParsed.Host)
	}
	if statusCode < 200 || statusCode >= 300 {
		return fmt.Errorf("google search clean probe %s returned HTTP %d", searchParsed.Host, statusCode)
	}
	if readErr != nil {
		return fmt.Errorf("google search clean probe %s read failed: %w", searchParsed.Host, readErr)
	}

	if geminiParsed != nil {
		if err := probeGeminiClientWithTransport(probeCtx, tr, geminiParsed, "google search clean probe"); err != nil {
			if errors.Is(err, ErrGeminiGeoBlocked) {
				return fmt.Errorf("%w: %w", ErrGoogleSearchBlocked, err)
			}
			return err
		}
	}

	return nil
}

func setGoogleProbeHeaders(req *http.Request) {
	req.Header.Set("User-Agent", googleChromeUserAgent)
	req.Header.Set("Accept", googleProbeAcceptHeader)
	req.Header.Set("Accept-Language", googleProbeAcceptLanguage)
	if strings.TrimSpace(req.Header.Get("Cookie")) == "" {
		req.Header.Set("Cookie", googleConsentCookie)
	}
}

func fetchGoogleGeoProbe(ctx context.Context, client *http.Client, targetURL string) (statusCode int, location string, body string, err error) {
	req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if reqErr != nil {
		return 0, "", "", reqErr
	}
	setGoogleProbeHeaders(req)

	resp, doErr := client.Do(req)
	if doErr != nil {
		return 0, "", "", doErr
	}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxGoogleProbeBodyBytes))
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location"), string(bodyBytes), readErr
}

func checkGoogleBlockedResponse(host string, statusCode int, location, lowerBody string) error {
	loc := strings.ToLower(strings.TrimSpace(location))
	if strings.Contains(loc, "/sorry/") || strings.Contains(loc, "sorry.google.com") {
		return fmt.Errorf("%w: %s redirected to %s", ErrGoogleSearchBlocked, host, location)
	}
	if statusCode == http.StatusForbidden || statusCode == http.StatusTooManyRequests || statusCode == http.StatusServiceUnavailable {
		return fmt.Errorf("%w: %s blocked with HTTP %d", ErrGoogleSearchBlocked, host, statusCode)
	}
	if strings.Contains(lowerBody, "sorry/index") ||
		strings.Contains(lowerBody, "unusual traffic") ||
		strings.Contains(lowerBody, "подозрительный трафик") ||
		strings.Contains(lowerBody, "g-recaptcha") {
		return fmt.Errorf("%w: %s returned captcha/block body", ErrGoogleSearchBlocked, host)
	}
	return nil
}

func isGeminiCountryUnsupportedBody(lowerBody string) bool {
	normalized := strings.ReplaceAll(lowerBody, "\u2019", "'")
	normalized = strings.ReplaceAll(normalized, "\u0027", "'")
	normalized = strings.ReplaceAll(normalized, "&#39;", "'")
	normalized = strings.ReplaceAll(normalized, "&#x27;", "'")
	normalized = strings.ReplaceAll(normalized, "&rsquo;", "'")
	normalized = strings.ReplaceAll(normalized, "&apos;", "'")
	if strings.Contains(normalized, "не поддерживается в вашей стране") ||
		strings.Contains(normalized, "не поддерживается в вашем регионе") ||
		(strings.Contains(normalized, "не поддерживается") && !strings.Contains(normalized, "браузер не поддерживается")) ||
		strings.Contains(normalized, "недоступен в вашей стране") ||
		strings.Contains(normalized, "недоступна в вашей стране") ||
		strings.Contains(normalized, "недоступно в вашей стране") ||
		strings.Contains(normalized, "недоступен в вашем регионе") ||
		strings.Contains(normalized, "недоступна в вашем регионе") ||
		strings.Contains(normalized, "недоступно в вашем регионе") ||
		strings.Contains(normalized, "недоступен для вашего региона") ||
		strings.Contains(normalized, "недоступна для вашего региона") ||
		strings.Contains(normalized, "gemini пока недоступен") ||
		strings.Contains(normalized, "сервис недоступен в вашей стране") {
		return true
	}
	return strings.Contains(normalized, "not available in your country") ||
		strings.Contains(normalized, "not available in your region") ||
		strings.Contains(normalized, "isn't available in your country") ||
		strings.Contains(normalized, "isn't available in your region") ||
		strings.Contains(normalized, "isn't supported in your country") ||
		strings.Contains(normalized, "isn't supported in your region") ||
		strings.Contains(normalized, "not supported in this country") ||
		strings.Contains(normalized, "not supported in your country") ||
		strings.Contains(normalized, "not supported in your region") ||
		strings.Contains(normalized, "unavailable in your country") ||
		strings.Contains(normalized, "unavailable in your region") ||
		strings.Contains(normalized, "unavailable in this country") ||
		strings.Contains(normalized, "country is not supported") ||
		strings.Contains(normalized, "region is not supported") ||
		strings.Contains(normalized, "country or region is not supported") ||
		strings.Contains(normalized, "user location is not supported") ||
		strings.Contains(normalized, "region is not eligible") ||
		strings.Contains(normalized, "country is not eligible") ||
		strings.Contains(normalized, "location_not_eligible") ||
		strings.Contains(normalized, "not eligible for this service")
}

func isGoogleSearchRussiaLocation(rawBody string) bool {
	if strings.TrimSpace(rawBody) == "" {
		return false
	}
	if bannedCC := extractGoogleO3yKUbBannedCountry(rawBody); bannedCC != "" {
		return true
	}
	normalized := normalizeHTMLTextForGeoCheck(rawBody)
	if strings.Contains(normalized, "россия •") ||
		strings.Contains(normalized, "россия ·") ||
		strings.Contains(normalized, "россия•") ||
		strings.Contains(normalized, "россия·") ||
		strings.Contains(normalized, "russia •") ||
		strings.Contains(normalized, "russia ·") {
		return true
	}

	// Scope IP-location proximity check to <footer> when present with an IP-location label
	// so custom queries containing Russia/Moscow in search snippets cannot cause false positives.
	checkText := normalized
	lowerRaw := strings.ToLower(rawBody)
	if fStart := strings.LastIndex(lowerRaw, "<footer"); fStart >= 0 {
		if fEndRel := strings.Index(lowerRaw[fStart:], "</footer>"); fEndRel >= 0 {
			footerNorm := normalizeHTMLTextForGeoCheck(rawBody[fStart : fStart+fEndRel+len("</footer>")])
			if containsIPLocationLabel(footerNorm) {
				checkText = footerNorm
			}
		}
	}

	return hasRussianCityNearIPLocation(checkText)
}

func containsIPLocationLabel(normalized string) bool {
	return strings.Contains(normalized, "определено по ip-адресу") ||
		strings.Contains(normalized, "определено по вашему ip") ||
		strings.Contains(normalized, "based on your ip address") ||
		strings.Contains(normalized, "from your internet address")
}

func hasRussianCityNearIPLocation(normalized string) bool {
	labels := []string{
		"определено по ip-адресу",
		"определено по вашему ip",
		"based on your ip address",
		"from your internet address",
	}
	ruGeoTokens := []string{
		"россия",
		"москва",
		"санкт-петербург",
		"ростов-на-дону",
		"новосибирск",
		"екатеринбург",
		"казань",
		"нижний новгород",
		"самара",
		"краснодар",
		"воронеж",
		"челябинск",
		"омск",
		"уфа",
		"пермь",
		"волгоград",
		"красноярск",
		"russia",
		"moscow",
		"saint petersburg",
		"st. petersburg",
		"st petersburg",
		"rostov-on-don",
	}
	for _, label := range labels {
		offset := 0
		for {
			idx := strings.Index(normalized[offset:], label)
			if idx < 0 {
				break
			}
			pos := offset + idx
			winStart := pos - 180
			if winStart < 0 {
				winStart = 0
			}
			winEnd := pos + len(label) + 120
			if winEnd > len(normalized) {
				winEnd = len(normalized)
			}
			window := normalized[winStart:winEnd]
			for _, tok := range ruGeoTokens {
				if strings.Contains(window, tok) {
					return true
				}
			}
			offset = pos + len(label)
		}
	}
	return false
}

func normalizeHTMLTextForGeoCheck(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	inTag := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == '<' {
			if !inTag {
				b.WriteByte(' ')
				inTag = true
			}
			continue
		}
		if ch == '>' {
			inTag = false
			b.WriteByte(' ')
			continue
		}
		if !inTag {
			b.WriteByte(ch)
		}
	}
	s := strings.ToLower(b.String())
	replacer := strings.NewReplacer(
		"&nbsp;", " ",
		"&#160;", " ",
		"\u00a0", " ",
		"&bull;", "•",
		"&#8226;", "•",
		"&#x2022;", "•",
		"&middot;", "·",
		"&#183;", "·",
		"&#xb7;", "·",
		"&mdash;", "—",
		"&ndash;", "–",
		"&rsquo;", "'",
		"&#39;", "'",
		"\u2019", "'",
	)
	return strings.Join(strings.Fields(replacer.Replace(s)), " ")
}

func extractGoogleO3yKUbBannedCountry(raw string) string {
	lower := strings.ToLower(raw)
	offset := 0
	for {
		idx := strings.Index(lower[offset:], "o3ykub")
		if idx < 0 {
			return ""
		}
		pos := offset + idx
		openTag := strings.LastIndexByte(lower[:pos], '<')
		closeOpen := strings.IndexByte(lower[pos:], '>')
		if openTag >= 0 && closeOpen >= 0 && strings.HasPrefix(lower[openTag:], "<div") {
			valStart := pos + closeOpen + 1
			valEndRel := strings.IndexByte(lower[valStart:], '<')
			if valEndRel > 0 && valEndRel <= 128 {
				label := strings.TrimSpace(normalizeHTMLTextForGeoCheck(raw[valStart : valStart+valEndRel]))
				switch label {
				case "russia", "россия", "russian federation", "российская федерация":
					return "RU"
				case "belarus", "беларусь", "республика беларусь":
					return "BY"
				case "china", "китай":
					return "CN"
				case "iran", "иран":
					return "IR"
				case "north korea", "кндр", "корейская народно-демократическая республика":
					return "KP"
				case "hong kong", "гонконг":
					return "HK"
				case "macau", "macao", "макао":
					return "MO"
				case "cuba", "куба":
					return "CU"
				case "syria", "сирия":
					return "SY"
				case "afghanistan", "афганистан":
					return "AF"
				case "myanmar", "burma", "мьянма", "бирма":
					return "MM"
				}
			}
		}
		offset = pos + len("o3ykub")
	}
}

func extractYouTubeGeoCountry(raw string) string {
	for _, key := range []string{`"INNERTUBE_CONTEXT_GL"`, `"GL"`} {
		offset := 0
		for {
			idx := strings.Index(raw[offset:], key)
			if idx < 0 {
				break
			}
			pos := offset + idx + len(key)
			rem := strings.TrimLeft(raw[pos:], " \t\r\n")
			if strings.HasPrefix(rem, ":") {
				rem = strings.TrimLeft(rem[1:], " \t\r\n")
				if len(rem) >= 4 && rem[0] == '"' && rem[3] == '"' {
					cc := normalizeGeoCountry(rem[1:3])
					if len(cc) == 2 && isASCIIUpperLetter(cc[0]) && isASCIIUpperLetter(cc[1]) {
						return cc
					}
				}
			}
			offset = pos
		}
	}
	return ""
}

func isGoogleBannedGeoCode(cc string) bool {
	norm := normalizeGeoCountry(cc)
	if norm == "" {
		return false
	}
	return config.IsCountryBanned(norm) || !config.IsServiceCountryAllowed("gemini", norm)
}

func isBannedGoogleRedirectURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.Trim(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."), "[]"))
	for _, cc := range []string{"hk", "cn", "ru", "by", "ir", "kp", "cu", "sy", "af", "mm"} {
		suffix := ".google." + cc
		comSuffix := ".google.com." + cc
		if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) ||
			host == strings.TrimPrefix(comSuffix, ".") || strings.HasSuffix(host, comSuffix) {
			return true
		}
	}
	q := u.Query()
	if strings.EqualFold(q.Get("pref"), "hkredirect") {
		return true
	}
	if hl := strings.ToLower(strings.TrimSpace(q.Get("hl"))); hl == "zh-cn" || hl == "zh-hk" || hl == "zh-mo" {
		return true
	}
	return false
}

// ProbeNodeGoogleGeoCountry verifies that Google Search and YouTube classify the proxy egress IP
// outside banned/unsupported regions (RU, BY, CN, IR, KP, HK, MO, CU, SY, AF, MM), catching VPS subnets that third-party
// GeoIP databases label DE/NL while Google itself treats them as RU.
func ProbeNodeGoogleGeoCountry(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration) error {
	return probeNodeGoogleGeoCountryWithTargets(ctx, node, dialFn, timeout, defaultGoogleHomeGeoProbeURL, defaultYouTubeHomeGeoProbeURL, nil)
}

func probeNodeGoogleGeoCountryWithTargets(
	ctx context.Context,
	node harvester.ProxyNode,
	dialFn E2EDialFunc,
	timeout time.Duration,
	googleHomeURL, youtubeHomeURL string,
	rootCAs *x509.CertPool,
) error {
	if dialFn == nil {
		return errors.New("google geo country probe: nil dialFn")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	gURL := strings.TrimSpace(googleHomeURL)
	yURL := strings.TrimSpace(youtubeHomeURL)
	if gURL == "" && yURL == "" {
		return errors.New("google geo country probe: empty targets")
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	readProbeBodyEarly := func(body io.Reader, stopFn func(chunkStr string) bool) (string, error) {
		var buf bytes.Buffer
		tmp := make([]byte, 16*1024)
		for buf.Len() < maxGoogleProbeBodyBytes {
			rem := maxGoogleProbeBodyBytes - buf.Len()
			if rem < len(tmp) {
				tmp = tmp[:rem]
			}
			n, rErr := body.Read(tmp)
			if n > 0 {
				buf.Write(tmp[:n])
				if stopFn != nil && stopFn(buf.String()) {
					return buf.String(), nil
				}
			}
			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					return buf.String(), nil
				}
				return buf.String(), rErr
			}
		}
		return buf.String(), nil
	}

	fetchOne := func(rawTarget string, earlyStopFn func(string) bool) (string, error) {
		u, parseErr := url.Parse(rawTarget)
		if parseErr != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Hostname()) == "" {
			return "", fmt.Errorf("google geo probe: invalid https target %q", rawTarget)
		}
		tr := newGoogleProbeTransport("google geo probe", node, dialFn, rootCAs)
		defer tr.CloseIdleConnections()
		client := &http.Client{
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				nextLoc := strings.ToLower(req.URL.String())
				if isBannedGoogleRedirectURL(nextLoc) {
					return fmt.Errorf("%w: redirected to banned region %s", ErrGoogleGeoBanned, req.URL.Hostname())
				}
				if strings.Contains(nextLoc, "/sorry/") || strings.Contains(nextLoc, "sorry.google.com") {
					return http.ErrUseLastResponse
				}
				if len(via) >= 3 {
					return http.ErrUseLastResponse
				}
				setGoogleProbeHeaders(req)
				req.Header.Set("Accept-Language", "en-US,en;q=0.9")
				return nil
			},
		}
		req, reqErr := http.NewRequestWithContext(probeCtx, http.MethodGet, u.String(), nil)
		if reqErr != nil {
			return "", reqErr
		}
		setGoogleProbeHeaders(req)
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")

		resp, doErr := client.Do(req)
		if doErr != nil {
			return "", fmt.Errorf("google geo probe %s failed: %w", u.Hostname(), doErr)
		}
		body, readErr := readProbeBodyEarly(resp.Body, earlyStopFn)
		_ = resp.Body.Close()
		if u.Hostname() == "www.google.com" || strings.Contains(strings.ToLower(body), "o3ykub") {
			if bannedCC := extractGoogleO3yKUbBannedCountry(body); bannedCC != "" {
				return "", fmt.Errorf("%w: www.google.com O3yKUb classified exit as %s", ErrGoogleGeoBanned, bannedCC)
			}
			if isGoogleSearchRussiaLocation(body) {
				return "", fmt.Errorf("%w: www.google.com classified exit as RU", ErrGoogleGeoBanned)
			}
			if resp.StatusCode == http.StatusUnavailableForLegalReasons {
				return "", fmt.Errorf("%w: %s returned HTTP %d", ErrGoogleGeoBanned, u.Hostname(), resp.StatusCode)
			}
		}
		if checkErr := checkGoogleBlockedResponse(u.Hostname(), resp.StatusCode, resp.Header.Get("Location"), strings.ToLower(body)); checkErr != nil {
			return "", checkErr
		}
		if readErr != nil && len(body) == 0 {
			return "", fmt.Errorf("google geo probe %s read failed: %w", u.Hostname(), readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", fmt.Errorf("google geo probe %s returned HTTP %d", u.Hostname(), resp.StatusCode)
		}
		return body, nil
	}

	var (
		wg          sync.WaitGroup
		errMu       sync.Mutex
		firstErr    error
		googleClean bool
		ytClean     bool
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil || errors.Is(err, ErrGoogleGeoBanned) {
			firstErr = err
			if errors.Is(err, ErrGoogleGeoBanned) {
				cancel()
			}
		}
		errMu.Unlock()
	}

	if gURL != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, err := fetchOne(gURL, func(s string) bool {
				return extractGoogleO3yKUbBannedCountry(s) != "" || isGoogleSearchRussiaLocation(s)
			})
			if err != nil {
				recordErr(err)
				return
			}
			if bannedCC := extractGoogleO3yKUbBannedCountry(body); bannedCC != "" {
				recordErr(fmt.Errorf("%w: www.google.com O3yKUb classified exit as %s", ErrGoogleGeoBanned, bannedCC))
				return
			}
			if isGoogleSearchRussiaLocation(body) {
				recordErr(fmt.Errorf("%w: www.google.com classified exit as RU", ErrGoogleGeoBanned))
				return
			}
			errMu.Lock()
			googleClean = true
			errMu.Unlock()
		}()
	}

	if yURL != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, err := fetchOne(yURL, func(s string) bool {
				return extractYouTubeGeoCountry(s) != ""
			})
			if err != nil {
				recordErr(err)
				return
			}
			if isGeminiCountryUnsupportedBody(strings.ToLower(body)) {
				recordErr(fmt.Errorf("%w: www.youtube.com returned geo-unsupported body", ErrGoogleGeoBanned))
				return
			}
			if cc := extractYouTubeGeoCountry(body); isGoogleBannedGeoCode(cc) {
				recordErr(fmt.Errorf("%w: www.youtube.com GL classified exit as %s", ErrGoogleGeoBanned, cc))
				return
			} else if cc != "" {
				errMu.Lock()
				ytClean = true
				errMu.Unlock()
			} else {
				recordErr(errors.New("google geo probe www.youtube.com returned unknown GL country"))
			}
		}()
	}

	wg.Wait()
	if errors.Is(firstErr, ErrGoogleGeoBanned) {
		return firstErr
	}
	if ytClean || googleClean {
		return nil
	}
	if firstErr == nil {
		return errors.New("google geo probe could not verify non-banned country")
	}
	return firstErr
}
