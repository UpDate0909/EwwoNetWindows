package checker

import (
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
)

const (
	antigravityProbeAddr       = "daily-cloudcode-pa.googleapis.com:443"
	antigravityProbeServerName = "daily-cloudcode-pa.googleapis.com"
)

var defaultAntigravityProbeTargets = []string{
	"https://cloudcode-pa.googleapis.com:443/",
	"https://daily-cloudcode-pa.googleapis.com:443/",
	"https://aicode.googleapis.com:443/",
}

// ProbeNodeAIEndpoint verifies that a proxy node can reach Google Antigravity / CloudCode
// over HTTP/2/TLS without geo-blocking or mid-stream drops across primary CloudCode and AICode
// endpoints. Allowed exits normally respond with HTTP 404 on GET / and HTTP 401 on loadCodeAssist
// and fetchConfig; HTTP 403/451, geo-block body markers, or stream EOF drops return an error.
func ProbeNodeAIEndpoint(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration) error {
	return probeNodeAIEndpointWithRootCAs(ctx, node, dialFn, timeout, nil)
}

func probeNodeAIEndpointWithRootCAs(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, rootCAs *x509.CertPool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		errMu.Unlock()
	}

	wg.Add(3)
	go func() {
		defer wg.Done()
		recordErr(probeNodeAIEndpointTargets(probeCtx, node, dialFn, timeout, defaultAntigravityProbeTargets, rootCAs))
	}()
	go func() {
		defer wg.Done()
		recordErr(probeLoadCodeAssist(probeCtx, node, dialFn, timeout, rootCAs))
	}()
	go func() {
		defer wg.Done()
		recordErr(probeAICodeFetchConfig(probeCtx, node, dialFn, timeout, rootCAs))
	}()
	if rootCAs == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recordErr(probeAIAccountsEndpoint(probeCtx, node, dialFn, timeout, rootCAs))
		}()
	}
	wg.Wait()
	return firstErr
}

func probeAIAccountsEndpoint(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, rootCAs *x509.CertPool) error {
	if dialFn == nil {
		return errors.New("ai accounts probe: nil dialFn")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext: func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
			conn, err := dialFn(dCtx, node, addr)
			if err != nil {
				return nil, err
			}
			if conn == nil {
				return nil, errors.New("ai accounts probe: nil connection returned by dialFn")
			}
			return conn, nil
		},
		TLSClientConfig: &tls.Config{
			NextProtos: []string{"h2", "http/1.1"},
			RootCAs:    rootCAs,
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, reqErr := http.NewRequestWithContext(probeCtx, http.MethodGet, "https://accounts.google.com/generate_204", nil)
	if reqErr != nil {
		return reqErr
	}
	req.Header.Set("User-Agent", googleChromeUserAgent)

	resp, doErr := client.Do(req)
	if doErr != nil {
		return fmt.Errorf("ai accounts probe failed: %w", doErr)
	}
	bodyPrefix, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("ai accounts probe read failed: %w", readErr)
	}
	if checkErr := checkGoogleBlockedResponse("accounts.google.com", resp.StatusCode, resp.Header.Get("Location"), strings.ToLower(string(bodyPrefix))); checkErr != nil {
		return checkErr
	}
	if checkErr := checkAIResponseBodyAndStatus("accounts.google.com", resp.StatusCode, bodyPrefix); checkErr != nil {
		return checkErr
	}
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ai accounts probe accounts.google.com returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func probeLoadCodeAssist(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, rootCAs *x509.CertPool) error {
	return probeAIEndpointRPC(
		ctx,
		node,
		dialFn,
		timeout,
		rootCAs,
		"ai loadCodeAssist probe",
		"daily-cloudcode-pa.googleapis.com",
		http.MethodPost,
		"https://daily-cloudcode-pa.googleapis.com:443/v1internal:loadCodeAssist",
		"application/json",
		"{}",
	)
}

func probeAICodeFetchConfig(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, rootCAs *x509.CertPool) error {
	return probeAIEndpointRPC(
		ctx,
		node,
		dialFn,
		timeout,
		rootCAs,
		"ai fetchConfig probe",
		"aicode.googleapis.com",
		http.MethodGet,
		"https://aicode.googleapis.com:443/v1alpha:fetchConfig",
		"",
		"",
	)
}

func probeAIEndpointRPC(
	ctx context.Context,
	node harvester.ProxyNode,
	dialFn E2EDialFunc,
	timeout time.Duration,
	rootCAs *x509.CertPool,
	probeLabel string,
	targetHost string,
	method string,
	rawURL string,
	contentType string,
	reqBody string,
) error {
	if dialFn == nil {
		return fmt.Errorf("%s: nil dialFn", probeLabel)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext: func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
			conn, err := dialFn(dCtx, node, addr)
			if err != nil {
				return nil, err
			}
			if conn == nil {
				return nil, fmt.Errorf("%s: nil connection returned by dialFn", probeLabel)
			}
			return conn, nil
		},
		TLSClientConfig: &tls.Config{
			NextProtos: []string{"h2", "http/1.1"},
			RootCAs:    rootCAs,
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	u, parseErr := url.Parse(rawURL)
	if parseErr != nil {
		return parseErr
	}
	if u.Port() == "443" {
		u.Host = u.Hostname()
	}
	var bodyReader io.Reader
	if reqBody != "" {
		bodyReader = strings.NewReader(reqBody)
	}
	req, reqErr := http.NewRequestWithContext(probeCtx, method, u.String(), bodyReader)
	if reqErr != nil {
		return reqErr
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("User-Agent", "EwwoNet/"+config.Version)

	resp, doErr := client.Do(req)
	if doErr != nil {
		return fmt.Errorf("%s failed: %w", probeLabel, doErr)
	}
	bodyPrefix, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if readErr == nil {
		_, readErr = io.Copy(io.Discard, io.LimitReader(resp.Body, 65536))
	}
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("%s read failed: %w", probeLabel, readErr)
	}
	if checkErr := checkAIResponseBodyAndStatus(targetHost, resp.StatusCode, bodyPrefix); checkErr != nil {
		return checkErr
	}
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode >= http.StatusInternalServerError {
		return fmt.Errorf("%s rejected with HTTP %d", probeLabel, resp.StatusCode)
	}
	return nil
}

func probeNodeAIEndpoint(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, rootCAs *x509.CertPool) error {
	return probeNodeAIEndpointTargets(ctx, node, dialFn, timeout, []string{"https://" + antigravityProbeAddr + "/"}, rootCAs)
}

func probeNodeAIEndpointTargets(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, targets []string, rootCAs *x509.CertPool) error {
	if dialFn == nil {
		return errors.New("ai endpoint probe: nil dialFn")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	if len(targets) == 0 {
		targets = defaultAntigravityProbeTargets
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		dialMu     sync.Mutex
		dialCounts = make(map[string]int, len(targets))
	)
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     false,
		MaxIdleConns:          4,
		MaxConnsPerHost:       1,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext: func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
			dialMu.Lock()
			prev := dialCounts[addr]
			if prev >= 1 {
				dialMu.Unlock()
				return nil, fmt.Errorf("ai endpoint probe %s connection dropped before 2nd request", addr)
			}
			dialCounts[addr] = prev + 1
			dialMu.Unlock()

			conn, err := dialFn(dCtx, node, addr)
			if err != nil {
				return nil, err
			}
			if conn == nil {
				return nil, errors.New("ai endpoint probe: nil connection returned by dialFn")
			}
			return conn, nil
		},
		TLSClientConfig: &tls.Config{
			NextProtos: []string{"h2", "http/1.1"},
			RootCAs:    rootCAs,
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	checked := 0
	for _, raw := range targets {
		rawTarget := strings.TrimSpace(raw)
		if rawTarget == "" {
			continue
		}
		if !strings.Contains(rawTarget, "://") {
			rawTarget = "https://" + rawTarget
		}
		u, parseErr := url.Parse(rawTarget)
		if parseErr != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Hostname()) == "" {
			return fmt.Errorf("ai endpoint probe: invalid https target %q", raw)
		}
		if u.Path == "" {
			u.Path = "/"
		}
		if u.Port() == "443" {
			u.Host = u.Hostname()
		}
		targetHost := u.Hostname()
		checked++

		// Perform 2 back-to-back GET / roundtrips per target over the reused connection
		// so fragile proxies that drop after the initial TLS/HTTP frame fail immediately.
		for attempt := 0; attempt < 2; attempt++ {
			if probeCtx.Err() != nil {
				return probeCtx.Err()
			}
			req, reqErr := http.NewRequestWithContext(probeCtx, http.MethodGet, u.String(), nil)
			if reqErr != nil {
				return reqErr
			}
			req.Header.Set("User-Agent", "EwwoNet/"+config.Version)

			resp, doErr := client.Do(req)
			if doErr != nil {
				return fmt.Errorf("ai endpoint probe %s request %d failed: %w", targetHost, attempt+1, doErr)
			}
			bodyPrefix, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
			if readErr == nil {
				_, readErr = io.Copy(io.Discard, io.LimitReader(resp.Body, 256*1024))
			}
			_ = resp.Body.Close()
			if readErr != nil {
				return fmt.Errorf("ai endpoint probe %s read %d failed: %w", targetHost, attempt+1, readErr)
			}
			if checkErr := checkAIResponseBodyAndStatus(targetHost, resp.StatusCode, bodyPrefix); checkErr != nil {
				return checkErr
			}
		}
	}
	if checked == 0 {
		return errors.New("ai endpoint probe: no valid targets")
	}
	return nil
}

func isBannedAIDetectedLocation(lowerBody string) bool {
	for _, code := range []string{"ru", "by", "cn", "ir", "kp", "hk", "mo", "cu", "sy", "af", "mm"} {
		if strings.Contains(lowerBody, "detected location: "+code) ||
			strings.Contains(lowerBody, "detected_location\": \""+code+"\"") ||
			strings.Contains(lowerBody, "detected_location\":\""+code+"\"") {
			return true
		}
	}
	return false
}

func checkAIResponseBodyAndStatus(targetHost string, statusCode int, bodyPrefix []byte) error {
	if statusCode == http.StatusForbidden || statusCode == http.StatusUnavailableForLegalReasons {
		return fmt.Errorf("ai endpoint probe %s blocked with HTTP %d", targetHost, statusCode)
	}
	lowerBody := strings.ToLower(string(bodyPrefix))
	if statusCode == http.StatusBadRequest && (strings.Contains(lowerBody, "region") ||
		strings.Contains(lowerBody, "location") ||
		strings.Contains(lowerBody, "failed_precondition") ||
		strings.Contains(lowerBody, "unsupported")) {
		return fmt.Errorf("ai endpoint probe %s region-blocked with HTTP 400", targetHost)
	}
	hasGeoPhrase := strings.Contains(lowerBody, "location") ||
		strings.Contains(lowerBody, "region") ||
		strings.Contains(lowerBody, "country")
	if isBannedAIDetectedLocation(lowerBody) ||
		strings.Contains(lowerBody, "not eligible for this service") ||
		strings.Contains(lowerBody, "location_not_eligible") ||
		strings.Contains(lowerBody, "user location is not supported") ||
		strings.Contains(lowerBody, "failed_precondition") ||
		strings.Contains(lowerBody, "country is not supported") ||
		(strings.Contains(lowerBody, "permission_denied") && hasGeoPhrase) {
		return fmt.Errorf("ai endpoint probe %s geo-blocked in response body", targetHost)
	}
	return nil
}

var defaultCloudflareCleanTargets = []string{
	"https://www.cloudflare.com/cdn-cgi/trace",
	"https://claude.ai/cdn-cgi/trace",
}

// ErrCloudflareBlocked indicates an explicit Cloudflare/AI challenge or IP block response.
var ErrCloudflareBlocked = errors.New("cloudflare/ai block or challenge")

// ProbeNodeCloudflareClean performs real HTTPS GET probes through node via dialFn against
// Cloudflare and Claude AI trace endpoints, rejecting HTTP 403/429/503, cf-mitigated challenges,
// or challenge/block body markers.
func ProbeNodeCloudflareClean(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration) error {
	return probeNodeCloudflareCleanWithTargets(ctx, node, dialFn, timeout, defaultCloudflareCleanTargets, nil)
}

func probeNodeCloudflareCleanWithTargets(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, targets []string, rootCAs *x509.CertPool) error {
	if dialFn == nil {
		return errors.New("cloudflare clean probe: nil dialFn")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 9 * time.Second
	}
	if len(targets) == 0 {
		targets = defaultCloudflareCleanTargets
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := newGoogleProbeTransport("cloudflare clean probe", node, dialFn, rootCAs)
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, rawURL := range targets {
		if probeCtx.Err() != nil {
			return probeCtx.Err()
		}
		u, parseErr := url.Parse(strings.TrimSpace(rawURL))
		if parseErr != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" {
			return fmt.Errorf("cloudflare clean probe: invalid https target %q", rawURL)
		}

		req, reqErr := http.NewRequestWithContext(probeCtx, http.MethodGet, u.String(), nil)
		if reqErr != nil {
			return reqErr
		}
		req.Header.Set("User-Agent", "EwwoNet/"+config.Version)

		resp, doErr := client.Do(req)
		if doErr != nil {
			return fmt.Errorf("cloudflare clean probe %s failed: %w", u.Host, doErr)
		}
		bodyPrefix, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()

		cfMitigated := strings.ToLower(strings.TrimSpace(resp.Header.Get("Cf-Mitigated")))
		if strings.Contains(cfMitigated, "challenge") {
			return fmt.Errorf("%w: %s returned cf-mitigated: %s", ErrCloudflareBlocked, u.Host, resp.Header.Get("Cf-Mitigated"))
		}
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			return fmt.Errorf("%w: %s challenged/blocked with HTTP %d", ErrCloudflareBlocked, u.Host, resp.StatusCode)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("cloudflare clean probe %s returned HTTP %d", u.Host, resp.StatusCode)
		}
		if readErr != nil {
			return fmt.Errorf("cloudflare clean probe %s read failed: %w", u.Host, readErr)
		}
		lowerBody := strings.ToLower(string(bodyPrefix))
		if strings.Contains(lowerBody, "just a moment") ||
			strings.Contains(lowerBody, "attention required") ||
			strings.Contains(lowerBody, "access denied") {
			return fmt.Errorf("%w: %s returned challenge/block body", ErrCloudflareBlocked, u.Host)
		}
	}
	return nil
}

var (
	// ErrClaudeGeoBlocked indicates Claude/Anthropic rejected the egress IP's country, ASN, or Cloudflare challenge.
	ErrClaudeGeoBlocked = errors.New("claude geo/waf blocked")
	// ErrOpenAIGeoBlocked indicates OpenAI/ChatGPT rejected the egress IP's country, ASN, or Cloudflare challenge.
	ErrOpenAIGeoBlocked = errors.New("openai geo/waf blocked")

	defaultClaudeCleanTargets = []string{
		"https://api.anthropic.com/v1/messages",
		"https://claude.ai/",
	}
	defaultOpenAICleanTargets = []string{
		"https://api.openai.com/v1/models",
		"https://chatgpt.com/",
	}
)

type aiServiceProbeSpec struct {
	sentinelErr            error
	label                  string
	apiHost                string
	allowedAPIStatuses     map[int]bool
	blockedRedirectSubstrs []string
	blockedBodySubstrs     []string
}

func clampAIServiceTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 5 * time.Second
	}
	if timeout > 12*time.Second {
		return 12 * time.Second
	}
	return timeout
}

// ProbeNodeClaudeClean verifies that node's egress IP is not region-blocked or Cloudflare-challenged
// by Anthropic (both api.anthropic.com and claude.ai).
func ProbeNodeClaudeClean(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration) error {
	return probeClaudeCleanWithTargets(ctx, node, dialFn, timeout, defaultClaudeCleanTargets, nil)
}

func probeClaudeCleanWithTargets(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, targets []string, rootCAs *x509.CertPool) error {
	return probeAIServiceCleanTargets(ctx, node, dialFn, timeout, targets, rootCAs, aiServiceProbeSpec{
		sentinelErr: ErrClaudeGeoBlocked,
		label:       "claude clean probe",
		apiHost:     "api.anthropic.com",
		allowedAPIStatuses: map[int]bool{
			http.StatusOK:               true,
			http.StatusBadRequest:       true,
			http.StatusUnauthorized:     true,
			http.StatusNotFound:         true,
			http.StatusMethodNotAllowed: true,
		},
		blockedRedirectSubstrs: []string{"app-unavailable-in-region", "unavailable", "restricted", "/sorry"},
		blockedBodySubstrs: []string{
			"app-unavailable-in-region",
			"request not allowed",
			"only available in certain regions",
			"unavailable in your region",
			"unsupported country",
			"just a moment",
			"cf-chl",
			"cf_chl",
			"enable javascript and cookies to continue",
			"access denied",
		},
	})
}

// ProbeNodeOpenAIClean verifies that node's egress IP is not region-blocked or Cloudflare-challenged
// by OpenAI (both api.openai.com and chatgpt.com).
func ProbeNodeOpenAIClean(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration) error {
	return probeOpenAICleanWithTargets(ctx, node, dialFn, timeout, defaultOpenAICleanTargets, nil)
}

func probeOpenAICleanWithTargets(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, timeout time.Duration, targets []string, rootCAs *x509.CertPool) error {
	return probeAIServiceCleanTargets(ctx, node, dialFn, timeout, targets, rootCAs, aiServiceProbeSpec{
		sentinelErr: ErrOpenAIGeoBlocked,
		label:       "openai clean probe",
		apiHost:     "api.openai.com",
		allowedAPIStatuses: map[int]bool{
			http.StatusOK:           true,
			http.StatusBadRequest:   true,
			http.StatusUnauthorized: true,
		},
		blockedRedirectSubstrs: []string{"unavailable", "unsupported", "blocked", "/sorry"},
		blockedBodySubstrs: []string{
			"unsupported_country_region_territory",
			"country, region, or territory not supported",
			"request is not allowed",
			"unable to load site",
			"just a moment",
			"cf-chl",
			"cf_chl",
			"enable javascript and cookies to continue",
			"access denied",
		},
	})
}

func probeAIServiceCleanTargets(
	ctx context.Context,
	node harvester.ProxyNode,
	dialFn E2EDialFunc,
	timeout time.Duration,
	targets []string,
	rootCAs *x509.CertPool,
	spec aiServiceProbeSpec,
) error {
	if dialFn == nil {
		return errors.New("ai service probe dialer is nil")
	}
	if len(targets) == 0 {
		return errors.New("ai service probe targets empty")
	}
	timeout = clampAIServiceTimeout(timeout)
	if ctx == nil {
		ctx = context.Background()
	}

	tr := newGoogleProbeTransport(spec.label, node, dialFn, rootCAs)
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, rawTarget := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		parsed, err := url.Parse(rawTarget)
		if err != nil || parsed.Host == "" {
			return fmt.Errorf("invalid probe url %q", rawTarget)
		}
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawTarget, nil)
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "application/json,text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")

		resp, err := client.Do(req)
		if err != nil {
			cancel()
			return fmt.Errorf("%s failed: %w", parsed.Host, err)
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		cancel()

		host := strings.ToLower(parsed.Hostname())
		cfMitigated := strings.TrimSpace(resp.Header.Get("Cf-Mitigated"))
		if cfMitigated != "" {
			return fmt.Errorf("%w: %s returned cf-mitigated: %s", spec.sentinelErr, host, cfMitigated)
		}
		if resp.StatusCode == http.StatusForbidden ||
			resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusUnavailableForLegalReasons ||
			resp.StatusCode == 530 ||
			resp.StatusCode >= 500 {
			return fmt.Errorf("%w: %s blocked with HTTP %d", spec.sentinelErr, host, resp.StatusCode)
		}
		if loc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Location"))); loc != "" {
			for _, sub := range spec.blockedRedirectSubstrs {
				if strings.Contains(loc, sub) {
					return fmt.Errorf("%w: %s redirected to %s", spec.sentinelErr, host, resp.Header.Get("Location"))
				}
			}
		}
		lowerBody := strings.ToLower(string(bodyBytes))
		for _, sub := range spec.blockedBodySubstrs {
			if strings.Contains(lowerBody, sub) {
				return fmt.Errorf("%w: %s returned restricted/challenge body (%s)", spec.sentinelErr, host, sub)
			}
		}

		isAPI := strings.HasPrefix(host, "api.") || (spec.apiHost != "" && host == spec.apiHost)
		if isAPI {
			if !spec.allowedAPIStatuses[resp.StatusCode] {
				return fmt.Errorf("%w: %s unexpected HTTP %d", spec.sentinelErr, host, resp.StatusCode)
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			return fmt.Errorf("%w: %s unexpected HTTP %d", spec.sentinelErr, host, resp.StatusCode)
		}
	}
	return nil
}
