package checker

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var errCloudflareWARPTraceRejected = errors.New("cloudflare warp egress trace rejected")

// GeoIPMeta holds parsed exit IP, ISO country code, and ASN/organization metadata.
type GeoIPMeta struct {
	IP          string `json:"ip"`
	CountryCode string `json:"country_code"`
	ASN         string `json:"asn,omitempty"`
	Org         string `json:"org,omitempty"`
	ISP         string `json:"isp,omitempty"`
}

func formatGeoIPEgressASN(meta GeoIPMeta) string {
	asn := strings.TrimSpace(meta.ASN)
	org := strings.TrimSpace(meta.Org)
	isp := strings.TrimSpace(meta.ISP)
	switch {
	case asn != "" && org != "":
		lowerASN := strings.ToLower(asn)
		lowerOrg := strings.ToLower(org)
		if strings.Contains(lowerASN, lowerOrg) {
			return asn
		}
		if strings.Contains(lowerOrg, lowerASN) {
			return org
		}
		return asn + " " + org
	case asn != "":
		return asn
	case org != "":
		return org
	default:
		return isp
	}
}

func extractLeadingASToken(org string) string {
	fields := strings.Fields(strings.TrimSpace(org))
	if len(fields) == 0 {
		return ""
	}
	tok := fields[0]
	if len(tok) <= 2 || !strings.EqualFold(tok[:2], "AS") {
		return ""
	}
	for i := 2; i < len(tok); i++ {
		if tok[i] < '0' || tok[i] > '9' {
			return ""
		}
	}
	return "AS" + tok[2:]
}

// ParseGeoIPMeta parses standard GeoIP JSON payloads (api.country.is, ip-api.com, ipinfo.io)
// including optional ASN/org/isp fields as well as Cloudflare /cdn-cgi/trace responses.
func ParseGeoIPMeta(body []byte) (GeoIPMeta, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed != "" && !strings.HasPrefix(trimmed, "{") {
		ip, cc, err := parseGeoIPTrace(trimmed)
		if err == nil {
			return GeoIPMeta{IP: ip, CountryCode: cc}, nil
		}
		if errors.Is(err, errCloudflareWARPTraceRejected) {
			return GeoIPMeta{}, err
		}
	}

	var payload struct {
		Status      string `json:"status"`
		Message     string `json:"message"`
		Query       string `json:"query"`
		IP          string `json:"ip"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		CountryAlt  string `json:"country_code"`
		AS          string `json:"as"`
		ASN         string `json:"asn"`
		Org         string `json:"org"`
		ISP         string `json:"isp"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		if ip, cc, tErr := parseGeoIPTrace(trimmed); tErr == nil {
			return GeoIPMeta{IP: ip, CountryCode: cc}, nil
		} else if errors.Is(tErr, errCloudflareWARPTraceRejected) {
			return GeoIPMeta{}, tErr
		}
		return GeoIPMeta{}, fmt.Errorf("parse geoip payload: %w", err)
	}
	if strings.EqualFold(strings.TrimSpace(payload.Status), "fail") {
		return GeoIPMeta{}, fmt.Errorf("geoip provider error: %s", strings.TrimSpace(payload.Message))
	}

	rawIP := strings.TrimSpace(payload.IP)
	if rawIP == "" {
		rawIP = strings.TrimSpace(payload.Query)
	}
	parsed := net.ParseIP(rawIP)
	if parsed == nil {
		return GeoIPMeta{}, fmt.Errorf("invalid geoip IP %q", rawIP)
	}

	cc := normalizeGeoCountry(payload.CountryCode, payload.CountryAlt, payload.Country)
	asn := strings.TrimSpace(payload.AS)
	if asn == "" {
		asn = strings.TrimSpace(payload.ASN)
	}
	org := strings.TrimSpace(payload.Org)
	isp := strings.TrimSpace(payload.ISP)
	if asn == "" && org != "" {
		asn = extractLeadingASToken(org)
	}
	return GeoIPMeta{
		IP:          parsed.String(),
		CountryCode: cc,
		ASN:         asn,
		Org:         org,
		ISP:         isp,
	}, nil
}

// ParseGeoIPJSON parses standard GeoIP JSON payloads (api.country.is, ip-api.com, ipinfo.io)
// as well as Cloudflare /cdn-cgi/trace key=value text responses.
func ParseGeoIPJSON(body []byte) (string, string, error) {
	meta, err := ParseGeoIPMeta(body)
	if err != nil {
		return "", "", err
	}
	return meta.IP, meta.CountryCode, nil
}

func parseGeoIPTrace(text string) (string, string, error) {
	var rawIP, rawLoc string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val := strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "ip":
			rawIP = val
		case "loc":
			rawLoc = val
		case "warp":
			if strings.EqualFold(val, "on") || strings.EqualFold(val, "plus") {
				return "", "", errCloudflareWARPTraceRejected
			}
		}
	}
	parsed := net.ParseIP(rawIP)
	if parsed == nil {
		return "", "", errors.New("trace payload missing valid ip")
	}
	cc := normalizeGeoCountry(rawLoc)
	if cc == "" {
		return "", "", errors.New("trace payload missing valid loc")
	}
	return parsed.String(), cc, nil
}

func normalizeGeoCountry(candidates ...string) string {
	for _, cand := range candidates {
		norm := strings.ToUpper(strings.TrimSpace(cand))
		if norm == "UK" {
			norm = "GB"
		}
		if norm == "XX" || norm == "T1" {
			continue
		}
		if len(norm) == 2 && norm[0] >= 'A' && norm[0] <= 'Z' && norm[1] >= 'A' && norm[1] <= 'Z' {
			return norm
		}
	}
	return ""
}

// ResolveNodeEgressGeo resolves the real external IP and ISO country code of node via dialFn.
func ResolveNodeEgressGeo(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, geoURLs []string) (string, string, error) {
	meta, err := ResolveNodeEgressGeoMeta(ctx, node, dialFn, geoURLs)
	if err != nil {
		return "", "", err
	}
	return meta.IP, meta.CountryCode, nil
}

func geoAttemptTimeout(ctx context.Context, fallback time.Duration) time.Duration {
	if ctx == nil {
		return fallback
	}
	dl, ok := ctx.Deadline()
	if !ok {
		return fallback
	}
	rem := time.Until(dl)
	if rem <= 0 {
		return 100 * time.Millisecond
	}
	budget := (rem * 2) / 3
	if budget < 1800*time.Millisecond {
		if rem < 1800*time.Millisecond {
			return rem
		}
		return 1800 * time.Millisecond
	}
	if budget > 3800*time.Millisecond {
		return 3800 * time.Millisecond
	}
	return budget
}

// ResolveNodeEgressGeoMeta resolves the real external IP, ISO country code, and ASN/org metadata of node via dialFn.
func ResolveNodeEgressGeoMeta(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, geoURLs []string) (GeoIPMeta, error) {
	if dialFn == nil || len(geoURLs) == 0 {
		return GeoIPMeta{}, errors.New("no geoip endpoints available")
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
			return dialFn(dCtx, node, addr)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
	}

	if len(geoURLs) == 1 {
		perCtx, perCancel := context.WithTimeout(ctx, geoAttemptTimeout(ctx, 3200*time.Millisecond))
		defer perCancel()
		return querySingleGeoIPMeta(perCtx, client, geoURLs[0])
	}

	// Staggered hedged race on top-2 endpoints (0ms vs +300ms or immediate on fast error),
	// cutting slow endpoint timeouts while preserving enough headroom for overseas TLS proxies.
	const hedgeDelay = 300 * time.Millisecond
	type geoResult struct {
		meta     GeoIPMeta
		err      error
		fallback bool
	}

	queryIdx := func(qCtx context.Context, rawURL string) geoResult {
		perCtx, perCancel := context.WithTimeout(qCtx, geoAttemptTimeout(qCtx, 3200*time.Millisecond))
		defer perCancel()
		meta, err := querySingleGeoIPMeta(perCtx, client, rawURL)
		return geoResult{
			meta:     meta,
			err:      err,
			fallback: err == nil && meta.CountryCode == "" && meta.IP != "",
		}
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	topN := 2
	if len(geoURLs) < topN {
		topN = len(geoURLs)
	}
	resCh := make(chan geoResult, topN)
	var wg sync.WaitGroup
	firstFailed := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		r := queryIdx(raceCtx, geoURLs[0])
		if r.err != nil || r.meta.CountryCode == "" {
			close(firstFailed)
		}
		resCh <- r
	}()

	if topN > 1 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			timer := time.NewTimer(hedgeDelay)
			defer timer.Stop()
			select {
			case <-raceCtx.Done():
				resCh <- geoResult{err: raceCtx.Err()}
				return
			case <-firstFailed:
			case <-timer.C:
			}
			resCh <- queryIdx(raceCtx, geoURLs[1])
		}()
	}

	var (
		lastErr      error
		fallbackMeta GeoIPMeta
	)
	for i := 0; i < topN; i++ {
		r := <-resCh
		if r.meta.CountryCode != "" {
			raceCancel()
			wg.Wait()
			return r.meta, nil
		}
		if r.fallback && fallbackMeta.IP == "" {
			fallbackMeta = r.meta
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	wg.Wait()

	if len(geoURLs) > topN && ctx.Err() == nil {
		fbCtx, fbCancel := context.WithCancel(ctx)
		fbURLs := geoURLs[topN:]
		fbCh := make(chan geoResult, len(fbURLs))
		var fbWG sync.WaitGroup
		for idx, rawURL := range fbURLs {
			fbWG.Add(1)
			go func(delayIdx int, targetURL string) {
				defer fbWG.Done()
				if delayIdx > 0 {
					t := time.NewTimer(time.Duration(delayIdx) * 200 * time.Millisecond)
					defer t.Stop()
					select {
					case <-fbCtx.Done():
						fbCh <- geoResult{err: fbCtx.Err()}
						return
					case <-t.C:
					}
				}
				fbCh <- queryIdx(fbCtx, targetURL)
			}(idx, rawURL)
		}
		for i := 0; i < len(fbURLs); i++ {
			r := <-fbCh
			if r.meta.CountryCode != "" {
				fbCancel()
				fbWG.Wait()
				return r.meta, nil
			}
			if r.fallback && fallbackMeta.IP == "" {
				fallbackMeta = r.meta
			}
			if r.err != nil {
				lastErr = r.err
			}
		}
		fbCancel()
		fbWG.Wait()
	}
	if fallbackMeta.IP != "" {
		return fallbackMeta, nil
	}
	if lastErr == nil {
		lastErr = errors.New("geoip resolution failed")
	}
	return GeoIPMeta{}, lastErr
}

func querySingleGeoIPMeta(ctx context.Context, client *http.Client, rawURL string) (GeoIPMeta, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return GeoIPMeta{}, err
	}
	req.Header.Set("User-Agent", "EwwoNet/"+config.Version)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return GeoIPMeta{}, err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	_ = resp.Body.Close()
	if readErr != nil {
		return GeoIPMeta{}, readErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return GeoIPMeta{}, fmt.Errorf("geoip %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	meta, parseErr := ParseGeoIPMeta(body)
	if parseErr != nil {
		return GeoIPMeta{}, parseErr
	}
	return meta, nil
}

func probeNodeE2E(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, targets []E2EProbeTarget, timeout time.Duration) (int, error) {
	if len(targets) == 0 {
		return 0, errors.New("e2e probe failed with no targets")
	}

	perTargetTimeout := timeout
	if len(targets) > 1 {
		perTargetTimeout = (timeout * 3) / 5
		if perTargetTimeout < 2500*time.Millisecond {
			perTargetTimeout = 2500 * time.Millisecond
		}
		if perTargetTimeout > timeout {
			perTargetTimeout = timeout
		}
	}

	if len(targets) == 1 {
		tCtx, tCancel := context.WithTimeout(ctx, perTargetTimeout)
		defer tCancel()
		return probeSingleE2ETarget(tCtx, node, dialFn, targets[0])
	}

	// Staggered race on top-2 targets (350ms hedge or immediate fallback if target[0] fails).
	const hedgeDelay = 350 * time.Millisecond
	type e2eRes struct {
		ms  int
		err error
	}
	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	topN := 2
	if len(targets) < topN {
		topN = len(targets)
	}
	resCh := make(chan e2eRes, topN)
	var wg sync.WaitGroup
	firstFailed := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		tCtx, tCancel := context.WithTimeout(raceCtx, perTargetTimeout)
		ms, err := probeSingleE2ETarget(tCtx, node, dialFn, targets[0])
		tCancel()
		if err != nil {
			close(firstFailed)
		}
		resCh <- e2eRes{ms: ms, err: err}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		timer := time.NewTimer(hedgeDelay)
		defer timer.Stop()
		select {
		case <-raceCtx.Done():
			resCh <- e2eRes{err: raceCtx.Err()}
			return
		case <-firstFailed:
		case <-timer.C:
		}
		tCtx, tCancel := context.WithTimeout(raceCtx, perTargetTimeout)
		ms, err := probeSingleE2ETarget(tCtx, node, dialFn, targets[1])
		tCancel()
		resCh <- e2eRes{ms: ms, err: err}
	}()

	var lastErr error
	for i := 0; i < topN; i++ {
		r := <-resCh
		if r.err == nil {
			raceCancel()
			wg.Wait()
			return r.ms, nil
		}
		lastErr = r.err
	}
	wg.Wait()

	for _, target := range targets[topN:] {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return 0, fmt.Errorf("%w (last probe error: %v)", err, lastErr)
			}
			return 0, err
		}
		tCtx, tCancel := context.WithTimeout(ctx, perTargetTimeout)
		ms, err := probeSingleE2ETarget(tCtx, node, dialFn, target)
		tCancel()
		if err == nil {
			return ms, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("e2e probe failed with no targets")
	}
	return 0, lastErr
}

func probeSingleE2ETarget(ctx context.Context, node harvester.ProxyNode, dialFn E2EDialFunc, target E2EProbeTarget) (int, error) {
	addr := strings.TrimSpace(target.Addr)
	if addr == "" {
		return 0, errors.New("empty e2e probe address")
	}
	sni := strings.TrimSpace(target.ServerName)
	if sni == "" {
		if h, _, err := net.SplitHostPort(addr); err == nil {
			sni = h
		} else {
			sni = addr
		}
	}
	hostHdr := strings.TrimSpace(target.HostHeader)
	if hostHdr == "" {
		hostHdr = sni
	}
	path := strings.TrimSpace(target.Path)
	if path == "" {
		path = "/generate_204"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	start := time.Now()
	conn, err := dialFn(ctx, node, addr)
	if err != nil {
		return 0, err
	}
	if conn == nil {
		return 0, errors.New("nil connection returned by dialFn")
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: sni,
		NextProtos: []string{"http/1.1"},
		RootCAs:    target.RootCAs,
	})
	if dl, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(dl)
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return 0, err
	}

	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: EwwoNet/%s\r\nConnection: close\r\n\r\n",
		path, hostHdr, config.Version)
	if _, err := io.WriteString(tlsConn, req); err != nil {
		_ = tlsConn.Close()
		return 0, err
	}

	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = tlsConn.Close()
		return 0, err
	}
	_ = resp.Body.Close()
	_ = tlsConn.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return 0, fmt.Errorf("e2e probe %s returned HTTP %d", addr, resp.StatusCode)
	}

	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}
