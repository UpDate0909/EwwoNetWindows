package autodetect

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
	"strconv"
	"strings"
	"sync"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/perf"
	"ewwonet/internal/protocols/manager"
)

const (
	defaultProbeWorkers    = 4
	defaultProbeCooldown   = 10 * time.Minute
	defaultAttemptTimeout  = 4500 * time.Millisecond
	defaultProbeScheme     = "https"
	maxProbeBodyPrefixSize = 64 * 1024
	maxDiverseCandidates   = 6
	maxLastProbedEntries   = 2000
	probeUserAgent         = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

// DialFunc dials a network address with context.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// NamedDesyncDialer pairs a named DPI desync strategy with its DialFunc for multi-strategy probing.
type NamedDesyncDialer struct {
	Name string
	Dial DialFunc
}

// ProbeReport summarizes the real measured results of a domain auto-detect probe ladder.
type ProbeReport struct {
	Domain         string `json:"domain"`
	Policy         string `json:"policy"`
	ProbeReason    string `json:"probe_reason"`
	DesyncStrategy string `json:"desync_strategy,omitempty"`
	StickyNodeID   string `json:"sticky_node_id,omitempty"`
	ExitCountry    string `json:"exit_country,omitempty"`
	DirectMs       int64  `json:"direct_ms"`
	DesyncMs       int64  `json:"desync_ms"`
	SmartDNSMs     int64  `json:"smartdns_ms"`
	OverseasMs     int64  `json:"overseas_ms"`
	TestedNodes    int    `json:"tested_nodes"`
	Error          string `json:"error,omitempty"`
}

// Config configures a Detector instance.
type Config struct {
	PM                *manager.ProtocolManager
	KB                *kb.KnowledgeBase
	SmartDNS          *dns.DoHClient
	DirectDial        DialFunc
	DesyncDial        DialFunc
	ListDesyncDialers func() []NamedDesyncDialer
	ProbeScheme       string
	RootCAs           *x509.CertPool
	Cooldown          time.Duration
	AttemptTimeout    time.Duration
}

// Detector performs bounded, deduplicated background and on-demand domain accessibility probing.
type Detector struct {
	pm                *manager.ProtocolManager
	kbStore           *kb.KnowledgeBase
	directDial        DialFunc
	desyncDial        DialFunc
	listDesyncDialers func() []NamedDesyncDialer
	probeScheme       string
	rootCAs           *x509.CertPool
	cooldown          time.Duration
	attemptTimeout    time.Duration

	smartDNSMu sync.RWMutex
	smartDNS   *dns.DoHClient

	mu         sync.Mutex
	inFlight   map[string]struct{}
	lastProbed map[string]time.Time
	stopped    bool

	workerMu   sync.Mutex
	workerCond *sync.Cond
	activeCnt  int
	bgCtx      context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

// NewDetector constructs a Detector with Auto-Tuner bounded concurrency and clean shutdown support.
func NewDetector(cfg Config) *Detector {
	directDial := cfg.DirectDial
	if directDial == nil {
		d := &net.Dialer{Timeout: defaultAttemptTimeout, KeepAlive: 15 * time.Second}
		directDial = d.DialContext
	}
	scheme := strings.ToLower(strings.TrimSpace(cfg.ProbeScheme))
	if scheme != "http" && scheme != "https" {
		scheme = defaultProbeScheme
	}
	cooldown := cfg.Cooldown
	if cooldown <= 0 {
		cooldown = defaultProbeCooldown
	}
	attemptTimeout := cfg.AttemptTimeout
	if attemptTimeout <= 0 {
		attemptTimeout = defaultAttemptTimeout
	}

	bgCtx, cancel := context.WithCancel(context.Background())
	det := &Detector{
		pm:                cfg.PM,
		kbStore:           cfg.KB,
		smartDNS:          cfg.SmartDNS,
		directDial:        directDial,
		desyncDial:        cfg.DesyncDial,
		listDesyncDialers: cfg.ListDesyncDialers,
		probeScheme:       scheme,
		rootCAs:           cfg.RootCAs,
		cooldown:          cooldown,
		attemptTimeout:    attemptTimeout,
		inFlight:       make(map[string]struct{}),
		lastProbed:     make(map[string]time.Time),
		bgCtx:          bgCtx,
		cancel:         cancel,
	}
	det.workerCond = sync.NewCond(&det.workerMu)
	return det
}

// SetSmartDNS updates the SmartDNS DoH client used during probe step 2.
func (d *Detector) SetSmartDNS(client *dns.DoHClient) {
	if d == nil {
		return
	}
	d.smartDNSMu.Lock()
	d.smartDNS = client
	d.smartDNSMu.Unlock()
}

func (d *Detector) getSmartDNS() *dns.DoHClient {
	d.smartDNSMu.RLock()
	c := d.smartDNS
	d.smartDNSMu.RUnlock()
	return c
}

// Stop cancels all pending/active background probes and waits for all workers to exit.
func (d *Detector) Stop() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.stopped = true
	cancel := d.cancel
	d.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if d.workerCond != nil {
		d.workerCond.L.Lock()
		d.workerCond.Broadcast()
		d.workerCond.L.Unlock()
	}
	d.wg.Wait()
}

// ObserveDomainAsync schedules a deduplicated background probe for eligible foreign domains
// when SmartAutoDetect is enabled, respecting a per-domain cooldown and worker semaphore.
func (d *Detector) ObserveDomainAsync(host string, port int) {
	if d == nil {
		return
	}
	cfg := config.Get()
	if !cfg.SmartAutoDetect || !cfg.MasterEnabled {
		return
	}

	if port != 0 && port != 80 && port != 443 && port != 8080 && port != 8443 {
		return
	}

	cleanHost, _ := parseProbeHostPort(host, port, d.probeScheme)
	if !isEligibleAutoDetectDomain(cleanHost) {
		return
	}

	if rec, ok := d.lookupKB(cleanHost); ok && rec.IsLocked {
		return
	}

	now := time.Now()
	d.mu.Lock()
	if d.stopped || d.bgCtx.Err() != nil {
		d.mu.Unlock()
		return
	}
	if _, active := d.inFlight[cleanHost]; active {
		d.mu.Unlock()
		return
	}
	if last, ok := d.lastProbed[cleanHost]; ok && now.Sub(last) < d.cooldown {
		d.mu.Unlock()
		return
	}
	d.inFlight[cleanHost] = struct{}{}
	d.wg.Add(1)
	d.mu.Unlock()

	target := cleanHost
	switch port {
	case 80:
		target = "http://" + cleanHost + ":80"
	case 8080:
		target = "http://" + net.JoinHostPort(cleanHost, "8080")
	case 8443:
		target = "https://" + net.JoinHostPort(cleanHost, "8443")
	}

	go func() {
		defer d.wg.Done()
		probed := false
		defer func() {
			d.mu.Lock()
			delete(d.inFlight, cleanHost)
			if probed {
				nowTs := time.Now()
				d.lastProbed[cleanHost] = nowTs
				if len(d.lastProbed) > maxLastProbedEntries {
					for k, ts := range d.lastProbed {
						if nowTs.Sub(ts) >= d.cooldown {
							delete(d.lastProbed, k)
						}
					}
					for len(d.lastProbed) > maxLastProbedEntries {
						var oldestK string
						var oldestT time.Time
						first := true
						for k, ts := range d.lastProbed {
							if first || ts.Before(oldestT) {
								oldestK = k
								oldestT = ts
								first = false
							}
						}
						if oldestK == "" {
							break
						}
						delete(d.lastProbed, oldestK)
					}
				}
			}
			d.mu.Unlock()
		}()

		if !d.acquireWorkerSlot() {
			return
		}
		defer d.releaseWorkerSlot()

		if d.bgCtx.Err() != nil {
			return
		}
		probed = true
		d.ProbeDomainNow(d.bgCtx, target)
	}()
}

func (d *Detector) acquireWorkerSlot() bool {
	limit := perf.Global().AutoDetectWorkers()
	if limit < defaultProbeWorkers {
		limit = defaultProbeWorkers
	}
	d.workerMu.Lock()
	defer d.workerMu.Unlock()
	for d.activeCnt >= limit && d.bgCtx.Err() == nil {
		d.workerCond.Wait()
		limit = perf.Global().AutoDetectWorkers()
		if limit < defaultProbeWorkers {
			limit = defaultProbeWorkers
		}
	}
	if d.bgCtx.Err() != nil {
		return false
	}
	d.activeCnt++
	return true
}

func (d *Detector) releaseWorkerSlot() {
	d.workerMu.Lock()
	if d.activeCnt > 0 {
		d.activeCnt--
	}
	d.workerCond.Signal()
	d.workerMu.Unlock()
}

// ProbeDomainNow executes the synchronous adaptive probe ladder:
// 1. Direct (+ Desync fallback on network/TLS failure or DPI block page)
// 2. SmartDNS (if configured)
// 3. Overseas diverse clean-node scan with KB rejection & sticky node binding
func (d *Detector) ProbeDomainNow(ctx context.Context, rawDomain string) ProbeReport {
	if ctx == nil {
		ctx = context.Background()
	}

	domain, portStr, scheme := parseProbeTarget(rawDomain, 0, d.probeScheme)
	report := ProbeReport{
		Domain: domain,
	}
	if domain == "" {
		report.Policy = "failed"
		report.ProbeReason = "invalid_domain"
		report.Error = "domain is required"
		return report
	}

	targetURL := buildProbeURL(scheme, domain, portStr)
	targetAddr := net.JoinHostPort(domain, portStr)
	cfg := config.Get()

	var (
		lastBlockReason string
		lastErr         error
		directBare403   bool
	)
	strictOverseasAI := dns.IsAIDomain(domain) || dns.IsAIRegionRestrictedHost(domain)

	if !strictOverseasAI {
		// Step 1: Direct GET via directDial
		directCtx, directCancel := withAttemptTimeout(ctx, d.attemptTimeout)
		directRes, directErr := d.probeHTTP(directCtx, d.directDial, targetURL, domain, "")
		directCancel()

		if directErr == nil {
			report.DirectMs = directRes.elapsedMs
			cls := ClassifyHTTPResponse(directRes.statusCode, directRes.headers, directRes.finalURL, directRes.bodyPrefix)
			if cls.Verdict == VerdictAccessible {
				report.Policy = "direct"
				report.ProbeReason = cls.Reason
				params := buildDecisionParams(report)
				d.setKBDecision(domain, "direct", "direct+doh", "", cls.Reason, params)
				return report
			}
			lastBlockReason = cls.Reason
			directBare403 = cls.Reason == "http_403"

			if cls.Verdict == VerdictDPIBlockPage && d.desyncDial != nil && ctx.Err() == nil {
				if desyncReport, ok := d.tryDesyncStep(ctx, report, targetURL, domain); ok {
					return desyncReport
				}
			}
		} else {
			lastErr = directErr
			if d.desyncDial != nil && ctx.Err() == nil {
				if desyncReport, ok := d.tryDesyncStep(ctx, report, targetURL, domain); ok {
					return desyncReport
				}
			}
		}

		// Step 2: Optional SmartDNS resolution + direct connect with SNI = domain
		smartDNS := d.getSmartDNS()
		smartEndpoint := strings.TrimSpace(cfg.SmartDNSURL)
		if smartEndpoint == "" && cfg.AutoSmartDNS && smartDNS != nil {
			if eps := smartDNS.Endpoints(); len(eps) > 0 {
				smartEndpoint = strings.TrimSpace(eps[0])
			}
		}
		if smartEndpoint != "" && ctx.Err() == nil {
			if smartDNS == nil {
				smartDNS = dns.NewDoHClient(d.directDial)
				smartDNS.SetEndpoints([]string{smartEndpoint})
			} else if len(smartDNS.Endpoints()) == 0 {
				smartDNS.SetEndpoints([]string{smartEndpoint})
			}
			sdCtx, sdCancel := withAttemptTimeout(ctx, d.attemptTimeout)
			sdStart := time.Now()
			ips, resolveErr := smartDNS.ResolveA(sdCtx, domain)
			sdCancel()
			if resolveErr == nil && len(ips) > 0 {
				for _, ip := range ips {
					if ctx.Err() != nil {
						break
					}
					ipAttemptCtx, ipCancel := withAttemptTimeout(ctx, d.attemptTimeout)
					resolvedAddr := net.JoinHostPort(ip.String(), portStr)
					sdRes, sdErr := d.probeHTTP(ipAttemptCtx, d.directDial, targetURL, domain, resolvedAddr)
					ipCancel()
					if sdErr == nil {
						cls := ClassifyHTTPResponse(sdRes.statusCode, sdRes.headers, sdRes.finalURL, sdRes.bodyPrefix)
						if cls.Verdict == VerdictAccessible {
							report.SmartDNSMs = clampElapsedMs(time.Since(sdStart))
							report.Policy = "smartdns"
							report.ProbeReason = "smartdns_ok"
							params := buildDecisionParams(report)
							d.setKBDecision(domain, "smartdns", "smartdns", "", "smartdns_ok", params)
							return report
						}
						if lastBlockReason == "" {
							lastBlockReason = cls.Reason
						}
					} else {
						lastErr = sdErr
					}
				}
			} else if resolveErr != nil {
				lastErr = resolveErr
			}
		}
	}

	// Step 3: Overseas diverse clean-node probe
	if cfg.OverseasEnabled && d.pm != nil && ctx.Err() == nil {
		stickyID, excluded := d.getPreferredNode(domain)
		var candidates []harvester.ProxyNode
		if strictOverseasAI {
			candidates = d.pm.ListAICandidatesForDomain(domain, maxDiverseCandidates, excluded)
		} else {
			candidates = d.pm.ListCandidateNodesDiverse(maxDiverseCandidates, excluded)
		}
		candidates = prependStickyCandidate(d.pm, stickyID, excluded, candidates)

		rejectedAny := false
		var bare403Nodes []string
		overseasResponded := 0
		overseasBare403 := 0
		for _, node := range candidates {
			if ctx.Err() != nil {
				lastErr = ctx.Err()
				break
			}
			report.TestedNodes++
			nodeKey := manager.NodeKey(node)

			attemptCtx, cancel := withAttemptTimeout(ctx, d.attemptTimeout)
			nodeDial := func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
				if addr == "" {
					addr = targetAddr
				}
				return d.pm.DialNode(dCtx, node, addr)
			}
			overStart := time.Now()
			overRes, overErr := d.probeHTTP(attemptCtx, nodeDial, targetURL, domain, targetAddr)
			cancel()

			if overErr != nil {
				lastErr = overErr
				d.markNodeRejectedNoSave(domain, nodeKey)
				rejectedAny = true
				diag.Log("AUTODETECT", "probe %s via %s (%s) dial failed: %v", domain, nodeKey, node.CountryCode, overErr)
				continue
			}

			cls := ClassifyHTTPResponse(overRes.statusCode, overRes.headers, overRes.finalURL, overRes.bodyPrefix)
			if cls.Verdict == VerdictGeoBlocked || cls.Verdict == VerdictAntiBot || cls.Verdict == VerdictDPIBlockPage {
				lastBlockReason = cls.Reason
				overseasResponded++
				if cls.Reason == "http_403" && directBare403 && !strictOverseasAI {
					overseasBare403++
					bare403Nodes = append(bare403Nodes, nodeKey)
				} else {
					d.markNodeRejectedNoSave(domain, nodeKey)
					rejectedAny = true
				}
				diag.Log("AUTODETECT", "probe %s via %s (%s) rejected (%s)", domain, nodeKey, node.CountryCode, cls.Reason)
				continue
			}

			overMs := clampElapsedMs(time.Since(overStart))
			reason := lastBlockReason
			if reason == "" {
				reason = "overseas_ok"
			}
			report.Policy = "overseas"
			report.ProbeReason = reason
			report.StickyNodeID = nodeKey
			report.ExitCountry = node.CountryCode
			report.OverseasMs = overMs

			params := buildDecisionParams(report)
			params["sticky_node_id"] = nodeKey
			d.setKBDecision(domain, "overseas", node.Protocol, node.CountryCode, reason, params)
			return report
		}
		// Anti-false-403: if Direct AND every responding clean overseas node returned a bare HTTP 403
		// (without geo-block phrases, geo-redirects, anti-bot challenges, or DPI block stubs),
		// the origin server simply forbids unauthenticated GET / globally (e.g. CDN/API roots).
		if directBare403 && !strictOverseasAI && overseasResponded > 0 && overseasBare403 == overseasResponded {
			report.Policy = "direct"
			report.ProbeReason = "direct_http_403_upstream"
			params := buildDecisionParams(report)
			d.setKBDecision(domain, "direct", "direct+doh", "", "direct_http_403_upstream", params)
			return report
		}
		for _, nodeKey := range bare403Nodes {
			d.markNodeRejectedNoSave(domain, nodeKey)
			rejectedAny = true
		}
		if rejectedAny {
			d.saveKB()
		}
	}

	if lastBlockReason != "" {
		report.Policy = "blocked"
		report.ProbeReason = lastBlockReason
	} else {
		report.Policy = "failed"
		report.ProbeReason = "unreachable"
	}
	if lastErr != nil {
		report.Error = lastErr.Error()
	} else if lastBlockReason != "" {
		report.Error = "all probe tiers blocked: " + lastBlockReason
	} else {
		report.Error = "no accessible route found"
	}
	return report
}

func (d *Detector) tryDesyncStep(ctx context.Context, report ProbeReport, targetURL, domain string) (ProbeReport, bool) {
	probeOne := func(stratName string, dialFn DialFunc) (ProbeReport, bool) {
		if dialFn == nil || ctx.Err() != nil {
			return report, false
		}
		desyncCtx, cancel := withAttemptTimeout(ctx, d.attemptTimeout)
		defer cancel()

		desyncRes, err := d.probeHTTP(desyncCtx, dialFn, targetURL, domain, "")
		if err != nil {
			return report, false
		}
		cls := ClassifyHTTPResponse(desyncRes.statusCode, desyncRes.headers, desyncRes.finalURL, desyncRes.bodyPrefix)
		if cls.Verdict != VerdictAccessible {
			return report, false
		}

		out := report
		out.DesyncMs = desyncRes.elapsedMs
		out.Policy = "desync"
		out.ProbeReason = "dpi_desync"
		out.DesyncStrategy = stratName
		params := buildDecisionParams(out)
		if stratName != "" {
			params["desync_strategy"] = stratName
		}
		d.setKBDecision(domain, "desync", "desync", "", "dpi_desync", params)
		return out, true
	}

	if okReport, ok := probeOne("", d.desyncDial); ok {
		return okReport, true
	}
	if d.listDesyncDialers != nil {
		const maxAltStrategies = 3
		tried := 0
		for _, alt := range d.listDesyncDialers() {
			if tried >= maxAltStrategies || ctx.Err() != nil {
				break
			}
			if alt.Dial == nil {
				continue
			}
			tried++
			if okReport, ok := probeOne(alt.Name, alt.Dial); ok {
				diag.Log("AUTODETECT", "probe %s unblocked via alternative DPI strategy %s (%dms)", domain, alt.Name, okReport.DesyncMs)
				return okReport, true
			}
		}
	}
	return report, false
}

type httpProbeResult struct {
	statusCode int
	headers    http.Header
	finalURL   string
	bodyPrefix []byte
	elapsedMs  int64
}

func (d *Detector) probeHTTP(
	ctx context.Context,
	dialFn DialFunc,
	targetURL string,
	sniDomain string,
	overrideAddr string,
) (httpProbeResult, error) {
	if dialFn == nil {
		return httpProbeResult{}, errors.New("nil dialer")
	}

	dialAddr := func(dCtx context.Context, network, addr string) (net.Conn, error) {
		target := addr
		if overrideAddr != "" {
			target = overrideAddr
		}
		return dialFn(dCtx, network, target)
	}

	tr := &http.Transport{
		DialContext: dialAddr,
		DialTLSContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			rawConn, err := dialAddr(dCtx, network, addr)
			if err != nil {
				return nil, err
			}
			tlsCfg := &tls.Config{
				ServerName: sniDomain,
				RootCAs:    d.rootCAs,
				NextProtos: []string{"http/1.1"},
			}
			tlsConn := tls.Client(rawConn, tlsCfg)
			if err := tlsConn.HandshakeContext(dCtx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return tlsConn, nil
		},
		MaxIdleConns:          4,
		IdleConnTimeout:       10 * time.Second,
		ResponseHeaderTimeout: d.attemptTimeout,
	}
	defer tr.CloseIdleConnections()

	var redirectGeoURL string
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if hasGeoBlockPath(strings.ToLower(req.URL.String())) {
				redirectGeoURL = req.URL.String()
			}
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return httpProbeResult{}, err
	}
	req.Header.Set("User-Agent", probeUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if redirectGeoURL != "" {
			return httpProbeResult{
				statusCode: http.StatusFound,
				finalURL:   redirectGeoURL,
				elapsedMs:  clampElapsedMs(time.Since(start)),
			}, nil
		}
		return httpProbeResult{}, err
	}
	defer resp.Body.Close()

	bodyPrefix, _ := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyPrefixSize))
	finalURL := targetURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	return httpProbeResult{
		statusCode: resp.StatusCode,
		headers:    resp.Header.Clone(),
		finalURL:   finalURL,
		bodyPrefix: bodyPrefix,
		elapsedMs:  clampElapsedMs(time.Since(start)),
	}, nil
}

func (d *Detector) lookupKB(domain string) (kb.KBRecord, bool) {
	if d.kbStore != nil {
		return d.kbStore.Lookup(domain)
	}
	return kb.Lookup(domain)
}

func (d *Detector) setKBDecision(domain, policy, method, exitCountry, reason string, params map[string]string) {
	if d.kbStore != nil {
		d.kbStore.SetDomainDecision(domain, policy, method, exitCountry, reason, params)
		_ = d.kbStore.Save()
		return
	}
	kb.SetDomainDecision(domain, policy, method, exitCountry, reason, params)
	_ = kb.Save()
}

func (d *Detector) markNodeRejectedNoSave(domain, nodeID string) {
	if d.kbStore != nil {
		d.kbStore.MarkNodeRejectedForDomain(domain, nodeID)
		return
	}
	kb.MarkNodeRejectedForDomain(domain, nodeID)
}

func (d *Detector) saveKB() {
	if d.kbStore != nil {
		_ = d.kbStore.Save()
		return
	}
	_ = kb.Save()
}

func (d *Detector) markNodeRejected(domain, nodeID string) {
	d.markNodeRejectedNoSave(domain, nodeID)
	d.saveKB()
}

func (d *Detector) getPreferredNode(domain string) (string, map[string]bool) {
	if d.kbStore != nil {
		return d.kbStore.GetPreferredNodeForDomain(domain)
	}
	return kb.GetPreferredNodeForDomain(domain)
}

func prependStickyCandidate(pm *manager.ProtocolManager, stickyID string, excluded map[string]bool, candidates []harvester.ProxyNode) []harvester.ProxyNode {
	if stickyID == "" || excluded[stickyID] {
		return candidates
	}
	stickyNode, ok := pm.GetNodeByKey(stickyID)
	if !ok || stickyNode == nil {
		return candidates
	}
	out := make([]harvester.ProxyNode, 0, len(candidates)+1)
	out = append(out, *stickyNode)
	for _, c := range candidates {
		if manager.NodeKey(c) == stickyID {
			continue
		}
		out = append(out, c)
	}
	if len(out) > maxDiverseCandidates {
		out = out[:maxDiverseCandidates]
	}
	return out
}

func buildDecisionParams(r ProbeReport) map[string]string {
	params := make(map[string]string)
	if r.DirectMs > 0 {
		params["direct_ms"] = strconv.FormatInt(r.DirectMs, 10)
	}
	if r.DesyncMs > 0 {
		params["desync_ms"] = strconv.FormatInt(r.DesyncMs, 10)
	}
	if r.SmartDNSMs > 0 {
		params["smartdns_ms"] = strconv.FormatInt(r.SmartDNSMs, 10)
	}
	if r.OverseasMs > 0 {
		params["overseas_ms"] = strconv.FormatInt(r.OverseasMs, 10)
	}
	return params
}

func buildProbeURL(scheme, domain, portStr string) string {
	if (scheme == "https" && portStr == "443") || (scheme == "http" && portStr == "80") {
		return fmt.Sprintf("%s://%s/", scheme, domain)
	}
	return fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(domain, portStr))
}

func parseProbeTarget(raw string, fallbackPort int, defaultScheme string) (string, string, string) {
	scheme := strings.ToLower(strings.TrimSpace(defaultScheme))
	if scheme != "http" && scheme != "https" {
		scheme = defaultProbeScheme
	}
	lowerRaw := strings.ToLower(strings.TrimSpace(raw))
	explicitScheme := ""
	if strings.HasPrefix(lowerRaw, "http://") {
		explicitScheme = "http"
	} else if strings.HasPrefix(lowerRaw, "https://") {
		explicitScheme = "https"
	}
	host, portStr := parseProbeHostPort(raw, fallbackPort, scheme)
	if explicitScheme != "" {
		scheme = explicitScheme
	} else if portStr == "80" {
		scheme = "http"
	}
	return host, portStr, scheme
}

func parseProbeHostPort(raw string, fallbackPort int, scheme string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}

	host := s
	portStr := ""
	if h, p, err := net.SplitHostPort(s); err == nil {
		host = h
		portStr = p
	}
	host = strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), "[]")
	if host == "" {
		return "", ""
	}

	if portStr == "" {
		if fallbackPort > 0 && fallbackPort <= 65535 {
			portStr = strconv.Itoa(fallbackPort)
		} else if scheme == "http" {
			portStr = "80"
		} else {
			portStr = "443"
		}
	}
	return host, portStr
}

func isEligibleAutoDetectDomain(host string) bool {
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return false
	}
	if dns.IsLocalOrLAN(host) || dns.IsRussianDomain(host) || dns.IsConnectivityCheckDomain(host) || dns.IsDirectGameDomain(host) {
		return false
	}
	if dns.IsYouTubeDomain(host) || dns.IsGoogleVideoDomain(host) {
		return false
	}
	return true
}

func clampElapsedMs(d time.Duration) int64 {
	ms := d.Milliseconds()
	if ms < 1 {
		return 1
	}
	return ms
}

func withAttemptTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return context.WithCancel(ctx)
	}
	if dl, ok := ctx.Deadline(); ok {
		if time.Until(dl) <= d {
			return context.WithCancel(ctx)
		}
	}
	return context.WithTimeout(ctx, d)
}
