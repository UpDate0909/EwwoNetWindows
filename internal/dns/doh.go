package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultDoHEndpoints are the upstream DNS-over-HTTPS resolvers queried in priority order.
var DefaultDoHEndpoints = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
	"https://9.9.9.10/dns-query",
	"https://94.140.14.140/dns-query",
}

// BootstrapDoHIPs maps well-known public DoH hostnames to their official anycast IPs so
// DoH TLS connections never depend on OS GetAddrInfoW (preventing circular NRPT deadlocks).
var BootstrapDoHIPs = map[string][]string{
	"dns.google":                 {"8.8.8.8", "8.8.4.4"},
	"cloudflare-dns.com":         {"1.1.1.1", "1.0.0.1"},
	"one.one.one.one":            {"1.1.1.1", "1.0.0.1"},
	"mozilla.cloudflare-dns.com": {"104.16.248.249", "104.16.249.249"},
	"dns.quad9.net":              {"9.9.9.9", "149.112.112.112"},
	"dns9.quad9.net":             {"9.9.9.9", "149.112.112.112"},
	"dns10.quad9.net":            {"9.9.9.10", "149.112.112.10"},
	"unfiltered.adguard-dns.com": {"94.140.14.140", "94.140.14.141"},
}

const (
	defaultNegCacheTTL    = 60 * time.Second
	minPosCacheTTL        = 30 * time.Second
	maxPosCacheTTL        = 300 * time.Second
	defaultStaleCacheTTL  = 10 * time.Minute
	minIPDomainHintTTL    = defaultStaleCacheTTL
	defaultDoHTimeout     = 5 * time.Second
	perEndpointDoHTimeout = 2000 * time.Millisecond
	dohRaceStagger        = 150 * time.Millisecond
	dohRaceWaveSize       = 3
	defaultDeadIPTTL      = 5 * time.Minute
	bootstrapCacheTTL     = 5 * time.Minute
	maxDNSResponseBytes   = 64 * 1024
	maxDNSCacheEntries    = 4096
	maxIPDomainEntries    = 4096
	maxDeadIPEntries      = 2048
)

var (
	bootstrapIPFilterMu sync.RWMutex
	bootstrapIPBannedFn func(ctx context.Context, ips []string) map[string]bool
)

type inBootstrapIPFilterKey struct{}

// SetBootstrapIPBlacklistChecker registers a GeoIP/policy lookup callback that
// reports which resolved bootstrap IPs belong to blacklisted countries (RU, BY, CN, IR, KP).
func SetBootstrapIPBlacklistChecker(fn func(ctx context.Context, ips []string) map[string]bool) {
	bootstrapIPFilterMu.Lock()
	bootstrapIPBannedFn = fn
	bootstrapIPFilterMu.Unlock()
}

func filterStaticBootstrapIPs(ips []string) []string {
	if len(ips) == 0 {
		return nil
	}
	out := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		blockedPrefix := false
		for _, pfx := range bannedDNSIPPrefixes {
			if strings.HasPrefix(ip, pfx) {
				blockedPrefix = true
				break
			}
		}
		if !blockedPrefix {
			out = append(out, ip)
		}
	}
	return out
}

func filterAllowedBootstrapIPs(ctx context.Context, ips []string) []string {
	unique := filterStaticBootstrapIPs(ips)
	if len(unique) == 0 {
		return nil
	}
	// Prevent mutual recursion: bootstrap DoH -> GeoIP HTTP -> ResolveA -> bootstrap DoH.
	if ctx != nil && ctx.Value(inBootstrapIPFilterKey{}) != nil {
		return unique
	}
	bootstrapIPFilterMu.RLock()
	fn := bootstrapIPBannedFn
	bootstrapIPFilterMu.RUnlock()
	if fn == nil {
		return unique
	}
	subCtx := ctx
	if subCtx == nil {
		subCtx = context.Background()
	}
	subCtx = context.WithValue(subCtx, inBootstrapIPFilterKey{}, true)
	banned := fn(subCtx, unique)
	if len(banned) == 0 {
		return unique
	}
	out := make([]string, 0, len(unique))
	for _, ip := range unique {
		if banned[ip] {
			continue
		}
		out = append(out, ip)
	}
	return out
}

type cacheKey struct {
	name   string
	qtype  uint16
	qclass uint16
}

type cacheEntry struct {
	response  []byte
	negative  bool
	expiresAt time.Time
}

type ipDomainEntry struct {
	domain    string
	expiresAt time.Time
}

type bootstrapIPEntry struct {
	ips       []string
	expiresAt time.Time
}

// NewPhysicalBootstrapDialer wraps forwardDialer so hostname dials (e.g. dns.comss.one:443)
// bypass OS GetAddrInfoW / Windows NRPT by using BootstrapDoHIPs or live IP-literal DoH resolution.
func NewPhysicalBootstrapDialer(forwardDialer func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	rawDial := forwardDialer
	if rawDial == nil {
		d := &net.Dialer{Timeout: defaultDoHTimeout, KeepAlive: 30 * time.Second}
		rawDial = d.DialContext
	}

	rawHTTP := &http.Client{
		Transport: &http.Transport{
			DialContext:           rawDial,
			MaxIdleConns:          8,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   perEndpointDoHTimeout,
			ResponseHeaderTimeout: perEndpointDoHTimeout,
			ForceAttemptHTTP2:     true,
		},
		Timeout: perEndpointDoHTimeout,
	}

	var cacheMu sync.RWMutex
	hostCache := make(map[string]bootstrapIPEntry)

	dialIPList := func(ctx context.Context, network string, ips []string, port string) (net.Conn, error) {
		if len(ips) == 0 {
			return nil, errors.New("no bootstrap IPs available")
		}
		if len(ips) == 1 {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return rawDial(ctx, network, net.JoinHostPort(ips[0], port))
		}
		const maxRaceIPs = 6
		const staggerStep = 120 * time.Millisecond
		targets := ips
		if len(targets) > maxRaceIPs {
			targets = targets[:maxRaceIPs]
		}
		raceCtx, raceCancel := context.WithCancel(ctx)
		defer raceCancel()

		winCh := make(chan net.Conn)
		errCh := make(chan error, len(targets))
		for idx, ip := range targets {
			targetAddr := net.JoinHostPort(ip, port)
			delay := time.Duration(idx) * staggerStep
			go func(addr string, wait time.Duration) {
				if wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-timer.C:
					case <-raceCtx.Done():
						timer.Stop()
						errCh <- raceCtx.Err()
						return
					}
				}
				if raceCtx.Err() != nil {
					errCh <- raceCtx.Err()
					return
				}
				c, err := rawDial(raceCtx, network, addr)
				if err != nil {
					errCh <- err
					return
				}
				select {
				case winCh <- c:
				case <-raceCtx.Done():
					_ = c.Close()
				}
			}(targetAddr, delay)
		}

		var lastErr error
		failures := 0
		for failures < len(targets) {
			select {
			case c := <-winCh:
				raceCancel()
				return c, nil
			case err := <-errCh:
				failures++
				if err != nil {
					lastErr = err
				}
			case <-ctx.Done():
				raceCancel()
				return nil, ctx.Err()
			}
		}
		if lastErr == nil {
			lastErr = errors.New("no bootstrap IPs available")
		}
		return nil, lastErr
	}

	resolveViaLiteralDoH := func(ctx context.Context, host string) ([]string, error) {
		query := BuildDNSQuery(1, host, TypeA)
		var lastErr error
		for _, ep := range DefaultDoHEndpoints {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			aCtx, cancel := context.WithTimeout(ctx, perEndpointDoHTimeout)
			req, rErr := http.NewRequestWithContext(aCtx, http.MethodPost, ep, bytes.NewReader(query))
			if rErr != nil {
				cancel()
				lastErr = rErr
				continue
			}
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			resp, dErr := rawHTTP.Do(req)
			if dErr != nil {
				cancel()
				lastErr = dErr
				continue
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxDNSResponseBytes))
			_ = resp.Body.Close()
			cancel()
			if resp.StatusCode != http.StatusOK || readErr != nil || len(body) < 12 {
				lastErr = fmt.Errorf("bootstrap DoH %s failed (status=%d)", ep, resp.StatusCode)
				continue
			}
			if ExtractRCode(body) != RCodeNoError {
				lastErr = fmt.Errorf("bootstrap DoH %s returned RCODE %d", ep, ExtractRCode(body))
				continue
			}
			ips, _ := ExtractAnswerIPs(body)
			var out []string
			for _, ip := range ips {
				if isValidPublicProbeIPv4(ip) {
					out = append(out, ip.To4().String())
				}
			}
			filtered := filterAllowedBootstrapIPs(aCtx, out)
			if len(filtered) > 0 {
				return filtered, nil
			}
			if len(out) > 0 {
				lastErr = fmt.Errorf("bootstrap DoH %s resolved only blacklisted IPs for %s", ep, host)
				continue
			}
			lastErr = fmt.Errorf("bootstrap DoH %s returned no A records for %s", ep, host)
		}
		if lastErr == nil {
			lastErr = errors.New("bootstrap DoH resolution failed")
		}
		return nil, lastErr
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return rawDial(ctx, network, addr)
		}
		cleanHost := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
		if cleanHost == "" || net.ParseIP(cleanHost) != nil {
			return rawDial(ctx, network, addr)
		}
		if cleanHost == "localhost" {
			return rawDial(ctx, network, net.JoinHostPort("127.0.0.1", port))
		}

		if staticIPs, ok := BootstrapDoHIPs[cleanHost]; ok && len(staticIPs) > 0 {
			// Curated non-banned public anycast DoH IPs: never invoke remote GeoIP HTTP lookup here
			// (avoids DoH -> GeoIP -> ResolveA -> DoH mutual recursion on startup).
			if allowed := filterStaticBootstrapIPs(staticIPs); len(allowed) > 0 {
				if c, err := dialIPList(ctx, network, allowed, port); err == nil {
					return c, nil
				}
			}
		}

		now := time.Now()
		cacheMu.RLock()
		cached, ok := hostCache[cleanHost]
		cacheMu.RUnlock()
		if ok && now.Before(cached.expiresAt) && len(cached.ips) > 0 {
			if allowed := filterAllowedBootstrapIPs(ctx, cached.ips); len(allowed) > 0 {
				if c, err := dialIPList(ctx, network, allowed, port); err == nil {
					return c, nil
				}
			}
		}

		resolvedIPs, resErr := resolveViaLiteralDoH(ctx, cleanHost)
		if resErr == nil && len(resolvedIPs) > 0 {
			cacheMu.Lock()
			if len(hostCache) >= 256 {
				for k, e := range hostCache {
					if now.After(e.expiresAt) {
						delete(hostCache, k)
					}
				}
				if len(hostCache) >= 256 {
					for k := range hostCache {
						delete(hostCache, k)
						break
					}
				}
			}
			hostCache[cleanHost] = bootstrapIPEntry{
				ips:       resolvedIPs,
				expiresAt: time.Now().Add(bootstrapCacheTTL),
			}
			cacheMu.Unlock()
			return dialIPList(ctx, network, resolvedIPs, port)
		}
		return nil, fmt.Errorf("bootstrap resolve %s: %w", cleanHost, resErr)
	}
}

// DoHClient resolves DNS wire queries via DNS-over-HTTPS with positive/negative/dead-IP caching,
// while handling LAN/single-label hostnames via local router DNS, LLMNR, mDNS, and NetBIOS.
type DoHClient struct {
	mu           sync.RWMutex
	endpoints    []string
	httpClient   *http.Client
	cache        map[cacheKey]cacheEntry
	staleCache   map[cacheKey]cacheEntry
	ipDomains    map[string]ipDomainEntry
	deadIPs      map[string]time.Time
	lanCache     map[cacheKey]lanCacheEntry
	lanListen    PacketListenFunc
	lanUpstreams LocalUpstreamFunc
	lanTargets   lanResolveTargets
	filterAAAA   atomic.Bool
	onResolve    func(domain string, ips []net.IP)
}

// Close releases idle HTTP keep-alive connections held by this DoHClient.
func (c *DoHClient) Close() {
	if c == nil || c.httpClient == nil {
		return
	}
	c.httpClient.CloseIdleConnections()
}

// SetOnResolveHook registers an optional callback notified on positive DNS answers.
func (c *DoHClient) SetOnResolveHook(fn func(domain string, ips []net.IP)) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.onResolve = fn
	c.mu.Unlock()
}

// NewDoHClient creates a DoHClient using forwardDialer (if nil, uses standard net.Dialer)
// wrapped with physical IP-bootstrap resolution to prevent Windows NRPT deadlocks.
func NewDoHClient(forwardDialer func(ctx context.Context, network, addr string) (net.Conn, error)) *DoHClient {
	dialFn := NewPhysicalBootstrapDialer(forwardDialer)
	transport := &http.Transport{
		DialContext:           dialFn,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   defaultDoHTimeout,
		ResponseHeaderTimeout: defaultDoHTimeout,
		ForceAttemptHTTP2:     true,
	}

	return &DoHClient{
		endpoints: append([]string(nil), DefaultDoHEndpoints...),
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   defaultDoHTimeout,
		},
		cache:      make(map[cacheKey]cacheEntry),
		staleCache: make(map[cacheKey]cacheEntry),
		ipDomains:  make(map[string]ipDomainEntry),
		deadIPs:    make(map[string]time.Time),
		lanCache:   make(map[cacheKey]lanCacheEntry),
		lanTargets: defaultLANResolveTargets(),
	}
}

// SetEndpoints overrides the upstream DoH endpoint URLs.
func (c *DoHClient) SetEndpoints(urls []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.endpoints = append([]string(nil), urls...)
}

// Endpoints returns a copy of the configured upstream DoH endpoint URLs.
func (c *DoHClient) Endpoints() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.endpoints...)
}

// SetFilterAAAA enables or disables AAAA suppression (used when TUN is active to avoid IPv6 leaks).
func (c *DoHClient) SetFilterAAAA(enabled bool) {
	c.filterAAAA.Store(enabled)
}

// FilterAAAA returns true if AAAA queries are currently suppressed.
func (c *DoHClient) FilterAAAA() bool {
	return c.filterAAAA.Load()
}

// MarkDeadIP records an unreachable or sinkholed IP in the dead-IP cache.
func (c *DoHClient) MarkDeadIP(ip string, ttl time.Duration) {
	norm := strings.TrimSpace(ip)
	if norm == "" {
		return
	}
	if ttl <= 0 {
		ttl = defaultDeadIPTTL
	}
	now := time.Now()
	c.mu.Lock()
	if len(c.deadIPs) >= maxDeadIPEntries {
		for k, exp := range c.deadIPs {
			if now.After(exp) {
				delete(c.deadIPs, k)
			}
		}
		if len(c.deadIPs) >= maxDeadIPEntries {
			for k := range c.deadIPs {
				delete(c.deadIPs, k)
				if len(c.deadIPs) < maxDeadIPEntries {
					break
				}
			}
		}
	}
	c.deadIPs[norm] = now.Add(ttl)
	c.mu.Unlock()
}

// IsDeadIP returns true if ip is currently marked dead and unexpired.
func (c *DoHClient) IsDeadIP(ip string) bool {
	norm := strings.TrimSpace(ip)
	if norm == "" {
		return false
	}
	now := time.Now()
	c.mu.RLock()
	exp, ok := c.deadIPs[norm]
	c.mu.RUnlock()
	if !ok {
		return false
	}
	if now.After(exp) {
		c.mu.Lock()
		if exp2, exists := c.deadIPs[norm]; exists && now.After(exp2) {
			delete(c.deadIPs, norm)
		}
		c.mu.Unlock()
		return false
	}
	return true
}

func isSinkholeOrBogonIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4.IsUnspecified() || ip4.IsLoopback() || ip4.IsPrivate() ||
			ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() || ip4.IsMulticast() {
			return true
		}
		if ip4[0] >= 240 || cgnatNet.Contains(ip4) || tunBenchNet.Contains(ip4) {
			return true
		}
	}
	return false
}

func (c *DoHClient) isInvalidPublicAnswerIP(qName string, ip net.IP) bool {
	if ip == nil {
		return true
	}
	if !isLocalLANHostname(qName) && isSinkholeOrBogonIP(ip) {
		return true
	}
	return c.IsDeadIP(ip.String())
}

func (c *DoHClient) allAnswersInvalidOrDead(qName string, pkt []byte) bool {
	ips, _ := ExtractAnswerIPs(pkt)
	if len(ips) == 0 {
		return false
	}
	isLAN := isLocalLANHostname(qName)
	hasLive := false
	for _, ip := range ips {
		if !isLAN && isSinkholeOrBogonIP(ip) {
			return true
		}
		if !c.IsDeadIP(ip.String()) {
			hasLive = true
		}
	}
	return !hasLive
}

func (c *DoHClient) getCached(q DNSQuestion) ([]byte, bool) {
	key := cacheKey{name: q.Name, qtype: q.QType, qclass: q.QClass}
	now := time.Now()

	c.mu.RLock()
	entry, ok := c.cache[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if now.After(entry.expiresAt) {
		c.mu.Lock()
		if e2, exists := c.cache[key]; exists && now.After(e2.expiresAt) {
			delete(c.cache, key)
		}
		c.mu.Unlock()
		return nil, false
	}
	if !entry.negative && c.allAnswersInvalidOrDead(q.Name, entry.response) {
		c.mu.Lock()
		delete(c.cache, key)
		c.mu.Unlock()
		return nil, false
	}
	return RewriteQueryID(entry.response, q.ID), true
}

func evictCacheIfFull(m map[cacheKey]cacheEntry, capLimit int, now time.Time) {
	if len(m) < capLimit {
		return
	}
	for k, e := range m {
		if now.After(e.expiresAt) {
			delete(m, k)
		}
	}
	if len(m) < capLimit {
		return
	}
	// Evict earliest-expiring batch (up to 10%) so hot entries survive.
	toDrop := capLimit / 10
	if toDrop < 1 {
		toDrop = 1
	}
	for i := 0; i < toDrop && len(m) >= capLimit; i++ {
		var oldestKey cacheKey
		var oldestTime time.Time
		first := true
		for k, e := range m {
			if first || e.expiresAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = e.expiresAt
				first = false
			}
		}
		if !first {
			delete(m, oldestKey)
		}
	}
}

func evictIPDomainsIfFull(m map[string]ipDomainEntry, capLimit int, now time.Time) {
	if len(m) < capLimit {
		return
	}
	for k, e := range m {
		if now.After(e.expiresAt) {
			delete(m, k)
		}
	}
	if len(m) < capLimit {
		return
	}
	for k := range m {
		delete(m, k)
		if len(m) < capLimit {
			break
		}
	}
}

func (c *DoHClient) putCache(q DNSQuestion, resp []byte) {
	rcode := ExtractRCode(resp)
	ips, minIPTTL := ExtractAnswerIPs(resp)

	var entry cacheEntry
	entry.response = make([]byte, len(resp))
	copy(entry.response, resp)

	now := time.Now()
	isAddressQuery := q.QType == TypeA || q.QType == TypeAAAA
	if rcode == RCodeNoError && isAddressQuery && len(ips) > 0 && c.allAnswersInvalidOrDead(q.Name, resp) {
		return
	}
	if rcode == RCodeNXDomain || (rcode == RCodeNoError && isAddressQuery && len(ips) == 0) {
		entry.negative = true
		entry.expiresAt = now.Add(defaultNegCacheTTL)
	} else if rcode == RCodeNoError {
		rawTTL := minIPTTL
		hasTTL := len(ips) > 0
		if !hasTTL {
			rawTTL, hasTTL = ExtractAnswerMinTTL(resp)
		}
		var ttl time.Duration
		if hasTTL {
			ttl = time.Duration(rawTTL) * time.Second
		}
		if ttl < minPosCacheTTL {
			ttl = minPosCacheTTL
		}
		if ttl > maxPosCacheTTL {
			ttl = maxPosCacheTTL
		}
		entry.expiresAt = now.Add(ttl)
	} else {
		return
	}

	normDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q.Name)), ".")

	c.mu.Lock()
	evictCacheIfFull(c.cache, maxDNSCacheEntries, now)
	c.cache[cacheKey{name: q.Name, qtype: q.QType, qclass: q.QClass}] = entry
	if !entry.negative && len(ips) > 0 {
		if c.staleCache == nil {
			c.staleCache = make(map[cacheKey]cacheEntry)
		}
		evictCacheIfFull(c.staleCache, maxDNSCacheEntries, now)
		staleEntry := entry
		staleEntry.expiresAt = now.Add(defaultStaleCacheTTL)
		c.staleCache[cacheKey{name: q.Name, qtype: q.QType, qclass: q.QClass}] = staleEntry
	}
	var hookFn func(domain string, ips []net.IP)
	var hookIPs []net.IP
	if rcode == RCodeNoError && len(ips) > 0 && normDomain != "" {
		if c.ipDomains == nil {
			c.ipDomains = make(map[string]ipDomainEntry)
		}
		evictIPDomainsIfFull(c.ipDomains, maxIPDomainEntries, now)
		hintExpires := entry.expiresAt
		if minExp := now.Add(minIPDomainHintTTL); hintExpires.Before(minExp) {
			hintExpires = minExp
		}
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil {
				c.ipDomains[ip4.String()] = ipDomainEntry{
					domain:    normDomain,
					expiresAt: hintExpires,
				}
			}
		}
		if c.onResolve != nil {
			hookFn = c.onResolve
			hookIPs = append([]net.IP(nil), ips...)
		}
	}
	c.mu.Unlock()
	if hookFn != nil {
		hookFn(normDomain, hookIPs)
	}
}

// GetDomainForIP returns the cached domain name associated with an IPv4 address, or "" if unknown/expired.
func (c *DoHClient) GetDomainForIP(ip string) string {
	norm := strings.TrimSpace(ip)
	if norm == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(norm); err == nil {
		norm = host
	}
	parsed := net.ParseIP(norm)
	if parsed == nil {
		return ""
	}
	ip4 := parsed.To4()
	if ip4 == nil {
		return ""
	}
	key := ip4.String()

	now := time.Now()
	c.mu.RLock()
	entry, ok := c.ipDomains[key]
	c.mu.RUnlock()
	if !ok {
		return ""
	}
	if now.After(entry.expiresAt) {
		c.mu.Lock()
		if e2, exists := c.ipDomains[key]; exists && now.After(e2.expiresAt) {
			delete(c.ipDomains, key)
		}
		c.mu.Unlock()
		return ""
	}
	return entry.domain
}

// Exchange resolves a DNS wire query via local LAN resolution (single-label, .local, .lan, etc.),
// cache, or upstream DoH endpoints.
func (c *DoHClient) Exchange(ctx context.Context, wireQuery []byte) ([]byte, error) {
	q, err := ParseDNSQuestion(wireQuery)
	if err != nil {
		return nil, err
	}

	if isLocalLANHostname(q.Name) {
		return c.exchangeLAN(ctx, wireQuery, q)
	}

	if (q.QType == TypeAAAA || q.QType == TypeHTTPS || q.QType == TypeSVCB) &&
		(c.filterAAAA.Load() || IsAIRegionRestrictedHost(q.Name) || IsAIDomain(q.Name)) {
		return BuildEmptyDNSResponse(wireQuery)
	}

	if cached, ok := c.getCached(q); ok {
		return cached, nil
	}

	// Direct-game and Russian domains (e.g. 37games, mc.yandex.ru, metrika.yandex.ru)
	// use physical-NIC ISP DNS first for optimal domestic edge IPs while rejecting sinkholes
	// and falling back cleanly to unfiltered DoH. AI and overseas domains always use DoH.
	if (IsDirectGameDomain(q.Name) || IsRussianDomain(q.Name)) && q.QType == TypeA {
		if resp, ok := c.exchangePhysicalDirect(ctx, wireQuery, q); ok && !c.allAnswersInvalidOrDead(q.Name, resp) {
			c.putCache(q, resp)
			return RewriteQueryID(resp, q.ID), nil
		}
	}

	c.mu.RLock()
	endpoints := append([]string(nil), c.endpoints...)
	c.mu.RUnlock()

	if len(endpoints) == 0 {
		return nil, errors.New("no DoH endpoints configured")
	}

	var lastErr error
	if len(endpoints) == 1 {
		attemptCtx, attemptCancel := context.WithTimeout(ctx, perEndpointDoHTimeout)
		resp, exErr := c.queryValidEndpoint(attemptCtx, endpoints[0], wireQuery, q.Name)
		attemptCancel()
		if exErr == nil {
			c.putCache(q, resp)
			return RewriteQueryID(resp, q.ID), nil
		}
		lastErr = exErr
	} else {
		for start := 0; start < len(endpoints); start += dohRaceWaveSize {
			if ctx.Err() != nil {
				if lastErr == nil {
					lastErr = ctx.Err()
				}
				break
			}
			end := start + dohRaceWaveSize
			if end > len(endpoints) {
				end = len(endpoints)
			}
			resp, exErr := c.raceEndpoints(ctx, endpoints[start:end], wireQuery, q.Name)
			if exErr == nil {
				c.putCache(q, resp)
				return RewriteQueryID(resp, q.ID), nil
			}
			lastErr = exErr
		}
	}

	if staleResp, ok := c.getStaleCached(q); ok {
		return staleResp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("DoH resolution failed")
	}
	return nil, lastErr
}

func (c *DoHClient) getStaleCached(q DNSQuestion) ([]byte, bool) {
	key := cacheKey{name: q.Name, qtype: q.QType, qclass: q.QClass}
	now := time.Now()
	c.mu.RLock()
	entry, ok := c.staleCache[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if now.After(entry.expiresAt) || entry.negative || c.allAnswersInvalidOrDead(q.Name, entry.response) {
		if now.After(entry.expiresAt) || c.allAnswersInvalidOrDead(q.Name, entry.response) {
			c.mu.Lock()
			delete(c.staleCache, key)
			c.mu.Unlock()
		}
		return nil, false
	}
	return RewriteQueryID(entry.response, q.ID), true
}

func (c *DoHClient) queryValidEndpoint(ctx context.Context, endpoint string, wireQuery []byte, qName string) ([]byte, error) {
	resp, err := c.queryEndpoint(ctx, endpoint, wireQuery)
	if err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint16(resp[2:4])&0x8000 == 0 {
		return nil, fmt.Errorf("DoH %s returned non-response packet (QR=0)", endpoint)
	}
	rcode := ExtractRCode(resp)
	if rcode == RCodeServFail || rcode == RCodeFormatError || rcode == RCodeRefused {
		return nil, fmt.Errorf("DoH %s returned DNS RCODE %d", endpoint, rcode)
	}
	if qName == "" {
		if parsed, pErr := ParseDNSQuestion(wireQuery); pErr == nil {
			qName = parsed.Name
		}
	}
	if c.allAnswersInvalidOrDead(qName, resp) {
		return nil, fmt.Errorf("all resolved IPs from %s are invalid, sinkholed, or marked dead", endpoint)
	}
	return resp, nil
}

func (c *DoHClient) raceEndpoints(ctx context.Context, endpoints []string, wireQuery []byte, qName string) ([]byte, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("no DoH endpoints provided")
	}
	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	type raceResult struct {
		resp []byte
		err  error
	}
	resCh := make(chan raceResult, len(endpoints))

	for idx, endpoint := range endpoints {
		ep := endpoint
		wait := time.Duration(idx) * dohRaceStagger
		go func() {
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-timer.C:
				case <-raceCtx.Done():
					timer.Stop()
					resCh <- raceResult{err: raceCtx.Err()}
					return
				}
			}
			if raceCtx.Err() != nil {
				resCh <- raceResult{err: raceCtx.Err()}
				return
			}
			aCtx, aCancel := context.WithTimeout(raceCtx, perEndpointDoHTimeout)
			resp, err := c.queryValidEndpoint(aCtx, ep, wireQuery, qName)
			aCancel()
			resCh <- raceResult{resp: resp, err: err}
		}()
	}

	var lastErr error
	for i := 0; i < len(endpoints); i++ {
		select {
		case res := <-resCh:
			if res.err == nil && len(res.resp) >= 12 {
				raceCancel()
				return res.resp, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			raceCancel()
			if lastErr != nil {
				return nil, fmt.Errorf("%w (last DoH error: %v)", ctx.Err(), lastErr)
			}
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("DoH wave failed")
	}
	return nil, lastErr
}

func (c *DoHClient) queryEndpoint(ctx context.Context, endpoint string, wireQuery []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wireQuery))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSResponseBytes))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 {
		return nil, fmt.Errorf("DoH %s returned short response (%d bytes)", endpoint, len(body))
	}
	return body, nil
}

// ResolveA resolves IPv4 A records for domain using DoH.
func (c *DoHClient) ResolveA(ctx context.Context, domain string) ([]net.IP, error) {
	query := BuildDNSQuery(1, domain, TypeA)
	resp, err := c.Exchange(ctx, query)
	if err != nil {
		return nil, err
	}
	ips, _ := ExtractAnswerIPs(resp)
	var out []net.IP
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil && !c.isInvalidPublicAnswerIP(domain, ip4) {
			out = append(out, ip4)
		}
	}
	return out, nil
}
