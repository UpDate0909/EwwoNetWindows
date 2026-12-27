package checker

import (
	"bytes"
	"context"
	"encoding/json"
	"ewwonet/internal/config"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultEntryIPBatchURL = "http://ip-api.com/batch?fields=query,countryCode,status"
	entryIPGeoCacheTTL     = 30 * time.Minute
	entryIPBatchChunkSize  = 100
)

type entryIPGeoCacheEntry struct {
	countryCode string
	resolvedIP  string
	expiresAt   time.Time
}

type entryIPGeoCacheStore struct {
	mu      sync.RWMutex
	entries map[string]entryIPGeoCacheEntry
}

var entryIPGeoCache = &entryIPGeoCacheStore{
	entries: make(map[string]entryIPGeoCacheEntry),
}

func (c *entryIPGeoCacheStore) get(hostOrIP string) (entryIPGeoCacheEntry, bool) {
	k := normalizeBannedHost(hostOrIP)
	if k == "" {
		return entryIPGeoCacheEntry{}, false
	}
	now := time.Now()
	c.mu.RLock()
	entry, ok := c.entries[k]
	c.mu.RUnlock()
	if !ok {
		return entryIPGeoCacheEntry{}, false
	}
	if now.After(entry.expiresAt) {
		c.mu.Lock()
		if e2, exists := c.entries[k]; exists && now.After(e2.expiresAt) {
			delete(c.entries, k)
		}
		c.mu.Unlock()
		return entryIPGeoCacheEntry{}, false
	}
	return entry, true
}

func (c *entryIPGeoCacheStore) set(hostOrIP, countryCode, resolvedIP string, ttl time.Duration) {
	k := normalizeBannedHost(hostOrIP)
	cc := normalizeGeoCountry(countryCode)
	if k == "" || cc == "" {
		return
	}
	if ttl <= 0 {
		ttl = entryIPGeoCacheTTL
	}
	c.mu.Lock()
	c.entries[k] = entryIPGeoCacheEntry{
		countryCode: cc,
		resolvedIP:  strings.TrimSpace(resolvedIP),
		expiresAt:   time.Now().Add(ttl),
	}
	c.mu.Unlock()
}

func (c *entryIPGeoCacheStore) clear() {
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
	ipApiBatchBlockedUntil.Store(0)
}

var (
	entryIPLookupMu          sync.RWMutex
	entryIPBatchURL          = defaultEntryIPBatchURL
	entryIPBatchClient       *http.Client
	entryIPResolveHostAddrs  func(ctx context.Context, host string) ([]net.IP, error)
	defaultEntryDirectDial   DialFunc
	defaultEntryResolveAddrs func(ctx context.Context, host string) ([]net.IP, error)
	ipApiBatchBlockedUntil   atomic.Int64
)

// SetDefaultEntryIPLookupNetwork registers the fallback physical direct dialer and DoH host
// resolver used by LookupEntryIPCountriesBatch when callers pass nil, preventing TUN routing
// loops and OS DNS leaks during warmup and pre-start entry-relay checks.
func SetDefaultEntryIPLookupNetwork(directDial DialFunc, resolveAddrs func(ctx context.Context, host string) ([]net.IP, error)) {
	entryIPLookupMu.Lock()
	defaultEntryDirectDial = directDial
	defaultEntryResolveAddrs = resolveAddrs
	entryIPLookupMu.Unlock()
	ipApiBatchBlockedUntil.Store(0)
}

// SetDefaultDirectDialer registers the fallback physical direct dialer used by checker
// direct-network helpers (such as entry-IP lookups inside VerifyNodesE2E* / VerifyNodesLayered*).
func SetDefaultDirectDialer(directDial DialFunc) {
	entryIPLookupMu.Lock()
	defaultEntryDirectDial = directDial
	entryIPLookupMu.Unlock()
}

func getDefaultDirectDialer() DialFunc {
	entryIPLookupMu.RLock()
	d := defaultEntryDirectDial
	entryIPLookupMu.RUnlock()
	return d
}

func isPublicGeoIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	return true
}

func shouldRunEntryIPBatchLookup(geoURLs []string) bool {
	entryIPLookupMu.RLock()
	hasOverride := entryIPBatchURL != defaultEntryIPBatchURL || entryIPBatchClient != nil || entryIPResolveHostAddrs != nil
	entryIPLookupMu.RUnlock()
	if hasOverride {
		return true
	}
	for _, raw := range geoURLs {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if host == "" || host == "localhost" {
			continue
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			continue
		}
		return true
	}
	return false
}

// LookupEntryIPCountriesBatch resolves public entry hostnames/IPs to ISO country codes in batches
// of up to 100 unique public IPs using ip-api.com batch endpoint (or test-injected client/URL),
// populating entryIPGeoCache (30m TTL) for synchronous IsBannedNode enforcement.
// Private, loopback, and unresolved hosts are skipped cleanly.
func LookupEntryIPCountriesBatch(ctx context.Context, hosts []string, directDial func(context.Context, string, string) (net.Conn, error)) map[string]string {
	out := make(map[string]string)
	if len(hosts) == 0 {
		return out
	}
	if ctx == nil {
		ctx = context.Background()
	}

	entryIPLookupMu.RLock()
	batchURL := entryIPBatchURL
	customClient := entryIPBatchClient
	customResolver := entryIPResolveHostAddrs
	defaultDial := defaultEntryDirectDial
	defaultResolver := defaultEntryResolveAddrs
	entryIPLookupMu.RUnlock()

	seenHosts := make(map[string]struct{}, len(hosts))
	uniqueHosts := make([]string, 0, len(hosts))
	for _, h := range hosts {
		norm := normalizeBannedHost(h)
		if norm == "" || norm == "localhost" {
			continue
		}
		if _, exists := seenHosts[norm]; exists {
			continue
		}
		seenHosts[norm] = struct{}{}
		uniqueHosts = append(uniqueHosts, norm)
	}
	if len(uniqueHosts) == 0 {
		return out
	}

	pendingDomains := make([]string, 0, len(uniqueHosts))
	hostToIPs := make(map[string][]string, len(uniqueHosts))
	for _, norm := range uniqueHosts {
		if cached, ok := entryIPGeoCache.get(norm); ok && cached.countryCode != "" {
			out[norm] = cached.countryCode
			continue
		}
		if ip := net.ParseIP(norm); ip != nil {
			if !isPublicGeoIP(ip) {
				continue
			}
			ipStr := ip.String()
			if cached, ok := entryIPGeoCache.get(ipStr); ok && cached.countryCode != "" {
				out[norm] = cached.countryCode
				continue
			}
			hostToIPs[norm] = []string{ipStr}
			continue
		}
		pendingDomains = append(pendingDomains, norm)
	}

	if len(pendingDomains) > 0 && ctx.Err() == nil {
		const dnsWorkers = 16
		sem := make(chan struct{}, dnsWorkers)
		var (
			wg sync.WaitGroup
			mu sync.Mutex
		)
		for _, domain := range pendingDomains {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(h string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()

				resCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				var rawIPs []net.IP
				if customResolver != nil {
					rawIPs, _ = customResolver(resCtx, h)
				} else {
					if defaultResolver != nil {
						rawIPs, _ = defaultResolver(resCtx, h)
					}
					if len(rawIPs) == 0 && resCtx.Err() == nil && runtime.GOOS != "android" {
						addrs, err := net.DefaultResolver.LookupIPAddr(resCtx, h)
						if err == nil {
							rawIPs = make([]net.IP, 0, len(addrs))
							for _, a := range addrs {
								rawIPs = append(rawIPs, a.IP)
							}
						}
					}
				}
				cancel()

				if len(rawIPs) == 0 {
					return
				}
				v4List := make([]string, 0, len(rawIPs))
				v6List := make([]string, 0, len(rawIPs))
				seenIP := make(map[string]struct{}, len(rawIPs))
				for _, ip := range rawIPs {
					if !isPublicGeoIP(ip) {
						continue
					}
					ipStr := ip.String()
					if _, dup := seenIP[ipStr]; dup {
						continue
					}
					seenIP[ipStr] = struct{}{}
					if ip.To4() != nil {
						v4List = append(v4List, ipStr)
					} else {
						v6List = append(v6List, ipStr)
					}
				}
				combined := append(v4List, v6List...)
				if len(combined) > 4 {
					combined = combined[:4]
				}
				if len(combined) == 0 {
					return
				}
				mu.Lock()
				hostToIPs[h] = combined
				mu.Unlock()
			}(domain)
		}
		wg.Wait()
	}

	seenBatchIP := make(map[string]struct{}, len(hostToIPs))
	uniquePublicIPs := make([]string, 0, len(hostToIPs))
	for _, ips := range hostToIPs {
		for _, ipStr := range ips {
			if cached, ok := entryIPGeoCache.get(ipStr); ok && cached.countryCode != "" {
				continue
			}
			if _, dup := seenBatchIP[ipStr]; dup {
				continue
			}
			seenBatchIP[ipStr] = struct{}{}
			uniquePublicIPs = append(uniquePublicIPs, ipStr)
		}
	}

	ipCountries := make(map[string]string, len(uniquePublicIPs))
	useDefaultIPApi := customClient == nil && strings.EqualFold(batchURL, defaultEntryIPBatchURL)
	skipIPApiBatch := useDefaultIPApi && time.Now().UnixNano() < ipApiBatchBlockedUntil.Load()
	if len(uniquePublicIPs) > 0 && ctx.Err() == nil && strings.TrimSpace(batchURL) != "" && !skipIPApiBatch {
		reqTimeout := 4 * time.Second
		if useDefaultIPApi {
			reqTimeout = 950 * time.Millisecond
		}
		client := customClient
		var tr *http.Transport
		if client == nil {
			dialCtxFn := directDial
			if dialCtxFn == nil {
				dialCtxFn = defaultDial
			}
			if dialCtxFn == nil {
				dialCtxFn = (&net.Dialer{Timeout: reqTimeout}).DialContext
			}
			batchResolver := customResolver
			if batchResolver == nil {
				batchResolver = defaultResolver
			}
			effectiveDial := dialCtxFn
			if batchResolver != nil {
				baseDial := dialCtxFn
				effectiveDial = func(dCtx context.Context, network, addr string) (net.Conn, error) {
					host, port, splitErr := net.SplitHostPort(addr)
					if splitErr == nil && net.ParseIP(strings.Trim(host, "[]")) == nil {
						resCtx, resCancel := context.WithTimeout(dCtx, 1500*time.Millisecond)
						ips, _ := batchResolver(resCtx, host)
						resCancel()
						for _, ip := range ips {
							if ip == nil {
								continue
							}
							if c, err := baseDial(dCtx, network, net.JoinHostPort(ip.String(), port)); err == nil {
								return c, nil
							}
						}
					}
					return baseDial(dCtx, network, addr)
				}
			}
			tr = &http.Transport{
				DisableKeepAlives: true,
				DialContext:       effectiveDial,
			}
			client = &http.Client{
				Transport: tr,
				Timeout:   reqTimeout,
			}
		}

		for start := 0; start < len(uniquePublicIPs); start += entryIPBatchChunkSize {
			if ctx.Err() != nil {
				break
			}
			end := start + entryIPBatchChunkSize
			if end > len(uniquePublicIPs) {
				end = len(uniquePublicIPs)
			}
			chunk := uniquePublicIPs[start:end]
			payload, err := json.Marshal(chunk)
			if err != nil {
				continue
			}
			reqCtx, cancel := context.WithTimeout(ctx, reqTimeout)
			req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodPost, batchURL, bytes.NewReader(payload))
			if reqErr != nil {
				cancel()
				continue
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "EwwoNet/"+config.Version)

			resp, doErr := client.Do(req)
			if doErr != nil {
				cancel()
				if useDefaultIPApi && ctx.Err() == nil {
					ipApiBatchBlockedUntil.Store(time.Now().Add(5 * time.Minute).UnixNano())
					break
				}
				continue
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			cancel()
			if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
				if useDefaultIPApi && ctx.Err() == nil && (readErr != nil || resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests) {
					ipApiBatchBlockedUntil.Store(time.Now().Add(5 * time.Minute).UnixNano())
					break
				}
				continue
			}

			var items []struct {
				Status      string `json:"status"`
				Query       string `json:"query"`
				CountryCode string `json:"countryCode"`
				CountryAlt  string `json:"country_code"`
			}
			if unmarshalErr := json.Unmarshal(body, &items); unmarshalErr != nil {
				continue
			}
			for _, item := range items {
				status := strings.TrimSpace(item.Status)
				if strings.EqualFold(status, "fail") || (status != "" && !strings.EqualFold(status, "success")) {
					continue
				}
				qIP := net.ParseIP(strings.TrimSpace(item.Query))
				if qIP == nil {
					continue
				}
				cc := normalizeGeoCountry(item.CountryCode, item.CountryAlt)
				if cc == "" {
					continue
				}
				ipStr := qIP.String()
				ipCountries[ipStr] = cc
				entryIPGeoCache.set(ipStr, cc, ipStr, entryIPGeoCacheTTL)
			}
		}

		if tr != nil {
			tr.CloseIdleConnections()
		}
	}

	if customClient == nil && strings.EqualFold(batchURL, defaultEntryIPBatchURL) && ctx.Err() == nil {
		var unresolvedIPs []string
		for _, ipStr := range uniquePublicIPs {
			if _, ok := ipCountries[ipStr]; ok {
				continue
			}
			if cached, ok := entryIPGeoCache.get(ipStr); ok && cached.countryCode != "" {
				ipCountries[ipStr] = cached.countryCode
				continue
			}
			unresolvedIPs = append(unresolvedIPs, ipStr)
			if len(unresolvedIPs) >= 36 {
				break
			}
		}
		if len(unresolvedIPs) > 0 {
			fallbackMap := lookupEntryIPCountriesCountryIS(ctx, unresolvedIPs, directDial)
			for ipStr, cc := range fallbackMap {
				ipCountries[ipStr] = cc
				entryIPGeoCache.set(ipStr, cc, ipStr, entryIPGeoCacheTTL)
			}
		}
	}

	for host, ips := range hostToIPs {
		var chosenCC, chosenIP string
		for _, ipStr := range ips {
			cc := ipCountries[ipStr]
			if cc == "" {
				if cached, ok := entryIPGeoCache.get(ipStr); ok {
					cc = cached.countryCode
				}
			}
			if cc == "" {
				continue
			}
			if config.IsCountryBanned(cc) {
				chosenCC = cc
				chosenIP = ipStr
				break
			}
			if chosenCC == "" {
				chosenCC = cc
				chosenIP = ipStr
			}
		}
		if chosenCC != "" {
			entryIPGeoCache.set(host, chosenCC, chosenIP, entryIPGeoCacheTTL)
			out[host] = chosenCC
		}
	}

	return out
}

var (
	entryIPFallbackBaseURL = "https://api.country.is"
	entryIPFallbackClient  *http.Client
)

func lookupEntryIPCountriesCountryIS(ctx context.Context, ips []string, directDial func(context.Context, string, string) (net.Conn, error)) map[string]string {
	out := make(map[string]string)
	if len(ips) == 0 || ctx.Err() != nil {
		return out
	}

	entryIPLookupMu.RLock()
	baseURL := strings.TrimRight(strings.TrimSpace(entryIPFallbackBaseURL), "/")
	client := entryIPFallbackClient
	customResolver := entryIPResolveHostAddrs
	defaultDial := defaultEntryDirectDial
	defaultResolver := defaultEntryResolveAddrs
	entryIPLookupMu.RUnlock()

	if baseURL == "" {
		return out
	}

	var tr *http.Transport
	if client == nil {
		dialCtxFn := directDial
		if dialCtxFn == nil {
			dialCtxFn = defaultDial
		}
		if dialCtxFn == nil {
			dialCtxFn = (&net.Dialer{Timeout: 3 * time.Second}).DialContext
		}
		batchResolver := customResolver
		if batchResolver == nil {
			batchResolver = defaultResolver
		}
		effectiveDial := dialCtxFn
		if batchResolver != nil {
			baseDial := dialCtxFn
			effectiveDial = func(dCtx context.Context, network, addr string) (net.Conn, error) {
				host, port, splitErr := net.SplitHostPort(addr)
				if splitErr == nil && net.ParseIP(strings.Trim(host, "[]")) == nil {
					resCtx, resCancel := context.WithTimeout(dCtx, 1500*time.Millisecond)
					resolved, _ := batchResolver(resCtx, host)
					resCancel()
					for _, ip := range resolved {
						if ip == nil {
							continue
						}
						if c, err := baseDial(dCtx, network, net.JoinHostPort(ip.String(), port)); err == nil {
							return c, nil
						}
					}
				}
				return baseDial(dCtx, network, addr)
			}
		}
		tr = &http.Transport{
			DisableKeepAlives: true,
			DialContext:       effectiveDial,
		}
		client = &http.Client{
			Transport: tr,
			Timeout:   3 * time.Second,
		}
		defer tr.CloseIdleConnections()
	}

	const workers = 8
	sem := make(chan struct{}, workers)
	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	for _, ipStr := range ips {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(targetIP string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			reqCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer cancel()
			req, rErr := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"/"+targetIP, nil)
			if rErr != nil {
				return
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "EwwoNet/"+config.Version)
			resp, doErr := client.Do(req)
			if doErr != nil {
				return
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK {
				var item struct {
					IP      string `json:"ip"`
					Country string `json:"country"`
				}
				if json.Unmarshal(body, &item) == nil {
					if cc := normalizeGeoCountry(item.Country); cc != "" {
						mu.Lock()
						out[targetIP] = cc
						mu.Unlock()
						return
					}
				}
			}
			// Secondary fallback for CDN/anycast IPs (e.g. Cloudflare 104.17.x) where api.country.is returns 404.
			if strings.EqualFold(baseURL, "https://api.country.is") && reqCtx.Err() == nil {
				req2, rErr2 := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://ipinfo.io/"+targetIP+"/country", nil)
				if rErr2 == nil {
					req2.Header.Set("User-Agent", "EwwoNet/"+config.Version)
					if resp2, dErr2 := client.Do(req2); dErr2 == nil {
						b2, r2 := io.ReadAll(io.LimitReader(resp2.Body, 128))
						_ = resp2.Body.Close()
						if r2 == nil && resp2.StatusCode == http.StatusOK {
							if cc := normalizeGeoCountry(strings.TrimSpace(string(b2))); cc != "" {
								mu.Lock()
								out[targetIP] = cc
								mu.Unlock()
							}
						}
					}
				}
			}
		}(ipStr)
	}
	wg.Wait()
	return out
}
