package checker

import (
	"context"
	"crypto/x509"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/harvester"
	"ewwonet/internal/perf"
	"fmt"
	"net"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ipv6CheckMu        sync.Mutex
	ipv6CheckCheckedAt atomic.Int64
	ipv6CheckAvailable atomic.Bool
)

func hasGlobalIPv6Route() bool {
	if runtime.GOOS == "android" {
		// Android VpnService blackholes ::/0 inside TUN to prevent IPv6 leaks;
		// udp6 route probes would report a false positive without a real physical IPv6 route.
		return false
	}
	now := time.Now().UnixNano()
	if prev := ipv6CheckCheckedAt.Load(); prev > 0 && now-prev < int64(60*time.Second) {
		return ipv6CheckAvailable.Load()
	}
	ipv6CheckMu.Lock()
	defer ipv6CheckMu.Unlock()
	if prev := ipv6CheckCheckedAt.Load(); prev > 0 && now-prev < int64(60*time.Second) {
		return ipv6CheckAvailable.Load()
	}
	// UDP dial checks kernel routing table instantaneously with zero packets transmitted.
	conn, err := net.Dial("udp6", "[2001:4860:4860::8888]:443")
	ok := err == nil
	if conn != nil {
		_ = conn.Close()
	}
	ipv6CheckAvailable.Store(ok)
	ipv6CheckCheckedAt.Store(now)
	return ok
}

func isUnroutableGlobalIPv6Host(host string) bool {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	ip := net.ParseIP(clean)
	if ip == nil || ip.To4() != nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	return !hasGlobalIPv6Route()
}

// DialFunc dials network/addr using a custom physical-interface-bound dialer.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// CheckNodePing measures real TCP connect latency to host:port in milliseconds.
// Returns 0 and an error if unreachable (never returns fake latency).
func CheckNodePing(ctx context.Context, host string, port int, timeout time.Duration) (int, error) {
	return CheckNodePingWithDialer(ctx, host, port, timeout, nil)
}

// CheckNodePingWithDialer measures real TCP connect latency using dial (or net.Dialer when nil).
func CheckNodePingWithDialer(ctx context.Context, host string, port int, timeout time.Duration, dial DialFunc) (int, error) {
	if strings.TrimSpace(host) == "" || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("invalid target %s:%d", host, port)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	start := time.Now()
	var (
		conn net.Conn
		err  error
	)
	if dial != nil {
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		conn, err = dial(dialCtx, "tcp", addr)
		cancel()
	} else {
		dialer := &net.Dialer{Timeout: timeout}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return 0, err
	}
	_ = conn.Close()

	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

// CheckNodesParallel probes nodes concurrently via real TCP pings, filters out blacklisted and
// tombstoned nodes, and returns alive nodes sorted by priority rank then lowest ping.
func CheckNodesParallel(ctx context.Context, nodes []harvester.ProxyNode, concurrency int, timeout time.Duration) []harvester.ProxyNode {
	return CheckNodesParallelWithDialer(ctx, nodes, concurrency, timeout, nil)
}

// CheckNodesParallelWithDialer probes nodes concurrently using dial (e.g., DialPhysicalOrDirect
// to avoid probing through the TUN interface) and returns alive nodes sorted by priority rank then latency.
func CheckNodesParallelWithDialer(ctx context.Context, nodes []harvester.ProxyNode, concurrency int, timeout time.Duration, dial DialFunc) []harvester.ProxyNode {
	if len(nodes) == 0 {
		return []harvester.ProxyNode{}
	}
	if concurrency <= 0 {
		concurrency = 24
	}
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}

	eligible := make([]harvester.ProxyNode, 0, len(nodes))
	for _, n := range nodes {
		if isUnroutableGlobalIPv6Host(n.Host) {
			continue
		}
		if n.CountryCode == "" {
			c, name, flag := InferCountry(n.Remark, n.Host, n.RawURL)
			n.CountryCode = c
			n.CountryName = name
			n.Flag = flag
		}
		if IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		eligible = append(eligible, n)
	}
	if len(eligible) == 0 {
		return []harvester.ProxyNode{}
	}

	results := make([]harvester.ProxyNode, len(eligible))
	copy(results, eligible)

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i := range results {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[idx].IsAlive = false
				results[idx].PingMs = 0
				return
			}
			defer func() { <-sem }()

			n := &results[idx]
			proto := strings.ToLower(strings.TrimSpace(n.Protocol))
			if proto == "hysteria2" || proto == "hy2" || proto == "tuic" ||
				proto == "amneziawg" || proto == "awg" || proto == "wireguard" || proto == "wg" {
				// QUIC/UDP-only protocols (Hysteria2, TUIC, AmneziaWG/WireGuard) skip TCP-only handshake checks
				// so they proceed directly to real QUIC/UDP E2E probes.
				n.IsAlive = true
				n.PingMs = 0
				n.LastTested = time.Now().Format(time.RFC3339Nano)
				if n.CountryName == "" {
					n.CountryName = GetCountryName(n.CountryCode)
				}
				if n.Flag == "" {
					n.Flag = CountryCodeToFlag(n.CountryCode)
				}
				return
			}
			ping, err := CheckNodePingWithDialer(ctx, n.Host, n.Port, timeout, dial)
			n.LastTested = time.Now().Format(time.RFC3339Nano)
			if err != nil {
				n.IsAlive = false
				n.PingMs = 0
				return
			}
			n.IsAlive = true
			n.PingMs = ping
			if n.CountryName == "" {
				n.CountryName = GetCountryName(n.CountryCode)
			}
			if n.Flag == "" {
				n.Flag = CountryCodeToFlag(n.CountryCode)
			}
		}(i)
	}
	wg.Wait()

	alive := make([]harvester.ProxyNode, 0, len(results))
	for _, n := range results {
		if n.IsAlive {
			alive = append(alive, n)
		}
	}

	sort.Slice(alive, func(i, j int) bool {
		return compareNodesRank(alive[i], alive[j])
	})
	return alive
}

// E2EDialFunc dials targetAddr through a specific proxy node.
type E2EDialFunc func(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error)

// E2EProbeTarget configures an HTTPS endpoint used to verify end-to-end proxy connectivity.
type E2EProbeTarget struct {
	Addr       string
	ServerName string
	HostHeader string
	Path       string
	RootCAs    *x509.CertPool
}

func defaultE2EProbeTargets() []E2EProbeTarget {
	return []E2EProbeTarget{
		{
			Addr:       "www.gstatic.com:443",
			ServerName: "www.gstatic.com",
			HostHeader: "www.gstatic.com",
			Path:       "/generate_204",
		},
		{
			Addr:       "cp.cloudflare.com:443",
			ServerName: "cp.cloudflare.com",
			HostHeader: "cp.cloudflare.com",
			Path:       "/generate_204",
		},
	}
}

// VerifyNodesE2E verifies actual TLS + HTTP 200/204 connectivity and real GeoIP exit country
// through each proxy node via dialFn, rejecting open-TCP traps, broken handshakes, and banned exit countries.
func VerifyNodesE2E(ctx context.Context, nodes []harvester.ProxyNode, dialFn E2EDialFunc, concurrency int, timeout time.Duration) []harvester.ProxyNode {
	return VerifyNodesE2EWithGeo(ctx, nodes, dialFn, defaultE2EProbeTargets(), DefaultGeoIPURLs, concurrency, timeout)
}

// VerifyNodesE2EWithTargets runs E2E verification against explicit TLS/HTTP probe targets.
func VerifyNodesE2EWithTargets(ctx context.Context, nodes []harvester.ProxyNode, dialFn E2EDialFunc, targets []E2EProbeTarget, concurrency int, timeout time.Duration) []harvester.ProxyNode {
	return VerifyNodesE2EWithGeo(ctx, nodes, dialFn, targets, nil, concurrency, timeout)
}

// VerifyNodesE2EWithGeo verifies real TLS+HTTP connectivity against targets and (when geoURLs is non-empty)
// queries the proxy's real exit IP & GeoIP country, overwriting misleading remarks and enforcing blacklist.
// VerifyNodesE2EWithGeo runs E2E probes and resolves true egress GeoIP for surviving nodes.
func VerifyNodesE2EWithGeo(ctx context.Context, nodes []harvester.ProxyNode, dialFn E2EDialFunc, targets []E2EProbeTarget, geoURLs []string, concurrency int, timeout time.Duration) []harvester.ProxyNode {
	verified, _ := VerifyNodesE2EWithGeoTracked(ctx, nodes, dialFn, targets, geoURLs, concurrency, timeout)
	return verified
}

// VerifyNodesE2EWithGeoTracked runs E2E probes with optional GeoIP verification and returns both
// verified nodes and the exact set of node IDs/host:port keys that were actually probed.
func VerifyNodesE2EWithGeoTracked(ctx context.Context, nodes []harvester.ProxyNode, dialFn E2EDialFunc, targets []E2EProbeTarget, geoURLs []string, concurrency int, timeout time.Duration) ([]harvester.ProxyNode, map[string]struct{}) {
	verified, _, attempted := verifyNodesWithGeoInternal(ctx, nodes, dialFn, targets, geoURLs, concurrency, timeout, false)
	return verified, attempted
}

// VerifyNodesLayeredWithGeoTracked runs 2-layer E2E + GeoIP probes:
//   - Layer 1 (BrowserVerified): real TLS+HTTP 200/204 succeeded (ms > 0). Preserved in browserOnly when
//     GeoIP mirrors fail transiently, provided the node is not blacklisted by CC, host, or remark.
//   - Layer 2 (E2EVerified): TLS+HTTP AND real egress GeoIP succeeded and exit country is non-banned.
func VerifyNodesLayeredWithGeoTracked(ctx context.Context, nodes []harvester.ProxyNode, dialFn E2EDialFunc, targets []E2EProbeTarget, geoURLs []string, concurrency int, timeout time.Duration) (verified []harvester.ProxyNode, browserOnly []harvester.ProxyNode, attempted map[string]struct{}) {
	return verifyNodesWithGeoInternal(ctx, nodes, dialFn, targets, geoURLs, concurrency, timeout, true)
}

func verifyNodesWithGeoInternal(ctx context.Context, nodes []harvester.ProxyNode, dialFn E2EDialFunc, targets []E2EProbeTarget, geoURLs []string, concurrency int, timeout time.Duration, allowBrowserOnly bool) ([]harvester.ProxyNode, []harvester.ProxyNode, map[string]struct{}) {
	attemptedKeys := make(map[string]struct{})
	if len(nodes) == 0 || dialFn == nil {
		return []harvester.ProxyNode{}, []harvester.ProxyNode{}, attemptedKeys
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if concurrency <= 0 {
		concurrency = perf.Global().E2EConcurrency()
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if len(targets) == 0 {
		targets = defaultE2EProbeTargets()
	}

	eligible := make([]harvester.ProxyNode, 0, len(nodes))
	for _, n := range nodes {
		if strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if isUnroutableGlobalIPv6Host(n.Host) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(n.CountryCode), "UK") {
			n.CountryCode = "GB"
		}
		if n.CountryCode == "" {
			c, name, flag := InferCountry(n.Remark, n.Host, n.RawURL)
			n.CountryCode = c
			n.CountryName = name
			n.Flag = flag
		}
		if IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		if n.EgressIP != "" && IsBannedNode("", n.EgressIP, "") {
			continue
		}
		if !n.E2EVerified && n.EgressIP == "" {
			inferred, _, _ := InferCountry(n.Remark, n.Host, n.RawURL)
			if config.IsCountryBanned(inferred) || HasBannedCountrySignal(n.Remark, n.Host, n.RawURL) {
				continue
			}
		}
		eligible = append(eligible, n)
	}
	if len(eligible) == 0 {
		return []harvester.ProxyNode{}, []harvester.ProxyNode{}, attemptedKeys
	}

	results := make([]harvester.ProxyNode, len(eligible))
	copy(results, eligible)

	sem := make(chan struct{}, concurrency)
	var (
		attemptMu      sync.Mutex
		wg             sync.WaitGroup
		entryRejCount  int
		probeErrCount  int
		geoErrCount    int
		exitBanCount   int
		ctxCancelCount int
		sampleProbeErr string
		sampleGeoErr   string
		diagMu         sync.Mutex
	)
	recordDiagErr := func(isGeo bool, proto string, err error) {
		diagMu.Lock()
		if isGeo {
			geoErrCount++
			if sampleGeoErr == "" && err != nil {
				sampleGeoErr = fmt.Sprintf("[%s] %v", proto, err)
			}
		} else {
			probeErrCount++
			if sampleProbeErr == "" && err != nil {
				sampleProbeErr = fmt.Sprintf("[%s] %v", proto, err)
			}
		}
		diagMu.Unlock()
	}
	nodeAttemptKey := func(n harvester.ProxyNode) string {
		if k := strings.ToLower(strings.TrimSpace(n.ID)); k != "" {
			return k
		}
		return fmt.Sprintf("%s_%s_%d", strings.ToLower(strings.TrimSpace(n.Protocol)), strings.ToLower(strings.TrimSpace(n.Host)), n.Port)
	}

	resetDead := func(n *harvester.ProxyNode) {
		n.E2EVerified = false
		n.BrowserVerified = false
		n.IsAlive = false
		n.PingMs = 0
	}

	entryRejected := make([]bool, len(results))
	if shouldRunEntryIPBatchLookup(geoURLs) && ctx.Err() == nil {
		hosts := make([]string, 0, len(results))
		for _, n := range results {
			hosts = append(hosts, n.Host)
		}
		entryBatchCtx, entryCancel := context.WithTimeout(ctx, 4*time.Second)
		entryCountries := LookupEntryIPCountriesBatch(entryBatchCtx, hosts, getDefaultDirectDialer())
		entryCancel()
		for i := range results {
			n := &results[i]
			normHost := normalizeBannedHost(n.Host)
			ec := entryCountries[normHost]
			var resolvedIP string
			if cached, ok := entryIPGeoCache.get(normHost); ok {
				if ec == "" {
					ec = cached.countryCode
				}
				resolvedIP = cached.resolvedIP
			}
			if ec != "" {
				n.EntryCountry = ec
				if config.IsCountryBanned(ec) {
					attemptedKeys[nodeAttemptKey(*n)] = struct{}{}
					resetDead(n)
					entryRejected[i] = true
					entryRejCount++
					reason := fmt.Sprintf("banned entry relay country %s", ec)
					Tombstones.Add(n.Host, reason, 6*time.Hour)
					if resolvedIP != "" && resolvedIP != normHost {
						Tombstones.Add(resolvedIP, reason, 6*time.Hour)
					}
				}
			}
		}
	}

	for i := range results {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if entryRejected[idx] {
				return
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				resetDead(&results[idx])
				return
			}
			defer func() { <-sem }()

			if ctx.Err() != nil {
				diagMu.Lock()
				ctxCancelCount++
				diagMu.Unlock()
				resetDead(&results[idx])
				return
			}

			n := &results[idx]
			k := nodeAttemptKey(*n)
			attemptMu.Lock()
			attemptedKeys[k] = struct{}{}
			attemptMu.Unlock()

			ms, err := probeNodeE2E(ctx, *n, dialFn, targets, timeout)
			if err != nil && ctx.Err() != nil {
				attemptMu.Lock()
				delete(attemptedKeys, k)
				attemptMu.Unlock()
			}
			n.LastTested = time.Now().Format(time.RFC3339Nano)
			if err != nil || ms <= 0 {
				if ctx.Err() != nil {
					diagMu.Lock()
					ctxCancelCount++
					diagMu.Unlock()
				}
				recordDiagErr(false, n.Protocol, err)
				resetDead(n)
				return
			}

			if len(geoURLs) > 0 {
				if ctx.Err() != nil {
					attemptMu.Lock()
					delete(attemptedKeys, k)
					attemptMu.Unlock()
					resetDead(n)
					return
				}
				geoTimeout := timeout + 3*time.Second
				if geoTimeout < 8*time.Second {
					geoTimeout = 8 * time.Second
				}
				if geoTimeout > 10*time.Second {
					geoTimeout = 10 * time.Second
				}
				geoCtx, geoCancel := context.WithTimeout(ctx, geoTimeout)
				meta, geoErr := ResolveNodeEgressGeoMeta(geoCtx, *n, dialFn, geoURLs)
				geoCancel()
				geoIP := meta.IP
				geoCC := meta.CountryCode
				if geoErr == nil && geoIP != "" {
					n.EgressIP = geoIP
					if asnStr := formatGeoIPEgressASN(meta); asnStr != "" {
						n.EgressASN = asnStr
					}
					if combinedASN := strings.TrimSpace(meta.ASN + " " + meta.Org + " " + meta.ISP); combinedASN != "" {
						if IsAIGeoBlockedASN(combinedASN) {
							v := true
							n.AIGeoBlocked = &v
						} else {
							n.AIGeoBlocked = nil
						}
					}
					if IsBannedNode(geoCC, geoIP, "") {
						if geoCC != "" && config.IsCountryBanned(geoCC) {
							n.CountryCode = geoCC
						}
						diagMu.Lock()
						exitBanCount++
						diagMu.Unlock()
						resetDead(n)
						return
					}
				}
				if geoErr != nil || geoCC == "" {
					if geoCC == "" && geoIP != "" {
						if cachedGeo, ok := entryIPGeoCache.get(geoIP); ok && cachedGeo.countryCode != "" {
							geoCC = cachedGeo.countryCode
						}
					}
					if geoCC == "" {
						if ctx.Err() != nil {
							attemptMu.Lock()
							delete(attemptedKeys, k)
							attemptMu.Unlock()
							resetDead(n)
							return
						}
						recordDiagErr(true, n.Protocol, geoErr)
						if allowBrowserOnly && geoIP == "" {
							inferredCC, _, _ := InferCountry(n.Remark, n.Host, n.RawURL)
							if !config.IsCountryBanned(n.CountryCode) &&
								!IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) &&
								!config.IsCountryBanned(inferredCC) &&
								!IsNodeWithEntryBanned(inferredCC, n.EntryCountry, n.Host, n.Remark) &&
								!IsNodeWithEntryBanned("", n.EntryCountry, n.Host, n.Remark) &&
								!HasBannedCountrySignal(n.Remark, n.Host, n.RawURL) {
								n.IsAlive = true
								n.BrowserVerified = true
								n.E2EVerified = false
								n.PingMs = ms
								if n.CountryName == "" {
									n.CountryName = GetCountryName(n.CountryCode)
								}
								if n.Flag == "" {
									n.Flag = CountryCodeToFlag(n.CountryCode)
								}
								return
							}
						}
						resetDead(n)
						return
					}
				}
				if config.IsCountryBanned(geoCC) || IsBannedNode(geoCC, geoIP, "") || IsBannedNode(geoCC, n.Host, "") {
					n.CountryCode = geoCC
					diagMu.Lock()
					exitBanCount++
					diagMu.Unlock()
					resetDead(n)
					return
				}
				// Always overwrite remark-guessed country with actual verified egress country.
				n.CountryCode = geoCC
				n.CountryName = GetCountryName(geoCC)
				n.Flag = CountryCodeToFlag(geoCC)
			}

			n.E2EVerified = true
			n.BrowserVerified = true
			n.IsAlive = true
			n.PingMs = ms
			if n.CountryName == "" {
				n.CountryName = GetCountryName(n.CountryCode)
			}
			if n.Flag == "" {
				n.Flag = CountryCodeToFlag(n.CountryCode)
			}
		}(i)
	}
	wg.Wait()

	verified := make([]harvester.ProxyNode, 0, len(results))
	browserOnly := make([]harvester.ProxyNode, 0, len(results))
	for _, n := range results {
		if !n.IsAlive {
			continue
		}
		if n.E2EVerified {
			verified = append(verified, n)
		} else if allowBrowserOnly && n.BrowserVerified {
			browserOnly = append(browserOnly, n)
		}
	}

	sort.Slice(verified, func(i, j int) bool {
		return compareNodesRank(verified[i], verified[j])
	})
	sort.Slice(browserOnly, func(i, j int) bool {
		return compareNodesRank(browserOnly[i], browserOnly[j])
	})
	diag.Log("CHECKER", "E2E batch: eligible=%d ok=%d browser_only=%d fail_probe=%d fail_geo=%d entry_rej=%d exit_ban=%d ctx_cancel=%d sample_probe=%q sample_geo=%q",
		len(eligible), len(verified), len(browserOnly), probeErrCount, geoErrCount, entryRejCount, exitBanCount, ctxCancelCount, sampleProbeErr, sampleGeoErr)
	return verified, browserOnly, attemptedKeys
}
