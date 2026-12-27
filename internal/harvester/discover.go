package harvester

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ewwonet/internal/config"
)

const (
	defaultGitHubSearchURL = "https://api.github.com/search/repositories?q=v2ray+OR+vless+configs+stars:%3E5&sort=updated&order=desc&per_page=10"
	defaultDiscoveryLimit  = 48
	discoveryRepoTimeout   = 7 * time.Second
)

var (
	githubDiscoverySearchURL = defaultGitHubSearchURL
	githubContentsBaseURL    = "https://api.github.com"
	githubSearchCursor       atomic.Uint64
	githubRateLimitUntil     atomic.Int64

	githubDiscoverySearchQueries = buildExpandedGitHubDiscoveryQueries()
)

func buildExpandedGitHubDiscoveryQueries() []string {
	baseQueries := []string{
		"https://api.github.com/search/repositories?q=v2ray+OR+vless+configs+stars:%3E5&sort=updated&order=desc&per_page=12",
		"https://api.github.com/search/repositories?q=hysteria2+OR+reality+vless+configs+stars:%3E3&sort=updated&order=desc&per_page=12",
		"https://api.github.com/search/repositories?q=europe+OR+de+OR+nl+OR+fi+OR+fr+v2ray+subscription+stars:%3E2&sort=updated&order=desc&per_page=12",
		"https://api.github.com/search/repositories?q=proxy+list+vless+OR+trojan+OR+hysteria2+stars:%3E3&sort=updated&order=desc&per_page=12",
		"https://api.github.com/search/repositories?q=clash+OR+sing-box+free+nodes+subscription+stars:%3E4&sort=updated&order=desc&per_page=12",
		"https://api.github.com/search/repositories?q=shadowsocks+OR+trojan+aggregator+sub+stars:%3E3&sort=updated&order=desc&per_page=12",
		"https://api.github.com/search/repositories?q=tuic+OR+anytls+v2ray+OR+sing-box+configs+stars:%3E2&sort=updated&order=desc&per_page=12",
		"https://api.github.com/search/repositories?q=vless+xhttp+OR+splithttp+OR+httpupgrade+configs+stars:%3E2&sort=updated&order=desc&per_page=12",
		"https://api.github.com/search/repositories?q=ss2022+OR+2022-blake3+OR+shadowsocks+sub+configs+stars:%3E2&sort=updated&order=desc&per_page=12",
		"https://api.github.com/search/repositories?q=tuic+OR+anytls+OR+vless+xhttp+de+OR+nl+OR+us+subscription+stars:%3E1&sort=updated&order=desc&per_page=12",
	}
	protocols := []string{
		"vless+reality",
		"vless+xhttp",
		"vless+splithttp",
		"vless+grpc",
		"vless+httpupgrade",
		"hysteria2",
		"tuic",
		"anytls",
		"trojan",
		"ss2022+OR+2022-blake3",
		"amneziawg+OR+wireguard+config",
		"shadowsocks+aeAd+v2ray",
		"vmess+vless+sub",
		"sing-box+vless+hysteria2",
		"clash+meta+mihomo+sub",
		"xray+core+configs",
		"nekobox+configs+sub",
		"v2rayn+subscription",
		"free+v2ray+nodes",
		"telegram+v2ray+configs",
	}
	regions := []string{
		"europe+OR+eu",
		"germany+OR+de",
		"netherlands+OR+nl",
		"france+OR+fr",
		"sweden+OR+se",
		"finland+OR+fi",
		"united+states+OR+usa+OR+us",
		"uk+OR+gb+OR+london",
		"poland+OR+pl+OR+austria+OR+at",
		"japan+OR+jp+OR+singapore+OR+sg",
		"switzerland+OR+ch+OR+canada+OR+ca",
		"fast+OR+speed+OR+low+ping",
		"youtube+OR+ai+OR+chatgpt",
		"clean+OR+verified+OR+working",
		"collector+OR+aggregator",
	}

	queries := make([]string, 0, len(baseQueries)+len(protocols)*len(regions))
	queries = append(queries, baseQueries...)
	for pIdx, proto := range protocols {
		for rIdx, reg := range regions {
			stars := ">2"
			if (pIdx+rIdx)%3 == 0 {
				stars = ">3"
			} else if (pIdx+rIdx)%5 == 0 {
				stars = ">1"
			}
			sortMode := "updated"
			if (pIdx+rIdx)%4 == 0 {
				sortMode = "stars"
			}
			q := fmt.Sprintf(
				"https://api.github.com/search/repositories?q=%s+%s+stars:%s+-open-http+-socks4&sort=%s&order=desc&per_page=12",
				proto, reg, stars, sortMode,
			)
			queries = append(queries, q)
		}
	}
	return queries
}

// PriorityCountrySourceURLs returns curated per-country and multi-country public subscription
// feeds spanning the 10 Priority Countries (DE, NL, FR, SE, US, GB, AT, PL, JP, FI) and broad global diversity.
func PriorityCountrySourceURLs() []string {
	return []string{
		// Verified high-yield RU-reachable & multi-country encrypted tunnel feeds FIRST (CDN-backed)
		"https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_VLESS_RUS.txt",
		"https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_SS%2BAll_RUS.txt",
		"https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_SS_WEAK_DPI_RUS.txt",
		"https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/WHITE-SNI-RU-all.txt",
		"https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/WHITE-CIDR-RU-checked.txt",
		"https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/all_valid_proxies.txt",
		"https://cdn.jsdelivr.net/gh/aviamastersgh/vpn-free-russia@main/verified_configs.txt",
		"https://cdn.jsdelivr.net/gh/aviamastersgh/vpn-free-russia@main/all_configs.txt",
		"https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless_universal.txt",
		"https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list_raw.txt",
		"https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/hysteria2.txt",
		"https://cdn.jsdelivr.net/gh/mahdibland/ShadowsocksAggregator@master/Eternity.txt",
		"https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/all.txt",
		"https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/v2ray/all_sub.txt",

		// Multi-source active community aggregators (verified live 200 OK)
		"https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/vless.txt",
		"https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/ss.txt",
		"https://cdn.jsdelivr.net/gh/barry-far/V2ray-config@main/All_Configs_Sub.txt",
		"https://cdn.jsdelivr.net/gh/barry-far/V2ray-config@main/Splitted-By-Protocol/vless.txt",
		"https://cdn.jsdelivr.net/gh/barry-far/V2ray-config@main/Splitted-By-Protocol/trojan.txt",
		"https://cdn.jsdelivr.net/gh/barry-far/V2ray-config@main/Splitted-By-Protocol/vmess.txt",
		"https://cdn.jsdelivr.net/gh/barry-far/V2ray-config@main/Splitted-By-Protocol/ss.txt",
		"https://cdn.jsdelivr.net/gh/mahdibland/ShadowsocksAggregator@master/sub/sub_merge.txt",
		"https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/all_configs.txt",
		"https://cdn.jsdelivr.net/gh/soroushmirzaei/telegram-configs-collector@main/subscribe/protocols/vless",
		"https://cdn.jsdelivr.net/gh/soroushmirzaei/telegram-configs-collector@main/subscribe/protocols/trojan",
		"https://cdn.jsdelivr.net/gh/soroushmirzaei/telegram-configs-collector@main/subscribe/protocols/hysteria",
		"https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/vless.txt",
		"https://cdn.jsdelivr.net/gh/miladtahanian/V2RayCFGDumper@main/sub.txt",
		"https://cdn.jsdelivr.net/gh/mahsanet/MahsaFreeConfig@main/mtn/sub_1.txt",
		"https://cdn.jsdelivr.net/gh/monosans/proxy-list@main/proxies/socks5.txt",
		"https://cdn.jsdelivr.net/gh/dpangestuw/Free-Proxy@main/All_proxies.txt",

		// Priority 10 V2Ray country feeds
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Germany.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/The_Netherlands.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/France.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Sweden.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/United_States.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/United_Kingdom.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Austria.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Poland.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Japan.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Finland.txt",

		// Broad multi-country V2Ray public feeds (Zero-Whitelist global coverage)
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Switzerland.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Canada.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Italy.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Spain.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Turkey.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Singapore.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Norway.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Czechia.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Romania.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Estonia.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Ireland.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/South_Korea.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Hong_Kong.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/India.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Brazil.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Bulgaria.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Kazakhstan.txt",
		"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Latvia.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/CA/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/CH/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/SG/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/HK/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/KR/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/IN/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/BR/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/AU/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/IT/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/ES/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/TR/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/NO/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/CZ/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/RO/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/UA/data.txt",

		// Priority 10 SOCKS5 & bulk fallback proxy feeds
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/DE/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/NL/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/FR/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/SE/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/US/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/GB/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/AT/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/PL/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/JP/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/FI/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt",
		"https://cdn.jsdelivr.net/gh/TheSpeedX/PROXY-List@master/socks5.txt",
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000&country=all",
		"https://cdn.jsdelivr.net/gh/sunny9577/proxy-scraper@master/generated/socks5_proxies.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/https/data.txt",
	}
}

// SaveWorkingSources atomically writes discovered/refreshed subscription metadata to path.
func SaveWorkingSources(path string, sources []WorkingSource) error {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("data", "working_sources.json")
	}
	if sources == nil {
		sources = []WorkingSource{}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create working sources dir %s: %w", dir, err)
	}

	payload, err := json.MarshalIndent(sources, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal working sources: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".working_sources_*.tmp")
	if err != nil {
		return fmt.Errorf("create temp working sources: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// DiscoveryResult contains validated newly discovered subscription URLs and parsed proxy nodes.
type DiscoveryResult struct {
	URLs           []string
	Nodes          []ProxyNode
	CountriesByURL map[string][]string
	CountsByURL    map[string]int
}

// DiscoverSubscriptionURLs searches curated multi-country feeds plus live GitHub Search API repositories
// for previously unknown proxy subscription URLs, probes candidates via dialer, and returns only live
// feeds yielding valid non-blacklisted proxy nodes.
func DiscoverSubscriptionURLs(
	ctx context.Context,
	dialer func(ctx context.Context, network, addr string) (net.Conn, error),
	existingURLs []string,
	blacklistURLs []string,
	maxNewFeeds int,
) DiscoveryResult {
	res := DiscoveryResult{
		CountriesByURL: make(map[string][]string),
		CountsByURL:    make(map[string]int),
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if maxNewFeeds <= 0 {
		maxNewFeeds = defaultDiscoveryLimit
	}

	known := make(map[string]struct{}, len(existingURLs)+len(blacklistURLs))
	for _, u := range existingURLs {
		if n := normalizeURLKey(u); n != "" {
			known[n] = struct{}{}
		}
	}
	for _, u := range blacklistURLs {
		if n := normalizeURLKey(u); n != "" {
			known[n] = struct{}{}
		}
	}

	var candidates []string
	seenCand := make(map[string]struct{})
	addCandidate := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		key := normalizeURLKey(trimmed)
		if key == "" {
			return
		}
		if _, isKnown := known[key]; isKnown {
			return
		}
		if _, isSeen := seenCand[key]; isSeen {
			return
		}
		seenCand[key] = struct{}{}
		candidates = append(candidates, trimmed)
	}

	client := newHTTPClient(dialer)

	// 1. Add curated Priority 10 & global country feeds BEFORE GitHub search so probeCap cannot truncate curated feeds.
	for _, u := range PriorityCountrySourceURLs() {
		addCandidate(u)
	}

	// 2. Dynamically query GitHub Search API for fresh active proxy subscription repos.
	ghCtx, ghCancel := context.WithTimeout(ctx, discoveryRepoTimeout)
	for _, u := range queryGitHubDynamicFeeds(ghCtx, client) {
		addCandidate(u)
	}
	ghCancel()

	if len(candidates) == 0 || ctx.Err() != nil {
		return res
	}

	// Probe curated + dynamic candidates with a bounded cap so discovery completes predictably.
	probeCap := 180
	if len(candidates) > probeCap {
		candidates = candidates[:probeCap]
	}

	probeGroupCtx, probeGroupCancel := context.WithCancel(ctx)
	defer probeGroupCancel()

	sem := make(chan struct{}, defaultFetchConcurrency)
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		seenNode = make(map[string]struct{})
	)

	for _, src := range candidates {
		wg.Add(1)
		go func(rawURL string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-probeGroupCtx.Done():
				return
			}
			defer func() { <-sem }()

			probeCtx, pCancel := context.WithTimeout(probeGroupCtx, 8*time.Second)
			nodes, err := fetchSourceWithClient(probeCtx, client, rawURL)
			pCancel()
			if err != nil || len(nodes) == 0 {
				return
			}

			countrySet := make(map[string]struct{})
			for _, n := range nodes {
				if cc := strings.ToUpper(strings.TrimSpace(n.CountryCode)); len(cc) == 2 {
					countrySet[cc] = struct{}{}
				}
			}
			countries := make([]string, 0, len(countrySet))
			for cc := range countrySet {
				countries = append(countries, cc)
			}
			sort.Strings(countries)

			mu.Lock()
			if len(res.URLs) >= maxNewFeeds {
				mu.Unlock()
				probeGroupCancel()
				return
			}
			res.URLs = append(res.URLs, rawURL)
			res.CountriesByURL[rawURL] = countries
			res.CountsByURL[rawURL] = len(nodes)
			const maxDiscoveredNodesPerFeed = 1200
			const maxDiscoveredTotalNodes = 12000
			sampled := StrideSampleNodes(nodes, maxDiscoveredNodesPerFeed)
			for _, n := range sampled {
				if len(res.Nodes) >= maxDiscoveredTotalNodes {
					break
				}
				if _, dup := seenNode[n.ID]; dup {
					continue
				}
				seenNode[n.ID] = struct{}{}
				res.Nodes = append(res.Nodes, n)
			}
			reachedLimit := len(res.URLs) >= maxNewFeeds || (len(res.Nodes) >= maxDiscoveredTotalNodes && len(res.URLs) >= 8)
			mu.Unlock()
			if reachedLimit {
				probeGroupCancel()
			}
		}(src)
	}
	wgDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-ctx.Done():
		probeGroupCancel()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-wgDone:
		case <-timer.C:
		}
	}
	mu.Lock()
	urlsOut := append([]string(nil), res.URLs...)
	nodesOut := append([]ProxyNode(nil), res.Nodes...)
	cByURL := make(map[string][]string, len(res.CountriesByURL))
	for k, v := range res.CountriesByURL {
		cByURL[k] = append([]string(nil), v...)
	}
	cntByURL := make(map[string]int, len(res.CountsByURL))
	for k, v := range res.CountsByURL {
		cntByURL[k] = v
	}
	mu.Unlock()
	sort.Strings(urlsOut)
	return DiscoveryResult{
		URLs:           urlsOut,
		Nodes:          nodesOut,
		CountriesByURL: cByURL,
		CountsByURL:    cntByURL,
	}
}

func normalizeURLKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	key := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + u.Path
	if u.RawQuery != "" {
		key += "?" + u.RawQuery
	}
	return key
}

type ghRepoItem struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
}

type ghRepoSearchResp struct {
	Items []ghRepoItem `json:"items"`
}

type ghContentItem struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Type        string `json:"type"`
	DownloadURL string `json:"download_url"`
}

func selectGitHubDiscoverySearchURLs() []string {
	if githubDiscoverySearchURL != defaultGitHubSearchURL {
		if strings.TrimSpace(githubDiscoverySearchURL) == "" {
			return nil
		}
		return []string{githubDiscoverySearchURL}
	}
	n := uint64(len(githubDiscoverySearchQueries))
	if n == 0 {
		return []string{defaultGitHubSearchURL}
	}
	if n == 1 {
		return []string{githubDiscoverySearchQueries[0]}
	}
	end := githubSearchCursor.Add(2)
	start := end - 2
	return []string{
		githubDiscoverySearchQueries[start%n],
		githubDiscoverySearchQueries[(start+1)%n],
	}
}

func fetchGitHubSearchRepos(ctx context.Context, client *http.Client, searchURL string) []ghRepoItem {
	isLiveDefaultAPI := strings.HasPrefix(strings.ToLower(strings.TrimSpace(githubContentsBaseURL)), "https://api.github.com") &&
		githubDiscoverySearchURL == defaultGitHubSearchURL
	if isLiveDefaultAPI {
		if until := githubRateLimitUntil.Load(); until > time.Now().Unix() {
			return nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, searchURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "EwwoNet/"+config.Version)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		if isLiveDefaultAPI {
			githubRateLimitUntil.Store(time.Now().Add(3 * time.Minute).Unix())
		}
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil
	}

	var parsed ghRepoSearchResp
	if err := json.Unmarshal(body, &parsed); err != nil || len(parsed.Items) == 0 {
		return nil
	}
	return parsed.Items
}

func queryGitHubDynamicFeeds(ctx context.Context, client *http.Client) []string {
	searchURLs := selectGitHubDiscoverySearchURLs()
	if len(searchURLs) == 0 {
		return nil
	}

	batches := make([][]ghRepoItem, 0, len(searchURLs))
	maxBatchLen := 0
	for _, searchURL := range searchURLs {
		if ctx.Err() != nil {
			break
		}
		items := fetchGitHubSearchRepos(ctx, client, searchURL)
		if len(items) > 0 {
			batches = append(batches, items)
			if len(items) > maxBatchLen {
				maxBatchLen = len(items)
			}
		}
	}
	if len(batches) == 0 {
		return nil
	}

	const limitRepos = 10
	repos := make([]ghRepoItem, 0, limitRepos)
	seenRepo := make(map[string]struct{}, limitRepos)
	for idx := 0; idx < maxBatchLen && len(repos) < limitRepos; idx++ {
		for _, batch := range batches {
			if idx >= len(batch) {
				continue
			}
			full := strings.TrimSpace(batch[idx].FullName)
			if full == "" {
				continue
			}
			key := strings.ToLower(full)
			if _, dup := seenRepo[key]; dup {
				continue
			}
			seenRepo[key] = struct{}{}
			repos = append(repos, batch[idx])
			if len(repos) >= limitRepos {
				break
			}
		}
	}
	if len(repos) == 0 {
		return nil
	}

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		urls    []string
		seenURL = make(map[string]struct{})
	)
	for _, repo := range repos {
		full := strings.TrimSpace(repo.FullName)
		branch := strings.TrimSpace(repo.DefaultBranch)
		if branch == "" {
			branch = "main"
		}
		wg.Add(1)
		go func(repoFull, defBranch string) {
			defer wg.Done()
			found := inspectGitHubRepoContents(ctx, client, repoFull, defBranch)
			if len(found) == 0 {
				return
			}
			mu.Lock()
			for _, u := range found {
				k := normalizeURLKey(u)
				if k == "" {
					continue
				}
				if _, dup := seenURL[k]; dup {
					continue
				}
				seenURL[k] = struct{}{}
				urls = append(urls, u)
			}
			mu.Unlock()
		}(full, branch)
	}
	wg.Wait()
	return urls
}

func isDiscoverySubdir(name string) bool {
	ld := strings.ToLower(strings.TrimSpace(name))
	switch ld {
	case "countries", "country", "sub", "subs", "subscription", "subscriptions",
		"configs", "config", "export", "proxies", "protocols", "protocol", "splitted",
		"output":
		return true
	default:
		return strings.HasPrefix(ld, "splitted-")
	}
}

func inspectGitHubRepoContents(ctx context.Context, client *http.Client, fullName, branch string) []string {
	entries := fetchGitHubDirEntries(ctx, client, fullName, "")
	if len(entries) == 0 {
		return nil
	}
	var out []string
	var subDirs []string
	collectFiles := func(items []ghContentItem) {
		for _, e := range items {
			if e.Type == "dir" {
				if isDiscoverySubdir(e.Name) {
					subDirs = append(subDirs, e.Path)
				}
				continue
			}
			if e.Type != "file" || strings.TrimSpace(e.DownloadURL) == "" {
				continue
			}
			lowerName := strings.ToLower(e.Name)
			if strings.Contains(lowerName, "readme") || strings.Contains(lowerName, "license") || lowerName == "http.txt" {
				continue
			}
			rejectedExt := false
			for _, badExt := range []string{".md", ".go", ".py", ".js", ".ts", ".sh", ".bat", ".ps1", ".html", ".css", ".png", ".jpg", ".jpeg", ".svg", ".pdf", ".zip"} {
				if strings.HasSuffix(lowerName, badExt) {
					rejectedExt = true
					break
				}
			}
			if rejectedExt {
				continue
			}
			if strings.HasSuffix(lowerName, ".txt") ||
				strings.Contains(lowerName, "sub") ||
				strings.Contains(lowerName, "config") ||
				strings.Contains(lowerName, "vless") ||
				strings.Contains(lowerName, "trojan") ||
				strings.Contains(lowerName, "hysteria") ||
				strings.Contains(lowerName, "tuic") ||
				strings.Contains(lowerName, "anytls") ||
				strings.Contains(lowerName, "xhttp") ||
				strings.Contains(lowerName, "splithttp") ||
				strings.Contains(lowerName, "ss2022") ||
				strings.Contains(lowerName, "shadowsocks") ||
				strings.Contains(lowerName, "reality") ||
				strings.Contains(lowerName, "vmess") ||
				strings.Contains(lowerName, "all") ||
				strings.Contains(lowerName, "socks5") ||
				lowerName == "ss" {
				// Prefer fast jsDelivr CDN mirror when DownloadURL points to raw.githubusercontent.com.
				if strings.HasPrefix(e.DownloadURL, "https://raw.githubusercontent.com/") {
					out = append(out, fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s@%s/%s", fullName, url.PathEscape(branch), escapeURLPathSegments(e.Path)))
				} else {
					out = append(out, e.DownloadURL)
				}
			}
		}
	}
	collectFiles(entries)
	if len(subDirs) > 4 {
		subDirs = subDirs[:4]
	}
	for _, dirPath := range subDirs {
		if ctx.Err() != nil {
			break
		}
		subEntries := fetchGitHubDirEntries(ctx, client, fullName, dirPath)
		collectFiles(subEntries)
	}
	if len(out) == 0 && ctx.Err() == nil {
		for _, e := range entries {
			if e.Type == "file" && strings.EqualFold(e.Name, "README.md") && strings.TrimSpace(e.DownloadURL) != "" {
				out = append(out, extractREADMEFeedURLs(ctx, client, e.DownloadURL)...)
				break
			}
		}
	}
	return out
}

var readmeFeedURLRegex = regexp.MustCompile(`https?://[^\s\)"'<>\]` + "`" + `]+`)

func extractREADMEFeedURLs(ctx context.Context, client *http.Client, readmeURL string) []string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, readmeURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "EwwoNet/"+config.Version)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil || len(body) == 0 {
		return nil
	}
	matches := readmeFeedURLRegex.FindAllString(string(body), -1)
	seen := make(map[string]struct{})
	var out []string
	for _, raw := range matches {
		u := strings.TrimRight(raw, ".,;:")
		lu := strings.ToLower(u)
		if strings.Contains(lu, "shields.io") || strings.Contains(lu, "t.me/") ||
			strings.HasSuffix(lu, ".png") || strings.HasSuffix(lu, ".jpg") ||
			strings.HasSuffix(lu, ".gif") || strings.HasSuffix(lu, ".svg") ||
			strings.HasSuffix(lu, ".yaml") || strings.HasSuffix(lu, ".yml") ||
			strings.HasSuffix(lu, ".json") {
			continue
		}
		if !(strings.Contains(lu, "cdn.jsdelivr.net/") || strings.Contains(lu, "raw.githubusercontent.com/")) {
			continue
		}
		if !(strings.HasSuffix(lu, ".txt") || strings.Contains(lu, "vless") || strings.Contains(lu, "sub") || strings.Contains(lu, "wl")) {
			continue
		}
		if strings.HasPrefix(lu, "https://raw.githubusercontent.com/") {
			trimmed := strings.TrimPrefix(u, "https://raw.githubusercontent.com/")
			parts := strings.SplitN(trimmed, "/", 4)
			if len(parts) == 4 && !strings.EqualFold(parts[2], "refs") {
				u = fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s/%s@%s/%s", parts[0], parts[1], url.PathEscape(parts[2]), parts[3])
			}
		}
		k := normalizeURLKey(u)
		if k == "" {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, u)
		if len(out) >= 6 {
			break
		}
	}
	return out
}

func escapeURLPathSegments(p string) string {
	trimmed := strings.TrimLeft(p, "/")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

func fetchGitHubDirEntries(ctx context.Context, client *http.Client, fullName, subPath string) []ghContentItem {
	apiURL := strings.TrimRight(githubContentsBaseURL, "/") + "/repos/" + fullName + "/contents"
	if strings.TrimSpace(subPath) != "" {
		apiURL += "/" + strings.TrimLeft(subPath, "/")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "EwwoNet/"+config.Version)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil
	}

	var entries []ghContentItem
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil
	}
	return entries
}

// IsBulkOpenProxyURL reports whether rawURL points to a public unencrypted open-proxy
// dump (e.g., raw SOCKS5/SOCKS4/HTTP lists) rather than curated encrypted tunnel configs.
func IsBulkOpenProxyURL(rawURL string) bool {
	lu := strings.ToLower(strings.TrimSpace(rawURL))
	if lu == "" {
		return false
	}
	bulkMarkers := []string{
		"proxifly/free-proxy-list",
		"thespeedx/proxy-list",
		"riommo/proxyfree",
		"hproxy-com/free-proxy-list",
		"dpangestuw/free-proxy",
		"monosans/proxy-list",
		"sunny9577/proxy-scraper",
		"proxyscrape.com",
		"/socks5.txt",
		"/socks4.txt",
		"/http_proxies",
		"/https_proxies",
		"/https.txt",
		"/http.txt",
		"socks5_proxies",
	}
	for _, m := range bulkMarkers {
		if strings.Contains(lu, m) {
			return true
		}
	}
	return false
}

const maxWorkingSourcesRetained = 64

// UpdateWorkingSourcesMetadata merges freshly fetched source results with existing WorkingSource entries,
// tracks quality metrics (E2ECount, FastNodeCount, AvgPingMs, MaxSpeedMbps), and prunes dead/junk feeds.
func UpdateWorkingSourcesMetadata(
	existing []WorkingSource,
	urls []string,
	nodes []ProxyNode,
	discover DiscoveryResult,
) []WorkingSource {
	nowStr := time.Now().Format(time.RFC3339Nano)
	byKey := make(map[string]WorkingSource, len(existing)+len(urls))
	order := make([]string, 0, len(existing)+len(urls))

	upsert := func(rawURL string, ws WorkingSource) {
		k := normalizeURLKey(rawURL)
		if k == "" || (!strings.HasPrefix(k, "http://") && !strings.HasPrefix(k, "https://")) {
			return
		}
		if _, ok := byKey[k]; !ok {
			order = append(order, k)
		}
		byKey[k] = ws
	}

	for _, e := range existing {
		upsert(e.URL, e)
	}

	countriesByKey := make(map[string]map[string]struct{})
	countsByKey := make(map[string]int)
	e2eByKey := make(map[string]int)
	fastByKey := make(map[string]int)
	pingSumByKey := make(map[string]int)
	pingCntByKey := make(map[string]int)
	maxSpeedByKey := make(map[string]float64)
	for _, n := range nodes {
		k := normalizeURLKey(n.SourceURL)
		if k == "" {
			continue
		}
		countsByKey[k]++
		if n.E2EVerified {
			e2eByKey[k]++
		}
		if n.PingMs > 0 {
			pingSumByKey[k] += n.PingMs
			pingCntByKey[k]++
			if n.PingMs <= config.TargetMaxPingMs {
				fastByKey[k]++
			}
		}
		if n.SpeedMbps > maxSpeedByKey[k] {
			maxSpeedByKey[k] = n.SpeedMbps
		}
		if cc := strings.ToUpper(strings.TrimSpace(n.CountryCode)); len(cc) == 2 {
			set := countriesByKey[k]
			if set == nil {
				set = make(map[string]struct{})
				countriesByKey[k] = set
			}
			set[cc] = struct{}{}
		}
	}

	for _, u := range urls {
		k := normalizeURLKey(u)
		if k == "" {
			continue
		}
		ws, ok := byKey[k]
		if !ok {
			ws = WorkingSource{URL: u}
		}
		cnt := countsByKey[k]
		if cnt > 0 {
			ws.LastSuccess = nowStr
			ws.SuccessCount++
			ws.FailCount = 0
			ws.NodeCount = cnt
			if e2eByKey[k] > 0 {
				ws.E2ECount = e2eByKey[k]
			}
			if fastByKey[k] > 0 {
				ws.FastNodeCount = fastByKey[k]
			}
			if pingCntByKey[k] > 0 {
				ws.AvgPingMs = pingSumByKey[k] / pingCntByKey[k]
			}
			if maxSpeedByKey[k] > ws.MaxSpeedMbps {
				ws.MaxSpeedMbps = maxSpeedByKey[k]
			}
			if set := countriesByKey[k]; len(set) > 0 {
				cs := make([]string, 0, len(set))
				for cc := range set {
					cs = append(cs, cc)
				}
				sort.Strings(cs)
				ws.Countries = cs
			}
		} else {
			ws.FailCount++
		}
		upsert(u, ws)
	}

	for _, u := range discover.URLs {
		k := normalizeURLKey(u)
		if k == "" {
			continue
		}
		ws, ok := byKey[k]
		if !ok {
			ws = WorkingSource{URL: u}
		}
		ws.LastSuccess = nowStr
		ws.SuccessCount++
		ws.FailCount = 0
		if cnt := discover.CountsByURL[u]; cnt > 0 {
			ws.NodeCount = cnt
		}
		if e2eByKey[k] > 0 {
			ws.E2ECount = e2eByKey[k]
		}
		if fastByKey[k] > 0 {
			ws.FastNodeCount = fastByKey[k]
		}
		if pingCntByKey[k] > 0 {
			ws.AvgPingMs = pingSumByKey[k] / pingCntByKey[k]
		}
		if maxSpeedByKey[k] > ws.MaxSpeedMbps {
			ws.MaxSpeedMbps = maxSpeedByKey[k]
		}
		if cs := discover.CountriesByURL[u]; len(cs) > 0 {
			ws.Countries = cs
		}
		upsert(u, ws)
	}

	// Prune persistently broken (FailCount >= 3) or dead zero-yield sources cleanly.
	out := make([]WorkingSource, 0, len(order))
	encryptedHealthy := 0
	for _, k := range order {
		ws := byKey[k]
		if ws.FailCount >= 3 || (ws.NodeCount == 0 && ws.FailCount >= 2) {
			continue
		}
		if ws.FailCount == 0 && !IsBulkOpenProxyURL(ws.URL) && ws.NodeCount > 0 {
			encryptedHealthy++
		}
		out = append(out, ws)
	}

	// If healthy encrypted sources exist, trim consistently failing bulk open-proxy dumps, ultra-slow feeds, & huge zero-E2E noise repos.
	if encryptedHealthy >= 4 {
		e2eYieldingCount := 0
		for _, ws := range out {
			if ws.E2ECount > 0 {
				e2eYieldingCount++
			}
		}
		filtered := make([]WorkingSource, 0, len(out))
		for _, ws := range out {
			if IsBulkOpenProxyURL(ws.URL) && ws.FailCount > 0 {
				continue
			}
			if ws.AvgPingMs > 1200 && ws.FastNodeCount == 0 && ws.MaxSpeedMbps < 1.5 && len(out) > 12 {
				continue
			}
			if e2eYieldingCount >= 3 && ws.E2ECount == 0 && ws.NodeCount >= 1000 && len(out) > 12 {
				continue
			}
			filtered = append(filtered, ws)
		}
		if len(filtered) > 0 {
			out = filtered
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].FailCount == 0) != (out[j].FailCount == 0) {
			return out[i].FailCount == 0
		}
		bulkI := IsBulkOpenProxyURL(out[i].URL)
		bulkJ := IsBulkOpenProxyURL(out[j].URL)
		if bulkI != bulkJ {
			return !bulkI
		}
		if (out[i].FastNodeCount > 0) != (out[j].FastNodeCount > 0) {
			return out[i].FastNodeCount > 0
		}
		if out[i].MaxSpeedMbps != out[j].MaxSpeedMbps {
			return out[i].MaxSpeedMbps > out[j].MaxSpeedMbps
		}
		if out[i].FastNodeCount != out[j].FastNodeCount {
			return out[i].FastNodeCount > out[j].FastNodeCount
		}
		if (out[i].E2ECount > 0) != (out[j].E2ECount > 0) {
			return out[i].E2ECount > 0
		}
		if out[i].E2ECount != out[j].E2ECount {
			return out[i].E2ECount > out[j].E2ECount
		}
		if len(out[i].Countries) != len(out[j].Countries) {
			return len(out[i].Countries) > len(out[j].Countries)
		}
		return out[i].NodeCount > out[j].NodeCount
	})
	if len(out) > maxWorkingSourcesRetained {
		out = out[:maxWorkingSourcesRetained]
	}
	return out
}

// ErrNoDiscoveryResults is returned when discovery helpers encounter nil input during strict callers.
var ErrNoDiscoveryResults = errors.New("no subscription sources discovered")
