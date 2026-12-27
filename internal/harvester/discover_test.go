package harvester

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDiscoverSubscriptionURLsGitHubAndSaveSources(t *testing.T) {
	mux := http.NewServeMux()
	var srvURL string

	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"full_name":"testorg/fresh-v2ray","default_branch":"main"}]}`))
	})
	mux.HandleFunc("/repos/testorg/fresh-v2ray/contents", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := []ghContentItem{
			{Name: "README.md", Path: "README.md", Type: "file", DownloadURL: srvURL + "/raw/README.md"},
			{Name: "sub_global.txt", Path: "sub_global.txt", Type: "file", DownloadURL: srvURL + "/raw/sub_global.txt"},
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/raw/sub_global.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("vless://11111111-1111-1111-1111-111111111111@de.example.net:443?security=tls#%F0%9F%87%A9%F0%9F%87%AA%20DE\n" +
			"trojan://pass@jp.example.net:443?security=tls#%F0%9F%87%AF%F0%9F%87%B5%20JP\n" +
			"vless://22222222-2222-2222-2222-222222222222@ru.example.net:443?security=tls#%F0%9F%87%B7%F0%9F%87%BA%20RU\n"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	origSearch := githubDiscoverySearchURL
	origContents := githubContentsBaseURL
	githubDiscoverySearchURL = srv.URL + "/search/repositories"
	githubContentsBaseURL = srv.URL
	defer func() {
		githubDiscoverySearchURL = origSearch
		githubContentsBaseURL = origContents
	}()

	// Pre-populate PriorityCountrySourceURLs as already known so test isolates dynamic GitHub discovery without hitting the internet.
	existing := PriorityCountrySourceURLs()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	disc := DiscoverSubscriptionURLs(ctx, nil, existing, nil, 10)
	if len(disc.URLs) != 1 || disc.URLs[0] != srv.URL+"/raw/sub_global.txt" {
		t.Fatalf("expected 1 discovered feed, got %+v", disc.URLs)
	}
	if len(disc.Nodes) != 2 {
		t.Fatalf("expected 2 non-banned nodes (DE, JP), got %d (%+v)", len(disc.Nodes), disc.Nodes)
	}

	tmpPath := filepath.Join(t.TempDir(), "working_sources.json")
	merged := UpdateWorkingSourcesMetadata(nil, nil, nil, disc)
	if err := SaveWorkingSources(tmpPath, merged); err != nil {
		t.Fatalf("SaveWorkingSources failed: %v", err)
	}
	loaded, err := LoadWorkingSources(tmpPath)
	if err != nil || len(loaded) != 1 || loaded[0].NodeCount != 2 {
		t.Fatalf("LoadWorkingSources mismatch: err=%v loaded=%+v", err, loaded)
	}
}

func TestNormalizeURLKeyAndGitHub429Fallback(t *testing.T) {
	k1 := normalizeURLKey("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5")
	k2 := normalizeURLKey("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http")
	if k1 == k2 || k1 == "" {
		t.Fatalf("expected distinct query URL keys, got %q vs %q", k1, k2)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	origSearch := githubDiscoverySearchURL
	githubDiscoverySearchURL = srv.URL + "/search/repositories"
	defer func() { githubDiscoverySearchURL = origSearch }()

	urls := queryGitHubDynamicFeeds(context.Background(), srv.Client())
	if len(urls) != 0 {
		t.Fatalf("expected empty dynamic feeds on 429 rate limit, got %v", urls)
	}
}

func TestQueryGitHubDynamicFeedsMultiQueryRotation(t *testing.T) {
	var (
		mu             sync.Mutex
		requestedDims  []string
		inspectedRepos = make(map[string]int)
		srvURL         string
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		dim := r.URL.Query().Get("dim")
		mu.Lock()
		requestedDims = append(requestedDims, dim)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		var items []ghRepoItem
		switch dim {
		case "0":
			// 7 repos in dim 0 + 7 repos in dim 1 = 14 unique repos -> limitRepos=10 caps scan at 10 unique repos.
			items = append(items, ghRepoItem{FullName: "org/shared-repo", DefaultBranch: "main"})
			for i := 1; i <= 6; i++ {
				items = append(items, ghRepoItem{FullName: fmt.Sprintf("org/dim0-r%d", i), DefaultBranch: "main"})
			}
		case "1":
			items = append(items, ghRepoItem{FullName: "org/shared-repo", DefaultBranch: "main"})
			for i := 1; i <= 6; i++ {
				items = append(items, ghRepoItem{FullName: fmt.Sprintf("org/dim1-r%d", i), DefaultBranch: "main"})
			}
		default:
			items = append(items, ghRepoItem{FullName: "org/dim" + dim + "-repo", DefaultBranch: "main"})
		}
		_ = json.NewEncoder(w).Encode(ghRepoSearchResp{Items: items})
	})

	mux.HandleFunc("/repos/", func(w http.ResponseWriter, r *http.Request) {
		// Path format: /repos/org/<repo>/contents[/<subdir>]
		trimmed := strings.TrimPrefix(r.URL.Path, "/repos/")
		parts := strings.Split(trimmed, "/")
		if len(parts) < 3 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		repoFull := parts[0] + "/" + parts[1]
		w.Header().Set("Content-Type", "application/json")

		if len(parts) == 3 {
			mu.Lock()
			inspectedRepos[repoFull]++
			mu.Unlock()
			switch repoFull {
			case "org/dim2-repo":
				_ = json.NewEncoder(w).Encode([]ghContentItem{
					{Name: "protocols", Path: "protocols", Type: "dir"},
				})
			case "org/dim3-repo":
				_ = json.NewEncoder(w).Encode([]ghContentItem{
					{Name: "splitted", Path: "splitted", Type: "dir"},
				})
			default:
				_ = json.NewEncoder(w).Encode([]ghContentItem{
					{Name: "sub.txt", Path: "sub.txt", Type: "file", DownloadURL: srvURL + "/raw/" + parts[1] + ".txt"},
				})
			}
			return
		}

		subDir := parts[3]
		switch subDir {
		case "protocols":
			_ = json.NewEncoder(w).Encode([]ghContentItem{
				{Name: "hysteria", Path: "protocols/hysteria", Type: "file", DownloadURL: srvURL + "/raw/dim2_hysteria.txt"},
			})
		case "splitted":
			_ = json.NewEncoder(w).Encode([]ghContentItem{
				{Name: "vless.txt", Path: "splitted/vless.txt", Type: "file", DownloadURL: srvURL + "/raw/dim3_vless.txt"},
			})
		default:
			_ = json.NewEncoder(w).Encode([]ghContentItem{})
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	origQueries := githubDiscoverySearchQueries
	origContents := githubContentsBaseURL
	origCursor := githubSearchCursor.Load()
	githubContentsBaseURL = srv.URL
	githubSearchCursor.Store(0)
	githubDiscoverySearchQueries = []string{
		srv.URL + "/search/repositories?dim=0",
		srv.URL + "/search/repositories?dim=1",
		srv.URL + "/search/repositories?dim=2",
		srv.URL + "/search/repositories?dim=3",
		srv.URL + "/search/repositories?dim=4",
		srv.URL + "/search/repositories?dim=5",
	}
	defer func() {
		githubDiscoverySearchQueries = origQueries
		githubContentsBaseURL = origContents
		githubSearchCursor.Store(origCursor)
	}()

	// Call 1: queries dims 0 & 1, deduplicates org/shared-repo, and scans at most 10 unique repos.
	urls1 := queryGitHubDynamicFeeds(context.Background(), srv.Client())
	if len(urls1) != 10 {
		t.Fatalf("call 1 expected 10 unique repo feeds (dedup + limitRepos=10), got %d: %v", len(urls1), urls1)
	}
	mu.Lock()
	if len(requestedDims) != 2 || requestedDims[0] != "0" || requestedDims[1] != "1" {
		mu.Unlock()
		t.Fatalf("call 1 expected dims [0 1], got %v", requestedDims)
	}
	if sharedCount := inspectedRepos["org/shared-repo"]; sharedCount != 1 {
		mu.Unlock()
		t.Fatalf("expected org/shared-repo to be deduplicated to 1 inspection, got %d", sharedCount)
	}
	mu.Unlock()

	// Call 2: rotates to dims 2 & 3, including protocols/ and splitted/ directories.
	urls2 := queryGitHubDynamicFeeds(context.Background(), srv.Client())
	if len(urls2) != 2 {
		t.Fatalf("call 2 expected 2 subdir feeds, got %v", urls2)
	}
	joined2 := strings.Join(urls2, ",")
	if !strings.Contains(joined2, "dim2_hysteria.txt") || !strings.Contains(joined2, "dim3_vless.txt") {
		t.Fatalf("expected protocols/ and splitted/ feeds in call 2, got %v", urls2)
	}

	// Call 3: rotates to dims 4 & 5.
	urls3 := queryGitHubDynamicFeeds(context.Background(), srv.Client())
	if len(urls3) != 2 {
		t.Fatalf("call 3 expected 2 feeds from dims 4 & 5, got %v", urls3)
	}

	// Call 4: wraps cleanly back to dims 0 & 1.
	_ = queryGitHubDynamicFeeds(context.Background(), srv.Client())
	mu.Lock()
	gotDims := append([]string(nil), requestedDims...)
	mu.Unlock()
	wantDims := []string{"0", "1", "2", "3", "4", "5", "0", "1"}
	if strings.Join(gotDims, ",") != strings.Join(wantDims, ",") {
		t.Fatalf("expected rotating search sequence %v, got %v", wantDims, gotDims)
	}
}

func TestPriorityCountrySourceURLsCuratedMirrors(t *testing.T) {
	urls := PriorityCountrySourceURLs()
	if len(urls) < 75 {
		t.Fatalf("expected rich curated source list, got %d", len(urls))
	}
	seen := make(map[string]struct{}, len(urls))
	hasNewMirror := false
	for _, u := range urls {
		k := normalizeURLKey(u)
		if k == "" {
			t.Fatalf("invalid source URL in PriorityCountrySourceURLs: %q", u)
		}
		if _, dup := seen[k]; dup {
			t.Fatalf("duplicate URL in PriorityCountrySourceURLs: %q", u)
		}
		seen[k] = struct{}{}
		if strings.Contains(u, "V2RayRoot/V2RayConfig") || strings.Contains(u, "miladtahanian/V2RayCFGDumper") || strings.Contains(u, "mahsanet/MahsaFreeConfig") {
			hasNewMirror = true
		}
	}
	if !hasNewMirror {
		t.Fatal("expected new curated jsDelivr aggregator mirrors in PriorityCountrySourceURLs")
	}
}

func TestDiscoverSubscriptionURLsProbeCap180(t *testing.T) {
	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var items []ghRepoItem
		for i := 0; i < 10; i++ {
			items = append(items, ghRepoItem{FullName: fmt.Sprintf("org/cap-repo-%d", i), DefaultBranch: "main"})
		}
		_ = json.NewEncoder(w).Encode(ghRepoSearchResp{Items: items})
	})
	mux.HandleFunc("/repos/", func(w http.ResponseWriter, r *http.Request) {
		trimmed := strings.TrimPrefix(r.URL.Path, "/repos/")
		parts := strings.Split(trimmed, "/")
		if len(parts) < 3 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var items []ghContentItem
		for j := 0; j < 20; j++ {
			name := fmt.Sprintf("sub_%02d.txt", j)
			items = append(items, ghContentItem{
				Name:        name,
				Path:        name,
				Type:        "file",
				DownloadURL: fmt.Sprintf("%s/raw/%s/%s", srvURL, parts[1], name),
			})
		}
		_ = json.NewEncoder(w).Encode(items)
	})
	mux.HandleFunc("/raw/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("vless://11111111-1111-1111-1111-111111111111@de.example.net:443?security=tls#%F0%9F%87%A9%F0%9F%87%AA%20DE\n"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	origSearch := githubDiscoverySearchURL
	origContents := githubContentsBaseURL
	githubDiscoverySearchURL = srv.URL + "/search/repositories"
	githubContentsBaseURL = srv.URL
	defer func() {
		githubDiscoverySearchURL = origSearch
		githubContentsBaseURL = origContents
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	disc := DiscoverSubscriptionURLs(ctx, nil, PriorityCountrySourceURLs(), nil, 250)
	if len(disc.URLs) != 180 {
		t.Fatalf("expected probeCap=180 discovered URLs from 200 candidates, got %d", len(disc.URLs))
	}
}

func TestUpdateWorkingSourcesMetadata_DemotesRawOpenProxyDumps(t *testing.T) {
	urls := []string{
		"https://cdn.jsdelivr.net/gh/RioMMO/ProxyFree@main/SOCKS5.txt",
		"https://cdn.jsdelivr.net/gh/barry-far/V2ray-config@main/Splitted-By-Protocol/vless.txt",
	}
	var nodes []ProxyNode
	for i := 0; i < 50; i++ {
		nodes = append(nodes, ProxyNode{
			ID:        fmt.Sprintf("raw_s5_%d", i),
			Protocol:  "socks5",
			Host:      "198.51.100.1",
			Port:      1000 + i,
			SourceURL: urls[0],
		})
	}
	for _, cc := range []string{"DE", "NL", "FR", "JP", "SG"} {
		nodes = append(nodes, ProxyNode{
			ID:          "vless_" + cc,
			Protocol:    "vless",
			Host:        "203.0.113.10",
			Port:        443,
			CountryCode: cc,
			SourceURL:   urls[1],
		})
	}
	out := UpdateWorkingSourcesMetadata(nil, urls, nodes, DiscoveryResult{})
	if len(out) != 2 {
		t.Fatalf("expected 2 sources, got %d", len(out))
	}
	if out[0].URL != urls[1] {
		t.Fatalf("expected curated multi-country vless source first, got %q (nodes=%d) before %q", out[0].URL, out[0].NodeCount, out[1].URL)
	}
}

func TestExpandedGitHubDiscoveryQueries30xAndPruning(t *testing.T) {
	if len(githubDiscoverySearchQueries) < 180 {
		t.Fatalf("expected 30x expanded discovery query list (>= 180), got %d", len(githubDiscoverySearchQueries))
	}
	seen := make(map[string]struct{}, len(githubDiscoverySearchQueries))
	protocolsMatched := map[string]bool{"vless": false, "hysteria2": false, "tuic": false, "anytls": false, "ss2022": false, "xhttp": false}
	for _, q := range githubDiscoverySearchQueries {
		if _, dup := seen[q]; dup {
			t.Fatalf("duplicate discovery query: %q", q)
		}
		seen[q] = struct{}{}
		lq := strings.ToLower(q)
		for k := range protocolsMatched {
			if strings.Contains(lq, k) {
				protocolsMatched[k] = true
			}
		}
	}
	for k, ok := range protocolsMatched {
		if !ok {
			t.Fatalf("expected expanded 30x query catalog to include protocol %q", k)
		}
	}

	existing := []WorkingSource{
		{URL: "https://example.com/dead_404.txt", FailCount: 3, NodeCount: 10},
		{URL: "https://example.com/slow_garbage.txt", FailCount: 0, NodeCount: 50, AvgPingMs: 2200, FastNodeCount: 0, MaxSpeedMbps: 0.2},
	}
	healthyURLs := []string{
		"https://cdn.jsdelivr.net/gh/org/repo1@main/vless.txt",
		"https://cdn.jsdelivr.net/gh/org/repo2@main/hy2.txt",
		"https://cdn.jsdelivr.net/gh/org/repo3@main/tuic.txt",
		"https://cdn.jsdelivr.net/gh/org/repo4@main/trojan.txt",
	}
	var healthyNodes []ProxyNode
	for _, u := range healthyURLs {
		for _, cc := range []string{"DE", "NL", "FR", "US", "FI", "SE", "JP", "GB", "AT", "PL", "CH", "CA"} {
			healthyNodes = append(healthyNodes, ProxyNode{
				ID:          u + "_" + cc,
				Protocol:    "vless",
				Host:        "203.0.113.10",
				Port:        443,
				CountryCode: cc,
				PingMs:      65,
				SpeedMbps:   25.0,
				E2EVerified: true,
				SourceURL:   u,
			})
		}
	}
	// Trigger additional feed rows (> 12 total) so ultra-slow >1200ms garbage is pruned.
	for i := 0; i < 10; i++ {
		u := fmt.Sprintf("https://cdn.jsdelivr.net/gh/org/extra%d@main/sub.txt", i)
		healthyURLs = append(healthyURLs, u)
		healthyNodes = append(healthyNodes, ProxyNode{
			ID: "ex_" + fmt.Sprint(i), Protocol: "vless", Host: "203.0.113.20", Port: 443,
			CountryCode: "DE", PingMs: 80, SpeedMbps: 20.0, E2EVerified: true, SourceURL: u,
		})
	}
	pruned := UpdateWorkingSourcesMetadata(existing, healthyURLs, healthyNodes, DiscoveryResult{})
	for _, ws := range pruned {
		if strings.Contains(ws.URL, "dead_404") || strings.Contains(ws.URL, "slow_garbage") {
			t.Fatalf("expected dead 404 / slow 2200ms junk source to be evicted, still kept %+v", ws)
		}
	}
	if len(pruned) < 4 || pruned[0].FastNodeCount == 0 || pruned[0].MaxSpeedMbps < 15 {
		t.Fatalf("expected top source to carry fast multi-country quality stats, got %+v", pruned[0])
	}
}

func TestParseVlessSecurityFalseAndZeroE2ENoisePruning(t *testing.T) {
	n, err := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@198.51.100.5:2082?type=ws&security=false#DE")
	if err != nil {
		t.Fatalf("ParseVlessURL security=false: %v", err)
	}
	if n.Security != "none" {
		t.Fatalf("expected security=false normalized to \"none\", got %q", n.Security)
	}

	var urls []string
	var nodes []ProxyNode
	for i := 0; i < 6; i++ {
		u := fmt.Sprintf("https://cdn.jsdelivr.net/gh/org/good%d@main/vless.txt", i)
		urls = append(urls, u)
		nodes = append(nodes, ProxyNode{
			ID: "g_" + fmt.Sprint(i), Protocol: "vless", Host: fmt.Sprintf("198.51.100.%d", 10+i), Port: 443,
			CountryCode: "DE", PingMs: 85, E2EVerified: true, SourceURL: u,
		})
	}
	for i := 0; i < 12; i++ {
		u := fmt.Sprintf("https://cdn.jsdelivr.net/gh/org/extra_ok_%d@main/sub.txt", i)
		urls = append(urls, u)
		nodes = append(nodes, ProxyNode{
			ID: "ex_" + fmt.Sprint(i), Protocol: "vless", Host: fmt.Sprintf("203.0.113.%d", 10+i), Port: 443,
			CountryCode: "NL", PingMs: 120, E2EVerified: true, SourceURL: u,
		})
	}
	noiseURL := "https://cdn.jsdelivr.net/gh/org/noise@main/dump.txt"
	existing := []WorkingSource{{URL: noiseURL, FailCount: 0, NodeCount: 2500, E2ECount: 0}}
	out := UpdateWorkingSourcesMetadata(existing, urls, nodes, DiscoveryResult{})
	for _, ws := range out {
		if ws.URL == noiseURL {
			t.Fatalf("expected >=1000-node 0-E2E noise feed pruned when >=6 E2E feeds exist: %+v", ws)
		}
	}
	if len(out) == 0 || out[0].E2ECount == 0 {
		t.Fatalf("expected E2E-yielding source ranked ahead of zero-E2E feeds, got %+v", out)
	}
}
