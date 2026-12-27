package harvester

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/perf"
)

const (
	maxSubscriptionBodyBytes = 3 * 1024 * 1024
	maxNodesPerSourceFeed    = 2500
	maxTotalFetchAllNodes    = 40000
	defaultFetchTimeout      = 9 * time.Second
	defaultFetchConcurrency  = 8
)

// StrideSampleNodes downsamples nodes evenly to at most limit entries without mutating the input slice.
func StrideSampleNodes(nodes []ProxyNode, limit int) []ProxyNode {
	if limit <= 0 || len(nodes) <= limit {
		return nodes
	}
	out := make([]ProxyNode, 0, limit)
	step := float64(len(nodes)) / float64(limit)
	for i := 0; i < limit; i++ {
		idx := int(float64(i) * step)
		if idx >= len(nodes) {
			idx = len(nodes) - 1
		}
		out = append(out, nodes[idx])
	}
	return out
}

// WorkingSource represents a subscription feed entry in data/working_sources.json.
type WorkingSource struct {
	URL           string   `json:"url"`
	LastSuccess   string   `json:"last_success"`
	SuccessCount  int      `json:"success_count"`
	FailCount     int      `json:"fail_count"`
	NodeCount     int      `json:"node_count"`
	E2ECount      int      `json:"e2e_count,omitempty"`
	FastNodeCount int      `json:"fast_node_count,omitempty"`
	AvgPingMs     int      `json:"avg_ping_ms,omitempty"`
	MaxSpeedMbps  float64  `json:"max_speed_mbps,omitempty"`
	Countries     []string `json:"countries"`
}

// DefaultSourceURLs returns curated fallback overseas proxy subscription endpoints.
func DefaultSourceURLs() []string {
	return []string{
		"https://cdn.jsdelivr.net/gh/monosans/proxy-list@main/proxies/socks5.txt",
		"https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/all_valid_proxies.txt",
		"https://cdn.jsdelivr.net/gh/dpangestuw/Free-Proxy@main/All_proxies.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt",
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000&country=all",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/DE/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/NL/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/FR/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/GB/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/US/data.txt",
		"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/JP/data.txt",
		"https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_VLESS_RUS.txt",
		"https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_SS%2BAll_RUS.txt",
		"https://cdn.jsdelivr.net/gh/aviamastersgh/vpn-free-russia@main/verified_configs.txt",
		"https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless_universal.txt",
		"https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/all.txt",
		"https://cdn.jsdelivr.net/gh/barry-far/V2ray-config@main/Splitted-By-Protocol/vless.txt",
		"https://cdn.jsdelivr.net/gh/barry-far/V2ray-config@main/Splitted-By-Protocol/trojan.txt",
		"https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/all_configs.txt",
	}
}

// LoadWorkingSources reads WorkingSource metadata from path (e.g. data/working_sources.json).
func LoadWorkingSources(path string) ([]WorkingSource, error) {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("data", "working_sources.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []WorkingSource{}, nil
		}
		return nil, fmt.Errorf("read working sources %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return []WorkingSource{}, nil
	}
	var list []WorkingSource
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("parse working sources %s: %w", path, err)
	}
	if list == nil {
		list = []WorkingSource{}
	}
	return list, nil
}

func newHTTPClient(dialer func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	dialFn := dialer
	if dialFn == nil {
		d := &net.Dialer{Timeout: defaultFetchTimeout, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}
	return &http.Client{
		Timeout: defaultFetchTimeout,
		Transport: &http.Transport{
			DialContext:           dialFn,
			MaxIdleConns:          32,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   defaultFetchTimeout,
			ResponseHeaderTimeout: defaultFetchTimeout,
		},
	}
}

// FetchSource downloads and parses proxy nodes from a single subscription URL.
// Nodes from RU/BY/CN/IR/KP or known broken hosts are rejected; all other valid nodes are kept.
func FetchSource(ctx context.Context, rawURL string, dialer func(ctx context.Context, network, addr string) (net.Conn, error)) ([]ProxyNode, error) {
	client := newHTTPClient(dialer)
	defer client.CloseIdleConnections()
	return fetchSourceWithClient(ctx, client, rawURL)
}

func fetchSourceWithClient(ctx context.Context, client *http.Client, rawURL string) ([]ProxyNode, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("empty source URL")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultFetchTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request for %s: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", "EwwoNet/"+config.Version)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fetch %s returned HTTP %d", rawURL, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rawURL, err)
	}
	return ParseSubscriptionBody(body, rawURL), nil
}

// FetchAllSources concurrently fetches and aggregates unique valid nodes across all provided URLs.
func FetchAllSources(ctx context.Context, urls []string, dialer func(ctx context.Context, network, addr string) (net.Conn, error)) ([]ProxyNode, error) {
	uniqueURLs := make([]string, 0, len(urls))
	seenURL := make(map[string]struct{}, len(urls))
	for _, u := range urls {
		trimmed := strings.TrimSpace(u)
		if trimmed == "" {
			continue
		}
		if _, ok := seenURL[trimmed]; ok {
			continue
		}
		seenURL[trimmed] = struct{}{}
		uniqueURLs = append(uniqueURLs, trimmed)
	}
	if len(uniqueURLs) == 0 {
		return []ProxyNode{}, nil
	}

	client := newHTTPClient(dialer)
	defer client.CloseIdleConnections()
	workers := perf.Global().FetchConcurrency()
	if workers < defaultFetchConcurrency {
		workers = defaultFetchConcurrency
	}
	if workers > len(uniqueURLs) {
		workers = len(uniqueURLs)
	}
	sem := make(chan struct{}, workers)

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		seenNode = make(map[string]struct{})
		out      []ProxyNode
		errs     int
	)

	for _, u := range uniqueURLs {
		wg.Add(1)
		go func(src string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				mu.Lock()
				errs++
				mu.Unlock()
				return
			}
			defer func() { <-sem }()

			nodes, err := fetchSourceWithClient(ctx, client, src)
			if len(nodes) > maxNodesPerSourceFeed {
				nodes = StrideSampleNodes(nodes, maxNodesPerSourceFeed)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs++
				return
			}
			for _, n := range nodes {
				if len(out) >= maxTotalFetchAllNodes {
					break
				}
				if _, exists := seenNode[n.ID]; exists {
					continue
				}
				seenNode[n.ID] = struct{}{}
				out = append(out, n)
			}
		}(u)
	}
	wg.Wait()

	if out == nil {
		out = []ProxyNode{}
	}
	if len(out) == 0 && errs == len(uniqueURLs) {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		return out, fmt.Errorf("all %d subscription sources failed", len(uniqueURLs))
	}
	return out, nil
}
