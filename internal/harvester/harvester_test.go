package harvester

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAllURLParsers(t *testing.T) {
	vlessURL := "vless://8da0029e-6ff3-49cc-8b4d-120432cc6414@de1.example.com:443?security=reality&type=tcp&sni=www.microsoft.com&pbk=ABC123&sid=01ef&fp=chrome#%F0%9F%87%A9%F0%9F%87%AA%20Germany"
	n, err := ParseVlessURL(vlessURL)
	if err != nil {
		t.Fatalf("ParseVlessURL failed: %v", err)
	}
	if n.Protocol != "vless" || n.Port != 443 || n.Security != "reality" || n.PublicKey != "ABC123" || n.CountryCode != "DE" {
		t.Fatalf("unexpected vless node: %+v", n)
	}

	// VMess base64-JSON
	vmessPayload, _ := json.Marshal(map[string]any{
		"add":  "nl1.example.com",
		"port": "443",
		"id":   "f38e591d-d13a-4c30-9763-6be3ad65f3ec",
		"net":  "ws",
		"path": "/ws",
		"host": "cdn.example.com",
		"tls":  "tls",
		"ps":   "🇳🇱 Netherlands-WS",
	})
	vmessB64 := "vmess://" + base64.StdEncoding.EncodeToString(vmessPayload)
	n, err = ParseVmessURL(vmessB64)
	if err != nil {
		t.Fatalf("ParseVmessURL (base64) failed: %v", err)
	}
	if n.Protocol != "vmess" || n.Port != 443 || n.Transport != "ws" || n.CountryCode != "NL" {
		t.Fatalf("unexpected vmess base64 node: %+v", n)
	}

	// VMess URI style
	vmessURI := "vmess://f38e591d-d13a-4c30-9763-6be3ad65f3ec@de.zhou-yufan.com:443?type=tcp&security=tls&sni=de.zhou-yufan.com#%F0%9F%87%A9%F0%9F%87%AA%20DE-VMess-Anchor"
	n, err = ParseVmessURL(vmessURI)
	if err != nil {
		t.Fatalf("ParseVmessURL (URI) failed: %v", err)
	}
	if n.Host != "de.zhou-yufan.com" || n.CountryCode != "DE" {
		t.Fatalf("unexpected vmess URI node: %+v", n)
	}

	// Trojan
	n, err = ParseTrojanURL("trojan://secretpass@fr1.example.com:443?sni=fr1.example.com&fp=firefox#%F0%9F%87%AB%F0%9F%87%B7%20Paris")
	if err != nil {
		t.Fatalf("ParseTrojanURL failed: %v", err)
	}
	if n.Protocol != "trojan" || n.Password != "secretpass" || n.CountryCode != "FR" {
		t.Fatalf("unexpected trojan node: %+v", n)
	}

	// Hysteria2
	n, err = ParseHysteria2URL("hy2://authToken@br1.example.com:8443?sni=br1.example.com&obfs=salamander&obfs-password=obfspw#%F0%9F%87%A7%F0%9F%87%B7%20Brazil")
	if err != nil {
		t.Fatalf("ParseHysteria2URL failed: %v", err)
	}
	if n.Protocol != "hysteria2" || n.Port != 8443 || n.Method != "salamander" || n.CountryCode != "BR" {
		t.Fatalf("unexpected hysteria2 node: %+v", n)
	}

	// Shadowsocks SIP002
	ssUser := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:mysecret"))
	n, err = ParseShadowsocksURL("ss://" + ssUser + "@us1.example.com:8388#%F0%9F%87%BA%F0%9F%87%B8%20US")
	if err != nil {
		t.Fatalf("ParseShadowsocksURL SIP002 failed: %v", err)
	}
	if n.Protocol != "shadowsocks" || n.Method != "aes-256-gcm" || n.Password != "mysecret" || n.CountryCode != "US" {
		t.Fatalf("unexpected ss node: %+v", n)
	}

	// Shadowsocks legacy
	ssLegacy := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:pw123@jp1.example.com:9000"))
	n, err = ParseShadowsocksURL("ss://" + ssLegacy + "#Tokyo")
	if err != nil {
		t.Fatalf("ParseShadowsocksURL legacy failed: %v", err)
	}
	if n.Host != "jp1.example.com" || n.Port != 9000 || n.CountryCode != "JP" {
		t.Fatalf("unexpected legacy ss node: %+v", n)
	}

	// SOCKS5 & HTTP
	n, err = ParseSocks5URL("socks5://user1:pass1@198.51.100.10:1080#Warsaw")
	if err != nil {
		t.Fatalf("ParseSocks5URL failed: %v", err)
	}
	if n.Protocol != "socks5" || n.Username != "user1" || n.Password != "pass1" || n.CountryCode != "PL" {
		t.Fatalf("unexpected socks5 node: %+v", n)
	}

	n, err = ParseHttpProxyURL("http://u:p@198.51.100.20:3128#Finland")
	if err != nil {
		t.Fatalf("ParseHttpProxyURL failed: %v", err)
	}
	if n.Protocol != "http" || n.Port != 3128 || n.CountryCode != "FI" {
		t.Fatalf("unexpected http proxy node: %+v", n)
	}
}

func TestBlacklistAndZeroWhitelistFiltering(t *testing.T) {
	disallowed := []string{
		"vless://11111111-1111-1111-1111-111111111111@ru1.example.com:443#%F0%9F%87%B7%F0%9F%87%BA%20RU",
		"vless://11111111-1111-1111-1111-111111111111@by1.example.com:443#%F0%9F%87%A7%F0%9F%87%BE%20BY",
		"vless://11111111-1111-1111-1111-111111111111@cn1.example.com:443#%F0%9F%87%A8%F0%9F%87%B3%20CN",
		"vless://11111111-1111-1111-1111-111111111111@ir1.example.com:443#%F0%9F%87%AE%F0%9F%87%B7%20IR",
		"vless://11111111-1111-1111-1111-111111111111@kp1.example.com:443#%F0%9F%87%B0%F0%9F%87%B5%20KP",
		"vless://11111111-1111-1111-1111-111111111111@app.streamru9.net:443#DE",
		"vless://11111111-1111-1111-1111-111111111111@4.144.146.21:443#DE",
	}
	for _, line := range disallowed {
		if _, err := ParseProxyLine(line); err == nil {
			t.Fatalf("expected banned/broken node to be rejected: %s", line)
		}
	}

	// Non-priority, non-blacklisted countries (e.g. BR, SI, TR) MUST be allowed (Zero Whitelist).
	allowed := []string{
		"vless://11111111-1111-1111-1111-111111111111@br.example.com:443#%F0%9F%87%A7%F0%9F%87%B7%20Brazil",
		"vless://11111111-1111-1111-1111-111111111111@si.example.com:443#%F0%9F%87%B8%F0%9F%87%AE%20Slovenia",
		"trojan://pass@tr.example.com:443#%F0%9F%87%B9%F0%9F%87%B7%20Turkey",
	}
	for _, line := range allowed {
		if n, err := ParseProxyLine(line); err != nil || n == nil {
			t.Fatalf("zero-whitelist violation: expected %s to be accepted, err=%v", line, err)
		}
	}
}

func TestFetchAllSourcesAndRealPoolFiles(t *testing.T) {
	plainFeed := strings.Join([]string{
		"vless://11111111-1111-1111-1111-111111111111@de.example.com:443#DE",
		"vless://11111111-1111-1111-1111-111111111111@ru.example.ru:443#RU",
		"vless://11111111-1111-1111-1111-111111111111@app.streamru9.net:443#DE",
	}, "\n")
	b64Feed := base64.StdEncoding.EncodeToString([]byte(strings.Join([]string{
		"trojan://pw@br.example.com:443#%F0%9F%87%A7%F0%9F%87%B7%20BR",
		"vless://11111111-1111-1111-1111-111111111111@de.example.com:443#DE", // duplicate
	}, "\n")))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b64" {
			_, _ = w.Write([]byte(b64Feed))
			return
		}
		_, _ = w.Write([]byte(plainFeed))
	}))
	defer srv.Close()

	nodes, err := FetchAllSources(context.Background(), []string{srv.URL + "/plain", srv.URL + "/b64"}, nil)
	if err != nil {
		t.Fatalf("FetchAllSources failed: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 deduplicated non-banned nodes, got %d: %+v", len(nodes), nodes)
	}

	// Verify real repository data files load cleanly (verified_overseas_pool.json may be shipped empty
	// so no plaintext credentials or stale proxy seeds are embedded in installers).
	pool, err := LoadVerifiedPool(filepath.Join("..", "..", "data", "verified_overseas_pool.json"))
	if err != nil {
		t.Fatalf("LoadVerifiedPool failed: %v", err)
	}
	if pool == nil {
		t.Fatal("expected non-nil slice from verified_overseas_pool.json")
	}

	sources, err := LoadWorkingSources(filepath.Join("..", "..", "data", "working_sources.json"))
	if err != nil {
		t.Fatalf("LoadWorkingSources failed: %v", err)
	}
	if len(sources) == 0 {
		t.Fatal("expected non-empty working_sources.json")
	}

	tmpPool := filepath.Join(t.TempDir(), "pool.json")
	if err := SaveVerifiedPool(tmpPool, nodes); err != nil {
		t.Fatalf("SaveVerifiedPool failed: %v", err)
	}
	reloaded, err := LoadVerifiedPool(tmpPool)
	if err != nil || len(reloaded) != len(nodes) {
		t.Fatalf("reloaded pool mismatch: len=%d err=%v", len(reloaded), err)
	}
}

func TestParseSubscriptionBody_BareSocks5AndURLCountryHint(t *testing.T) {
	rawList := "198.51.100.10:1080\n203.0.113.20:10808\n# comment\n"
	parsedSocks := ParseSubscriptionBody([]byte(rawList), "https://cdn.jsdelivr.net/gh/TheSpeedX/PROXY-List@master/socks5.txt")
	if len(parsedSocks) != 2 || parsedSocks[0].Protocol != "socks5" || parsedSocks[1].Port != 10808 {
		t.Fatalf("expected 2 parsed bare SOCKS5 entries, got %+v", parsedSocks)
	}

	countryFeed := "socks5://88.198.10.20:1080\nhttps://88.198.10.21:8443\n"
	parsedDE := ParseSubscriptionBody([]byte(countryFeed), "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/DE/data.txt")
	if len(parsedDE) != 2 || parsedDE[0].CountryCode != "DE" || parsedDE[1].CountryCode != "DE" {
		t.Fatalf("expected provisional DE country hint from /countries/DE/ URL, got %+v", parsedDE)
	}
}

func TestHarvesterParserFixesAndDeduplication(t *testing.T) {
	// Distinct UUIDs/paths on shared CDN host:port must not collide on node ID.
	n1, err := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@cdn.example.com:443?type=ws&path=/a#DE")
	if err != nil {
		t.Fatalf("ParseVlessURL n1: %v", err)
	}
	n2, err := ParseVlessURL("vless://22222222-2222-2222-2222-222222222222@cdn.example.com:443?type=ws&path=/b#DE")
	if err != nil {
		t.Fatalf("ParseVlessURL n2: %v", err)
	}
	if n1.ID == n2.ID {
		t.Fatalf("expected distinct node IDs for same host:port different credentials/paths, got %q", n1.ID)
	}

	// Malformed port must be rejected rather than falling through to default port.
	if _, err := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@badport.example.com:notaport#DE"); err == nil {
		t.Fatal("expected invalid port error")
	}

	// Shadowsocks ?plugin= extraction + percent-decoded password.
	ssNode, err := ParseShadowsocksURL("ss://aes-256-gcm:p%40ss%3Aword@de1.example.com:8388/?plugin=obfs-local%3Bobfs%3Dtls#UK")
	if err != nil {
		t.Fatalf("ParseShadowsocksURL plugin failed: %v", err)
	}
	if ssNode.Password != "p@ss:word" || !strings.Contains(ssNode.Plugin, "obfs-local") || ssNode.CountryCode != "GB" {
		t.Fatalf("unexpected SS parsed node: %+v", ssNode)
	}

	// HTTP proxy ?sni= override + UK -> GB normalization.
	hpNode, err := ParseHttpProxyURL("https://u:p@edge.example.com:443?sni=override.example.com#%F0%9F%87%BA%F0%9F%87%B0%20London")
	if err != nil {
		t.Fatalf("ParseHttpProxyURL failed: %v", err)
	}
	if hpNode.SNI != "override.example.com" || hpNode.CountryCode != "GB" {
		t.Fatalf("unexpected https proxy node: %+v", hpNode)
	}

	// Base64 subscription with leading comment containing https:// AND proxifly /socks5/ bare IP:port list.
	b64WithComment := "# source: https://t.me/example\n" + base64.StdEncoding.EncodeToString([]byte("198.51.100.33:1080\n"))
	parsedProxifly := ParseSubscriptionBody([]byte(b64WithComment), "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt")
	if len(parsedProxifly) != 1 || parsedProxifly[0].Protocol != "socks5" || parsedProxifly[0].Host != "198.51.100.33" {
		t.Fatalf("expected proxifly base64+comment bare socks5 node, got %+v", parsedProxifly)
	}

	// Word-boundary check: "Virus" must not trigger "RU", and canceled FetchAllSources must return ctx error.
	if cc := inferCountryCode("Antibiotic-Virus-Free-Server", "proxy.example.com", ""); cc == "RU" {
		t.Fatalf("false positive country inference on 'Virus': %q", cc)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := FetchAllSources(ctx, []string{"http://127.0.0.1:1/a"}, nil); err == nil {
		t.Fatal("expected error from FetchAllSources with canceled context")
	} else {
		_ = time.Now()
	}
}

func TestProxyNodeCFCleanJSONSerialization(t *testing.T) {
	untested := ProxyNode{ID: "n1", Protocol: "vless", Host: "198.51.100.1", Port: 443}
	rawUntested, err := json.Marshal(untested)
	if err != nil {
		t.Fatalf("marshal untested: %v", err)
	}
	if strings.Contains(string(rawUntested), "cf_clean") {
		t.Fatalf("expected nil CFClean to be omitted from JSON, got %s", string(rawUntested))
	}

	cfTrue := true
	tested := ProxyNode{ID: "n2", Protocol: "vless", Host: "198.51.100.2", Port: 443, CFClean: &cfTrue}
	rawTested, err := json.Marshal(tested)
	if err != nil {
		t.Fatalf("marshal tested: %v", err)
	}
	if !strings.Contains(string(rawTested), `"cf_clean":true`) {
		t.Fatalf("expected cf_clean:true in JSON, got %s", string(rawTested))
	}
	var decoded ProxyNode
	if err := json.Unmarshal(rawTested, &decoded); err != nil {
		t.Fatalf("unmarshal tested: %v", err)
	}
	if decoded.CFClean == nil || !*decoded.CFClean {
		t.Fatalf("expected decoded CFClean=true, got %+v", decoded.CFClean)
	}
}

func TestMatchRemarkCountryCodeAndFlagFastPathParity(t *testing.T) {
	exhaustiveReference := func(remark string) string {
		upperRemark := strings.ToUpper(strings.TrimSpace(remark))
		for _, code := range KnownCountryCodes() {
			matched := strings.Contains(upperRemark, "["+code+"]") ||
				strings.Contains(upperRemark, "("+code+")") ||
				strings.Contains(upperRemark, "| "+code)
			if !matched && !ambiguousBareCountryTokens[code] {
				matched = hasWordToken(upperRemark, code, true)
			}
			if matched {
				if code == "UK" {
					return "GB"
				}
				return code
			}
		}
		return ""
	}

	samples := []string{
		"",
		"simple ascii server",
		"VLESS WS TLS AI SS CF",
		"[SS] Shadow Node",
		"(WS) Worker Node",
		"| AI Node 01",
		"| DE Server",
		"DE Server [US]",
		"US and NL relay",
		"Server (UK) Fast",
		"Server (UK) (UA)",
		"Fast-FI-Node",
		"2026-JP01",
		"node_de_01",
		"Antibiotic-Virus-Free-Server",
		"fr1.cdn.net | PL-Edge",
		"Relay [AT]| RU",
		"🇹🇷 Istanbul Direct",
		"🇩🇪 DE1 | @channel",
		"vless://uuid@de1.example.com:443#mixed%20tag",
		"Proxy (GB) (UK)",
		"Multiple | SE | NL [AU]",
		"ZZ Nonexistent YY",
	}

	for _, sample := range samples {
		want := exhaustiveReference(sample)
		got := MatchRemarkCountryCode(strings.ToUpper(strings.TrimSpace(sample)))
		if got != want {
			t.Fatalf("MatchRemarkCountryCode parity mismatch on %q: got=%q want=%q", sample, got, want)
		}
	}

	if flag := extractFlagCountryCode("prefix 🇩🇪 suffix"); flag != "DE" {
		t.Fatalf("extractFlagCountryCode expected DE, got %q", flag)
	}
	if flag := extractFlagCountryCode("pure ascii text without emoji"); flag != "" {
		t.Fatalf("extractFlagCountryCode expected empty for ASCII, got %q", flag)
	}
}

func TestStrideSampleNodesAndCapPreservesEndpoints(t *testing.T) {
	in := make([]ProxyNode, 5000)
	for i := range in {
		in[i] = ProxyNode{ID: fmt.Sprintf("n_%d", i), Protocol: "vless", Host: "198.51.100.1", Port: 1000 + i}
	}
	sampled := StrideSampleNodes(in, 2500)
	if len(sampled) != 2500 {
		t.Fatalf("expected 2500 stride-sampled nodes, got %d", len(sampled))
	}
	if sampled[0].ID != "n_0" || sampled[len(sampled)-1].ID == "n_0" {
		t.Fatalf("expected evenly distributed stride endpoints, got first=%s last=%s", sampled[0].ID, sampled[len(sampled)-1].ID)
	}
	if unchanged := StrideSampleNodes(in[:100], 2500); len(unchanged) != 100 {
		t.Fatalf("expected small slice preserved unchanged, got %d", len(unchanged))
	}
}
