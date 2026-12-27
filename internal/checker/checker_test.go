package checker

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
)

func TestCountryHelpersAndZeroWhitelist(t *testing.T) {
	if GetCountryName("DE") != "Германия" || GetCountryName("SI") != "Словения" {
		t.Fatalf("unexpected GetCountryName output")
	}
	if CountryCodeToFlag("DE") != "🇩🇪" || CountryCodeToFlag("") != "🌐" {
		t.Fatalf("unexpected CountryCodeToFlag output")
	}

	c, name, flag := InferCountry("🇸🇮 Slovenia | [*CIDR]", "eu90.cdn77.icu", "")
	if c != "SI" || name != "Словения" || flag != "🇸🇮" {
		t.Fatalf("unexpected InferCountry result: c=%s name=%s flag=%s", c, name, flag)
	}

	// Strictly banned countries and pre-tombstoned hosts
	for _, tc := range []struct {
		code, host, remark string
	}{
		{"RU", "1.2.3.4", "RU"},
		{"BY", "1.2.3.4", "BY"},
		{"CN", "1.2.3.4", "CN"},
		{"IR", "1.2.3.4", "IR"},
		{"KP", "1.2.3.4", "KP"},
		{"DE", "app.streamru9.net", "DE"},
		{"NL", "4.144.146.21", "NL"},
		{"", "node.ru", ""},
	} {
		if !IsBannedNode(tc.code, tc.host, tc.remark) {
			t.Fatalf("expected banned node for %+v", tc)
		}
	}

	for _, banned := range []string{"RU", "BY", "CN", "IR", "KP"} {
		if IsCountryAllowed(banned) {
			t.Fatalf("expected IsCountryAllowed(%s)=false", banned)
		}
	}
	// Non-priority countries worldwide MUST be allowed (Zero Whitelist!)
	for _, okCode := range []string{"DE", "NL", "BR", "SI", "IE", "TR", "IN", "ZA", "AR"} {
		if !IsCountryAllowed(okCode) {
			t.Fatalf("zero-whitelist violation: IsCountryAllowed(%s) returned false", okCode)
		}
		if IsBannedNode(okCode, "good.example.com", okCode) {
			t.Fatalf("zero-whitelist violation: %s should not be banned", okCode)
		}
	}
}

func TestTombstones(t *testing.T) {
	tm := NewTombstoneManager()
	if !tm.IsTombstoned("app.streamru9.net") || !tm.IsTombstoned("4.144.146.21:443") {
		t.Fatal("expected pre-tombstoned endpoints to be active")
	}

	tm.Add("temp.example.com:8443", "timeout", 40*time.Millisecond)
	if !tm.IsTombstoned("temp.example.com") {
		t.Fatal("expected temp.example.com to be tombstoned")
	}
	time.Sleep(60 * time.Millisecond)
	if tm.IsTombstoned("temp.example.com") {
		t.Fatal("expected temp.example.com tombstone to expire")
	}
}

func TestCheckNodesParallelAndSelectTopCountries(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 1 failed: %v", err)
	}
	defer ln1.Close()
	_, p1Str, _ := net.SplitHostPort(ln1.Addr().String())
	p1, _ := strconv.Atoi(p1Str)

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 2 failed: %v", err)
	}
	defer ln2.Close()
	_, p2Str, _ := net.SplitHostPort(ln2.Addr().String())
	p2, _ := strconv.Atoi(p2Str)

	// Closed port for unreachable test
	lnClosed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed failed: %v", err)
	}
	_, pClosedStr, _ := net.SplitHostPort(lnClosed.Addr().String())
	pClosed, _ := strconv.Atoi(pClosedStr)
	_ = lnClosed.Close()

	nodes := []harvester.ProxyNode{
		{ID: "br", Protocol: "vless", Host: "127.0.0.1", Port: p1, CountryCode: "BR"},
		{ID: "de", Protocol: "trojan", Host: "127.0.0.1", Port: p2, CountryCode: "DE"},
		{ID: "dead", Protocol: "vless", Host: "127.0.0.1", Port: pClosed, CountryCode: "NL"},
		{ID: "ru", Protocol: "vless", Host: "127.0.0.1", Port: p1, CountryCode: "RU"},
		{ID: "broken", Protocol: "vless", Host: "app.streamru9.net", Port: 443, CountryCode: "DE"},
	}

	alive := CheckNodesParallel(context.Background(), nodes, 4, time.Second)
	if len(alive) != 2 {
		t.Fatalf("expected 2 alive non-banned nodes, got %d: %+v", len(alive), alive)
	}
	// DE (priority rank 0) must rank ahead of BR (fallback rank 1000), and BR must still be present!
	if alive[0].CountryCode != "DE" || alive[1].CountryCode != "BR" {
		t.Fatalf("unexpected country sort order: %s then %s", alive[0].CountryCode, alive[1].CountryCode)
	}

	top := SelectTopCountries(alive)
	if len(top) != 2 {
		t.Fatalf("expected 2 top countries, got %d", len(top))
	}
	if top[0].CountryCode != "DE" || top[1].CountryCode != "BR" {
		t.Fatalf("unexpected SelectTopCountries order: %+v", top)
	}
	if top[0].BestNode.Port != p2 || top[0].CountryName != "Германия" {
		t.Fatalf("unexpected DE CountrySummary: %+v", top[0])
	}
}

func TestVerifyNodesE2E_FakeOpenTCPTrapVsRealTLS204(t *testing.T) {
	// 1. Fake open-TCP trap: accepts TCP connections and immediately closes (EOF).
	eofLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen eof trap: %v", err)
	}
	defer eofLn.Close()
	go func() {
		for {
			c, err := eofLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	eofPort := eofLn.Addr().(*net.TCPAddr).Port

	// 2. Real TLS HTTP 204 endpoint (trusted via RootCAs, no InsecureSkipVerify).
	tls204Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer tls204Srv.Close()
	tls204Addr := tls204Srv.Listener.Addr().String()
	_, tls204PortStr, _ := net.SplitHostPort(tls204Addr)
	tls204Port, _ := strconv.Atoi(tls204PortStr)

	// 3. TLS HTTP 502 server (real TLS handshake, bad HTTP status -> must fail E2E).
	tls502Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer tls502Srv.Close()
	tls502Addr := tls502Srv.Listener.Addr().String()
	_, tls502PortStr, _ := net.SplitHostPort(tls502Addr)
	tls502Port, _ := strconv.Atoi(tls502PortStr)

	pool := x509.NewCertPool()
	pool.AddCert(tls204Srv.Certificate())
	pool.AddCert(tls502Srv.Certificate())

	targets := []E2EProbeTarget{
		{
			Addr:       "probe.example.com:443",
			ServerName: "example.com",
			HostHeader: "example.com",
			Path:       "/generate_204",
			RootCAs:    pool,
		},
	}

	nodes := []harvester.ProxyNode{
		{ID: "fake_open_tcp_de", Protocol: "vless", Host: "127.0.0.1", Port: eofPort, CountryCode: "DE"},
		{ID: "bad_http_502_fr", Protocol: "vless", Host: "127.0.0.1", Port: tls502Port, CountryCode: "FR"},
		{ID: "real_tls204_sg", Protocol: "vless", Host: "127.0.0.1", Port: tls204Port, CountryCode: "SG"},
		{ID: "banned_ru", Protocol: "vless", Host: "127.0.0.1", Port: tls204Port, CountryCode: "RU"},
	}

	// Prove TCP-only CheckNodesParallel accepts both the fake open-TCP trap and real server!
	tcpAlive := CheckNodesParallel(context.Background(), nodes, 4, time.Second)
	if len(tcpAlive) != 3 {
		t.Fatalf("expected 3 TCP-alive nodes (excluding RU), got %d", len(tcpAlive))
	}

	dialFn := func(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", net.JoinHostPort(node.Host, strconv.Itoa(node.Port)))
	}

	verified := VerifyNodesE2EWithTargets(context.Background(), tcpAlive, dialFn, targets, 4, 2*time.Second)
	if len(verified) != 1 {
		t.Fatalf("expected exactly 1 E2E verified node, got %d: %+v", len(verified), verified)
	}
	if verified[0].ID != "real_tls204_sg" || !verified[0].E2EVerified || !verified[0].IsAlive || verified[0].PingMs < 1 {
		t.Fatalf("unexpected E2E verified node: %+v", verified[0])
	}

	// Combined pool where DE fake open-TCP trap has IsAlive=true, E2EVerified=false, PingMs=1
	// and SG has E2EVerified=true -> SelectBestNode MUST choose SG over DE!
	combined := append([]harvester.ProxyNode{
		{ID: "fake_open_tcp_de", Protocol: "vless", Host: "127.0.0.1", Port: eofPort, CountryCode: "DE", IsAlive: true, E2EVerified: false, PingMs: 1},
	}, verified...)
	best := SelectBestNode(combined, "AUTO")
	if best == nil || best.ID != "real_tls204_sg" {
		t.Fatalf("expected E2EVerified node real_tls204_sg to beat TCP-only DE trap, got %+v", best)
	}

	// Verify VerifyNodesE2E default probe order hits www.gstatic.com:443 then cp.cloudflare.com:443.
	var mu sync.Mutex
	var probedTargets []string
	_, _ = VerifyNodesE2E(context.Background(), []harvester.ProxyNode{
		{ID: "probe_order_de", Protocol: "vless", Host: "127.0.0.1", Port: tls204Port, CountryCode: "DE"},
	}, func(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		mu.Lock()
		probedTargets = append(probedTargets, targetAddr)
		mu.Unlock()
		return nil, net.ErrClosed
	}, 1, time.Second), error(nil)

	if len(probedTargets) != 2 || probedTargets[0] != "www.gstatic.com:443" || probedTargets[1] != "cp.cloudflare.com:443" {
		t.Fatalf("expected default probe targets [www.gstatic.com:443 cp.cloudflare.com:443], got %v", probedTargets)
	}
}

func TestVerifyNodesE2E_FallbackTargetAndSelectBestNodeRanking(t *testing.T) {
	// Primary target returns 503; fallback target returns 200 -> node must pass E2E.
	srvPrimary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srvPrimary.Close()

	srvFallback := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srvFallback.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srvPrimary.Certificate())
	pool.AddCert(srvFallback.Certificate())

	targets := []E2EProbeTarget{
		{Addr: srvPrimary.Listener.Addr().String(), ServerName: "example.com", HostHeader: "example.com", Path: "/generate_204", RootCAs: pool},
		{Addr: srvFallback.Listener.Addr().String(), ServerName: "example.com", HostHeader: "example.com", Path: "/generate_204", RootCAs: pool},
	}

	dialFn := func(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", targetAddr)
	}

	verified := VerifyNodesE2EWithTargets(context.Background(), []harvester.ProxyNode{
		{ID: "fallback_ok_nl", Protocol: "vless", Host: "10.0.0.1", Port: 443, CountryCode: "NL"},
	}, dialFn, targets, 2, 2*time.Second)
	if len(verified) != 1 || !verified[0].E2EVerified {
		t.Fatalf("expected fallback 200 target to verify node, got %+v", verified)
	}

	// Verify SelectBestNode and SelectTopCountries ranking rules:
	// - Blacklist (RU/BY/CN/IR/KP) always rejected even if E2EVerified=true
	// - E2EVerified=true beats unverified TCP-only even across Priority vs Fallback countries
	// - Priority country beats non-priority fallback among E2EVerified=true nodes
	candidates := []harvester.ProxyNode{
		{ID: "ru_e2e", Protocol: "vless", Host: "ru.example.com", Port: 443, CountryCode: "RU", IsAlive: true, E2EVerified: true, PingMs: 1},
		{ID: "de_tcp", Protocol: "vless", Host: "de-trap.example.com", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: false, PingMs: 2},
		{ID: "br_e2e", Protocol: "vless", Host: "br.example.com", Port: 443, CountryCode: "BR", IsAlive: true, E2EVerified: true, PingMs: 15},
		{ID: "nl_e2e", Protocol: "vless", Host: "nl.example.com", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 40},
	}

	best := SelectBestNode(candidates, "AUTO")
	if best == nil || best.ID != "nl_e2e" {
		t.Fatalf("expected nl_e2e (E2EVerified + Priority NL), got %+v", best)
	}

	// If no priority country is E2EVerified, verified fallback BR beats unverified TCP-only DE!
	bestNoPriorityE2E := SelectBestNode(candidates[:3], "AUTO")
	if bestNoPriorityE2E == nil || bestNoPriorityE2E.ID != "br_e2e" {
		t.Fatalf("expected br_e2e (E2EVerified fallback) to beat unverified DE trap, got %+v", bestNoPriorityE2E)
	}

	top := SelectTopCountries(candidates)
	if len(top) != 3 || top[0].CountryCode != "NL" || top[1].CountryCode != "BR" || top[2].CountryCode != "DE" {
		t.Fatalf("unexpected SelectTopCountries ranking with E2EVerified: %+v", top)
	}
}

func TestCheckNodesParallelWithDialerUsesCustomDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	var mu sync.Mutex
	dialed := make(map[string]int)
	customDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialed[addr]++
		mu.Unlock()
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
	}

	nodes := []harvester.ProxyNode{
		{ID: "dialer_us", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "US"},
		{ID: "banned_ru", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "RU"},
	}

	alive := CheckNodesParallelWithDialer(context.Background(), nodes, 4, time.Second, customDial)
	if len(alive) != 1 || alive[0].ID != "dialer_us" || alive[0].PingMs < 1 {
		t.Fatalf("expected only dialer_us alive with PingMs>=1, got %+v", alive)
	}

	mu.Lock()
	usHits := dialed["198.51.100.1:443"]
	ruHits := dialed["198.51.100.2:443"]
	mu.Unlock()
	if usHits != 1 || ruHits != 0 {
		t.Fatalf("unexpected dialed counts: us=%d (want 1), ru=%d (want 0)", usHits, ruHits)
	}
}

func TestVerifyNodesE2EWithGeoOverwritesFakeCountryAndRejectsBanned(t *testing.T) {
	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tls204.Certificate())
	targets := []E2EProbeTarget{
		{
			Addr:       tls204.Listener.Addr().String(),
			ServerName: "example.com",
			HostHeader: "example.com",
			Path:       "/generate_204",
			RootCAs:    pool,
		},
	}

	// Mock GeoIP servers returning DE for port 10001 (tagged HK) and CN (banned) for port 10002 (tagged US).
	geoDE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"88.198.10.20","country":"DE"}`))
	}))
	defer geoDE.Close()

	geoCN := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"223.5.5.5","country":"CN"}`))
	}))
	defer geoCN.Close()

	dialFn := func(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 2 * time.Second}
		if targetAddr == tls204.Listener.Addr().String() {
			return d.DialContext(ctx, "tcp", targetAddr)
		}
		if node.Port == 10002 {
			return d.DialContext(ctx, "tcp", geoCN.Listener.Addr().String())
		}
		return d.DialContext(ctx, "tcp", geoDE.Listener.Addr().String())
	}

	nodes := []harvester.ProxyNode{
		{ID: "fake_hk_actually_de", Protocol: "vless", Host: "198.51.100.10", Port: 10001, CountryCode: "HK", CountryName: "Гонконг", Flag: "🇭🇰"},
		{ID: "fake_us_actually_cn", Protocol: "vless", Host: "198.51.100.11", Port: 10002, CountryCode: "US", CountryName: "США", Flag: "🇺🇸"},
	}

	verified := VerifyNodesE2EWithGeo(
		context.Background(),
		nodes,
		dialFn,
		targets,
		[]string{geoDE.URL},
		4,
		3*time.Second,
	)

	if len(verified) != 1 {
		t.Fatalf("expected fake US (actually CN) rejected and 1 node verified, got %d (%+v)", len(verified), verified)
	}
	got := verified[0]
	if got.ID != "fake_hk_actually_de" || got.CountryCode != "DE" || got.CountryName != "Германия" || got.EgressIP != "88.198.10.20" {
		t.Fatalf("expected GeoIP overwrite HK->DE/88.198.10.20, got %+v", got)
	}
}

func TestParseGeoIPJSON_CloudflareTrace(t *testing.T) {
	trace := "fl=29f1\nh=cloudflare.com\nip=203.0.113.45\nts=1700000000\nloc=uk\ntls=TLSv1.3\n"
	ip, cc, err := ParseGeoIPJSON([]byte(trace))
	if err != nil {
		t.Fatalf("ParseGeoIPJSON failed on trace payload: %v", err)
	}
	if ip != "203.0.113.45" || cc != "GB" {
		t.Fatalf("expected (203.0.113.45, GB), got (%q, %q)", ip, cc)
	}
}

func TestCheckerRegressionGuards(t *testing.T) {
	// 1. Word-boundary & UK -> GB normalization.
	if cc, _, _ := InferCountry("Romania Fast Server", "ro.example.com", ""); cc == "OM" {
		t.Fatalf("expected Romania not to false-match OM, got %q", cc)
	}
	if IsBannedNode("DE", "good.example.com", "Old-RU-Label") {
		t.Fatal("expected resolved DE countryCode not to be banned by remark alone")
	}

	// 2. Permanent tombstones must survive timed Add().
	tm := NewTombstoneManager()
	tm.Add("app.streamru9.net", "transient", 10*time.Millisecond)
	time.Sleep(25 * time.Millisecond)
	if !tm.IsTombstoned("app.streamru9.net") {
		t.Fatal("expected permanent tombstone not to be overwritten by temporary TTL")
	}

	// 3. Hysteria2 survives TCP CheckNodesParallelWithDialer with honest PingMs==0.
	hy2Alive := CheckNodesParallelWithDialer(context.Background(), []harvester.ProxyNode{
		{ID: "hy2_de", Protocol: "hysteria2", Host: "198.51.100.5", Port: 443, CountryCode: "DE"},
	}, 2, time.Second, func(ctx context.Context, network, addr string) (net.Conn, error) {
		t.Fatal("did not expect TCP dial for QUIC/hysteria2 node")
		return nil, nil
	})
	if len(hy2Alive) != 1 || !hy2Alive[0].IsAlive || hy2Alive[0].PingMs != 0 {
		t.Fatalf("expected hy2 alive with PingMs==0, got %+v", hy2Alive)
	}

	// 4. ParseGeoIPJSON rejects ip-api.com fail status.
	if _, _, err := ParseGeoIPJSON([]byte(`{"status":"fail","message":"reserved range","query":"127.0.0.1"}`)); err == nil {
		t.Fatal("expected ParseGeoIPJSON to reject status=fail")
	}

	// 5. SelectTopCountries sorts BestPingMs == 0 AFTER measured PingMs > 0, and slow >1500ms Priority loses to fast <800ms.
	top := SelectTopCountries([]harvester.ProxyNode{
		{ID: "de_unmeasured", Protocol: "hysteria2", Host: "1.1.1.1", Port: 443, CountryCode: "DE", IsAlive: true, PingMs: 0},
		{ID: "de_measured", Protocol: "vless", Host: "1.1.1.2", Port: 443, CountryCode: "DE", IsAlive: true, PingMs: 45},
		{ID: "nl_zero", Protocol: "hysteria2", Host: "1.1.1.3", Port: 443, CountryCode: "NL", IsAlive: true, PingMs: 0},
	})
	if len(top) != 2 || top[0].BestPingMs != 45 {
		t.Fatalf("expected DE measured ping 45 first, got %+v", top)
	}
	bestFast := SelectBestNode([]harvester.ProxyNode{
		{ID: "de_slow", Protocol: "vless", Host: "1.1.1.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 2100},
		{ID: "sg_fast", Protocol: "vless", Host: "1.1.1.2", Port: 443, CountryCode: "SG", IsAlive: true, E2EVerified: true, PingMs: 45},
	}, "AUTO")
	if bestFast == nil || bestFast.ID != "sg_fast" {
		t.Fatalf("expected fast 45ms SG node to beat slow 2100ms DE node, got %+v", bestFast)
	}

	// 6. VerifyNodesE2EWithGeoTracked rejects node when GeoIP fails and tracks only probed nodes.
	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tls204.Certificate())
	failGeo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer failGeo.Close()
	targets := []E2EProbeTarget{{Addr: tls204.Listener.Addr().String(), ServerName: "example.com", HostHeader: "example.com", Path: "/generate_204", RootCAs: pool}}
	dialFn := func(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		var d net.Dialer
		if targetAddr == tls204.Listener.Addr().String() {
			return d.DialContext(ctx, "tcp", targetAddr)
		}
		return d.DialContext(ctx, "tcp", strings.TrimPrefix(failGeo.URL, "http://"))
	}
	verified, attempted := VerifyNodesE2EWithGeoTracked(context.Background(), []harvester.ProxyNode{
		{ID: "geo_fail_node", Protocol: "vless", Host: "198.51.100.99", Port: 443, CountryCode: "DE"},
	}, dialFn, targets, []string{failGeo.URL}, 1, 2*time.Second)
	if len(verified) != 0 {
		t.Fatalf("expected node failing all GeoIP mirrors not to be marked E2EVerified, got %+v", verified)
	}
	if _, ok := attempted["geo_fail_node"]; !ok {
		t.Fatalf("expected geo_fail_node in attemptedKeys, got %v", attempted)
	}
}

func newTestAntigravityTLSServer(t *testing.T, handler http.HandlerFunc) (addr string, pool *x509.CertPool, closeFn func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: antigravityProbeServerName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{antigravityProbeServerName},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	srv.StartTLS()
	return srv.Listener.Addr().String(), pool, srv.Close
}

func TestProbeNodeAIEndpoint(t *testing.T) {
	node := harvester.ProxyNode{ID: "us_1", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "US"}

	// 1. Live allowed exit returns HTTP 404 (or 200) -> ProbeNodeAIEndpoint returns nil and dials exact target.
	var dialedTargets []string
	addr404, pool404, close404 := newTestAntigravityTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not Found"}}`))
	})
	defer close404()

	dialTo := func(srvAddr string) E2EDialFunc {
		return func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
			dialedTargets = append(dialedTargets, targetAddr)
			var d net.Dialer
			return d.DialContext(ctx, "tcp", srvAddr)
		}
	}

	if err := probeNodeAIEndpoint(context.Background(), node, dialTo(addr404), 2*time.Second, pool404); err != nil {
		t.Fatalf("expected HTTP 404 from daily-cloudcode-pa to pass AI probe, got err=%v", err)
	}
	if len(dialedTargets) != 1 || dialedTargets[0] != "daily-cloudcode-pa.googleapis.com:443" {
		t.Fatalf("expected dial to daily-cloudcode-pa.googleapis.com:443, got %v", dialedTargets)
	}

	// 2. Public ProbeNodeAIEndpoint rejects untrusted/self-signed TLS cert (no InsecureSkipVerify).
	if err := ProbeNodeAIEndpoint(context.Background(), node, dialTo(addr404), 2*time.Second); err == nil {
		t.Fatal("expected ProbeNodeAIEndpoint to reject untrusted TLS certificate")
	}

	// 3. HTTP 403 / 451 and geo-block body markers MUST fail.
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"http_403", http.StatusForbidden, `{"error":"forbidden"}`},
		{"http_451", http.StatusUnavailableForLegalReasons, `{"error":"legal"}`},
		{"body_location_unsupported", http.StatusBadRequest, `User location is not supported for the API use.`},
		{"body_location_not_eligible", http.StatusOK, `{"reason":"LOCATION_NOT_ELIGIBLE"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, pool, closeFn := newTestAntigravityTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			defer closeFn()
			if err := probeNodeAIEndpoint(context.Background(), node, dialTo(addr), 2*time.Second, pool); err == nil {
				t.Fatalf("expected AI probe failure for %s", tc.name)
			}
		})
	}

	// 4. Dial error and timeout MUST fail cleanly.
	if err := ProbeNodeAIEndpoint(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return nil, errors.New("dial refused")
	}, 2*time.Second); err == nil {
		t.Fatal("expected dial error from ProbeNodeAIEndpoint")
	}

	slowAddr, slowPool, closeSlow := newTestAntigravityTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(500 * time.Millisecond):
		}
	})
	defer closeSlow()
	if err := probeNodeAIEndpoint(context.Background(), node, dialTo(slowAddr), 80*time.Millisecond, slowPool); err == nil {
		t.Fatal("expected timeout error from ProbeNodeAIEndpoint")
	}
}

func TestAntigravityCountryNamesAndTokenGuard(t *testing.T) {
	if got := GetCountryName("NE"); got != "Нигер" {
		t.Fatalf("expected GetCountryName(NE) = Нигер, got %q", got)
	}
	for _, cc := range []string{
		"AG", "AI", "AO", "AQ", "AS", "AW", "BB", "BF", "BI", "BJ", "BL", "BM", "BN", "BQ", "BS", "BT", "BW", "BZ",
		"CC", "CD", "CF", "CG", "CI", "CK", "CM", "CV", "CW", "CX", "DJ", "DM", "DZ", "EH", "ER", "ET", "FJ", "FK",
		"FM", "FO", "GA", "GD", "GG", "GH", "GI", "GL", "GM", "GN", "GQ", "GS", "GU", "GW", "GY", "HM", "HN", "HT",
		"IM", "IO", "JE", "JM", "KI", "KM", "KN", "KY", "LB", "LC", "LR", "LS", "LY", "MG", "MH", "ML", "MP", "MR",
		"MS", "MU", "MV", "MW", "MZ", "NA", "NC", "NE", "NF", "NI", "NR", "NU", "PG", "PM", "PN", "PS", "PW", "RW",
		"SB", "SC", "SD", "SH", "SL", "SN", "SO", "SR", "SS", "ST", "SZ", "TC", "TD", "TG", "TK", "TL", "TO", "TT",
		"TV", "UG", "VC", "VG", "VI", "VU", "WF", "WS", "XK", "YE", "ZM", "ZW",
	} {
		name := GetCountryName(cc)
		if name == "" || name == "Зарубежный узел" || name == "Неизвестно" {
			t.Fatalf("expected localized Russian country name for %s, got %q", cc, name)
		}
	}

	// Tech tokens like WS/SS/CF/AI must not match bare, while [WS] still matches.
	if cc, _, _ := InferCountry("VLESS-WS-CF-TLS", "cdn.example.com", ""); cc != "" {
		t.Fatalf("expected tech remark not to infer fake country, got %q", cc)
	}
	if cc, _, _ := InferCountry("[WS] Apia Relay", "ws1.example.com", ""); cc != "WS" {
		t.Fatalf("expected explicit [WS] tag to infer WS, got %q", cc)
	}
}

func newTestTLSCertForHosts(t *testing.T, hosts []string, handler http.HandlerFunc) (addr string, pool *x509.CertPool, closeFn func()) {
	t.Helper()
	return newTestTLSCertServer(t, hosts, false, handler)
}

func newTestTLSCertServer(t *testing.T, hosts []string, enableHTTP2 bool, handler http.HandlerFunc) (addr string, pool *x509.CertPool, closeFn func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hosts[0]},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              hosts,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(handler)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	if enableHTTP2 {
		srv.EnableHTTP2 = true
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	}
	srv.TLS = tlsCfg
	srv.StartTLS()
	return srv.Listener.Addr().String(), pool, srv.Close
}

func TestProbeNodeCloudflareClean(t *testing.T) {
	node := harvester.ProxyNode{ID: "de_1", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "DE"}

	// 1. Both www.cloudflare.com/cdn-cgi/trace and claude.ai/cdn-cgi/trace return clean 200 OK -> passes.
	var dialedMu sync.Mutex
	var dialed []string
	okAddr, okPool, closeOK := newTestTLSCertForHosts(t, []string{"www.cloudflare.com", "claude.ai"}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/trace" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fl=12f34\nh=" + r.Host + "\nip=198.51.100.2\nloc=DE\n"))
	})
	defer closeOK()

	dialTo := func(srvAddr string) E2EDialFunc {
		return func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
			dialedMu.Lock()
			dialed = append(dialed, targetAddr)
			dialedMu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, "tcp", srvAddr)
		}
	}

	if err := probeNodeCloudflareCleanWithTargets(context.Background(), node, dialTo(okAddr), 3*time.Second, defaultCloudflareCleanTargets, okPool); err != nil {
		t.Fatalf("expected clean cdn-cgi/trace responses to pass, got err=%v", err)
	}
	if len(dialed) != 2 || dialed[0] != "www.cloudflare.com:443" || dialed[1] != "claude.ai:443" {
		t.Fatalf("expected dials to www.cloudflare.com:443 and claude.ai:443, got %v", dialed)
	}

	// 2. Public ProbeNodeCloudflareClean rejects untrusted self-signed cert (no InsecureSkipVerify).
	if err := ProbeNodeCloudflareClean(context.Background(), node, dialTo(okAddr), 2*time.Second); err == nil {
		t.Fatal("expected ProbeNodeCloudflareClean to reject untrusted TLS cert")
	}

	// 3. Reject 403, 429, 503, cf-mitigated: challenge, and challenge/block body markers.
	badCases := []struct {
		name      string
		status    int
		mitigated string
		body      string
	}{
		{"http_403", http.StatusForbidden, "", "forbidden"},
		{"http_429", http.StatusTooManyRequests, "", "rate limited"},
		{"http_503", http.StatusServiceUnavailable, "", "unavailable"},
		{"cf_mitigated_challenge", http.StatusOK, "challenge", "fl=1\n"},
		{"body_just_a_moment", http.StatusOK, "", "<html><title>Just a moment...</title></html>"},
		{"body_attention_required", http.StatusOK, "", "<html>Attention Required! | Cloudflare</html>"},
		{"body_access_denied", http.StatusOK, "", "Error 1020: Access denied"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.mitigated != "" {
					w.Header().Set("Cf-Mitigated", tc.mitigated)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			pool := x509.NewCertPool()
			pool.AddCert(srv.Certificate())
			targets := []string{srv.URL + "/cdn-cgi/trace"}
			dial := func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", targetAddr)
			}
			err := probeNodeCloudflareCleanWithTargets(context.Background(), node, dial, 2*time.Second, targets, pool)
			if err == nil {
				t.Fatalf("expected ProbeNodeCloudflareClean failure for %s", tc.name)
			}
			if !errors.Is(err, ErrCloudflareBlocked) {
				t.Fatalf("expected ErrCloudflareBlocked for %s, got %v", tc.name, err)
			}
		})
	}

	// 4. Reject if first target passes 200 OK but second target (claude.ai) returns cf-mitigated: challenge.
	mixedAddr, mixedPool, closeMixed := newTestTLSCertForHosts(t, []string{"www.cloudflare.com", "claude.ai"}, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Host, "claude.ai") {
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Just a moment..."))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ip=198.51.100.2\nloc=DE\n"))
	})
	defer closeMixed()
	if err := probeNodeCloudflareCleanWithTargets(context.Background(), node, dialTo(mixedAddr), 2*time.Second, defaultCloudflareCleanTargets, mixedPool); err == nil {
		t.Fatal("expected failure when claude.ai challenges even though cloudflare.com succeeded")
	}
}

func TestCheckerSpeedTierAndZeroOutageFallback(t *testing.T) {
	// Nodes >= 15 Mbps must beat slow/unmeasured nodes in the same latency & country tier,
	// while sub-15 Mbps nodes MUST still be returned when no 15+ Mbps node exists (zero outage).
	fastDE := harvester.ProxyNode{ID: "de_18mbps", Protocol: "vless", Host: "1.1.1.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 90, SpeedMbps: 18.4}
	slowDE := harvester.ProxyNode{ID: "de_2mbps", Protocol: "vless", Host: "1.1.1.2", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 35, SpeedMbps: 2.1}
	unmeasuredDE := harvester.ProxyNode{ID: "de_unmeasured", Protocol: "vless", Host: "1.1.1.3", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25, SpeedMbps: 0}

	best := SelectBestNode([]harvester.ProxyNode{slowDE, unmeasuredDE, fastDE}, "AUTO")
	if best == nil || best.ID != "de_18mbps" {
		t.Fatalf("expected 18.4 Mbps node to win speed tier ranking, got %+v", best)
	}

	medDE := harvester.ProxyNode{ID: "de_8mbps", Protocol: "vless", Host: "1.1.1.4", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 120, SpeedMbps: 8.5}
	fallback := SelectBestNode([]harvester.ProxyNode{slowDE, medDE}, "AUTO")
	if fallback == nil || fallback.ID != "de_8mbps" {
		t.Fatalf("expected graceful fallback to 8.5 Mbps node when zero >=15 Mbps exist, got %+v", fallback)
	}

	onlySlow := SelectBestNode([]harvester.ProxyNode{slowDE}, "AUTO")
	if onlySlow == nil || onlySlow.ID != "de_2mbps" {
		t.Fatalf("expected zero-outage fallback to slow node instead of nil, got %+v", onlySlow)
	}
}

func TestResolveNodeEgressGeoAndE2EHedgedRaceRescuesHungPrimary(t *testing.T) {
	// Simulate stalled primary GeoIP (sleeps 1800ms) while backup GeoIP responds immediately.
	// Hedged 300ms stagger MUST resolve cleanly in < 1200ms without waiting 1800ms.
	hungGeo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(1800 * time.Millisecond):
			_, _ = w.Write([]byte(`{"ip":"1.1.1.1","country":"US"}`))
		case <-r.Context().Done():
		}
	}))
	defer hungGeo.Close()

	fastGeo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"89.163.1.2","country":"DE"}`))
	}))
	defer fastGeo.Close()

	dial := func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", targetAddr)
	}
	node := harvester.ProxyNode{ID: "de_hedge_test", Protocol: "vless", Host: "198.51.100.5", Port: 443}
	start := time.Now()
	ip, cc, err := ResolveNodeEgressGeo(context.Background(), node, dial, []string{hungGeo.URL, fastGeo.URL})
	elapsed := time.Since(start)
	if err != nil || cc != "DE" || ip != "89.163.1.2" {
		t.Fatalf("ResolveNodeEgressGeo hedged race failed: ip=%q cc=%q err=%v", ip, cc, err)
	}
	if elapsed >= 1300*time.Millisecond {
		t.Fatalf("expected hedged GeoIP race to beat stalled primary in <1300ms, took %v", elapsed)
	}
}

func TestCheckerLatencyTierBoundaries(t *testing.T) {
	cases := []struct {
		pingMs int
		want   int
	}{
		{-10, 3},
		{0, 3},
		{1, 0},
		{250, 0},
		{config.TargetMaxPingMs, 0},     // 300ms -> Tier 0
		{config.TargetMaxPingMs + 1, 1}, // 301ms -> Tier 1
		{354, 1},
		{600, 1},
		{601, 2},
		{700, 2},
		{config.SoftMaxFallbackPingMs, 2},     // 1200ms -> Tier 2
		{config.SoftMaxFallbackPingMs + 1, 3}, // 1201ms -> Tier 3
		{1500, 3},
	}
	for _, tc := range cases {
		if got := checkerLatencyTier(tc.pingMs); got != tc.want {
			t.Fatalf("checkerLatencyTier(%d) = %d, want %d", tc.pingMs, got, tc.want)
		}
	}

	// 250ms (Tier 0, even non-priority SG) MUST beat 354ms (Tier 1, Priority DE).
	fastSG := harvester.ProxyNode{ID: "sg_250", Protocol: "vless", Host: "1.1.1.1", Port: 443, CountryCode: "SG", IsAlive: true, E2EVerified: true, PingMs: 250, SpeedMbps: 10}
	slowerDE := harvester.ProxyNode{ID: "de_354", Protocol: "vless", Host: "1.1.1.2", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 354, SpeedMbps: 50}
	best := SelectBestNode([]harvester.ProxyNode{slowerDE, fastSG}, "AUTO")
	if best == nil || best.ID != "sg_250" {
		t.Fatalf("expected 250ms Tier 0 node to beat 354ms Tier 1 node, got %+v", best)
	}

	// Exact boundary 300ms (Tier 0) beats 301ms (Tier 1); 600ms (Tier 1) beats 700ms (Tier 2); 1200ms (Tier 2) beats 1500ms (Tier 3).
	n300 := harvester.ProxyNode{ID: "n300", Protocol: "vless", Host: "1.1.1.3", Port: 443, CountryCode: "SG", IsAlive: true, E2EVerified: true, PingMs: 300}
	n301 := harvester.ProxyNode{ID: "n301", Protocol: "vless", Host: "1.1.1.4", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 301}
	if b := SelectBestNode([]harvester.ProxyNode{n301, n300}, "AUTO"); b == nil || b.ID != "n300" {
		t.Fatalf("expected 300ms Tier 0 to beat 301ms Tier 1, got %+v", b)
	}

	n600 := harvester.ProxyNode{ID: "n600", Protocol: "vless", Host: "1.1.1.5", Port: 443, CountryCode: "SG", IsAlive: true, E2EVerified: true, PingMs: 600}
	n700 := harvester.ProxyNode{ID: "n700", Protocol: "vless", Host: "1.1.1.6", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 700}
	if b := SelectBestNode([]harvester.ProxyNode{n700, n600}, "AUTO"); b == nil || b.ID != "n600" {
		t.Fatalf("expected 600ms Tier 1 to beat 700ms Tier 2, got %+v", b)
	}

	n1200 := harvester.ProxyNode{ID: "n1200", Protocol: "vless", Host: "1.1.1.7", Port: 443, CountryCode: "SG", IsAlive: true, E2EVerified: true, PingMs: 1200}
	n1500 := harvester.ProxyNode{ID: "n1500", Protocol: "vless", Host: "1.1.1.8", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 1500}
	if b := SelectBestNode([]harvester.ProxyNode{n1500, n1200}, "AUTO"); b == nil || b.ID != "n1200" {
		t.Fatalf("expected 1200ms Tier 2 to beat 1500ms Tier 3, got %+v", b)
	}
}

func newTestHTTP2TLSCertForHosts(t *testing.T, hosts []string, handler http.HandlerFunc) (addr string, pool *x509.CertPool, closeFn func()) {
	t.Helper()
	return newTestTLSCertServer(t, hosts, true, handler)
}

func TestProbeNodeAIEndpointTargets_HTTP2AndStreamDurability(t *testing.T) {
	node := harvester.ProxyNode{ID: "de_ai_h2", Protocol: "vless", Host: "198.51.100.7", Port: 443, CountryCode: "DE"}
	hosts := []string{"cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com"}

	t.Run("multi_target_h2_reused_connection", func(t *testing.T) {
		var (
			mu            sync.Mutex
			dialedTargets []string
			hostHits      = make(map[string]int)
			protoErr      string
		)

		addr, pool, closeFn := newTestHTTP2TLSCertForHosts(t, hosts, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			if r.ProtoMajor != 2 && protoErr == "" {
				protoErr = r.Proto
			}
			hostHits[r.Host]++
			mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not Found"}}`))
		})
		defer closeFn()

		dialFn := func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
			mu.Lock()
			dialedTargets = append(dialedTargets, targetAddr)
			mu.Unlock()
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		}

		if err := probeNodeAIEndpointTargets(context.Background(), node, dialFn, 3*time.Second, defaultAntigravityProbeTargets, pool); err != nil {
			t.Fatalf("expected multi-target HTTP/2 AI probe to succeed, got err=%v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if protoErr != "" {
			t.Fatalf("expected HTTP/2 (ProtoMajor==2) on all AI probe requests, saw %q", protoErr)
		}
		if len(dialedTargets) != 3 ||
			dialedTargets[0] != "cloudcode-pa.googleapis.com:443" ||
			dialedTargets[1] != "daily-cloudcode-pa.googleapis.com:443" ||
			dialedTargets[2] != "aicode.googleapis.com:443" {
			t.Fatalf("expected exactly 1 dial per target [cloudcode-pa:443 daily-cloudcode-pa:443 aicode:443], got %v", dialedTargets)
		}
		if hostHits["cloudcode-pa.googleapis.com"] != 2 ||
			hostHits["daily-cloudcode-pa.googleapis.com"] != 2 ||
			hostHits["aicode.googleapis.com"] != 2 {
			t.Fatalf("expected 2 requests per target over reused HTTP/2 connections, got %+v", hostHits)
		}
	})

	t.Run("rejects_aicode_h2_stream_eof_drop", func(t *testing.T) {
		addr, pool, closeFn := newTestHTTP2TLSCertForHosts(t, hosts, func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "aicode.googleapis.com" {
				panic(http.ErrAbortHandler)
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not Found"}}`))
		})
		defer closeFn()

		dialFn := func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		}

		if err := probeNodeAIEndpointTargets(context.Background(), node, dialFn, 3*time.Second, defaultAntigravityProbeTargets, pool); err == nil {
			t.Fatal("expected probeNodeAIEndpointTargets to fail when aicode.googleapis.com drops with stream EOF/RST")
		}
	})

	t.Run("rejects_second_request_h2_stream_eof_drop", func(t *testing.T) {
		var reqNum atomic.Int32
		addr, pool, closeFn := newTestHTTP2TLSCertForHosts(t, hosts, func(w http.ResponseWriter, r *http.Request) {
			if reqNum.Add(1) == 2 {
				panic(http.ErrAbortHandler)
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not Found"}}`))
		})
		defer closeFn()

		dialFn := func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		}

		if err := probeNodeAIEndpointTargets(context.Background(), node, dialFn, 3*time.Second, defaultAntigravityProbeTargets, pool); err == nil {
			t.Fatal("expected probeNodeAIEndpointTargets to fail when 2nd HTTP/2 request drops with stream EOF/RST")
		}
	})

	t.Run("rejects_dropped_connection_between_requests", func(t *testing.T) {
		addr, pool, closeFn := newTestTLSCertForHosts(t, hosts, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not Found"}}`))
		})
		defer closeFn()

		dialFn := func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		}

		if err := probeNodeAIEndpointTargets(context.Background(), node, dialFn, 3*time.Second, []string{"https://daily-cloudcode-pa.googleapis.com:443/"}, pool); err == nil {
			t.Fatal("expected probeNodeAIEndpointTargets to reject connection that closed after 1st request")
		}
	})

	t.Run("rejects_second_target_geo_block", func(t *testing.T) {
		addr, pool, closeFn := newTestHTTP2TLSCertForHosts(t, hosts, func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "daily-cloudcode-pa.googleapis.com" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not Found"}}`))
		})
		defer closeFn()

		dialFn := func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		}

		if err := probeNodeAIEndpointTargets(context.Background(), node, dialFn, 3*time.Second, defaultAntigravityProbeTargets, pool); err == nil {
			t.Fatal("expected probeNodeAIEndpointTargets to fail when second target returns HTTP 403")
		}
	})
}

func TestVerifyNodesLayeredWithGeoTracked_BrowserFallbackAndBlacklist(t *testing.T) {
	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tls204.Certificate())
	targets := []E2EProbeTarget{
		{
			Addr:       tls204.Listener.Addr().String(),
			ServerName: "example.com",
			HostHeader: "example.com",
			Path:       "/generate_204",
			RootCAs:    pool,
		},
	}

	failGeo502 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer failGeo502.Close()

	okGeoDE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"88.198.10.21","country":"DE"}`))
	}))
	defer okGeoDE.Close()

	dialFn := func(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		var d net.Dialer
		if targetAddr == tls204.Listener.Addr().String() {
			return d.DialContext(ctx, "tcp", targetAddr)
		}
		if node.ID == "de_full_e2e" {
			return d.DialContext(ctx, "tcp", strings.TrimPrefix(okGeoDE.URL, "http://"))
		}
		return d.DialContext(ctx, "tcp", strings.TrimPrefix(failGeo502.URL, "http://"))
	}

	nodes := []harvester.ProxyNode{
		{ID: "de_geo_502", Protocol: "vless", Host: "198.51.100.10", Port: 443, CountryCode: "DE", Remark: "DE-Fast"},
		{ID: "de_full_e2e", Protocol: "vless", Host: "198.51.100.11", Port: 443, CountryCode: "NL", Remark: "NL-Tagged"},
		{ID: "ru_remark_untagged", Protocol: "vless", Host: "198.51.100.12", Port: 443, Remark: "RU Moscow Relay"},
		{ID: "cn_remark_spoofed", Protocol: "vless", Host: "198.51.100.13", Port: 443, CountryCode: "DE", Remark: "CN Beijing Node"},
		{ID: "ru_cached_spoofed", Protocol: "vless", Host: "198.51.100.14", Port: 443, CountryCode: "DE", Remark: "🇷🇺 Cached-RU", E2EVerified: true},
	}

	verified, browserOnly, attempted := VerifyNodesLayeredWithGeoTracked(
		context.Background(),
		nodes,
		dialFn,
		targets,
		[]string{failGeo502.URL},
		4,
		2*time.Second,
	)

	if len(verified) != 1 || verified[0].ID != "de_full_e2e" {
		t.Fatalf("expected only de_full_e2e in verified, got %+v", verified)
	}
	if !verified[0].E2EVerified || !verified[0].BrowserVerified || !verified[0].IsAlive || verified[0].CountryCode != "DE" {
		t.Fatalf("unexpected verified node flags/country: %+v", verified[0])
	}

	if len(browserOnly) != 1 || browserOnly[0].ID != "de_geo_502" {
		t.Fatalf("expected only de_geo_502 in browserOnly (and RU/CN remark nodes rejected), got %+v", browserOnly)
	}
	gotBW := browserOnly[0]
	if !gotBW.BrowserVerified || gotBW.E2EVerified || !gotBW.IsAlive || gotBW.PingMs <= 0 {
		t.Fatalf("expected BrowserVerified=true E2EVerified=false IsAlive=true PingMs>0, got %+v", gotBW)
	}

	if _, ok := attempted["de_geo_502"]; !ok {
		t.Fatalf("expected de_geo_502 in attemptedKeys, got %v", attempted)
	}
	if _, ok := attempted["de_full_e2e"]; !ok {
		t.Fatalf("expected de_full_e2e in attemptedKeys, got %v", attempted)
	}

	// Verify SelectBestNode ranks E2EVerified > BrowserVerified > unverified fallback.
	fallback := harvester.ProxyNode{ID: "de_tcp_only", Protocol: "vless", Host: "198.51.100.20", Port: 443, CountryCode: "DE", IsAlive: true, PingMs: 2}
	if best := SelectBestNode([]harvester.ProxyNode{fallback, gotBW, verified[0]}, "AUTO"); best == nil || best.ID != "de_full_e2e" {
		t.Fatalf("expected SelectBestNode to pick E2EVerified first, got %+v", best)
	}
	if bestBW := SelectBestNode([]harvester.ProxyNode{fallback, gotBW}, "AUTO"); bestBW == nil || bestBW.ID != "de_geo_502" {
		t.Fatalf("expected SelectBestNode to pick BrowserVerified over unverified fallback, got %+v", bestBW)
	}
}

func TestCheckNodesParallelWithDialer_V174ProtocolsAndQUICSkip(t *testing.T) {
	dialCalls := 0
	dialFn := func(_ context.Context, _ string, _ string) (net.Conn, error) {
		dialCalls++
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	in := []harvester.ProxyNode{
		{ID: "tuic_de", Protocol: "tuic", Host: "198.51.100.31", Port: 443, CountryCode: "DE"},
		{ID: "awg_nl", Protocol: "amneziawg", Host: "198.51.100.32", Port: 51820, CountryCode: "NL", PublicKey: "pk=", PrivateKey: "sk="},
		{ID: "anytls_fi", Protocol: "anytls", Host: "198.51.100.33", Port: 443, CountryCode: "FI", Password: "pw"},
		{ID: "xhttp_us", Protocol: "vless", Transport: "xhttp", Host: "198.51.100.34", Port: 443, CountryCode: "US"},
		{ID: "ss2022_fr", Protocol: "shadowsocks", Method: "2022-blake3-aes-128-gcm", Host: "198.51.100.35", Port: 8388, CountryCode: "FR"},
	}
	alive := CheckNodesParallelWithDialer(context.Background(), in, 2, time.Second, dialFn)
	if len(alive) != 5 {
		t.Fatalf("expected all 5 v2.10.174 protocol nodes alive, got %d (%+v)", len(alive), alive)
	}
	if dialCalls != 3 {
		t.Fatalf("expected TCP ping skipped for tuic+amneziawg (dialCalls=3 for anytls/xhttp/ss2022), got %d", dialCalls)
	}
	for _, n := range alive {
		if n.ID == "tuic_de" || n.ID == "awg_nl" {
			if n.PingMs != 0 {
				t.Fatalf("expected QUIC/UDP %s to leave PingMs=0 before E2E, got %d", n.ID, n.PingMs)
			}
		} else if n.PingMs <= 0 {
			t.Fatalf("expected TCP %s to have measured PingMs>0, got %d", n.ID, n.PingMs)
		}
	}
}

func TestProbeLoadCodeAssist_Accepts401_RejectsEOFAndRegion400(t *testing.T) {
	node := harvester.ProxyNode{ID: "de_ai_lc", Protocol: "vless", Host: "198.51.100.8", Port: 443, CountryCode: "DE"}
	hosts := []string{"daily-cloudcode-pa.googleapis.com"}

	// 1. Valid non-geo-blocked egress responds to POST /v1internal:loadCodeAssist with HTTP 401 -> pass.
	addr401, pool401, close401 := newTestHTTP2TLSCertForHosts(t, hosts, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1internal:loadCodeAssist" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":401,"status":"UNAUTHENTICATED"}}`))
	})
	defer close401()
	dialTo := func(srvAddr string) E2EDialFunc {
		return func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srvAddr)
		}
	}
	if err := probeLoadCodeAssist(context.Background(), node, dialTo(addr401), 2*time.Second, pool401); err != nil {
		t.Fatalf("expected HTTP 401 from loadCodeAssist to succeed, got %v", err)
	}

	// 2. Geo-blocked region-400 exit -> must fail.
	addr400, pool400, close400 := newTestHTTP2TLSCertForHosts(t, hosts, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":400,"message":"Precondition check failed for region","status":"FAILED_PRECONDITION"}}`))
	})
	defer close400()
	if err := probeLoadCodeAssist(context.Background(), node, dialTo(addr400), 2*time.Second, pool400); err == nil {
		t.Fatal("expected HTTP 400 region-400 from loadCodeAssist to fail")
	}

	// 3. Broken proxy dropping stream with EOF on POST loadCodeAssist -> must fail.
	addrEOF, poolEOF, closeEOF := newTestHTTP2TLSCertForHosts(t, hosts, func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	})
	defer closeEOF()
	if err := probeLoadCodeAssist(context.Background(), node, dialTo(addrEOF), 2*time.Second, poolEOF); err == nil {
		t.Fatal("expected EOF/abort on loadCodeAssist to fail")
	}
}

func TestProbeNodeGoogleSearchClean(t *testing.T) {
	node := harvester.ProxyNode{ID: "de_google_1", Protocol: "vless", Host: "198.51.100.21", Port: 443, CountryCode: "DE"}

	// 1. Clean 200 OK search HTML via www.google.com passes and does not leak InsecureSkipVerify.
	var dialedTarget string
	var gotPathQuery string
	okAddr, okPool, closeOK := newTestTLSCertForHosts(t, []string{"www.google.com"}, func(w http.ResponseWriter, r *http.Request) {
		gotPathQuery = r.URL.RequestURI()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body><div>OpenAI results</div></body></html>"))
	})
	defer closeOK()

	dialTo := func(srvAddr string) E2EDialFunc {
		return func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
			dialedTarget = targetAddr
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srvAddr)
		}
	}

	if err := probeNodeGoogleSearchCleanWithTarget(context.Background(), node, dialTo(okAddr), 3*time.Second, defaultGoogleSearchProbeURL, okPool); err != nil {
		t.Fatalf("expected clean Google search response to pass, got %v", err)
	}
	if dialedTarget != "www.google.com:443" || gotPathQuery != "/search?q=1+1&hl=ru&gbv=1" {
		t.Fatalf("unexpected target/query: dialed=%q uri=%q", dialedTarget, gotPathQuery)
	}

	// Public ProbeNodeGoogleSearchClean must reject untrusted self-signed cert.
	if err := ProbeNodeGoogleSearchClean(context.Background(), node, dialTo(okAddr), 2*time.Second); err == nil {
		t.Fatal("expected ProbeNodeGoogleSearchClean to reject untrusted TLS cert")
	}

	// 2. Reject 302 /sorry/index, sorry.google.com redirect, HTTP 403/429/503, and captcha body markers with ErrGoogleSearchBlocked.
	badCases := []struct {
		name     string
		status   int
		location string
		body     string
	}{
		{"redirect_sorry_index", http.StatusFound, "https://www.google.com/sorry/index?continue=https://www.google.com/search", ""},
		{"redirect_sorry_host", http.StatusFound, "https://sorry.google.com/sorry/?q=1", ""},
		{"http_403", http.StatusForbidden, "", "forbidden"},
		{"http_429", http.StatusTooManyRequests, "", "too many requests"},
		{"http_503", http.StatusServiceUnavailable, "", "service unavailable"},
		{"body_sorry_index", http.StatusOK, "", `<form action="/sorry/index">`},
		{"body_unusual_traffic", http.StatusOK, "", `Our systems have detected unusual traffic from your computer network.`},
		{"body_ru_suspicious", http.StatusOK, "", `Зарегистрирован подозрительный трафик, исходящий из вашей сети.`},
		{"body_g_recaptcha", http.StatusOK, "", `<div class="g-recaptcha" data-sitekey="abc"></div>`},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			addr, pool, closeFn := newTestTLSCertForHosts(t, []string{"www.google.com"}, func(w http.ResponseWriter, r *http.Request) {
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			defer closeFn()

			err := probeNodeGoogleSearchCleanWithTarget(context.Background(), node, dialTo(addr), 2*time.Second, defaultGoogleSearchProbeURL, pool)
			if err == nil {
				t.Fatalf("expected ErrGoogleSearchBlocked for %s", tc.name)
			}
			if !errors.Is(err, ErrGoogleSearchBlocked) {
				t.Fatalf("expected errors.Is(err, ErrGoogleSearchBlocked) for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestSelectBestNodeMeasuredSpeedAndGoogleCleanRanking(t *testing.T) {
	trueFlag := true
	falseFlag := false

	// Measured SpeedMbps > 0 within <=1200ms outranks unmeasured 0 Mbps Tier-0 node.
	zeroDE := harvester.ProxyNode{ID: "de_238_zero", Protocol: "shadowsocks", Host: "18.170.224.59", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 238, SpeedMbps: 0}
	workingNL := harvester.ProxyNode{ID: "nl_450_ok", Protocol: "vless", Host: "198.51.100.40", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 450, SpeedMbps: 8.5}
	if best := SelectBestNode([]harvester.ProxyNode{zeroDE, workingNL}, "AUTO"); best == nil || best.ID != "nl_450_ok" {
		t.Fatalf("expected measured 8.5 Mbps 450ms node to beat 0 Mbps 238ms node, got %+v", best)
	}

	// When both have 0 Mbps, <=300ms FI still beats 301-600ms DE.
	fi250 := harvester.ProxyNode{ID: "fi_250", Protocol: "vless", Host: "198.51.100.41", Port: 443, CountryCode: "FI", IsAlive: true, E2EVerified: true, PingMs: 250, SpeedMbps: 0}
	de450 := harvester.ProxyNode{ID: "de_450", Protocol: "vless", Host: "198.51.100.42", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 450, SpeedMbps: 0}
	if best := SelectBestNode([]harvester.ProxyNode{de450, fi250}, "AUTO"); best == nil || best.ID != "fi_250" {
		t.Fatalf("expected 0 Mbps fi_250 to beat 0 Mbps de_450, got %+v", best)
	}

	// GoogleClean=false is deprioritized below GoogleClean=true even with faster ping/speed.
	dirtyGoogle := harvester.ProxyNode{ID: "de_google_dirty", Protocol: "vless", Host: "198.51.100.43", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, GoogleClean: &falseFlag, PingMs: 20, SpeedMbps: 40}
	cleanGoogle := harvester.ProxyNode{ID: "nl_google_clean", Protocol: "vless", Host: "198.51.100.44", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, GoogleClean: &trueFlag, PingMs: 450, SpeedMbps: 8.5}
	if best := SelectBestNode([]harvester.ProxyNode{dirtyGoogle, cleanGoogle}, "AUTO"); best == nil || best.ID != "nl_google_clean" {
		t.Fatalf("expected GoogleClean=true node to beat GoogleClean=false node, got %+v", best)
	}
}

func TestProbeGoogleAndGeminiGeoBlocking(t *testing.T) {
	node := harvester.ProxyNode{ID: "nl_vps_probe", Protocol: "vless", Host: "198.51.100.88", Port: 443, CountryCode: "NL"}

	runPair := func(
		t *testing.T,
		searchHandler http.HandlerFunc,
		geminiHandler http.HandlerFunc,
	) ([]string, error) {
		t.Helper()
		var dialed []string
		srvAddr, pool, closeSrv := newTestTLSCertForHosts(t, []string{"www.google.com", "gemini.google.com"}, func(w http.ResponseWriter, r *http.Request) {
			switch r.Host {
			case "www.google.com":
				searchHandler(w, r)
			case "gemini.google.com":
				geminiHandler(w, r)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		})
		defer closeSrv()

		dialFn := func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
			dialed = append(dialed, targetAddr)
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srvAddr)
		}

		err := probeGoogleAndGeminiWithTargets(
			context.Background(),
			node,
			dialFn,
			3*time.Second,
			defaultGoogleSearchProbeURL,
			defaultGeminiGeoProbeURL,
			pool,
		)
		return dialed, err
	}

	// 1. Clean Amsterdam Search + clean Gemini passes and sends expected Russian Accept-Language & queries.
	var gotSearchLang, gotGeminiLang, gotSearchURI, gotGeminiURI, gotUA string
	dialedClean, err := runPair(
		t,
		func(w http.ResponseWriter, r *http.Request) {
			gotSearchURI = r.URL.RequestURI()
			gotSearchLang = r.Header.Get("Accept-Language")
			gotUA = r.Header.Get("User-Agent")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><div>1 + 1 = 2</div><footer><span>Нидерланды</span>&nbsp;&bull;&nbsp;<span>Амстердам</span> - Определено по IP-адресу</footer></body></html>`))
		},
		func(w http.ResponseWriter, r *http.Request) {
			gotGeminiURI = r.URL.RequestURI()
			gotGeminiLang = r.Header.Get("Accept-Language")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><div>Gemini chat ready</div></body></html>`))
		},
	)
	if err != nil {
		t.Fatalf("expected clean Amsterdam Search + Gemini to pass, got %v", err)
	}
	if len(dialedClean) != 2 || dialedClean[0] != "www.google.com:443" || dialedClean[1] != "gemini.google.com:443" {
		t.Fatalf("expected sequential Search then Gemini dial, got %v", dialedClean)
	}
	if gotSearchURI != "/search?q=1+1&hl=ru&gbv=1" || gotGeminiURI != "/?hl=ru" {
		t.Fatalf("unexpected probe URIs: search=%q gemini=%q", gotSearchURI, gotGeminiURI)
	}
	if !strings.Contains(gotSearchLang, "ru-RU") || !strings.Contains(gotGeminiLang, "ru-RU") || !strings.Contains(gotUA, "Chrome/") {
		t.Fatalf("expected Chrome UA and ru-RU Accept-Language, got ua=%q searchLang=%q geminiLang=%q", gotUA, gotSearchLang, gotGeminiLang)
	}

	// 2. Custom query mentioning Moscow/Russia in search snippet with clean Amsterdam footer MUST NOT false-positive.
	_, errCustomClean := runPair(
		t,
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><div>Moscow and Russia travel guide</div><footer>Нидерланды • Амстердам — Определено по IP-адресу</footer></body></html>`))
		},
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Gemini OK</body></html>`))
		},
	)
	if errCustomClean != nil {
		t.Fatalf("expected clean Amsterdam footer with Russia snippet in results not to false-positive, got %v", errCustomClean)
	}

	// 3. Reject Russian IP-location indicators in Google Search footer/body with ErrGoogleSearchBlocked.
	largePad := strings.Repeat("<span>x</span>", 9000) // >120 KB to verify reading past 64 KB footer truncation
	searchGeoBlockedBodies := []struct {
		name string
		body string
	}{
		{"ru_moscow_footer", `<html><body><div>1 + 1 = 2</div><footer><span>Россия</span>&nbsp;&bull;&nbsp;<span>Москва</span> - Определено по IP-адресу</footer></body></html>`},
		{"ru_spb_middot", `<html><body><div>1 + 1 = 2</div><div><span>Россия</span>&middot;<span>Санкт-Петербург</span></div></body></html>`},
		{"ru_rostov_ip_label", `<html><body><div>1 + 1 = 2</div><div>Ростов-на-Дону — Определено по IP-адресу</div></body></html>`},
		{"ru_en_russia_bullet", `<html><body><div>2</div><footer>Russia &bull; Moscow - Based on your IP address</footer></body></html>`},
		{"ru_large_html_footer", `<html><body>` + largePad + `<footer>Россия • Москва - Определено по IP-адресу</footer></body></html>`},
	}
	for _, tc := range searchGeoBlockedBodies {
		t.Run("search_"+tc.name, func(t *testing.T) {
			_, gErr := runPair(
				t,
				func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(tc.body))
				},
				func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`<html><body>Gemini OK</body></html>`))
				},
			)
			if gErr == nil || !errors.Is(gErr, ErrGoogleSearchBlocked) {
				t.Fatalf("expected ErrGoogleSearchBlocked for %s, got %v", tc.name, gErr)
			}
		})
	}

	// 4. Clean Amsterdam Search + Gemini geo-blocked / sorry / 403/429/503 MUST reject with ErrGoogleSearchBlocked.
	geminiBlockedCases := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "ru_unsupported_country",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body><h1>Gemini пока не поддерживается в вашей стране</h1></body></html>`))
			},
		},
		{
			name: "en_not_available",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body>Gemini is not available in your country.</body></html>`))
			},
		},
		{
			name: "en_isnt_supported",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body>Gemini isn't supported in your country yet.</body></html>`))
			},
		},
		{
			name: "en_not_supported_in_this_country",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body>Sorry, Gemini is not supported in this country.</body></html>`))
			},
		},
		{
			name: "redirect_to_sorry",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "https://www.google.com/sorry/index?continue=https://gemini.google.com/?hl=ru")
				w.WriteHeader(http.StatusFound)
			},
		},
		{
			name: "redirect_to_app_then_unsupported",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					w.Header().Set("Location", "https://gemini.google.com/app?hl=ru")
					w.WriteHeader(http.StatusFound)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body>Gemini пока не поддерживается в вашей стране</body></html>`))
			},
		},
		{
			name: "http_403",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
		},
		{
			name: "http_429",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
			},
		},
		{
			name: "http_503",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		},
	}

	for _, tc := range geminiBlockedCases {
		t.Run("gemini_"+tc.name, func(t *testing.T) {
			_, gErr := runPair(
				t,
				func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`<html><body><div>1 + 1 = 2</div><footer>Нидерланды • Амстердам - Определено по IP-адресу</footer></body></html>`))
				},
				tc.handler,
			)
			if gErr == nil || !errors.Is(gErr, ErrGoogleSearchBlocked) {
				t.Fatalf("expected ErrGoogleSearchBlocked for gemini_%s, got %v", tc.name, gErr)
			}
		})
	}
}

func TestProbeAICodeFetchConfig_Clean401PassesAndDetectedLocationRUFails(t *testing.T) {
	node := harvester.ProxyNode{ID: "de_aicode_fc", Protocol: "vless", Host: "198.51.100.51", Port: 443, CountryCode: "DE"}
	fetchHost := []string{"aicode.googleapis.com"}

	// 1. Clean foreign exit returns HTTP 401 UNAUTHENTICATED / CREDENTIALS_MISSING over HTTP/2 -> passes.
	var gotMethod, gotHost, gotPath, gotUA, gotDialAddr string
	var gotProtoMajor int
	addr401, pool401, close401 := newTestHTTP2TLSCertForHosts(t, fetchHost, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotHost = r.Host
		gotPath = r.URL.Path
		gotUA = r.Header.Get("User-Agent")
		gotProtoMajor = r.ProtoMajor
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":401,"message":"Request is missing required authentication credential.","status":"UNAUTHENTICATED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"CREDENTIALS_MISSING"}]}}`))
	})
	defer close401()

	dialTo := func(srvAddr string) E2EDialFunc {
		return func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
			gotDialAddr = targetAddr
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srvAddr)
		}
	}

	if err := probeAICodeFetchConfig(context.Background(), node, dialTo(addr401), 2*time.Second, pool401); err != nil {
		t.Fatalf("expected HTTP 401 CREDENTIALS_MISSING from fetchConfig to pass, got %v", err)
	}
	if gotDialAddr != "aicode.googleapis.com:443" || gotHost != "aicode.googleapis.com" || gotMethod != http.MethodGet || gotPath != "/v1alpha:fetchConfig" || gotProtoMajor != 2 || !strings.HasPrefix(gotUA, "EwwoNet/") {
		t.Fatalf("unexpected fetchConfig request metadata: dial=%q host=%q method=%q path=%q h%d ua=%q", gotDialAddr, gotHost, gotMethod, gotPath, gotProtoMajor, gotUA)
	}

	// 2. Geo-blocked responses and stream EOF drops MUST fail.
	badCases := []struct {
		name   string
		status int
		body   string
		abort  bool
	}{
		{
			name:   "403_detected_location_ru",
			status: http.StatusForbidden,
			body:   `{"error":{"code":403,"message":"Your region is not eligible for this service. Detected location: RU.","status":"PERMISSION_DENIED"}}`,
		},
		{
			name:   "200_location_not_eligible",
			status: http.StatusOK,
			body:   `{"error":{"status":"FAILED_PRECONDITION","details":[{"reason":"LOCATION_NOT_ELIGIBLE"}]}}`,
		},
		{
			name:   "200_permission_denied_detected_location_ru",
			status: http.StatusOK,
			body:   `{"error":{"status":"PERMISSION_DENIED","message":"Detected location: RU"}}`,
		},
		{
			name:   "400_user_location_not_supported",
			status: http.StatusBadRequest,
			body:   `{"error":{"code":400,"message":"User location is not supported for the API use."}}`,
		},
		{
			name:   "451_legal_block",
			status: http.StatusUnavailableForLegalReasons,
			body:   `{"error":"unavailable for legal reasons"}`,
		},
		{
			name:   "502_bad_gateway",
			status: http.StatusBadGateway,
			body:   `bad gateway`,
		},
		{
			name:  "h2_stream_eof_drop",
			abort: true,
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			addr, pool, closeFn := newTestHTTP2TLSCertForHosts(t, fetchHost, func(w http.ResponseWriter, r *http.Request) {
				if tc.abort {
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			defer closeFn()

			if err := probeAICodeFetchConfig(context.Background(), node, dialTo(addr), 2*time.Second, pool); err == nil {
				t.Fatalf("expected probeAICodeFetchConfig to fail for %s", tc.name)
			}
		})
	}

	// 3. Full ProbeNodeAIEndpoint pipeline: passes when / returns 404, loadCodeAssist returns 401, and fetchConfig returns 401;
	// fails when / and loadCodeAssist pass but fetchConfig returns 403 Detected location: RU.
	allHosts := []string{"cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com"}
	var blockFetchConfig atomic.Bool
	var fetchConfigHits atomic.Int32
	fullAddr, fullPool, closeFull := newTestHTTP2TLSCertForHosts(t, allHosts, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == "aicode.googleapis.com" && r.URL.Path == "/v1alpha:fetchConfig":
			fetchConfigHits.Add(1)
			if blockFetchConfig.Load() {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Your region is not eligible for this service. Detected location: RU.","status":"PERMISSION_DENIED"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":401,"status":"UNAUTHENTICATED","details":[{"reason":"CREDENTIALS_MISSING"}]}}`))
		case r.Host == "daily-cloudcode-pa.googleapis.com" && r.URL.Path == "/v1internal:loadCodeAssist":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":401,"status":"UNAUTHENTICATED"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not Found"}}`))
		}
	})
	defer closeFull()

	if err := probeNodeAIEndpointWithRootCAs(context.Background(), node, dialTo(fullAddr), 3*time.Second, fullPool); err != nil {
		t.Fatalf("expected full ProbeNodeAIEndpoint pipeline with 401 fetchConfig to pass, got %v", err)
	}
	if fetchConfigHits.Load() != 1 {
		t.Fatalf("expected 1 hit to aicode.googleapis.com/v1alpha:fetchConfig, got %d", fetchConfigHits.Load())
	}

	blockFetchConfig.Store(true)
	if err := probeNodeAIEndpointWithRootCAs(context.Background(), node, dialTo(fullAddr), 3*time.Second, fullPool); err == nil {
		t.Fatal("expected full ProbeNodeAIEndpoint pipeline to fail when fetchConfig returns 403 Detected location: RU")
	}
}

func TestParseGeoIPTraceRejectsWarpAndDefaultGeoIPOrderPrefersDirectGeoIP(t *testing.T) {
	// 1. DefaultGeoIPURLs[0] and [1] must be non-Cloudflare direct GeoIP endpoints so topN=2 avoids WARP/CDN colocation.
	if len(DefaultGeoIPURLs) < 2 {
		t.Fatalf("expected at least 2 DefaultGeoIPURLs, got %v", DefaultGeoIPURLs)
	}
	if !strings.Contains(DefaultGeoIPURLs[0], "ip-api.com") || strings.Contains(DefaultGeoIPURLs[0], "cloudflare.com") {
		t.Fatalf("expected DefaultGeoIPURLs[0] to be non-Cloudflare ip-api.com, got %q", DefaultGeoIPURLs[0])
	}
	if !strings.Contains(DefaultGeoIPURLs[1], "api.country.is") || strings.Contains(DefaultGeoIPURLs[1], "cloudflare.com") {
		t.Fatalf("expected DefaultGeoIPURLs[1] to be non-Cloudflare api.country.is, got %q", DefaultGeoIPURLs[1])
	}

	// 2. parseGeoIPTrace and ParseGeoIPJSON reject warp=on / warp=plus, while accepting warp=off.
	warpOnTrace := "fl=29f1\nh=cloudflare.com\nip=104.28.1.2\nts=1700000000\nloc=NL\nwarp=on\n"
	if _, _, err := parseGeoIPTrace(warpOnTrace); err == nil || !strings.Contains(err.Error(), "cloudflare warp egress trace rejected") {
		t.Fatalf("expected parseGeoIPTrace to reject warp=on, got err=%v", err)
	}
	if _, _, err := ParseGeoIPJSON([]byte(warpOnTrace)); err == nil || !strings.Contains(err.Error(), "cloudflare warp egress trace rejected") {
		t.Fatalf("expected ParseGeoIPJSON to reject warp=on, got err=%v", err)
	}
	warpPlusTrace := "fl=29f1\nip=104.28.1.3\nloc=DE\nwarp=plus\n"
	if _, _, err := ParseGeoIPJSON([]byte(warpPlusTrace)); err == nil || !strings.Contains(err.Error(), "cloudflare warp egress trace rejected") {
		t.Fatalf("expected ParseGeoIPJSON to reject warp=plus, got err=%v", err)
	}

	warpOffTrace := "fl=29f1\nh=cloudflare.com\nip=88.198.10.20\nts=1700000000\nloc=DE\nwarp=off\n"
	ip, cc, err := parseGeoIPTrace(warpOffTrace)
	if err != nil || ip != "88.198.10.20" || cc != "DE" {
		t.Fatalf("expected parseGeoIPTrace warp=off to return (88.198.10.20, DE), got (%q, %q, %v)", ip, cc, err)
	}
	ip2, cc2, err2 := ParseGeoIPJSON([]byte(warpOffTrace))
	if err2 != nil || ip2 != "88.198.10.20" || cc2 != "DE" {
		t.Fatalf("expected ParseGeoIPJSON warp=off to return (88.198.10.20, DE), got (%q, %q, %v)", ip2, cc2, err2)
	}

	// 3. ResolveNodeEgressGeo skips warp=on trace claiming NL and uses real GeoIP returning RU.
	warpTraceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(warpOnTrace))
	}))
	defer warpTraceSrv.Close()

	realGeoRUSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"query":"95.31.115.101","countryCode":"RU"}`))
	}))
	defer realGeoRUSrv.Close()

	realGeoBRSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"query":"200.10.20.30","countryCode":"BR"}`))
	}))
	defer realGeoBRSrv.Close()

	fallbackOnlyIP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"95.31.115.101","country":""}`))
	}))
	defer fallbackOnlyIP.Close()

	failGeo502 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer failGeo502.Close()

	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tls204.Certificate())
	targets := []E2EProbeTarget{{
		Addr:       tls204.Listener.Addr().String(),
		ServerName: "example.com",
		HostHeader: "example.com",
		Path:       "/generate_204",
		RootCAs:    pool,
	}}

	dialFn := func(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 2 * time.Second}
		if targetAddr == tls204.Listener.Addr().String() {
			return d.DialContext(ctx, "tcp", targetAddr)
		}
		if node.ID == "good_br_node" && targetAddr == strings.TrimPrefix(realGeoRUSrv.URL, "http://") {
			return d.DialContext(ctx, "tcp", strings.TrimPrefix(realGeoBRSrv.URL, "http://"))
		}
		return d.DialContext(ctx, "tcp", targetAddr)
	}

	gotIP, gotCC, gotErr := ResolveNodeEgressGeo(
		context.Background(),
		harvester.ProxyNode{ID: "warp_then_ru", Protocol: "vless", Host: "95.31.115.101", Port: 443},
		dialFn,
		[]string{warpTraceSrv.URL, realGeoRUSrv.URL},
	)
	if gotErr != nil || gotIP != "95.31.115.101" || gotCC != "RU" {
		t.Fatalf("expected ResolveNodeEgressGeo to ignore warp=on NL and resolve (95.31.115.101, RU), got (%q, %q, %v)", gotIP, gotCC, gotErr)
	}

	// 4. VerifyNodesE2EWithGeoTracked overwrites fake #NL remark on RU exit IP and rejects the node,
	// while preserving non-priority foreign country BR (Zero Global Whitelist).
	verified, attempted := VerifyNodesE2EWithGeoTracked(
		context.Background(),
		[]harvester.ProxyNode{
			{ID: "fake_nl_ru_ip", Protocol: "vless", Host: "95.31.115.101", Port: 443, CountryCode: "NL", Remark: "#NL"},
			{ID: "good_br_node", Protocol: "vless", Host: "200.10.20.30", Port: 443, CountryCode: "NL", Remark: "#NL"},
		},
		dialFn,
		targets,
		[]string{realGeoRUSrv.URL},
		2,
		2*time.Second,
	)
	if len(verified) != 1 || verified[0].ID != "good_br_node" || verified[0].CountryCode != "BR" || verified[0].EgressIP != "200.10.20.30" {
		t.Fatalf("expected fake_nl_ru_ip rejected and good_br_node overwritten NL->BR, got %+v", verified)
	}
	if _, ok := attempted["fake_nl_ru_ip"]; !ok {
		t.Fatalf("expected fake_nl_ru_ip in attemptedKeys, got %v", attempted)
	}

	// 5. VerifyNodesLayeredWithGeoTracked rejects fallback IP with empty country (geoIP != "" && geoCC == "")
	// and rejects spoofed priority flag + Russian city ("🇳🇱 Moscow") when GeoIP fails.
	vEmptyCC, bwEmptyCC, _ := VerifyNodesLayeredWithGeoTracked(
		context.Background(),
		[]harvester.ProxyNode{
			{ID: "fallback_ip_no_cc", Protocol: "vless", Host: "95.31.115.101", Port: 443, CountryCode: "NL", Remark: "#NL"},
		},
		dialFn,
		targets,
		[]string{fallbackOnlyIP.URL},
		1,
		2*time.Second,
	)
	if len(vEmptyCC) != 0 || len(bwEmptyCC) != 0 {
		t.Fatalf("expected node with geoIP!='' and geoCC=='' rejected from verified & browserOnly, got verified=%+v browserOnly=%+v", vEmptyCC, bwEmptyCC)
	}

	vSpoof, bwSpoof, _ := VerifyNodesLayeredWithGeoTracked(
		context.Background(),
		[]harvester.ProxyNode{
			{ID: "spoof_nl_moscow", Protocol: "vless", Host: "198.51.100.77", Port: 443, CountryCode: "NL", Remark: "🇳🇱 Moscow"},
		},
		dialFn,
		targets,
		[]string{failGeo502.URL},
		1,
		2*time.Second,
	)
	if len(vSpoof) != 0 || len(bwSpoof) != 0 {
		t.Fatalf("expected spoofed '🇳🇱 Moscow' rejected on GeoIP failure, got verified=%+v browserOnly=%+v", vSpoof, bwSpoof)
	}
}

func TestIsBannedNode_RejectsRussianHostingDomainsEvenWithForeignCountry(t *testing.T) {
	banned := []struct {
		cc, host, remark string
	}{
		{"BG", "outh.yandex-cloud.org", "BG-Node"},
		{"BG", "outh.yandex-cloud.org:54183", "BG-Node"},
		{"DE", "srv1.yandexcloud.net", "DE"},
		{"NL", "vm.yandex.cloud", "NL"},
		{"FI", "edge.vk.cloud", "FI"},
		{"PL", "host.vkcloud.ru", "PL"},
		{"DE", "vps.selectel.org", "DE"},
		{"NL", "box.timeweb.cloud", "NL"},
		{"US", "node.timeweb.com", "US"},
		{"FR", "relay.beget.com", "FR"},
		{"GB", "gw.vdsina.com", "GB"},
		{"DE", "ip.ruvds.com", "DE"},
		{"NL", "edge.aeza.net", "NL"},
	}
	for _, tc := range banned {
		if !IsBannedNode(tc.cc, tc.host, tc.remark) {
			t.Fatalf("expected IsBannedNode(%q, %q, %q) = true", tc.cc, tc.host, tc.remark)
		}
		if !HasBannedCountrySignal(tc.remark, tc.host, "") {
			t.Fatalf("expected HasBannedCountrySignal(%q, %q) = true", tc.remark, tc.host)
		}
	}

	allowed := []struct {
		cc, host, remark string
	}{
		{"CZ", "cz-next.mediastvor.cc", "CZ"},
		{"DE", "realtimeweb.com", "DE"},
		{"NL", "myaeza.net", "NL"},
		{"US", "cloud-edge.example.org", "US"},
	}
	for _, tc := range allowed {
		if IsBannedNode(tc.cc, tc.host, tc.remark) {
			t.Fatalf("expected IsBannedNode(%q, %q, %q) = false", tc.cc, tc.host, tc.remark)
		}
		if HasBannedCountrySignal(tc.remark, tc.host, "") {
			t.Fatalf("expected HasBannedCountrySignal(%q, %q) = false", tc.remark, tc.host)
		}
	}
}

func TestParseGeoIPMetaAndIsAIGeoBlockedASN(t *testing.T) {
	if !strings.Contains(DefaultGeoIPURLs[0], "fields=query,countryCode,org,as,isp") {
		t.Fatalf("expected DefaultGeoIPURLs[0] to request ASN/org/isp fields, got %q", DefaultGeoIPURLs[0])
	}

	ipAPIPayload := `{"query":"47.90.206.169","countryCode":"US","isp":"Alibaba.com LLC","org":"Alibaba (US) Technology Co., Ltd.","as":"AS45102 Alibaba (US) Technology Co., Ltd."}`
	meta, err := ParseGeoIPMeta([]byte(ipAPIPayload))
	if err != nil {
		t.Fatalf("ParseGeoIPMeta(ip-api) failed: %v", err)
	}
	if meta.IP != "47.90.206.169" || meta.CountryCode != "US" ||
		meta.ASN != "AS45102 Alibaba (US) Technology Co., Ltd." ||
		meta.Org != "Alibaba (US) Technology Co., Ltd." ||
		meta.ISP != "Alibaba.com LLC" {
		t.Fatalf("unexpected ParseGeoIPMeta(ip-api) result: %+v", meta)
	}
	ip, cc, err := ParseGeoIPJSON([]byte(ipAPIPayload))
	if err != nil || ip != "47.90.206.169" || cc != "US" {
		t.Fatalf("expected ParseGeoIPJSON delegation to return (47.90.206.169, US), got (%q, %q, %v)", ip, cc, err)
	}

	ipinfoPayload := `{"ip":"47.90.206.169","country":"US","org":"AS45102 Alibaba (US) Technology Co., Ltd."}`
	metaInfo, err := ParseGeoIPMeta([]byte(ipinfoPayload))
	if err != nil {
		t.Fatalf("ParseGeoIPMeta(ipinfo) failed: %v", err)
	}
	if metaInfo.ASN != "AS45102" || formatGeoIPEgressASN(metaInfo) != "AS45102 Alibaba (US) Technology Co., Ltd." {
		t.Fatalf("unexpected ipinfo ASN extraction/formatting: meta=%+v formatted=%q", metaInfo, formatGeoIPEgressASN(metaInfo))
	}

	blockedCases := []string{
		"AS45102 Alibaba (US) Technology Co., Ltd.",
		"AS37963 Hangzhou Alibaba Advertising Co.,Ltd.",
		"AS24429 Zhejiang Taobao Network Co.,Ltd",
		"AS45090 Shenzhen Tencent Computer Systems Company Limited",
		"AS132203 Tencent Building, Kejizhongyi Avenue",
		"AS55990 Huawei International Pte. Ltd.",
		"AS136907 HUAWEI CLOUDS",
		"AS38365 Beijing Baidu Netcom Science and Technology Co., Ltd.",
		"Aliyun Computing Co., LTD",
		"AliCloud US",
		"Tencent Cloud Computing",
		"Huawei Cloud Service",
		"Baidu Netcom",
	}
	for _, s := range blockedCases {
		if !IsAIGeoBlockedASN(s) {
			t.Fatalf("expected IsAIGeoBlockedASN(%q) = true", s)
		}
	}

	cleanCases := []string{
		"",
		"AS24940 Hetzner Online GmbH",
		"AS14061 DigitalOcean, LLC",
		"AS16276 OVH SAS",
		"AS20473 The Constant Company, LLC",
		"AS451020 Unrelated Telecom ISP",
	}
	for _, s := range cleanCases {
		if IsAIGeoBlockedASN(s) {
			t.Fatalf("Zero-Whitelist violation: expected IsAIGeoBlockedASN(%q) = false", s)
		}
	}

	// Verify VerifyNodesLayeredWithGeoTracked populates EgressASN and AIGeoBlocked without breaking Zero Whitelist.
	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tls204.Certificate())
	targets := []E2EProbeTarget{{
		Addr:       tls204.Listener.Addr().String(),
		ServerName: "example.com",
		HostHeader: "example.com",
		Path:       "/generate_204",
		RootCAs:    pool,
	}}

	geoAlibaba := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(ipAPIPayload))
	}))
	defer geoAlibaba.Close()

	geoHetzner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"query":"88.198.10.20","countryCode":"DE","org":"Hetzner Online GmbH","as":"AS24940 Hetzner Online GmbH","isp":"Hetzner Online GmbH"}`))
	}))
	defer geoHetzner.Close()

	dialFn := func(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: time.Second}
		if targetAddr == tls204.Listener.Addr().String() {
			return d.DialContext(ctx, "tcp", targetAddr)
		}
		if node.ID == "us_alibaba" {
			return d.DialContext(ctx, "tcp", strings.TrimPrefix(geoAlibaba.URL, "http://"))
		}
		return d.DialContext(ctx, "tcp", strings.TrimPrefix(geoHetzner.URL, "http://"))
	}

	trueVal := true
	verified, _, _ := VerifyNodesLayeredWithGeoTracked(
		context.Background(),
		[]harvester.ProxyNode{
			{ID: "us_alibaba", Protocol: "http", Host: "47.90.206.169", Port: 7615, CountryCode: "US"},
			{ID: "de_hetzner", Protocol: "vless", Host: "88.198.10.20", Port: 443, CountryCode: "DE", AIGeoBlocked: &trueVal},
		},
		dialFn,
		targets,
		[]string{geoAlibaba.URL},
		2,
		2*time.Second,
	)
	if len(verified) != 2 {
		t.Fatalf("expected both US (Alibaba) and DE (Hetzner) nodes verified, got %+v", verified)
	}
	byID := map[string]harvester.ProxyNode{}
	for _, n := range verified {
		byID[n.ID] = n
	}
	if byID["us_alibaba"].AIGeoBlocked == nil || !*byID["us_alibaba"].AIGeoBlocked || !strings.Contains(byID["us_alibaba"].EgressASN, "AS45102") {
		t.Fatalf("expected us_alibaba AIGeoBlocked=true and AS45102 EgressASN, got %+v", byID["us_alibaba"])
	}
	if byID["de_hetzner"].AIGeoBlocked != nil || !strings.Contains(byID["de_hetzner"].EgressASN, "AS24940") {
		t.Fatalf("expected de_hetzner AIGeoBlocked=nil (cleared) and AS24940 EgressASN, got %+v", byID["de_hetzner"])
	}

	// Verify optional omitempty JSON fields on ProxyNode preserve backward compatibility.
	rawMin, err := json.Marshal(harvester.ProxyNode{ID: "min", Protocol: "vless", Host: "1.1.1.1", Port: 443})
	if err != nil {
		t.Fatalf("marshal minimal ProxyNode: %v", err)
	}
	for _, field := range []string{"entry_country", "egress_asn", "ai_geo_blocked"} {
		if strings.Contains(string(rawMin), field) {
			t.Fatalf("expected %q omitted from minimal ProxyNode JSON, got %s", field, string(rawMin))
		}
	}
}

func TestLookupEntryIPCountriesBatchAndVerifyRejectsRussianEntryRelay(t *testing.T) {
	origTombstones := Tombstones
	Tombstones = NewTombstoneManager()
	entryIPGeoCache.clear()

	entryIPLookupMu.Lock()
	origBatchURL := entryIPBatchURL
	origBatchClient := entryIPBatchClient
	origResolver := entryIPResolveHostAddrs
	entryIPLookupMu.Unlock()

	t.Cleanup(func() {
		Tombstones = origTombstones
		entryIPGeoCache.clear()
		entryIPLookupMu.Lock()
		entryIPBatchURL = origBatchURL
		entryIPBatchClient = origBatchClient
		entryIPResolveHostAddrs = origResolver
		entryIPLookupMu.Unlock()
	})

	var (
		mu         sync.Mutex
		batchSizes []int
		seenQuery  = map[string]bool{}
	)
	batchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var queries []string
		if err := json.Unmarshal(body, &queries); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		batchSizes = append(batchSizes, len(queries))
		for _, q := range queries {
			seenQuery[q] = true
		}
		mu.Unlock()

		type respItem struct {
			Status      string `json:"status"`
			Query       string `json:"query"`
			CountryCode string `json:"countryCode"`
		}
		resp := make([]respItem, 0, len(queries))
		for _, q := range queries {
			switch q {
			case "189.74.118.4":
				resp = append(resp, respItem{Status: "success", Query: q, CountryCode: "RU"})
			case "88.198.10.20":
				resp = append(resp, respItem{Status: "success", Query: q, CountryCode: "DE"})
			default:
				resp = append(resp, respItem{Status: "success", Query: q, CountryCode: "NL"})
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer batchSrv.Close()

	entryIPLookupMu.Lock()
	entryIPBatchURL = batchSrv.URL + "/batch?fields=query,countryCode,status"
	entryIPBatchClient = batchSrv.Client()
	entryIPResolveHostAddrs = func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "cz-fake.example":
			return []net.IP{net.ParseIP("189.74.118.4")}, nil
		case "de-real.example":
			return []net.IP{net.ParseIP("88.198.10.20")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}
	entryIPLookupMu.Unlock()

	// 1. Batch lookup skips private/loopback/unresolved, chunks <=100 unique IPs, and populates entryIPGeoCache.
	bulkHosts := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"192.168.1.1",
		"unresolved.example",
		"cz-fake.example",
		"CZ-FAKE.EXAMPLE:443",
		"de-real.example",
	}
	for i := 0; i < 105; i++ {
		bulkHosts = append(bulkHosts, fmt.Sprintf("198.51.100.%d", i+1))
	}

	got := LookupEntryIPCountriesBatch(context.Background(), bulkHosts, nil)
	if got["cz-fake.example"] != "RU" {
		t.Fatalf("expected cz-fake.example entry country RU, got %q (%+v)", got["cz-fake.example"], got)
	}
	if got["de-real.example"] != "DE" {
		t.Fatalf("expected de-real.example entry country DE, got %q", got["de-real.example"])
	}
	if _, hasPrivate := got["10.0.0.1"]; hasPrivate {
		t.Fatalf("expected private IP skipped from batch result, got %+v", got)
	}
	if _, hasUnresolved := got["unresolved.example"]; hasUnresolved {
		t.Fatalf("expected unresolved host skipped from batch result, got %+v", got)
	}

	mu.Lock()
	sizesCopy := append([]int(nil), batchSizes...)
	has127 := seenQuery["127.0.0.1"]
	has10 := seenQuery["10.0.0.1"]
	mu.Unlock()
	if has127 || has10 {
		t.Fatalf("expected private/loopback IPs never queried in batch: 127.0.0.1=%v 10.0.0.1=%v", has127, has10)
	}
	if len(sizesCopy) != 2 || sizesCopy[0] > 100 || sizesCopy[1] > 100 || sizesCopy[0]+sizesCopy[1] != 107 {
		t.Fatalf("expected 2 chunks (<=100 each, total 107 unique public IPs), got %v", sizesCopy)
	}

	// Synchronous IsBannedNode and IsNodeWithEntryBanned must catch cached RU entry relay with zero network I/O.
	if !IsBannedNode("CZ", "cz-fake.example", "🇨🇿 CZ") {
		t.Fatal("expected IsBannedNode to reject cached RU entry host cz-fake.example")
	}
	if !IsBannedNode("CZ", "189.74.118.4", "🇨🇿 CZ") {
		t.Fatal("expected IsBannedNode to reject cached RU entry IP 189.74.118.4")
	}
	if IsBannedNode("DE", "de-real.example", "DE") {
		t.Fatal("expected IsBannedNode not to reject cached DE entry host de-real.example")
	}
	if !IsNodeWithEntryBanned("CZ", "RU", "unseen.example", "CZ") {
		t.Fatal("expected IsNodeWithEntryBanned to reject explicit RU EntryCountry")
	}
	if IsNodeWithEntryBanned("CZ", "DE", "unseen.example", "CZ") {
		t.Fatal("expected IsNodeWithEntryBanned to allow DE EntryCountry with CZ Egress")
	}

	// 2. Reset cache & verify VerifyNodesLayeredWithGeoTracked catches cz-fake.example, rejects it, and tombstones host + IP (6h).
	entryIPGeoCache.clear()

	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tls204.Certificate())
	targets := []E2EProbeTarget{{
		Addr:       tls204.Listener.Addr().String(),
		ServerName: "example.com",
		HostHeader: "example.com",
		Path:       "/generate_204",
		RootCAs:    pool,
	}}

	geoCZ := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"query":"185.10.20.30","countryCode":"CZ","org":"Czech VPS","as":"AS12345 Czech VPS"}`))
	}))
	defer geoCZ.Close()

	var fakeEntryDialed atomic.Bool
	dialFn := func(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		if node.Host == "cz-fake.example" {
			fakeEntryDialed.Store(true)
		}
		d := &net.Dialer{Timeout: time.Second}
		if targetAddr == tls204.Listener.Addr().String() {
			return d.DialContext(ctx, "tcp", targetAddr)
		}
		return d.DialContext(ctx, "tcp", strings.TrimPrefix(geoCZ.URL, "http://"))
	}

	verified, browserOnly, attempted := VerifyNodesLayeredWithGeoTracked(
		context.Background(),
		[]harvester.ProxyNode{
			{ID: "cz_spoof_ru_entry", Protocol: "vless", Host: "cz-fake.example", Port: 443, CountryCode: "CZ", Remark: "🇨🇿 CZ-Next"},
			{ID: "de_clean_entry", Protocol: "vless", Host: "de-real.example", Port: 443, CountryCode: "DE", Remark: "🇩🇪 DE-Real"},
		},
		dialFn,
		targets,
		[]string{geoCZ.URL},
		2,
		2*time.Second,
	)

	if fakeEntryDialed.Load() {
		t.Fatal("expected cz-fake.example with RU entry IP to be rejected before proxy E2E dial")
	}
	if len(verified) != 1 || verified[0].ID != "de_clean_entry" || verified[0].EntryCountry != "DE" {
		t.Fatalf("expected only de_clean_entry with EntryCountry=DE verified, got %+v", verified)
	}
	if len(browserOnly) != 0 {
		t.Fatalf("expected no browserOnly nodes, got %+v", browserOnly)
	}
	if _, ok := attempted["cz_spoof_ru_entry"]; !ok {
		t.Fatalf("expected cz_spoof_ru_entry recorded in attemptedKeys, got %v", attempted)
	}
	if !Tombstones.IsTombstoned("cz-fake.example") || !Tombstones.IsTombstoned("189.74.118.4") {
		t.Fatalf("expected both cz-fake.example and resolved IP 189.74.118.4 to be tombstoned")
	}

	// 3. Batch server 500 error falls back gracefully without panics.
	entryIPGeoCache.clear()
	failBatchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failBatchSrv.Close()
	entryIPLookupMu.Lock()
	entryIPBatchURL = failBatchSrv.URL
	entryIPBatchClient = failBatchSrv.Client()
	entryIPLookupMu.Unlock()
	if res := LookupEntryIPCountriesBatch(context.Background(), []string{"88.198.10.20"}, nil); len(res) != 0 {
		t.Fatalf("expected graceful empty map when batch endpoint returns 500, got %+v", res)
	}
}

func TestProbeNodeGeminiClean(t *testing.T) {
	node := harvester.ProxyNode{ID: "nl_gemini_1", Protocol: "vless", Host: "198.51.100.88", Port: 443, CountryCode: "NL"}

	var dialedHosts []string
	var mu sync.Mutex
	srvAddr, pool, closeSrv := newTestTLSCertForHosts(t, []string{"www.google.com", "gemini.google.com"}, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "www.google.com":
			// Simulate Google Search CAPTCHA (/sorry/) — ProbeNodeGeminiClean must NOT touch or fail on this!
			w.Header().Set("Location", "https://www.google.com/sorry/index?continue=https://www.google.com/search")
			w.WriteHeader(http.StatusFound)
		case "gemini.google.com":
			if r.URL.Path == "/" && r.URL.Query().Get("redir") == "app" {
				w.Header().Set("Location", "https://gemini.google.com/app?hl=ru")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><div>Gemini chat ready</div></body></html>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	defer closeSrv()

	dialToSrv := func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		mu.Lock()
		dialedHosts = append(dialedHosts, targetAddr)
		mu.Unlock()
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srvAddr)
	}

	// 1. Clean Gemini passes even when www.google.com serves /sorry/ CAPTCHA.
	if err := probeGeminiGeoWithTarget(context.Background(), node, dialToSrv, 3*time.Second, defaultGeminiGeoProbeURL, pool); err != nil {
		t.Fatalf("expected clean Gemini probe to pass, got %v", err)
	}
	if len(dialedHosts) != 1 || dialedHosts[0] != "gemini.google.com:443" {
		t.Fatalf("expected ProbeNodeGeminiClean to dial only gemini.google.com:443, got %v", dialedHosts)
	}

	// Redirect on same host to /app?hl=ru also passes when final HTML is clean.
	if err := probeGeminiGeoWithTarget(context.Background(), node, dialToSrv, 3*time.Second, "https://gemini.google.com/?hl=ru&redir=app", pool); err != nil {
		t.Fatalf("expected clean redirected Gemini probe to pass, got %v", err)
	}

	// Public ProbeNodeGeminiClean rejects untrusted TLS cert.
	if err := ProbeNodeGeminiClean(context.Background(), node, dialToSrv, 2*time.Second); err == nil {
		t.Fatal("expected ProbeNodeGeminiClean to reject untrusted TLS cert")
	}

	// 2. Country-unsupported Gemini HTML returns ErrGeminiGeoBlocked (NOT ErrGoogleSearchBlocked).
	geoBlockedCases := []struct {
		name   string
		status int
		body   string
	}{
		{"ru_header", http.StatusOK, `<html><body><h1>Gemini пока не поддерживается в вашей стране</h1></body></html>`},
		{"ru_short", http.StatusOK, `<html><body>Gemini не поддерживается</body></html>`},
		{"en_not_available", http.StatusOK, `<html><body>Gemini is not available in your country.</body></html>`},
		{"en_isnt_supported", http.StatusOK, `<html><body>Gemini isn&#39;t supported in your country yet.</body></html>`},
		{"http_403_with_geo_text", http.StatusForbidden, `<html><body>Gemini is not available in your country.</body></html>`},
		{"ru_unavailable_country", http.StatusOK, `<html><body>Сервис Gemini пока недоступен в вашей стране</body></html>`},
		{"ru_unavailable_region", http.StatusOK, `<html><body>Эта функция недоступна в вашем регионе</body></html>`},
		{"en_chrome_region_hex_apos", http.StatusOK, `<html><body>Gemini in Chrome isn&#x27;t available in your region.</body></html>`},
		{"en_user_location_400", http.StatusBadRequest, `{"error":{"message":"User location is not supported for the API use."}}`},
		{"en_unavailable_region", http.StatusOK, `<html><body>This feature is unavailable in your region.</body></html>`},
	}
	for _, tc := range geoBlockedCases {
		t.Run("geo_blocked_"+tc.name, func(t *testing.T) {
			addr, p, closeFn := newTestTLSCertForHosts(t, []string{"gemini.google.com"}, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			defer closeFn()

			dialFn := func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
			}
			err := probeGeminiGeoWithTarget(context.Background(), node, dialFn, 2*time.Second, defaultGeminiGeoProbeURL, p)
			if !errors.Is(err, ErrGeminiGeoBlocked) {
				t.Fatalf("expected ErrGeminiGeoBlocked for %s, got %v", tc.name, err)
			}
			if errors.Is(err, ErrGoogleSearchBlocked) {
				t.Fatalf("did not expect ErrGoogleSearchBlocked for geo-unsupported %s, got %v", tc.name, err)
			}
		})
	}

	// 3. Outdated browser banner and harmless region words without country restriction must not false-positive as ErrGeminiGeoBlocked.
	for _, harmless := range []string{
		`<html><body>Ваш браузер не поддерживается</body></html>`,
		`<html><body><h1>Gemini</h1><p>Explore region insights and browser tips.</p></body></html>`,
	} {
		browserAddr, browserPool, closeBrowser := newTestTLSCertForHosts(t, []string{"gemini.google.com"}, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(harmless))
		})
		if err := probeGeminiGeoWithTarget(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", browserAddr)
		}, 2*time.Second, defaultGeminiGeoProbeURL, browserPool); err != nil {
			closeBrowser()
			t.Fatalf("expected non-geo body %q not to trigger ErrGeminiGeoBlocked, got %v", harmless, err)
		}
		closeBrowser()
	}

	// 4. Gemini /sorry/ redirect returns ErrGoogleSearchBlocked; HTTP 403/503 returns error.
	sorryAddr, sorryPool, closeSorry := newTestTLSCertForHosts(t, []string{"gemini.google.com"}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://www.google.com/sorry/index?continue=https://gemini.google.com/?hl=ru")
		w.WriteHeader(http.StatusFound)
	})
	defer closeSorry()
	if err := probeGeminiGeoWithTarget(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", sorryAddr)
	}, 2*time.Second, defaultGeminiGeoProbeURL, sorryPool); !errors.Is(err, ErrGoogleSearchBlocked) {
		t.Fatalf("expected ErrGoogleSearchBlocked when gemini redirects to /sorry/, got %v", err)
	}

	for _, status := range []int{http.StatusForbidden, http.StatusServiceUnavailable} {
		t.Run(fmt.Sprintf("http_%d", status), func(t *testing.T) {
			addr, p, closeFn := newTestTLSCertForHosts(t, []string{"gemini.google.com"}, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			})
			defer closeFn()
			err := probeGeminiGeoWithTarget(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
			}, 2*time.Second, defaultGeminiGeoProbeURL, p)
			if err == nil {
				t.Fatalf("expected HTTP %d from gemini probe to return error", status)
			}
		})
	}
}

func TestSetDefaultEntryIPLookupNetworkAndDirectDialFallback(t *testing.T) {
	origTombstones := Tombstones
	Tombstones = NewTombstoneManager()
	entryIPGeoCache.clear()

	entryIPLookupMu.Lock()
	origBatchURL := entryIPBatchURL
	origBatchClient := entryIPBatchClient
	origResolver := entryIPResolveHostAddrs
	origDefDial := defaultEntryDirectDial
	origDefResolve := defaultEntryResolveAddrs
	entryIPLookupMu.Unlock()

	t.Cleanup(func() {
		Tombstones = origTombstones
		entryIPGeoCache.clear()
		entryIPLookupMu.Lock()
		entryIPBatchURL = origBatchURL
		entryIPBatchClient = origBatchClient
		entryIPResolveHostAddrs = origResolver
		defaultEntryDirectDial = origDefDial
		defaultEntryResolveAddrs = origDefResolve
		entryIPLookupMu.Unlock()
	})

	batchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var queries []string
		if err := json.NewDecoder(r.Body).Decode(&queries); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		type respItem struct {
			Status      string `json:"status"`
			Query       string `json:"query"`
			CountryCode string `json:"countryCode"`
		}
		resp := make([]respItem, 0, len(queries))
		for _, q := range queries {
			switch q {
			case "189.74.118.4":
				resp = append(resp, respItem{Status: "success", Query: q, CountryCode: "RU"})
			default:
				resp = append(resp, respItem{Status: "success", Query: q, CountryCode: "DE"})
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer batchSrv.Close()

	srvHost, srvPort, err := net.SplitHostPort(strings.TrimPrefix(batchSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	var defaultDialCalls atomic.Int32
	var dialedAddrs []string
	var resolvedHosts []string
	var mu sync.Mutex

	defaultDialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		defaultDialCalls.Add(1)
		mu.Lock()
		dialedAddrs = append(dialedAddrs, addr)
		mu.Unlock()
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, addr)
	}
	defaultResolveFn := func(_ context.Context, host string) ([]net.IP, error) {
		mu.Lock()
		resolvedHosts = append(resolvedHosts, host)
		mu.Unlock()
		switch host {
		case "batch.local.test":
			return []net.IP{net.ParseIP(srvHost)}, nil
		case "ru-entry.local.test":
			return []net.IP{net.ParseIP("189.74.118.4")}, nil
		case "de-entry.local.test":
			return []net.IP{net.ParseIP("88.198.10.20")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	// Point entryIPBatchURL to synthetic hostname so defaultEntryResolveAddrs must resolve both
	// target node domains AND the batch endpoint hostname without OS DNS leaks.
	entryIPLookupMu.Lock()
	entryIPBatchURL = "http://batch.local.test:" + srvPort + "/batch?fields=query,countryCode,status"
	entryIPBatchClient = nil
	entryIPResolveHostAddrs = nil
	entryIPLookupMu.Unlock()

	SetDefaultEntryIPLookupNetwork(defaultDialFn, defaultResolveFn)

	got := LookupEntryIPCountriesBatch(context.Background(), []string{"ru-entry.local.test", "de-entry.local.test"}, nil)
	if got["ru-entry.local.test"] != "RU" || got["de-entry.local.test"] != "DE" {
		t.Fatalf("expected RU/DE via registered default network helpers, got %+v", got)
	}
	if defaultDialCalls.Load() == 0 {
		t.Fatal("expected LookupEntryIPCountriesBatch(..., nil) to dial via registered defaultEntryDirectDial")
	}
	mu.Lock()
	dialSnap := append([]string(nil), dialedAddrs...)
	resSnap := append([]string(nil), resolvedHosts...)
	mu.Unlock()
	expectedBatchAddr := net.JoinHostPort(srvHost, srvPort)
	if len(dialSnap) == 0 || dialSnap[0] != expectedBatchAddr {
		t.Fatalf("expected HTTP batch connection dialed to DoH-resolved IP %s, got %v", expectedBatchAddr, dialSnap)
	}
	if len(resSnap) < 3 {
		t.Fatalf("expected defaultEntryResolveAddrs called for node domains and batch host, got %v", resSnap)
	}

	// Verify SetDefaultDirectDialer automatically propagates into verifyNodesWithGeoInternal.
	entryIPGeoCache.clear()
	defaultDialCalls.Store(0)
	var explicitDialCalls atomic.Int32
	SetDefaultDirectDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		explicitDialCalls.Add(1)
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, addr)
	})

	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tls204.Certificate())
	geoDE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"query":"88.198.10.20","countryCode":"DE","org":"Hetzner","as":"AS24940 Hetzner"}`))
	}))
	defer geoDE.Close()

	dialProxy := func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: time.Second}
		if targetAddr == tls204.Listener.Addr().String() {
			return d.DialContext(ctx, "tcp", targetAddr)
		}
		return d.DialContext(ctx, "tcp", strings.TrimPrefix(geoDE.URL, "http://"))
	}
	verified, _, attempted := VerifyNodesLayeredWithGeoTracked(
		context.Background(),
		[]harvester.ProxyNode{
			{ID: "ru_entry_relay", Protocol: "vless", Host: "ru-entry.local.test", Port: 443, CountryCode: "AZ"},
			{ID: "de_entry_relay", Protocol: "vless", Host: "de-entry.local.test", Port: 443, CountryCode: "DE"},
		},
		dialProxy,
		[]E2EProbeTarget{{
			Addr:       tls204.Listener.Addr().String(),
			ServerName: "example.com",
			HostHeader: "example.com",
			Path:       "/generate_204",
			RootCAs:    pool,
		}},
		[]string{geoDE.URL},
		2,
		2*time.Second,
	)
	if explicitDialCalls.Load() == 0 {
		t.Fatal("expected VerifyNodesLayeredWithGeoTracked to use SetDefaultDirectDialer for entry-IP lookup")
	}
	if len(verified) != 1 || verified[0].ID != "de_entry_relay" || verified[0].EntryCountry != "DE" {
		t.Fatalf("expected only de_entry_relay verified after RU entry rejection, got %+v", verified)
	}
	if _, ok := attempted["ru_entry_relay"]; !ok {
		t.Fatalf("expected ru_entry_relay recorded in attemptedKeys, got %v", attempted)
	}
}

func TestProbeNodeClaudeCleanAndOpenAIClean(t *testing.T) {
	node := harvester.ProxyNode{ID: "de_ai_1", Protocol: "vless", Host: "88.198.10.20", Port: 443, CountryCode: "DE"}

	// 1. Clean Claude API (401 auth needed) + clean claude.ai (302 /login).
	claudeOKAddr, claudeOKPool, closeClaudeOK := newTestTLSCertForHosts(t, []string{"api.anthropic.com", "claude.ai"}, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "api.anthropic.com":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}`))
		case "claude.ai":
			w.Header().Set("Location", "https://claude.ai/login")
			w.WriteHeader(http.StatusFound)
		}
	})
	defer closeClaudeOK()

	claudeOKDial := func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", claudeOKAddr)
	}
	if err := probeClaudeCleanWithTargets(context.Background(), node, claudeOKDial, 2*time.Second, []string{"https://api.anthropic.com/v1/messages", "https://claude.ai/"}, claudeOKPool); err != nil {
		t.Fatalf("expected clean Claude probe to pass, got %v", err)
	}

	// Untrusted cert must fail public ProbeNodeClaudeClean.
	if err := ProbeNodeClaudeClean(context.Background(), node, claudeOKDial, time.Second); err == nil {
		t.Fatal("expected ProbeNodeClaudeClean to reject untrusted cert")
	}

	// 2. Claude geo-blocked redirect (app-unavailable-in-region) & API 403 forbidden must return ErrClaudeGeoBlocked.
	claudeRedirAddr, claudeRedirPool, closeClaudeRedir := newTestTLSCertForHosts(t, []string{"api.anthropic.com", "claude.ai"}, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "api.anthropic.com":
			w.WriteHeader(http.StatusMethodNotAllowed)
		case "claude.ai":
			w.Header().Set("Location", "https://claude.com/app-unavailable-in-region#_")
			w.WriteHeader(http.StatusFound)
		}
	})
	defer closeClaudeRedir()
	err := probeClaudeCleanWithTargets(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", claudeRedirAddr)
	}, 2*time.Second, []string{"https://api.anthropic.com/v1/messages", "https://claude.ai/"}, claudeRedirPool)
	if !errors.Is(err, ErrClaudeGeoBlocked) {
		t.Fatalf("expected ErrClaudeGeoBlocked on app-unavailable-in-region redirect, got %v", err)
	}

	claude403Addr, claude403Pool, closeClaude403 := newTestTLSCertForHosts(t, []string{"api.anthropic.com"}, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"type":"forbidden","message":"Request not allowed"}}`))
	})
	defer closeClaude403()
	err = probeClaudeCleanWithTargets(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", claude403Addr)
	}, 2*time.Second, []string{"https://api.anthropic.com/v1/messages"}, claude403Pool)
	if !errors.Is(err, ErrClaudeGeoBlocked) {
		t.Fatalf("expected ErrClaudeGeoBlocked on Anthropic HTTP 403, got %v", err)
	}

	// 3. Clean OpenAI API (401 invalid_request_error) + clean chatgpt.com (200 OK).
	openaiOKAddr, openaiOKPool, closeOpenAIOK := newTestTLSCertForHosts(t, []string{"api.openai.com", "chatgpt.com"}, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "api.openai.com":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"You didn't provide an API key.","type":"invalid_request_error"}}`))
		case "chatgpt.com":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>ChatGPT ready</body></html>`))
		}
	})
	defer closeOpenAIOK()
	if err := probeOpenAICleanWithTargets(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", openaiOKAddr)
	}, 2*time.Second, []string{"https://api.openai.com/v1/models", "https://chatgpt.com/"}, openaiOKPool); err != nil {
		t.Fatalf("expected clean OpenAI probe to pass, got %v", err)
	}

	// 4. OpenAI unsupported_country_region_territory & Cloudflare challenge must return ErrOpenAIGeoBlocked.
	openaiGeoAddr, openaiGeoPool, closeOpenAIGeo := newTestTLSCertForHosts(t, []string{"api.openai.com"}, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"unsupported_country_region_territory","message":"Country, region, or territory not supported"}}`))
	})
	defer closeOpenAIGeo()
	err = probeOpenAICleanWithTargets(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", openaiGeoAddr)
	}, 2*time.Second, []string{"https://api.openai.com/v1/models"}, openaiGeoPool)
	if !errors.Is(err, ErrOpenAIGeoBlocked) {
		t.Fatalf("expected ErrOpenAIGeoBlocked on unsupported_country_region_territory, got %v", err)
	}

	openaiCFAddr, openaiCFPool, closeOpenAICF := newTestTLSCertForHosts(t, []string{"chatgpt.com"}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
	})
	defer closeOpenAICF()
	err = probeOpenAICleanWithTargets(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", openaiCFAddr)
	}, 2*time.Second, []string{"https://chatgpt.com/"}, openaiCFPool)
	if !errors.Is(err, ErrOpenAIGeoBlocked) {
		t.Fatalf("expected ErrOpenAIGeoBlocked on Cf-Mitigated challenge, got %v", err)
	}
}

func TestResolveNodeEgressGeoMeta_ConcurrentFallbackAfterTop2Fail(t *testing.T) {
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer failSrv.Close()

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2500 * time.Millisecond)
		w.WriteHeader(http.StatusGatewayTimeout)
	}))
	defer slowSrv.Close()

	fbOkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.77","country":"DE"}`))
	}))
	defer fbOkSrv.Close()

	node := harvester.ProxyNode{ID: "geo_fb", Protocol: "socks5", Host: "198.51.100.2", Port: 1080}
	dialFn := func(ctx context.Context, _ harvester.ProxyNode, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	meta, err := ResolveNodeEgressGeoMeta(ctx, node, dialFn, []string{
		failSrv.URL,
		failSrv.URL,
		slowSrv.URL,
		fbOkSrv.URL,
	})
	if err != nil || meta.CountryCode != "DE" || meta.IP != "203.0.113.77" {
		t.Fatalf("expected concurrent fallback to resolve (203.0.113.77, DE), got %+v err=%v", meta, err)
	}
}

func TestProbeNodeGoogleGeoCountryAndO3yKUbAndEntryFallback(t *testing.T) {
	node := harvester.ProxyNode{ID: "geo_test_nl", Protocol: "vless", Host: "198.51.100.77", Port: 443, CountryCode: "NL"}

	// 1. Both O3yKUb "Russia" and YouTube INNERTUBE_CONTEXT_GL "RU" trigger ErrGoogleGeoBanned + isGoogleSearchRussiaLocation.
	ruGoogleHTML := `<html><body><style>.x{}</style><div class="O3yKUb">Russia</div><div class="g55egf"></div></body></html>`
	cleanGoogleHTML := `<html><body><div class="O3yKUb">Netherlands</div></body></html>`
	ruYTHMTL := `<html><head><script>ytcfg.set({"CLIENT_CANARY_STATE":"none","GL":"RU","INNERTUBE_CONTEXT_GL":"RU"});</script></head></html>`
	nlYTHMTL := `<html><head><script>ytcfg.set({"CLIENT_CANARY_STATE":"none","GL":"NL","INNERTUBE_CONTEXT_GL":"NL"});</script></head></html>`

	if !isGoogleSearchRussiaLocation(ruGoogleHTML) {
		t.Fatal("expected isGoogleSearchRussiaLocation to catch O3yKUb Russia badge")
	}
	if isGoogleSearchRussiaLocation(cleanGoogleHTML) {
		t.Fatal("did not expect isGoogleSearchRussiaLocation to flag O3yKUb Netherlands badge")
	}
	if isGoogleSearchRussiaLocation(`<html><body><div>Search result mentioning Russia and O3yKUb</div></body></html>`) {
		t.Fatal("did not expect non-tag snippet mentioning Russia/O3yKUb to false-positive")
	}

	var mode atomic.Int32
	srvAddr, srvPool, closeSrv := newTestTLSCertForHosts(t, []string{"www.google.com", "www.youtube.com"}, func(w http.ResponseWriter, r *http.Request) {
		m := mode.Load()
		switch r.Host {
		case "www.google.com":
			w.WriteHeader(http.StatusOK)
			if m == 1 || m == 3 {
				_, _ = w.Write([]byte(ruGoogleHTML))
			} else {
				_, _ = w.Write([]byte(cleanGoogleHTML))
			}
		case "www.youtube.com":
			w.WriteHeader(http.StatusOK)
			if m == 2 || m == 3 {
				_, _ = w.Write([]byte(ruYTHMTL))
			} else {
				_, _ = w.Write([]byte(nlYTHMTL))
			}
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	defer closeSrv()
	dialFn := func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srvAddr)
	}

	// Clean NL passes.
	mode.Store(0)
	if err := probeNodeGoogleGeoCountryWithTargets(context.Background(), node, dialFn, 3*time.Second, "https://www.google.com/", "https://www.youtube.com/", srvPool); err != nil {
		t.Fatalf("expected clean NL Google+YT geo probe to pass, got %v", err)
	}
	// Public entrypoint rejects self-signed cert.
	if err := ProbeNodeGoogleGeoCountry(context.Background(), node, dialFn, time.Second); err == nil {
		t.Fatal("expected public ProbeNodeGoogleGeoCountry to reject untrusted cert")
	}

	// Only Google O3yKUb=Russia fails with ErrGoogleGeoBanned.
	mode.Store(1)
	if err := probeNodeGoogleGeoCountryWithTargets(context.Background(), node, dialFn, 3*time.Second, "https://www.google.com/", "https://www.youtube.com/", srvPool); !errors.Is(err, ErrGoogleGeoBanned) {
		t.Fatalf("expected ErrGoogleGeoBanned on Google O3yKUb=Russia, got %v", err)
	}
	// Only YouTube INNERTUBE_CONTEXT_GL=RU fails with ErrGoogleGeoBanned.
	mode.Store(2)
	if err := probeNodeGoogleGeoCountryWithTargets(context.Background(), node, dialFn, 3*time.Second, "https://www.google.com/", "https://www.youtube.com/", srvPool); !errors.Is(err, ErrGoogleGeoBanned) {
		t.Fatalf("expected ErrGoogleGeoBanned on YouTube GL=RU, got %v", err)
	}

	// Google Search /sorry/ CAPTCHA alone must NOT cause ErrGoogleGeoBanned when YouTube GL is clean NL!
	captchaAddr, captchaPool, closeCaptcha := newTestTLSCertForHosts(t, []string{"www.google.com", "www.youtube.com"}, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "www.google.com" {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`<div class="g-recaptcha"></div>`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(nlYTHMTL))
	})
	defer closeCaptcha()
	dialCaptcha := func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", captchaAddr)
	}
	if err := probeNodeGoogleGeoCountryWithTargets(context.Background(), node, dialCaptcha, 3*time.Second, "https://www.google.com/", "https://www.youtube.com/", captchaPool); err != nil {
		t.Fatalf("expected Google CAPTCHA + clean YouTube NL to pass ProbeNodeGoogleGeoCountry, got %v", err)
	}

	// 2. LookupEntryIPCountriesBatch falls back to api.country.is when default ip-api.com batch returns 429/fails.
	entryIPGeoCache.clear()
	entryIPLookupMu.Lock()
	origBatchURL := entryIPBatchURL
	origBatchClient := entryIPBatchClient
	origFBURL := entryIPFallbackBaseURL
	origFBClient := entryIPFallbackClient
	entryIPLookupMu.Unlock()
	t.Cleanup(func() {
		entryIPGeoCache.clear()
		entryIPLookupMu.Lock()
		entryIPBatchURL = origBatchURL
		entryIPBatchClient = origBatchClient
		entryIPFallbackBaseURL = origFBURL
		entryIPFallbackClient = origFBClient
		entryIPLookupMu.Unlock()
	})

	fbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/37.139.42.179") {
			_, _ = w.Write([]byte(`{"ip":"37.139.42.179","country":"RU"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ip":"88.198.10.20","country":"DE"}`))
	}))
	defer fbSrv.Close()

	// Point default batch call through failing dialFn so direct ip-api.com fails, triggering api.country.is fallback cleanly.
	entryIPLookupMu.Lock()
	entryIPFallbackBaseURL = fbSrv.URL
	entryIPFallbackClient = fbSrv.Client()
	entryIPLookupMu.Unlock()

	fbRes := LookupEntryIPCountriesBatch(context.Background(), []string{"37.139.42.179", "88.198.10.20"}, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("ip-api direct blocked")
	})
	if fbRes["37.139.42.179"] != "RU" || fbRes["88.198.10.20"] != "DE" {
		t.Fatalf("expected api.country.is fallback to return {37.139.42.179:RU, 88.198.10.20:DE}, got %+v", fbRes)
	}
}

func TestBidirectionalSpeedTierAndTurtleRanking(t *testing.T) {
	trueFlag := true
	falseFlag := false

	// 1. isMeasuredSlowTurtle catches both slow download (<1.5) and slow upload (<1.5) while ignoring unmeasured (0).
	if isMeasuredSlowTurtle(harvester.ProxyNode{SpeedMbps: 0, UploadMbps: 0}) {
		t.Fatal("unmeasured 0/0 node must not be classified as slow turtle")
	}
	if !isMeasuredSlowTurtle(harvester.ProxyNode{SpeedMbps: 1.49, UploadMbps: 20.0}) {
		t.Fatal("expected SpeedMbps=1.49 to be classified as slow turtle")
	}
	if !isMeasuredSlowTurtle(harvester.ProxyNode{SpeedMbps: 40.0, UploadMbps: 0.8}) {
		t.Fatal("expected asymmetric UploadMbps=0.8 to be classified as slow turtle")
	}
	if isMeasuredSlowTurtle(harvester.ProxyNode{SpeedMbps: 1.5, UploadMbps: 1.5}) {
		t.Fatal("expected 1.5/1.5 node NOT to be classified as slow turtle")
	}

	// 2. isBidirectionalTier0Node boundary checks (>=15/15 Mbps, PingMs 1..500ms).
	if !isBidirectionalTier0Node(harvester.ProxyNode{SpeedMbps: 15.0, UploadMbps: 15.0, PingMs: 500}) {
		t.Fatal("expected exact 15/15 @ 500ms boundary to satisfy Tier 0")
	}
	if !isBidirectionalTier0Node(harvester.ProxyNode{SpeedMbps: 22.0, UploadMbps: 18.0, PingMs: 1}) {
		t.Fatal("expected 22/18 @ 1ms to satisfy Tier 0")
	}
	for _, nonTier0 := range []harvester.ProxyNode{
		{ID: "low_down", SpeedMbps: 14.9, UploadMbps: 30.0, PingMs: 50},
		{ID: "low_up", SpeedMbps: 40.0, UploadMbps: 14.9, PingMs: 50},
		{ID: "unmeas_up", SpeedMbps: 40.0, UploadMbps: 0, PingMs: 50},
		{ID: "zero_ping", SpeedMbps: 40.0, UploadMbps: 40.0, PingMs: 0},
		{ID: "high_ping", SpeedMbps: 40.0, UploadMbps: 40.0, PingMs: 501},
	} {
		if isBidirectionalTier0Node(nonTier0) {
			t.Fatalf("expected %s not to satisfy Strict Tier 0: %+v", nonTier0.ID, nonTier0)
		}
	}

	// 3. checkerBidirectionalSpeedTier covers all 6 tiers (0..5).
	tierCases := []struct {
		name string
		node harvester.ProxyNode
		want int
	}{
		{"tier0_15_15_500", harvester.ProxyNode{SpeedMbps: 15.0, UploadMbps: 15.0, PingMs: 500}, 0},
		{"tier1_15_unmeas_up", harvester.ProxyNode{SpeedMbps: 20.0, UploadMbps: 0, PingMs: 250}, 1},
		{"tier1_15_15_700ms", harvester.ProxyNode{SpeedMbps: 20.0, UploadMbps: 20.0, PingMs: 700}, 1},
		{"tier2_emerg_10_10", harvester.ProxyNode{SpeedMbps: 10.0, UploadMbps: 10.0, PingMs: 120}, 2},
		{"tier2_asym_40_8", harvester.ProxyNode{SpeedMbps: 40.0, UploadMbps: 8.0, PingMs: 120}, 2},
		{"tier3_emerg_2_2", harvester.ProxyNode{SpeedMbps: 2.5, UploadMbps: 2.5, PingMs: 120}, 3},
		{"tier3_asym_40_3", harvester.ProxyNode{SpeedMbps: 40.0, UploadMbps: 3.0, PingMs: 120}, 3},
		{"tier4_unmeasured", harvester.ProxyNode{SpeedMbps: 0, UploadMbps: 0, PingMs: 80}, 4},
		{"tier5_turtle_down", harvester.ProxyNode{SpeedMbps: 0.9, UploadMbps: 20.0, PingMs: 40}, 5},
		{"tier5_turtle_up", harvester.ProxyNode{SpeedMbps: 40.0, UploadMbps: 0.9, PingMs: 40}, 5},
	}
	for _, tc := range tierCases {
		if got := checkerBidirectionalSpeedTier(tc.node); got != tc.want {
			t.Fatalf("checkerBidirectionalSpeedTier(%s) = %d, want %d", tc.name, got, tc.want)
		}
	}

	// 4. SelectBestNode: Strict Tier 0 (FI 400ms 18/18) outranks asymmetric 40/3 DE, 10/10 NL, and 30/0 US.
	asymDE := harvester.ProxyNode{ID: "de_40_3", Protocol: "vless", Host: "1.1.1.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 40, SpeedMbps: 40.0, UploadMbps: 3.0}
	sub15NL := harvester.ProxyNode{ID: "nl_10_10", Protocol: "vless", Host: "1.1.1.2", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 50, SpeedMbps: 10.0, UploadMbps: 10.0}
	unmeasUpUS := harvester.ProxyNode{ID: "us_30_0", Protocol: "vless", Host: "1.1.1.3", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 30, SpeedMbps: 30.0, UploadMbps: 0}
	tier0FI := harvester.ProxyNode{ID: "fi_18_18_t0", Protocol: "vless", Host: "1.1.1.4", Port: 443, CountryCode: "FI", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 400, SpeedMbps: 18.0, UploadMbps: 18.0}

	if best := SelectBestNode([]harvester.ProxyNode{asymDE, sub15NL, unmeasUpUS, tier0FI}, "AUTO"); best == nil || best.ID != tier0FI.ID {
		t.Fatalf("expected Strict Tier 0 %s to beat asymmetric/sub15/unmeasUp nodes, got %+v", tier0FI.ID, best)
	}

	// Turtle upload (40/0.8) must lose to emergency 2/2 and unmeasured 0/0.
	turtleUpDE := harvester.ProxyNode{ID: "de_40_turtle_up", Protocol: "vless", Host: "1.1.1.5", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 20, SpeedMbps: 40.0, UploadMbps: 0.8}
	emergNL := harvester.ProxyNode{ID: "nl_2_2", Protocol: "vless", Host: "1.1.1.6", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 200, SpeedMbps: 2.0, UploadMbps: 2.0}
	if best := SelectBestNode([]harvester.ProxyNode{turtleUpDE, emergNL}, "AUTO"); best == nil || best.ID != emergNL.ID {
		t.Fatalf("expected emergency %s to beat slow-upload turtle %s, got %+v", emergNL.ID, turtleUpDE.ID, best)
	}

	// Existing E2EVerified & GoogleClean invariants remain intact even against faster Tier 0 numbers.
	bwFast := harvester.ProxyNode{ID: "de_bw_25_25", Protocol: "vless", Host: "1.1.1.7", Port: 443, CountryCode: "DE", IsAlive: true, BrowserVerified: true, E2EVerified: false, PingMs: 20, SpeedMbps: 25.0, UploadMbps: 25.0}
	if best := SelectBestNode([]harvester.ProxyNode{bwFast, emergNL}, "AUTO"); best == nil || best.ID != emergNL.ID {
		t.Fatalf("expected E2EVerified %s to beat !E2EVerified %s, got %+v", emergNL.ID, bwFast.ID, best)
	}
	dirtyTier0 := harvester.ProxyNode{ID: "de_dirty_t0", Protocol: "vless", Host: "1.1.1.8", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, GoogleClean: &falseFlag, PingMs: 20, SpeedMbps: 30.0, UploadMbps: 30.0}
	if best := SelectBestNode([]harvester.ProxyNode{dirtyTier0, emergNL}, "AUTO"); best == nil || best.ID != emergNL.ID {
		t.Fatalf("expected GoogleClean!=false %s to beat GoogleClean=false %s, got %+v", emergNL.ID, dirtyTier0.ID, best)
	}

	// 5. CountrySummary.UploadMbps tracks max UploadMbps per country and serializes as upload_mbps.
	top := SelectTopCountries([]harvester.ProxyNode{
		{ID: "de_1", Protocol: "vless", Host: "1.1.1.10", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 30, SpeedMbps: 20.0, UploadMbps: 12.5},
		{ID: "de_2", Protocol: "vless", Host: "1.1.1.11", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 60, SpeedMbps: 16.0, UploadMbps: 27.4},
		{ID: "nl_1", Protocol: "vless", Host: "1.1.1.12", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 40, SpeedMbps: 18.0, UploadMbps: 0},
	})
	if len(top) != 2 || top[0].CountryCode != "DE" || top[0].UploadMbps != 27.4 || top[1].CountryCode != "NL" || top[1].UploadMbps != 0 {
		t.Fatalf("unexpected CountrySummary UploadMbps aggregation: %+v", top)
	}
	rawJSON, err := json.Marshal(top[0])
	if err != nil || !strings.Contains(string(rawJSON), `"upload_mbps":27.4`) {
		t.Fatalf("expected CountrySummary JSON to include upload_mbps, got %s err=%v", string(rawJSON), err)
	}
}

func TestDefaultGeoIPURLsOrderAndIsAICDNFrontedOrWorkerNode(t *testing.T) {
	if len(DefaultGeoIPURLs) < 5 {
		t.Fatalf("expected 5 DefaultGeoIPURLs, got %v", DefaultGeoIPURLs)
	}
	if !strings.Contains(DefaultGeoIPURLs[2], "ipinfo.io/json") {
		t.Fatalf("expected DefaultGeoIPURLs[2] to be ipinfo.io/json before Cloudflare trace, got %q", DefaultGeoIPURLs[2])
	}
	if !strings.Contains(DefaultGeoIPURLs[3], "cloudflare.com/cdn-cgi/trace") || !strings.Contains(DefaultGeoIPURLs[4], "cloudflare.com/cdn-cgi/trace") {
		t.Fatalf("expected Cloudflare trace at indices 3..4, got %v", DefaultGeoIPURLs)
	}

	cdnNodes := []harvester.ProxyNode{
		{ID: "asn_cf", Host: "198.51.100.1", EgressASN: "AS13335 Cloudflare, Inc."},
		{ID: "org_cf", Host: "198.51.100.2", EgressASN: "Cloudflare London LLC"},
		{ID: "host_pages", Host: "my-proxy.pages.dev"},
		{ID: "host_workers", Host: "edge.myteam.workers.dev"},
		{ID: "host_zoom", Host: "ev.zoom.us"},
		{ID: "host_cdn", Host: "cdn.example.com"},
		{ID: "ws_worker_sni", Host: "104.21.1.2", Security: "tls", Transport: "ws", HostHeader: "relay.workers.dev"},
		{ID: "ws_pages_sni", Host: "104.21.1.3", Security: "tls", Transport: "ws", SNI: "app.pages.dev"},
		{ID: "host_trycf", Host: "tunnel.trycloudflare.com"},
		{ID: "host_fastly", Host: "edge.fastly.net"},
		{ID: "remark_cf", Host: "104.21.1.4", Security: "tls", Transport: "ws", Remark: "US-free.cfargotunnel.com"},
	}
	for _, n := range cdnNodes {
		if !IsAICDNFrontedOrWorkerNode(n) {
			t.Fatalf("expected IsAICDNFrontedOrWorkerNode(%s) = true, node=%+v", n.ID, n)
		}
	}

	directNodes := []harvester.ProxyNode{
		{ID: "hetzner", Host: "88.198.10.20", EgressASN: "AS24940 Hetzner Online GmbH"},
		{ID: "leaseweb", Host: "141.193.213.21", EgressASN: "AS60781 LeaseWeb Netherlands B.V.", Security: "tls", Transport: "ws", HostHeader: "free-server.techsonic.dev", SNI: "free-server.techsonic.dev"},
		{ID: "asn_133350", Host: "198.51.100.10", EgressASN: "AS133350 Example Telecom"},
		{ID: "reality_camo", Host: "198.51.100.11", Security: "reality", SNI: "www.zoom.us"},
		{ID: "ws_cdn_header", Host: "198.51.100.12", Security: "tls", Transport: "ws", HostHeader: "cdn.example.com", SNI: "cdn.example.com"},
	}
	for _, n := range directNodes {
		if IsAICDNFrontedOrWorkerNode(n) {
			t.Fatalf("expected IsAICDNFrontedOrWorkerNode(%s) = false, node=%+v", n.ID, n)
		}
	}
}

func TestProbeNodeGoogleSearchClean_EUConsentCookieAndRedirect(t *testing.T) {
	node := harvester.ProxyNode{ID: "de_eu_consent", Protocol: "vless", Host: "198.51.100.22", Port: 443, CountryCode: "DE"}

	var (
		mu          sync.Mutex
		cookiesSeen []string
		hostsSeen   []string
	)
	addr, pool, closeFn := newTestTLSCertForHosts(t, []string{"www.google.com", "consent.google.com", "www.google.de"}, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookiesSeen = append(cookiesSeen, r.Header.Get("Cookie"))
		hostsSeen = append(hostsSeen, r.Host)
		mu.Unlock()
		switch r.Host {
		case "www.google.com":
			if r.URL.Query().Get("consent_done") == "1" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html><body><div>2</div></body></html>"))
				return
			}
			w.Header().Set("Location", "https://consent.google.com/m?continue=https://www.google.com/search?q=1+1&consent_done=1")
			w.WriteHeader(http.StatusFound)
		case "consent.google.com":
			w.Header().Set("Location", "https://www.google.com/search?q=1+1&consent_done=1")
			w.WriteHeader(http.StatusFound)
		case "www.google.de":
			w.Header().Set("Location", "https://www.google.com/sorry/index?continue=https://www.google.de/search")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	defer closeFn()

	dialFn := func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
	}

	if err := probeNodeGoogleSearchCleanWithTarget(context.Background(), node, dialFn, 3*time.Second, defaultGoogleSearchProbeURL, pool); err != nil {
		t.Fatalf("expected EU GDPR consent 302 chain to succeed with SOCS cookie, got %v", err)
	}
	if len(cookiesSeen) < 2 || !strings.Contains(cookiesSeen[0], "SOCS=") || !strings.Contains(cookiesSeen[1], "SOCS=") {
		t.Fatalf("expected SOCS consent cookie on initial & redirected requests, got %v", cookiesSeen)
	}
	if len(hostsSeen) != 3 || hostsSeen[0] != "www.google.com" || hostsSeen[1] != "consent.google.com" || hostsSeen[2] != "www.google.com" {
		t.Fatalf("unexpected consent redirect hop chain: %v", hostsSeen)
	}

	// Canonical ccTLD redirect that lands on /sorry/index MUST still fail with ErrGoogleSearchBlocked.
	sorryAddr, sorryPool, closeSorry := newTestTLSCertForHosts(t, []string{"www.google.com", "www.google.de"}, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "www.google.com" {
			w.Header().Set("Location", "https://www.google.de/search?q=1+1")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Location", "https://www.google.com/sorry/index?continue=https://www.google.de/search")
		w.WriteHeader(http.StatusFound)
	})
	defer closeSorry()

	err := probeNodeGoogleSearchCleanWithTarget(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", sorryAddr)
	}, 3*time.Second, defaultGoogleSearchProbeURL, sorryPool)
	if !errors.Is(err, ErrGoogleSearchBlocked) {
		t.Fatalf("expected ErrGoogleSearchBlocked on redirect chain ending at /sorry/index, got %v", err)
	}
}

func TestProbeNodeGoogleGeoCountry_ExpandedBannedCodesAndStrictGuard(t *testing.T) {
	for _, banned := range []string{"RU", "BY", "CN", "IR", "KP", "HK", "MO", "CU", "SY", "AF", "MM"} {
		if !isGoogleBannedGeoCode(banned) {
			t.Fatalf("expected isGoogleBannedGeoCode(%q) = true", banned)
		}
	}
	for _, allowed := range []string{"DE", "NL", "US", "SG", "JP", ""} {
		if isGoogleBannedGeoCode(allowed) {
			t.Fatalf("expected isGoogleBannedGeoCode(%q) = false", allowed)
		}
	}

	node := harvester.ProxyNode{ID: "geo_strict", Protocol: "vless", Host: "198.51.100.88", Port: 443, CountryCode: "DE"}
	nlYT := `<html><head><script>ytcfg.set({"GL":"NL","INNERTUBE_CONTEXT_GL":"NL"});</script></head></html>`

	// 1. Google HTTP 451 legal block MUST fail with ErrGoogleGeoBanned even if YouTube GL is NL.
	addr451, pool451, close451 := newTestTLSCertForHosts(t, []string{"www.google.com", "www.youtube.com"}, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "www.google.com" {
			w.WriteHeader(http.StatusUnavailableForLegalReasons)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(nlYT))
	})
	defer close451()
	if err := probeNodeGoogleGeoCountryWithTargets(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr451)
	}, 2*time.Second, "https://www.google.com/", "https://www.youtube.com/", pool451); !errors.Is(err, ErrGoogleGeoBanned) {
		t.Fatalf("expected ErrGoogleGeoBanned on www.google.com HTTP 451, got %v", err)
	}

	// 2. Google 403 + YouTube 200 without GL MUST fail (unknown YouTube GL cannot mask Google 403).
	addr403NoGL, pool403NoGL, close403NoGL := newTestTLSCertForHosts(t, []string{"www.google.com", "www.youtube.com"}, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "www.google.com" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>consent shell without GL</body></html>"))
	})
	defer close403NoGL()
	if err := probeNodeGoogleGeoCountryWithTargets(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr403NoGL)
	}, 2*time.Second, "https://www.google.com/", "https://www.youtube.com/", pool403NoGL); err == nil {
		t.Fatal("expected error when www.google.com returns 403 and youtube.com lacks GL")
	}

	// 3. YouTube GL=MM (unsupported region) MUST fail with ErrGoogleGeoBanned even if Google returns 200.
	addrMM, poolMM, closeMM := newTestTLSCertForHosts(t, []string{"www.google.com", "www.youtube.com"}, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if r.Host == "www.youtube.com" {
			_, _ = w.Write([]byte(`<html><script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"MM"});</script></html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><body><div class="O3yKUb">Germany</div></body></html>`))
	})
	defer closeMM()
	if err := probeNodeGoogleGeoCountryWithTargets(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addrMM)
	}, 2*time.Second, "https://www.google.com/", "https://www.youtube.com/", poolMM); !errors.Is(err, ErrGoogleGeoBanned) {
		t.Fatalf("expected ErrGoogleGeoBanned when YouTube GL=MM, got %v", err)
	}
}

func TestProbeAIAccountsEndpoint_OAuthReachabilityAndBlocks(t *testing.T) {
	node := harvester.ProxyNode{ID: "de_oauth", Protocol: "vless", Host: "198.51.100.90", Port: 443, CountryCode: "DE"}
	hosts := []string{"accounts.google.com"}

	okAddr, okPool, closeOK := newTestHTTP2TLSCertForHosts(t, hosts, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/generate_204" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer closeOK()
	if err := probeAIAccountsEndpoint(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", okAddr)
	}, 2*time.Second, okPool); err != nil {
		t.Fatalf("expected HTTP 204 on accounts.google.com/generate_204 to pass, got %v", err)
	}

	for _, tc := range []struct {
		name     string
		status   int
		location string
	}{
		{"http_403", http.StatusForbidden, ""},
		{"http_451", http.StatusUnavailableForLegalReasons, ""},
		{"redirect_sorry", http.StatusFound, "https://www.google.com/sorry/index?continue=https://accounts.google.com/generate_204"},
		{"http_502", http.StatusBadGateway, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badAddr, badPool, closeBad := newTestHTTP2TLSCertForHosts(t, hosts, func(w http.ResponseWriter, r *http.Request) {
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				w.WriteHeader(tc.status)
			})
			defer closeBad()
			if err := probeAIAccountsEndpoint(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", badAddr)
			}, 2*time.Second, badPool); err == nil {
				t.Fatalf("expected probeAIAccountsEndpoint to reject %s", tc.name)
			}
		})
	}
}

func TestResolveNodeEgressGeo_AllowsSlower2100msProxyResponse(t *testing.T) {
	slowValidGeo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2100 * time.Millisecond):
			_, _ = w.Write([]byte(`{"ip":"203.0.113.42","country":"NL"}`))
		case <-r.Context().Done():
		}
	}))
	defer slowValidGeo.Close()

	dial := func(ctx context.Context, _ harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", targetAddr)
	}
	node := harvester.ProxyNode{ID: "nl_slow_geo", Protocol: "vless", Host: "203.0.113.42", Port: 443}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	meta, err := ResolveNodeEgressGeoMeta(ctx, node, dial, []string{slowValidGeo.URL})
	if err != nil || meta.CountryCode != "NL" || meta.IP != "203.0.113.42" {
		t.Fatalf("expected 2100ms proxy GeoIP response to succeed instead of timing out at 1600ms, got meta=%+v err=%v", meta, err)
	}
}

func TestLookupEntryIPCountriesBatch_BlockedIPApiCooldownSkipsRepeatStalls(t *testing.T) {
	entryIPGeoCache.clear()
	entryIPLookupMu.Lock()
	origBatchURL := entryIPBatchURL
	origBatchClient := entryIPBatchClient
	origResolver := entryIPResolveHostAddrs
	origFallbackURL := entryIPFallbackBaseURL
	origFallbackClient := entryIPFallbackClient
	entryIPLookupMu.Unlock()

	t.Cleanup(func() {
		entryIPGeoCache.clear()
		entryIPLookupMu.Lock()
		entryIPBatchURL = origBatchURL
		entryIPBatchClient = origBatchClient
		entryIPResolveHostAddrs = origResolver
		entryIPFallbackBaseURL = origFallbackURL
		entryIPFallbackClient = origFallbackClient
		entryIPLookupMu.Unlock()
		ipApiBatchBlockedUntil.Store(0)
	})

	var fallbackHits atomic.Int32
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		ip := strings.TrimPrefix(r.URL.Path, "/")
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ip":%q,"country":"DE"}`, ip)))
	}))
	defer fallbackSrv.Close()

	var ipApiDials atomic.Int32
	dialFailIPApi := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "ip-api.com:") {
			ipApiDials.Add(1)
			return nil, errors.New("simulated blocked ip-api.com:80")
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
	}

	entryIPLookupMu.Lock()
	entryIPBatchURL = defaultEntryIPBatchURL
	entryIPBatchClient = nil
	entryIPResolveHostAddrs = func(_ context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	entryIPFallbackBaseURL = fallbackSrv.URL
	entryIPFallbackClient = fallbackSrv.Client()
	entryIPLookupMu.Unlock()

	res1 := LookupEntryIPCountriesBatch(context.Background(), []string{"88.198.10.21"}, dialFailIPApi)
	if res1["88.198.10.21"] != "DE" || ipApiDials.Load() == 0 {
		t.Fatalf("expected fallback DE on first failed ip-api call, got res=%+v dials=%d", res1, ipApiDials.Load())
	}
	dialsAfterFirst := ipApiDials.Load()

	res2 := LookupEntryIPCountriesBatch(context.Background(), []string{"88.198.10.22"}, dialFailIPApi)
	if res2["88.198.10.22"] != "DE" || ipApiDials.Load() != dialsAfterFirst {
		t.Fatalf("expected second batch call during cooldown to skip ip-api.com and resolve via country.is, got res=%+v dialsBefore=%d dialsAfter=%d",
			res2, dialsAfterFirst, ipApiDials.Load())
	}
}

func TestUnroutableGlobalIPv6HostPredicate(t *testing.T) {
	if isUnroutableGlobalIPv6Host("::1") || isUnroutableGlobalIPv6Host("1.1.1.1") || isUnroutableGlobalIPv6Host("fe80::1") || isUnroutableGlobalIPv6Host("example.com") {
		t.Fatal("loopback, IPv4, link-local, and hostnames must never be treated as unroutable global IPv6")
	}
	got := isUnroutableGlobalIPv6Host("[2a0f:5707:aaf1::1]")
	if hasGlobalIPv6Route() == got {
		t.Fatalf("isUnroutableGlobalIPv6Host mismatch with hasGlobalIPv6Route=%v, got=%v", hasGlobalIPv6Route(), got)
	}
}

func TestProbeNodeGoogleGeoCountry_RejectsHKRedirectAndCNBody(t *testing.T) {
	if !isBannedAIDetectedLocation("permission_denied: your location is not eligible. detected location: cn.") {
		t.Fatal("expected isBannedAIDetectedLocation to reject Detected location: CN")
	}
	if isBannedAIDetectedLocation("detected location: de") {
		t.Fatal("did not expect isBannedAIDetectedLocation to flag DE")
	}
	if !isBannedGoogleRedirectURL("https://www.google.com.hk/url?q=1&hl=zh-CN&pref=hkredirect") {
		t.Fatal("expected isBannedGoogleRedirectURL to reject google.com.hk hkredirect")
	}
	if isBannedGoogleRedirectURL("https://www.google.de/?hl=en") {
		t.Fatal("did not expect isBannedGoogleRedirectURL to flag google.de")
	}

	node := harvester.ProxyNode{ID: "gb_hk_poisoned", Protocol: "trojan", Host: "198.51.100.48", Port: 443, CountryCode: "GB"}
	gbYT := `<html><head><script>ytcfg.set({"GL":"GB","INNERTUBE_CONTEXT_GL":"GB"});</script></head></html>`
	srvAddr, srvPool, closeSrv := newTestTLSCertForHosts(t, []string{"www.google.com", "www.youtube.com"}, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "www.google.com" {
			http.Redirect(w, r, "https://www.google.com.hk/?gws_rd=ssl&hl=zh-CN&pref=hkredirect", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(gbYT))
	})
	defer closeSrv()

	err := probeNodeGoogleGeoCountryWithTargets(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srvAddr)
	}, 2*time.Second, "https://www.google.com/", "https://www.youtube.com/", srvPool)
	if !errors.Is(err, ErrGoogleGeoBanned) {
		t.Fatalf("expected ErrGoogleGeoBanned when www.google.com redirects to google.com.hk despite clean YT GL=GB, got %v", err)
	}
}
