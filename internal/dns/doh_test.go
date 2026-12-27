package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func buildTestDNSResponseAAAA(query []byte, ip net.IP, ttl uint32) ([]byte, error) {
	ip16 := ip.To16()
	if ip16 == nil || ip.To4() != nil {
		return nil, errors.New("buildTestDNSResponseAAAA requires an IPv6 address")
	}
	headerAndQ, err := buildHeaderAndQuestion(query, RCodeNoError, 1)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(headerAndQ)+28)
	copy(out, headerAndQ)
	off := len(headerAndQ)
	binary.BigEndian.PutUint16(out[off:off+2], 0xC00C)
	binary.BigEndian.PutUint16(out[off+2:off+4], TypeAAAA)
	binary.BigEndian.PutUint16(out[off+4:off+6], ClassIN)
	binary.BigEndian.PutUint32(out[off+6:off+10], ttl)
	binary.BigEndian.PutUint16(out[off+10:off+12], 16)
	copy(out[off+12:off+28], ip16)
	return out, nil
}

func TestDoHClientSuppressesAAAAForAIDomainsWhenFilterAAAAOff(t *testing.T) {
	var upstreamHits atomic.Int32
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		q, err := ParseDNSQuestion(body)
		if err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		var resp []byte
		switch q.QType {
		case TypeAAAA:
			resp, err = buildTestDNSResponseAAAA(body, net.ParseIP("2001:db8::42"), 60)
		default:
			resp, err = BuildDNSResponseA(body, net.ParseIP("93.184.216.34"), 60)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	client := NewDoHClient(nil)
	client.SetEndpoints([]string{dohSrv.URL})
	if client.FilterAAAA() {
		t.Fatal("expected default FilterAAAA == false")
	}

	// AI / Google AI domains must return empty NODATA for TypeAAAA even when FilterAAAA is false,
	// without querying upstream DoH.
	for idx, aiHost := range []string{
		"generativelanguage.googleapis.com",
		"daily-cloudcode-pa.googleapis.com",
	} {
		qAAAA := BuildDNSQuery(uint16(0x2000+idx), aiHost, TypeAAAA)
		resp, err := client.Exchange(context.Background(), qAAAA)
		if err != nil {
			t.Fatalf("Exchange TypeAAAA(%s) failed: %v", aiHost, err)
		}
		if rcode := ExtractRCode(resp); rcode != RCodeNoError {
			t.Fatalf("TypeAAAA(%s) RCODE = %d, want NOERROR (%d)", aiHost, rcode, RCodeNoError)
		}
		if ips, _ := ExtractAnswerIPs(resp); len(ips) != 0 {
			t.Fatalf("expected empty NODATA AAAA for %s when filterAAAA=false, got %v", aiHost, ips)
		}
	}
	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream hits for suppressed AI TypeAAAA queries, got %d", hits)
	}

	// TypeA for AI domains still resolves normally via upstream DoH.
	respA, err := client.Exchange(context.Background(), BuildDNSQuery(0x2100, "generativelanguage.googleapis.com", TypeA))
	if err != nil {
		t.Fatalf("Exchange TypeA(generativelanguage) failed: %v", err)
	}
	if ipsA, _ := ExtractAnswerIPs(respA); len(ipsA) != 1 || ipsA[0].String() != "93.184.216.34" {
		t.Fatalf("TypeA(generativelanguage) answers = %v, want [93.184.216.34]", ipsA)
	}

	// Normal non-AI domains still resolve TypeAAAA when FilterAAAA == false.
	respNormalAAAA, err := client.Exchange(context.Background(), BuildDNSQuery(0x2200, "example.com", TypeAAAA))
	if err != nil {
		t.Fatalf("Exchange TypeAAAA(example.com) failed: %v", err)
	}
	if ipsAAAA, _ := ExtractAnswerIPs(respNormalAAAA); len(ipsAAAA) != 1 || ipsAAAA[0].String() != "2001:db8::42" {
		t.Fatalf("TypeAAAA(example.com) answers = %v, want [2001:db8::42]", ipsAAAA)
	}
}

func TestPhysicalBootstrapDialerRacesStalledIP(t *testing.T) {
	origBootstrap := BootstrapDoHIPs
	BootstrapDoHIPs = map[string][]string{
		"race.test.invalid": {"198.51.100.1", "198.51.100.2"},
	}
	t.Cleanup(func() {
		BootstrapDoHIPs = origBootstrap
	})

	forwardDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "198.51.100.1:") {
			// Simulate hung first anycast IP until race cancels it.
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if strings.HasPrefix(addr, "198.51.100.2:") {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		return nil, errors.New("unexpected dial " + addr)
	}

	dialer := NewPhysicalBootstrapDialer(forwardDial)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	c, err := dialer(ctx, "tcp", "race.test.invalid:443")
	if err != nil {
		t.Fatalf("expected second staggered IP to win race despite hung first IP, got err=%v", err)
	}
	_ = c.Close()
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("expected staggered bootstrap race to win quickly (<1s), took %v", elapsed)
	}
}

func TestPhysicalBootstrapDialerFiltersBlacklistedCountryIPs(t *testing.T) {
	origDefault := DefaultDoHEndpoints
	defer func() {
		DefaultDoHEndpoints = origDefault
		SetBootstrapIPBlacklistChecker(nil)
	}()

	var dialedMu sync.Mutex
	var dialed []string

	// Mock bootstrap DoH server returning RU-flagged IP first and DE-flagged IP second.
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		hdr, err := buildHeaderAndQuestion(body, RCodeNoError, 2)
		if err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		var out []byte
		out = append(out, hdr...)
		appendA := func(ip net.IP) {
			var rr [16]byte
			binary.BigEndian.PutUint16(rr[0:2], 0xC00C)
			binary.BigEndian.PutUint16(rr[2:4], TypeA)
			binary.BigEndian.PutUint16(rr[4:6], ClassIN)
			binary.BigEndian.PutUint32(rr[6:10], 60)
			binary.BigEndian.PutUint16(rr[10:12], 4)
			copy(rr[12:16], ip.To4())
			out = append(out, rr[:]...)
		}
		appendA(net.ParseIP("91.107.124.176"))
		appendA(net.ParseIP("45.8.146.108"))
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer dohSrv.Close()

	DefaultDoHEndpoints = []string{dohSrv.URL}
	SetBootstrapIPBlacklistChecker(func(_ context.Context, ips []string) map[string]bool {
		res := make(map[string]bool)
		for _, ip := range ips {
			if ip == "91.107.124.176" {
				res[ip] = true
			}
		}
		return res
	})

	srvAddr := strings.TrimPrefix(dohSrv.URL, "http://")
	forwardDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == srvAddr {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
		}
		dialedMu.Lock()
		dialed = append(dialed, addr)
		dialedMu.Unlock()
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	dialer := NewPhysicalBootstrapDialer(forwardDial)
	c, err := dialer(context.Background(), "tcp", "smart.example.invalid:443")
	if err != nil {
		t.Fatalf("expected non-blacklisted bootstrap IP dial to succeed, got err=%v", err)
	}
	_ = c.Close()

	dialedMu.Lock()
	defer dialedMu.Unlock()
	if len(dialed) != 1 || dialed[0] != "45.8.146.108:443" {
		t.Fatalf("expected only clean IP 45.8.146.108:443 dialed (skipping 91.107.124.176), got %v", dialed)
	}
}

func TestDoHClientSuppressesHTTPSAndSVCBForAIAndWhenFilterAAAAOn(t *testing.T) {
	var upstreamHits atomic.Int32
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		resp, err := BuildEmptyDNSResponse(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	client := NewDoHClient(nil)
	client.SetEndpoints([]string{dohSrv.URL})

	for idx, qt := range []uint16{TypeHTTPS, TypeSVCB} {
		q := BuildDNSQuery(uint16(0x5100+idx), "daily-cloudcode-pa.googleapis.com", qt)
		resp, err := client.Exchange(context.Background(), q)
		if err != nil {
			t.Fatalf("Exchange(%d) AI host failed: %v", qt, err)
		}
		if rcode := ExtractRCode(resp); rcode != RCodeNoError {
			t.Fatalf("expected NOERROR NODATA for AI host qtype %d, got %d", qt, rcode)
		}
		if ancount := binary.BigEndian.Uint16(resp[6:8]); ancount != 0 {
			t.Fatalf("expected 0 answers for AI host qtype %d, got %d", qt, ancount)
		}
	}
	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream hits for suppressed AI TypeHTTPS/TypeSVCB, got %d", hits)
	}

	// Non-AI TypeHTTPS hits upstream when FilterAAAA=false, then is suppressed locally when FilterAAAA=true.
	if _, err := client.Exchange(context.Background(), BuildDNSQuery(0x5200, "example.com", TypeHTTPS)); err != nil {
		t.Fatalf("non-AI TypeHTTPS with FilterAAAA=false failed: %v", err)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit for non-AI TypeHTTPS with FilterAAAA=false, got %d", upstreamHits.Load())
	}

	client.SetFilterAAAA(true)
	if _, err := client.Exchange(context.Background(), BuildDNSQuery(0x5201, "cdn.example.net", TypeHTTPS)); err != nil {
		t.Fatalf("non-AI TypeHTTPS with FilterAAAA=true failed: %v", err)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected TypeHTTPS suppressed locally when FilterAAAA=true, got upstream hits=%d", upstreamHits.Load())
	}
}

func TestDoHClientPhysicalDNSForDirectGameDomainAndFallback(t *testing.T) {
	// Real local UDP DNS server simulating physical ISP DNS returning domestic 37games edge IP.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp4 failed: %v", err)
	}
	defer pc.Close()

	var physHits atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			physHits.Add(1)
			resp, bErr := BuildDNSResponseA(buf[:n], net.IPv4(82, 23, 136, 122), 60)
			if bErr == nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()

	var dohHits atomic.Int32
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dohHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		resp, _ := BuildDNSResponseA(body, net.IPv4(43, 131, 7, 227), 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	client := NewDoHClient(nil)
	client.SetEndpoints([]string{dohSrv.URL})
	client.SetLocalLANResolver(
		func(ctx context.Context, network string) (net.PacketConn, error) {
			return (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
		},
		func() ([]string, net.IP, net.IP) {
			return []string{"127.0.0.1:53"}, nil, nil
		},
	)

	// Loopback DNS must be excluded by filterPhysicalDNSServers, falling back cleanly to DoH.
	ips, err := client.ResolveA(context.Background(), "ztmslg-gate.37games.com")
	if err != nil || len(ips) == 0 || !ips[0].Equal(net.IPv4(43, 131, 7, 227)) {
		t.Fatalf("expected DoH fallback when only loopback DNS present, got ips=%v err=%v", ips, err)
	}
	if dohHits.Load() != 1 || physHits.Load() != 0 {
		t.Fatalf("expected dohHits=1 physHits=0, got doh=%d phys=%d", dohHits.Load(), physHits.Load())
	}

	// Non-loopback physical UDP DNS resolves directly when queried via queryPhysicalUnicastDNS.
	wire := BuildDNSQuery(0x5210, "ztmslg-config.37games.com", TypeA)
	q, err := ParseDNSQuestion(wire)
	if err != nil {
		t.Fatalf("ParseDNSQuestion failed: %v", err)
	}
	resp, ok := queryPhysicalUnicastDNS(context.Background(), pc.LocalAddr().String(), wire, q, nil)
	if !ok {
		t.Fatal("expected queryPhysicalUnicastDNS to resolve 37games answer from UDP DNS server")
	}
	parsedIPs, _ := ExtractAnswerIPs(resp)
	if len(parsedIPs) == 0 || !parsedIPs[0].Equal(net.IPv4(82, 23, 136, 122)) {
		t.Fatalf("expected 82.23.136.122 from physical UDP DNS, got %v", parsedIPs)
	}
	if filtered := filterPhysicalDNSServers([]string{"127.0.0.1:53", "198.18.0.2:53", "77.88.8.8", "77.88.8.8:53", "192.168.1.1"}); len(filtered) != 2 {
		t.Fatalf("expected 2 non-loopback/non-TUN DNS servers, got %v", filtered)
	}
}

type redirectPacketConn struct {
	net.PacketConn
	fromAddr string
	toAddr   net.Addr
}

func (r *redirectPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr != nil && addr.String() == r.fromAddr && r.toAddr != nil {
		return r.PacketConn.WriteTo(p, r.toAddr)
	}
	return r.PacketConn.WriteTo(p, addr)
}

func buildMultiAResponse(query []byte, ips []net.IP, ttl uint32) ([]byte, error) {
	hdr, err := buildHeaderAndQuestion(query, RCodeNoError, uint16(len(ips)))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(hdr)+16*len(ips))
	out = append(out, hdr...)
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		var rr [16]byte
		binary.BigEndian.PutUint16(rr[0:2], 0xC00C)
		binary.BigEndian.PutUint16(rr[2:4], TypeA)
		binary.BigEndian.PutUint16(rr[4:6], ClassIN)
		binary.BigEndian.PutUint32(rr[6:10], ttl)
		binary.BigEndian.PutUint16(rr[10:12], 4)
		copy(rr[12:16], ip4)
		out = append(out, rr[:]...)
	}
	return out, nil
}

func TestDoHClientRejectsSinkholeIPsAndFailsOverAndRejectsCache(t *testing.T) {
	var sinkholeHits atomic.Int32
	sinkholeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sinkholeHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		q, err := ParseDNSQuestion(body)
		if err != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		var resp []byte
		switch {
		case q.QType == TypeAAAA:
			resp, err = buildTestDNSResponseAAAA(body, net.IPv6zero, 60)
		case q.Name == "metrika.yandex.ru":
			resp, err = BuildDNSResponseA(body, net.IPv4(127, 0, 0, 1), 60)
		case q.Name == "metrica.yandex.ru":
			resp, err = buildMultiAResponse(body, []net.IP{net.IPv4zero, net.IPv4(93, 184, 216, 34)}, 60)
		case q.Name == "priv.analytics.example":
			resp, err = BuildDNSResponseA(body, net.IPv4(192, 168, 1, 50), 60)
		case q.Name == "linklocal.analytics.example":
			resp, err = BuildDNSResponseA(body, net.IPv4(169, 254, 1, 1), 60)
		case q.Name == "cgnat.analytics.example":
			resp, err = BuildDNSResponseA(body, net.IPv4(100, 64, 0, 1), 60)
		default:
			resp, err = BuildDNSResponseA(body, net.IPv4zero, 60)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer sinkholeSrv.Close()

	var cleanHits atomic.Int32
	cleanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		q, err := ParseDNSQuestion(body)
		if err != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		var resp []byte
		if q.QType == TypeAAAA {
			resp, err = buildTestDNSResponseAAAA(body, net.ParseIP("2001:db8::42"), 60)
		} else {
			resp, err = BuildDNSResponseA(body, net.IPv4(77, 88, 21, 119), 60)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer cleanSrv.Close()

	// 1. Live Exchange failover: sinkholed 0.0.0.0 / :: / 127.0.0.1 / mixed / bogons must fail over to cleanSrv.
	client := NewDoHClient(nil)
	client.SetEndpoints([]string{sinkholeSrv.URL, cleanSrv.URL})

	for idx, tc := range []struct {
		domain string
		qtype  uint16
		wantIP string
	}{
		{"mc.yandex.ru", TypeA, "77.88.21.119"},
		{"mc.yandex.ru", TypeAAAA, "2001:db8::42"},
		{"metrika.yandex.ru", TypeA, "77.88.21.119"},
		{"metrica.yandex.ru", TypeA, "77.88.21.119"},
		{"priv.analytics.example", TypeA, "77.88.21.119"},
		{"linklocal.analytics.example", TypeA, "77.88.21.119"},
		{"cgnat.analytics.example", TypeA, "77.88.21.119"},
	} {
		resp, err := client.Exchange(context.Background(), BuildDNSQuery(uint16(0x6100+idx), tc.domain, tc.qtype))
		if err != nil {
			t.Fatalf("Exchange(%s, %d) failed to fail over from sinkhole: %v", tc.domain, tc.qtype, err)
		}
		ips, _ := ExtractAnswerIPs(resp)
		if len(ips) != 1 || ips[0].String() != tc.wantIP {
			t.Fatalf("Exchange(%s, %d) got %v, want [%s]", tc.domain, tc.qtype, ips, tc.wantIP)
		}
	}

	// 2. Single sinkhole-only endpoint: Exchange must return error and NEVER cache sinkhole answers.
	strictClient := NewDoHClient(nil)
	strictClient.SetEndpoints([]string{sinkholeSrv.URL})
	for idx, tc := range []struct {
		domain string
		qtype  uint16
	}{
		{"mc.yandex.ru", TypeA},
		{"mc.yandex.ru", TypeAAAA},
		{"metrika.yandex.ru", TypeA},
		{"metrica.yandex.ru", TypeA},
	} {
		if _, err := strictClient.Exchange(context.Background(), BuildDNSQuery(uint16(0x6200+idx), tc.domain, tc.qtype)); err == nil {
			t.Fatalf("expected error for sinkholed response on (%s, %d)", tc.domain, tc.qtype)
		}
		strictClient.mu.RLock()
		_, inMain := strictClient.cache[cacheKey{name: tc.domain, qtype: tc.qtype, qclass: ClassIN}]
		_, inStale := strictClient.staleCache[cacheKey{name: tc.domain, qtype: tc.qtype, qclass: ClassIN}]
		strictClient.mu.RUnlock()
		if inMain || inStale {
			t.Fatalf("sinkholed answer for (%s, %d) must never be cached (main=%v stale=%v)", tc.domain, tc.qtype, inMain, inStale)
		}
	}
	if strictClient.GetDomainForIP("0.0.0.0") != "" || strictClient.GetDomainForIP("127.0.0.1") != "" {
		t.Fatal("sinkhole IPs must never enter ipDomains reverse cache")
	}

	// 3. Pre-existing poisoned entries in cache & staleCache must be evicted on lookup.
	poisonedA, _ := BuildDNSResponseA(BuildDNSQuery(1, "cached-sinkhole.example", TypeA), net.IPv4zero, 60)
	poisonedLoop, _ := BuildDNSResponseA(BuildDNSQuery(2, "cached-loop.example", TypeA), net.IPv4(127, 0, 0, 1), 60)
	poisonedV6, _ := buildTestDNSResponseAAAA(BuildDNSQuery(3, "cached-v6zero.example", TypeAAAA), net.IPv6zero, 60)
	strictClient.mu.Lock()
	strictClient.cache[cacheKey{name: "cached-sinkhole.example", qtype: TypeA, qclass: ClassIN}] = cacheEntry{
		response:  poisonedA,
		expiresAt: time.Now().Add(time.Minute),
	}
	strictClient.staleCache[cacheKey{name: "cached-loop.example", qtype: TypeA, qclass: ClassIN}] = cacheEntry{
		response:  poisonedLoop,
		expiresAt: time.Now().Add(time.Minute),
	}
	strictClient.cache[cacheKey{name: "cached-v6zero.example", qtype: TypeAAAA, qclass: ClassIN}] = cacheEntry{
		response:  poisonedV6,
		expiresAt: time.Now().Add(time.Minute),
	}
	strictClient.mu.Unlock()

	if _, ok := strictClient.getCached(DNSQuestion{ID: 10, Name: "cached-sinkhole.example", QType: TypeA, QClass: ClassIN}); ok {
		t.Fatal("expected getCached to reject and evict 0.0.0.0 entry")
	}
	if _, ok := strictClient.getStaleCached(DNSQuestion{ID: 11, Name: "cached-loop.example", QType: TypeA, QClass: ClassIN}); ok {
		t.Fatal("expected getStaleCached to reject and evict 127.0.0.1 entry")
	}
	if _, ok := strictClient.getCached(DNSQuestion{ID: 12, Name: "cached-v6zero.example", QType: TypeAAAA, QClass: ClassIN}); ok {
		t.Fatal("expected getCached to reject and evict :: entry")
	}

	// 4. Direct helper check: LAN hosts allow local/loopback IPs while non-LAN hosts reject all sinkholes/bogons.
	if strictClient.isInvalidPublicAnswerIP("localhost", net.IPv4(127, 0, 0, 1)) {
		t.Fatal("localhost should allow 127.0.0.1")
	}
	if strictClient.isInvalidPublicAnswerIP("nas.local", net.IPv4(192, 168, 1, 50)) {
		t.Fatal("LAN host should allow 192.168.1.50")
	}
	for _, badIP := range []net.IP{net.IPv4zero, net.IPv6zero, net.IPv4(127, 0, 0, 1), net.IPv6loopback, net.IPv4(10, 0, 0, 1), net.IPv4(169, 254, 1, 1), net.IPv4(100, 64, 1, 1)} {
		if !strictClient.isInvalidPublicAnswerIP("mc.yandex.ru", badIP) {
			t.Fatalf("expected isInvalidPublicAnswerIP(mc.yandex.ru, %s) == true", badIP)
		}
	}
}

func TestDoHClientRussianDomainPhysicalFirstAndSinkholeFallback(t *testing.T) {
	physSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket physical DNS: %v", err)
	}
	defer physSrv.Close()

	var physHits atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := physSrv.ReadFrom(buf)
			if rErr != nil {
				return
			}
			physHits.Add(1)
			q, qErr := ParseDNSQuestion(buf[:n])
			if qErr != nil {
				continue
			}
			var ansIP net.IP
			switch q.Name {
			case "mc.yandex.ru":
				ansIP = net.IPv4(77, 88, 21, 119)
			case "metrika.yandex.ru":
				// Simulate router AdGuard/Pi-hole sinkhole returning 0.0.0.0.
				ansIP = net.IPv4zero
			default:
				ansIP = net.IPv4(127, 0, 0, 1)
			}
			resp, bErr := BuildDNSResponseA(buf[:n], ansIP, 60)
			if bErr == nil {
				_, _ = physSrv.WriteTo(resp, addr)
			}
		}
	}()

	var dohHits atomic.Int32
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dohHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		q, qErr := ParseDNSQuestion(body)
		if qErr != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		ansIP := net.IPv4(87, 250, 250, 242)
		if q.Name == "chatgpt.com" {
			ansIP = net.IPv4(104, 18, 32, 47)
		}
		resp, _ := BuildDNSResponseA(body, ansIP, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	client := NewDoHClient(nil)
	client.SetEndpoints([]string{dohSrv.URL})
	client.SetLocalLANResolver(
		func(ctx context.Context, network string) (net.PacketConn, error) {
			pc, lErr := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
			if lErr != nil {
				return nil, lErr
			}
			return &redirectPacketConn{
				PacketConn: pc,
				fromAddr:   "192.0.2.53:53",
				toAddr:     physSrv.LocalAddr(),
			}, nil
		},
		func() ([]string, net.IP, net.IP) {
			return []string{"192.0.2.53:53"}, nil, nil
		},
	)

	// 1. Clean Russian domain resolves via physical DNS first without calling DoH.
	ips1, err := client.ResolveA(context.Background(), "mc.yandex.ru")
	if err != nil || len(ips1) != 1 || !ips1[0].Equal(net.IPv4(77, 88, 21, 119)) {
		t.Fatalf("expected physical DNS result 77.88.21.119 for mc.yandex.ru, got ips=%v err=%v", ips1, err)
	}
	if physHits.Load() != 1 || dohHits.Load() != 0 {
		t.Fatalf("expected physHits=1 dohHits=0, got phys=%d doh=%d", physHits.Load(), dohHits.Load())
	}

	// 2. Sinkholed 0.0.0.0 from physical DNS for metrika.yandex.ru must be rejected and fall back to DoH.
	ips2, err := client.ResolveA(context.Background(), "metrika.yandex.ru")
	if err != nil || len(ips2) != 1 || !ips2[0].Equal(net.IPv4(87, 250, 250, 242)) {
		t.Fatalf("expected DoH fallback 87.250.250.242 when physical DNS sinkholes metrika.yandex.ru, got ips=%v err=%v", ips2, err)
	}
	if physHits.Load() != 2 || dohHits.Load() != 1 {
		t.Fatalf("expected physHits=2 dohHits=1, got phys=%d doh=%d", physHits.Load(), dohHits.Load())
	}

	// 3. AI/overseas domain must NEVER hit physical DNS (zero ISP leak).
	ips3, err := client.ResolveA(context.Background(), "chatgpt.com")
	if err != nil || len(ips3) != 1 || !ips3[0].Equal(net.IPv4(104, 18, 32, 47)) {
		t.Fatalf("expected DoH answer 104.18.32.47 for chatgpt.com, got ips=%v err=%v", ips3, err)
	}
	if physHits.Load() != 2 || dohHits.Load() != 2 {
		t.Fatalf("expected AI domain not to touch physical DNS (physHits=2 dohHits=2), got phys=%d doh=%d", physHits.Load(), dohHits.Load())
	}
}

func TestDoHClient_IPDomainHintSurvivesShortForwardCacheTTL(t *testing.T) {
	const testDomain = "m.youtube.com"
	const testIP = "142.250.74.14"

	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		resp, err := BuildDNSResponseA(body, net.ParseIP(testIP), 2)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	client := NewDoHClient(nil)
	client.SetEndpoints([]string{dohSrv.URL})

	q := BuildDNSQuery(0x7373, testDomain, TypeA)
	if _, err := client.Exchange(context.Background(), q); err != nil {
		t.Fatalf("Exchange failed: %v", err)
	}

	key := cacheKey{name: testDomain, qtype: TypeA, qclass: ClassIN}
	client.mu.RLock()
	fwdEntry, fwdOK := client.cache[key]
	hintEntry, hintOK := client.ipDomains[testIP]
	client.mu.RUnlock()
	if !fwdOK || !hintOK {
		t.Fatalf("expected both forward cache (%v) and ipDomains hint (%v) entries", fwdOK, hintOK)
	}

	fwdRem := time.Until(fwdEntry.expiresAt)
	if fwdRem < 20*time.Second || fwdRem > 35*time.Second {
		t.Fatalf("expected forward cache TTL clamped to ~30s (untouched), got %v", fwdRem)
	}
	hintRem := time.Until(hintEntry.expiresAt)
	if hintRem < 9*time.Minute+50*time.Second || hintRem > 10*time.Minute+5*time.Second {
		t.Fatalf("expected ipDomains hint TTL >= 10m (~10m), got %v", hintRem)
	}

	// Simulate forward-cache expiration while GetDomainForIP must stay alive well beyond 2s / 30s.
	client.mu.Lock()
	fwdEntry.expiresAt = time.Now().Add(-time.Second)
	client.cache[key] = fwdEntry
	client.mu.Unlock()

	if _, ok := client.getCached(DNSQuestion{ID: 0x7374, Name: testDomain, QType: TypeA, QClass: ClassIN}); ok {
		t.Fatal("expected expired forward cache entry to miss in getCached")
	}
	if got := client.GetDomainForIP(testIP); got != testDomain {
		t.Fatalf("GetDomainForIP(%s) after forward cache expiry = %q, want %q", testIP, got, testDomain)
	}
}
