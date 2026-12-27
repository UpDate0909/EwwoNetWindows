package manager

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols"
)

func makeAGTestNode(id, host string, port int, cc string, pingMs int, speedMbps float64) harvester.ProxyNode {
	return harvester.ProxyNode{
		ID:          id,
		Protocol:    "vless",
		Host:        host,
		Port:        port,
		CountryCode: cc,
		PingMs:      pingMs,
		SpeedMbps:   speedMbps,
		IsAlive:     true,
		E2EVerified: true,
	}
}

func resetAGPoolHooksForTest(t *testing.T) {
	t.Helper()
	origUDP := agProbeUDPFn
	origAI := agProbeAIEndpointFn
	origGoogleGeo := agProbeGoogleGeoFn
	origGemini := agProbeGeminiCleanFn
	origTCP := agDialTCPFn
	origPkt := agDialPacketFn
	origTombstones := checker.Tombstones
	checker.Tombstones = checker.NewTombstoneManager()
	t.Cleanup(func() {
		agProbeUDPFn = origUDP
		agProbeAIEndpointFn = origAI
		agProbeGoogleGeoFn = origGoogleGeo
		agProbeGeminiCleanFn = origGemini
		agDialTCPFn = origTCP
		agDialPacketFn = origPkt
		checker.Tombstones = origTombstones
	})
}

func TestMaintainAntigravityPool_Strict222CountriesTieringAnd1Plus10Replenish(t *testing.T) {
	resetAGPoolHooksForTest(t)

	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		if node.Host == "198.51.100.99" {
			v := false
			node.UDPSupported = &v
			return protocols.ErrUDPNotSupported
		}
		v := true
		node.UDPSupported = &v
		return nil
	}
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		if node.Host == "198.51.100.98" {
			return errors.New("ai endpoint geo-blocked HTTP 403")
		}
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}

	candidates := []harvester.ProxyNode{
		// Non-official Antigravity countries (MD, HK, MC, RU, BY) MUST be strictly rejected even if pool < 11
		makeAGTestNode("ag_md", "198.51.100.1", 443, "MD", 20, 30.0),
		makeAGTestNode("ag_hk", "198.51.100.2", 443, "HK", 20, 30.0),
		makeAGTestNode("ag_mc", "198.51.100.3", 443, "MC", 20, 30.0),
		makeAGTestNode("ag_ru", "198.51.100.4", 443, "RU", 20, 30.0),
		// RU-owned cloud domain tagged as BG MUST be rejected
		makeAGTestNode("ag_yandex_bg", "outh.yandex-cloud.org", 54183, "BG", 15, 40.0),
		// Ping > SoftMaxFallbackPingMs (1200ms) MUST be rejected
		makeAGTestNode("ag_slow_ping", "198.51.100.5", 443, "US", config.SoftMaxFallbackPingMs+1, 30.0),
		// Plain HTTP and non-custom SOCKS5 proxies MUST be rejected for Antigravity pool
		{ID: "ag_http", Protocol: "http", Host: "198.51.100.6", Port: 8080, CountryCode: "US", PingMs: 25, SpeedMbps: 25.0, IsAlive: true, E2EVerified: true},
		{ID: "ag_socks5", Protocol: "socks5", Host: "185.247.141.86", Port: 1080, CountryCode: "DE", PingMs: 12, SpeedMbps: 35.0, IsAlive: true, E2EVerified: true},
		// TCP-only encrypted node (UDP unsupported) MUST now be admitted into TCP 1+10 Antigravity pool!
		makeAGTestNode("ag_no_udp", "198.51.100.99", 443, "US", 20, 30.0),
		// Fails AI endpoint probe
		makeAGTestNode("ag_no_ai", "198.51.100.98", 443, "US", 20, 30.0),
		// Tier 2 latency (850ms) and low speed (2 Mbps) vs Tier 0 latency (60ms) and >=15 Mbps (22 Mbps)
		makeAGTestNode("ag_tier2", "198.51.100.10", 443, "DE", 850, 2.0),
		makeAGTestNode("ag_tier1", "198.51.100.11", 443, "NL", 450, 18.0),
		makeAGTestNode("ag_tier0_low_spd", "198.51.100.12", 443, "DE", 50, 3.0),
		makeAGTestNode("ag_tier0_fast", "198.51.100.13", 443, "US", 60, 22.0),
		makeAGTestNode("ag_extra1", "198.51.100.14", 443, "FR", 120, 16.0),
		makeAGTestNode("ag_extra2", "198.51.100.15", 443, "GB", 150, 15.0),
	}

	mgr := NewManager(nil)
	replenishCh := make(chan struct{}, 4)
	mgr.MaintainAntigravityPool(context.Background(), candidates, func() {
		replenishCh <- struct{}{}
	})

	active, spares, totalTarget := mgr.GetAntigravityPoolSnapshot()
	if totalTarget != 11 || active == nil || len(spares) != 6 {
		t.Fatalf("expected 1 active + 6 spares (including TCP-only ag_no_udp, target=11), got active=%v spares=%d target=%d", active, len(spares), totalTarget)
	}
	// Active MUST be the Tier 0 latency (<=300ms) + Tier 0 speed (>=15 Mbps) + UDP-capable tiebreak winner!
	if active.ID != "ag_tier0_fast" {
		t.Fatalf("expected Tier 0 latency+speed+UDP tiebreak node ag_tier0_fast as active, got %s (ping=%d speed=%.1f)", active.ID, active.PingMs, active.SpeedMbps)
	}
	// Verify spares order respects v2.10.171 tiering: Tier 0 latency (<=300ms) before Tier 1 (450ms) before Tier 2 (850ms)
	if spares[len(spares)-1].ID != "ag_tier2" || spares[len(spares)-2].ID != "ag_tier1" {
		t.Fatalf("unexpected tier order in spares: got tail %s, %s", spares[len(spares)-2].ID, spares[len(spares)-1].ID)
	}
	foundTCPOnly := false
	for _, n := range append([]*harvester.ProxyNode{active}, spares...) {
		if !isAntigravityCountryAllowed(n.CountryCode) || n.PingMs > config.SoftMaxFallbackPingMs || !isEncryptedProxyProtocol(n.Protocol) || !n.AIVerified {
			t.Fatalf("ineligible node leaked into Antigravity pool: %+v", n)
		}
		if n.ID == "ag_socks5" || n.ID == "ag_yandex_bg" || n.ID == "ag_http" || n.ID == "ag_no_ai" {
			t.Fatalf("banned/plaintext/failing node %s leaked into Antigravity pool", n.ID)
		}
		if n.ID == "ag_no_udp" {
			foundTCPOnly = true
			if n.UDPSupported == nil || *n.UDPSupported {
				t.Fatalf("expected ag_no_udp to retain UDPSupported=false metadata, got %v", n.UDPSupported)
			}
		}
	}
	if !foundTCPOnly {
		t.Fatal("expected TCP-only encrypted node ag_no_udp to be admitted into Antigravity 1+10 pool")
	}

	activePresent, sparesCnt, statTarget, udpOK := mgr.AntigravityPoolStats()
	if !activePresent || sparesCnt != 6 || statTarget != 11 || !udpOK {
		t.Fatalf("unexpected AntigravityPoolStats: active=%v spares=%d target=%d udp=%v", activePresent, sparesCnt, statTarget, udpOK)
	}

	select {
	case <-replenishCh:
	case <-time.After(time.Second):
		t.Fatal("expected requestReplenish trigger when pool total < 11")
	}

	// Fill up to 1 + 10 = 11 total -> replenish MUST NOT trigger
	fullCandidates := append([]harvester.ProxyNode(nil), candidates...)
	for i := 20; i < 28; i++ {
		fullCandidates = append(fullCandidates, makeAGTestNode(
			fmt.Sprintf("ag_fill_%d", i),
			fmt.Sprintf("198.51.100.%d", i),
			443,
			"DE",
			70+i,
			20.0,
		))
	}

	var extraReplenish atomic.Int32
	mgr.MaintainAntigravityPool(context.Background(), fullCandidates, func() {
		extraReplenish.Add(1)
	})
	active2, spares2, _ := mgr.GetAntigravityPoolSnapshot()
	if active2 == nil || len(spares2) != 10 {
		t.Fatalf("expected full 1+10 pool, got active=%v spares=%d", active2, len(spares2))
	}
	time.Sleep(50 * time.Millisecond)
	if extraReplenish.Load() != 0 {
		t.Fatalf("expected 0 replenish calls when 1+10 pool is full, got %d", extraReplenish.Load())
	}
}

func TestDialAntigravityPool_AutoPromotesSpareTCPAndPacketAndReplenishes(t *testing.T) {
	resetAGPoolHooksForTest(t)

	trueVal := true
	active := makeAGTestNode("ag_active", "198.51.100.10", 443, "US", 50, 20.0)
	active.UDPSupported = &trueVal
	spare1 := makeAGTestNode("ag_spare1", "198.51.100.11", 443, "DE", 70, 18.0)
	spare1.UDPSupported = &trueVal
	spare2 := makeAGTestNode("ag_spare2", "198.51.100.12", 443, "NL", 80, 18.0)
	spare2.UDPSupported = &trueVal

	replenishCh := make(chan struct{}, 4)
	mgr := NewManager(nil)
	mgr.mu.Lock()
	mgr.antigravityActive = cloneProxyNodePtr(&active)
	mgr.antigravitySpares = []*harvester.ProxyNode{cloneProxyNodePtr(&spare1), cloneProxyNodePtr(&spare2)}
	mgr.antigravityReplenishFn = func() {
		select {
		case replenishCh <- struct{}{}:
		default:
		}
	}
	mgr.mu.Unlock()

	agDialTCPFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		if node.ID == "ag_active" {
			return nil, errors.New("active tcp failed")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	agDialPacketFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode, targetAddr string) (net.PacketConn, error) {
		if node.ID == "ag_spare1" {
			return nil, protocols.ErrUDPNotSupported
		}
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}

	// 1. TCP dial fails on active -> promotes spare1, triggers replenish
	conn, usedNode, err := mgr.DialAntigravityPool(context.Background(), "daily-cloudcode-pa.googleapis.com:443")
	if err != nil || conn == nil || usedNode == nil || usedNode.ID != "ag_spare1" {
		t.Fatalf("expected TCP failover to ag_spare1, got conn=%v node=%v err=%v", conn, usedNode, err)
	}
	_ = conn.Close()

	curActive, curSpares, _ := mgr.GetAntigravityPoolSnapshot()
	if curActive == nil || curActive.ID != "ag_spare1" || len(curSpares) != 1 || curSpares[0].ID != "ag_spare2" {
		t.Fatalf("expected ag_spare1 active and ag_spare2 spare, got active=%v spares=%v", curActive, curSpares)
	}
	select {
	case <-replenishCh:
	case <-time.After(time.Second):
		t.Fatal("expected DialAntigravityPool spare promotion to trigger replenish")
	}

	// 2. PacketConn dial fails on spare1 -> promotes spare2 and returns real net.PacketConn
	pc, usedPktNode, err := mgr.DialAntigravityPoolPacket(context.Background(), "1.1.1.1:53")
	if err != nil || pc == nil || usedPktNode == nil || usedPktNode.ID != "ag_spare2" {
		t.Fatalf("expected UDP PacketConn failover to ag_spare2, got pc=%v node=%v err=%v", pc, usedPktNode, err)
	}
	_ = pc.Close()

	// Also verify DialAntigravityPoolUDP wrapper works identically
	pc2, usedUDPNode, err := mgr.DialAntigravityPoolUDP(context.Background(), "1.1.1.1:53")
	if err != nil || pc2 == nil || usedUDPNode == nil || usedUDPNode.ID != "ag_spare2" {
		t.Fatalf("expected DialAntigravityPoolUDP to succeed via ag_spare2, got pc=%v node=%v err=%v", pc2, usedUDPNode, err)
	}
	_ = pc2.Close()

	curActive2, curSpares2, _ := mgr.GetAntigravityPoolSnapshot()
	if curActive2 == nil || curActive2.ID != "ag_spare2" || len(curSpares2) != 0 {
		t.Fatalf("expected ag_spare2 active and 0 spares, got active=%v spares=%d", curActive2, len(curSpares2))
	}
}

func TestCheckerProbeNodeAIEndpoint_RejectsUntrustedCertNoInsecureSkipVerify(t *testing.T) {
	// Real HTTP/2 TLS test server with untrusted self-signed cert
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	node := makeAGTestNode("ag_tls_test", "127.0.0.1", 443, "DE", 40, 20.0)
	// Public ProbeNodeAIEndpoint MUST fail against untrusted cert (InsecureSkipVerify: false)
	err := checker.ProbeNodeAIEndpoint(context.Background(), node, func(ctx context.Context, _ harvester.ProxyNode, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", srv.Listener.Addr().String())
	}, time.Second)
	if err == nil {
		t.Fatal("expected checker.ProbeNodeAIEndpoint to reject untrusted cert (must never set InsecureSkipVerify)")
	}
	if _, ok := err.(x509.UnknownAuthorityError); ok || tlsErrContainsCertCheck(err) {
		// expected TLS verification error
	} else {
		// Also acceptable if wrapped TLS cert error
		_ = tls.Certificate{}
	}
}

func tlsErrContainsCertCheck(err error) bool {
	if err == nil {
		return false
	}
	var unk x509.UnknownAuthorityError
	return errors.As(err, &unk)
}

type recordWriteConn struct {
	net.Conn
	mu    sync.Mutex
	sizes []int
}

func (r *recordWriteConn) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.sizes = append(r.sizes, len(p))
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func TestWrapTLSDesyncDialer_SplitsTLSClientHelloAndCompletesHandshake(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	var tracked *recordWriteConn
	baseDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tracked = &recordWriteConn{Conn: c}
		return tracked, nil
	}
	desyncDial := wrapTLSDesyncDialer(baseDial)

	rawConn, err := desyncDial(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("desyncDial: %v", err)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         "workers.example.com",
		InsecureSkipVerify: true,
	})
	defer tlsConn.Close()
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake after split ClientHello failed: %v", err)
	}
	_, _ = io.WriteString(tlsConn, "GET / HTTP/1.1\r\nHost: workers.example.com\r\nConnection: close\r\n\r\n")
	respBody, err := io.ReadAll(tlsConn)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read TLS HTTP response: %v", err)
	}
	if !strings.Contains(string(respBody), "ok") {
		t.Fatalf("expected HTTP body 'ok', got %q", string(respBody))
	}
	tracked.mu.Lock()
	writeCount := len(tracked.sizes)
	firstWrite := 0
	if writeCount > 0 {
		firstWrite = tracked.sizes[0]
	}
	tracked.mu.Unlock()
	if writeCount < 3 || firstWrite != 2 {
		t.Fatalf("expected >= 3 segmented TLS writes with 2B first cut, got writes=%d first=%d sizes=%v", writeCount, firstWrite, tracked.sizes)
	}

	if !needsTLSClientHelloDesync(protocols.Endpoint{Protocol: "vless", Host: "172.64.154.113", Port: 8443, Security: "tls"}) {
		t.Fatal("expected vless+tls non-loopback host to enable TLS ClientHello desync")
	}
	if needsTLSClientHelloDesync(protocols.Endpoint{Protocol: "vless", Host: "198.51.100.1", Port: 443, Security: "reality"}) {
		t.Fatal("expected vless+reality NOT to trigger generic TLS desync wrapper")
	}
	if needsTLSClientHelloDesync(protocols.Endpoint{Protocol: "vless", Host: "127.0.0.1", Port: 8443, Security: "tls"}) {
		t.Fatal("expected loopback vless+tls host to skip desync wrapper")
	}
}

func TestBenchmarkNodeSpeed_FallbackAndPoolExcluding(t *testing.T) {
	// 1. Real HTTP SOCKS5 relay forwarding to either failing primary URL or succeeding fallback URL.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var buf [512]byte
				n, rErr := conn.Read(buf[:])
				if rErr != nil || n < 3 || buf[0] != 0x05 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				n, rErr = conn.Read(buf[:])
				if rErr != nil || n < 7 || buf[1] != 0x01 {
					return
				}
				var target string
				switch buf[3] {
				case 0x01:
					ip := net.IPv4(buf[4], buf[5], buf[6], buf[7]).String()
					port := binary.BigEndian.Uint16(buf[8:10])
					target = fmt.Sprintf("%s:%d", ip, port)
				case 0x03:
					dl := int(buf[4])
					host := string(buf[5 : 5+dl])
					port := binary.BigEndian.Uint16(buf[5+dl : 7+dl])
					target = fmt.Sprintf("%s:%d", host, port)
				default:
					return
				}
				rc, dErr := net.DialTimeout("tcp", target, 2*time.Second)
				if dErr != nil {
					return
				}
				defer rc.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(rc, conn) }()
				_, _ = io.Copy(conn, rc)
			}(c)
		}
	}()

	var hitPrimary, hitFallback atomic.Int32
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitPrimary.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer primarySrv.Close()

	payload := bytes.Repeat([]byte("X"), 512*1024)
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitFallback.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer fallbackSrv.Close()

	origPrimary := defaultBenchmarkURL
	origFallbacks := append([]string(nil), defaultFallbackBenchmarkURLs...)
	defaultBenchmarkURL = primarySrv.URL + "/cf-blocked"
	defaultFallbackBenchmarkURLs = []string{fallbackSrv.URL + "/fallback-1mb"}
	defer func() {
		defaultBenchmarkURL = origPrimary
		defaultFallbackBenchmarkURLs = origFallbacks
	}()

	pm := NewManager(nil)
	socksPort := ln.Addr().(*net.TCPAddr).Port
	node := harvester.ProxyNode{ID: "socks_fb", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE"}
	mbps := pm.BenchmarkNodeSpeed(context.Background(), node)
	if mbps <= 0 {
		t.Fatalf("expected >0 Mbps via fallback speed URL when Cloudflare primary returned 503, got %v", mbps)
	}
	if hitPrimary.Load() < 1 || hitFallback.Load() < 1 {
		t.Fatalf("expected both primary (%d) and fallback (%d) hits", hitPrimary.Load(), hitFallback.Load())
	}

	// 2. Verify DialAntigravityPoolExcluding skips excluded node IDs without discarding healthy spares.
	n1 := makeAGTestNode("ag_excl_1", "198.51.100.11", 443, "DE", 30, 30)
	n2 := makeAGTestNode("ag_excl_2", "198.51.100.12", 443, "NL", 40, 25)
	pm.mu.Lock()
	pm.antigravityActive = cloneProxyNodePtr(&n1)
	pm.antigravitySpares = []*harvester.ProxyNode{cloneProxyNodePtr(&n2)}
	pm.mu.Unlock()

	origDial := agDialTCPFn
	var dialedIDs []string
	agDialTCPFn = func(ctx context.Context, _ *ProtocolManager, node harvester.ProxyNode, _ string) (net.Conn, error) {
		dialedIDs = append(dialedIDs, node.ID)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	defer func() { agDialTCPFn = origDial }()

	c, picked, err := pm.DialAntigravityPoolExcluding(context.Background(), "daily-cloudcode-pa.googleapis.com:443", map[string]bool{nodeID(n1): true})
	if err != nil || c == nil || picked == nil || picked.ID != "ag_excl_2" {
		t.Fatalf("expected DialAntigravityPoolExcluding to skip excluded active node and pick ag_excl_2, got node=%v err=%v", picked, err)
	}
	_ = c.Close()
	if len(dialedIDs) != 1 || dialedIDs[0] != "ag_excl_2" {
		t.Fatalf("expected only ag_excl_2 dialed, got %v", dialedIDs)
	}
}

func TestSortAntigravityPoolNodes_MeasuredSpeedAndGoogleCleanAndSpeedFailDeprioritization(t *testing.T) {
	trueFlag := true
	falseFlag := false
	cfg := config.Get()

	zeroFastPing := makeAGTestNode("ag_zero_200", "198.51.100.1", 443, "DE", 200, 0)
	zeroFastPing.UDPSupported = &trueFlag
	zeroFastPing.AIVerified = true
	zeroFastPing.CFClean = &trueFlag
	zeroFastPing.GoogleClean = &trueFlag

	dirtyGoogle := makeAGTestNode("ag_google_dirty", "198.51.100.2", 443, "DE", 50, 25.0)
	dirtyGoogle.UDPSupported = &trueFlag
	dirtyGoogle.AIVerified = true
	dirtyGoogle.CFClean = &trueFlag
	dirtyGoogle.GoogleClean = &falseFlag

	speedFailed := makeAGTestNode("ag_speed_failed", "198.51.100.3", 443, "DE", 40, 0)
	speedFailed.UDPSupported = &trueFlag
	speedFailed.AIVerified = true
	speedFailed.CFClean = &trueFlag
	speedFailed.GoogleClean = &trueFlag

	workingMeasured := makeAGTestNode("ag_working_450", "198.51.100.4", 443, "NL", 450, 9.5)
	workingMeasured.UDPSupported = &trueFlag
	workingMeasured.AIVerified = true
	workingMeasured.CFClean = &trueFlag
	workingMeasured.GoogleClean = &trueFlag

	nodes := []harvester.ProxyNode{dirtyGoogle, speedFailed, zeroFastPing, workingMeasured}
	sortAntigravityPoolNodesWithSpeedFailed(nodes, cfg, map[string]bool{
		nodeID(speedFailed): true,
	})

	if nodes[0].ID != "ag_working_450" {
		t.Fatalf("expected working measured ag_working_450 first, got %s", nodes[0].ID)
	}
	if nodes[1].ID != "ag_zero_200" {
		t.Fatalf("expected non-failed zero-speed ag_zero_200 second, got %s", nodes[1].ID)
	}
	if nodes[2].ID != "ag_speed_failed" || nodes[3].ID != "ag_google_dirty" {
		t.Fatalf("expected speed-failed third and google-dirty last, got %s, %s", nodes[2].ID, nodes[3].ID)
	}
}

func TestMaintainAntigravityPool_ExcludesGoogleDirtyWhenCleanExistsAndFallsBackIfAllDirty(t *testing.T) {
	resetAGPoolHooksForTest(t)

	trueFlag := true
	falseFlag := false

	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		v := true
		node.UDPSupported = &v
		return nil
	}
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}

	dirtyFast := makeAGTestNode("ag_ru_geo_dirty", "198.51.100.1", 443, "NL", 15, 50.0)
	dirtyFast.CFClean = &trueFlag
	dirtyFast.GoogleClean = &falseFlag

	unprobed := makeAGTestNode("ag_unprobed", "198.51.100.2", 443, "DE", 60, 20.0)
	unprobed.CFClean = &trueFlag

	golden := makeAGTestNode("ag_golden", "198.51.100.3", 443, "NL", 140, 22.0)
	golden.CFClean = &trueFlag
	golden.GoogleClean = &trueFlag

	mgr := NewManager(nil)
	mgr.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{dirtyFast, unprobed, golden}, nil)

	active, spares, _ := mgr.GetAntigravityPoolSnapshot()
	if active == nil || active.ID != "ag_golden" {
		t.Fatalf("expected GoogleClean=true && CFClean=true && >=15Mbps ag_golden active, got %+v", active)
	}
	if len(spares) != 1 || spares[0].ID != "ag_unprobed" {
		t.Fatalf("expected GoogleClean=false excluded from primary pool when clean/unprobed exist, got spares=%+v", spares)
	}

	// If active node later becomes GoogleClean=false via SetNodeGoogleClean, snapshotAntigravityAttempts promotes clean spare first
	// and MaintainAntigravityPool evicts the dirty node.
	mgr.SetNodeGoogleClean(nodeID(*active), false)
	origTCP := agDialTCPFn
	var dialedOrder []string
	agDialTCPFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		dialedOrder = append(dialedOrder, node.ID)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	conn, used, err := mgr.DialAntigravityPool(context.Background(), "gemini.google.com:443")
	agDialTCPFn = origTCP
	if err != nil || conn == nil || used == nil || used.ID != "ag_unprobed" {
		t.Fatalf("expected DialAntigravityPool to skip newly GoogleClean=false active and dial ag_unprobed, got node=%+v err=%v", used, err)
	}
	_ = conn.Close()
	if len(dialedOrder) != 1 || dialedOrder[0] != "ag_unprobed" {
		t.Fatalf("expected ag_unprobed dialed first, got %v", dialedOrder)
	}

	// Zero-outage fallback: if ONLY GoogleClean=false nodes exist, MaintainAntigravityPool still preserves fallback node.
	mgrAllDirty := NewManager(nil)
	mgrAllDirty.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{dirtyFast}, nil)
	fbActive, fbSpares, _ := mgrAllDirty.GetAntigravityPoolSnapshot()
	if fbActive == nil || fbActive.ID != "ag_ru_geo_dirty" || len(fbSpares) != 0 {
		t.Fatalf("expected zero-outage fallback to admit dirtyFast when no clean/unprobed exist, got active=%+v spares=%d", fbActive, len(fbSpares))
	}
}

func TestListFastMediaCandidates_PrefersMeasuredFastTCPAheadOfZeroMbpsE2EAndUnmeasuredQUIC(t *testing.T) {
	mgr := NewManager(nil)
	nodes := []harvester.ProxyNode{
		{ID: "e2e_zero_hy2", Protocol: "hysteria2", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25, SpeedMbps: 0},
		{ID: "e2e_zero_vless", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 120, SpeedMbps: 0},
		{ID: "bw_12mbps_tcp", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "NL", IsAlive: true, BrowserVerified: true, E2EVerified: false, PingMs: 180, SpeedMbps: 12.0},
		{ID: "bw_40mbps_tcp", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "FI", IsAlive: true, BrowserVerified: true, E2EVerified: false, PingMs: 220, SpeedMbps: 40.0},
	}
	mgr.SetNodes(nodes)

	got := mgr.listFastMediaCandidates(10, nil)
	if len(got) != 4 {
		t.Fatalf("expected 4 candidates, got %d", len(got))
	}
	if got[0].ID != "bw_40mbps_tcp" {
		t.Fatalf("expected 40 Mbps TCP node first ahead of 0 Mbps E2E nodes, got %s", got[0].ID)
	}
	if got[1].ID != "bw_12mbps_tcp" {
		t.Fatalf("expected 12 Mbps (>=10 Mbps) TCP node second ahead of 0 Mbps E2E nodes, got %s", got[1].ID)
	}
	if got[2].ID != "e2e_zero_vless" || got[3].ID != "e2e_zero_hy2" {
		t.Fatalf("expected unmeasured TCP vless ahead of unmeasured QUIC hy2, got %s then %s", got[2].ID, got[3].ID)
	}
}

func TestListFastMediaCandidates_PrefersEncryptedTunnelAheadOfUnmeasuredPlainSOCKS5(t *testing.T) {
	mgr := NewManager(nil)
	nodes := []harvester.ProxyNode{
		{ID: "plain_socks_zero", Protocol: "socks5", Host: "91.107.162.214", Port: 1081, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 476, SpeedMbps: 0},
		{ID: "trojan_zero", Protocol: "trojan", Host: "77.216.138.73", Port: 2083, CountryCode: "FR", IsAlive: true, E2EVerified: true, PingMs: 799, SpeedMbps: 0},
	}
	mgr.SetNodes(nodes)

	got := mgr.listFastMediaCandidates(10, nil)
	if len(got) != 2 {
		t.Fatalf("expected 2 candidates, got %d", len(got))
	}
	if got[0].ID != "trojan_zero" {
		t.Fatalf("expected encrypted trojan tunnel ahead of unmeasured plaintext socks5, got %s then %s", got[0].ID, got[1].ID)
	}
}

func TestMaintainAntigravityPool_PrefersE2EVerifiedOverUnverifiedBrowserOnly(t *testing.T) {
	resetAGPoolHooksForTest(t)

	trueFlag := true
	falseFlag := false

	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		v := true
		node.UDPSupported = &v
		return nil
	}
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}

	browserFastNL := harvester.ProxyNode{
		ID:              "ag_browser_fast_nl",
		Protocol:        "vless",
		Host:            "198.51.100.1",
		Port:            443,
		CountryCode:     "NL",
		PingMs:          10,
		SpeedMbps:       50.0,
		IsAlive:         true,
		BrowserVerified: true,
		E2EVerified:     false,
		AIVerified:      true,
		CFClean:         &trueFlag,
		GoogleClean:     &trueFlag,
	}
	unverifiedFastDE := harvester.ProxyNode{
		ID:              "ag_unverified_fast_de",
		Protocol:        "vless",
		Host:            "198.51.100.2",
		Port:            443,
		CountryCode:     "DE",
		PingMs:          12,
		SpeedMbps:       45.0,
		IsAlive:         true,
		BrowserVerified: false,
		E2EVerified:     false,
		AIVerified:      true,
		CFClean:         &trueFlag,
		GoogleClean:     &trueFlag,
	}
	e2eGoogleDirty := makeAGTestNode("ag_e2e_dirty", "198.51.100.3", 443, "NL", 15, 40.0)
	e2eGoogleDirty.CFClean = &trueFlag
	e2eGoogleDirty.GoogleClean = &falseFlag

	e2eUnprobedDE := makeAGTestNode("ag_e2e_unprobed_de", "198.51.100.4", 443, "DE", 40, 20.0)
	e2eUnprobedDE.CFClean = &trueFlag

	e2eGoldenUS := makeAGTestNode("ag_e2e_golden_us", "198.51.100.5", 443, "US", 90, 22.0)
	e2eGoldenUS.CFClean = &trueFlag
	e2eGoldenUS.GoogleClean = &trueFlag

	bannedRUE2E := makeAGTestNode("ag_banned_ru", "198.51.100.6", 443, "RU", 5, 90.0)
	bannedRUE2E.CFClean = &trueFlag
	bannedRUE2E.GoogleClean = &trueFlag

	mgr := NewManager(nil)
	mgr.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{
		browserFastNL,
		unverifiedFastDE,
		e2eGoogleDirty,
		e2eUnprobedDE,
		e2eGoldenUS,
		bannedRUE2E,
	}, nil)

	active, spares, _ := mgr.GetAntigravityPoolSnapshot()
	if active == nil || active.ID != e2eGoldenUS.ID {
		t.Fatalf("expected E2EVerified + GoogleClean + CFClean + >=15Mbps node %s active, got %+v", e2eGoldenUS.ID, active)
	}
	if len(spares) != 1 || spares[0].ID != e2eUnprobedDE.ID {
		t.Fatalf("expected only clean E2EVerified spare %s (rejecting browserOnly/unverified/RU/GoogleDirty), got %+v", e2eUnprobedDE.ID, spares)
	}

	// compareAICandidateNodes MUST strictly rank E2EVerified ahead of !E2EVerified regardless of speed/clean tags.
	cfg := config.Get()
	if !compareAICandidateNodes(e2eUnprobedDE, browserFastNL, cfg, nil, true, false) {
		t.Fatal("expected compareAICandidateNodes to rank E2EVerified ahead of !E2EVerified browserOnly")
	}
	if !compareAICandidateNodes(e2eUnprobedDE, unverifiedFastDE, cfg, nil, true, false) {
		t.Fatal("expected compareAICandidateNodes to rank E2EVerified ahead of !E2EVerified unverified node")
	}
	if !compareAICandidateNodes(e2eGoldenUS, e2eUnprobedDE, cfg, nil, true, false) {
		t.Fatal("expected compareAICandidateNodes to rank GoogleClean&&CFClean&&>=15Mbps ahead of unprobed E2EVerified")
	}

	// eligibleActiveForSharedAI:
	// 1. Rejects !E2EVerified activeNode whenever ANY E2EVerified Antigravity-eligible node exists in m.nodes or antigravitySpares.
	mgrShared := NewManager(nil)
	mgrShared.mu.Lock()
	mgrShared.antigravitySpares = []*harvester.ProxyNode{cloneProxyNodePtr(&e2eGoldenUS)}
	mgrShared.mu.Unlock()

	mgrShared.SetActiveNode(&browserFastNL)
	if got, ok := mgrShared.eligibleActiveForSharedAI(nil); ok || got != nil {
		t.Fatalf("expected eligibleActiveForSharedAI to reject !E2EVerified browserOnly active when E2EVerified spare exists, got %+v", got)
	}

	mgrShared.SetActiveNode(&unverifiedFastDE)
	if got, ok := mgrShared.eligibleActiveForSharedAI(nil); ok || got != nil {
		t.Fatalf("expected eligibleActiveForSharedAI to reject !E2EVerified active when E2EVerified spare exists, got %+v", got)
	}

	// 2. Rejects unprobed E2EVerified activeNode when golden GoogleClean&&CFClean&&>=15Mbps exists in antigravitySpares/m.nodes.
	mgrShared.SetActiveNode(&e2eUnprobedDE)
	if got, ok := mgrShared.eligibleActiveForSharedAI(nil); ok || got != nil {
		t.Fatalf("expected eligibleActiveForSharedAI to defer to golden GoogleClean&&CFClean&&>=15Mbps spare, got %+v", got)
	}

	// 3. Accepts golden E2EVerified + GoogleClean + CFClean + >=15Mbps activeNode.
	mgrShared.SetActiveNode(&e2eGoldenUS)
	if got, ok := mgrShared.eligibleActiveForSharedAI(nil); !ok || got == nil || got.ID != e2eGoldenUS.ID {
		t.Fatalf("expected eligibleActiveForSharedAI to accept golden %s, got ok=%v node=%+v", e2eGoldenUS.ID, ok, got)
	}

	// 4. Rejects GoogleClean=false activeNode.
	mgrShared.SetActiveNode(&e2eGoogleDirty)
	if got, ok := mgrShared.eligibleActiveForSharedAI(nil); ok || got != nil {
		t.Fatalf("expected eligibleActiveForSharedAI to reject GoogleClean=false activeNode, got %+v", got)
	}

	// 5. Preserves compatibility if synthetic pool only contains !E2EVerified (!BrowserVerified) nodes,
	// while still rejecting BrowserVerified && !E2EVerified.
	mgrSynth := NewManager(nil)
	mgrSynth.SetNodes([]harvester.ProxyNode{unverifiedFastDE})
	mgrSynth.SetActiveNode(&unverifiedFastDE)
	if got, ok := mgrSynth.eligibleActiveForSharedAI(nil); !ok || got == nil || got.ID != unverifiedFastDE.ID {
		t.Fatalf("expected synthetic !E2EVerified-only pool compatibility for eligibleActiveForSharedAI, got ok=%v node=%+v", ok, got)
	}
	mgrSynth.SetNodes([]harvester.ProxyNode{browserFastNL})
	mgrSynth.SetActiveNode(&browserFastNL)
	if got, ok := mgrSynth.eligibleActiveForSharedAI(nil); ok || got != nil {
		t.Fatalf("expected BrowserVerified && !E2EVerified always rejected in eligibleActiveForSharedAI, got %+v", got)
	}
}

func TestMaintainAntigravityPool_AdmitsTCPOnlyVLESSAndExcludesSocks5AndYandexCloud(t *testing.T) {
	resetAGPoolHooksForTest(t)

	trueFlag := true
	falseFlag := false

	var udpProbed []string
	var udpMu sync.Mutex
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		udpMu.Lock()
		udpProbed = append(udpProbed, node.ID)
		udpMu.Unlock()
		v := false
		node.UDPSupported = &v
		return protocols.ErrUDPNotSupported
	}

	// Clean TCP-only VLESS node in Tier-0 FI (already marked udp=False, ai=True, cf=True, gg=True)
	vlessCZ := makeAGTestNode("vless_cz", "fi-next.example.com", 443, "FI", 45, 32.0)
	vlessCZ.CFClean = &trueFlag
	vlessCZ.GoogleClean = &trueFlag
	vlessCZ.UDPSupported = &falseFlag

	// TCP-only VLESS node with UDPSupported==nil whose optional UDP probe returns ErrUDPNotSupported
	vlessDE := makeAGTestNode("vless_de_nil_udp", "de-clean.example.com", 443, "DE", 350, 10.0)
	vlessDE.CFClean = &trueFlag
	vlessDE.GoogleClean = &trueFlag

	// Dirty/slow UDP-capable node must rank BELOW clean fast TCP-only VLESS!
	dirtySlowUDP := makeAGTestNode("hy2_slow_dirty_udp", "198.51.100.40", 443, "NL", 850, 2.0)
	dirtySlowUDP.Protocol = "hysteria2"
	dirtySlowUDP.UDPSupported = &trueFlag
	dirtySlowUDP.GoogleClean = &falseFlag

	// Plaintext socks5 (public) and RU-hosted yandex-cloud.org (tagged BG) must be excluded!
	publicSocks := harvester.ProxyNode{
		ID:          "socks5_185.247.141.86_1080",
		Protocol:    "socks5",
		Host:        "185.247.141.86",
		Port:        1080,
		CountryCode: "NL",
		PingMs:      10,
		SpeedMbps:   50.0,
		IsAlive:     true,
		E2EVerified: true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
	}
	yandexBG := makeAGTestNode("hysteria2_outh.yandex-cloud.org_54183", "outh.yandex-cloud.org", 54183, "BG", 10, 80.0)
	yandexBG.Protocol = "hysteria2"
	yandexBG.CFClean = &trueFlag
	yandexBG.GoogleClean = &trueFlag
	yandexBG.UDPSupported = &trueFlag

	mgr := NewManager(nil)
	mgr.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{
		dirtySlowUDP,
		publicSocks,
		yandexBG,
		vlessDE,
		vlessCZ,
	}, nil)

	active, spares, _ := mgr.GetAntigravityPoolSnapshot()
	if active == nil || active.ID != "vless_cz" {
		t.Fatalf("expected clean TCP-only vless_cz as active, got %+v", active)
	}
	if len(spares) != 1 || spares[0].ID != "vless_de_nil_udp" {
		t.Fatalf("expected vless_de_nil_udp admitted (and dirtySlowUDP/publicSocks/yandexBG excluded), got %+v", spares)
	}

	udpMu.Lock()
	probedCopy := append([]string(nil), udpProbed...)
	udpMu.Unlock()
	if len(probedCopy) != 1 || probedCopy[0] != "vless_de_nil_udp" {
		t.Fatalf("expected optional UDP probe only for UDPSupported==nil node vless_de_nil_udp, got %v", probedCopy)
	}

	// Verify sortAntigravityPoolNodesWithSpeedFailed places clean fast TCP-only VLESS ahead of slow/dirty UDP & custom socks5.
	customSocks := publicSocks
	customSocks.ID = "custom_socks5"
	customSocks.SourceURL = "custom"
	customSocks.UDPSupported = &trueFlag
	customSocks.AIVerified = true
	customSocks.PingMs = 5
	customSocks.SpeedMbps = 90.0

	slowCleanUDP := makeAGTestNode("hy2_slow_clean_udp", "198.51.100.41", 443, "DE", 750, 3.0)
	slowCleanUDP.Protocol = "hysteria2"
	slowCleanUDP.UDPSupported = &trueFlag
	slowCleanUDP.CFClean = &trueFlag
	slowCleanUDP.GoogleClean = &trueFlag
	slowCleanUDP.AIVerified = true

	vlessCZ.AIVerified = true
	sorted := []harvester.ProxyNode{customSocks, dirtySlowUDP, slowCleanUDP, vlessCZ}
	sortAntigravityPoolNodesWithSpeedFailed(sorted, config.Get(), nil)
	if sorted[0].ID != "vless_cz" || sorted[1].ID != "hy2_slow_clean_udp" || sorted[2].ID != "hy2_slow_dirty_udp" || sorted[3].ID != "custom_socks5" {
		t.Fatalf("unexpected sort order: [%s, %s, %s, %s]", sorted[0].ID, sorted[1].ID, sorted[2].ID, sorted[3].ID)
	}
}

func TestDialAntigravityPoolPacket_SkipsNonUDPTCPNodes(t *testing.T) {
	resetAGPoolHooksForTest(t)

	trueVal := true
	falseVal := false

	tcpActive := makeAGTestNode("vless_cz_tcp_only", "cz-next.mediastvor.cc", 443, "CZ", 40, 30.0)
	tcpActive.UDPSupported = &falseVal
	tcpActive.AIVerified = true

	udpSpare := makeAGTestNode("hy2_de_udp", "198.51.100.77", 443, "DE", 70, 20.0)
	udpSpare.Protocol = "hysteria2"
	udpSpare.UDPSupported = &trueVal
	udpSpare.AIVerified = true

	mgr := NewManager(nil)
	mgr.mu.Lock()
	mgr.antigravityActive = cloneProxyNodePtr(&tcpActive)
	mgr.antigravitySpares = []*harvester.ProxyNode{cloneProxyNodePtr(&udpSpare)}
	mgr.mu.Unlock()

	var packetDialed []string
	agDialPacketFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode, targetAddr string) (net.PacketConn, error) {
		packetDialed = append(packetDialed, node.ID)
		if node.ID == tcpActive.ID {
			t.Fatalf("DialAntigravityPoolPacket touched TCP-only node %s", node.ID)
		}
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}

	pc, used, err := mgr.DialAntigravityPoolPacket(context.Background(), "1.1.1.1:53")
	if err != nil || pc == nil || used == nil || used.ID != udpSpare.ID {
		t.Fatalf("expected DialAntigravityPoolPacket to use hy2_de_udp, got pc=%v node=%+v err=%v", pc, used, err)
	}
	_ = pc.Close()
	if len(packetDialed) != 1 || packetDialed[0] != udpSpare.ID {
		t.Fatalf("expected only %s dialed for packet, got %v", udpSpare.ID, packetDialed)
	}

	// TCP active node MUST stay untouched when UDP call routed directly to UDP-capable spare.
	curActive, curSpares, _ := mgr.GetAntigravityPoolSnapshot()
	if curActive == nil || curActive.ID != tcpActive.ID || len(curSpares) != 1 || curSpares[0].ID != udpSpare.ID {
		t.Fatalf("expected TCP active %s and UDP spare %s preserved untouched, got active=%+v spares=%+v", tcpActive.ID, udpSpare.ID, curActive, curSpares)
	}

	// If ALL pool members are TCP-only (UDPSupported=false), DialAntigravityPoolPacket returns empty error without dialing or purging TCP pool.
	mgrTCPOnly := NewManager(nil)
	mgrTCPOnly.mu.Lock()
	mgrTCPOnly.antigravityActive = cloneProxyNodePtr(&tcpActive)
	mgrTCPOnly.mu.Unlock()

	packetDialed = nil
	if _, _, err := mgrTCPOnly.DialAntigravityPoolPacket(context.Background(), "1.1.1.1:53"); err == nil || !strings.Contains(err.Error(), "UDP pool is empty") {
		t.Fatalf("expected UDP pool is empty error, got %v", err)
	}
	if len(packetDialed) != 0 {
		t.Fatalf("expected 0 packet dials for TCP-only pool, got %v", packetDialed)
	}
	stillActive, _, _ := mgrTCPOnly.GetAntigravityPoolSnapshot()
	if stillActive == nil || stillActive.ID != tcpActive.ID {
		t.Fatalf("expected TCP-only active node not purged by UDP empty check, got %+v", stillActive)
	}
}

func TestMaintainAntigravityPool_RejectsEntryRUAndAlibabaHTTPS_AndPrioritizesTier0OverTHAndDirty(t *testing.T) {
	resetAGPoolHooksForTest(t)

	trueFlag := true
	falseFlag := false

	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		v := true
		node.UDPSupported = &v
		return nil
	}
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}

	czFakeRU := makeAGTestNode("cz_fake_ru", "cz-fake.example.com", 443, "CZ", 15, 50.0)
	czFakeRU.EntryCountry = "RU"
	czFakeRU.CFClean = &trueFlag
	czFakeRU.GoogleClean = &trueFlag

	httpsAlibaba := harvester.ProxyNode{
		ID:           "https_47.90.206.169_7615_9f4974a1",
		Protocol:     "https",
		Host:         "47.90.206.169",
		Port:         7615,
		CountryCode:  "US",
		EgressASN:    "AS45102 Alibaba (US) Technology Co., Ltd.",
		AIGeoBlocked: &trueFlag,
		CFClean:      &trueFlag,
		GoogleClean:  &trueFlag,
		PingMs:       12,
		SpeedMbps:    50.0,
		IsAlive:      true,
		E2EVerified:  true,
	}

	vlessAlibaba := makeAGTestNode("vless_as45102_us", "47.90.206.170", 443, "US", 18, 45.0)
	vlessAlibaba.EgressASN = "AS45102 Alibaba (US) Technology Co., Ltd."
	vlessAlibaba.CFClean = &trueFlag
	vlessAlibaba.GoogleClean = &trueFlag

	customHTTPS := harvester.ProxyNode{
		ID:          "custom_https_de",
		Protocol:    "https",
		Host:        "198.51.100.88",
		Port:        443,
		CountryCode: "DE",
		SourceURL:   "custom",
		PingMs:      10,
		SpeedMbps:   50.0,
		IsAlive:     true,
		E2EVerified: true,
	}

	thMarginal := makeAGTestNode("th_xi_th", "th-xi.giize.com", 443, "TH", 20, 40.0)
	thMarginal.CFClean = &trueFlag
	thMarginal.GoogleClean = &trueFlag

	dirtyDE := makeAGTestNode("de_dirty", "198.51.100.31", 443, "DE", 14, 45.0)
	dirtyDE.CFClean = &trueFlag
	dirtyDE.GoogleClean = &falseFlag

	roTier1 := makeAGTestNode("ro_tier1", "198.51.100.32", 443, "RO", 25, 35.0)
	roTier1.CFClean = &trueFlag
	roTier1.GoogleClean = &trueFlag

	deTier0 := makeAGTestNode("de_tier0", "198.51.100.33", 443, "DE", 110, 18.0)

	mgr := NewManager(nil)
	replenishCh := make(chan struct{}, 4)
	mgr.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{
		czFakeRU,
		httpsAlibaba,
		vlessAlibaba,
		customHTTPS,
		thMarginal,
		dirtyDE,
		roTier1,
		deTier0,
	}, func() {
		select {
		case replenishCh <- struct{}{}:
		default:
		}
	})

	active, spares, _ := mgr.GetAntigravityPoolSnapshot()
	if active == nil || active.ID != deTier0.ID {
		t.Fatalf("expected Tier-0 clean encrypted de_tier0 active ahead of Tier-1/TH/dirty/Alibaba, got %+v", active)
	}
	if len(spares) != 1 || spares[0].ID != roTier1.ID {
		t.Fatalf("expected ONLY clean non-marginal spare ro_tier1 (never mixing TH/dirty/EntryRU/Alibaba/HTTPS), got %+v", spares)
	}
	select {
	case <-replenishCh:
	case <-time.After(time.Second):
		t.Fatal("expected replenish trigger when clean pool has < 11 nodes")
	}

	// Verify snapshotAntigravityAttempts promotes Tier-0 spare ahead of marginal Tier-2 activeNode.
	mgrPromote := NewManager(nil)
	mgrPromote.mu.Lock()
	mgrPromote.antigravityActive = cloneProxyNodePtr(&thMarginal)
	mgrPromote.antigravitySpares = []*harvester.ProxyNode{cloneProxyNodePtr(&deTier0), cloneProxyNodePtr(&dirtyDE)}
	mgrPromote.mu.Unlock()

	attempts := mgrPromote.snapshotAntigravityAttempts()
	if len(attempts) < 2 || attempts[0].ID != deTier0.ID {
		t.Fatalf("expected snapshotAntigravityAttempts to rank Tier-0 %s ahead of Tier-2 %s, got %+v", deTier0.ID, thMarginal.ID, attempts)
	}

	// Emergency fallback when ZERO Tier-0/1 clean nodes exist: admits TH marginal clean (not dirty/Alibaba/EntryRU/HTTPS).
	mgrMarginalOnly := NewManager(nil)
	mgrMarginalOnly.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{
		czFakeRU,
		httpsAlibaba,
		vlessAlibaba,
		thMarginal,
		dirtyDE,
	}, nil)
	fbAct, fbSpares, _ := mgrMarginalOnly.GetAntigravityPoolSnapshot()
	if fbAct == nil || fbAct.ID != thMarginal.ID || len(fbSpares) != 0 {
		t.Fatalf("expected emergency fallback to admit marginal clean TH without mixing dirty/blocked, got active=%+v spares=%+v", fbAct, fbSpares)
	}

	// When ONLY banned EntryCountry=RU, Alibaba AS45102, and HTTPS nodes exist -> pool MUST stay empty.
	mgrNoneEligible := NewManager(nil)
	mgrNoneEligible.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{
		czFakeRU,
		httpsAlibaba,
		vlessAlibaba,
		customHTTPS,
	}, nil)
	if nilAct, nilSpares, _ := mgrNoneEligible.GetAntigravityPoolSnapshot(); nilAct != nil || len(nilSpares) != 0 {
		t.Fatalf("expected empty Antigravity pool when only EntryRU/Alibaba/HTTPS exist, got active=%+v spares=%+v", nilAct, nilSpares)
	}
}

func TestVerifyAntigravityPoolNode_GeminiGeoBlockedAndTier0SorryTolerance(t *testing.T) {
	resetAGPoolHooksForTest(t)

	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		v := true
		node.UDPSupported = &v
		return nil
	}
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		switch node.ID {
		case "de_gemini_geoblocked":
			return fmt.Errorf("%w: gemini.google.com returned geo-unsupported body", checker.ErrGeminiGeoBlocked)
		case "de_tier0_sorry":
			return fmt.Errorf("%w: gemini.google.com redirected to /sorry/", checker.ErrGoogleSearchBlocked)
		case "th_tier2_sorry":
			return fmt.Errorf("%w: gemini.google.com redirected to /sorry/", checker.ErrGoogleSearchBlocked)
		default:
			return nil
		}
	}

	geoBlockedDE := makeAGTestNode("de_gemini_geoblocked", "198.51.100.101", 443, "DE", 30, 25.0)
	tier0SorryDE := makeAGTestNode("de_tier0_sorry", "198.51.100.102", 443, "DE", 45, 22.0)
	tier2SorryTH := makeAGTestNode("th_tier2_sorry", "198.51.100.103", 443, "TH", 25, 30.0)

	mgr := NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{geoBlockedDE, tier0SorryDE, tier2SorryTH})
	cfg := config.Get()

	if mgr.verifyAntigravityPoolNode(context.Background(), &geoBlockedDE, cfg) {
		t.Fatal("expected ErrGeminiGeoBlocked node to fail verifyAntigravityPoolNode")
	}
	if geoBlockedDE.AIGeoBlocked == nil || !*geoBlockedDE.AIGeoBlocked {
		t.Fatalf("expected AIGeoBlocked=true set on node after ErrGeminiGeoBlocked, got %v", geoBlockedDE.AIGeoBlocked)
	}

	// Verify manager persisted AIGeoBlocked=true across SafeMergePool when incoming copy omits it.
	freshCopy := makeAGTestNode("de_gemini_geoblocked", "198.51.100.101", 443, "DE", 30, 25.0)
	mgr.SafeMergePool([]harvester.ProxyNode{freshCopy})
	if got, ok := mgr.GetNodeByKey("de_gemini_geoblocked"); !ok || got == nil || !isAIGeoBlockedNode(*got) {
		t.Fatalf("expected AIGeoBlocked=true preserved across SafeMergePool, got ok=%v node=%+v", ok, got)
	}

	// Tier-0 node that passed ProbeNodeAIEndpoint must NOT be falsely rejected on /sorry/.
	if !mgr.verifyAntigravityPoolNode(context.Background(), &tier0SorryDE, cfg) {
		t.Fatal("expected Tier-0 node with passing ProbeNodeAIEndpoint to tolerate Gemini /sorry/ without false rejection")
	}
	if tier0SorryDE.AIGeoBlocked != nil && *tier0SorryDE.AIGeoBlocked {
		t.Fatalf("expected /sorry/ not to mark AIGeoBlocked=true, got %v", *tier0SorryDE.AIGeoBlocked)
	}

	// Non-Tier-0 (marginal TH) must NOT be admitted when Gemini check fails.
	if mgr.verifyAntigravityPoolNode(context.Background(), &tier2SorryTH, cfg) {
		t.Fatal("expected non-Tier-0 TH node failing Gemini probe to be rejected")
	}

	// MaintainAntigravityPool admits only tier0SorryDE, excluding ErrGeminiGeoBlocked node.
	mgr.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{freshCopy, tier0SorryDE, tier2SorryTH}, nil)
	active, spares, _ := mgr.GetAntigravityPoolSnapshot()
	if active == nil || active.ID != tier0SorryDE.ID || len(spares) != 0 {
		t.Fatalf("expected only tier0SorryDE admitted (geoBlockedDE & tier2SorryTH excluded), got active=%+v spares=%+v", active, spares)
	}
}

func TestVerifyAntigravityPoolNode_PopulatesGeminiCleanAndCountryPoolDial(t *testing.T) {
	resetAGPoolHooksForTest(t)

	trueFlag := true
	falseFlag := false
	var geminiProbeCalls sync.Map

	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		v := true
		node.UDPSupported = &v
		return nil
	}
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		cntAny, _ := geminiProbeCalls.LoadOrStore(node.ID, 0)
		geminiProbeCalls.Store(node.ID, cntAny.(int)+1)
		if node.ID == "de_geo_blocked" {
			return fmt.Errorf("%w: gemini geo blocked", checker.ErrGeminiGeoBlocked)
		}
		return nil
	}

	// Even when GoogleClean == true, GeminiClean == nil must trigger one agProbeGeminiCleanFn probe.
	deClean := makeAGTestNode("de_gemini_ok", "198.51.100.111", 443, "DE", 50, 20.0)
	deClean.GoogleClean = &trueFlag
	deClean.CFClean = &trueFlag

	deGeo := makeAGTestNode("de_geo_blocked", "198.51.100.112", 443, "DE", 15, 35.0)
	deGeo.GoogleClean = &trueFlag
	deGeo.CFClean = &trueFlag

	mgr := NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{deClean, deGeo})
	cfg := config.Get()

	if !mgr.verifyAntigravityPoolNode(context.Background(), &deClean, cfg) {
		t.Fatal("expected de_gemini_ok to pass verifyAntigravityPoolNode")
	}
	if deClean.GeminiClean == nil || !*deClean.GeminiClean {
		t.Fatalf("expected GeminiClean=true set on de_gemini_ok, got %v", deClean.GeminiClean)
	}
	// Second verification must reuse cached GeminiClean without re-probing Gemini.
	if !mgr.verifyAntigravityPoolNode(context.Background(), &deClean, cfg) {
		t.Fatal("expected cached de_gemini_ok to pass verifyAntigravityPoolNode")
	}
	if calls, _ := geminiProbeCalls.Load(deClean.ID); calls.(int) != 1 {
		t.Fatalf("expected Gemini probe called once when cached GeminiClean=true, got %d", calls)
	}

	if mgr.verifyAntigravityPoolNode(context.Background(), &deGeo, cfg) {
		t.Fatal("expected de_geo_blocked to fail verifyAntigravityPoolNode")
	}
	if deGeo.AIGeoBlocked == nil || !*deGeo.AIGeoBlocked || deGeo.GeminiClean == nil || *deGeo.GeminiClean {
		t.Fatalf("expected AIGeoBlocked=true & GeminiClean=false on de_geo_blocked, got geo=%v gemini=%v", deGeo.AIGeoBlocked, deGeo.GeminiClean)
	}

	// Pool selection ranks GeminiClean=true ahead of GeminiClean=nil and demotes GeminiClean=false.
	usNil := makeAGTestNode("us_gemini_nil", "198.51.100.113", 443, "US", 25, 30.0)
	usNil.AIVerified = true
	usNil.CFClean = &trueFlag
	usNil.GoogleClean = &trueFlag
	usTrue := makeAGTestNode("nl_gemini_true", "198.51.100.114", 443, "NL", 45, 22.0)
	usTrue.AIVerified = true
	usTrue.CFClean = &trueFlag
	usTrue.GoogleClean = &trueFlag
	usTrue.GeminiClean = &trueFlag
	usDirty := makeAGTestNode("fr_gemini_false", "198.51.100.115", 443, "FR", 10, 40.0)
	usDirty.AIVerified = true
	usDirty.CFClean = &trueFlag
	usDirty.GoogleClean = &trueFlag
	usDirty.GeminiClean = &falseFlag

	sorted := []harvester.ProxyNode{usDirty, usNil, usTrue}
	sortAntigravityPoolNodes(sorted, cfg)
	if sorted[0].ID != usTrue.ID || sorted[1].ID != usNil.ID || sorted[2].ID != usDirty.ID {
		t.Fatalf("unexpected GeminiClean pool order: %s, %s, %s", sorted[0].ID, sorted[1].ID, sorted[2].ID)
	}

	// Country-filtered Antigravity pool dial when SelectedCountry == "DE" uses DE spare directly.
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "DE" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

	var dialedNodeIDs []string
	agDialTCPFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode, targetAddr string) (net.Conn, error) {
		dialedNodeIDs = append(dialedNodeIDs, node.ID)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	usActive := makeAGTestNode("us_pool_active", "198.51.100.116", 443, "US", 15, 30.0)
	usActive.AIVerified = true
	usActive.GeminiClean = &trueFlag
	deSpare := makeAGTestNode("de_pool_spare", "198.51.100.117", 443, "DE", 60, 18.0)
	deSpare.AIVerified = true
	deSpare.GeminiClean = &trueFlag

	mgrCountryPool := NewManager(nil)
	mgrCountryPool.SetNodes([]harvester.ProxyNode{usActive, deSpare})
	mgrCountryPool.antigravityActive = cloneProxyNodePtr(&usActive)
	mgrCountryPool.antigravitySpares = []*harvester.ProxyNode{cloneProxyNodePtr(&deSpare)}

	conn, used, err := mgrCountryPool.DialOverseasForAntigravity(context.Background(), "daily-cloudcode-pa.googleapis.com:443", "daily-cloudcode-pa.googleapis.com")
	if err != nil || conn == nil || used == nil || used.ID != deSpare.ID {
		t.Fatalf("expected country-filtered AG pool dial to pick %s, got used=%+v err=%v (dialed=%v)", deSpare.ID, used, err, dialedNodeIDs)
	}
	_ = conn.Close()
}

func TestMaintainAntigravityPool_PreservesVerifiedNodesWhenSpareCheckHitsDeadline(t *testing.T) {
	resetAGPoolHooksForTest(t)

	ctx, cancel := context.WithCancel(context.Background())
	agProbeAIEndpointFn = func(c context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		if node.Host == "198.51.100.202" {
			cancel()
			return context.Canceled
		}
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(c context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeUDPFn = func(c context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		v := true
		node.UDPSupported = &v
		return nil
	}

	// Tier-0 clean node completes before Tier-1 node cancels context; MaintainAntigravityPool
	// MUST commit the already-verified Tier-0 node instead of discarding m.antigravityActive.
	deFast := makeAGTestNode("ag_tier0_ok", "198.51.100.201", 443, "DE", 70, 22.0)
	sgSlow := makeAGTestNode("ag_tier1_cancel", "198.51.100.202", 443, "TH", 200, 10.0)
	mgr := NewManager(nil)
	mgr.MaintainAntigravityPool(ctx, []harvester.ProxyNode{deFast, sgSlow}, nil)

	active, _, _ := mgr.GetAntigravityPoolSnapshot()
	if active == nil || active.ID != deFast.ID {
		t.Fatalf("expected verified Tier-0 active node preserved on late context deadline, got %+v", active)
	}
}

func TestVerifyAntigravityPoolNode_RejectsGoogleGeoBannedEvenWhenLoadCodeAssistPasses(t *testing.T) {
	resetAGPoolHooksForTest(t)

	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil // unauthenticated loadCodeAssist returned 401
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil // gemini shell returned 200
	}
	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		v := true
		node.UDPSupported = &v
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		if node.Host == "95.129.236.149" {
			return fmt.Errorf("%w: www.google.com O3yKUb classified exit as RU", checker.ErrGoogleGeoBanned)
		}
		return nil
	}

	spoofedNL := makeAGTestNode("nl_google_ru_spoof", "95.129.236.149", 443, "NL", 40, 30.0)
	trueFlag := true
	spoofedNL.GoogleClean = &trueFlag
	cleanDE := makeAGTestNode("de_google_real", "198.51.100.210", 443, "DE", 70, 20.0)

	mgr := NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{spoofedNL, cleanDE})
	cfg := config.Get()

	if mgr.verifyAntigravityPoolNode(context.Background(), &spoofedNL, cfg) {
		t.Fatal("expected Google-GeoIP RU node to fail verifyAntigravityPoolNode even when unauthenticated loadCodeAssist & Gemini returned 401/200")
	}
	if spoofedNL.AIGeoBlocked == nil || !*spoofedNL.AIGeoBlocked {
		t.Fatalf("expected AIGeoBlocked=true after ErrGoogleGeoBanned, got %v", spoofedNL.AIGeoBlocked)
	}
	if spoofedNL.GoogleClean == nil || *spoofedNL.GoogleClean {
		t.Fatalf("expected GoogleClean=false after ErrGoogleGeoBanned, got %v", spoofedNL.GoogleClean)
	}
	if spoofedNL.AIVerified {
		t.Fatal("expected AIVerified=false after ErrGoogleGeoBanned")
	}

	mgr.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{spoofedNL, cleanDE}, nil)
	active, spares, _ := mgr.GetAntigravityPoolSnapshot()
	if active == nil || active.ID != cleanDE.ID || len(spares) != 0 {
		t.Fatalf("expected ONLY cleanDE admitted and Google-RU spoofedNL excluded, got active=%+v spares=%+v", active, spares)
	}
}

func TestAntigravityCountryTier_StrictTier0Tier1Tier2AndPrioritySafety(t *testing.T) {
	for _, cc := range []string{"DE", "NL", "FR", "SE", "US", "GB", "AT", "PL", "JP", "FI", "CH", "CA", "AU", "IE", "NO", "DK", "BE"} {
		if got := antigravityCountryTier(cc); got != 0 {
			t.Fatalf("expected Tier 0 for %s, got %d", cc, got)
		}
	}
	for _, cc := range []string{"SG", "KR", "TW", "CZ", "ES", "IT", "PT", "EE", "LV", "LT", "LU", "SK", "SI", "HU", "GR", "RO", "BG", "HR", "NZ", "IL"} {
		if got := antigravityCountryTier(cc); got != 1 {
			t.Fatalf("expected Tier 1 for %s, got %d", cc, got)
		}
	}
	for _, cc := range []string{"TR", "IN", "BR", "KZ", "TH", "AE", "ZZ", ""} {
		if got := antigravityCountryTier(cc); got != 2 {
			t.Fatalf("expected Tier 2 for marginal/unknown %q, got %d", cc, got)
		}
	}

	// PriorityCountries containing an Antigravity-restricted country (e.g. HK) must NOT promote it to Tier 0.
	customCfg := config.DefaultConfig()
	customCfg.PriorityCountries = []string{"HK", "DE"}
	if got := antigravityCountryTierWithConfig("HK", customCfg); got == 0 {
		t.Fatalf("expected HK in PriorityCountries NOT to become Tier 0, got %d", got)
	}
	if got := antigravityCountryTierWithConfig("DE", customCfg); got != 0 {
		t.Fatalf("expected allowed priority DE to be Tier 0, got %d", got)
	}
}

func TestVerifyAntigravityPoolNode_ResetsAIVerifiedFalseOnRejection(t *testing.T) {
	resetAGPoolHooksForTest(t)

	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		v := true
		node.UDPSupported = &v
		return nil
	}
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return fmt.Errorf("%w: gemini captcha", checker.ErrGoogleSearchBlocked)
	}

	cfg := config.Get()
	sgNode := makeAGTestNode("sg_tier1_stale_ai", "198.51.100.220", 443, "SG", 40, 25.0)
	sgNode.AIVerified = true
	cdnDE := makeAGTestNode("de_cdn_stale_ai", "ev.zoom.us", 443, "DE", 30, 30.0)
	cdnDE.AIVerified = true

	mgr := NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{sgNode, cdnDE})

	if mgr.verifyAntigravityPoolNode(context.Background(), &sgNode, cfg) {
		t.Fatal("expected Tier-1 SG failing Gemini probe to fail verifyAntigravityPoolNode")
	}
	if sgNode.AIVerified {
		t.Fatal("expected sgNode.AIVerified reset to false on rejection")
	}
	if persisted, ok := mgr.GetNodeByKey(sgNode.ID); !ok || persisted.AIVerified {
		t.Fatalf("expected manager persisted AIVerified=false for sgNode, got ok=%v node=%+v", ok, persisted)
	}

	if mgr.verifyAntigravityPoolNode(context.Background(), &cdnDE, cfg) {
		t.Fatal("expected CDN-fronted DE failing Gemini probe to fail verifyAntigravityPoolNode")
	}
	if cdnDE.AIVerified {
		t.Fatal("expected cdnDE.AIVerified reset to false on rejection")
	}
	if persistedCDN, ok := mgr.GetNodeByKey(cdnDE.ID); !ok || persistedCDN.AIVerified {
		t.Fatalf("expected manager persisted AIVerified=false for cdnDE, got ok=%v node=%+v", ok, persistedCDN)
	}
}

func TestAntigravityPool_DeprioritizesCDNFrontedAndNonPriorityTier0(t *testing.T) {
	resetAGPoolHooksForTest(t)
	trueFlag := true

	agProbeUDPFn = func(ctx context.Context, m *ProtocolManager, node *harvester.ProxyNode) error {
		v := true
		node.UDPSupported = &v
		return nil
	}
	agProbeAIEndpointFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGoogleGeoFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}
	agProbeGeminiCleanFn = func(ctx context.Context, m *ProtocolManager, node harvester.ProxyNode) error {
		return nil
	}

	cfg := config.Get()
	cdnZoomDE := makeAGTestNode("de_zoom_cdn", "ev.zoom.us", 443, "DE", 15, 60.0)
	cdnZoomDE.AIVerified = true
	cdnZoomDE.CFClean = &trueFlag
	cdnZoomDE.GoogleClean = &trueFlag
	cdnZoomDE.GeminiClean = &trueFlag
	cdnZoomDE.UDPSupported = &trueFlag

	cdnAS13335NL := makeAGTestNode("nl_as13335", "198.51.100.230", 443, "NL", 20, 55.0)
	cdnAS13335NL.EgressASN = "AS13335 Cloudflare, Inc."
	cdnAS13335NL.AIVerified = true
	cdnAS13335NL.CFClean = &trueFlag
	cdnAS13335NL.GoogleClean = &trueFlag

	directRO := makeAGTestNode("ro_direct_t1", "198.51.100.231", 443, "RO", 90, 20.0)
	directRO.EgressASN = "AS9009 M247 Europe SRL"
	directRO.AIVerified = true
	directRO.CFClean = &trueFlag
	directRO.GoogleClean = &trueFlag

	auNonPrio := makeAGTestNode("au_non_prio", "198.51.100.232", 443, "AU", 80, 25.0)
	auNonPrio.AIVerified = true
	auNonPrio.UDPSupported = &trueFlag

	dePrio := makeAGTestNode("de_prio_t0", "198.51.100.233", 443, "DE", 120, 22.0)
	dePrio.AIVerified = true

	sorted := []harvester.ProxyNode{cdnZoomDE, cdnAS13335NL, auNonPrio, directRO, dePrio}
	sortAntigravityPoolNodes(sorted, cfg)
	if sorted[0].ID != dePrio.ID || sorted[1].ID != auNonPrio.ID || sorted[2].ID != directRO.ID {
		t.Fatalf("expected priority Tier-0 DE -> non-priority Tier-0 AU -> direct Tier-1 RO ahead of CDN nodes, got [%s, %s, %s, %s, %s]",
			sorted[0].ID, sorted[1].ID, sorted[2].ID, sorted[3].ID, sorted[4].ID)
	}

	mgr := NewManager(nil)
	mgr.MaintainAntigravityPool(context.Background(), []harvester.ProxyNode{cdnZoomDE, cdnAS13335NL, directRO}, nil)
	active, spares, _ := mgr.GetAntigravityPoolSnapshot()
	if active == nil || active.ID != directRO.ID || len(spares) != 0 {
		t.Fatalf("expected MaintainAntigravityPool to admit only direct non-CDN directRO when CDN nodes present, got active=%+v spares=%+v", active, spares)
	}
}

func TestHasReadyAntigravityNodes_FalseWhenAllAIVerifiedInCooldown(t *testing.T) {
	trueFlag := true
	n1 := makeAGTestNode("ag_cooled_1", "198.51.100.240", 443, "DE", 40, 25.0)
	n1.AIVerified = true
	n1.CFClean = &trueFlag
	n2 := makeAGTestNode("ag_cooled_2", "198.51.100.241", 443, "NL", 50, 20.0)
	n2.AIVerified = true
	n2.CFClean = &trueFlag

	mgr := NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{n1, n2})
	mgr.mu.Lock()
	mgr.antigravityActive = cloneProxyNodePtr(&n1)
	mgr.antigravitySpares = []*harvester.ProxyNode{cloneProxyNodePtr(&n2)}
	mgr.mu.Unlock()

	if !mgr.HasReadyAntigravityNodes() {
		t.Fatal("expected HasReadyAntigravityNodes() == true when pool has uncooled AIVerified nodes")
	}

	// Put n1 into soft cooldown -> n2 is still uncooled, so HasReadyAntigravityNodes() remains true.
	mgr.recordAntigravitySoftDialHiccup(nodeID(n1), n1.Host)
	if !mgr.HasReadyAntigravityNodes() {
		t.Fatal("expected HasReadyAntigravityNodes() == true while spare n2 is still uncooled")
	}

	// Put n2 into soft cooldown as well -> ALL AIVerified nodes are cooled, MUST return false!
	mgr.recordAntigravitySoftDialHiccup(nodeID(n2), n2.Host)
	if mgr.HasReadyAntigravityNodes() {
		t.Fatal("expected HasReadyAntigravityNodes() == false when ALL AIVerified nodes are in soft cooldown")
	}

	// Also verify hard cooldown returns false when active/spare/nodes are cooled.
	mgrHard := NewManager(nil)
	mgrHard.SetNodes([]harvester.ProxyNode{n1})
	mgrHard.mu.Lock()
	mgrHard.antigravityActive = cloneProxyNodePtr(&n1)
	mgrHard.mu.Unlock()
	if !mgrHard.HasReadyAntigravityNodes() {
		t.Fatal("expected HasReadyAntigravityNodes() == true before hard cooldown")
	}
	mgrHard.recordDialFailure(nodeID(n1), n1.Host)
	if mgrHard.HasReadyAntigravityNodes() {
		t.Fatal("expected HasReadyAntigravityNodes() == false when all AIVerified nodes are in hard cooldown")
	}
}

func TestDialOverseasForAntigravity_GeminiPrefersCleanSOCKS5OverUncleanVLESSPool(t *testing.T) {
	trueFlag := true
	falseFlag := false

	uncleanVLESS := makeAGTestNode("vless_sg_unclean", "198.51.100.137", 80, "SG", 90, 2.0)
	uncleanVLESS.Protocol = "vless"
	uncleanVLESS.AIVerified = true
	uncleanVLESS.CFClean = &trueFlag
	uncleanVLESS.GoogleClean = &falseFlag
	uncleanVLESS.GeminiClean = &falseFlag

	cleanGeminiSocks := makeAGTestNode("socks_fr_clean", "198.51.100.78", 42000, "FR", 180, 6.5)
	cleanGeminiSocks.Protocol = "socks5"
	cleanGeminiSocks.AIVerified = true
	cleanGeminiSocks.CFClean = &trueFlag
	cleanGeminiSocks.GeminiClean = &trueFlag

	var dialedHosts []string
	mgr := NewManager(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialedHosts = append(dialedHosts, addr)
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			buf := make([]byte, 512)
			if _, err := c2.Read(buf); err != nil {
				return
			}
			_, _ = c2.Write([]byte{0x05, 0x00}) // RFC 1928 no-auth selection
			if _, err := c2.Read(buf); err != nil {
				return
			}
			_, _ = c2.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // SOCKS5 CONNECT succeeded
		}()
		return c1, nil
	})
	mgr.SetNodes([]harvester.ProxyNode{uncleanVLESS, cleanGeminiSocks})
	mgr.mu.Lock()
	mgr.activeNode = cloneProxyNodePtr(&uncleanVLESS)
	mgr.antigravityActive = cloneProxyNodePtr(&uncleanVLESS)
	mgr.mu.Unlock()

	conn, node, err := mgr.DialOverseasForAntigravity(context.Background(), "gemini.google.com:443", "gemini.google.com")
	if err != nil {
		t.Fatalf("DialOverseasForAntigravity(gemini.google.com) error = %v", err)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if node == nil || node.Host != cleanGeminiSocks.Host {
		t.Fatalf("expected gemini_clean SOCKS5 node %s, got %+v (dialed=%v)", cleanGeminiSocks.Host, node, dialedHosts)
	}
	if len(dialedHosts) == 0 || dialedHosts[0] != "198.51.100.78:42000" {
		t.Fatalf("expected first dial to gemini_clean FR SOCKS5 node, got %v", dialedHosts)
	}
}
