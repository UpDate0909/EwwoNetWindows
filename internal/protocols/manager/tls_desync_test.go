package manager

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/desync"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols"
)

func TestTLSDesyncFirstWriteConn_CleansUpProbeOverridesOnClose(t *testing.T) {
	ke := desync.GlobalKernelEngine()
	restoreActive := ke.SetActiveForTest(true)
	defer restoreActive()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	srvDone := make(chan int, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			srvDone <- 0
			return
		}
		defer c.Close()
		buf, _ := io.ReadAll(c)
		srvDone <- len(buf)
	}()

	dialer := wrapTLSDesyncDialer(protocols.DefaultDialer)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := dialer(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("wrapTLSDesyncDialer: %v", err)
	}

	hello := desync.GenerateFakeClientHello("example.org")
	if _, err := conn.Write(hello); err != nil {
		_ = conn.Close()
		t.Fatalf("conn.Write(ClientHello): %v", err)
	}

	if got := ke.ProbeOverrideCount(); got != 1 || !ke.IsProbeActive() {
		_ = conn.Close()
		t.Fatalf("expected active per-socket passthrough override during open TLS proxy conn, count=%d active=%v", got, ke.IsProbeActive())
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("conn.Close: %v", err)
	}

	if got := ke.ProbeOverrideCount(); got != 0 || ke.IsProbeActive() {
		t.Fatalf("expected 0 probeOverrides and probeActive=false after tlsDesyncFirstWriteConn.Close(), count=%d active=%v", got, ke.IsProbeActive())
	}

	gotBytes := <-srvDone
	// SNI multi-record splitting (TLSRecPos=-201) wraps fragments in 5-byte TLS record headers (>= len(hello)).
	if gotBytes < len(hello) {
		t.Fatalf("expected >=%d fragmented TLS ClientHello bytes on server, got %d", len(hello), gotBytes)
	}
}

type spyWriteLenConn struct {
	net.Conn
	sawFirst  atomic.Bool
	onFirstWr func(n int)
}

func (s *spyWriteLenConn) Write(p []byte) (int, error) {
	if !s.sawFirst.Swap(true) && s.onFirstWr != nil {
		s.onFirstWr(len(p))
	}
	return s.Conn.Write(p)
}

func generateSelfSignedCertForManagerTest(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	tpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509 cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func startLoopbackHTTPSConnectProxy(t *testing.T) (host string, port int, closeFn func()) {
	t.Helper()
	cert := generateSelfSignedCertForManagerTest(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, rErr := http.ReadRequest(br)
				if rErr != nil {
					return
				}
				_ = req.Body.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = io.Copy(io.Discard, br)
			}(c)
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.IP.String(), tcpAddr.Port, func() { _ = ln.Close() }
}

func TestDialNode_PlainFirstAvoidsChoppedTLSAndFallsBackWithCache(t *testing.T) {
	// Test on external IP key by remapping 203.0.113.50:443 -> loopback HTTPS proxy via baseDial.
	_, realPort, stopProxy := startLoopbackHTTPSConnectProxy(t)
	defer stopProxy()

	proxyAddr := (&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: realPort}).String()

	// 1. Plain-First test: server succeeds cleanly on full ClientHello without desync chopping.
	var firstAttemptLen atomic.Int32
	var dialCount1 atomic.Int32
	mPlain := NewManager(func(ctx context.Context, network, _ string) (net.Conn, error) {
		n := dialCount1.Add(1)
		c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, proxyAddr)
		if err != nil {
			return nil, err
		}
		return &spyWriteLenConn{
			Conn: c,
			onFirstWr: func(sz int) {
				if n == 1 {
					firstAttemptLen.Store(int32(sz))
				}
			},
		}, nil
	})
	nodePlain := harvester.ProxyNode{
		ID: "https_plain_ok", Protocol: "https", Host: "203.0.113.50", Port: 443,
		CountryCode: "DE", Security: "tls",
	}
	rawInsecure := "https://203.0.113.50:443?allowInsecure=1#DE"
	nodePlain.RawURL = rawInsecure

	ctx1, cancel1 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel1()
	c1, err := mPlain.DialNode(ctx1, nodePlain, "www.google.com:443")
	if err != nil {
		t.Fatalf("DialNode plain-first failed: %v", err)
	}
	_ = c1.Close()
	if dialCount1.Load() != 1 || firstAttemptLen.Load() < 40 {
		t.Fatalf("expected 1 plain non-split DialNode attempt (>=40B first write), got count=%d firstWrite=%d",
			dialCount1.Load(), firstAttemptLen.Load())
	}

	// 2. Fallback + Cache test: simulate DPI dropping non-split plain attempt; desync fallback succeeds & caches preference.
	var dialCount2 atomic.Int32
	var splitSaw atomic.Int32
	var plainBlocked atomic.Int32
	mFallback := NewManager(func(ctx context.Context, network, _ string) (net.Conn, error) {
		dialCount2.Add(1)
		c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, proxyAddr)
		if err != nil {
			return nil, err
		}
		return &blockingPlainConn{
			Conn:         c,
			plainBlocked: &plainBlocked,
			splitSaw:     &splitSaw,
		}, nil
	})

	ctx2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel2()
	c2, err := mFallback.DialNode(ctx2, nodePlain, "www.google.com:443")
	if err != nil {
		t.Fatalf("DialNode fallback-to-desync failed: %v", err)
	}
	_ = c2.Close()
	if dialCount2.Load() != 2 || plainBlocked.Load() != 1 || splitSaw.Load() != 1 {
		t.Fatalf("expected 1 failed plain + 1 successful split desync fallback, got dials=%d blocked=%d split=%d",
			dialCount2.Load(), plainBlocked.Load(), splitSaw.Load())
	}

	// Subsequent call to cached desync-preferred host should hit split desync on the VERY FIRST attempt!
	ctx3, cancel3 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel3()
	c3, err := mFallback.DialNode(ctx3, nodePlain, "www.google.com:443")
	if err != nil {
		t.Fatalf("DialNode cached-desync dial failed: %v", err)
	}
	_ = c3.Close()
	if dialCount2.Load() != 3 || plainBlocked.Load() != 1 || splitSaw.Load() != 2 {
		t.Fatalf("expected 3rd dial to go straight to desync without plain failure, got dials=%d blocked=%d split=%d",
			dialCount2.Load(), plainBlocked.Load(), splitSaw.Load())
	}
}

type blockingPlainConn struct {
	net.Conn
	sawFirst     atomic.Bool
	plainBlocked *atomic.Int32
	splitSaw     *atomic.Int32
}

func (b *blockingPlainConn) Write(p []byte) (int, error) {
	if !b.sawFirst.Swap(true) {
		if len(p) >= 40 {
			b.plainBlocked.Add(1)
			_ = b.Conn.Close()
			return 0, io.ErrUnexpectedEOF
		}
		b.splitSaw.Add(1)
	}
	return b.Conn.Write(p)
}

func TestProbePoolSpeed_PreservesSlowMeasuredAndLastAIReadinessBackups(t *testing.T) {
	trueFlag := true
	mgr := NewManager(nil)
	candidates := []harvester.ProxyNode{
		{ID: "de_slow_06", Protocol: "vless", Host: "198.51.100.71", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, AIVerified: true, PingMs: 120},
		{ID: "nl_slow_08", Protocol: "vless", Host: "198.51.100.72", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, AIVerified: true, PingMs: 140},
	}
	mgr.SetNodes(candidates)

	fastCnt := mgr.ProbePoolSpeedWithFn(context.Background(), candidates, 2, 2, func(_ context.Context, n harvester.ProxyNode) float64 {
		if n.ID == "de_slow_06" {
			return 0.6
		}
		return 0.8
	})
	if fastCnt != 0 {
		t.Fatalf("expected 0 fast >=15 Mbps nodes, got %d", fastCnt)
	}
	if mgr.IsNodeSpeedFailed("de_slow_06") || mgr.IsNodeSpeedFailed("nl_slow_08") {
		t.Fatalf("expected slow-but-working <1 Mbps nodes NOT to trigger 10-minute speedFailCooldown")
	}
	br, ai := mgr.ReadinessCounts()
	if br != 2 || ai != 2 {
		t.Fatalf("expected slow measured AI nodes kept in ReadinessCounts()=(2,2), got (%d,%d)", br, ai)
	}
}

func TestAttemptTimeoutForVerifiedQUICNode(t *testing.T) {
	unverifiedHY2 := harvester.ProxyNode{Protocol: "hysteria2", E2EVerified: false, PingMs: 3654}
	if got := attemptTimeoutForNode(unverifiedHY2); got != defaultQUICDialAttemptTimeout {
		t.Fatalf("expected unverified hysteria2 timeout %v, got %v", defaultQUICDialAttemptTimeout, got)
	}

	fastVerifiedHY2 := harvester.ProxyNode{Protocol: "hysteria2", E2EVerified: true, PingMs: 800}
	if got := attemptTimeoutForNode(fastVerifiedHY2); got != defaultQUICDialAttemptTimeout {
		t.Fatalf("expected low-ping verified hysteria2 timeout %v, got %v", defaultQUICDialAttemptTimeout, got)
	}

	slowVerifiedHY2 := harvester.ProxyNode{Protocol: "hysteria2", E2EVerified: true, PingMs: 3654}
	wantSlow := 3654*time.Millisecond + 2500*time.Millisecond
	if got := attemptTimeoutForNode(slowVerifiedHY2); got != wantSlow {
		t.Fatalf("expected slow verified hysteria2 timeout %v, got %v", wantSlow, got)
	}

	cappedVerifiedTUIC := harvester.ProxyNode{Protocol: "tuic", E2EVerified: true, PingMs: 6000}
	if got := attemptTimeoutForNode(cappedVerifiedTUIC); got != 7*time.Second {
		t.Fatalf("expected capped verified tuic timeout 7s, got %v", got)
	}

	unverifiedSOCKS := harvester.ProxyNode{Protocol: "socks5", E2EVerified: false, PingMs: 1200}
	if got := attemptTimeoutForNode(unverifiedSOCKS); got != defaultDialAttemptTimeout {
		t.Fatalf("expected unverified socks5 timeout %v, got %v", defaultDialAttemptTimeout, got)
	}
	slowVerifiedSOCKS := harvester.ProxyNode{Protocol: "socks5", E2EVerified: true, PingMs: 1283}
	if got := attemptTimeoutForNode(slowVerifiedSOCKS); got != 4366*time.Millisecond {
		t.Fatalf("expected slow verified socks5 timeout 4366ms, got %v", got)
	}
}

func TestProtocolManager_HasEligibleOverseasUDP(t *testing.T) {
	var nilMgr *ProtocolManager
	if nilMgr.HasEligibleOverseasUDP() {
		t.Fatal("expected nil ProtocolManager.HasEligibleOverseasUDP() = false")
	}

	mgr := NewManager(nil)
	if mgr.HasEligibleOverseasUDP() {
		t.Fatal("expected empty ProtocolManager.HasEligibleOverseasUDP() = false")
	}

	trueFlag := true
	falseFlag := false

	// Unverified (nil), explicitly false, HTTP/HTTPS even with UDPSupported=true, dead, and blacklisted nodes must all be rejected.
	mgr.SetNodes([]harvester.ProxyNode{
		{ID: "vless_nil_de", Protocol: "vless", Host: "198.51.100.10", Port: 443, CountryCode: "DE", IsAlive: true, UDPSupported: nil},
		{ID: "vless_false_nl", Protocol: "vless", Host: "198.51.100.11", Port: 443, CountryCode: "NL", IsAlive: true, UDPSupported: &falseFlag},
		{ID: "http_true_de", Protocol: "http", Host: "198.51.100.12", Port: 8080, CountryCode: "DE", IsAlive: true, UDPSupported: &trueFlag},
		{ID: "https_true_us", Protocol: "https", Host: "198.51.100.13", Port: 443, CountryCode: "US", IsAlive: true, UDPSupported: &trueFlag},
		{ID: "dead_udp_fr", Protocol: "vless", Host: "198.51.100.14", Port: 443, CountryCode: "FR", IsAlive: false, UDPSupported: &trueFlag},
		{ID: "banned_ru_udp", Protocol: "vless", Host: "198.51.100.15", Port: 443, CountryCode: "RU", IsAlive: true, UDPSupported: &trueFlag},
		{ID: "banned_cn_udp", Protocol: "socks5", Host: "198.51.100.16", Port: 1080, CountryCode: "CN", IsAlive: true, UDPSupported: &trueFlag},
		{ID: "banned_by_udp", Protocol: "vless", Host: "198.51.100.17", Port: 443, CountryCode: "BY", IsAlive: true, UDPSupported: &trueFlag},
		{ID: "banned_ir_udp", Protocol: "vless", Host: "198.51.100.18", Port: 443, CountryCode: "IR", IsAlive: true, UDPSupported: &trueFlag},
		{ID: "banned_kp_udp", Protocol: "vless", Host: "198.51.100.19", Port: 443, CountryCode: "KP", IsAlive: true, UDPSupported: &trueFlag},
	})
	if mgr.HasEligibleOverseasUDP() {
		t.Fatal("expected HasEligibleOverseasUDP() = false when only nil/false/HTTP/HTTPS/dead/blacklisted nodes exist")
	}

	// Custom HTTPS proxy must still be rejected for UDP even if custom and UDPSupported=true.
	customHTTPS := harvester.ProxyNode{
		ID: "custom_https_de", Protocol: "https", Host: "198.51.100.20", Port: 443, CountryCode: "DE", IsAlive: true, UDPSupported: &trueFlag,
	}
	mgr.AddCustomNodes([]harvester.ProxyNode{customHTTPS})
	if mgr.HasEligibleOverseasUDP() {
		t.Fatal("expected HasEligibleOverseasUDP() = false for custom HTTPS node")
	}

	// Eligible overseas UDP node in m.nodes -> true; tombstoning or cooling it down -> false.
	goodNode := harvester.ProxyNode{
		ID: "vless_udp_ok_de", Protocol: "vless", Host: "198.51.100.21", Port: 443, CountryCode: "DE", IsAlive: true, UDPSupported: &trueFlag,
	}
	mgr.SetNodes([]harvester.ProxyNode{goodNode})
	if !mgr.HasEligibleOverseasUDP() {
		t.Fatal("expected HasEligibleOverseasUDP() = true for alive non-banned UDP-verified VLESS node")
	}

	checker.Tombstones.Add(goodNode.Host, "test tombstone", time.Minute)
	if mgr.HasEligibleOverseasUDP() {
		checker.Tombstones.Remove(goodNode.Host)
		t.Fatal("expected HasEligibleOverseasUDP() = false when node host is tombstoned")
	}
	checker.Tombstones.Remove(goodNode.Host)

	// Hard cooldown -> false; clearing hard cooldown -> true.
	mgr.mu.Lock()
	mgr.cooldowns[goodNode.ID] = time.Now().Add(time.Minute)
	mgr.mu.Unlock()
	if mgr.HasEligibleOverseasUDP() {
		t.Fatal("expected HasEligibleOverseasUDP() = false when node is in hard cooldown")
	}
	mgr.mu.Lock()
	delete(mgr.cooldowns, goodNode.ID)
	mgr.softCooldowns[goodNode.ID] = time.Now().Add(time.Minute)
	mgr.mu.Unlock()
	if mgr.HasEligibleOverseasUDP() {
		t.Fatal("expected HasEligibleOverseasUDP() = false when node is in soft cooldown")
	}
	mgr.mu.Lock()
	delete(mgr.softCooldowns, goodNode.ID)
	mgr.mu.Unlock()

	// Eligible activeNode when m.nodes has no eligible UDP nodes -> true; ineligible activeNode -> false.
	mgr.SetNodes(nil)
	activeUDP := harvester.ProxyNode{
		ID: "hy2_active_nl", Protocol: "hysteria2", Host: "198.51.100.22", Port: 443, CountryCode: "NL", IsAlive: true, UDPSupported: &trueFlag,
	}
	mgr.SetActiveNode(&activeUDP)
	if !mgr.HasEligibleOverseasUDP() {
		t.Fatal("expected HasEligibleOverseasUDP() = true when activeNode is eligible UDP-verified node")
	}

	mgr.mu.Lock()
	mgr.cooldowns[activeUDP.ID] = time.Now().Add(time.Minute)
	mgr.mu.Unlock()
	if mgr.HasEligibleOverseasUDP() {
		t.Fatal("expected HasEligibleOverseasUDP() = false when activeNode is in cooldown")
	}
	mgr.mu.Lock()
	delete(mgr.cooldowns, activeUDP.ID)
	mgr.mu.Unlock()

	activeHTTP := harvester.ProxyNode{
		ID: "https_active_nl", Protocol: "https", Host: "198.51.100.23", Port: 443, CountryCode: "NL", IsAlive: true, UDPSupported: &trueFlag,
	}
	mgr.SetActiveNode(&activeHTTP)
	if mgr.HasEligibleOverseasUDP() {
		t.Fatal("expected HasEligibleOverseasUDP() = false when activeNode is HTTPS")
	}
}
