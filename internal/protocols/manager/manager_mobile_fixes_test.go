package manager

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
)

func startMobileFixEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startMobileFixSOCKS5(t *testing.T) (host string, port int, hits *atomic.Int32, targets *[]string, mu *sync.Mutex, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	var hitCnt atomic.Int32
	var tMu sync.Mutex
	var recTargets []string

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hitCnt.Add(1)
				buf := make([]byte, 512)
				n, rErr := conn.Read(buf)
				if rErr != nil || n < 2 || buf[0] != 0x05 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				n, rErr = conn.Read(buf)
				if rErr != nil || n < 7 || buf[0] != 0x05 || buf[1] != 0x01 {
					return
				}
				var dstHost string
				var portOff int
				switch buf[3] {
				case 0x01:
					if n < 10 {
						return
					}
					dstHost = net.IP(buf[4:8]).String()
					portOff = 8
				case 0x03:
					dLen := int(buf[4])
					if n < 5+dLen+2 {
						return
					}
					dstHost = string(buf[5 : 5+dLen])
					portOff = 5 + dLen
				case 0x04:
					if n < 22 {
						return
					}
					dstHost = net.IP(buf[4:20]).String()
					portOff = 20
				default:
					return
				}
				dstPort := binary.BigEndian.Uint16(buf[portOff : portOff+2])
				target := net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort)))
				tMu.Lock()
				recTargets = append(recTargets, target)
				tMu.Unlock()

				remote, dErr := net.DialTimeout("tcp", target, 2*time.Second)
				if dErr != nil {
					_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer remote.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(remote, conn) }()
				_, _ = io.Copy(conn, remote)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, &hitCnt, &recTargets, &tMu, func() { _ = ln.Close() }
}

func setupMobileFixKB(t *testing.T) {
	t.Helper()
	setupV211TestEnv(t)
	kbPath := filepath.Join(t.TempDir(), "knowledge_base.json")
	if err := kb.Init(kbPath); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}
	t.Cleanup(func() { _ = kb.Init("") })
}

func assertSocketEcho(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write %q: %v", msg, err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read %q: %v", msg, err)
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", string(buf), msg)
	}
}

func TestIsCloudflareProxyNodeAndIsCloudflareHostedTarget(t *testing.T) {
	if !IsCloudflareProxyNode(harvester.ProxyNode{Host: "188.114.99.137", Port: 443}) {
		t.Fatal("expected 188.114.99.137 to match IsCloudflareProxyNode")
	}
	if !IsCloudflareProxyNode(harvester.ProxyNode{Host: "127.0.0.1", Port: 443, EgressASN: "AS13335 Cloudflare, Inc."}) {
		t.Fatal("expected AS13335 node to match IsCloudflareProxyNode")
	}
	if IsCloudflareProxyNode(harvester.ProxyNode{Host: "198.51.100.25", Port: 443, EgressASN: "AS24940 Hetzner"}) {
		t.Fatal("did not expect non-CF Hetzner node to match IsCloudflareProxyNode")
	}

	hostedCases := []struct {
		target string
		domain string
		want   bool
	}{
		{"104.21.1.2:443", "ewwonet.ewwo.workers.dev", true},
		{"ewwonet.ewwo.workers.dev:443", "", true},
		{"93.184.216.34:443", "preview.pages.dev", true},
		{"1.2.3.4:443", "cloudflare-ech.com", true},
		{"1.2.3.4:443", "challenges.cloudflare.com", true},
		{"1.2.3.4:443", "cloudflare.com", true},
		{"104.18.32.47:443", "", true},
		{"188.114.99.137:443", "", true},
		{"93.184.216.34:443", "example.com", false},
		{"1.1.1.1:443", "one.one.one.one", false},
	}
	for _, tc := range hostedCases {
		if got := IsCloudflareHostedTarget(tc.target, tc.domain); got != tc.want {
			t.Fatalf("IsCloudflareHostedTarget(%q, %q) = %v, want %v", tc.target, tc.domain, got, tc.want)
		}
	}
}

func TestDialOverseasForHost_CloudflareWorkersSkipsCDNStickyAndPrefersNonCDN(t *testing.T) {
	setupMobileFixKB(t)
	echoAddr, closeEcho := startMobileFixEchoServer(t)
	defer closeEcho()

	_, cfPort, cfHits, _, _, closeCF := startMobileFixSOCKS5(t)
	defer closeCF()
	deHost, dePort, deHits, _, _, closeDE := startMobileFixSOCKS5(t)
	defer closeDE()

	cfNode := harvester.ProxyNode{
		ID:          "cf_cidr_sticky",
		Protocol:    "socks5",
		Host:        "188.114.99.137",
		Port:        cfPort,
		CountryCode: "US",
		EgressASN:   "AS13335 Cloudflare, Inc.",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      10,
		SpeedMbps:   40.0,
	}
	directDE := harvester.ProxyNode{
		ID:          "direct_de_tunnel",
		Protocol:    "socks5",
		Host:        deHost,
		Port:        dePort,
		CountryCode: "DE",
		EgressASN:   "AS24940 Hetzner",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      45,
		SpeedMbps:   25.0,
	}

	// Route 188.114.99.137:cfPort to local loopback SOCKS5 listener so if it were dialed it would actually connect.
	var cfDialAttempts atomic.Int32
	pm := NewManager(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == net.JoinHostPort("188.114.99.137", strconv.Itoa(cfPort)) {
			cfDialAttempts.Add(1)
			addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(cfPort))
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	})
	pm.SetNodes([]harvester.ProxyNode{cfNode, directDE})
	pm.SetActiveNode(&cfNode)

	kb.SetDomainDecision("ewwonet.ewwo.workers.dev", "overseas", "socks5", "US", "stale_cdn_sticky", map[string]string{
		"sticky_node_id": cfNode.ID,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Both workers.dev and pages.dev MUST skip the Cloudflare-fronted sticky/active node and dial direct_de_tunnel.
	for _, host := range []string{"ewwonet.ewwo.workers.dev", "preview.pages.dev", "cloudflare-ech.com"} {
		conn, used, err := pm.DialOverseasForHost(ctx, echoAddr, host)
		if err != nil {
			t.Fatalf("DialOverseasForHost(%s) failed: %v", host, err)
		}
		assertSocketEcho(t, conn, "cf-"+host)
		_ = conn.Close()
		if used == nil || used.ID != directDE.ID {
			t.Fatalf("expected %s to use non-CDN node %s, got %+v", host, directDE.ID, used)
		}
	}
	if cfHits.Load() != 0 || cfDialAttempts.Load() != 0 || deHits.Load() != 3 {
		t.Fatalf("expected 0 CDN node hits and 3 direct DE hits; cfHits=%d cfDial=%d deHits=%d",
			cfHits.Load(), cfDialAttempts.Load(), deHits.Load())
	}

	// 2. When the non-CDN node goes down, DialOverseasExcluding fallback still recovers via remaining node cleanly.
	closeDE()
	connFB, usedFB, errFB := pm.DialOverseasForHost(ctx, echoAddr, "ewwonet.ewwo.workers.dev")
	if errFB != nil {
		t.Fatalf("expected graceful fallback when non-CDN node fails, got err=%v", errFB)
	}
	assertSocketEcho(t, connFB, "cf-fallback")
	_ = connFB.Close()
	if usedFB == nil || usedFB.ID != cfNode.ID {
		t.Fatalf("expected fallback to remaining node %s, got %+v", cfNode.ID, usedFB)
	}
}

func TestDialOverseasForHost_QwenAndTurnstilePreferNonCDNCleanWithoutWhitelistError(t *testing.T) {
	setupMobileFixKB(t)
	echoAddr, closeEcho := startMobileFixEchoServer(t)
	defer closeEcho()

	_, cfPort, cfHits, _, _, closeCF := startMobileFixSOCKS5(t)
	defer closeCF()
	hkHost, hkPort, hkHits, _, _, closeHK := startMobileFixSOCKS5(t)
	defer closeHK()

	trueFlag := true
	cfUS := harvester.ProxyNode{
		ID:          "cf_us_workers",
		Protocol:    "socks5",
		Host:        "188.114.99.137",
		Port:        cfPort,
		CountryCode: "US",
		EgressASN:   "AS13335 Cloudflare, Inc.",
		IsAlive:     true,
		E2EVerified: true,
		CFClean:     &trueFlag,
		PingMs:      15,
		SpeedMbps:   35.0,
		UploadMbps:  30.0,
	}
	hkDirectClean := harvester.ProxyNode{
		ID:          "hk_direct_cf_clean",
		Protocol:    "socks5",
		Host:        hkHost,
		Port:        hkPort,
		CountryCode: "HK",
		EgressASN:   "AS9269 HKBN",
		IsAlive:     true,
		E2EVerified: true,
		CFClean:     &trueFlag,
		PingMs:      60,
		SpeedMbps:   25.0,
		UploadMbps:  20.0,
	}

	pm := NewManager(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == net.JoinHostPort("188.114.99.137", strconv.Itoa(cfPort)) {
			addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(cfPort))
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	})
	pm.SetNodes([]harvester.ProxyNode{cfUS, hkDirectClean})
	pm.SetActiveNode(&cfUS)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Qwen, Alibaba CDN, and Cloudflare Turnstile MUST pick non-CDN Cloudflare-clean HK node
	// without failing with ErrServiceCountryRestricted (Zero-Whitelist preserved for non-Gemini/OpenAI/Claude).
	for _, host := range []string{
		"chat.qwen.ai",
		"passport.qwen.ai",
		"dashscope-intl.aliyuncs.com",
		"alicdn.com",
		"challenges.cloudflare.com",
	} {
		conn, used, err := pm.DialOverseasForHost(ctx, echoAddr, host)
		if err != nil {
			t.Fatalf("DialOverseasForHost(%s) failed unexpectedly: %v", host, err)
		}
		assertSocketEcho(t, conn, "qwen-"+host)
		_ = conn.Close()
		if used == nil || used.ID != hkDirectClean.ID {
			t.Fatalf("expected %s to use non-CDN clean node %s, got %+v", host, hkDirectClean.ID, used)
		}
	}
	if cfHits.Load() != 0 || hkHits.Load() != 5 {
		t.Fatalf("expected 0 CF CDN hits and 5 non-CDN HK hits; cfHits=%d hkHits=%d", cfHits.Load(), hkHits.Load())
	}
}

func TestAndroidOAuthPinAndDialPinnedOAuthNodeIfAvailable(t *testing.T) {
	setupMobileFixKB(t)
	echoAddr, closeEcho := startMobileFixEchoServer(t)
	defer closeEcho()

	hA, pA, hitsA, _, _, closeA := startMobileFixSOCKS5(t)
	defer closeA()
	hB, pB, hitsB, _, _, closeB := startMobileFixSOCKS5(t)
	defer closeB()

	nodeA := harvester.ProxyNode{
		ID: "de_pin_a", Protocol: "socks5", Host: hA, Port: pA, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25,
	}
	nodeB := harvester.ProxyNode{
		ID: "nl_pin_b", Protocol: "socks5", Host: hB, Port: pB, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 30,
	}
	bannedCN := harvester.ProxyNode{
		ID: "cn_banned", Protocol: "socks5", Host: hB, Port: pB, CountryCode: "CN", IsAlive: true, E2EVerified: true,
	}

	pm := NewManager(nil)
	pm.SetNodes([]harvester.ProxyNode{nodeA, nodeB})
	pm.SetActiveNode(&nodeB)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Unset pin returns error.
	if c, _, err := pm.DialPinnedOAuthNodeIfAvailable(ctx, echoAddr); err == nil {
		_ = c.Close()
		t.Fatal("expected error when OAuth pin is unset")
	}

	// 2. Banned country node is rejected by SetAndroidOAuthFallbackPin.
	pm.SetAndroidOAuthFallbackPin("android.clients.google.com", &bannedCN)
	if pm.PinnedAntigravityOAuthNodeKey() != "" {
		t.Fatalf("expected banned CN country not to be pinned, got %q", pm.PinnedAntigravityOAuthNodeKey())
	}

	// 3. Pin nodeA and verify DialPinnedOAuthNodeIfAvailable dials nodeA even when activeNode is nodeB.
	pm.SetAndroidOAuthFallbackPin("android.clients.google.com", &nodeA)
	if got := pm.PinnedAntigravityOAuthNodeKey(); got != nodeID(nodeA) {
		t.Fatalf("PinnedAntigravityOAuthNodeKey = %q, want %q", got, nodeID(nodeA))
	}
	conn, used, err := pm.DialPinnedOAuthNodeIfAvailable(ctx, echoAddr)
	if err != nil {
		t.Fatalf("DialPinnedOAuthNodeIfAvailable failed: %v", err)
	}
	assertSocketEcho(t, conn, "gms-pin")
	_ = conn.Close()
	if used == nil || used.ID != nodeA.ID {
		t.Fatalf("expected pinned node %s, got %+v", nodeA.ID, used)
	}
	if hitsA.Load() != 1 || hitsB.Load() != 0 {
		t.Fatalf("expected hitsA=1 hitsB=0, got hitsA=%d hitsB=%d", hitsA.Load(), hitsB.Load())
	}

	// 4. Stopping nodeA causes DialPinnedOAuthNodeIfAvailable to fail and clear stale pin cleanly.
	closeA()
	if c, _, err := pm.DialPinnedOAuthNodeIfAvailable(ctx, echoAddr); err == nil {
		_ = c.Close()
		t.Fatal("expected error after pinned node stopped")
	}
	if got := pm.PinnedAntigravityOAuthNodeKey(); got != "" {
		t.Fatalf("expected failed pinned dial to clear OAuth pin, got %q", got)
	}
	_ = config.Get()
}

func TestAttemptTimeoutForOverseasDialAndSoftTimeoutFallback(t *testing.T) {
	setupMobileFixKB(t)
	pm := NewManager(nil)

	n603 := harvester.ProxyNode{
		ID:          "de_603_vless",
		Protocol:    "vless",
		Host:        "198.51.100.41",
		Port:        443,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      603,
	}
	nFast := harvester.ProxyNode{
		ID:          "nl_180_trojan",
		Protocol:    "trojan",
		Host:        "198.51.100.42",
		Port:        443,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      180,
	}
	pm.SetNodes([]harvester.ProxyNode{n603, nFast})

	if got := attemptTimeoutForNode(n603); got != 3006*time.Millisecond {
		t.Fatalf("expected legacy attemptTimeoutForNode preserved at 3006ms, got %v", got)
	}
	if got := pm.attemptTimeoutForOverseasDial(n603); got < 4*time.Second {
		t.Fatalf("expected small verified pool dial timeout >= 4s for 603ms vless, got %v", got)
	}
	if got := pm.attemptTimeoutForOverseasDial(nFast); got < 4*time.Second {
		t.Fatalf("expected small verified pool dial timeout >= 4s for encrypted trojan, got %v", got)
	}

	// Simulate transient timeout on n603 then on nFast: MUST use softCooldowns (NOT hard cooldowns),
	// so SelectBestNode still falls back cleanly instead of returning nil ("no healthy overseas proxy nodes available").
	next1 := pm.recordOverseasDialFailure(n603, context.DeadlineExceeded, map[string]struct{}{nodeID(n603): {}})
	if next1 == nil || nodeID(*next1) != nodeID(nFast) {
		t.Fatalf("expected transient dial timeout on %s to rotate cleanly to %s, got %+v", n603.ID, nFast.ID, next1)
	}
	if pm.isNodeInHardCooldown(n603, time.Now()) {
		t.Fatalf("expected first transient dial timeout NOT to hard-cool %s", n603.ID)
	}

	_ = pm.recordOverseasDialFailure(nFast, context.DeadlineExceeded, map[string]struct{}{nodeID(n603): {}, nodeID(nFast): {}})
	if pm.isNodeInHardCooldown(nFast, time.Now()) {
		t.Fatalf("expected first transient dial timeout NOT to hard-cool %s", nFast.ID)
	}
	if fallback := pm.SelectBestNode("AUTO"); fallback == nil {
		t.Fatal("expected SelectBestNode NOT to return nil after single transient attempt timeout on both small-pool nodes")
	}
	if !IsTransientDialTimeoutError(context.DeadlineExceeded) || IsTransientDialTimeoutError(errors.New("connection refused")) {
		t.Fatal("unexpected IsTransientDialTimeoutError classification")
	}
}
