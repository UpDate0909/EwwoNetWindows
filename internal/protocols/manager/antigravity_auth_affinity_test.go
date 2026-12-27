package manager

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
)

func startAffinityTestEcho(t *testing.T) (string, func()) {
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

func startAffinityTestSOCKS5(t *testing.T) (host string, port int, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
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
				remote, dErr := net.DialTimeout("tcp", net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort))), 2*time.Second)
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
	return "127.0.0.1", addr.Port, func() { _ = ln.Close() }
}

func setupAffinityKB(t *testing.T) {
	t.Helper()
	setupV211TestEnv(t)
	kbPath := filepath.Join(t.TempDir(), "knowledge_base.json")
	if err := kb.Init(kbPath); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}
	t.Cleanup(func() { _ = kb.Init("") })
}

func TestDialOverseasForAntigravity_UnifiesBrowserOAuthAndIDESingleIP(t *testing.T) {
	setupAffinityKB(t)
	echoAddr, closeEcho := startAffinityTestEcho(t)
	defer closeEcho()

	hAG, pAG, closeAG := startAffinityTestSOCKS5(t)
	defer closeAG()
	hBrowser, pBrowser, closeBrowser := startAffinityTestSOCKS5(t)
	defer closeBrowser()
	hSpare, pSpare, closeSpare := startAffinityTestSOCKS5(t)
	defer closeSpare()

	trueFlag := true
	agNode := harvester.ProxyNode{
		ID:          "vless_de_ag_primary",
		Protocol:    "socks5",
		SourceURL:   "custom",
		Host:        hAG,
		Port:        pAG,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		GeminiClean: &trueFlag,
		PingMs:      40,
		SpeedMbps:   30.0,
		UploadMbps:  20.0,
	}
	agSpare := harvester.ProxyNode{
		ID:          "vless_nl_ag_spare",
		Protocol:    "socks5",
		SourceURL:   "custom",
		Host:        hSpare,
		Port:        pSpare,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		GeminiClean: &trueFlag,
		PingMs:      55,
		SpeedMbps:   28.0,
		UploadMbps:  18.0,
	}
	browserActive := harvester.ProxyNode{
		ID:          "socks5_us_browser_general",
		Protocol:    "socks5",
		Host:        hBrowser,
		Port:        pBrowser,
		CountryCode: "US",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		GeminiClean: &trueFlag,
		PingMs:      20,
		SpeedMbps:   50.0,
		UploadMbps:  40.0,
	}

	// Conflicting per-domain KB sticky records across OAuth domains.
	kb.SetDomainDecision("accounts.google.com", "overseas", "vless", "DE", "test", map[string]string{
		"sticky_node_id": agNode.ID,
	})
	kb.SetDomainDecision("oauth2.googleapis.com", "overseas", "vless", "NL", "test", map[string]string{
		"sticky_node_id": agSpare.ID,
	})

	pm := NewManager(nil)
	pm.SetNodes([]harvester.ProxyNode{agNode, agSpare, browserActive})
	pm.SetActiveNode(&browserActive)
	pm.mu.Lock()
	pm.antigravityActive = cloneProxyNodePtr(&agNode)
	pm.antigravitySpares = []*harvester.ProxyNode{cloneProxyNodePtr(&agSpare)}
	pm.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Every host across the browser sign-in flow and IDE OAuth/API exchange MUST pick agNode (never browserActive US, never stale NL sticky).
	oauthAndIDEHosts := []string{
		"accounts.google.com",
		"consent.google.com",
		"consent.youtube.com",
		"myaccount.google.com",
		"clients6.google.com",
		"apis.google.com",
		"recaptcha.net",
		"www.gstatic.com",
		"oauth2.googleapis.com",
		"daily-cloudcode-pa.googleapis.com",
	}
	for _, host := range oauthAndIDEHosts {
		conn, used, err := pm.DialOverseasForHost(ctx, echoAddr, host)
		if err != nil {
			t.Fatalf("DialOverseasForHost(%s) failed: %v", host, err)
		}
		_ = conn.Close()
		if used == nil || used.ID != agNode.ID {
			t.Fatalf("expected %s to use unified Antigravity node %s (not browserActive/other), got %+v", host, agNode.ID, used)
		}
	}
	if gotPin := pm.PinnedAntigravityOAuthNodeKey(); gotPin != nodeID(agNode) {
		t.Fatalf("expected PinnedAntigravityOAuthNodeKey=%s, got %q", nodeID(agNode), gotPin)
	}

	pm.ClearAntigravityOAuthPinIfMatch(&agNode)
	if gotPin := pm.PinnedAntigravityOAuthNodeKey(); gotPin != "" {
		t.Fatalf("expected cleared OAuth pin, got %q", gotPin)
	}
}

func TestDialOverseasForAntigravity_OAuthPinBridgesColdStartWithoutPoolAndRotatesOnFailure(t *testing.T) {
	setupAffinityKB(t)
	echoAddr, closeEcho := startAffinityTestEcho(t)
	defer closeEcho()

	hFirst, pFirst, closeFirst := startAffinityTestSOCKS5(t)
	defer closeFirst()
	hSecond, pSecond, closeSecond := startAffinityTestSOCKS5(t)
	defer closeSecond()

	trueFlag := true
	firstNode := harvester.ProxyNode{
		ID:          "vless_fr_first",
		Protocol:    "socks5",
		Host:        hFirst,
		Port:        pFirst,
		CountryCode: "FR",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		GeminiClean: &trueFlag,
		PingMs:      30,
		SpeedMbps:   25.0,
		UploadMbps:  20.0,
	}
	secondNode := harvester.ProxyNode{
		ID:          "vless_nl_second",
		Protocol:    "socks5",
		Host:        hSecond,
		Port:        pSecond,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		GeminiClean: &trueFlag,
		PingMs:      45,
		SpeedMbps:   22.0,
		UploadMbps:  18.0,
	}

	kb.SetDomainDecision("accounts.google.com", "overseas", "socks5", "FR", "test", map[string]string{
		"sticky_node_id": firstNode.ID,
	})
	kb.SetDomainDecision("oauth2.googleapis.com", "overseas", "socks5", "NL", "test", map[string]string{
		"sticky_node_id": secondNode.ID,
	})

	pm := NewManager(nil)
	pm.SetNodes([]harvester.ProxyNode{firstNode, secondNode})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c1, u1, err1 := pm.DialOverseasForAntigravity(ctx, echoAddr, "accounts.google.com")
	if err1 != nil || u1 == nil || u1.ID != firstNode.ID {
		t.Fatalf("expected accounts.google.com -> %s, got u=%+v err=%v", firstNode.ID, u1, err1)
	}
	_ = c1.Close()

	// Even though KB has sticky_node_id=secondNode for oauth2.googleapis.com, OAuth session pin MUST hold firstNode!
	c2, u2, err2 := pm.DialOverseasForAntigravity(ctx, echoAddr, "oauth2.googleapis.com")
	if err2 != nil || u2 == nil || u2.ID != firstNode.ID {
		t.Fatalf("expected oauth2.googleapis.com to honor session OAuth pin %s instead of diverging to %s, got u=%+v err=%v", firstNode.ID, secondNode.ID, u2, err2)
	}
	_ = c2.Close()

	var deadDialed atomic.Int32
	pm.SetBaseDialer(func(dCtx context.Context, network, addr string) (net.Conn, error) {
		if addr == net.JoinHostPort(firstNode.Host, strconv.Itoa(firstNode.Port)) {
			deadDialed.Add(1)
			return nil, context.DeadlineExceeded
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dCtx, network, addr)
	})
	_ = config.Update(func(c *config.AppConfig) { c.MasterEnabled = true })

	c3, u3, err3 := pm.DialOverseasForAntigravity(ctx, echoAddr, "oauth2.googleapis.com")
	if err3 != nil || u3 == nil || u3.ID != secondNode.ID {
		t.Fatalf("expected clean failover to %s when pinned node dies, got u=%+v err=%v", secondNode.ID, u3, err3)
	}
	_ = c3.Close()
	if deadDialed.Load() == 0 {
		t.Fatal("expected dead pinned node to be dialed once before rotating")
	}
	if gotPin := pm.PinnedAntigravityOAuthNodeKey(); gotPin != nodeID(secondNode) {
		t.Fatalf("expected OAuth pin rotated to surviving %s, got %q", nodeID(secondNode), gotPin)
	}
}
