package manager_test

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/manager"
)

func startLocalTCPEchoForStrictAG(t *testing.T) (host, port string, stop func()) {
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
				buf := make([]byte, 1024)
				for {
					n, rErr := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write(buf[:n])
					}
					if rErr != nil {
						return
					}
				}
			}(c)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p, func() { _ = ln.Close() }
}

func TestStrictAntigravityFailClosedAndBlocksPublicSOCKS(t *testing.T) {
	kbDir := t.TempDir()
	if err := kb.Init(kbDir + "/knowledge_base.json"); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() { _ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel }) }()

	trueFlag := true
	falseFlag := false

	var unverifiedDialed atomic.Int32
	var publicSOCKSDialed atomic.Int32

	dialer := func(_ context.Context, _ string, addr string) (net.Conn, error) {
		switch addr {
		case "198.51.100.10:443":
			unverifiedDialed.Add(1)
		case "203.0.113.55:1080":
			publicSOCKSDialed.Add(1)
		}
		return nil, context.DeadlineExceeded
	}

	mgr := manager.NewManager(dialer)

	// 1. Even with fast E2EVerified unverified node and AIVerified public non-custom SOCKS5,
	// strict Antigravity hosts MUST fail closed when 0 verified encrypted/custom nodes exist.
	unverifiedUS := harvester.ProxyNode{
		ID: "vmess_us_unverified", Protocol: "vmess", Host: "198.51.100.10", Port: 443,
		UUID: "11111111-1111-1111-1111-111111111111",
		CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: false,
		CFClean: &trueFlag, PingMs: 25, SpeedMbps: 40,
	}
	publicSOCKS := harvester.ProxyNode{
		ID: "socks5_public_de", Protocol: "socks5", Host: "203.0.113.55", Port: 1080,
		CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true,
		GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 12, SpeedMbps: 30,
	}
	mgr.SetNodes([]harvester.ProxyNode{unverifiedUS, publicSOCKS})
	mgr.SetActiveNode(&unverifiedUS)
	kb.SetDomainDecision("daily-cloudcode-pa.googleapis.com", "overseas_tunnel", "Overseas-Tunnel", "DE", "test", map[string]string{
		"sticky_node_id": unverifiedUS.ID,
	})

	if mgr.HasReadyAntigravityNodes() {
		t.Fatal("expected HasReadyAntigravityNodes() == false when only unverified/public-socks5 exist")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	for _, host := range []string{"daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com", "aicode.googleapis.com"} {
		c, used, err := mgr.DialOverseasForAntigravity(ctx, "142.250.0.1:443", host)
		if err == nil || c != nil {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("expected strict fail-closed error for %s, got node=%+v", host, used)
		}
		if !strings.Contains(err.Error(), "no Antigravity-allowed overseas proxy nodes available") {
			t.Fatalf("unexpected fail-closed error for %s: %v", host, err)
		}
	}

	if unverifiedDialed.Load() != 0 || publicSOCKSDialed.Load() != 0 {
		t.Fatalf("strict Antigravity leaked dial attempts! unverified=%d publicSOCKS=%d",
			unverifiedDialed.Load(), publicSOCKSDialed.Load())
	}

	// 2. Verify explicit custom AIVerified SOCKS5 on loopback IS permitted as user-configured exit.
	echoHost, echoPort, stopEcho := startLocalTCPEchoForStrictAG(t)
	defer stopEcho()
	sHost, sPort, stopSocks := startLoopbackSOCKS5(t)
	defer stopSocks()

	customVerified := harvester.ProxyNode{
		ID: "custom_de_socks", Protocol: "socks5", SourceURL: "custom",
		Host: sHost, Port: sPort, CountryCode: "DE",
		IsAlive: true, E2EVerified: true, AIVerified: true,
		GoogleClean: &trueFlag, GeminiClean: &falseFlag, CFClean: &trueFlag, PingMs: 10, SpeedMbps: 25,
	}
	mgr2 := manager.NewManager(nil)
	mgr2.SetNodes([]harvester.ProxyNode{unverifiedUS, publicSOCKS, customVerified})
	conn, used, err := mgr2.DialOverseasForAntigravity(ctx, net.JoinHostPort(echoHost, echoPort), "daily-cloudcode-pa.googleapis.com")
	if err != nil || used == nil || used.ID != customVerified.ID {
		t.Fatalf("expected custom verified node %s, got %+v err=%v", customVerified.ID, used, err)
	}
	_ = conn.Close()
}
