package manager_test

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
)

func TestSelectBestNode_MeasuredPriorityBeatsZeroMbpsHighPingHKAndMY(t *testing.T) {
	trueFlag := true
	falseFlag := false

	origCfg := config.Get()
	t.Cleanup(func() {
		_ = config.Update(func(c *config.AppConfig) { *c = origCfg })
	})
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "AUTO"
		c.PriorityCountries = []string{"DE", "NL", "FR", "SE", "US", "GB", "AT", "PL", "JP", "FI"}
	})

	mgr := manager.NewManager(nil)
	hkZeroTrojan := harvester.ProxyNode{
		ID: "trojan_206.189.151.133_443", Protocol: "trojan", Host: "206.189.151.133", Port: 443,
		CountryCode: "HK", AIGeoBlocked: &trueFlag,
		IsAlive: true, E2EVerified: true, BrowserVerified: true,
		PingMs: 1448, SpeedMbps: 0,
	}
	myZeroTrojan := harvester.ProxyNode{
		ID: "trojan_64.226.100.119_443", Protocol: "trojan", Host: "64.226.100.119", Port: 443,
		CountryCode: "MY", AIGeoBlocked: &falseFlag,
		IsAlive: true, E2EVerified: true, BrowserVerified: true,
		PingMs: 1503, SpeedMbps: 0,
	}
	frMeasuredSocks := harvester.ProxyNode{
		ID: "socks5_144.56.22.78_42000", Protocol: "socks5", Host: "144.56.22.78", Port: 42000,
		CountryCode: "FR",
		CFClean: &trueFlag, GoogleClean: &trueFlag, AIVerified: true,
		IsAlive: true, E2EVerified: true, BrowserVerified: true,
		PingMs: 497, SpeedMbps: 4.70, UploadMbps: 3.10,
	}

	mgr.SetNodes([]harvester.ProxyNode{hkZeroTrojan, myZeroTrojan, frMeasuredSocks})
	best := mgr.SelectBestNode("AUTO")
	if best == nil || best.ID != frMeasuredSocks.ID {
		t.Fatalf("expected measured 4.70 Mbps FR node ahead of 0 Mbps 1448ms HK/MY trojans, got %+v", best)
	}
}

func TestAntigravityRejectsPlaintextPort80CDNWhenTLSExists(t *testing.T) {
	origCfg := config.Get()
	t.Cleanup(func() {
		_ = config.Update(func(c *config.AppConfig) { *c = origCfg })
	})
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "AUTO"
	})

	deTLS := harvester.ProxyNode{
		ID: "vless_xray_de_443", Protocol: "vless", Host: "xray-bzvhnc.cranl.net", Port: 443,
		Security: "tls", CountryCode: "DE",
		IsAlive: true, E2EVerified: true, AIVerified: true,
		PingMs: 220, SpeedMbps: 16.84, UploadMbps: 8.5,
	}
	zoomPort80None := harvester.ProxyNode{
		ID: "vless_support.zoom.us_80", Protocol: "vless", Host: "support.zoom.us", Port: 80,
		Security: "none", CountryCode: "SG",
		IsAlive: true, E2EVerified: true, AIVerified: true,
		PingMs: 180, SpeedMbps: 9.0,
	}
	cfPort80 := harvester.ProxyNode{
		ID: "vless_188.114.99.137_80", Protocol: "vless", Host: "188.114.99.137", Port: 80,
		Security: "none", CountryCode: "SG",
		IsAlive: true, E2EVerified: true, AIVerified: true,
		PingMs: 150, SpeedMbps: 10.0,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{zoomPort80None, cfPort80, deTLS})
	best := mgr.SelectBestNode("AUTO")
	if best == nil || best.ID != deTLS.ID {
		t.Fatalf("expected TLS 443 DE node to outrank port-80 security=none zoom/Cloudflare CDN nodes, got %+v", best)
	}
}

func TestDialOverseas_CallerCancelAndTargetNXDOMAINDoNotRotateOrPenalizeHealthyNode(t *testing.T) {
	// 1. Test target-side SOCKS5 host unreachable (code 0x04) keeps healthy activeNode unrotated.
	socksHost, socksPort := startRejectingSOCKS5HostUnreachable(t)
	mgr := manager.NewManager(nil)
	node1 := harvester.ProxyNode{
		ID: "de_primary", Protocol: "socks5", Host: socksHost, Port: socksPort,
		CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 40, SpeedMbps: 16.84, UploadMbps: 8.0,
	}
	node2 := harvester.ProxyNode{
		ID: "hk_backup", Protocol: "trojan", Host: "203.0.113.55", Port: 443,
		CountryCode: "HK", IsAlive: true, E2EVerified: true, PingMs: 1400, SpeedMbps: 0,
	}
	mgr.SetNodes([]harvester.ProxyNode{node1, node2})
	if act := mgr.SelectBestNode("AUTO"); act == nil || act.ID != node1.ID {
		t.Fatalf("expected de_primary active, got %+v", act)
	}

	_, _, err := mgr.DialOverseas(context.Background(), "f.tmesubgift.cyou:443")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "host unreachable") {
		t.Fatalf("expected host unreachable error, got %v", err)
	}
	if act := mgr.GetActiveNode(); act == nil || act.ID != node1.ID {
		t.Fatalf("expected active node to stay %s after target host unreachable, got %+v", node1.ID, act)
	}

	// 2. Test caller cancellation does NOT rotate activeNode away from de_primary.
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer stallLn.Close()
	go func() {
		for {
			c, aErr := stallLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				<-time.After(2 * time.Second)
				_ = conn.Close()
			}(c)
		}
	}()
	stallAddr := stallLn.Addr().(*net.TCPAddr)
	mgr2 := manager.NewManager(nil)
	slowHandshakeDE := harvester.ProxyNode{
		ID: "de_stall_cancel", Protocol: "socks5", Host: "127.0.0.1", Port: stallAddr.Port,
		CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 50, SpeedMbps: 16.84, UploadMbps: 8.0,
	}
	mgr2.SetNodes([]harvester.ProxyNode{slowHandshakeDE, node2})
	if act := mgr2.SelectBestNode("AUTO"); act == nil || act.ID != slowHandshakeDE.ID {
		t.Fatalf("expected de_stall_cancel active, got %+v", act)
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	_, _, err = mgr2.DialOverseas(cancelCtx, "example.com:443")
	if err == nil {
		t.Fatal("expected canceled dial error")
	}
	if act := mgr2.GetActiveNode(); act == nil || act.ID != slowHandshakeDE.ID {
		t.Fatalf("expected active node to remain %s after caller cancel, got %+v", slowHandshakeDE.ID, act)
	}

	// 3. Direct unit check of Hysteria2/resolve no-such-host error classification.
	hyNX := context.DeadlineExceeded
	_ = hyNX
	if !manager.IsTargetUnreachableViaProxyError(errMsg("hysteria2: remote dial error: resolve error: lookup f.tmesubgift.cyou on 8.8.8.8:53: no such host")) {
		t.Fatal("expected hysteria2 remote resolve no such host to classify as target unreachable")
	}
	if manager.IsTargetUnreachableViaProxyError(errMsg("dial tcp: lookup deadproxy.example.com: no such host")) {
		t.Fatal("expected direct proxy-host DNS lookup failure NOT to be ignored as target error")
	}
}

type errMsg string

func (e errMsg) Error() string { return string(e) }

func startRejectingSOCKS5HostUnreachable(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00})
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				switch req[3] {
				case 0x01:
					_, _ = io.ReadFull(c, make([]byte, 6))
				case 0x03:
					l := make([]byte, 1)
					if _, err := io.ReadFull(c, l); err != nil {
						return
					}
					_, _ = io.ReadFull(c, make([]byte, int(l[0])+2))
				case 0x04:
					_, _ = io.ReadFull(c, make([]byte, 18))
				}
				_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}
