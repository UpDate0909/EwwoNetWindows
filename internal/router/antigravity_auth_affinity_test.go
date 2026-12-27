package router

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
)

func startSlowHealthySOCKS5Echo(t *testing.T, echoAddr string, replyDelay time.Duration) (int, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen slow healthy socks5: %v", err)
	}
	var hits atomic.Int32
	var wg sync.WaitGroup
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				buf := make([]byte, 512)
				n, rErr := conn.Read(buf)
				if rErr != nil || n < 2 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				n, rErr = conn.Read(buf)
				if rErr != nil || n < 7 {
					return
				}
				var portOffset int
				switch buf[3] {
				case 0x01:
					portOffset = 8
				case 0x03:
					portOffset = 5 + int(buf[4])
				case 0x04:
					portOffset = 20
				default:
					return
				}
				if n < portOffset+2 {
					return
				}
				_ = binary.BigEndian.Uint16(buf[portOffset : portOffset+2])
				hits.Add(1)
				targetConn, dErr := net.DialTimeout("tcp", echoAddr, 2*time.Second)
				if dErr != nil {
					_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer targetConn.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})

				if replyDelay > 0 {
					time.Sleep(replyDelay)
				}
				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(targetConn, conn)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(conn, targetConn)
					done <- struct{}{}
				}()
				<-done
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &hits, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestRouterAntigravityOAuth_NoCrossNodeHedgeAndUnifiedSingleIP(t *testing.T) {
	trueFlag := true
	dir := setupIsolatedRouterConfig(t)
	_ = config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.AIRouting = true
	})

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	// Primary Antigravity node responds cleanly in 650ms (> 450ms overseasHedgeDelay);
	// Backup node responds in 1ms. OAuth/pinned Antigravity flow MUST stay 100% on primary (zero backup hits).
	slowPrimaryPort, primaryHits, stopSlow := startSlowHealthySOCKS5Echo(t, echoAddr, 650*time.Millisecond)
	defer stopSlow()
	fastBackupPort, backupHits, stopFast := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopFast()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID: "vless_de_oauth_primary", Protocol: "socks5", Host: "127.0.0.1", Port: slowPrimaryPort,
			CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true,
			CFClean: &trueFlag, GoogleClean: &trueFlag, GeminiClean: &trueFlag, PingMs: 35, SpeedMbps: 30.0, UploadMbps: 25.0,
		},
		{
			ID: "vless_nl_oauth_backup", Protocol: "socks5", Host: "127.0.0.1", Port: fastBackupPort,
			CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true,
			CFClean: &trueFlag, GoogleClean: &trueFlag, GeminiClean: &trueFlag, PingMs: 120, SpeedMbps: 20.0, UploadMbps: 15.0,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Simulate full OAuth sequence across browser + IDE:
	// accounts.google.com -> consent.google.com -> myaccount.google.com -> oauth2.googleapis.com -> daily-cloudcode-pa
	steps := []struct {
		host string
		app  string
	}{
		{"accounts.google.com", "chrome.exe"},
		{"consent.google.com", "chrome.exe"},
		{"myaccount.google.com", "chrome.exe"},
		{"oauth2.googleapis.com", "language_server.exe"},
		{"daily-cloudcode-pa.googleapis.com", "language_server.exe"},
	}
	for _, st := range steps {
		conn, usedNode, respBuf, err := dialOverseasAndReplayForApp(
			ctx, rtr, echoAddr, st.host, st.app,
			[]byte("GET / HTTP/1.1\r\nHost: "+st.host+"\r\n\r\n"), nil,
		)
		if err != nil || conn == nil || usedNode == nil || len(respBuf) == 0 {
			t.Fatalf("dial %s (%s) failed: used=%+v err=%v", st.host, st.app, usedNode, err)
		}
		_ = conn.Close()
		if usedNode.ID != "vless_de_oauth_primary" {
			t.Fatalf("OAuth IP split on %s (%s): expected vless_de_oauth_primary, got %s", st.host, st.app, usedNode.ID)
		}
	}

	if backupHits.Load() != 0 {
		t.Fatalf("cross-node hedge raced backup node (%d hits) during 650ms OAuth handshake — would diverge browser/IDE IP!", backupHits.Load())
	}
	if primaryHits.Load() != int32(len(steps)) {
		t.Fatalf("expected %d hits on primary OAuth node, got %d", len(steps), primaryHits.Load())
	}
}

func TestRouterAntigravityOAuth_RotatesDeadPinnedNodeOnDialFailure(t *testing.T) {
	trueFlag := true
	dir := setupIsolatedRouterConfig(t)
	_ = config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.AIRouting = true
	})

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen deadLn: %v", err)
	}
	deadPort := deadLn.Addr().(*net.TCPAddr).Port
	_ = deadLn.Close()

	backupPort, backupHits, stopBackup := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopBackup()

	deadNode := harvester.ProxyNode{
		ID: "vless_de_oauth_dead", Protocol: "socks5", Host: "127.0.0.1", Port: deadPort,
		CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true,
		CFClean: &trueFlag, GoogleClean: &trueFlag, GeminiClean: &trueFlag, PingMs: 15, SpeedMbps: 30.0, UploadMbps: 25.0,
	}
	backupNode := harvester.ProxyNode{
		ID: "vless_nl_oauth_alive", Protocol: "socks5", Host: "127.0.0.1", Port: backupPort,
		CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true,
		CFClean: &trueFlag, GoogleClean: &trueFlag, GeminiClean: &trueFlag, PingMs: 40, SpeedMbps: 25.0, UploadMbps: 20.0,
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{deadNode, backupNode})
	pm.SelectBestNode("AUTO")
	pm.RecordAntigravityOAuthSuccess("accounts.google.com", &deadNode)

	rtr := NewRouter(pm, nil, nil, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	conn, usedNode, respBuf, dialErr := dialOverseasAndReplayForApp(
		ctx, rtr, echoAddr, "oauth2.googleapis.com", "language_server.exe",
		[]byte("POST /token HTTP/1.1\r\nHost: oauth2.googleapis.com\r\n\r\n"), nil,
	)
	if dialErr != nil || conn == nil || usedNode == nil || len(respBuf) == 0 {
		t.Fatalf("expected clean OAuth failover when pinned node dies, got used=%+v err=%v", usedNode, dialErr)
	}
	_ = conn.Close()
	if usedNode.ID != backupNode.ID || backupHits.Load() == 0 {
		t.Fatalf("expected failover onto %s with hits>0, got used=%s hits=%d", backupNode.ID, usedNode.ID, backupHits.Load())
	}
	if gotPin := pm.PinnedAntigravityOAuthNodeKey(); gotPin != manager.NodeKey(backupNode) {
		t.Fatalf("expected OAuth pin updated to surviving %s, got %q", manager.NodeKey(backupNode), gotPin)
	}
}
