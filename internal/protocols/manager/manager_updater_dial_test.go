package manager

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/harvester"
)

func startLoopbackSocks5ProxyTestServer(t *testing.T, hits *atomic.Int32) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if hits != nil {
					hits.Add(1)
				}
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				var req [4]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				switch req[3] {
				case 0x01:
					var tail [6]byte
					_, _ = io.ReadFull(c, tail[:])
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					rest := make([]byte, int(l[0])+2)
					_, _ = io.ReadFull(c, rest)
				case 0x04:
					var tail [18]byte
					_, _ = io.ReadFull(c, tail[:])
				}
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
			}(conn)
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.IP.String(), tcpAddr.Port, func() { _ = ln.Close() }
}

func TestDialOverseasExcludingAndRotatingFallbackDialer(t *testing.T) {
	var cfHits, de1Hits, de2Hits atomic.Int32

	_, cfPort, closeCF := startLoopbackSocks5ProxyTestServer(t, &cfHits)
	defer closeCF()

	de1Host, de1Port, closeDE1 := startLoopbackSocks5ProxyTestServer(t, &de1Hits)
	defer closeDE1()

	de2Host, de2Port, closeDE2 := startLoopbackSocks5ProxyTestServer(t, &de2Hits)
	defer closeDE2()

	pm := NewManager(nil)
	cfNode := harvester.ProxyNode{
		ID:          "cdn_188_node",
		Protocol:    "socks5",
		Host:        "188.114.99.137",
		Port:        cfPort,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      20,
	}
	deNode1 := harvester.ProxyNode{
		ID:          "direct_de_1",
		Protocol:    "socks5",
		Host:        de1Host,
		Port:        de1Port,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      45,
		SpeedMbps:   12.0,
	}
	deNode2 := harvester.ProxyNode{
		ID:          "direct_de_2",
		Protocol:    "socks5",
		Host:        de2Host,
		Port:        de2Port,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      65,
		SpeedMbps:   8.0,
	}

	if !isCloudflareProxyNode(cfNode) {
		t.Fatalf("expected 188.114.99.137 node to be classified as Cloudflare proxy node")
	}
	if isCloudflareProxyNode(deNode1) {
		t.Fatalf("did not expect loopback test node %+v to be classified as CDN", deNode1)
	}

	pm.SwitchPool([]harvester.ProxyNode{cfNode, deNode1, deNode2})
	pm.SetActiveNode(&cfNode)

	conn1, used1, err := pm.DialOverseasExcluding(context.Background(), "example.com:80", nil, true)
	if err != nil {
		t.Fatalf("first DialOverseasExcluding failed: %v", err)
	}
	if conn1 != nil {
		_ = conn1.Close()
	}
	if used1 == nil || nodeID(*used1) == "cdn_188_node" {
		t.Fatalf("expected preferNonCDN=true to skip active Cloudflare IP node in favor of direct DE/NL node, got %+v", used1)
	}

	var hitH1, hitH2 atomic.Int32
	socks1, port1, closeS1 := startLoopbackSocks5ProxyTestServer(t, &hitH1)
	defer closeS1()
	socks2, port2, closeS2 := startLoopbackSocks5ProxyTestServer(t, &hitH2)
	defer closeS2()

	pm3 := NewManager(nil)
	hn1 := harvester.ProxyNode{
		ID:          "socks_rot_de",
		Protocol:    "socks5",
		Host:        socks1,
		Port:        port1,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      25,
	}
	hn2 := harvester.ProxyNode{
		ID:          "socks_rot_nl",
		Protocol:    "socks5",
		Host:        socks2,
		Port:        port2,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      40,
	}
	pm3.SwitchPool([]harvester.ProxyNode{hn1, hn2})
	pm3.SetActiveNode(&hn1)

	dialFn, onFail := pm3.NewRotatingFallbackDialer(true)
	connRot1, err := dialFn(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("rot dial 1 failed: %v", err)
	}
	_ = connRot1.Close()

	onFail(context.DeadlineExceeded)

	connRot2, err := dialFn(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("rot dial 2 failed: %v", err)
	}
	_ = connRot2.Close()

	if hitH1.Load() != 1 || hitH2.Load() != 1 {
		t.Fatalf("expected NewRotatingFallbackDialer to hit both nodes after OnFailure (h1=%d h2=%d)", hitH1.Load(), hitH2.Load())
	}

	cB, pickedB, err := pm3.DialOverseasExcluding(context.Background(), "example.com:443", map[string]bool{nodeID(hn1): true}, true)
	if err != nil {
		t.Fatalf("direct excluding dial B failed: %v", err)
	}
	_ = cB.Close()
	if nodeID(*pickedB) != nodeID(hn2) {
		t.Fatalf("expected excluded node %s to rotate to %s, got %s", nodeID(hn1), nodeID(hn2), nodeID(*pickedB))
	}
	_ = time.Millisecond
}
