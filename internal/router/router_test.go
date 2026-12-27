package router

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/tun"
)

func setupIsolatedRouterConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ewwonet_config.json")
	if _, err := config.Load(cfgPath); err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := kb.Init(filepath.Join(dir, "knowledge_base.json")); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}
	return dir
}

func startLoopbackEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

// startLoopbackSOCKS5Backend runs a real SOCKS5 server on 127.0.0.1:0 that forwards
// all CONNECT requests to fixedEchoAddr so overseas domain tests never hit the public internet.
func startLoopbackSOCKS5Backend(t *testing.T, fixedEchoAddr string) (int, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5 backend: %v", err)
	}
	var hits atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}

				reqHdr := make([]byte, 4)
				if _, err := io.ReadFull(conn, reqHdr); err != nil || reqHdr[1] != 0x01 {
					return
				}
				switch reqHdr[3] {
				case 0x01:
					if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
						return
					}
				case 0x03:
					lb := make([]byte, 1)
					if _, err := io.ReadFull(conn, lb); err != nil {
						return
					}
					if _, err := io.ReadFull(conn, make([]byte, int(lb[0]))); err != nil {
						return
					}
				case 0x04:
					if _, err := io.ReadFull(conn, make([]byte, 16)); err != nil {
						return
					}
				default:
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
					return
				}

				up, err := net.DialTimeout("tcp", fixedEchoAddr, 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				hits.Add(1)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

				errc := make(chan error, 2)
				go func() {
					_, e := io.Copy(up, conn)
					errc <- e
				}()
				go func() {
					_, e := io.Copy(conn, up)
					errc <- e
				}()
				<-errc
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, &hits, func() {
		_ = ln.Close()
		<-done
	}
}

func dialViaHTTPConnect(t *testing.T, proxyAddr, targetAddr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", proxyAddr, err)
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		t.Fatalf("expected 200 Connection Established, got %d", resp.StatusCode)
	}
	return &bufferedConn{Conn: conn, r: br}
}

func dialViaSOCKS5(t *testing.T, proxyAddr, host string, port int) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 proxy %s: %v", proxyAddr, err)
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		t.Fatalf("write socks5 greeting: %v", err)
	}
	greetResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, greetResp); err != nil || greetResp[0] != 0x05 || greetResp[1] != 0x00 {
		_ = conn.Close()
		t.Fatalf("socks5 greeting failed: %v %x", err, greetResp)
	}

	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, []byte(host)...)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(port))
	req = append(req, portBuf...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		t.Fatalf("write socks5 connect: %v", err)
	}

	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil || rep[1] != 0x00 {
		_ = conn.Close()
		t.Fatalf("socks5 connect reply failed: err=%v rep=%x", err, rep)
	}
	return conn
}

func assertEchoRoundtrip(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write echo payload: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo payload: %v", err)
	}
	if string(buf) != payload {
		t.Fatalf("echo mismatch: got %q, want %q", string(buf), payload)
	}
}

func TestRouterDirectLAN_HTTPConnectAndSOCKS5(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	proxyAddr := rtr.Addr()
	host, portStr, _ := net.SplitHostPort(echoAddr)
	port, _ := strconv.Atoi(portStr)

	c1 := dialViaHTTPConnect(t, proxyAddr, echoAddr)
	assertEchoRoundtrip(t, c1, "ewwonet-direct-http-connect")
	_ = c1.Close()

	c2 := dialViaSOCKS5(t, proxyAddr, host, port)
	assertEchoRoundtrip(t, c2, "ewwonet-direct-socks5")
	_ = c2.Close()
}

func TestRouterPlainHTTPProxy(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-http-proxy")
	}))
	defer ts.Close()

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	conn, err := net.DialTimeout("tcp", rtr.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	rawReq := fmt.Sprintf("GET %s/hello HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", ts.URL, strings.TrimPrefix(ts.URL, "http://"))
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write HTTP proxy req: %v", err)
	}
	respBytes, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read HTTP proxy resp: %v", err)
	}
	if !strings.Contains(string(respBytes), "ok-http-proxy") {
		t.Fatalf("unexpected plain HTTP proxy response: %s", string(respBytes))
	}
}

func TestRouterOverseasFailover_SOCKS5Backend(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	socksPort, hits, stopBackend := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopBackend()

	// Find an unused dead port so primary node fails and forces rotation to live SOCKS5 backend.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead port: %v", err)
	}
	deadPort := deadLn.Addr().(*net.TCPAddr).Port
	_ = deadLn.Close()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "dead_de",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        deadPort,
			CountryCode: "DE",
			CountryName: "Германия",
			Flag:        "🇩🇪",
			PingMs:      5,
			IsAlive:     true,
		},
		{
			ID:          "live_nl",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "NL",
			CountryName: "Нидерланды",
			Flag:        "🇳🇱",
			PingMs:      20,
			IsAlive:     true,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	// Overseas AI domain via HTTP CONNECT -> must failover from dead_de to live_nl SOCKS5 backend.
	c1 := dialViaHTTPConnect(t, rtr.Addr(), "chatgpt.com:443")
	assertEchoRoundtrip(t, c1, "overseas-failover-http-connect")
	_ = c1.Close()

	// Overseas IP-checker domain via SOCKS5 -> must route via live_nl SOCKS5 backend.
	c2 := dialViaSOCKS5(t, rtr.Addr(), "api.ipify.org", 443)
	assertEchoRoundtrip(t, c2, "overseas-failover-socks5")
	_ = c2.Close()

	// Also verify HandleTunTarget shares the exact same overseas lane!
	tunConn, err := rtr.HandleTunTarget(ctx, "1.1.1.1:443", "gemini.google.com")
	if err != nil {
		t.Fatalf("HandleTunTarget overseas: %v", err)
	}
	assertEchoRoundtrip(t, tunConn, "overseas-tun-target")
	_ = tunConn.Close()

	if hits.Load() < 3 {
		t.Fatalf("expected >= 3 overseas backend connections, got %d", hits.Load())
	}
	active := pm.GetActiveNode()
	if active == nil || active.Port != socksPort {
		t.Fatalf("expected active node to rotate to port %d, got %+v", socksPort, active)
	}
}

func startLoopbackUDPEchoServer(t *testing.T) (string, *atomic.Int32, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	var hits atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			hits.Add(1)
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), &hits, func() {
		_ = pc.Close()
		<-done
	}
}

func startLoopbackSOCKS5UDPBackend(t *testing.T, fixedUDPEchoAddr string) (int, *atomic.Int32, func()) {
	t.Helper()
	udpRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen socks5 udp relay: %v", err)
	}
	relayPort := udpRelay.LocalAddr().(*net.UDPAddr).Port

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = udpRelay.Close()
		t.Fatalf("listen socks5 tcp: %v", err)
	}

	var hits atomic.Int32
	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		buf := make([]byte, 4096)
		for {
			n, clientAddr, rErr := udpRelay.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
				continue
			}
			targetAddr, consumed, dErr := protocols.DecodeSOCKS5Addr(buf[3:n])
			if dErr != nil {
				continue
			}
			payload := buf[3+consumed : n]

			// Forward to the loopback UDP echo server and relay response back.
			upConn, dErr := net.DialTimeout("udp4", fixedUDPEchoAddr, 2*time.Second)
			if dErr != nil {
				continue
			}
			_ = upConn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, wErr := upConn.Write(payload); wErr != nil {
				_ = upConn.Close()
				continue
			}
			respBuf := make([]byte, 4096)
			rn, rErr := upConn.Read(respBuf)
			_ = upConn.Close()
			if rErr != nil {
				continue
			}

			hits.Add(1)
			srcBytes, eErr := protocols.EncodeSOCKS5Addr(targetAddr)
			if eErr != nil {
				continue
			}
			pkt := make([]byte, 0, 3+len(srcBytes)+rn)
			pkt = append(pkt, 0x00, 0x00, 0x00)
			pkt = append(pkt, srcBytes...)
			pkt = append(pkt, respBuf[:rn]...)
			_, _ = udpRelay.WriteToUDP(pkt, clientAddr)
		}
	}()

	tcpDone := make(chan struct{})
	go func() {
		defer close(tcpDone)
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 {
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, greet[1])); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[1] != 0x03 {
					return
				}
				switch reqHdr[3] {
				case 0x01:
					if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
						return
					}
				case 0x03:
					var lb [1]byte
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					if _, err := io.ReadFull(conn, make([]byte, lb[0])); err != nil {
						return
					}
				case 0x04:
					if _, err := io.ReadFull(conn, make([]byte, 16)); err != nil {
						return
					}
				default:
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
					return
				}

				var pbuf [2]byte
				binary.BigEndian.PutUint16(pbuf[:], uint16(relayPort))
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, pbuf[0], pbuf[1]})

				var sink [32]byte
				for {
					if _, err := conn.Read(sink[:]); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	port := tcpLn.Addr().(*net.TCPAddr).Port
	return port, &hits, func() {
		_ = tcpLn.Close()
		_ = udpRelay.Close()
		<-tcpDone
		<-relayDone
	}
}

func TestTunShouldBypassUDP(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)

	// Populate DoH reverse IP cache with YouTube (142.250.74.14) and Discord (162.159.135.42).
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q, err := dns.ParseDNSQuestion(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var ip net.IP
		switch strings.ToLower(q.Name) {
		case "rr1---sn-test.googlevideo.com":
			ip = net.IPv4(142, 250, 74, 14)
		case "voice.discord.com":
			ip = net.IPv4(162, 159, 135, 42)
		default:
			ip = net.IPv4(93, 184, 216, 34)
		}
		resp, _ := dns.BuildDNSResponseA(body, ip, 120)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	dohClient := dns.NewDoHClient(nil)
	dohClient.SetEndpoints([]string{dohSrv.URL})
	if _, err := dohClient.Exchange(context.Background(), dns.BuildDNSQuery(1, "rr1---sn-test.googlevideo.com", dns.TypeA)); err != nil {
		t.Fatalf("DoH YouTube query failed: %v", err)
	}
	if _, err := dohClient.Exchange(context.Background(), dns.BuildDNSQuery(2, "voice.discord.com", dns.TypeA)); err != nil {
		t.Fatalf("DoH Discord query failed: %v", err)
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, dohClient, dir)

	// YouTube :443 via domainHint or DoH reverse cache MUST be bypassed.
	if !rtr.TunShouldBypassUDP("142.250.74.14:443", "youtube.com") {
		t.Fatal("expected youtube.com:443 UDP to be bypassed")
	}
	if !rtr.TunShouldBypassUDP("142.250.74.14:443", "") {
		t.Fatal("expected cached googlevideo IP 142.250.74.14:443 UDP to be bypassed")
	}

	// Discord :443 and Discord voice :50000 MUST NOT be bypassed.
	if rtr.TunShouldBypassUDP("162.159.135.42:443", "discord.com") {
		t.Fatal("expected discord.com:443 UDP NOT to be bypassed")
	}
	if rtr.TunShouldBypassUDP("162.159.135.42:50000", "") {
		t.Fatal("expected voice.discord.com:50000 UDP NOT to be bypassed")
	}

	// Non-443 YouTube port MUST NOT be bypassed.
	if rtr.TunShouldBypassUDP("142.250.74.14:8443", "youtube.com") {
		t.Fatal("expected non-443 UDP port NOT to be bypassed")
	}
}

func TestTunDialUDPTarget_OverseasAndDirect(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, echoHits, stopEcho := startLoopbackUDPEchoServer(t)
	defer stopEcho()

	socksPort, relayHits, stopRelay := startLoopbackSOCKS5UDPBackend(t, echoAddr)
	defer stopRelay()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "socks5_udp_de",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "DE",
			IsAlive:     true,
			PingMs:      10,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Overseas target (chatgpt.com) MUST route through the SOCKS5 UDP relay.
	overConn, err := rtr.TunDialUDPTarget(ctx, "104.18.32.47:443", "chatgpt.com")
	if err != nil {
		t.Fatalf("TunDialUDPTarget overseas failed: %v", err)
	}
	if _, err := overConn.WriteTo([]byte("tun-udp-overseas"), protocols.TargetAddr("104.18.32.47:443")); err != nil {
		_ = overConn.Close()
		t.Fatalf("overConn WriteTo failed: %v", err)
	}
	_ = overConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, _, err := overConn.ReadFrom(buf)
	_ = overConn.Close()
	if err != nil || string(buf[:n]) != "tun-udp-overseas" {
		t.Fatalf("overseas UDP roundtrip failed: n=%d err=%v data=%q", n, err, string(buf[:n]))
	}
	if relayHits.Load() != 1 {
		t.Fatalf("expected relayHits = 1 for overseas UDP, got %d", relayHits.Load())
	}

	// 2. Direct / LAN target (127.0.0.1:<echoPort>) MUST go directly without hitting SOCKS5 UDP relay.
	directConn, err := rtr.TunDialUDPTarget(ctx, echoAddr, "")
	if err != nil {
		t.Fatalf("TunDialUDPTarget direct LAN failed: %v", err)
	}
	if _, err := directConn.WriteTo([]byte("tun-udp-direct-lan"), protocols.TargetAddr(echoAddr)); err != nil {
		_ = directConn.Close()
		t.Fatalf("directConn WriteTo failed: %v", err)
	}
	_ = directConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = directConn.ReadFrom(buf)
	_ = directConn.Close()
	if err != nil || string(buf[:n]) != "tun-udp-direct-lan" {
		t.Fatalf("direct LAN UDP roundtrip failed: n=%d err=%v data=%q", n, err, string(buf[:n]))
	}
	if relayHits.Load() != 1 {
		t.Fatalf("expected relayHits to remain 1 after direct LAN UDP, got %d", relayHits.Load())
	}
	if echoHits.Load() != 2 {
		t.Fatalf("expected echoHits = 2 (1 relayed + 1 direct), got %d", echoHits.Load())
	}
}

func TestRouterKBSmartDNSRouting(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	_, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPort, _ := strconv.Atoi(echoPortStr)

	// Enable SmartDNS URL with OverseasEnabled=false so classifyTarget selects laneSmartDNS for KB smartdns domains.
	if err := config.Update(func(c *config.AppConfig) {
		c.OverseasEnabled = false
		c.SmartDNSURL = "https://smartdns.local.test/dns-query"
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	// Local DoH server returning TEST-NET-2 IP (198.51.100.1) for smart.example.org.
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, err := dns.BuildDNSResponseA(body, net.IPv4(198, 51, 100, 1), 60)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	kb.SetDomainDecision("smart.example.org", "smartdns", "smartdns", "", "smartdns_ok", nil)

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	sdClient := dns.NewDoHClient(nil)
	sdClient.SetEndpoints([]string{dohSrv.URL})
	rtr.SetSmartDNSClient(sdClient)
	rtr.SetListenAddr("127.0.0.1:0")
	setMockSmartDNSDialEcho(rtr, "198.51.100.1", echoAddr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	// Verify classifyTarget chooses laneSmartDNS.
	lane, clean := rtr.classifyTarget(config.Get(), net.JoinHostPort("smart.example.org", echoPortStr), "", "")
	if lane != laneSmartDNS || clean != "smart.example.org" {
		t.Fatalf("classifyTarget = (%s, %s), want (smartdns, smart.example.org)", lane, clean)
	}

	// 1. Proxy path (HTTP CONNECT + SOCKS5) resolves via SmartDNS -> 127.0.0.1:<echoPort>.
	c1 := dialViaHTTPConnect(t, rtr.Addr(), net.JoinHostPort("smart.example.org", echoPortStr))
	assertEchoRoundtrip(t, c1, "smartdns-http-connect")
	_ = c1.Close()

	c2 := dialViaSOCKS5(t, rtr.Addr(), "smart.example.org", echoPort)
	assertEchoRoundtrip(t, c2, "smartdns-socks5")
	_ = c2.Close()

	// 2. TUN path uses exact same laneSmartDNS.
	tunConn, err := rtr.HandleTunTarget(ctx, net.JoinHostPort("smart.example.org", echoPortStr), "smart.example.org")
	if err != nil {
		t.Fatalf("HandleTunTarget smartdns failed: %v", err)
	}
	assertEchoRoundtrip(t, tunConn, "smartdns-tun")
	_ = tunConn.Close()
}

func TestRouterKBOverseasStickyNodeDelegation(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	portA, hitsA, stopA := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopA()
	portB, hitsB, stopB := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopB()

	nodeA := harvester.ProxyNode{
		ID:          "node_de_default",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        portA,
		CountryCode: "DE",
		IsAlive:     true,
		PingMs:      5,
	}
	nodeB := harvester.ProxyNode{
		ID:          "node_nl_sticky",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        portB,
		CountryCode: "NL",
		IsAlive:     true,
		PingMs:      30,
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{nodeA, nodeB})
	active := pm.SelectBestNode("AUTO")
	if active == nil || manager.NodeKey(*active) != manager.NodeKey(nodeA) {
		t.Fatalf("expected default active node to be %s, got %+v", manager.NodeKey(nodeA), active)
	}

	// Bind sticky nodeB (NL) for sticky.example.org in KB.
	kb.SetDomainDecision("sticky.example.org", "overseas", "socks5", "NL", "geo_403", map[string]string{
		"sticky_node_id": manager.NodeKey(nodeB),
	})

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	// HTTP CONNECT to sticky.example.org:443 must delegate to DialOverseasForHost and hit nodeB (sticky), not nodeA.
	c1 := dialViaHTTPConnect(t, rtr.Addr(), "sticky.example.org:443")
	assertEchoRoundtrip(t, c1, "sticky-overseas-connect")
	_ = c1.Close()

	// TUN target must also delegate to DialOverseasForHost and hit nodeB.
	tunConn, err := rtr.HandleTunTarget(ctx, "203.0.113.50:443", "sticky.example.org")
	if err != nil {
		t.Fatalf("HandleTunTarget sticky overseas failed: %v", err)
	}
	assertEchoRoundtrip(t, tunConn, "sticky-overseas-tun")
	_ = tunConn.Close()

	if hitsB.Load() != 2 {
		t.Fatalf("expected sticky nodeB hits=2, got %d", hitsB.Load())
	}
	if hitsA.Load() != 0 {
		t.Fatalf("expected default nodeA hits=0 (delegated to sticky), got %d", hitsA.Load())
	}
}

func TestRouterAutoSmartDNSWiringAndApplyEffective(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	_, echoPortStr, _ := net.SplitHostPort(echoAddr)

	if err := config.Update(func(c *config.AppConfig) {
		c.AutoSmartDNS = true
		c.SmartDNSURL = ""
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	// Local SmartDNS DoH test server answering public IPv4 for health probes and 198.51.100.1 for auto-smart.example.org.
	smartDoHSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		answerIP := net.IPv4(93, 184, 216, 34)
		if q, qErr := dns.ParseDNSQuestion(body); qErr == nil && strings.EqualFold(q.Name, "auto-smart.example.org") {
			answerIP = net.IPv4(198, 51, 100, 1)
		}
		resp, err := dns.BuildDNSResponseA(body, answerIP, 60)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer smartDoHSrv.Close()

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	setMockSmartDNSDialEcho(rtr, "198.51.100.1", echoAddr)

	// Unconfigured SmartDNS MUST start with empty endpoints (never DefaultDoHEndpoints).
	if eps := rtr.smartDNS.Endpoints(); len(eps) != 0 {
		t.Fatalf("expected unconfigured smartDNS endpoints to be empty, got %v", eps)
	}
	if eff := rtr.EffectiveSmartDNSURL(); eff != "" {
		t.Fatalf("expected EffectiveSmartDNSURL empty before probe, got %q", eff)
	}

	dh := rtr.DNSHealth()
	if dh == nil {
		t.Fatal("expected non-nil Router.DNSHealth()")
	}
	dh.SetCustomSeedsForTest(nil, []dns.DNSSeedEntry{
		{URL: smartDoHSrv.URL, Name: "Test SmartDNS", Kind: "smartdns"},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sum := rtr.ProbeDNSHealth(ctx)
	if sum.ActiveSmartDNS != smartDoHSrv.URL || sum.AliveSmartDNSCount != 1 {
		t.Fatalf("unexpected ProbeDNSHealth summary: %+v", sum)
	}
	if eff := rtr.EffectiveSmartDNSURL(); eff != smartDoHSrv.URL {
		t.Fatalf("EffectiveSmartDNSURL = %q, want %q", eff, smartDoHSrv.URL)
	}
	if eps := rtr.smartDNS.Endpoints(); len(eps) != 1 || eps[0] != smartDoHSrv.URL {
		t.Fatalf("smartDNS.Endpoints() = %v, want [%s]", eps, smartDoHSrv.URL)
	}

	// KB smartdns domain classifies to laneSmartDNS when OverseasEnabled=false (smartdns/desync accelerator mode).
	_ = config.Update(func(c *config.AppConfig) {
		c.OverseasEnabled = false
	})
	kb.SetDomainDecision("auto-smart.example.org", "smartdns", "smartdns", "", "smartdns_ok", nil)
	lane, clean := rtr.classifyTarget(config.Get(), net.JoinHostPort("auto-smart.example.org", echoPortStr), "", "")
	if lane != laneSmartDNS || clean != "auto-smart.example.org" {
		t.Fatalf("classifyTarget = (%s, %s), want (smartdns, auto-smart.example.org)", lane, clean)
	}

	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	c1 := dialViaHTTPConnect(t, rtr.Addr(), net.JoinHostPort("auto-smart.example.org", echoPortStr))
	assertEchoRoundtrip(t, c1, "auto-smartdns-connect")
	_ = c1.Close()

	// ApplyEffectiveSmartDNS prefers manual SmartDNSURL over resolvedURL.
	if err := config.Update(func(c *config.AppConfig) {
		c.SmartDNSURL = "https://manual.smartdns.example/dns-query"
	}); err != nil {
		t.Fatalf("config.Update manual: %v", err)
	}
	rtr.ApplyEffectiveSmartDNS(smartDoHSrv.URL)
	if eps := rtr.smartDNS.Endpoints(); len(eps) != 1 || eps[0] != "https://manual.smartdns.example/dns-query" {
		t.Fatalf("expected manual override in smartDNS endpoints, got %v", eps)
	}

	// Clearing manual SmartDNSURL + disabling AutoSmartDNS clears smartDNS endpoints.
	if err := config.Update(func(c *config.AppConfig) {
		c.SmartDNSURL = ""
		c.AutoSmartDNS = false
	}); err != nil {
		t.Fatalf("config.Update disable auto: %v", err)
	}
	rtr.UpdateSmartDNS("")
	if eps := rtr.smartDNS.Endpoints(); len(eps) != 0 {
		t.Fatalf("expected smartDNS endpoints cleared when AutoSmartDNS=false, got %v", eps)
	}
	if eff := rtr.EffectiveSmartDNSURL(); eff != "" {
		t.Fatalf("expected EffectiveSmartDNSURL empty when AutoSmartDNS=false, got %q", eff)
	}
	laneAfter, _ := rtr.classifyTarget(config.Get(), net.JoinHostPort("auto-smart.example.org", echoPortStr), "", "")
	if laneAfter != laneAutoHeal {
		t.Fatalf("expected fallback to laneAutoHeal when SmartDNS disabled, got %s", laneAfter)
	}
}

func TestRouterNCSIDirectAndAIAppClassification(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	cfg := config.Get()

	if lane, _ := rtr.classifyTarget(cfg, "13.107.4.52:80", "www.msftconnecttest.com", ""); lane != laneDirect {
		t.Fatalf("NCSI msftconnecttest.com classified as %s, want direct", lane)
	}
	if lane, _ := rtr.classifyTarget(cfg, "1.1.1.1:443", "dns.msftncsi.com", "language_server.exe"); lane != laneDirect {
		t.Fatalf("NCSI dns.msftncsi.com classified as %s, want direct", lane)
	}
	if lane, _ := rtr.classifyTarget(cfg, "1.1.1.1:443", "custom-api.example.com", `C:\Users\dev\language_server_windows_x64.exe`); lane != laneOverseas {
		t.Fatalf("language_server overseas classified as %s, want overseas", lane)
	}
	if lane, _ := rtr.classifyTarget(cfg, "1.1.1.1:443", "custom-api.example.com", "Claude.exe"); lane != laneOverseas {
		t.Fatalf("Claude.exe overseas classified as %s, want overseas", lane)
	}
	if lane, _ := rtr.classifyTarget(cfg, "1.1.1.1:443", "ya.ru", "language_server.exe"); lane != laneDirect {
		t.Fatalf("language_server ya.ru classified as %s, want direct", lane)
	}
	if lane, _ := rtr.classifyTarget(cfg, "rr1---sn-test.googlevideo.com", "rr1---sn-test.googlevideo.com", "chrome.exe"); lane != laneDesync {
		t.Fatalf("googlevideo.com with YouTubeDesync=true classified as %s, want desync", lane)
	}
	noYTDesyncCfg := cfg
	noYTDesyncCfg.YouTubeDesync = false
	if lane, _ := rtr.classifyTarget(noYTDesyncCfg, "1.1.1.1:443", "rr1---sn-test.googlevideo.com", "chrome.exe"); lane != laneOverseas {
		t.Fatalf("googlevideo.com with YouTubeDesync=false && OverseasEnabled=true classified as %s, want overseas", lane)
	}
	if lane, _ := rtr.classifyTarget(cfg, "1.1.1.1:443", "daily-cloudcode-pa.googleapis.com", ""); lane != laneOverseas {
		t.Fatalf("daily-cloudcode-pa.googleapis.com classified as %s, want overseas", lane)
	}
}

func TestHandleTunTargetFirstRoundtripAutoHealAndDesyncFallback(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	// Simulated DPI-resetting TCP server: accepts TCP SYN/ACK, consumes ClientHello, then immediately resets (EOF).
	resetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen reset server: %v", err)
	}
	defer resetLn.Close()
	go func() {
		for {
			c, err := resetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				buf := make([]byte, 512)
				_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				_, _ = conn.Read(buf)
				_ = conn.Close()
			}(c)
		}
	}()

	socksPort, hits, stopBackend := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopBackend()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "socks5_tun_heal",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "DE",
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      12,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	fakeHello := []byte{0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 'h', 'e', 'l', 'l', 'o', '-', 't', 'u', 'n'}

	// 1. Strict privacy overseas route in HandleTunTarget dials SOCKS5 backend directly without touching resetLn.
	c1, err := rtr.HandleTunTarget(ctx, resetLn.Addr().String(), "blocked-bookmark.example.org")
	if err != nil {
		t.Fatalf("HandleTunTarget auto_heal failed: %v", err)
	}
	defer c1.Close()
	if _, err := c1.Write(fakeHello); err != nil {
		t.Fatalf("c1.Write failed: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(3 * time.Second))
	got1 := make([]byte, len(fakeHello))
	if _, err := io.ReadFull(c1, got1); err != nil {
		t.Fatalf("c1.ReadFull after heal failed: %v", err)
	}
	if string(got1) != string(fakeHello) {
		t.Fatalf("c1 echoed %q, want %q", got1, fakeHello)
	}

	// 2. laneDesync (youtube.com) in HandleTunTarget must also recover via DialOverseasForHost when first Read hits DPI EOF.
	c2, err := rtr.HandleTunTarget(ctx, resetLn.Addr().String(), "www.youtube.com")
	if err != nil {
		t.Fatalf("HandleTunTarget desync failed: %v", err)
	}
	defer c2.Close()
	if _, err := c2.Write(fakeHello); err != nil {
		t.Fatalf("c2.Write failed: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	got2 := make([]byte, len(fakeHello))
	if _, err := io.ReadFull(c2, got2); err != nil {
		t.Fatalf("c2.ReadFull after desync fallback failed: %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 fallback hits to SOCKS5 backend, got %d", hits.Load())
	}
}

// startLoopbackEOFTrapSOCKS5Backend completes the SOCKS5 handshake and CONNECT reply,
// consumes the first payload write, and immediately closes with EOF to simulate dead Cloudflare/backend traps.
func startLoopbackEOFTrapSOCKS5Backend(t *testing.T) (int, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen eof-trap socks5 backend: %v", err)
	}
	var hits atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				reqHdr := make([]byte, 4)
				if _, err := io.ReadFull(conn, reqHdr); err != nil || reqHdr[1] != 0x01 {
					return
				}
				switch reqHdr[3] {
				case 0x01:
					if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
						return
					}
				case 0x03:
					lenB := make([]byte, 1)
					if _, err := io.ReadFull(conn, lenB); err != nil {
						return
					}
					if _, err := io.ReadFull(conn, make([]byte, int(lenB[0]))); err != nil {
						return
					}
				case 0x04:
					if _, err := io.ReadFull(conn, make([]byte, 16)); err != nil {
						return
					}
				default:
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				hits.Add(1)
				buf := make([]byte, 512)
				_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				_, _ = conn.Read(buf)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &hits, func() {
		_ = ln.Close()
		<-done
	}
}

func TestOverseasFirstRoundtripEOFRotatesToWorkingNode(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	trapPort, trapHits, stopTrap := startLoopbackEOFTrapSOCKS5Backend(t)
	defer stopTrap()

	workPort, workHits, stopWork := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopWork()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "socks5_de_eof_trap",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        trapPort,
			CountryCode: "DE",
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      5,
		},
		{
			ID:          "socks5_nl_working",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        workPort,
			CountryCode: "NL",
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      20,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	// 1. TUN laneOverseas: hits EOF-trap node on first Read, rotates cleanly to socks5_nl_working.
	tunConn, err := rtr.HandleTunTarget(ctx, "203.0.113.88:443", "chatgpt.com")
	if err != nil {
		t.Fatalf("HandleTunTarget failed: %v", err)
	}
	fakeHello := []byte{0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 'r', 'o', 't', 'a', 't', 'e', '-', 'o', 'k'}
	if _, err := tunConn.Write(fakeHello); err != nil {
		t.Fatalf("tunConn.Write: %v", err)
	}
	_ = tunConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len(fakeHello))
	if _, err := io.ReadFull(tunConn, got); err != nil {
		t.Fatalf("tunConn.ReadFull after EOF rotation failed: %v", err)
	}
	if string(got) != string(fakeHello) {
		t.Fatalf("tunConn echoed %q, want %q", got, fakeHello)
	}
	_ = tunConn.Close()

	active := pm.GetActiveNode()
	if active == nil || active.ID != "socks5_nl_working" {
		t.Fatalf("expected active node rotated to socks5_nl_working, got %+v", active)
	}

	// 2. HTTP CONNECT routeStream must now hit socks5_nl_working without hitting the blocked EOF trap.
	c2 := dialViaHTTPConnect(t, rtr.Addr(), "chatgpt.com:443")
	assertEchoRoundtrip(t, c2, "connect-after-rotate")
	_ = c2.Close()

	if trapHits.Load() != 1 {
		t.Fatalf("expected EOF trap hit once before rotation, got %d", trapHits.Load())
	}
	if workHits.Load() != 2 {
		t.Fatalf("expected working backend hit twice, got %d", workHits.Load())
	}
}

func TestDesyncSilentTimeoutAutoHealsToOverseas(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	// Simulated TSPU silent drop: accepts TCP and reads ClientHello, then never replies.
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent server: %v", err)
	}
	defer silentLn.Close()
	go func() {
		for {
			c, err := silentLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				time.Sleep(8 * time.Second)
			}(c)
		}
	}()

	workPort, workHits, stopWork := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopWork()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID:          "socks5_yt_fallback",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        workPort,
			CountryCode: "NL",
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      15,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()

	c, err := rtr.HandleTunTarget(ctx, silentLn.Addr().String(), "www.youtube.com")
	if err != nil {
		t.Fatalf("HandleTunTarget youtube failed: %v", err)
	}
	defer c.Close()

	fakeHello := []byte{0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 'y', 't', '-', 's', 'i', 'l', 'e', 'n', 't'}
	if _, err := c.Write(fakeHello); err != nil {
		t.Fatalf("c.Write failed: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
	got := make([]byte, len(fakeHello))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("c.ReadFull after silent DPI timeout failed: %v", err)
	}
	if string(got) != string(fakeHello) {
		t.Fatalf("got %q, want %q", got, fakeHello)
	}
	if workHits.Load() != 1 {
		t.Fatalf("expected 1 overseas fallback hit after desync timeout, got %d", workHits.Load())
	}
}

func TestProxySelfLoopRejected(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	addr := rtr.Addr()
	_, portStr, _ := net.SplitHostPort(addr)
	portNum, _ := strconv.Atoi(portStr)

	// 1. Plain HTTP self-GET must return 400 immediately.
	c1, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial HTTP: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c1, fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr))
	resp1, err := http.ReadResponse(bufio.NewReader(c1), nil)
	_ = c1.Close()
	if err != nil || resp1.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on plain HTTP self-loop, got err=%v resp=%v", err, resp1)
	}

	// 2. HTTP CONNECT self-loop must return 403 immediately.
	c2, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial CONNECT: %v", err)
	}
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c2, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr))
	resp2, err := http.ReadResponse(bufio.NewReader(c2), &http.Request{Method: http.MethodConnect})
	_ = c2.Close()
	if err != nil || resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on CONNECT self-loop, got err=%v resp=%v", err, resp2)
	}

	// 3. SOCKS5 self-loop must return 0x02 ruleset denial.
	c3, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial SOCKS5: %v", err)
	}
	defer c3.Close()
	_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c3.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c3, greet); err != nil || greet[1] != 0x00 {
		t.Fatalf("SOCKS5 greeting failed: %v %v", greet, err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(portNum >> 8), byte(portNum)}
	_, _ = c3.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c3, rep); err != nil || rep[1] != 0x02 {
		t.Fatalf("expected SOCKS5 rep=0x02 on self-loop, got rep=%v err=%v", rep, err)
	}
}

func TestPrioritizeE2ECandidatesAndFilterE2EVerifiedNodes(t *testing.T) {
	var raw []harvester.ProxyNode
	for i := 0; i < 10; i++ {
		raw = append(raw, harvester.ProxyNode{
			ID: fmt.Sprintf("de_%d", i), Protocol: "vless", Host: "198.51.100.1", Port: 443 + i,
			CountryCode: "DE", IsAlive: true, PingMs: 20 + i,
		})
	}
	raw = append(raw,
		harvester.ProxyNode{ID: "nl_0", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "NL", IsAlive: true, PingMs: 25, E2EVerified: true},
		harvester.ProxyNode{ID: "fr_0", Protocol: "trojan", Host: "198.51.100.3", Port: 443, CountryCode: "FR", IsAlive: true, PingMs: 30},
		harvester.ProxyNode{ID: "ru_bad", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "RU", IsAlive: true, E2EVerified: true, PingMs: 1},
	)

	picked := prioritizeE2ECandidates(raw, 4)
	if len(picked) != 4 {
		t.Fatalf("picked len = %d, want 4", len(picked))
	}
	// First 3 slots must interleave NL (E2EVerified first), DE (top priority), FR before extra DE duplicates.
	if picked[0].ID != "nl_0" || picked[1].ID != "de_0" || picked[2].ID != "fr_0" || picked[3].ID != "de_1" {
		t.Fatalf("unexpected diverse order: [%s, %s, %s, %s]", picked[0].ID, picked[1].ID, picked[2].ID, picked[3].ID)
	}

	verifiedOnly := filterE2EVerifiedNodes(raw)
	if len(verifiedOnly) != 1 || verifiedOnly[0].ID != "nl_0" {
		t.Fatalf("filterE2EVerifiedNodes = %+v, want only [nl_0]", verifiedOnly)
	}
}

func TestSampleSubscriptionCandidatesAndLearnedOverseasDesync(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	pm := manager.NewManager(DialPhysicalOrDirect)
	if pm.HasCustomE2EProbeTargets() {
		t.Fatal("expected HasCustomE2EProbeTargets=false initially")
	}

	rtr := NewRouter(pm, nil, nil, dir)
	cfg := config.Get()

	// 1. With YouTubeDesync=true, googlevideo uses max-speed laneDesync even when OverseasEnabled=true,
	//    and switches to laneOverseas when YouTubeDesync=false or adaptive video cooldown/overseas triggers.
	if lane, _ := rtr.classifyTarget(cfg, "1.1.1.1:443", "rr1.googlevideo.com", ""); lane != laneDesync {
		t.Fatalf("YouTubeDesync=true googlevideo lane = %s, want desync", lane)
	}
	noYTCfg := cfg
	noYTCfg.YouTubeDesync = false
	if lane, _ := rtr.classifyTarget(noYTCfg, "1.1.1.1:443", "rr1.googlevideo.com", ""); lane != laneOverseas {
		t.Fatalf("YouTubeDesync=false OverseasEnabled=true googlevideo lane = %s, want overseas", lane)
	}
	// Once overseas healing succeeds (FailCount==0) and YouTubeDesync=false, KB directs subsequent requests to overseas.
	kb.RecordSuccess("rr1.googlevideo.com", "overseas", "vless", "FR")
	if lane, _ := rtr.classifyTarget(noYTCfg, "1.1.1.1:443", "rr1.googlevideo.com", ""); lane != laneOverseas {
		t.Fatalf("learned overseas googlevideo lane (YouTubeDesync=false) = %s, want overseas", lane)
	}

	// 2. Cross-source sampler allocates ~75% to priority countries and preserves global fallback (never zero-whitelist), while rejecting RU.
	srcs := []string{"https://src-a.example/sub", "https://src-b.example/sub"}
	var nodes []harvester.ProxyNode
	for i := 0; i < 10; i++ {
		nodes = append(nodes,
			harvester.ProxyNode{ID: fmt.Sprintf("a_de_%d", i), Protocol: "vless", Host: "198.51.100.1", Port: 1000 + i, CountryCode: "DE", SourceURL: srcs[0]},
			harvester.ProxyNode{ID: fmt.Sprintf("b_us_%d", i), Protocol: "vmess", Host: "198.51.100.2", Port: 2000 + i, CountryCode: "US", SourceURL: srcs[1]},
			harvester.ProxyNode{ID: fmt.Sprintf("a_br_%d", i), Protocol: "trojan", Host: "198.51.100.3", Port: 3000 + i, CountryCode: "BR", SourceURL: srcs[0]},
			harvester.ProxyNode{ID: fmt.Sprintf("b_ru_%d", i), Protocol: "vless", Host: "198.51.100.4", Port: 4000 + i, CountryCode: "RU", SourceURL: srcs[1]},
		)
	}

	sampled := sampleSubscriptionCandidates(nodes, srcs, 8)
	if len(sampled) != 8 {
		t.Fatalf("sampled len = %d, want 8", len(sampled))
	}
	var prioCnt, fbCnt int
	for _, n := range sampled {
		if n.CountryCode == "RU" {
			t.Fatalf("blacklisted RU slipped into sampleSubscriptionCandidates: %+v", n)
		}
		if n.CountryCode == "DE" || n.CountryCode == "US" {
			prioCnt++
		} else {
			fbCnt++
		}
	}
	if prioCnt != 6 || fbCnt != 2 {
		t.Fatalf("expected 6 priority + 2 fallback in sample of 8, got prio=%d fb=%d", prioCnt, fbCnt)
	}
}

func TestCountryHunterCoverageAndSelectDiversePool(t *testing.T) {
	// Verified pool only has US and SG (1 priority + 1 global = 2 countries total).
	verified := []harvester.ProxyNode{
		{ID: "us_1", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 25},
		{ID: "sg_1", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "SG", IsAlive: true, E2EVerified: true, PingMs: 30},
	}

	distinct, missing := summarizeCountryCoverage(verified)
	if distinct != 2 || len(missing) != 9 {
		t.Fatalf("expected 2 distinct and 9 missing priority countries, got distinct=%d missing=%v", distinct, missing)
	}

	// Untested candidates include missing priority (DE, NL, PL, FI), unseen global (BR, TR, CH), untagged unknown (""), and banned RU.
	untested := []harvester.ProxyNode{
		{ID: "us_dup_1", Protocol: "vless", Host: "198.51.100.10", Port: 443, CountryCode: "US", IsAlive: true, PingMs: 5},
		{ID: "us_dup_2", Protocol: "vless", Host: "198.51.100.11", Port: 443, CountryCode: "US", IsAlive: true, PingMs: 6},
		{ID: "br_new", Protocol: "vless", Host: "198.51.100.12", Port: 443, CountryCode: "BR", IsAlive: true, PingMs: 40},
		{ID: "de_new", Protocol: "vless", Host: "198.51.100.13", Port: 443, CountryCode: "DE", IsAlive: true, PingMs: 50},
		{ID: "fi_new", Protocol: "vless", Host: "198.51.100.14", Port: 443, CountryCode: "FI", IsAlive: true, PingMs: 45},
		{ID: "unknown_node", Protocol: "vless", Host: "198.51.100.15", Port: 443, CountryCode: "", IsAlive: true, PingMs: 12},
		{ID: "banned_ru", Protocol: "vless", Host: "198.51.100.16", Port: 443, CountryCode: "RU", IsAlive: true, PingMs: 1},
	}

	picked := selectMissingCountryCandidates(untested, verified, 4)
	if len(picked) != 4 {
		t.Fatalf("expected 4 picked candidates, got %d", len(picked))
	}
	// First 2 MUST be missing priority countries (DE before FI by rank), then unseen BR, then unknown_node before fast US duplicates!
	if picked[0].ID != "de_new" || picked[1].ID != "fi_new" || picked[2].ID != "br_new" || picked[3].ID != "unknown_node" {
		t.Fatalf("unexpected hunting order: [%s, %s, %s, %s]", picked[0].ID, picked[1].ID, picked[2].ID, picked[3].ID)
	}

	// Ensure selectDiverseVerifiedPool keeps >=20 distinct countries within 120 node pool cap.
	var wide []harvester.ProxyNode
	countries := []string{"DE", "NL", "FR", "SE", "US", "GB", "AT", "PL", "JP", "FI", "CH", "IT", "ES", "CA", "SG", "TR", "BR", "NO", "DK", "CZ", "RO", "IE", "KR", "TW"}
	for ci, cc := range countries {
		for k := 0; k < 8; k++ {
			wide = append(wide, harvester.ProxyNode{
				ID:          fmt.Sprintf("%s_%d", cc, k),
				Protocol:    "vless",
				Host:        fmt.Sprintf("198.51.%d.%d", ci+1, k+1),
				Port:        443,
				CountryCode: cc,
				IsAlive:     true,
				E2EVerified: true,
				PingMs:      10 + k,
			})
		}
	}
	diversePool := selectDiverseVerifiedPool(wide, maxVerifiedPoolSave)
	if len(diversePool) != maxVerifiedPoolSave {
		t.Fatalf("expected %d nodes in diversePool, got %d", maxVerifiedPoolSave, len(diversePool))
	}
	keptCnt, keptMissing := summarizeCountryCoverage(diversePool)
	if keptCnt != len(countries) || len(keptMissing) != 0 {
		t.Fatalf("expected all %d countries preserved & 0 missing priority, got %d (missing=%v)", len(countries), keptCnt, keptMissing)
	}
}

func TestRouterPreloadPoolAndClassifyTargetFixes(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	poolPath := filepath.Join(dir, "data", "verified_overseas_pool.json")
	if err := harvester.SaveVerifiedPool(poolPath, []harvester.ProxyNode{
		{ID: "preload_de", Protocol: "socks5", Host: "198.51.100.40", Port: 1080, CountryCode: "DE", CountryName: "Германия", IsAlive: true, E2EVerified: true, PingMs: 30},
	}); err != nil {
		t.Fatalf("SaveVerifiedPool: %v", err)
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	if nodes := pm.GetNodes(); len(nodes) != 1 || nodes[0].ID != "preload_de" {
		t.Fatalf("expected preload_de loaded immediately in Start(), got %+v", nodes)
	}
	if active := pm.GetActiveNode(); active == nil || active.ID != "preload_de" {
		t.Fatalf("expected active node pre-elected on Start(), got %+v", active)
	}

	// classifyTarget fixes:
	// 1. overseas_tunnel & direct KB policies
	kb.SetDomainDecision("tunnel-policy.example", "overseas_tunnel", "Overseas-Tunnel", "DE", "test", nil)
	kb.SetDomainDecision("direct-policy.example", "direct", "Direct-Wire", "", "test", nil)
	if lane, _ := rtr.classifyTarget(config.Get(), "tunnel-policy.example:443", "", ""); lane != laneOverseas {
		t.Fatalf("expected overseas_tunnel KB policy -> laneOverseas, got %s", lane)
	}
	if lane, _ := rtr.classifyTarget(config.Get(), "direct-policy.example:443", "", ""); lane != laneOverseas {
		t.Fatalf("expected direct KB policy overridden to laneOverseas under OverseasEnabled=true, got %s", lane)
	}

	// 2. SmartAutoDetect=false + OverseasEnabled=false preserves KB/desync-only behaviors.
	_ = config.Update(func(c *config.AppConfig) {
		c.SmartAutoDetect = false
		c.DiscordDesync = true
		c.OverseasEnabled = false
	})
	if lane, _ := rtr.classifyTarget(config.Get(), "tunnel-policy.example:443", "", ""); lane == laneOverseas {
		t.Fatalf("expected SmartAutoDetect=false to ignore auto_learned override, got %s", lane)
	}
	// 3. DiscordDesync takes precedence over IsOverseasTarget when OverseasEnabled=false.
	if lane, _ := rtr.classifyTarget(config.Get(), "162.159.135.42:443", "discord.com", ""); lane != laneDesync {
		t.Fatalf("expected DiscordDesync=true -> laneDesync for discord.com, got %s", lane)
	}
	// 4. Raw public foreign IP returns true in isForeignTarget while raw Russian IP returns false.
	if !isForeignTarget("203.0.113.5") {
		t.Fatal("expected isForeignTarget(foreign raw IP) to return true")
	}
	if isForeignTarget("77.88.8.8") {
		t.Fatal("expected isForeignTarget(Russian IP 77.88.8.8) to return false")
	}

	// 5. HandleTunTargetForApp routes DirectApps to direct.
	_ = config.Update(func(c *config.AppConfig) {
		c.DirectApps = []string{"qbittorrent.exe"}
	})
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	appConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "chatgpt.com", "qbittorrent.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp DirectApp failed: %v", err)
	}
	assertEchoRoundtrip(t, appConn, "direct-app")
	_ = appConn.Close()
}

func TestRouterSplitHelloCloseWriteYTProtectionAndKeepAlive(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	workPort, _, stopWork := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopWork()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "socks5_nl_ok", Protocol: "socks5", Host: "127.0.0.1", Port: workPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 10},
	})
	pm.SelectBestNode("AUTO")
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	// 1. Split TLS ClientHello (5B + 16B) across overseasFirstWriteConn & CloseWrite().
	rawConn, _, err := pm.DialOverseas(ctx, echoAddr)
	if err != nil {
		t.Fatalf("DialOverseas: %v", err)
	}
	oc := newOverseasFirstWriteConn(rawConn, rtr, echoAddr, "split.example.com", pm.GetActiveNode(), true)
	tc := wrapTrackedConn(oc, "tun", "split.example.com", string(laneOverseas), time.Now(), nil)
	part1 := []byte{0x16, 0x03, 0x01, 0x00, 0x10}
	part2 := []byte{0x01, 0x00, 0x00, 0x0c, 'h', 'e', 'l', 'l', 'o', '-', 's', 'p', 'l', 'i', 't', '!'}
	if _, err := tc.Write(part1); err != nil {
		t.Fatalf("Write part1: %v", err)
	}
	if _, err := tc.Write(part2); err != nil {
		t.Fatalf("Write part2: %v", err)
	}
	_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(part1)+len(part2))
	if _, err := io.ReadFull(tc, got); err != nil {
		t.Fatalf("ReadFull split hello: %v", err)
	}
	if _, ok := tc.(interface{ CloseWrite() error }); !ok {
		t.Fatal("expected trackedConn to expose CloseWrite")
	}
	_ = tc.(interface{ CloseWrite() error }).CloseWrite()
	_ = tc.Close()

	// 2. YouTube routing in strict overseas mode must NOT poison www.youtube.com KB to overseas!
	_ = config.Update(func(c *config.AppConfig) { c.OverseasEnabled = true })
	resetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen reset: %v", err)
	}
	_ = resetLn.Close() // closed port forces immediate dial failure -> overseas fallback
	ytConn, err := rtr.HandleTunTargetForApp(ctx, resetLn.Addr().String(), "www.youtube.com", "chrome.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp youtube fallback: %v", err)
	}
	ytPayload := []byte("GET /watch HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n")
	if _, err := ytConn.Write(ytPayload); err != nil {
		t.Fatalf("yt Write: %v", err)
	}
	ytBuf := make([]byte, len(ytPayload))
	_ = ytConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(ytConn, ytBuf); err != nil {
		t.Fatalf("yt ReadFull: %v", err)
	}
	_ = ytConn.Close()
	if rec, ok := kb.Lookup("www.youtube.com"); ok && strings.EqualFold(rec.RoutingPolicy, "overseas") {
		t.Fatalf("expected www.youtube.com NOT to be poisoned to overseas on transient fallback, got %+v", rec)
	}

	// 3. Plain HTTP proxy forces Connection: close & streams POST body cleanly without hanging keep-alive.
	var gotConnHdr atomic.Value
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotConnHdr.Store(strings.ToLower(r.Header.Get("Connection")))
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "POST:"+string(body))
	}))
	defer httpSrv.Close()

	hc, err := net.DialTimeout("tcp", rtr.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial router: %v", err)
	}
	defer hc.Close()
	postReq := fmt.Sprintf("POST %s/submit HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\nContent-Length: 9\r\n\r\nbody-data",
		httpSrv.URL, strings.TrimPrefix(httpSrv.URL, "http://"))
	_, _ = io.WriteString(hc, postReq)
	_ = hc.SetReadDeadline(time.Now().Add(2 * time.Second))
	respBytes, err := io.ReadAll(hc)
	if err != nil || !strings.Contains(string(respBytes), "POST:body-data") {
		t.Fatalf("plain HTTP POST streaming failed: err=%v resp=%q", err, string(respBytes))
	}
	if v, _ := gotConnHdr.Load().(string); v != "close" {
		t.Fatalf("expected Connection: close forwarded upstream, got %q", v)
	}

	// 4. Warmup guard / helpers: IsScanning, mergeDiscoveryResults, preferMaxPingNodes.
	if rtr.IsScanning() {
		t.Fatal("expected IsScanning()==false when idle")
	}
	rtr.scanningAtom.Store(true)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rtr.WarmupNodes(ctx)
	}()
	wg.Wait()
	rtr.scanningAtom.Store(false)

	merged := mergeDiscoveryResults(
		harvester.DiscoveryResult{URLs: []string{"https://a"}, CountsByURL: map[string]int{"https://a": 1}},
		harvester.DiscoveryResult{URLs: []string{"https://b"}, CountsByURL: map[string]int{"https://b": 2}},
	)
	if len(merged.URLs) != 2 || merged.CountsByURL["https://a"] != 1 || merged.CountsByURL["https://b"] != 2 {
		t.Fatalf("mergeDiscoveryResults lost wave data: %+v", merged)
	}
	_ = os.RemoveAll(filepath.Join(dir, "tmp_check"))
}

func TestAntigravityRoutingWhitelistAndZeroWhitelistIntact(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "HK" // General internet allows HK; Antigravity MUST reject HK/RU/MD.
	})

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	hkPort, hkHits, stopHK := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopHK()
	usPort, usHits, stopUS := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopUS()

	pm := manager.NewManager(DialPhysicalOrDirect)
	hkNode := harvester.ProxyNode{ID: "socks5_hk", Protocol: "socks5", Host: "127.0.0.1", Port: hkPort, CountryCode: "HK", IsAlive: true, E2EVerified: true, PingMs: 5}
	mdNode := harvester.ProxyNode{ID: "socks5_md", Protocol: "socks5", Host: "127.0.0.1", Port: hkPort, CountryCode: "MD", IsAlive: true, E2EVerified: true, PingMs: 6}
	ruNode := harvester.ProxyNode{ID: "socks5_ru", Protocol: "socks5", Host: "127.0.0.1", Port: hkPort, CountryCode: "RU", IsAlive: true, E2EVerified: true, PingMs: 1}
	usNode := harvester.ProxyNode{ID: "socks5_us", Protocol: "socks5", Host: "127.0.0.1", Port: usPort, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 30}

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	// 1. Only HK, MD, RU exist -> Antigravity domains & Google/empty targets from language_server.exe MUST fail
	// (never leak to HK/MD/RU), while raw non-Google IPs (8.47.69.0) from language_server.exe and general domain
	// chatgpt.com route via DialOverseasForHost through HK (Zero Whitelist intact!).
	pm.SetNodes([]harvester.ProxyNode{hkNode, mdNode, ruNode})
	pm.SelectBestNode("HK")

	if _, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "aicode.googleapis.com", ""); err == nil {
		t.Fatal("expected HandleTunTargetForApp(aicode.googleapis.com) to reject HK/MD/RU pool")
	}
	if _, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "142.250.74.99", "language_server.exe"); err == nil {
		t.Fatal("expected HandleTunTargetForApp(Google IP, language_server.exe) to reject HK/MD/RU pool")
	}
	if lane, _ := rtr.classifyTarget(config.Get(), "142.250.74.99:443", "", "language_server.exe"); lane != laneOverseas {
		t.Fatalf("expected raw Google IP with empty SNI from language_server.exe to classify laneOverseas, got %s", lane)
	}
	if hkHits.Load() != 0 {
		t.Fatalf("expected 0 hits on HK backend for rejected Antigravity flows, got %d", hkHits.Load())
	}

	lsNonGoogleConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "8.47.69.0", "language_server.exe")
	if err != nil {
		t.Fatalf("expected non-Google IP from language_server.exe to route via DialOverseasForHost (HK): %v", err)
	}
	assertEchoRoundtrip(t, lsNonGoogleConn, "ls-cf-hk-ok")
	_ = lsNonGoogleConn.Close()
	if hkHits.Load() != 1 {
		t.Fatalf("expected 1 hit on HK for language_server.exe non-Google IP 8.47.69.0, got %d", hkHits.Load())
	}

	genConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "chatgpt.com", "chrome.exe")
	if err != nil {
		t.Fatalf("Zero-Whitelist violation: general chatgpt.com via HK failed: %v", err)
	}
	assertEchoRoundtrip(t, genConn, "general-hk-ok")
	_ = genConn.Close()
	if hkHits.Load() != 2 {
		t.Fatalf("expected 2 hits on HK after general chatgpt.com, got %d", hkHits.Load())
	}

	// 2. Add US node -> Antigravity flows across TUN, HTTP CONNECT, SOCKS5, and plain HTTP MUST select US, NOT HK!
	pm.SetNodes([]harvester.ProxyNode{hkNode, mdNode, ruNode, usNode})
	pm.SelectBestNode("HK")

	// 2a. TUN by domain aicode.googleapis.com
	tunDomainConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "aicode.googleapis.com", "")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp aicode.googleapis.com failed: %v", err)
	}
	assertEchoRoundtrip(t, tunDomainConn, "tun-aicode-us")
	_ = tunDomainConn.Close()

	// 2b. TUN by process language_server.exe targeting Google IP (or empty SNI) uses Antigravity US pool;
	// raw non-Google IP (203.0.113.88) continues via DialOverseasForHost (HK) without consuming AG pool.
	tunAppConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "142.250.74.99", "language_server.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp language_server.exe Google IP failed: %v", err)
	}
	assertEchoRoundtrip(t, tunAppConn, "tun-ls-us")
	_ = tunAppConn.Close()

	tunNonGoogleConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "203.0.113.88", "language_server.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp language_server.exe non-Google IP failed: %v", err)
	}
	assertEchoRoundtrip(t, tunNonGoogleConn, "tun-ls-nongoogle-hk")
	_ = tunNonGoogleConn.Close()

	// 2c. HTTP CONNECT for aicode.googleapis.com
	hc := dialViaHTTPConnect(t, rtr.Addr(), "aicode.googleapis.com:443")
	assertEchoRoundtrip(t, hc, "connect-aicode-us")
	_ = hc.Close()

	// 2d. SOCKS5 for antigravity-unleash.goog
	sc := dialViaSOCKS5(t, rtr.Addr(), "antigravity-unleash.goog", 443)
	assertEchoRoundtrip(t, sc, "socks5-unleash-us")
	_ = sc.Close()

	// 2e. Plain HTTP proxy for aicode.googleapis.com
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok-plain")
	}))
	defer httpSrv.Close()
	// Route plain HTTP request targeting aicode.googleapis.com through proxy listener.
	plainConn, err := net.DialTimeout("tcp", rtr.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy for plain HTTP: %v", err)
	}
	_, _ = io.WriteString(plainConn, "GET http://aicode.googleapis.com/ HTTP/1.1\r\nHost: aicode.googleapis.com\r\n\r\n")
	// In loopback test aicode.googleapis.com goes to US SOCKS5 backend -> fixedEchoAddr echoes the HTTP request back!
	_ = plainConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	plainBuf := make([]byte, 32)
	n, _ := plainConn.Read(plainBuf)
	_ = plainConn.Close()
	if n == 0 || !strings.Contains(string(plainBuf[:n]), "GET / HTTP/1.1") {
		t.Fatalf("expected plain HTTP aicode.googleapis.com routed to US SOCKS5 echo backend, got %q", string(plainBuf[:n]))
	}

	if usHits.Load() != 5 {
		t.Fatalf("expected all 5 Antigravity flows routed to US backend, got usHits=%d", usHits.Load())
	}
	if hkHits.Load() != 3 {
		t.Fatalf("expected HK backend untouched by Antigravity flows (remain 3 including non-Google IP), got %d", hkHits.Load())
	}
}

func TestAntigravityQUIC443FastRejectNoDirectFallback(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, echoHits, stopEcho := startLoopbackUDPEchoServer(t)
	defer stopEcho()

	falseFlag := false
	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_udp_false", Protocol: "socks5", Host: "127.0.0.1", Port: getUnusedTestPort(t), CountryCode: "DE", IsAlive: true, UDPSupported: &falseFlag, PingMs: 10},
		{ID: "hk_udp_true", Protocol: "socks5", Host: "127.0.0.1", Port: getUnusedTestPort(t), CountryCode: "HK", IsAlive: true, PingMs: 5},
	})
	rtr := NewRouter(pm, nil, nil, dir)

	// Force target host port 443 to loopback UDP echo server address with port 443 check using a custom KB desync rule
	// AND laneOverseas check to verify ZERO direct UDP fallback happens on :443!
	_, echoPortStr, _ := net.SplitHostPort(echoAddr)
	_ = echoPortStr

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// 1. laneOverseas (aicode.googleapis.com:443) with only UDPSupported=false DE & HK must fail fast cleanly.
	start := time.Now()
	if _, err := rtr.TunDialUDPTargetForApp(ctx, "142.250.74.14:443", "aicode.googleapis.com", ""); err == nil {
		t.Fatal("expected fast error for aicode.googleapis.com:443 when no Antigravity UDP node supports UDP")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("expected fast O(1) rejection (<500ms), took %v", elapsed)
	}

	// 2. language_server.exe targeting raw Google IP:443 (empty SNI) fails fast via Antigravity pool rejection with zero direct fallback,
	// and language_server.exe targeting a KB-desync domain still classifies to laneOverseas with zero direct UDP fallback.
	startLS := time.Now()
	if _, err := rtr.TunDialUDPTargetForApp(ctx, "142.250.74.14:443", "", "language_server.exe"); err == nil {
		t.Fatal("expected fast error for language_server.exe raw Google IP QUIC :443 with no UDP-capable Antigravity nodes")
	}
	if elapsed := time.Since(startLS); elapsed > 500*time.Millisecond {
		t.Fatalf("expected fast O(1) rejection (<500ms) for language_server.exe Google IP, took %v", elapsed)
	}
	kb.SetDomainDecision("forced-desync.example", "desync", "Fake", "", "test", nil)
	if lane, _ := rtr.classifyTarget(config.Get(), echoAddr[:strings.LastIndex(echoAddr, ":")]+":443", "forced-desync.example", "language_server.exe"); lane != laneOverseas {
		t.Fatalf("expected language_server.exe forced-desync.example classified to laneOverseas, got %s", lane)
	}
	if _, err := rtr.TunDialUDPTargetForApp(ctx, echoAddr[:strings.LastIndex(echoAddr, ":")]+":443", "forced-desync.example", "language_server.exe"); err == nil {
		t.Fatal("expected error for language_server.exe QUIC :443 with no working UDP nodes")
	}
	if echoHits.Load() != 0 {
		t.Fatalf("expected 0 direct UDP packets leaked on Antigravity :443 failure, got %d", echoHits.Load())
	}
}

func TestProbeTopAntigravityAIAndPriorityDiversity(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)

	candidates := []harvester.ProxyNode{
		{ID: "hk_fast", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "HK", IsAlive: true, E2EVerified: true, PingMs: 5},
		{ID: "md_fast", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "MD", IsAlive: true, E2EVerified: true, PingMs: 6},
		{ID: "de_ok", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25},
		{ID: "us_blocked", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 40},
		{ID: "sg_ok", Protocol: "vless", Host: "198.51.100.5", Port: 443, CountryCode: "SG", IsAlive: true, E2EVerified: true, PingMs: 15},
	}
	pm.SetNodes(candidates)

	var probed []string
	var mu sync.Mutex
	aiCnt := rtr.probeTopAntigravityAIWithFn(context.Background(), candidates, 2, 2*time.Second, func(ctx context.Context, node harvester.ProxyNode, _ checker.E2EDialFunc, _ time.Duration) error {
		mu.Lock()
		probed = append(probed, node.ID)
		mu.Unlock()
		if node.ID == "de_ok" {
			return nil
		}
		return errors.New("geo-blocked")
	})

	if aiCnt != 1 {
		t.Fatalf("expected aiCnt = 1, got %d", aiCnt)
	}
	// maxNodes=2 must skip HK/MD and pick Priority DE & US ahead of faster non-priority SG!
	if len(probed) != 2 {
		t.Fatalf("expected 2 probed nodes under maxNodes=2, got %v", probed)
	}
	if !candidates[2].AIVerified || candidates[3].AIVerified || candidates[0].AIVerified {
		t.Fatalf("unexpected AIVerified flags: de=%v us=%v hk=%v", candidates[2].AIVerified, candidates[3].AIVerified, candidates[0].AIVerified)
	}
	if n, ok := pm.GetNodeByKey("de_ok"); !ok || !n.AIVerified {
		t.Fatalf("expected manager pool AIVerified=true for de_ok, got ok=%v node=%+v", ok, n)
	}

	// sampleSubscriptionCandidates diversifies all priority countries within a single source so DE doesn't starve JP/FI.
	var bulk []harvester.ProxyNode
	for i := 0; i < 10; i++ {
		bulk = append(bulk, harvester.ProxyNode{ID: fmt.Sprintf("de_%d", i), Protocol: "vless", Host: "198.51.100.10", Port: 1000 + i, CountryCode: "DE", SourceURL: "https://single.example/sub"})
	}
	bulk = append(bulk,
		harvester.ProxyNode{ID: "jp_1", Protocol: "vless", Host: "198.51.100.11", Port: 2001, CountryCode: "JP", SourceURL: "https://single.example/sub"},
		harvester.ProxyNode{ID: "fi_1", Protocol: "vless", Host: "198.51.100.12", Port: 2002, CountryCode: "FI", SourceURL: "https://single.example/sub"},
	)
	sampled := sampleSubscriptionCandidates(bulk, []string{"https://single.example/sub"}, 4)
	seenCC := map[string]bool{}
	for _, n := range sampled {
		seenCC[n.CountryCode] = true
	}
	if !seenCC["DE"] || !seenCC["JP"] || !seenCC["FI"] {
		t.Fatalf("expected DE, JP, and FI all sampled without starvation, got %+v", sampled)
	}
}

func TestGeminiAndGoogleAIRegionProtectionZeroWhitelistIntact(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "HK"
	})

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	hkPort, hkHits, stopHK := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopHK()
	dePort, deHits, stopDE := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopDE()

	hkNode := harvester.ProxyNode{ID: "socks5_hk", Protocol: "socks5", Host: "127.0.0.1", Port: hkPort, CountryCode: "HK", IsAlive: true, E2EVerified: true, PingMs: 5}
	deNode := harvester.ProxyNode{ID: "socks5_de", Protocol: "socks5", Host: "127.0.0.1", Port: dePort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 35}

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	cfg := config.Get()
	for _, aiHost := range []string{"gemini.google.com", "aistudio.google.com", "flow.google.com", "notebooklm.google.com", "antigravity.google", "aicode.googleapis.com"} {
		if !isAntigravityDomain(aiHost) {
			t.Fatalf("expected isAntigravityDomain(%q) == true", aiHost)
		}
		if lane, _ := rtr.classifyTarget(cfg, aiHost+":443", aiHost, ""); lane != laneOverseas {
			t.Fatalf("classifyTarget(%q) = %s, want laneOverseas", aiHost, lane)
		}
	}
	for _, genHost := range []string{"claude.ai", "example.com"} {
		if isAntigravityDomain(genHost) {
			t.Fatalf("Zero-Whitelist violation: expected isAntigravityDomain(%q) == false", genHost)
		}
	}

	// 1. HK-only pool: Region-restricted AI/Antigravity domains MUST reject HK fail-closed (0 hits),
	// while general non-AI web traffic (example.com, discord.com) still allows HK (Zero-Whitelist intact).
	pm.SetNodes([]harvester.ProxyNode{hkNode})
	pm.SelectBestNode("HK")

	for _, aiHost := range []string{"gemini.google.com", "aistudio.google.com", "antigravity.google", "claude.ai", "chatgpt.com"} {
		if _, err := rtr.HandleTunTargetForApp(ctx, echoAddr, aiHost, ""); err == nil {
			t.Fatalf("expected HandleTunTargetForApp(%q) to fail closed on HK-only pool", aiHost)
		}
	}
	if hkHits.Load() != 0 {
		t.Fatalf("expected 0 HK hits on rejected AI domains, got %d", hkHits.Load())
	}

	redditConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "reddit.com", "chrome.exe")
	if err != nil {
		t.Fatalf("Zero-Whitelist violation: reddit.com via HK failed: %v", err)
	}
	assertEchoRoundtrip(t, redditConn, "reddit-hk-ok")
	_ = redditConn.Close()

	// Verify example.com (laneAutoHeal) also permits HK on overseas fallback when direct target is unreachable.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	exConn, err := rtr.HandleTunTargetForApp(ctx, closedAddr, "example.com", "chrome.exe")
	if err != nil {
		t.Fatalf("Zero-Whitelist violation: example.com overseas fallback via HK failed: %v", err)
	}
	assertEchoRoundtrip(t, exConn, "example-hk-ok")
	_ = exConn.Close()
	if hkHits.Load() != 2 {
		t.Fatalf("expected 2 HK hits for reddit.com + example.com, got %d", hkHits.Load())
	}

	// 2. Add DE node -> Google AI, Antigravity, Claude, and OpenAI MUST all route through DE (HK untouched).
	pm.SetNodes([]harvester.ProxyNode{hkNode, deNode})
	pm.SelectBestNode("HK")

	for _, aiHost := range []string{"gemini.google.com", "aistudio.google.com", "antigravity.google", "claude.ai", "chatgpt.com"} {
		c, err := rtr.HandleTunTargetForApp(ctx, echoAddr, aiHost, "")
		if err != nil {
			t.Fatalf("HandleTunTargetForApp(%q) with DE node failed: %v", aiHost, err)
		}
		assertEchoRoundtrip(t, c, "ai-via-de-"+aiHost)
		_ = c.Close()

		hc := dialViaHTTPConnect(t, rtr.Addr(), aiHost+":443")
		assertEchoRoundtrip(t, hc, "connect-de-"+aiHost)
		_ = hc.Close()

		sc := dialViaSOCKS5(t, rtr.Addr(), aiHost, 443)
		assertEchoRoundtrip(t, sc, "socks5-de-"+aiHost)
		_ = sc.Close()
	}

	if deHits.Load() != 15 {
		t.Fatalf("expected 15 DE hits across TUN/CONNECT/SOCKS5 for 5 AI domains, got %d", deHits.Load())
	}
	if hkHits.Load() != 2 {
		t.Fatalf("expected HK hits to remain 2 (never touched by AI domains), got %d", hkHits.Load())
	}
}

// startLoopbackSelectiveDPIServer inspects the first TLS record length in bytes [3:5].
// Lengths in resetLens are dropped immediately (simulating DPI RST); acceptLen responds with
// a TLS ServerHello header and echoes subsequent stream bytes.
func startLoopbackSelectiveDPIServer(t *testing.T, resetLens map[int]bool, acceptLen int) (string, *[]int, *sync.Mutex, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen selective DPI server: %v", err)
	}
	var mu sync.Mutex
	var seen []int
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				mu.Lock()
				seen = append(seen, recLen)
				mu.Unlock()
				if resetLens[recLen] || (acceptLen > 0 && recLen != acceptLen) {
					return
				}
				firstBody := make([]byte, recLen)
				if _, err := io.ReadFull(conn, firstBody); err != nil {
					return
				}
				// Drain optional second TLS record produced by SplitTLSRecords before replying.
				_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
				hdr2 := make([]byte, 5)
				if _, err := io.ReadFull(conn, hdr2); err == nil && hdr2[0] == 0x16 {
					remLen := int(binary.BigEndian.Uint16(hdr2[3:5]))
					if remLen > 0 && remLen <= 16384 {
						_, _ = io.ReadFull(conn, make([]byte, remLen))
					}
				}
				_ = conn.SetReadDeadline(time.Time{})
				serverHello := []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00}
				if _, err := conn.Write(serverHello); err != nil {
					return
				}
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), &seen, &mu, func() {
		_ = ln.Close()
		<-done
	}
}

func seedTestStrategies(t *testing.T, dir string, strats []desync.Strategy) {
	t.Helper()
	poolPath := filepath.Join(dir, "data", "working_desync_strategies.json")
	if err := desync.SaveStrategies(poolPath, strats); err != nil {
		t.Fatalf("SaveStrategies: %v", err)
	}
	if len(strats) > 0 {
		activePath := filepath.Join(dir, "data", "working_desync_strategy.json")
		if err := desync.SaveActiveStrategy(activePath, strats[0]); err != nil {
			t.Fatalf("SaveActiveStrategy: %v", err)
		}
	}
}

func TestDesyncStandbyStrategyFailoverAndFallback(t *testing.T) {
	testStrategies := []desync.Strategy{
		{ID: 101, Name: "DPI-Fail-Rec5", Type: 6, SplitPos: 0, TLSRecPos: 5, Score: 90, LastMeasuredMs: 10},
		{ID: 102, Name: "DPI-Fail-Rec12", Type: 6, SplitPos: 0, TLSRecPos: 12, Score: 80, LastMeasuredMs: 20},
		{ID: 103, Name: "DPI-Win-Rec20", Type: 6, SplitPos: 0, TLSRecPos: 20, Score: 70, LastMeasuredMs: 30},
	}
	clientHello := desync.GenerateFakeClientHello("www.youtube.com")

	// 1. executeDesyncOrFallback rotates from S1 -> S2 -> S3 (standby #2) without hitting overseas_fallback.
	t.Run("executeDesyncOrFallback_rotates_to_standby2", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		seedTestStrategies(t, dir, testStrategies)

		echoAddr, stopEcho := startLoopbackEchoServer(t)
		defer stopEcho()
		socksPort, overseasHits, stopBackend := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopBackend()

		dpiAddr, seenLens, seenMu, stopDPI := startLoopbackSelectiveDPIServer(t, map[int]bool{5: true, 12: true}, 20)
		defer stopDPI()

		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			{ID: "de_fb", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10},
		})
		pm.SelectBestNode("AUTO")

		rtr := NewRouter(pm, nil, nil, dir)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		clientEnd, routerEnd := net.Pipe()
		defer clientEnd.Close()

		type res struct {
			up, down int64
			ok       bool
		}
		doneCh := make(chan res, 1)
		go func() {
			u, d, ok := rtr.executeDesyncOrFallback(ctx, routerEnd, dpiAddr, "www.youtube.com", "chrome.exe", clientHello, config.Get(), func() error { return nil }, func() {})
			_ = routerEnd.Close()
			doneCh <- res{u, d, ok}
		}()

		_ = clientEnd.SetReadDeadline(time.Now().Add(3 * time.Second))
		srvHello := make([]byte, 10)
		if _, err := io.ReadFull(clientEnd, srvHello); err != nil {
			t.Fatalf("read ServerHello after standby failover: %v", err)
		}
		if srvHello[0] != 0x16 || srvHello[5] != 0x02 {
			t.Fatalf("unexpected ServerHello bytes: %x", srvHello)
		}
		assertEchoRoundtrip(t, clientEnd, "yt-standby2-ok")
		_ = clientEnd.Close()

		gotRes := <-doneCh
		if !gotRes.ok || gotRes.down == 0 {
			t.Fatalf("executeDesyncOrFallback failed: %+v", gotRes)
		}
		if overseasHits.Load() != 0 {
			t.Fatalf("expected 0 overseas hits when standby #2 succeeded, got %d", overseasHits.Load())
		}
		if active := rtr.StrategyPool().Active(); active.Name != "DPI-Win-Rec20" || active.LastMeasuredMs <= 0 {
			t.Fatalf("expected active strategy promoted to DPI-Win-Rec20 with real latency, got %+v", active)
		}
		ytStrat, _, _ := rtr.GetYouTubeStats()
		if ytStrat != "DPI-Win-Rec20" {
			t.Fatalf("expected GetYouTubeStats strategy=DPI-Win-Rec20, got %q", ytStrat)
		}
		seenMu.Lock()
		gotLens := append([]int(nil), (*seenLens)...)
		seenMu.Unlock()
		if len(gotLens) != 3 || gotLens[0] != 5 || gotLens[1] != 12 || gotLens[2] != 20 {
			t.Fatalf("expected DPI probe lengths [5, 12, 20], got %v", gotLens)
		}
	})

	// 2. executeDesyncOrFallback falls back to overseas_fallback if primary + 2 standbys all fail.
	t.Run("executeDesyncOrFallback_falls_back_after_2_standbys", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		seedTestStrategies(t, dir, testStrategies)

		echoAddr, stopEcho := startLoopbackEchoServer(t)
		defer stopEcho()
		socksPort, overseasHits, stopBackend := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopBackend()

		dpiAddr, seenLens, seenMu, stopDPI := startLoopbackSelectiveDPIServer(t, map[int]bool{5: true, 12: true, 20: true}, -1)
		defer stopDPI()

		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			{ID: "de_fb", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10},
		})
		pm.SelectBestNode("AUTO")

		rtr := NewRouter(pm, nil, nil, dir)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		clientEnd, routerEnd := net.Pipe()
		defer clientEnd.Close()

		doneCh := make(chan bool, 1)
		go func() {
			_, _, ok := rtr.executeDesyncOrFallback(ctx, routerEnd, dpiAddr, "www.youtube.com", "chrome.exe", clientHello, config.Get(), func() error { return nil }, func() {})
			_ = routerEnd.Close()
			doneCh <- ok
		}()

		// SOCKS5 backend echoes the replayed ClientHello directly from loopbackEchoServer.
		_ = clientEnd.SetReadDeadline(time.Now().Add(3 * time.Second))
		echoHello := make([]byte, len(clientHello))
		if _, err := io.ReadFull(clientEnd, echoHello); err != nil {
			t.Fatalf("read echoed ClientHello via overseas fallback: %v", err)
		}
		_ = clientEnd.Close()

		if ok := <-doneCh; !ok {
			t.Fatal("expected executeDesyncOrFallback overseas fallback to succeed")
		}
		if overseasHits.Load() != 1 {
			t.Fatalf("expected 1 overseas fallback hit after 2 standbys failed, got %d", overseasHits.Load())
		}
		seenMu.Lock()
		gotLens := append([]int(nil), (*seenLens)...)
		seenMu.Unlock()
		if len(gotLens) != 3 {
			t.Fatalf("expected exactly 3 direct desync attempts (primary + 2 standbys), got %v", gotLens)
		}
	})

	// 3. tryHealConnection in laneAutoHeal (HandleTunTarget) rotates S1 -> S2 -> S3 when OverseasEnabled=false.
	t.Run("tryHealConnection_rotates_to_standby2", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		_ = config.Update(func(c *config.AppConfig) { c.OverseasEnabled = false })
		seedTestStrategies(t, dir, testStrategies)

		echoAddr, stopEcho := startLoopbackEchoServer(t)
		defer stopEcho()
		socksPort, overseasHits, stopBackend := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopBackend()

		dpiAddr, seenLens, seenMu, stopDPI := startLoopbackSelectiveDPIServer(t, map[int]bool{5: true, 12: true}, 20)
		defer stopDPI()

		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			{ID: "de_fb", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10},
		})
		pm.SelectBestNode("AUTO")

		rtr := NewRouter(pm, nil, nil, dir)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		tunConn, err := rtr.HandleTunTarget(ctx, dpiAddr, "blocked-site.example")
		if err != nil {
			t.Fatalf("HandleTunTarget laneAutoHeal: %v", err)
		}
		defer tunConn.Close()

		if _, err := tunConn.Write(clientHello); err != nil {
			t.Fatalf("tunConn.Write: %v", err)
		}
		_ = tunConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		srvHello := make([]byte, 10)
		if _, err := io.ReadFull(tunConn, srvHello); err != nil {
			t.Fatalf("tunConn.ReadFull after standby heal: %v", err)
		}
		if srvHello[0] != 0x16 || srvHello[5] != 0x02 {
			t.Fatalf("unexpected ServerHello bytes: %x", srvHello)
		}
		assertEchoRoundtrip(t, tunConn, "tun-standby2-ok")

		if overseasHits.Load() != 0 {
			t.Fatalf("expected 0 overseas hits when tryHealConnection standby #2 succeeded, got %d", overseasHits.Load())
		}
		if active := rtr.StrategyPool().Active(); active.Name != "DPI-Win-Rec20" {
			t.Fatalf("expected StrategyPool active=DPI-Win-Rec20 after heal, got %+v", active)
		}
		seenMu.Lock()
		gotLens := append([]int(nil), (*seenLens)...)
		seenMu.Unlock()
		// Plain unsplit hello + S1(5) + S2(12) + S3(20).
		if len(gotLens) != 4 || gotLens[1] != 5 || gotLens[2] != 12 || gotLens[3] != 20 {
			t.Fatalf("expected plain + [5, 12, 20] attempts, got %v", gotLens)
		}
	})
}

func TestMaintainPoolOrWarmupAndCheckpointQuotas(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)

	var subHits atomic.Int32
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer subSrv.Close()

	// Isolate subscription fetch strictly to subSrv by blacklisting default external PriorityCountrySourceURLs.
	if err := config.Update(func(c *config.AppConfig) {
		c.SubscriptionURLs = []string{subSrv.URL}
		c.BlacklistURLs = harvester.PriorityCountrySourceURLs()
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	countries := []string{"DE", "NL", "FR", "SE", "US", "GB", "AT", "PL", "JP", "FI", "CH", "IT", "ES", "CA", "SG", "TR", "BR", "NO", "DK", "CZ", "RO", "IE", "KR", "TW", "AU"}
	trueFlag := true
	healthyNodes := make([]harvester.ProxyNode, 0, len(countries))
	for i, cc := range countries {
		n := harvester.ProxyNode{
			ID:          fmt.Sprintf("node_%s_%d", cc, i),
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        10000 + i,
			CountryCode: cc,
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      20 + i,
		}
		if i < 10 {
			v := trueFlag
			n.UDPSupported = &v
		}
		if i < 16 {
			v := trueFlag
			gv := trueFlag
			n.CFClean = &v
			n.GoogleClean = &gv
			n.AIVerified = true
		}
		healthyNodes = append(healthyNodes, n)
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes(healthyNodes)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.warmupMu.Lock()
	rtr.lastFullWarmupAt = time.Now()
	rtr.warmupMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Healthy quotas + <12m elapsed MUST skip subscription fetch completely.
	rtr.MaintainPoolOrWarmup(ctx)
	if subHits.Load() != 0 {
		t.Fatalf("expected MaintainPoolOrWarmup to skip subscription fetch when healthy, got %d hits", subHits.Load())
	}
	if rtr.IsScanning() {
		t.Fatal("expected IsScanning() == false after MaintainPoolOrWarmup")
	}

	// 2. Healthy quotas with <15 CF-clean and unprobed CFClean==nil nodes runs lightweight CF check (conc=6, <=12 nodes) without fetching subscriptions.
	partialNodes := append([]harvester.ProxyNode(nil), healthyNodes...)
	for i := 14; i < len(partialNodes); i++ {
		partialNodes[i].CFClean = nil
		partialNodes[i].AIVerified = true
	}
	pm.SetNodes(partialNodes)
	rtr.MaintainPoolOrWarmup(ctx)
	if subHits.Load() != 0 {
		t.Fatalf("expected lightweight CF maintenance to skip subscription fetch, got %d hits", subHits.Load())
	}
	for _, n := range pm.GetNodes() {
		if n.CFClean == nil {
			t.Fatalf("expected lightweight MaintainPoolOrWarmup to probe all 11 unprobed CFClean nodes, left nil on %s", n.ID)
		}
	}

	// 3. checkpointVerifiedPool preserves cached flags, skips redundant probes when quotas are met, and persists pool.
	pm.SetNodes(healthyNodes)
	poolPath := filepath.Join(dir, "data", "verified_overseas_pool.json")
	rtr.checkpointVerifiedPool(ctx, poolPath, healthyNodes, true)
	loadedPool, err := harvester.LoadVerifiedPool(poolPath)
	if err != nil || len(loadedPool) != len(healthyNodes) {
		t.Fatalf("LoadVerifiedPool after checkpoint: err=%v len=%d", err, len(loadedPool))
	}
	if loadedPool[0].UDPSupported == nil || !*loadedPool[0].UDPSupported || loadedPool[0].CFClean == nil || !*loadedPool[0].CFClean || !loadedPool[0].AIVerified {
		t.Fatalf("expected checkpointVerifiedPool to preserve capability flags on disk, got %+v", loadedPool[0])
	}

	// 4. When lastFullWarmupAt >= 12m ago, MaintainPoolOrWarmup delegates to full WarmupNodes (hits subSrv).
	rtr.warmupMu.Lock()
	rtr.lastFullWarmupAt = time.Now().Add(-13 * time.Minute)
	rtr.warmupMu.Unlock()
	warmCtx, warmCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer warmCancel()
	rtr.MaintainPoolOrWarmup(warmCtx)
	if subHits.Load() == 0 {
		t.Fatal("expected MaintainPoolOrWarmup to invoke full WarmupNodes after 12m expiry")
	}
}

func TestGetAutonomyStatsAndCleanStartStopLifecycle(t *testing.T) {
	// 1. Nil receiver safety.
	var nilRouter *Router
	dp, dt, ut, ac, dohC, sdnsC := nilRouter.GetAutonomyStats()
	if dp != 0 || dt != config.TargetDesyncPoolSize || ut != config.TargetUDPNodes || ac != 0 || dohC != 0 || sdnsC != 0 {
		t.Fatalf("nil Router.GetAutonomyStats() = (%d, %d, %d, %d, %d, %d)", dp, dt, ut, ac, dohC, sdnsC)
	}

	dir := setupIsolatedRouterConfig(t)
	// Seed full 20 strategies in working_desync_strategies.json so Start() does not dial external targets.
	strats := make([]desync.Strategy, 0, config.TargetDesyncPoolSize)
	for i := 0; i < config.TargetDesyncPoolSize; i++ {
		strats = append(strats, desync.Strategy{
			ID:             200 + i,
			Name:           fmt.Sprintf("Strat-%02d", i),
			Type:           6,
			SplitPos:       2 + (i % 4),
			TLSRecPos:      -104,
			Score:          90 - i,
			LastMeasuredMs: int64(10 + i),
		})
	}
	seedTestStrategies(t, dir, strats)

	// Local DoH + SmartDNS test server.
	dnsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, err := dns.BuildDNSResponseA(body, net.IPv4(93, 184, 216, 34), 60)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dnsSrv.Close()

	cfTrue := true
	cfFalse := false
	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_ai_ok", Protocol: "socks5", Host: "127.0.0.1", Port: 1081, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &cfTrue, UDPSupported: &cfTrue},
		{ID: "us_ai_nil", Protocol: "socks5", Host: "127.0.0.1", Port: 1082, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: nil},
		{ID: "fr_ai_cf_bad", Protocol: "socks5", Host: "127.0.0.1", Port: 1083, CountryCode: "FR", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &cfFalse},
		{ID: "hk_excluded", Protocol: "socks5", Host: "127.0.0.1", Port: 1084, CountryCode: "HK", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &cfTrue},
	})

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")

	// Before DNS probe: DoH/SmartDNS = 0 (never mocked), DesyncPool = 31 (TargetDesyncPoolSize), AIClean = 2 (DE + US).
	dp, dt, ut, ac, dohC, sdnsC = rtr.GetAutonomyStats()
	if dp != config.TargetDesyncPoolSize || dt != config.TargetDesyncPoolSize || ut != config.TargetUDPNodes || ac != 2 || dohC != 0 || sdnsC != 0 {
		t.Fatalf("unexpected pre-probe GetAutonomyStats = (%d, %d, %d, %d, %d, %d), want (%d, %d, %d, 2, 0, 0)", dp, dt, ut, ac, dohC, sdnsC, config.TargetDesyncPoolSize, config.TargetDesyncPoolSize, config.TargetUDPNodes)
	}

	dh := rtr.DNSHealth()
	dh.SetCustomSeedsForTest(
		[]dns.DNSSeedEntry{
			{URL: dnsSrv.URL + "/doh1", Name: "DoH1", Kind: "doh"},
			{URL: dnsSrv.URL + "/doh2", Name: "DoH2", Kind: "doh"},
		},
		[]dns.DNSSeedEntry{
			{URL: dnsSrv.URL + "/smart1", Name: "Smart1", Kind: "smartdns"},
		},
	)
	dh.SetIntervalsForTest(10*time.Minute, 10*time.Minute, 10*time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sum := rtr.ProbeDNSHealth(ctx)
	if sum.AliveDoHCount != 2 || sum.AliveSmartDNSCount != 1 {
		t.Fatalf("unexpected ProbeDNSHealth summary: %+v", sum)
	}

	// Verify SetPoolPath wired data/working_dns_pool.json on disk.
	dnsPoolPath := filepath.Join(dir, "data", "working_dns_pool.json")
	if _, err := os.Stat(dnsPoolPath); err != nil {
		t.Fatalf("expected working_dns_pool.json persisted via SetPoolPath: %v", err)
	}

	dp, dt, ut, ac, dohC, sdnsC = rtr.GetAutonomyStats()
	if dp != config.TargetDesyncPoolSize || dt != config.TargetDesyncPoolSize || ut != config.TargetUDPNodes || ac != 2 || dohC != 2 || sdnsC != 1 {
		t.Fatalf("unexpected GetAutonomyStats = (%d, %d, %d, %d, %d, %d), want (%d, %d, %d, 2, 2, 1)", dp, dt, ut, ac, dohC, sdnsC, config.TargetDesyncPoolSize, config.TargetDesyncPoolSize, config.TargetUDPNodes)
	}

	// Verify Start/Stop leaves zero leaked goroutines.
	rtr.StrategyPool().SetIntervalsForTest(10 * time.Minute)
	baseGoroutines := runtime.NumGoroutine()
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	if err := rtr.Start(runCtx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	if err := rtr.Stop(); err != nil {
		t.Fatalf("rtr.Stop: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+1 {
			break
		}
		runtime.Gosched()
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+2 {
		t.Fatalf("goroutine leak after Start/Stop: before=%d after=%d", baseGoroutines, after)
	}
}

func TestRouterTelegramStrictOverseasAndSmartDNSPriorityWithFallback(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.AutoSmartDNS = true
		c.SmartDNSURL = "https://smartdns.local.test/dns-query"
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	_, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPort, _ := strconv.Atoi(echoPortStr)

	overPort, overHits, stopOver := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopOver()

	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q, err := dns.ParseDNSQuestion(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var resp []byte
		if strings.Contains(q.Name, "fail-smart") {
			resp, err = dns.BuildNXDomainDNSResponse(body)
		} else {
			resp, err = dns.BuildDNSResponseA(body, net.IPv4(198, 51, 100, 1), 60)
		}
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_overseas", Protocol: "socks5", Host: "127.0.0.1", Port: overPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 12, SpeedMbps: 21.0},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	sdClient := dns.NewDoHClient(nil)
	sdClient.SetEndpoints([]string{dohSrv.URL})
	rtr.SetSmartDNSClient(sdClient)
	rtr.SetListenAddr("127.0.0.1:0")
	setMockSmartDNSDialEcho(rtr, "198.51.100.1", echoAddr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	// 1. Telegram Desktop + Telegram raw DC IP + Telegram domains ALWAYS classify to laneOverseas (never SmartDNS).
	if lane, _ := rtr.classifyTarget(config.Get(), "149.154.175.50:443", "", ""); lane != laneOverseas {
		t.Fatalf("expected Telegram DC IP 149.154.175.50 -> laneOverseas, got %s", lane)
	}
	if lane, _ := rtr.classifyTarget(config.Get(), "203.0.113.10:443", "", "Telegram.exe"); lane != laneOverseas {
		t.Fatalf("expected Telegram.exe -> laneOverseas, got %s", lane)
	}
	if lane, _ := rtr.classifyTarget(config.Get(), "203.0.113.10:443", "web.telegram.org", ""); lane != laneOverseas {
		t.Fatalf("expected web.telegram.org -> laneOverseas, got %s", lane)
	}

	// Verify Telegram DC IP dial goes strictly through overseas backend (never direct).
	tgConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "149.154.175.50", "Telegram.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp Telegram.exe failed: %v", err)
	}
	assertEchoRoundtrip(t, tgConn, "tg-strict-overseas")
	_ = tgConn.Close()
	if overHits.Load() != 1 {
		t.Fatalf("expected Telegram.exe to hit overseas SOCKS5 backend once, got %d", overHits.Load())
	}

	// 2. SmartDNS-priority target (roblox.com / Spotify.exe) routes via laneSmartDNS when OverseasEnabled=false.
	_ = config.Update(func(c *config.AppConfig) { c.OverseasEnabled = false })
	if lane, _ := rtr.classifyTarget(config.Get(), net.JoinHostPort("roblox.com", echoPortStr), "", ""); lane != laneSmartDNS {
		t.Fatalf("expected roblox.com -> laneSmartDNS when SmartDNS active & OverseasEnabled=false, got %s", lane)
	}
	if lane, _ := rtr.classifyTarget(config.Get(), "203.0.113.20:443", "", "RobloxPlayerBeta.exe"); lane != laneSmartDNS {
		t.Fatalf("expected RobloxPlayerBeta.exe -> laneSmartDNS, got %s", lane)
	}

	sdConn := dialViaSOCKS5(t, rtr.Addr(), "roblox.com", echoPort)
	assertEchoRoundtrip(t, sdConn, "roblox-via-smartdns")
	_ = sdConn.Close()
	if overHits.Load() != 1 {
		t.Fatalf("expected roblox.com to succeed via SmartDNS first (overHits still 1), got %d", overHits.Load())
	}

	// 3. When OverseasEnabled=true and SmartDNS fails (NXDOMAIN), target falls back seamlessly to Overseas proxy!
	_ = config.Update(func(c *config.AppConfig) { c.OverseasEnabled = true })
	kb.SetDomainDecision("fail-smart.example.org", "smartdns", "SmartDNS-First", "", "test", nil)
	fbConn := dialViaSOCKS5(t, rtr.Addr(), "fail-smart.example.org", echoPort)
	assertEchoRoundtrip(t, fbConn, "smartdns-fallback-overseas")
	_ = fbConn.Close()
	if overHits.Load() != 2 {
		t.Fatalf("expected SmartDNS failure to fall back to Overseas proxy (overHits=2), got %d", overHits.Load())
	}

	// 4. GetSpeedStats reflects measured >= 15 Mbps pool node count and TargetMinSpeedMbps.
	fastCnt, minTarget := rtr.GetSpeedStats()
	if fastCnt != 1 || minTarget != 15.0 {
		t.Fatalf("GetSpeedStats() = (%d, %.1f), want (1, 15.0)", fastCnt, minTarget)
	}
}

func TestRouterHedgedDialRescuesSilentlyStalledProxy(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	fastPort, fastHits, stopFast := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopFast()

	// Stalled proxy backend accepts TCP + SOCKS5 CONNECT cleanly, reads client payload, and stays silent for 2.5s.
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stalled socks5: %v", err)
	}
	defer stallLn.Close()
	go func() {
		for {
			c, err := stallLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				n, err := conn.Read(buf)
				if err != nil || n < 2 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				n, err = conn.Read(buf)
				if err != nil || n < 4 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				// Hold silently > overseasInitialReadTimeout unless peer closes early!
				time.Sleep(2500 * time.Millisecond)
			}(c)
		}
	}()
	_, stallPortStr, _ := net.SplitHostPort(stallLn.Addr().String())
	stallPort, _ := strconv.Atoi(stallPortStr)

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_stalled", Protocol: "socks5", Host: "127.0.0.1", Port: stallPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 5},
		{ID: "nl_fast_backup", Protocol: "socks5", Host: "127.0.0.1", Port: fastPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 25},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	start := time.Now()
	conn, usedNode, respBuf, err := dialOverseasAndReplayForApp(ctx, rtr, echoAddr, "chatgpt.com", "", []byte("GET / HTTP/1.1\r\n\r\n"), nil)
	elapsed := time.Since(start)
	if err != nil || conn == nil || usedNode == nil || usedNode.ID != "nl_fast_backup" || len(respBuf) == 0 {
		t.Fatalf("expected hedged dial to rescue via nl_fast_backup: node=%+v resp=%q err=%v", usedNode, string(respBuf), err)
	}
	_ = conn.Close()
	if fastHits.Load() == 0 {
		t.Fatal("expected backup SOCKS5 backend to be hit by hedged dial")
	}
	if elapsed >= 2200*time.Millisecond {
		t.Fatalf("expected hedged dial to win in <2200ms (stalled timeout 5000ms avoided), took %v", elapsed)
	}
}

func TestSelectLatencyFilteredPool300msAndFallbacks(t *testing.T) {
	setupIsolatedRouterConfig(t)

	// 1. Tier 0 (<=300ms) nodes MUST come first, missing-priority Tier 1 backups and up to 48
	// BrowserVerified/E2EVerified Tier 1/2 (301..1200ms) backup nodes are preserved, while >1200ms junk is pruned.
	var pool []harvester.ProxyNode
	fastCountries := []string{"DE", "DE", "NL", "FR", "SE", "GB", "PL", "FI"}
	for i, cc := range fastCountries {
		pool = append(pool, harvester.ProxyNode{
			ID:          fmt.Sprintf("fast_%d", i),
			Protocol:    "vless",
			Host:        fmt.Sprintf("198.51.100.%d", i+1),
			Port:        443,
			CountryCode: cc,
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      90 + i*20, // 90..230ms <= 300ms
		})
	}
	pool = append(pool,
		harvester.ProxyNode{ID: "us_tier1", Protocol: "hysteria2", Host: "203.0.113.1", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 420},
		harvester.ProxyNode{ID: "de_tier1_extra", Protocol: "socks5", Host: "203.0.113.2", Port: 1080, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 410},
		harvester.ProxyNode{ID: "pl_slow_643", Protocol: "hysteria2", Host: "203.0.113.3", Port: 443, CountryCode: "PL", IsAlive: true, E2EVerified: true, PingMs: 643},
		harvester.ProxyNode{ID: "browser_ok_backup", Protocol: "vless", Host: "203.0.113.5", Port: 443, CountryCode: "AT", IsAlive: true, BrowserVerified: true, E2EVerified: false, PingMs: 550},
		harvester.ProxyNode{ID: "us_junk_2936", Protocol: "vmess", Host: "203.0.113.4", Port: 8443, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 2936},
	)

	filtered := selectLatencyFilteredPool(pool)
	got := make(map[string]bool, len(filtered))
	for _, n := range filtered {
		got[n.ID] = true
	}
	for i := range fastCountries {
		if !got[fmt.Sprintf("fast_%d", i)] {
			t.Fatalf("expected fast_%d (<=300ms) to remain in filtered pool", i)
		}
		if filtered[i].PingMs > config.TargetMaxPingMs {
			t.Fatalf("expected Tier 0 <=300ms nodes first at idx %d, got %+v", i, filtered[i])
		}
	}
	if !got["us_tier1"] || !got["de_tier1_extra"] || !got["pl_slow_643"] || !got["browser_ok_backup"] {
		t.Fatalf("expected verified Tier 1/2 (301..1200ms) + browser_ok backup nodes preserved, got %+v", got)
	}
	if got["us_junk_2936"] {
		t.Fatalf("expected >1200ms junk node us_junk_2936 to be pruned, got %+v", got)
	}

	// 2. When >=16 tier0 <=300ms nodes exist, up to 48 BrowserVerified/E2EVerified Tier 1/2 backups + custom
	// are preserved (capped at maxVerifiedPoolSave=160) with <=300ms strictly first in sort order.
	var bigFast []harvester.ProxyNode
	for i := 0; i < 16; i++ {
		bigFast = append(bigFast, harvester.ProxyNode{
			ID: fmt.Sprintf("t0_%d", i), Protocol: "vless", Host: fmt.Sprintf("198.51.101.%d", i+1), Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 80 + i*10,
		})
	}
	for i := 0; i < 60; i++ {
		bigFast = append(bigFast, harvester.ProxyNode{
			ID: fmt.Sprintf("bw_t1_%d", i), Protocol: "vless", Host: fmt.Sprintf("198.51.103.%d", i+1), Port: 443, CountryCode: "US", IsAlive: true, BrowserVerified: true, PingMs: 400 + i*5,
		})
	}
	bigFast = append(bigFast,
		harvester.ProxyNode{ID: "custom_1", Protocol: "socks5", Host: "127.0.0.1", Port: 1080, CountryCode: "NL", SourceURL: "custom", IsAlive: true, PingMs: 450},
	)
	kept := selectLatencyFilteredPool(bigFast)
	if len(kept) != 16+maxBrowserBackupTier12Nodes+1 {
		t.Fatalf("expected 16 <=300ms + %d Tier 1/2 backups + 1 custom = %d nodes, got %d", maxBrowserBackupTier12Nodes, 16+maxBrowserBackupTier12Nodes+1, len(kept))
	}
	for i := 0; i < 16; i++ {
		if kept[i].PingMs > config.TargetMaxPingMs {
			t.Fatalf("expected first 16 nodes to be <=300ms Tier 0, got idx %d ping=%d", i, kept[i].PingMs)
		}
	}

	// 3. Zero-outage fallback preserves <3 total nodes even if >1200ms.
	tiny := []harvester.ProxyNode{{ID: "only_slow", Protocol: "vless", Host: "198.51.102.1", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 1800}}
	if out := selectLatencyFilteredPool(tiny); len(out) != 1 {
		t.Fatalf("zero-outage fallback broken: got %d", len(out))
	}
}

func TestProbeTopAntigravityAIPrioritizesFast300msCleanNodes(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)

	cfFalse := false
	cfTrue := true
	cands := []harvester.ProxyNode{
		{ID: "jp_slow_prio_2048", Protocol: "socks5", Host: "198.51.100.10", Port: 1080, CountryCode: "JP", IsAlive: true, E2EVerified: true, CFClean: &cfTrue, PingMs: 2048},
		{ID: "fi_fast_clean_220", Protocol: "vless", Host: "198.51.100.11", Port: 443, CountryCode: "FI", IsAlive: true, E2EVerified: true, CFClean: &cfTrue, PingMs: 220},
		{ID: "de_fast_dirty_180", Protocol: "vless", Host: "198.51.100.12", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &cfFalse, PingMs: 180},
	}
	pm.SetNodes(cands)

	var (
		probeMu    sync.Mutex
		probeOrder []string
	)
	cnt := rtr.probeTopAntigravityAIWithFn(context.Background(), cands, 2, time.Second, func(_ context.Context, node harvester.ProxyNode, _ checker.E2EDialFunc, _ time.Duration) error {
		probeMu.Lock()
		probeOrder = append(probeOrder, node.ID)
		probeMu.Unlock()
		return nil
	})
	if cnt != 2 || len(probeOrder) != 2 {
		t.Fatalf("expected 2 AI verified nodes, got cnt=%d order=%v", cnt, probeOrder)
	}
	if !cands[1].AIVerified {
		t.Fatalf("expected fast <=300ms CF-clean node fi_fast_clean_220 to be AI verified first, order=%v", probeOrder)
	}
	if cands[2].AIVerified {
		t.Fatalf("expected CF-dirty node de_fast_dirty_180 to stay behind fast clean & slow clean when maxNodes=2, order=%v", probeOrder)
	}
}

func TestDialOverseasAndReplayTimeoutRotatesAndClearsAntigravityAI(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	fastPort, fastHits, stopFast := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopFast()

	// Dead/hung SOCKS5 backend accepts handshake then closes/EOF after client sends payload;
	// verify non-hedged single-shot dialOnce rotates node and clears AIVerified on Antigravity targets.
	eofLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen eof socks5: %v", err)
	}
	defer eofLn.Close()
	go func() {
		for {
			c, err := eofLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				n, err := conn.Read(buf)
				if err != nil || n < 2 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				n, err = conn.Read(buf)
				if err != nil || n < 4 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				_, _ = conn.Read(buf)
			}(c)
		}
	}()
	_, eofPortStr, _ := net.SplitHostPort(eofLn.Addr().String())
	eofPort, _ := strconv.Atoi(eofPortStr)

	pm := manager.NewManager(DialPhysicalOrDirect)
	badKey := ""
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "ag_bad_eof", Protocol: "socks5", Host: "127.0.0.1", Port: eofPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 10},
		{ID: "ag_good_nl", Protocol: "socks5", Host: "127.0.0.1", Port: fastPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 25},
	})
	pm.SelectBestNode("AUTO")
	badKey = manager.NodeKey(harvester.ProxyNode{Protocol: "socks5", Host: "127.0.0.1", Port: eofPort})

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	conn, used, respBuf, err := dialOverseasAndReplayForApp(ctx, rtr, echoAddr, "cloudcode-pa.googleapis.com", "language_server.exe", []byte("GET / HTTP/1.1\r\n\r\n"), nil)
	if err != nil || conn == nil || used == nil || used.ID != "ag_good_nl" || len(respBuf) == 0 {
		t.Fatalf("expected fallback to ag_good_nl: used=%+v err=%v", used, err)
	}
	_ = conn.Close()
	if fastHits.Load() == 0 {
		t.Fatal("expected ag_good_nl to receive Antigravity request")
	}
	for _, n := range pm.GetNodes() {
		if manager.NodeKey(n) == badKey && n.AIVerified {
			t.Fatalf("expected failed Antigravity node %s to have AIVerified cleared after failure", badKey)
		}
	}
}

func TestFilterDialableNodesAmneziaWGAndDialForAntigravityEngine(t *testing.T) {
	in := []harvester.ProxyNode{
		{Protocol: "amneziawg", Transport: "udp", Host: "198.51.100.20", Port: 51820, PrivateKey: "priv1=", PublicKey: "pub1="},
		{Protocol: "wg", Transport: "", Host: "198.51.100.21", Port: 51820, UUID: "priv2=", PublicKey: "pub2="},
		{Protocol: "amneziawg", Transport: "udp", Host: "198.51.100.22", Port: 51820, PublicKey: "missing-priv"},
		{Protocol: "vless", Transport: "ws", Host: "198.51.100.23", Port: 443, UUID: "u"},
	}
	dialable := filterDialableNodes(in)
	if len(dialable) != 3 {
		t.Fatalf("expected 3 dialable nodes (2 valid AWG/WG + 1 VLESS), got %d: %+v", len(dialable), dialable)
	}

	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, hits, stopSocks := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSocks()

	echoHost, echoPortStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	echoPort, _ := strconv.Atoi(echoPortStr)

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "ag_engine_de", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 20},
	})
	pm.SelectBestNode("AUTO")
	rtr := NewRouter(pm, nil, nil, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// When initialHello is provided, DialForAntigravityEngine delivers it and prepends ServerHello/echo reply via prefixedNetConn.
	conn, egressLabel, err := rtr.DialForAntigravityEngine(ctx, echoHost, echoPort, []byte("HELLO-AI"), true)
	if err != nil || conn == nil {
		t.Fatalf("DialForAntigravityEngine failed: %v", err)
	}
	defer conn.Close()
	if !strings.Contains(egressLabel, "DE") || hits.Load() == 0 {
		t.Fatalf("expected DE egress label and hit on SOCKS5 backend, got egress=%q hits=%d", egressLabel, hits.Load())
	}

	buf := make([]byte, 32)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "HELLO-AI" {
		t.Fatalf("expected prefixed response HELLO-AI, got %q err=%v", string(buf[:n]), err)
	}
}

func TestWarmupState_NoOrangeRegressionAndBackgroundHunting(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)

	// 1. Before initial warmup completes: done=false, backgroundHunting=false.
	rtr.SetWarmupState(true, false, 20, "Проверка TCP...")
	scanning, done, prog, status := rtr.GetWarmupState()
	if !scanning || done || prog != 20 || status != "Проверка TCP..." || rtr.IsBackgroundHunting() {
		t.Fatalf("unexpected pre-ready state: scan=%v done=%v prog=%d status=%q hunt=%v", scanning, done, prog, status, rtr.IsBackgroundHunting())
	}

	// 2. Stage 1 marks done=true while scanning=true -> sets hasCompletedInitialWarmup & IsBackgroundHunting.
	rtr.SetWarmupState(true, true, 65, "Браузер готов")
	scanning, done, prog, status = rtr.GetWarmupState()
	if !scanning || !done || prog != 65 || !rtr.IsBackgroundHunting() {
		t.Fatalf("unexpected Stage 1 ready state: scan=%v done=%v prog=%d hunt=%v", scanning, done, prog, rtr.IsBackgroundHunting())
	}

	// 3. Subsequent background waves calling done=false MUST NOT regress warmupDone back to false!
	rtr.SetWarmupState(true, false, 88, "Поиск стран...")
	scanning, done, prog, status = rtr.GetWarmupState()
	if !scanning || !done || prog != 88 || status != "Поиск стран..." || !rtr.IsBackgroundHunting() {
		t.Fatalf("warmupDone regressed or hunting lost: scan=%v done=%v prog=%d status=%q hunt=%v", scanning, done, prog, status, rtr.IsBackgroundHunting())
	}

	// 4. Completion clears scanning & backgroundHunting while preserving warmupDone=true.
	rtr.SetWarmupState(false, true, 100, "Готов")
	scanning, done, prog, _ = rtr.GetWarmupState()
	if scanning || !done || prog != 100 || rtr.IsBackgroundHunting() {
		t.Fatalf("expected idle ready state, got scan=%v done=%v prog=%d hunt=%v", scanning, done, prog, rtr.IsBackgroundHunting())
	}

	// 5. Later periodic re-scan starting at done=false, progress=5 MUST keep warmupDone=true and not drop progress to 5!
	rtr.SetWarmupState(true, false, 5, "Фоновое обновление...")
	scanning, done, prog, status = rtr.GetWarmupState()
	if !scanning || !done || prog != 100 || status != "Фоновое обновление..." || !rtr.IsBackgroundHunting() {
		t.Fatalf("re-scan regressed warmupDone or progress: scan=%v done=%v prog=%d status=%q hunt=%v", scanning, done, prog, status, rtr.IsBackgroundHunting())
	}
}

func startDynamicLoopbackSOCKS5(t *testing.T) (port int, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dynamic socks5: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var g [2]byte
				if _, err := io.ReadFull(conn, g[:]); err != nil || g[0] != 0x05 {
					return
				}
				m := make([]byte, g[1])
				if _, err := io.ReadFull(conn, m); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				var dstHost string
				switch hdr[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					dstHost = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(conn, l[:]); err != nil {
						return
					}
					b := make([]byte, l[0])
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					dstHost = string(b)
				case 0x04:
					var ip [16]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					dstHost = net.IP(ip[:]).String()
				default:
					return
				}
				var p [2]byte
				if _, err := io.ReadFull(conn, p[:]); err != nil {
					return
				}
				dstPort := int(binary.BigEndian.Uint16(p[:]))
				if hdr[1] != 0x01 {
					_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				if ip := net.ParseIP(dstHost); !strings.EqualFold(dstHost, "localhost") && (ip == nil || !ip.IsLoopback()) {
					_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				up, err := net.DialTimeout("tcp", net.JoinHostPort(dstHost, strconv.Itoa(dstPort)), 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(up, conn) }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func TestStage1EarlyBrowserReadiness_WithBrowserOnlyAndNonWipeGuard(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)

	socks1, stop1 := startDynamicLoopbackSOCKS5(t)
	defer stop1()
	socks2, stop2 := startDynamicLoopbackSOCKS5(t)
	defer stop2()
	socks3, stop3 := startDynamicLoopbackSOCKS5(t)
	defer stop3()

	// Real TLS /generate_204 server + GeoIP 502 server -> forces ProbeNodesE2ELayeredTracked to produce 3 browserOnly nodes!
	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()
	certPool := x509.NewCertPool()
	certPool.AddCert(tls204.Certificate())

	failGeo502 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer failGeo502.Close()

	// Seed verified_overseas_pool.json with 3 SOCKS5 nodes on DE/NL/FR so Stage 1A probes them directly.
	poolPath := filepath.Join(dir, "data", "verified_overseas_pool.json")
	seedNodes := []harvester.ProxyNode{
		{ID: "bw_stage1_de", Protocol: "socks5", Host: "127.0.0.1", Port: socks1, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 15},
		{ID: "bw_stage1_nl", Protocol: "socks5", Host: "127.0.0.1", Port: socks2, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 25},
		{ID: "bw_stage1_fr", Protocol: "socks5", Host: "127.0.0.1", Port: socks3, CountryCode: "FR", IsAlive: true, E2EVerified: true, PingMs: 35},
	}
	if err := harvester.SaveVerifiedPool(poolPath, seedNodes); err != nil {
		t.Fatalf("SaveVerifiedPool: %v", err)
	}

	// Block Stage 2 subscription HTTP calls so Stage 2 exits fast cleanly without external network.
	emptySub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer emptySub.Close()
	if err := config.Update(func(c *config.AppConfig) {
		c.SubscriptionURLs = []string{emptySub.URL}
		c.BlacklistURLs = harvester.PriorityCountrySourceURLs()
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetE2EProbeTargets([]checker.E2EProbeTarget{{
		Addr:       tls204.Listener.Addr().String(),
		ServerName: "example.com",
		HostHeader: "example.com",
		Path:       "/generate_204",
		RootCAs:    certPool,
	}})
	pm.SetEgressProbeURLs([]string{failGeo502.URL})

	rtr := NewRouter(pm, nil, nil, dir)

	// Run WarmupNodes with Stage 1 succeeding via browserOnly (3 nodes) and verify Stage 1 publishes BrowserReady!
	ctx1, cancel1 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel1()
	rtr.warmupNodesLocked(ctx1)

	if !rtr.hasCompletedInitialWarmup.Load() {
		t.Fatal("expected hasCompletedInitialWarmup=true after Stage 1 obtained 3 browserOnly nodes")
	}
	_, done, _, _ := rtr.GetWarmupState()
	if !done {
		t.Fatal("expected warmupDone=true after Stage 1 browserOnly readiness")
	}
	browserCnt, aiCnt := rtr.GetReadinessCounts()
	if browserCnt != 3 || aiCnt != 0 {
		t.Fatalf("GetReadinessCounts() = (%d, %d), want (3, 0) for 3 BrowserVerified-only nodes", browserCnt, aiCnt)
	}
	for _, n := range pm.GetNodes() {
		if !n.BrowserVerified || n.E2EVerified {
			t.Fatalf("expected BrowserVerified=true, E2EVerified=false in pool, got %+v", n)
		}
	}

	// Now simulate a later re-scan Stage 1 where poolPath only has dead ports (0 verified, 0 browserAlive, 0 aliveCustom):
	// MUST NOT wipe the existing 3 live BrowserVerified nodes in pm!
	deadPort := getUnusedTestPort(t)
	if err := harvester.SaveVerifiedPool(poolPath, []harvester.ProxyNode{
		{ID: "dead_cached", Protocol: "socks5", Host: "127.0.0.1", Port: deadPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10},
	}); err != nil {
		t.Fatalf("SaveVerifiedPool dead: %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel2()
	rtr.warmupNodesLocked(ctx2)

	if gotBrowser, _ := rtr.GetReadinessCounts(); gotBrowser != 3 {
		t.Fatalf("expected existing 3 BrowserVerified nodes preserved when Stage 1 re-scan gets 0 working nodes, got %d", gotBrowser)
	}
	if _, doneAfter, _, _ := rtr.GetWarmupState(); !doneAfter {
		t.Fatal("expected warmupDone to remain true across failed re-scan")
	}
}

func getUnusedTestPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestCheckpointVerifiedPool_SpeedProbeSequentialAfterCapWait(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)

	var udpInFlight atomic.Int32
	var udpEndedAtNano atomic.Int64
	var speedStartedAtNano atomic.Int64
	var speedStartedWhileUDPActive atomic.Bool
	var speedHits atomic.Int32

	udpRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp relay: %v", err)
	}
	defer udpRelay.Close()
	relayPort := udpRelay.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 4096)
		for {
			n, clientAddr, rErr := udpRelay.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
				continue
			}
			targetAddr, consumed, dErr := protocols.DecodeSOCKS5Addr(buf[3:n])
			if dErr != nil {
				continue
			}
			payload := append([]byte(nil), buf[3+consumed:n]...)
			go func(cAddr *net.UDPAddr, tAddr string, req []byte) {
				udpInFlight.Add(1)
				time.Sleep(60 * time.Millisecond)
				udpEndedAtNano.Store(time.Now().UnixNano())
				udpInFlight.Add(-1)

				respPayload, bErr := dns.BuildDNSResponseA(req, net.IPv4(1, 1, 1, 1), 60)
				if bErr != nil || len(respPayload) == 0 {
					return
				}
				srcBytes, eErr := protocols.EncodeSOCKS5Addr(tAddr)
				if eErr != nil {
					return
				}
				pkt := make([]byte, 0, 3+len(srcBytes)+len(respPayload))
				pkt = append(pkt, 0x00, 0x00, 0x00)
				pkt = append(pkt, srcBytes...)
				pkt = append(pkt, respPayload...)
				_, _ = udpRelay.WriteToUDP(pkt, cAddr)
			}(clientAddr, targetAddr, payload)
		}
	}()

	benchPayload := make([]byte, 64*1024)
	benchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		speedStartedAtNano.CompareAndSwap(0, time.Now().UnixNano())
		if udpInFlight.Load() > 0 {
			speedStartedWhileUDPActive.Store(true)
		}
		speedHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(benchPayload)
	}))
	defer benchSrv.Close()

	// Mixed TCP CONNECT + UDP ASSOCIATE SOCKS5 server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var g [2]byte
				if _, err := io.ReadFull(conn, g[:]); err != nil {
					return
				}
				m := make([]byte, g[1])
				if _, err := io.ReadFull(conn, m); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				var dstHost string
				switch hdr[3] {
				case 0x01:
					var ip [4]byte
					_, _ = io.ReadFull(conn, ip[:])
					dstHost = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					_, _ = io.ReadFull(conn, l[:])
					b := make([]byte, l[0])
					_, _ = io.ReadFull(conn, b)
					dstHost = string(b)
				case 0x04:
					var ip [16]byte
					_, _ = io.ReadFull(conn, ip[:])
					dstHost = net.IP(ip[:]).String()
				default:
					return
				}
				var p [2]byte
				_, _ = io.ReadFull(conn, p[:])
				dstPort := int(binary.BigEndian.Uint16(p[:]))

				if hdr[1] == 0x03 {
					var pbuf [2]byte
					binary.BigEndian.PutUint16(pbuf[:], uint16(relayPort))
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, pbuf[0], pbuf[1]})
					var sink [32]byte
					for {
						if _, err := conn.Read(sink[:]); err != nil {
							return
						}
					}
				}
				if hdr[1] != 0x01 {
					_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				if ip := net.ParseIP(dstHost); !strings.EqualFold(dstHost, "localhost") && (ip == nil || !ip.IsLoopback()) {
					_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				up, err := net.DialTimeout("tcp", net.JoinHostPort(dstHost, strconv.Itoa(dstPort)), 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(up, conn) }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	_, customSocksPortStr, _ := net.SplitHostPort(ln.Addr().String())
	customSocksPort, _ := strconv.Atoi(customSocksPortStr)

	trueFlag := true
	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetBenchmarkURL(benchSrv.URL + "/dl")

	// Pre-mark AI, CF & Google satisfied so capWG runs ProbePoolUDP (which sleeps 60ms in UDP relay),
	// and ProbePoolSpeed runs strictly sequentially AFTER capWG.Wait() finishes without dialing live Google/Gemini.
	nodes := []harvester.ProxyNode{
		{ID: "seq_de_1", Protocol: "socks5", Host: "127.0.0.1", Port: customSocksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 25},
		{ID: "seq_nl_2", Protocol: "socks5", Host: "127.0.0.1", Port: customSocksPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 30},
		{ID: "seq_fr_3", Protocol: "socks5", Host: "127.0.0.1", Port: customSocksPort, CountryCode: "FR", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 35},
	}
	rtr := NewRouter(pm, nil, nil, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rtr.checkpointVerifiedPool(ctx, filepath.Join(dir, "data", "verified_overseas_pool.json"), nodes, false)

	if speedHits.Load() == 0 {
		t.Fatal("expected ProbePoolSpeed to run against benchSrv")
	}
	if speedStartedWhileUDPActive.Load() {
		t.Fatal("bufferbloat violation: ProbePoolSpeed started concurrently before capWG.Wait() finished UDP probes")
	}
	if udpEndedAtNano.Load() == 0 || speedStartedAtNano.Load() < udpEndedAtNano.Load() {
		t.Fatalf("expected speedStartedAt (%d) >= udpEndedAt (%d)", speedStartedAtNano.Load(), udpEndedAtNano.Load())
	}
}

func TestTriggerReplenishAsync_180sCooldownAndRecentWarmupProtection(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)

	var subHits atomic.Int32
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer subSrv.Close()
	if err := config.Update(func(c *config.AppConfig) {
		c.SubscriptionURLs = []string{subSrv.URL}
		c.BlacklistURLs = harvester.PriorityCountrySourceURLs()
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "ag_e2e_de", Protocol: "socks5", Host: "127.0.0.1", Port: getUnusedTestPort(t), CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25},
	})

	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	rtr.StrategyPool().SetIntervalsForTest(10 * time.Minute)
	rtr.DNSHealth().SetIntervalsForTest(10*time.Minute, 10*time.Minute, 10*time.Minute)
	// Seed 20 dummy strategies so Start() doesn't probe external desync targets.
	strats := make([]desync.Strategy, 0, config.TargetDesyncPoolSize)
	for i := 0; i < config.TargetDesyncPoolSize; i++ {
		strats = append(strats, desync.Strategy{ID: 300 + i, Name: fmt.Sprintf("S-%d", i), Type: 6, SplitPos: 2, Score: 90})
	}
	seedTestStrategies(t, dir, strats)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	// 1. Recent warmup (< 3 minutes ago): TriggerReplenishAsync MUST NOT re-trigger WarmupNodes / subscription fetches!
	rtr.warmupMu.Lock()
	rtr.lastFullWarmupAt = time.Now()
	rtr.warmupMu.Unlock()

	rtr.TriggerReplenishAsync()
	// Wait for the spawned replenish goroutine to finish.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && rtr.agReplenishInFlight.Load() {
		time.Sleep(15 * time.Millisecond)
	}
	if subHits.Load() != 0 {
		t.Fatalf("expected 0 subscription hits when lastFullWarmupAt < 3m ago, got %d", subHits.Load())
	}

	// 2. Second TriggerReplenishAsync within 180s cooldown MUST be debounced immediately even if lastFullWarmupAt is old.
	rtr.warmupMu.Lock()
	rtr.lastFullWarmupAt = time.Now().Add(-15 * time.Minute)
	rtr.warmupMu.Unlock()
	rtr.TriggerReplenishAsync()
	time.Sleep(50 * time.Millisecond)
	if subHits.Load() != 0 {
		t.Fatalf("expected 180s cooldown to debounce second TriggerReplenishAsync, got %d sub hits", subHits.Load())
	}

	// 3. Once >180s cooldown elapsed AND lastFullWarmupAt > 3m ago, TriggerReplenishAsync invokes MaintainPoolOrWarmup.
	rtr.agLastReplenishUnix.Store(time.Now().Unix() - 181)
	rtr.TriggerReplenishAsync()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && subHits.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if subHits.Load() == 0 {
		t.Fatal("expected TriggerReplenishAsync to run MaintainPoolOrWarmup after 180s cooldown and >3m since warmup")
	}
}

func TestV174FilterDialableLatencyTierAndProtocolRank(t *testing.T) {
	in := []harvester.ProxyNode{
		{ID: "vless_xhttp", Protocol: "vless", Transport: "xhttp", Mode: "packet-up", Host: "198.51.100.1", Port: 443},
		{ID: "vless_split", Protocol: "vless", Transport: "splithttp", Host: "198.51.100.2", Port: 443},
		{ID: "vless_httpup", Protocol: "vless", Transport: "httpupgrade", Host: "198.51.100.3", Port: 443},
		{ID: "vless_grpc", Protocol: "vless", Transport: "grpc", ServiceName: "Tun", Host: "198.51.100.4", Port: 443},
		{ID: "tuic_de", Protocol: "tuic", Transport: "udp", Host: "198.51.100.5", Port: 443},
		{ID: "anytls_nl", Protocol: "anytls", Transport: "tcp", Host: "198.51.100.6", Port: 443},
		{ID: "ss2022_aes", Protocol: "shadowsocks", Method: "2022-blake3-aes-128-gcm", Host: "198.51.100.7", Port: 8388},
		{ID: "ss2022_cc", Protocol: "shadowsocks", Method: "2022-blake3-chacha20-poly1305", Host: "198.51.100.8", Port: 8389},
		{ID: "bad_kcp", Protocol: "vless", Transport: "kcp", Host: "198.51.100.9", Port: 443},
		{ID: "bad_ss2022", Protocol: "shadowsocks", Method: "2022-blake3-aes-128-ccm", Host: "198.51.100.10", Port: 8390},
	}
	got := filterDialableNodes(in)
	gotIDs := make(map[string]bool, len(got))
	for _, n := range got {
		gotIDs[n.ID] = true
	}
	for _, want := range []string{"vless_xhttp", "vless_split", "vless_httpup", "vless_grpc", "tuic_de", "anytls_nl", "ss2022_aes", "ss2022_cc"} {
		if !gotIDs[want] {
			t.Fatalf("expected filterDialableNodes to keep %s, got %+v", want, gotIDs)
		}
	}
	for _, reject := range []string{"bad_kcp", "bad_ss2022"} {
		if gotIDs[reject] {
			t.Fatalf("expected filterDialableNodes to reject %s", reject)
		}
	}

	if routerLatencyTier(0, "tuic") != 1 || routerLatencyTier(0, "amneziawg") != 1 {
		t.Fatalf("expected unmeasured QUIC/AWG nodes at Tier 1, got tuic=%d awg=%d",
			routerLatencyTier(0, "tuic"), routerLatencyTier(0, "amneziawg"))
	}
	if routerLatencyTier(0, "vless") != 3 {
		t.Fatalf("expected unmeasured TCP vless at Tier 3, got %d", routerLatencyTier(0, "vless"))
	}

	if !(protocolReliabilityRank(in[4]) < protocolReliabilityRank(in[0]) &&
		protocolReliabilityRank(in[0]) == protocolReliabilityRank(in[5]) &&
		protocolReliabilityRank(in[5]) == protocolReliabilityRank(in[6]) &&
		protocolReliabilityRank(in[6]) < protocolReliabilityRank(harvester.ProxyNode{Protocol: "vless", Transport: "ws"}) &&
		protocolReliabilityRank(harvester.ProxyNode{Protocol: "vless", Transport: "ws"}) < protocolReliabilityRank(harvester.ProxyNode{Protocol: "https"})) {
		t.Fatalf("unexpected protocolReliabilityRank ordering")
	}
}

func TestTunLaneDesync_SkipsDuplicateAndStandbyHealsVideo(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)

	// Strategy S1 (-104, 2 TLS records) fails on DPI trap; S2 (-201 TLSRec-SNI1B, many tiny SNI records) succeeds directly!
	seedTestStrategies(t, dir, []desync.Strategy{
		{ID: 101, Name: "Trap-SNIMid", Type: 6, SplitPos: 2, TLSRecPos: -104, Score: 50, LastMeasuredMs: 10},
		{ID: 201, Name: "TLSRec-SNI1B+Split-2-d1ms", Type: 6, SplitPos: 2, SplitDelayMs: 1, TLSRecPos: -201, Score: 65, LastMeasuredMs: 25},
	})

	var (
		mu             sync.Mutex
		attemptRecNums []int
	)
	dpiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dpi: %v", err)
	}
	defer dpiLn.Close()
	go func() {
		for {
			c, aErr := dpiLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
				buf := make([]byte, 4096)
				total := 0
				for {
					n, rErr := conn.Read(buf[total:])
					total += n
					if rErr != nil || total >= 200 {
						// Drain briefly for multi-write packets
						if total > 0 {
							_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
							for total < len(buf) {
								m, e2 := conn.Read(buf[total:])
								total += m
								if e2 != nil {
									break
								}
							}
						}
						break
					}
				}
				recs := countLeadingTLSRecords(buf[:total])
				mu.Lock()
				attemptRecNums = append(attemptRecNums, recs)
				mu.Unlock()
				// Drop weak 2-record SNIMid; only allow SNI1B (>=10 records).
				if recs < 10 {
					return
				}
				_ = conn.SetReadDeadline(time.Time{})
				_, _ = conn.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00})
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, overseasHits, stopBackend := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopBackend()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_fb", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	_ = config.Update(func(c *config.AppConfig) { c.OverseasEnabled = false })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Test laneDesync (TUN path) directly on a googlevideo.com host!
	tunConn, err := rtr.HandleTunTarget(ctx, dpiLn.Addr().String(), "rr2---sn-test.googlevideo.com")
	if err != nil {
		t.Fatalf("HandleTunTarget googlevideo: %v", err)
	}
	defer tunConn.Close()

	hello := desync.GenerateFakeClientHello("rr2---sn-test.googlevideo.com")
	if _, err := tunConn.Write(hello); err != nil {
		t.Fatalf("tunConn.Write: %v", err)
	}
	_ = tunConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	srvHello := make([]byte, 10)
	if _, err := io.ReadFull(tunConn, srvHello); err != nil {
		t.Fatalf("tunConn.ReadFull after laneDesync standby heal failed: %v", err)
	}
	if srvHello[0] != 0x16 || srvHello[5] != 0x02 {
		t.Fatalf("unexpected ServerHello: %x", srvHello)
	}
	assertEchoRoundtrip(t, tunConn, "tun-lanedesync-standby-ok")

	if overseasHits.Load() != 0 {
		t.Fatalf("expected 0 overseas fallback hits when laneDesync standby succeeded, got %d", overseasHits.Load())
	}
	active := rtr.StrategyPool().Active()
	if active.Name != "TLSRec-SNI1B+Split-2-d1ms" || !active.VideoVerified {
		t.Fatalf("expected VideoVerified SNI1B promoted to Active, got %+v", active)
	}
	mu.Lock()
	attempts := append([]int(nil), attemptRecNums...)
	mu.Unlock()
	// Should NOT retry Trap-SNIMid (2 records) twice: [2 (initial), >=10 (standby)].
	if len(attempts) != 2 || attempts[0] != 2 || attempts[1] < 10 {
		t.Fatalf("expected exactly 2 attempts [2-rec Trap, >=10-rec SNI1B] without duplicate retry, got %v", attempts)
	}
}

func countLeadingTLSRecords(b []byte) int {
	cnt := 0
	pos := 0
	for pos+5 <= len(b) && b[pos] == 0x16 {
		l := int(b[pos+3])<<8 | int(b[pos+4])
		if l <= 0 || pos+5+l > len(b) {
			break
		}
		cnt++
		pos += 5 + l
	}
	return cnt
}

func TestPoolCurator_MultiCycleCooldownAndCursorProgression(t *testing.T) {
	c := newPoolCurator()
	now := time.Now()

	var nodes []harvester.ProxyNode
	for i := 0; i < 6; i++ {
		nodes = append(nodes, harvester.ProxyNode{
			ID:          fmt.Sprintf("n_%d", i),
			Protocol:    "vless",
			Host:        fmt.Sprintf("198.51.100.%d", i+10),
			Port:        443,
			CountryCode: []string{"DE", "NL", "FR", "JP", "SG", "FI"}[i],
			IsAlive:     true,
		})
	}

	// Mark first 2 failed TCP ping and node[2] failed E2E; node[3] passed E2E.
	c.MarkTCPResults(nodes[:3], nodes[2:3], now)
	if uncooled := c.FilterUncooled(nodes, now.Add(time.Second), false, 0); len(uncooled) != 4 {
		t.Fatalf("expected 4 uncooled nodes after 2 TCP fails, got %d", len(uncooled))
	}

	attempted := map[string]struct{}{
		manager.NodeKey(nodes[2]): {},
		manager.NodeKey(nodes[3]): {},
	}
	c.RecordE2EResults(attempted, []harvester.ProxyNode{nodes[3]}, nil, now)
	uncooled := c.FilterUncooled(nodes, now.Add(time.Second), false, 0)
	if len(uncooled) != 3 {
		t.Fatalf("expected 3 nodes after excluding 2 TCP fails + 1 E2E fail, got %d", len(uncooled))
	}
	for _, u := range uncooled {
		if u.ID == "n_0" || u.ID == "n_1" || u.ID == "n_2" {
			t.Fatalf("cooled failed node %s leaked into uncooled slice", u.ID)
		}
	}

	// Session-verified grace keeps nodes[3] through 1 transient failure, then evicts at failStreak=2.
	if !c.ShouldKeepExistingGrace(nodes[3]) {
		t.Fatal("expected ShouldKeepExistingGrace=true right after E2E pass")
	}
	c.RecordE2EResults(map[string]struct{}{manager.NodeKey(nodes[3]): {}}, nil, nil, now.Add(2*time.Second))
	if !c.ShouldKeepExistingGrace(nodes[3]) {
		t.Fatal("expected ShouldKeepExistingGrace=true after 1st transient failure (failStreak=1)")
	}
	c.RecordE2EResults(map[string]struct{}{manager.NodeKey(nodes[3]): {}}, nil, nil, now.Add(3*time.Second))
	if c.ShouldKeepExistingGrace(nodes[3]) {
		t.Fatal("expected ShouldKeepExistingGrace=false after 2nd consecutive failure (failStreak=2)")
	}

	// Cursor progression shifts slice deterministically to explore later items.
	off1 := c.AdvanceCursor(2)
	off2 := c.AdvanceCursor(2)
	if off1 != 0 || off2 != 2 {
		t.Fatalf("expected offsets 0 then 2, got %d then %d", off1, off2)
	}
	win1 := rotateSliceWindow(nodes, off1)
	win2 := rotateSliceWindow(nodes, off2)
	if win1[0].ID != "n_0" || win2[0].ID != "n_2" {
		t.Fatalf("expected rotated heads n_0 vs n_2, got %s vs %s", win1[0].ID, win2[0].ID)
	}

	// Feed cache honors source signature and TTL.
	srcA := []string{"https://example.com/a.txt", "https://example.com/b.txt"}
	c.StoreFeed(srcA, nodes, now)
	if got, ok := c.CachedFeed([]string{"https://example.com/b.txt", "https://example.com/a.txt"}, now.Add(time.Minute)); !ok || len(got) != len(nodes) {
		t.Fatalf("expected cache hit regardless of URL slice order, ok=%v len=%d", ok, len(got))
	}
	if _, ok := c.CachedFeed([]string{"https://example.com/c.txt"}, now.Add(time.Minute)); ok {
		t.Fatal("expected cache miss on changed source URLs")
	}
	if _, ok := c.CachedFeed(srcA, now.Add(subscriptionFeedCacheTTL+time.Second)); ok {
		t.Fatal("expected cache miss after TTL expiry")
	}
}

func TestV177CountryAccumulationGraceOpenProxyCapRareTier3AndEgressDedup(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)

	// 1. selectLatencyFilteredPool keeps 1 best rare-country Tier 3 (>1200ms) while pruning covered-country slow junk.
	var latPool []harvester.ProxyNode
	for i, cc := range []string{"DE", "NL", "FR", "SE", "US", "GB", "PL", "FI"} {
		latPool = append(latPool, harvester.ProxyNode{
			ID: fmt.Sprintf("fast_%s", cc), Protocol: "vless", Host: fmt.Sprintf("198.51.100.%d", i+1), Port: 443,
			CountryCode: cc, IsAlive: true, E2EVerified: true, PingMs: 120 + i*10,
		})
	}
	latPool = append(latPool,
		harvester.ProxyNode{ID: "us_redundant_slow", Protocol: "vmess", Host: "203.0.113.10", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 1950},
		harvester.ProxyNode{ID: "jp_rare_1550", Protocol: "vless", Host: "203.0.113.11", Port: 443, CountryCode: "JP", IsAlive: true, E2EVerified: true, PingMs: 1550},
		harvester.ProxyNode{ID: "jp_rare_slower_2200", Protocol: "trojan", Host: "203.0.113.12", Port: 443, CountryCode: "JP", IsAlive: true, E2EVerified: true, PingMs: 2200},
	)
	filtered := selectLatencyFilteredPool(latPool)
	keptIDs := make(map[string]bool, len(filtered))
	for _, n := range filtered {
		keptIDs[n.ID] = true
	}
	if !keptIDs["jp_rare_1550"] {
		t.Fatalf("expected rare uncovered country JP node jp_rare_1550 preserved, got %+v", keptIDs)
	}
	if keptIDs["us_redundant_slow"] || keptIDs["jp_rare_slower_2200"] {
		t.Fatalf("expected redundant slow US and duplicate slow JP pruned, got %+v", keptIDs)
	}

	// 2. selectDiverseVerifiedPool caps repeated identical EgressIP clusters (e.g. 5x same NAT IP in DE).
	var natHeavy []harvester.ProxyNode
	for i := 0; i < 6; i++ {
		natHeavy = append(natHeavy, harvester.ProxyNode{
			ID: fmt.Sprintf("de_same_egress_%d", i), Protocol: "shadowsocks", Host: fmt.Sprintf("198.51.100.%d", 50+i), Port: 443,
			CountryCode: "DE", EgressIP: "163.123.193.6", IsAlive: true, E2EVerified: true, PingMs: 100 + i,
		})
	}
	for i, cc := range []string{"NL", "FR", "JP", "SG", "FI"} {
		natHeavy = append(natHeavy, harvester.ProxyNode{
			ID: fmt.Sprintf("uniq_%s", cc), Protocol: "vless", Host: fmt.Sprintf("203.0.113.%d", 50+i), Port: 443,
			CountryCode: cc, EgressIP: fmt.Sprintf("203.0.113.%d", 50+i), IsAlive: true, E2EVerified: true, PingMs: 150 + i,
		})
	}
	div := selectDiverseVerifiedPool(natHeavy, len(natHeavy))
	topEgressSame := 0
	for _, n := range div[:7] {
		if n.EgressIP == "163.123.193.6" {
			topEgressSame++
		}
	}
	if topEgressSame != maxNodesPerEgressIP {
		t.Fatalf("expected max %d nodes with same EgressIP in primary slice, got %d", maxNodesPerEgressIP, topEgressSame)
	}

	// 3. sampleSubscriptionCandidates caps raw socks5/https open proxies to <=20% when encrypted tunnels exist,
	//    and selectMissingCountryCandidates ranks encrypted tunnels ahead of fast open-TCP socks5 traps.
	src := "https://example.com/mixed.txt"
	var mix []harvester.ProxyNode
	for i := 0; i < 20; i++ {
		mix = append(mix, harvester.ProxyNode{
			ID: fmt.Sprintf("open_s5_%d", i), Protocol: "socks5", Host: "198.51.100.200", Port: 1000 + i,
			CountryCode: "NL", IsAlive: true, PingMs: 30, SourceURL: src,
		})
		mix = append(mix, harvester.ProxyNode{
			ID: fmt.Sprintf("tun_vless_%d", i), Protocol: "vless", Host: "198.51.100.201", Port: 2000 + i,
			CountryCode: "NL", IsAlive: true, PingMs: 320, SourceURL: src,
		})
	}
	sampledMix := sampleSubscriptionCandidates(mix, []string{src}, 10)
	openCount := 0
	for _, n := range sampledMix {
		if isOpenProxyProto(n.Protocol) {
			openCount++
		}
	}
	if len(sampledMix) != 10 || openCount > 2 {
		t.Fatalf("expected 10 sampled nodes with <=2 (20%%) open proxies, got len=%d open=%d", len(sampledMix), openCount)
	}
	hunted := selectMissingCountryCandidates([]harvester.ProxyNode{
		{ID: "nl_fast_socks5_trap", Protocol: "socks5", Host: "198.51.100.1", Port: 1080, CountryCode: "NL", IsAlive: true, PingMs: 25},
		{ID: "nl_slow_tuic", Protocol: "tuic", Host: "198.51.100.2", Port: 443, CountryCode: "NL", IsAlive: true, PingMs: 0},
		{ID: "nl_vless_320", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "NL", IsAlive: true, PingMs: 320},
	}, nil, 3)
	if len(hunted) != 3 || hunted[2].ID != "nl_fast_socks5_trap" {
		t.Fatalf("expected encrypted tunnels ranked before open-proxy trap, got [%s, %s, %s]", hunted[0].ID, hunted[1].ID, hunted[2].ID)
	}

	// 4. End-to-end Warmup Stage 1A grace test: session-verified NL country survives 1 transient failure
	//    between cycles (SafeMergePool + graceVerified), and only drops after 2nd consecutive failure.
	socksDE, stopDE := startDynamicLoopbackSOCKS5(t)
	defer stopDE()
	socksFR, stopFR := startDynamicLoopbackSOCKS5(t)
	defer stopFR()
	socksUS, stopUS := startDynamicLoopbackSOCKS5(t)
	defer stopUS()
	socksNL, stopNL := startDynamicLoopbackSOCKS5(t)
	defer stopNL()

	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()
	certPool := x509.NewCertPool()
	certPool.AddCert(tls204.Certificate())

	geoOk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"198.51.100.99","countryCode":"DE"}`))
	}))
	defer geoOk.Close()

	emptySub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer emptySub.Close()
	if err := config.Update(func(c *config.AppConfig) {
		c.SubscriptionURLs = []string{emptySub.URL}
		c.BlacklistURLs = harvester.PriorityCountrySourceURLs()
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	var dropNL atomic.Bool
	flakeyNLLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen flakey NL: %v", err)
	}
	defer flakeyNLLn.Close()
	flakeyNLPort := flakeyNLLn.Addr().(*net.TCPAddr).Port
	nlAddr := fmt.Sprintf("127.0.0.1:%d", socksNL)
	go func() {
		for {
			c, aErr := flakeyNLLn.Accept()
			if aErr != nil {
				return
			}
			if dropNL.Load() {
				_ = c.Close()
				continue
			}
			go func(in net.Conn) {
				defer in.Close()
				out, dErr := net.DialTimeout("tcp", nlAddr, time.Second)
				if dErr != nil {
					return
				}
				defer out.Close()
				go io.Copy(out, in)
				_, _ = io.Copy(in, out)
			}(c)
		}
	}()

	seedNodes := []harvester.ProxyNode{
		{ID: "node_de", Protocol: "socks5", Host: "127.0.0.1", Port: socksDE, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10},
		{ID: "node_fr", Protocol: "socks5", Host: "127.0.0.1", Port: socksFR, CountryCode: "FR", IsAlive: true, E2EVerified: true, PingMs: 15},
		{ID: "node_us", Protocol: "socks5", Host: "127.0.0.1", Port: socksUS, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 20},
		{ID: "node_nl_grace", Protocol: "socks5", Host: "127.0.0.1", Port: flakeyNLPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 25},
	}
	poolPath := filepath.Join(dir, "data", "verified_overseas_pool.json")
	if err := harvester.SaveVerifiedPool(poolPath, seedNodes); err != nil {
		t.Fatalf("SaveVerifiedPool: %v", err)
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetE2EProbeTargets([]checker.E2EProbeTarget{{
		Addr: tls204.Listener.Addr().String(), ServerName: "example.com", HostHeader: "example.com", Path: "/generate_204", RootCAs: certPool,
	}})
	pm.SetEgressProbeURLs([]string{geoOk.URL})
	rtr := NewRouter(pm, nil, nil, dir)

	// Cycle 1: all 4 nodes verified and recorded in sessionVerified.
	ctx1, c1 := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	rtr.warmupNodesLocked(ctx1)
	c1()
	if got := len(filterE2EVerifiedNodes(pm.GetNodes())); got != 4 {
		t.Fatalf("Cycle 1 expected 4 verified nodes, got %d", got)
	}

	// Cycle 2: NL fails Stage 1A once -> must remain preserved via graceVerified (failStreak=1)!
	dropNL.Store(true)
	ctx2, c2 := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	rtr.warmupNodesLocked(ctx2)
	c2()
	hasNLAfterGrace := false
	for _, n := range filterE2EVerifiedNodes(pm.GetNodes()) {
		if n.ID == "node_nl_grace" {
			hasNLAfterGrace = true
		}
	}
	if !hasNLAfterGrace {
		t.Fatalf("expected node_nl_grace preserved across 1st transient failure, got %+v", pm.GetNodes())
	}

	// Cycle 3: NL fails Stage 1A a 2nd consecutive time -> must be evicted cleanly (failStreak=2)!
	ctx3, c3 := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	rtr.warmupNodesLocked(ctx3)
	c3()
	for _, n := range filterE2EVerifiedNodes(pm.GetNodes()) {
		if n.ID == "node_nl_grace" {
			t.Fatalf("expected node_nl_grace evicted after 2nd consecutive failure, still present: %+v", n)
		}
	}

	// Cycle 4 & 5: Verify closed-port TCP-dead session-verified node survives 1 TCP fail (failStreak=1),
	// and is evicted on the 2nd consecutive TCP failure (failStreak=2), preventing zombie retention!
	_ = stopUS
	stopUS() // closes US listener completely -> TCP SYN connection refused!
	ctx4, c4 := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	rtr.warmupNodesLocked(ctx4)
	c4()
	hasUSAfterFirstTCPFail := false
	for _, n := range filterE2EVerifiedNodes(pm.GetNodes()) {
		if n.ID == "node_us" {
			hasUSAfterFirstTCPFail = true
		}
	}
	if !hasUSAfterFirstTCPFail {
		t.Fatalf("expected node_us preserved after 1st transient TCP miss (failStreak=1), got %+v", pm.GetNodes())
	}

	ctx5, c5 := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	rtr.warmupNodesLocked(ctx5)
	c5()
	for _, n := range filterE2EVerifiedNodes(pm.GetNodes()) {
		if n.ID == "node_us" {
			t.Fatalf("expected TCP-dead node_us evicted after 2nd consecutive TCP failure (failStreak=2), still present: %+v", n)
		}
	}

	// Verify uppercase custom ID keys match case-insensitively in poolCurator!
	upperNode := harvester.ProxyNode{ID: "UPPER_CASE_ID_1", Protocol: "vless", Host: "198.51.100.77", Port: 443, CountryCode: "FI", IsAlive: true}
	rtr.ensureCurator().RecordE2EResults(map[string]struct{}{"upper_case_id_1": {}}, nil, nil, time.Now())
	if uncooled := rtr.ensureCurator().FilterUncooled([]harvester.ProxyNode{upperNode}, time.Now().Add(time.Second), false, 0); len(uncooled) != 0 {
		t.Fatalf("expected lowercase attempted key to match uppercase ID node in FilterUncooled, got %+v", uncooled)
	}
}

func TestShortsRoutingQUICBypassAndVideoDesyncCooldown(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	rtr := NewRouter(nil, nil, nil, dir)
	cfg := config.Get()
	cfg.MasterEnabled = true
	cfg.YouTubeDesync = true
	cfg.OverseasEnabled = true
	cfg.SmartAutoDetect = true

	noOverCfg := cfg
	noOverCfg.OverseasEnabled = false

	// With OverseasEnabled=true, ALL YouTube Shorts/CDN/beacon/account hosts hide IP via laneOverseas.
	// With OverseasEnabled=false (desync accelerator mode), Shorts CDN/avatar/beacon hosts use laneDesync.
	kb.RecordSuccess("youtube.googleapis.com", "overseas", "vless", "DE")
	kb.RecordSuccess("beacons2.gvt2.com", "overseas", "vless", "NL")
	kb.RecordSuccess("lh3.googleusercontent.com", "overseas", "vless", "DE")
	for _, ytHost := range []string{
		"rr1---sn-aj5go5-53.c.youtube.com",
		"rr5---sn-5goeen7y.c.youtube.com",
		"yt3.googleusercontent.com",
		"jnn-pa.googleapis.com",
		"youtube.googleapis.com",
		"redirector.gvt1.com",
		"beacons.gcp.gvt2.com",
		"beacons2.gvt2.com",
		"beacons5.gvt3.com",
	} {
		laneMaxSpeed, clean := rtr.classifyTarget(cfg, net.JoinHostPort(ytHost, "443"), ytHost, "chrome.exe")
		if laneMaxSpeed != laneDesync || clean != ytHost {
			t.Fatalf("max-speed classifyTarget(%q) = (%v, %q), want (laneDesync, %q)", ytHost, laneMaxSpeed, clean, ytHost)
		}
		laneNoDesyncCfg := cfg
		laneNoDesyncCfg.YouTubeDesync = false
		if laneOff, _ := rtr.classifyTarget(laneNoDesyncCfg, net.JoinHostPort(ytHost, "443"), ytHost, "chrome.exe"); laneOff != laneOverseas {
			t.Fatalf("YouTubeDesync=false classifyTarget(%q) = %v, want laneOverseas", ytHost, laneOff)
		}
		if !rtr.TunShouldBypassUDP("173.194.151.65:443", ytHost) {
			t.Fatalf("expected TunShouldBypassUDP(%q) == true so QUIC UDP:443 falls back to TCP desync", ytHost)
		}
	}

	if lane, _ := rtr.classifyTarget(cfg, "accounts.youtube.com:443", "accounts.youtube.com", "chrome.exe"); lane != laneOverseas {
		t.Fatalf("expected accounts.youtube.com to stay laneOverseas, got %v", lane)
	}
	if lane, _ := rtr.classifyTarget(cfg, "lh3.googleusercontent.com:443", "lh3.googleusercontent.com", "chrome.exe"); lane != laneOverseas {
		t.Fatalf("expected lh3.googleusercontent.com to stay laneOverseas, got %v", lane)
	}

	// Verify TUN IP fallback translates RU GGC IP into domain:port for overseas egress.
	if got := overseasDialAddrForTarget("74.125.4.227:443", "rr3---sn-ajaig5-5g.googlevideo.com"); got != "rr3---sn-ajaig5-5g.googlevideo.com:443" {
		t.Fatalf("overseasDialAddrForTarget(googlevideo IP) = %q", got)
	}
	if got := overseasDialAddrForTarget("173.194.151.65:443", "rr1---sn-aj5go5-53.c.youtube.com"); got != "rr1---sn-aj5go5-53.c.youtube.com:443" {
		t.Fatalf("overseasDialAddrForTarget(c.youtube.com IP) = %q", got)
	}
	if got := overseasDialAddrForTarget("1.2.3.4:443", "example.com"); got != "1.2.3.4:443" {
		t.Fatalf("non-YouTube IP should stay unchanged, got %q", got)
	}

	// Verify per-shard video desync cooldown activates ONLY on streaming shards, clears on success, and never locks web hosts.
	shard := "rr3---sn-ajaig5-5g.googlevideo.com"
	if rtr.isVideoDesyncInCooldown(shard) {
		t.Fatalf("did not expect initial cooldown for %s", shard)
	}
	rtr.recordVideoDesyncFailure(shard)
	if !rtr.isVideoDesyncInCooldown(shard) {
		t.Fatalf("expected cooldown active for failing shard %s", shard)
	}
	rtr.clearVideoDesyncCooldown(shard)
	if rtr.isVideoDesyncInCooldown(shard) {
		t.Fatalf("expected cooldown cleared after success for %s", shard)
	}
	cShard := "rr1---sn-aj5go5-53.c.youtube.com"
	rtr.recordVideoDesyncFailure(cShard)
	if !rtr.isVideoDesyncInCooldown(cShard) {
		t.Fatalf("expected cooldown active for Shorts shard %s", cShard)
	}
	rtr.recordVideoDesyncFailure("www.youtube.com")
	if rtr.isVideoDesyncInCooldown("www.youtube.com") {
		t.Fatal("www.youtube.com web portal must never be bypassed by video shard cooldown")
	}
}

func startLoopbackSOCKS5EOFFailBackend(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5 eof backend: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				reqHdr := make([]byte, 4)
				if _, err := io.ReadFull(conn, reqHdr); err != nil || reqHdr[1] != 0x01 {
					return
				}
				switch reqHdr[3] {
				case 0x01:
					if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
						return
					}
				case 0x03:
					lb := make([]byte, 1)
					if _, err := io.ReadFull(conn, lb); err != nil {
						return
					}
					if _, err := io.ReadFull(conn, make([]byte, int(lb[0]))); err != nil {
						return
					}
				case 0x04:
					if _, err := io.ReadFull(conn, make([]byte, 16)); err != nil {
						return
					}
				default:
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
					return
				}
				// Accept SOCKS5 CONNECT cleanly, read initial payload, then close with zero server bytes (EOF).
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				buf := make([]byte, 512)
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				_, _ = conn.Read(buf)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() {
		_ = ln.Close()
		<-done
	}
}

func TestRouterGetLaneHealthSnapshotAndStreaks(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, _, stopSocks := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSocks()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPort, _ := strconv.Atoi(echoPortStr)

	eofPorts := make([]int, 32)
	for i := range eofPorts {
		p, stopEOF := startLoopbackSOCKS5EOFFailBackend(t)
		defer stopEOF()
		eofPorts[i] = p
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)

	// 1. MasterDisabled -> false, false, false, "Выключено"
	if err := config.Update(func(c *config.AppConfig) { c.MasterEnabled = false }); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	bOK, aiOK, agOK, reason := rtr.GetLaneHealthSnapshot()
	if bOK || aiOK || agOK || reason != "Выключено" {
		t.Fatalf("MasterDisabled snapshot = (%v, %v, %v, %q)", bOK, aiOK, agOK, reason)
	}

	// 2. MasterEnabled + OverseasEnabled with zero active node -> false, false, false, "Нет активного зарубежного шлюза"
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	bOK, aiOK, agOK, reason = rtr.GetLaneHealthSnapshot()
	if bOK || aiOK || agOK || reason != "Нет активного зарубежного шлюза" {
		t.Fatalf("no-active-node snapshot = (%v, %v, %v, %q)", bOK, aiOK, agOK, reason)
	}

	// 3. Real upstream EOF failures across AG, AI, and general Browser overseas lanes while active gateway remains present.
	buildEOFPool := func() []harvester.ProxyNode {
		nodes := make([]harvester.ProxyNode, 0, len(eofPorts))
		for i, p := range eofPorts {
			nodes = append(nodes, harvester.ProxyNode{
				ID: fmt.Sprintf("de_eof_%d", i), Protocol: "socks5", Host: "127.0.0.1", Port: p,
				CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 10 + i,
			})
		}
		return nodes
	}

	pm.SetNodes(buildEOFPool())
	pm.SelectBestNode("AUTO")
	bOK, aiOK, agOK, reason = rtr.GetLaneHealthSnapshot()
	if !bOK || !aiOK || !agOK || reason != "" {
		t.Fatalf("healthy initial snapshot = (%v, %v, %v, %q), want all true", bOK, aiOK, agOK, reason)
	}

	// 3a. Clean context cancellation must NOT count as lane failure.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	_, _, _ = rtr.DialForAntigravityEngine(canceledCtx, "daily-cloudcode-pa.sandbox.googleapis.com", 443, []byte("HELLO"), true)
	if rtr.agConsecFails.Load() != 0 {
		t.Fatalf("expected context.Canceled not to increment agConsecFails, got %d", rtr.agConsecFails.Load())
	}

	// 3b. 2 real Antigravity EOF failures -> agOK=false with exact AG reason while browserOK & aiOK remain true.
	for i := 0; i < 2; i++ {
		dCtx, dCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _, _ = rtr.DialForAntigravityEngine(dCtx, "daily-cloudcode-pa.sandbox.googleapis.com", 443, []byte("HELLO"), true)
		dCancel()
	}
	bOK, aiOK, agOK, reason = rtr.GetLaneHealthSnapshot()
	if !bOK || !aiOK || agOK || reason != "Antigravity: перебор узла (CloudCode/Auth)" {
		t.Fatalf("after 2 AG fails snapshot = (%v, %v, %v, %q)", bOK, aiOK, agOK, reason)
	}

	// 3c. Reset pool and trigger 2 real AI failures via SOCKS5 proxy routeStream (chatgpt.com) -> aiOK=false.
	pm.SetNodes(buildEOFPool())
	pm.SelectBestNode("AUTO")
	rtr.agConsecFails.Store(0)
	rtr.SetListenAddr("127.0.0.1:0")
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	if err := rtr.Start(runCtx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	for i := 0; i < 2; i++ {
		c := dialViaSOCKS5(t, rtr.Addr(), "chatgpt.com", 443)
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: chatgpt.com\r\n\r\n")
		_, _ = io.ReadAll(c)
		_ = c.Close()
	}
	aiDeadline := time.Now().Add(time.Second)
	for time.Now().Before(aiDeadline) && rtr.aiConsecFails.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	bOK, aiOK, agOK, reason = rtr.GetLaneHealthSnapshot()
	if !bOK || aiOK || !agOK || reason != "ИИ-сервисы недоступны — подбор чистого узла" {
		t.Fatalf("after 2 AI fails snapshot = (%v, %v, %v, %q)", bOK, aiOK, agOK, reason)
	}

	// 3d. Reset pool and trigger 3 real Overseas browser failures (vercel.com) -> browserOK=false.
	pm.SetNodes(buildEOFPool())
	pm.SelectBestNode("AUTO")
	rtr.aiConsecFails.Store(0)
	for i := 0; i < 3; i++ {
		c := dialViaSOCKS5(t, rtr.Addr(), "vercel.com", 443)
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: vercel.com\r\n\r\n")
		_, _ = io.ReadAll(c)
		_ = c.Close()
	}
	brDeadline := time.Now().Add(time.Second)
	for time.Now().Before(brDeadline) && rtr.overseasConsecFails.Load() < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	bOK, aiOK, agOK, reason = rtr.GetLaneHealthSnapshot()
	if bOK || !aiOK || !agOK || reason != "Шлюзы перебираются после сбоев" {
		t.Fatalf("after 3 overseas fails snapshot = (%v, %v, %v, %q)", bOK, aiOK, agOK, reason)
	}

	// 4. Mark all three lanes unhealthy simultaneously, then verify real byte delivery on each resets it to true!
	rtr.agConsecFails.Store(2)
	rtr.aiConsecFails.Store(2)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "live_de", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 10},
	})
	pm.SelectBestNode("AUTO")

	// Recover Antigravity streak via DialForAntigravityEngine.
	agConn, _, err := rtr.DialForAntigravityEngine(runCtx, echoHost, echoPort, []byte("AG-OK"), true)
	if err != nil {
		t.Fatalf("DialForAntigravityEngine recovery failed: %v", err)
	}
	_ = agConn.Close()
	if rtr.agConsecFails.Load() != 0 {
		t.Fatalf("expected agConsecFails reset to 0, got %d", rtr.agConsecFails.Load())
	}

	// Recover AI streak via HandleTunTargetForApp (chatgpt.com) with real echo bytes.
	aiConn, err := rtr.HandleTunTargetForApp(runCtx, echoAddr, "chatgpt.com", "chrome.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp chatgpt.com failed: %v", err)
	}
	assertEchoRoundtrip(t, aiConn, "ai-bytes-ok")
	_ = aiConn.Close()
	if rtr.aiConsecFails.Load() != 0 {
		t.Fatalf("expected aiConsecFails reset to 0, got %d", rtr.aiConsecFails.Load())
	}

	// Recover Browser overseas streak via proxy routeStream (vercel.com).
	brConn := dialViaSOCKS5(t, rtr.Addr(), "vercel.com", 443)
	assertEchoRoundtrip(t, brConn, "browser-bytes-ok")
	_ = brConn.Close()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && rtr.overseasConsecFails.Load() != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	bOK, aiOK, agOK, reason = rtr.GetLaneHealthSnapshot()
	if !bOK || !aiOK || !agOK || reason != "" {
		t.Fatalf("expected full recovery (true, true, true, \"\"), got (%v, %v, %v, %q)", bOK, aiOK, agOK, reason)
	}
}

func TestTunDialUDPTarget_NoDirectLeakOnOverseasAndForeignQUIC(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, echoHits, stopEcho := startLoopbackUDPEchoServer(t)
	defer stopEcho()

	falseFlag := false
	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_tcp_only", Protocol: "socks5", Host: "127.0.0.1", Port: getUnusedTestPort(t), CountryCode: "DE", IsAlive: true, E2EVerified: true, UDPSupported: &falseFlag, PingMs: 15},
	})
	pm.SelectBestNode("AUTO")
	rtr := NewRouter(pm, nil, nil, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// All overseas AI domains and foreign/raw-IP QUIC :443 flows MUST fail cleanly without direct ISP fallback!
	for _, tc := range []struct {
		dst    string
		domain string
		app    string
	}{
		{"104.18.32.47:443", "chatgpt.com", "chrome.exe"},
		{"172.217.114.4:443", "gemini.google.com", "chrome.exe"},
		{"172.217.114.4:443", "www.google.com", "chrome.exe"},
		{"172.217.114.4:443", "", "chrome.exe"},
		{"34.120.10.20:8443", "daily-cloudcode-pa.sandbox.googleapis.com", "antigravity.exe"},
	} {
		start := time.Now()
		pc, err := rtr.TunDialUDPTargetForApp(ctx, tc.dst, tc.domain, tc.app)
		if err == nil || pc != nil {
			if pc != nil {
				_ = pc.Close()
			}
			t.Fatalf("expected UDP dial without relay to fail cleanly (no direct RU leak) for dst=%s domain=%q app=%q", tc.dst, tc.domain, tc.app)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("expected fast rejection without relay for %s (%q), took %v", tc.dst, tc.domain, elapsed)
		}
	}

	// Direct LAN / Russian targets MUST still dial direct UDP cleanly.
	directPC, err := rtr.TunDialUDPTargetForApp(ctx, echoAddr, "", "chrome.exe")
	if err != nil {
		t.Fatalf("expected direct LAN UDP to succeed, got %v", err)
	}
	if _, err := directPC.WriteTo([]byte("direct-lan-ok"), protocols.TargetAddr(echoAddr)); err != nil {
		_ = directPC.Close()
		t.Fatalf("directPC WriteTo: %v", err)
	}
	_ = directPC.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, _, err := directPC.ReadFrom(buf)
	_ = directPC.Close()
	if err != nil || string(buf[:n]) != "direct-lan-ok" || echoHits.Load() != 1 {
		t.Fatalf("direct LAN UDP failed: n=%d err=%v hits=%d", n, err, echoHits.Load())
	}
}

func TestOverseasTimeout2000msHedge500msAndAntigravitySandboxClassify(t *testing.T) {
	if overseasInitialReadTimeout != 2000*time.Millisecond {
		t.Fatalf("overseasInitialReadTimeout = %v, want 2000ms", overseasInitialReadTimeout)
	}
	if videoDesyncFailThreshold != 1 {
		t.Fatalf("videoDesyncFailThreshold = %d, want 1", videoDesyncFailThreshold)
	}

	dir := setupIsolatedRouterConfig(t)
	rtr := NewRouter(nil, nil, nil, dir)
	cfg := config.Get()

	// Verify sandbox CloudCode & Antigravity Cloud Run updater domains classify to laneOverseas & isAntigravityTarget.
	for _, agHost := range []string{
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"antigravity-auto-updater-974169037036.us-central1.run.app",
		"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
	} {
		if !isAntigravityTarget(agHost, "") {
			t.Fatalf("expected isAntigravityTarget(%q) == true", agHost)
		}
		lane, clean := rtr.classifyTarget(cfg, net.JoinHostPort(agHost, "443"), agHost, "")
		if lane != laneOverseas || clean != agHost {
			t.Fatalf("classifyTarget(%q) = (%v, %q), want (laneOverseas, %q)", agHost, lane, clean, agHost)
		}
	}

	// Verify overseasFirstWriteConn rescues a silently stalled primary node within ~2500ms (2000ms read timeout + 500ms/fast failover)
	// and rotates the failed node immediately in ProtocolManager and poolCurator.
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	fastPort, fastHits, stopFast := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopFast()

	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stall: %v", err)
	}
	defer stallLn.Close()
	go func() {
		for {
			c, aErr := stallLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				if _, rErr := conn.Read(buf); rErr != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				if _, rErr := conn.Read(buf); rErr != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				time.Sleep(4 * time.Second)
			}(c)
		}
	}()
	stallPort := stallLn.Addr().(*net.TCPAddr).Port

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_silent_stall", Protocol: "socks5", Host: "127.0.0.1", Port: stallPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 5},
		{ID: "nl_fast_ok", Protocol: "socks5", Host: "127.0.0.1", Port: fastPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 25},
	})
	pm.SelectBestNode("AUTO")
	rtr2 := NewRouter(pm, nil, nil, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tunConn, err := rtr2.HandleTunTargetForApp(ctx, echoAddr, "chatgpt.com", "chrome.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp: %v", err)
	}
	defer tunConn.Close()

	start := time.Now()
	if _, err := io.WriteString(tunConn, "GET / HTTP/1.1\r\nHost: chatgpt.com\r\n\r\n"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	resp := make([]byte, 64)
	_ = tunConn.SetReadDeadline(time.Now().Add(4 * time.Second))
	n, err := tunConn.Read(resp)
	elapsed := time.Since(start)
	if err != nil || n == 0 || !strings.Contains(string(resp[:n]), "GET / HTTP/1.1") {
		t.Fatalf("expected silent-stall rescue response, got n=%d err=%v data=%q", n, err, string(resp[:n]))
	}
	if fastHits.Load() == 0 {
		t.Fatal("expected backup SOCKS5 node nl_fast_ok to be hit after 2000ms first-read timeout")
	}
	if elapsed >= 3200*time.Millisecond {
		t.Fatalf("expected 2000ms timeout + fast rescue in <3200ms, took %v", elapsed)
	}
	if active := pm.GetActiveNode(); active == nil || active.ID != "nl_fast_ok" {
		t.Fatalf("expected active node rotated to nl_fast_ok, got %+v", active)
	}
}

func TestSelectDiverseVerifiedPool_SpeedAndCuratorPreserveScarceCountries(t *testing.T) {
	c := newPoolCurator()
	now := time.Now()

	badDE := harvester.ProxyNode{ID: "de_bad", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 20, SpeedMbps: 30.0}
	unmeasuredDE := harvester.ProxyNode{ID: "de_unmeasured", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 30, SpeedMbps: 0}
	fastDE := harvester.ProxyNode{ID: "de_fast", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 45, SpeedMbps: 24.5}
	scarceBR := harvester.ProxyNode{ID: "br_scarce", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "BR", IsAlive: true, E2EVerified: true, PingMs: 190, SpeedMbps: 0}

	c.RecordRuntimeFailure(badDE, now)
	c.RecordRuntimeFailure(badDE, now.Add(time.Second))
	c.RecordRuntimeFailure(scarceBR, now)
	c.RecordRuntimeFailure(scarceBR, now.Add(time.Second))

	curated := c.PrioritizeHealthyVerified([]harvester.ProxyNode{badDE, unmeasuredDE, fastDE, scarceBR}, now.Add(2*time.Second))
	diverse := selectDiverseVerifiedPool(curated, 10)

	ids := make(map[string]bool, len(diverse))
	for _, n := range diverse {
		ids[n.ID] = true
	}
	if ids["de_bad"] {
		t.Fatalf("expected repeatedly failing de_bad dropped when healthy DE exists, got %+v", diverse)
	}
	if !ids["br_scarce"] {
		t.Fatalf("expected scarce country br_scarce preserved even when cooled, got %+v", diverse)
	}
	if diverse[0].ID != "de_fast" {
		t.Fatalf("expected measured fast node de_fast (24.5 Mbps) prioritized ahead of unmeasured de_unmeasured, got %s", diverse[0].ID)
	}
}

func TestDesyncFirstWriteConn_ReadBeforeWriteStaleHelloRaceHeal(t *testing.T) {
	testStrategies := []desync.Strategy{
		{ID: 101, Name: "DPI-Fail-Rec5", Type: 6, SplitPos: 0, TLSRecPos: 5, Score: 90, LastMeasuredMs: 10},
		{ID: 103, Name: "DPI-Win-Rec20", Type: 6, SplitPos: 0, TLSRecPos: 20, Score: 80, LastMeasuredMs: 20},
	}

	t.Run("rst_eof_read_before_write", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		seedTestStrategies(t, dir, testStrategies)

		dpiAddr, seenLens, seenMu, stopDPI := startLoopbackSelectiveDPIServer(t, map[int]bool{5: true}, 20)
		defer stopDPI()

		rtr := NewRouter(nil, nil, nil, dir)
		rtr.StrategyPool().SetIntervalsForTest(10 * time.Minute)

		rawConn, err := net.DialTimeout("tcp", dpiAddr, time.Second)
		if err != nil {
			t.Fatalf("dial DPI server: %v", err)
		}
		dc := newDesyncFirstWriteConn(rawConn, rtr.getStrategy(config.Get()), rtr, dpiAddr, "rr1---sn-race.googlevideo.com", true, true, true)
		defer dc.Close()

		type readRes struct {
			data []byte
			err  error
		}
		readStarted := make(chan struct{})
		readDone := make(chan readRes, 1)
		go func() {
			buf := make([]byte, 64)
			close(readStarted)
			n, rErr := dc.Read(buf)
			readDone <- readRes{data: append([]byte(nil), buf[:n]...), err: rErr}
		}()

		<-readStarted
		time.Sleep(35 * time.Millisecond)

		hello := desync.GenerateFakeClientHello("rr1---sn-race.googlevideo.com")
		if _, err := dc.Write(hello); err != nil {
			t.Fatalf("dc.Write: %v", err)
		}

		select {
		case res := <-readDone:
			if res.err != nil || len(res.data) < 6 || res.data[0] != 0x16 || res.data[5] != 0x02 {
				t.Fatalf("expected healed TLS ServerHello after Read-before-Write race, got len=%d err=%v data=%x", len(res.data), res.err, res.data)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for desyncFirstWriteConn.Read to heal")
		}

		if !dc.wasHealed() || dc.wasHealedViaOverseas() {
			t.Fatalf("expected healed=true via desync standby (not overseas), got healed=%v overseas=%v", dc.wasHealed(), dc.wasHealedViaOverseas())
		}
		assertEchoRoundtrip(t, dc, "desync-race-heal-ok")

		seenMu.Lock()
		gotLens := append([]int(nil), (*seenLens)...)
		seenMu.Unlock()
		if len(gotLens) != 2 || gotLens[0] != 5 || gotLens[1] != 20 {
			t.Fatalf("expected DPI attempts [5, 20], got %v", gotLens)
		}
	})

	t.Run("silent_drop_read_before_write_850ms", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		seedTestStrategies(t, dir, testStrategies)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen blackhole server: %v", err)
		}
		defer ln.Close()

		var attempts atomic.Int32
		go func() {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				idx := attempts.Add(1)
				go func(conn net.Conn, attempt int32) {
					defer conn.Close()
					hdr := make([]byte, 5)
					if _, rErr := io.ReadFull(conn, hdr); rErr != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					if recLen > 0 && recLen <= 16384 {
						_, _ = io.ReadFull(conn, make([]byte, recLen))
					}
					if attempt == 1 {
						// Silent TSPU drop: hold connection without replying.
						time.Sleep(3 * time.Second)
						return
					}
					_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
					hdr2 := make([]byte, 5)
					if _, rErr := io.ReadFull(conn, hdr2); rErr == nil && hdr2[0] == 0x16 {
						rem := int(binary.BigEndian.Uint16(hdr2[3:5]))
						if rem > 0 && rem <= 16384 {
							_, _ = io.ReadFull(conn, make([]byte, rem))
						}
					}
					_ = conn.SetReadDeadline(time.Time{})
					_, _ = conn.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00})
					_, _ = io.Copy(conn, conn)
				}(c, idx)
			}
		}()

		rtr := NewRouter(nil, nil, nil, dir)
		rtr.StrategyPool().SetIntervalsForTest(10 * time.Minute)

		rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial blackhole server: %v", err)
		}
		dc := newDesyncFirstWriteConn(rawConn, rtr.getStrategy(config.Get()), rtr, ln.Addr().String(), "rr2---sn-blackhole.googlevideo.com", true, true, true)
		defer dc.Close()

		readStarted := make(chan struct{})
		readDone := make(chan error, 1)
		start := time.Now()
		go func() {
			buf := make([]byte, 64)
			close(readStarted)
			n, rErr := dc.Read(buf)
			if rErr == nil && (n < 6 || buf[0] != 0x16 || buf[5] != 0x02) {
				rErr = fmt.Errorf("unexpected response %x", buf[:n])
			}
			readDone <- rErr
		}()

		<-readStarted
		time.Sleep(35 * time.Millisecond)

		hello := desync.GenerateFakeClientHello("rr2---sn-blackhole.googlevideo.com")
		if _, err := dc.Write(hello); err != nil {
			t.Fatalf("dc.Write: %v", err)
		}

		select {
		case rErr := <-readDone:
			if rErr != nil {
				t.Fatalf("expected silent-drop Read-before-Write heal, got err=%v", rErr)
			}
		case <-time.After(2500 * time.Millisecond):
			t.Fatal("timed out waiting for 850ms video blackhole recovery")
		}
		if elapsed := time.Since(start); elapsed > 1800*time.Millisecond {
			t.Fatalf("expected fast ~850ms blackhole heal, took %v", elapsed)
		}
	})
}

func TestAdaptive4KMediaRoute_SpeedScopingTwoFailsAndThrottledSwitch(t *testing.T) {
	if videoProbeWaitTimeout != 850*time.Millisecond {
		t.Fatalf("videoProbeWaitTimeout = %v, want 850ms", videoProbeWaitTimeout)
	}
	if videoStandbyProbeWaitTimeout != 900*time.Millisecond {
		t.Fatalf("videoStandbyProbeWaitTimeout = %v, want 900ms", videoStandbyProbeWaitTimeout)
	}

	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.YouTubeDesync = true
		c.OverseasEnabled = false
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, overseasHits, stopSocks := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSocks()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_fast_4k", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 20, SpeedMbps: 25.0},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	cfg := config.Get()

	// 1. recordYouTubeSpeed must ignore beacons/thumbnails/web portal so they never distort youtube_speed_mbps.
	rtr.recordYouTubeSpeed("beacons.gvt2.com", 512*1024, 100*time.Millisecond, true)
	rtr.recordYouTubeSpeed("i.ytimg.com", 512*1024, 100*time.Millisecond, true)
	rtr.recordYouTubeSpeed("www.youtube.com", 512*1024, 100*time.Millisecond, true)
	if _, cap4k, mbps := rtr.GetYouTubeStats(); mbps != 0 || cap4k {
		t.Fatalf("expected non-googlevideo hosts ignored by recordYouTubeSpeed, got mbps=%.3f cap4k=%v", mbps, cap4k)
	}
	if got := rtr.GetYouTubeMediaRoute(); got != "desync" {
		t.Fatalf("initial GetYouTubeMediaRoute = %q, want desync", got)
	}

	// 2. Under YouTubeDesync=true && OverseasEnabled=true, GetYouTubeMediaRoute starts as "desync"
	//    and promotes only streaming CDN shards (googlevideo/c.youtube) to "overseas_fast" on failure/throttle
	//    while keeping web/thumbnails (www.youtube.com, i.ytimg.com) on max-speed laneDesync.
	if err := config.Update(func(c *config.AppConfig) { c.OverseasEnabled = true }); err != nil {
		t.Fatalf("config.Update OverseasEnabled=true: %v", err)
	}
	cfg = config.Get()
	if got := rtr.GetYouTubeMediaRoute(); got != "desync" {
		t.Fatalf("initial OverseasEnabled=true GetYouTubeMediaRoute = %q, want desync", got)
	}
	rtr.recordVideoDesyncFailure("rr1---sn-test.googlevideo.com")
	rtr.recordVideoDesyncFailure("rr2---sn-test.c.youtube.com")
	if got := rtr.GetYouTubeMediaRoute(); got != "overseas_fast" {
		t.Fatalf("after 2 CDN failures GetYouTubeMediaRoute = %q, want overseas_fast", got)
	}

	if lane, _ := rtr.classifyTarget(cfg, "rr3---sn-other.googlevideo.com:443", "rr3---sn-other.googlevideo.com", "chrome.exe"); lane != laneOverseas {
		t.Fatalf("expected googlevideo.com on laneOverseas while overseas_fast active, got %v", lane)
	}
	if lane, _ := rtr.classifyTarget(cfg, "rr4---sn-other.c.youtube.com:443", "rr4---sn-other.c.youtube.com", "chrome.exe"); lane != laneOverseas {
		t.Fatalf("expected c.youtube.com on laneOverseas while overseas_fast active, got %v", lane)
	}
	if lane, _ := rtr.classifyTarget(cfg, "www.youtube.com:443", "www.youtube.com", "chrome.exe"); lane != laneDesync {
		t.Fatalf("expected www.youtube.com on max-speed laneDesync, got %v", lane)
	}
	if lane, _ := rtr.classifyTarget(cfg, "i.ytimg.com:443", "i.ytimg.com", "chrome.exe"); lane != laneDesync {
		t.Fatalf("expected i.ytimg.com on max-speed laneDesync, got %v", lane)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tunConn, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "rr3---sn-other.googlevideo.com", "chrome.exe")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp overseas_fast failed: %v", err)
	}
	assertEchoRoundtrip(t, tunConn, "overseas-4k-fast-ok")
	_ = tunConn.Close()
	if overseasHits.Load() != 1 {
		t.Fatalf("expected 1 overseas SOCKS5 hit during overseas_fast mode, got %d", overseasHits.Load())
	}

	// 3. Subsequent direct desync check >= 10 Mbps resets youtubeMediaOverseasUntil when OverseasEnabled=false.
	_ = config.Update(func(c *config.AppConfig) { c.OverseasEnabled = false })
	rtr.recordYouTubeSpeed("rr1---sn-test.googlevideo.com", 2*1024*1024, time.Second, true)
	if got := rtr.GetYouTubeMediaRoute(); got != "desync" {
		t.Fatalf("expected >= 10 Mbps direct desync check with OverseasEnabled=false to return desync, got %q", got)
	}
	if _, cap4k, mbps := rtr.GetYouTubeStats(); !cap4k || mbps < 15.0 {
		t.Fatalf("expected 4K capable >= 15 Mbps after 2MB/s measurement, got mbps=%.2f cap4k=%v", mbps, cap4k)
	}

	// 4. Live throttled media throughput (< 5 Mbps over >= 1.5s with >= 64KB, or < 2.5 Mbps over >= 3s with >= 32KB)
	//    activates internal adaptive overseas timer when OverseasEnabled=true and fast media nodes exist, while overseas readings (fromDirectDesync=false) do not.
	_ = config.Update(func(c *config.AppConfig) { c.OverseasEnabled = true })
	onCfg := config.Get()
	rtr.recordYouTubeSpeed("rr1---sn-test.googlevideo.com", 64*1024, 1600*time.Millisecond, false)
	if rtr.isYouTubeMediaOverseasActive(onCfg) {
		t.Fatal("expected non-direct measurement not to activate adaptive media overseas timer")
	}
	rtr.recordYouTubeSpeed("rr1---sn-test.googlevideo.com", 64*1024, 1600*time.Millisecond, true)
	if !rtr.isYouTubeMediaOverseasActive(onCfg) {
		t.Fatal("expected throttled <5 Mbps direct media stream to activate adaptive media overseas timer")
	}

	rtr.recordYouTubeSpeed("rr1---sn-test.googlevideo.com", 2*1024*1024, time.Second, true)
	if rtr.isYouTubeMediaOverseasActive(onCfg) {
		t.Fatal("expected >=10 Mbps reset to clear adaptive media overseas timer before 3s threshold check")
	}
	rtr.recordYouTubeSpeed("rr2---sn-test.c.youtube.com", 32*1024, 3100*time.Millisecond, true)
	if !rtr.isYouTubeMediaOverseasActive(onCfg) {
		t.Fatal("expected throttled <2.5 Mbps (>=3s, >=32KB) direct stream to activate adaptive media overseas timer")
	}

	// 5. Without fast (>= 10 Mbps) media nodes, adaptive timer stays inactive even after throttled checks (though OverseasEnabled=true still keeps YouTube overseas).
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_slow", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 20, SpeedMbps: 2.0},
	})
	if rtr.isYouTubeMediaOverseasActive(onCfg) {
		t.Fatal("expected isYouTubeMediaOverseasActive == false without >=10 Mbps nodes")
	}
	_ = config.Update(func(c *config.AppConfig) { c.OverseasEnabled = false })
	if got := rtr.GetYouTubeMediaRoute(); got != "desync" {
		t.Fatalf("with OverseasEnabled=false GetYouTubeMediaRoute = %q, want desync", got)
	}
}

func startStalledSOCKS5Backend(t *testing.T, stallDuration time.Duration) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stalled socks5: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				n, err := conn.Read(buf)
				if err != nil || n < 2 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				n, err = conn.Read(buf)
				if err != nil || n < 4 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				time.Sleep(stallDuration)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() {
		_ = ln.Close()
		<-done
	}
}

func startEOFSOCKS5Backend(t *testing.T) (int, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen eof socks5: %v", err)
	}
	var hits atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				n, err := conn.Read(buf)
				if err != nil || n < 2 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				n, err = conn.Read(buf)
				if err != nil || n < 4 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				hits.Add(1)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &hits, func() {
		_ = ln.Close()
		<-done
	}
}

func TestDialHedgedAlt_AIHostRejectsGoogleDirtyFallbackAndUsesCleanPool(t *testing.T) {
	trueFlag := true
	falseFlag := false

	t.Run("skips_google_dirty_cf_dirty_hk_and_unverified_to_clean_us", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		echoAddr, stopEcho := startLoopbackEchoServer(t)
		defer stopEcho()

		stallPort, stopStall := startStalledSOCKS5Backend(t, 2500*time.Millisecond)
		defer stopStall()
		dirtyGooglePort, dirtyGoogleHits, stopDirtyGoogle := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopDirtyGoogle()
		hkPort, hkHits, stopHK := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopHK()
		unverifiedPort, unverifiedHits, stopUnverified := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopUnverified()
		dirtyCFPort, dirtyCFHits, stopDirtyCF := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopDirtyCF()
		cleanUSPort, cleanUSHits, stopCleanUS := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopCleanUS()

		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			{ID: "stalled_de", Protocol: "socks5", Host: "127.0.0.1", Port: stallPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 5},
			{ID: "dirty_google_nl", Protocol: "socks5", Host: "127.0.0.1", Port: dirtyGooglePort, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &falseFlag, CFClean: &trueFlag, PingMs: 8},
			{ID: "unallowed_hk", Protocol: "socks5", Host: "127.0.0.1", Port: hkPort, CountryCode: "HK", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 9},
			{ID: "unverified_fr", Protocol: "socks5", Host: "127.0.0.1", Port: unverifiedPort, CountryCode: "FR", IsAlive: true, E2EVerified: false, BrowserVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 10},
			{ID: "dirty_cf_se", Protocol: "socks5", Host: "127.0.0.1", Port: dirtyCFPort, CountryCode: "SE", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &falseFlag, PingMs: 11},
			{ID: "clean_us", Protocol: "socks5", Host: "127.0.0.1", Port: cleanUSPort, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 40},
		})
		pm.SelectBestNode("AUTO")
		if act := pm.GetActiveNode(); act == nil || act.ID != "stalled_de" {
			t.Fatalf("expected activeNode=stalled_de, got %+v", act)
		}

		rtr := NewRouter(pm, nil, nil, dir)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		start := time.Now()
		conn, usedNode, respBuf, err := dialOverseasAndReplayForApp(ctx, rtr, echoAddr, "gemini.google.com", "chrome.exe", []byte("GET / HTTP/1.1\r\nHost: gemini.google.com\r\n\r\n"), nil)
		elapsed := time.Since(start)
		if err != nil || conn == nil || usedNode == nil || usedNode.ID != "clean_us" || len(respBuf) == 0 {
			t.Fatalf("expected hedged AI dial to route via clean_us: used=%+v resp=%q err=%v", usedNode, string(respBuf), err)
		}
		_ = conn.Close()
		if cleanUSHits.Load() == 0 {
			t.Fatal("expected clean_us SOCKS5 backend to receive hedged AI connection")
		}
		if dirtyGoogleHits.Load() != 0 || hkHits.Load() != 0 || unverifiedHits.Load() != 0 || dirtyCFHits.Load() != 0 {
			t.Fatalf("dirty/ineligible nodes were dialed! googleDirty=%d hk=%d unverified=%d cfDirty=%d",
				dirtyGoogleHits.Load(), hkHits.Load(), unverifiedHits.Load(), dirtyCFHits.Load())
		}
		if elapsed >= 2200*time.Millisecond {
			t.Fatalf("expected hedged clean_us rescue in <2200ms, took %v", elapsed)
		}
	})

	t.Run("delegates_to_antigravity_pool_when_diverse_top16_have_no_clean_alternate", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		echoAddr, stopEcho := startLoopbackEchoServer(t)
		defer stopEcho()

		stallPort, stopStall := startStalledSOCKS5Backend(t, 2500*time.Millisecond)
		defer stopStall()
		dirtyPort, dirtyHits, stopDirty := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopDirty()
		cleanAUPort, cleanAUHits, stopCleanAU := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopCleanAU()

		// Fill all 16 slots of ListCandidateNodesDiverse(16, hedgeExcluded) with UDPSupported=true nodes:
		// 15 GoogleClean=false nodes + 1 HK node (plus stalled_de as avoidKey).
		// Place clean_au (UDPSupported=nil, SpeedMbps=25, AIVerified=true) outside the top 16.
		nodes := []harvester.ProxyNode{
			{ID: "stalled_de", Protocol: "socks5", Host: "127.0.0.1", Port: stallPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, SpeedMbps: 30.0, UDPSupported: &trueFlag, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 5},
			{ID: "hk_udp", Protocol: "socks5", Host: "127.0.0.1", Port: dirtyPort, CountryCode: "HK", IsAlive: true, E2EVerified: true, AIVerified: true, UDPSupported: &trueFlag, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 6},
		}
		dirtyCountries := []string{"NL", "FR", "SE", "US", "GB", "AT", "PL", "JP", "FI", "CH", "IT", "ES", "CA", "SG", "NO"}
		for i, cc := range dirtyCountries {
			nodes = append(nodes, harvester.ProxyNode{
				ID:           fmt.Sprintf("dirty_%s", cc),
				Protocol:     "socks5",
				Host:         "127.0.0.1",
				Port:         dirtyPort,
				CountryCode:  cc,
				IsAlive:      true,
				E2EVerified:  true,
				AIVerified:   true,
				UDPSupported: &trueFlag,
				GoogleClean:  &falseFlag,
				CFClean:      &trueFlag,
				PingMs:       7 + i,
			})
		}
		nodes = append(nodes, harvester.ProxyNode{
			ID:          "clean_au",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        cleanAUPort,
			CountryCode: "AU",
			IsAlive:     true,
			E2EVerified: true,
			AIVerified:  true,
			GoogleClean: &trueFlag,
			CFClean:     &trueFlag,
			SpeedMbps:   25.0,
			PingMs:      50,
		})

		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes(nodes)
		pm.SelectBestNode("AUTO")
		if act := pm.GetActiveNode(); act == nil || act.ID != "stalled_de" {
			t.Fatalf("expected activeNode=stalled_de, got %+v", act)
		}

		rtr := NewRouter(pm, nil, nil, dir)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		start := time.Now()
		conn, usedNode, respBuf, err := dialOverseasAndReplayForApp(ctx, rtr, echoAddr, "gemini.google.com", "chrome.exe", []byte("GET / HTTP/1.1\r\nHost: gemini.google.com\r\n\r\n"), nil)
		elapsed := time.Since(start)
		if err != nil || conn == nil || usedNode == nil || usedNode.ID != "clean_au" || len(respBuf) == 0 {
			t.Fatalf("expected clean fallback delegation via clean_au: used=%+v resp=%q err=%v", usedNode, string(respBuf), err)
		}
		_ = conn.Close()
		if elapsed < 450*time.Millisecond {
			t.Fatalf("expected 500ms hedge to fire on stalled_de before clean_au delegation, elapsed=%v", elapsed)
		}
		if cleanAUHits.Load() == 0 {
			t.Fatal("expected clean_au backend to handle delegated Antigravity dial")
		}
		if dirtyHits.Load() != 0 {
			t.Fatalf("expected 0 hits on dirty/HK diverse top-16 nodes, got %d", dirtyHits.Load())
		}
	})

	t.Run("dialOnce_failure_on_non_active_ai_node_preserves_global_active_node", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		echoAddr, stopEcho := startLoopbackEchoServer(t)
		defer stopEcho()

		globalPort, _, stopGlobal := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopGlobal()
		eofPort, eofHits, stopEOF := startEOFSOCKS5Backend(t)
		defer stopEOF()
		cleanPort, cleanHits, stopClean := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopClean()

		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			// Best overall node (PingMs=5, CFClean=true, AIVerified=false) becomes global activeNode.
			{ID: "global_active_de", Protocol: "socks5", Host: "127.0.0.1", Port: globalPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: false, CFClean: &trueFlag, PingMs: 5},
			// AIVerified nodes rank ahead of global_active_de in DialOverseasForAntigravity; ai_fail_nl fails first roundtrip.
			{ID: "ai_fail_nl", Protocol: "socks5", Host: "127.0.0.1", Port: eofPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 25},
			{ID: "ai_clean_us", Protocol: "socks5", Host: "127.0.0.1", Port: cleanPort, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 35},
		})
		pm.SelectBestNode("AUTO")
		if act := pm.GetActiveNode(); act == nil || act.ID != "global_active_de" {
			t.Fatalf("expected global activeNode=global_active_de, got %+v", act)
		}

		rtr := NewRouter(pm, nil, nil, dir)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		conn, used, respBuf, err := dialOverseasAndReplayForApp(ctx, rtr, echoAddr, "aicode.googleapis.com", "language_server.exe", []byte("GET / HTTP/1.1\r\n\r\n"), nil)
		if err != nil || conn == nil || used == nil || used.ID != "ai_clean_us" || len(respBuf) == 0 {
			t.Fatalf("expected Antigravity recovery via ai_clean_us: used=%+v err=%v", used, err)
		}
		_ = conn.Close()
		if eofHits.Load() == 0 || cleanHits.Load() == 0 {
			t.Fatalf("expected ai_fail_nl tried first (eofHits=%d) and ai_clean_us recovered (cleanHits=%d)", eofHits.Load(), cleanHits.Load())
		}
		if act := pm.GetActiveNode(); act == nil || act.ID != "global_active_de" {
			t.Fatalf("unrelated AI node failure kicked healthy global activeNode! got %+v", act)
		}
	})
}

func TestStart_PurgesBannedAndUnverifiedNodesFromVerifiedPoolFile(t *testing.T) {
	t.Run("start_purges_ru_unverified_and_banned_remark_from_disk_and_ram", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		strats := make([]desync.Strategy, 0, config.TargetDesyncPoolSize)
		for i := 0; i < config.TargetDesyncPoolSize; i++ {
			strats = append(strats, desync.Strategy{ID: 400 + i, Name: fmt.Sprintf("Purge-S-%d", i), Type: 6, SplitPos: 2, Score: 90})
		}
		seedTestStrategies(t, dir, strats)

		poolPath := filepath.Join(dir, "data", "verified_overseas_pool.json")
		if err := os.MkdirAll(filepath.Dir(poolPath), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		poisonedJSON := `[
  {"id":"poison_ru","protocol":"socks5","host":"198.51.100.1","port":1080,"country_code":"RU","is_alive":true,"e2e_verified":true,"ping_ms":10},
  {"id":"poison_unverified","protocol":"socks5","host":"198.51.100.2","port":1080,"country_code":"DE","is_alive":true,"e2e_verified":false,"browser_verified":true,"ping_ms":12},
  {"id":"poison_banned_remark","protocol":"socks5","host":"198.51.100.3","port":1080,"country_code":"","remark":"RU-Moscow-01","is_alive":true,"e2e_verified":true,"ping_ms":15},
  {"id":"poison_ungeo_fake_cc","protocol":"socks5","host":"198.51.100.4","port":1080,"country_code":"BG","egress_ip":"","remark":"Russia-Moscow-02","is_alive":true,"e2e_verified":true,"ping_ms":16},
  {"id":"clean_nl","protocol":"socks5","host":"198.51.100.10","port":1080,"country_code":"NL","egress_ip":"198.51.100.10","is_alive":true,"e2e_verified":true,"ping_ms":25}
]`
		if err := os.WriteFile(poolPath, []byte(poisonedJSON), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		pm := manager.NewManager(DialPhysicalOrDirect)
		rtr := NewRouter(pm, nil, nil, dir)
		rtr.SetListenAddr("127.0.0.1:0")
		rtr.StrategyPool().SetIntervalsForTest(10 * time.Minute)
		rtr.DNSHealth().SetIntervalsForTest(10*time.Minute, 10*time.Minute, 10*time.Minute)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := rtr.Start(ctx); err != nil {
			t.Fatalf("rtr.Start: %v", err)
		}
		defer rtr.Stop()

		nodes := pm.GetNodes()
		if len(nodes) != 1 || nodes[0].ID != "clean_nl" {
			t.Fatalf("expected only clean_nl in RAM after Start() purge, got %+v", nodes)
		}
		if act := pm.GetActiveNode(); act == nil || act.ID != "clean_nl" {
			t.Fatalf("expected active node clean_nl, got %+v", act)
		}
		reloaded, err := harvester.LoadVerifiedPool(poolPath)
		if err != nil {
			t.Fatalf("LoadVerifiedPool: %v", err)
		}
		if len(reloaded) != 1 || reloaded[0].ID != "clean_nl" {
			t.Fatalf("expected poisoned entries purged from disk %s, got %+v", poolPath, reloaded)
		}
	})

	t.Run("checkpoint_does_not_overwrite_verified_egress_geo_or_copy_ungeo_flags", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		trueFlag := true
		falseFlag := false

		pm := manager.NewManager(DialPhysicalOrDirect)
		// Simulate stale un-geolocated entry in pm with wrong CountryCode="BG" and GoogleClean=false.
		pm.SetNodes([]harvester.ProxyNode{
			{ID: "node_recheck", Protocol: "socks5", Host: "198.51.100.55", Port: 1080, CountryCode: "BG", EgressIP: "", IsAlive: true, E2EVerified: true, GoogleClean: &falseFlag, PingMs: 30},
		})
		rtr := NewRouter(pm, nil, nil, dir)
		poolPath := filepath.Join(dir, "data", "verified_overseas_pool.json")
		fresh := []harvester.ProxyNode{
			{ID: "node_recheck", Protocol: "socks5", Host: "198.51.100.55", Port: 1080, CountryCode: "DE", EgressIP: "198.51.100.55", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, SpeedMbps: 20, PingMs: 30},
			{ID: "node_nl_2", Protocol: "socks5", Host: "198.51.100.56", Port: 1080, CountryCode: "NL", EgressIP: "198.51.100.56", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, SpeedMbps: 20, PingMs: 35},
			{ID: "node_fr_3", Protocol: "socks5", Host: "198.51.100.57", Port: 1080, CountryCode: "FR", EgressIP: "198.51.100.57", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, SpeedMbps: 20, PingMs: 40},
		}
		// Keep target quotas >= satisfied via extra nodes so checkpoint does not invoke external probes.
		for i := 0; i < 16; i++ {
			fresh = append(fresh, harvester.ProxyNode{
				ID: fmt.Sprintf("node_extra_%d", i), Protocol: "socks5", Host: "198.51.100.60", Port: 2000 + i,
				CountryCode: "US", EgressIP: fmt.Sprintf("198.51.100.%d", 100+i), IsAlive: true, E2EVerified: true,
				AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, SpeedMbps: 20, PingMs: 45 + i,
			})
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		rtr.checkpointVerifiedPool(ctx, poolPath, fresh, true)

		loaded, err := harvester.LoadVerifiedPool(poolPath)
		if err != nil {
			t.Fatalf("LoadVerifiedPool: %v", err)
		}
		var found *harvester.ProxyNode
		for i := range loaded {
			if loaded[i].ID == "node_recheck" {
				found = &loaded[i]
				break
			}
		}
		if found == nil {
			t.Fatalf("node_recheck missing from saved pool")
		}
		if found.CountryCode != "DE" || found.EgressIP != "198.51.100.55" {
			t.Fatalf("expected verified DE/198.51.100.55 preserved, got %+v", *found)
		}
		if found.GoogleClean == nil || !*found.GoogleClean {
			t.Fatalf("expected GoogleClean=true preserved (not overwritten by stale un-geolocated cache), got %+v", *found)
		}
	})

	t.Run("warmup_reprobes_ungeolocated_disk_pool_instead_of_grace_retaining", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		socksPort, stopSocks := startDynamicLoopbackSOCKS5(t)
		defer stopSocks()

		tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer tls204.Close()
		certPool := x509.NewCertPool()
		certPool.AddCert(tls204.Certificate())

		geoDE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ip":"198.51.100.88","countryCode":"DE"}`))
		}))
		defer geoDE.Close()

		emptySub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer emptySub.Close()
		if err := config.Update(func(c *config.AppConfig) {
			c.SubscriptionURLs = []string{emptySub.URL}
			c.BlacklistURLs = harvester.PriorityCountrySourceURLs()
		}); err != nil {
			t.Fatalf("config.Update: %v", err)
		}

		// Seed 97 nodes in the same CountryCode ("IT") in verified_overseas_pool.json so
		// node #97 (legacy_it_97 with EgressIP=="" and PingMs=500) is guaranteed to fall
		// outside Stage 1A's 96-node probe cap and must be re-verified in Wave 0 rather than
		// retained via graceVerified with its stale CountryCode="IT".
		seedNodes := make([]harvester.ProxyNode, 0, 97)
		for i := 0; i < 96; i++ {
			seedNodes = append(seedNodes, harvester.ProxyNode{
				ID:          fmt.Sprintf("geook_%02d", i),
				Protocol:    "socks5",
				Host:        "127.0.0.1",
				Port:        socksPort,
				CountryCode: "IT",
				EgressIP:    "198.51.100.88",
				IsAlive:     true,
				E2EVerified: true,
				PingMs:      10 + i,
			})
		}
		seedNodes = append(seedNodes, harvester.ProxyNode{
			ID:          "legacy_it_97",
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        socksPort,
			CountryCode: "IT",
			EgressIP:    "",
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      500,
		})
		poolPath := filepath.Join(dir, "data", "verified_overseas_pool.json")
		if err := harvester.SaveVerifiedPool(poolPath, seedNodes); err != nil {
			t.Fatalf("SaveVerifiedPool: %v", err)
		}

		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetE2EProbeTargets([]checker.E2EProbeTarget{{
			Addr: tls204.Listener.Addr().String(), ServerName: "example.com", HostHeader: "example.com", Path: "/generate_204", RootCAs: certPool,
		}})
		pm.SetEgressProbeURLs([]string{geoDE.URL})

		rtr := NewRouter(pm, nil, nil, dir)
		rtr.SetListenAddr("127.0.0.1:0")
		rtr.StrategyPool().SetIntervalsForTest(10 * time.Minute)
		rtr.DNSHealth().SetIntervalsForTest(10*time.Minute, 10*time.Minute, 10*time.Minute)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := rtr.Start(ctx); err != nil {
			t.Fatalf("rtr.Start: %v", err)
		}
		defer rtr.Stop()

		rtr.WarmupNodes(ctx)

		foundLegacy97 := false
		for _, n := range pm.GetNodes() {
			if n.ID == "legacy_it_97" {
				foundLegacy97 = true
				if strings.TrimSpace(n.EgressIP) != "198.51.100.88" || n.CountryCode != "DE" {
					t.Fatalf("expected legacy_it_97 re-verified by Wave GeoIP to DE/198.51.100.88 (not retained via grace), got %+v", n)
				}
			}
			if strings.TrimSpace(n.EgressIP) == "" {
				t.Fatalf("found un-geolocated node retained after WarmupNodes: %+v", n)
			}
		}
		if !foundLegacy97 {
			t.Fatalf("expected legacy_it_97 to be probed in Wave 0 and present in pool after WarmupNodes (len=%d, diag=%v)", len(pm.GetNodes()), diag.GetLines())
		}
	})

	t.Run("recoverAndLogRouter_catches_panic_and_logs_stack", func(t *testing.T) {
		diag.Clear()
		func() {
			defer recoverAndLogRouter("unit-test-panic")
			panic("synthetic-router-panic")
		}()
		lines := diag.GetLines()
		foundPanic := false
		for _, l := range lines {
			if strings.Contains(l, "[PANIC]") && strings.Contains(l, "synthetic-router-panic") {
				foundPanic = true
				break
			}
		}
		if !foundPanic {
			t.Fatalf("expected [PANIC] log line in diag ring, got %v", lines)
		}
	})
}

func TestRouterSelfProcessBypassNeverRoutesOverseas(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.YouTubeDesync = true
		c.DiscordDesync = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	echoTCPAddr, stopTCPEcho := startLoopbackEchoServer(t)
	defer stopTCPEcho()
	socksTCPPort, socksTCPHits, stopSocksTCP := startLoopbackSOCKS5Backend(t, echoTCPAddr)
	defer stopSocksTCP()

	echoUDPAddr, udpEchoHits, stopUDPEcho := startLoopbackUDPEchoServer(t)
	defer stopUDPEcho()
	socksUDPPort, socksUDPHits, stopSocksUDP := startLoopbackSOCKS5UDPBackend(t, echoUDPAddr)
	defer stopSocksUDP()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_test", Protocol: "socks5", Host: "127.0.0.1", Port: socksTCPPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10},
		{ID: "de_udp", Protocol: "socks5", Host: "127.0.0.1", Port: socksUDPPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 15},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	cfg := config.Get()

	// 1. classifyTarget must force laneDirectBypass (or laneDirect for loopback) for ewwonet_core.exe.
	for _, selfApp := range []string{"ewwonet_core.exe", `C:\Program Files\EwwoNet\ewwonet_core.exe`, "ewwonet_core"} {
		for _, target := range [][2]string{
			{"104.18.32.47:443", "chatgpt.com"},
			{"142.250.74.14:443", "daily-cloudcode-pa.googleapis.com"},
			{"198.51.100.10:51820", "198.51.100.10"},
			{"93.184.216.34:443", "example.com"},
		} {
			if lane, _ := rtr.classifyTarget(cfg, target[0], target[1], selfApp); lane != laneDirectBypass {
				t.Fatalf("classifyTarget(%s, %s, %q) = %s, want laneDirectBypass", target[0], target[1], selfApp, lane)
			}
		}
		if lane, _ := rtr.classifyTarget(cfg, "127.0.0.1:9090", "", selfApp); lane != laneDirect {
			t.Fatalf("classifyTarget(loopback, %q) = %s, want laneDirect", selfApp, lane)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// 2. HandleTunTargetForApp with WithSelfProcess(ctx) & chatgpt.com must dial directly and NEVER hit SOCKS5 overseas.
	selfCtx := tun.WithSelfProcess(ctx)
	tcpConn, err := rtr.HandleTunTargetForApp(selfCtx, echoTCPAddr, "chatgpt.com", "")
	if err != nil {
		t.Fatalf("HandleTunTargetForApp(WithSelfProcess) failed: %v", err)
	}
	assertEchoRoundtrip(t, tcpConn, "self-process-tcp-direct")
	_ = tcpConn.Close()
	if socksTCPHits.Load() != 0 {
		t.Fatalf("self-process TCP routed through overseas SOCKS5 (%d hits), want 0", socksTCPHits.Load())
	}

	// 3. TunDialUDPTargetForApp with WithSelfProcess(ctx) / ewwonet_core.exe & Antigravity/AI host must dial directly and NEVER hit SOCKS5 UDP relay.
	udpConn, err := rtr.TunDialUDPTargetForApp(selfCtx, echoUDPAddr, "daily-cloudcode-pa.googleapis.com", "ewwonet_core.exe")
	if err != nil {
		t.Fatalf("TunDialUDPTargetForApp(WithSelfProcess) failed: %v", err)
	}
	if _, err := udpConn.WriteTo([]byte("self-process-udp-direct"), protocols.TargetAddr(echoUDPAddr)); err != nil {
		_ = udpConn.Close()
		t.Fatalf("udpConn.WriteTo failed: %v", err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, _, err := udpConn.ReadFrom(buf)
	_ = udpConn.Close()
	if err != nil || string(buf[:n]) != "self-process-udp-direct" {
		t.Fatalf("self-process UDP echo failed: n=%d err=%v data=%q", n, err, string(buf[:n]))
	}
	if socksUDPHits.Load() != 0 {
		t.Fatalf("self-process UDP routed through overseas SOCKS5 relay (%d hits), want 0", socksUDPHits.Load())
	}
	if udpEchoHits.Load() != 1 {
		t.Fatalf("expected 1 direct UDP echo hit, got %d", udpEchoHits.Load())
	}
}

func TestTunShouldBypassUDPForAppAndWorkersPagesRouting(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.YouTubeDesync = true
		c.DiscordDesync = true
		c.DirectApps = []string{"qbittorrent.exe"}
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q, err := dns.ParseDNSQuestion(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var ip net.IP
		switch strings.ToLower(q.Name) {
		case "daily-cloudcode-pa.googleapis.com":
			ip = net.IPv4(142, 250, 74, 99)
		case "voice.discord.com":
			ip = net.IPv4(162, 159, 135, 42)
		default:
			ip = net.IPv4(93, 184, 216, 34)
		}
		resp, _ := dns.BuildDNSResponseA(body, ip, 120)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	dohClient := dns.NewDoHClient(nil)
	dohClient.SetEndpoints([]string{dohSrv.URL})
	if _, err := dohClient.Exchange(context.Background(), dns.BuildDNSQuery(1, "daily-cloudcode-pa.googleapis.com", dns.TypeA)); err != nil {
		t.Fatalf("DoH CloudCode query failed: %v", err)
	}
	if _, err := dohClient.Exchange(context.Background(), dns.BuildDNSQuery(2, "voice.discord.com", dns.TypeA)); err != nil {
		t.Fatalf("DoH Discord query failed: %v", err)
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, dohClient, dir)

	// 1. workers.dev and pages.dev classify cleanly to laneOverseas (away from RU TSPU / auto_heal).
	cfg := config.Get()
	for _, host := range []string{"ewwonet.ewwo.workers.dev", "preview.pages.dev"} {
		if lane, clean := rtr.classifyTarget(cfg, host+":443", host, "chrome.exe"); lane != laneOverseas || clean != host {
			t.Fatalf("classifyTarget(%q) = (%s, %q), want (laneOverseas, %q)", host, lane, clean, host)
		}
	}

	// 2. TunShouldBypassUDPForApp suppresses QUIC UDP:443 for Antigravity, AI domains, strict overseas apps,
	// YouTube, and uncached raw Google IPs.
	shouldBypass := []struct {
		dst    string
		domain string
		app    string
	}{
		{"142.250.74.99:443", "", "chrome.exe"},                                 // reverse-cached daily-cloudcode-pa
		{"34.120.10.20:443", "daily-cloudcode-pa.googleapis.com", "chrome.exe"}, // explicit domainHint
		{"1.2.3.4:443", "", "language_server.exe"},                              // Antigravity language_server raw IP
		{"1.2.3.4:443", "custom-endpoint.example.com", "Antigravity.exe"},       // Antigravity Electron
		{"104.18.32.47:443", "", "Cursor.exe"},                                  // Strict overseas app
		{"104.18.32.47:443", "chatgpt.com", "chrome.exe"},                       // AI domain
		{"142.250.74.14:443", "youtube.com", "chrome.exe"},                      // YouTube QUIC
		{"172.217.114.4:443", "", "chrome.exe"},                                 // uncached Google IP QUIC -> TCP SNI
	}
	for _, tc := range shouldBypass {
		if !rtr.TunShouldBypassUDPForApp(tc.dst, tc.domain, tc.app) {
			t.Fatalf("expected TunShouldBypassUDPForApp(%q, %q, %q) == true", tc.dst, tc.domain, tc.app)
		}
	}

	// 3. Must NOT bypass non-443, Discord, generic non-AI domains, LAN/RU targets, DirectApps, or self-process.
	mustAllow := []struct {
		dst    string
		domain string
		app    string
	}{
		{"142.250.74.99:8443", "daily-cloudcode-pa.googleapis.com", "language_server.exe"},
		{"162.159.135.42:443", "discord.com", "chrome.exe"},
		{"162.159.135.42:50000", "", "chrome.exe"},
		{"93.184.216.34:443", "example.com", "chrome.exe"},
		{"192.168.1.10:443", "", "language_server.exe"},
		{"77.88.55.242:443", "ya.ru", "language_server.exe"},
		{"104.18.32.47:443", "chatgpt.com", "qbittorrent.exe"},
		{"142.250.74.99:443", "daily-cloudcode-pa.googleapis.com", "ewwonet_core.exe"},
	}
	for _, tc := range mustAllow {
		if rtr.TunShouldBypassUDPForApp(tc.dst, tc.domain, tc.app) {
			t.Fatalf("expected TunShouldBypassUDPForApp(%q, %q, %q) == false", tc.dst, tc.domain, tc.app)
		}
	}

	// 4. MasterEnabled=false disables bypass cleanly.
	if err := config.Update(func(c *config.AppConfig) { c.MasterEnabled = false }); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	if rtr.TunShouldBypassUDPForApp("142.250.74.99:443", "daily-cloudcode-pa.googleapis.com", "language_server.exe") {
		t.Fatal("expected TunShouldBypassUDPForApp == false when MasterEnabled=false")
	}
}

func TestIsAntigravityTarget_NonGoogleIPsAndDomainsUseGeneralPool(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	rtr := NewRouter(nil, nil, nil, dir)
	cfg := config.Get()

	for _, tc := range []struct {
		host string
		app  string
		want bool
	}{
		{"8.47.69.0", "language_server.exe", false},
		{"64.239.123.1", "language_server.exe", false},
		{"api.openai.com", "language_server.exe", false},
		{"github.com", "language_server.exe", false},
		{"daily-cloudcode-pa.googleapis.com", "language_server.exe", true},
		{"142.250.74.99", "language_server.exe", true},
		{"[142.250.74.99]", "language_server.exe", true},
		{"", "language_server.exe", true},
		{"", "chrome.exe", false},
	} {
		if got := isAntigravityTarget(tc.host, tc.app); got != tc.want {
			t.Fatalf("isAntigravityTarget(%q, %q) = %v, want %v", tc.host, tc.app, got, tc.want)
		}
	}

	// Non-Google IPs and domains from language_server.exe still classify to laneOverseas (via DialOverseasForHost).
	for _, host := range []string{"8.47.69.0", "64.239.123.1", "api.openai.com", "github.com"} {
		if lane, _ := rtr.classifyTarget(cfg, net.JoinHostPort(host, "443"), host, "language_server.exe"); lane != laneOverseas {
			t.Fatalf("classifyTarget(%q, language_server.exe) = %s, want laneOverseas", host, lane)
		}
	}
}

func TestRouteStream_FailClosedStrictAIWhenMasterDisabled(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	diag.Clear()

	var echoHits atomic.Int32
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			echoHits.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().String()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPort, _ := strconv.Atoi(echoPortStr)

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	if err := config.Update(func(c *config.AppConfig) { c.MasterEnabled = false }); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	// 1. Direct routeStream tests (targetAddr points to real loopback echo server so any physical leak would hit echoHits).
	runRouteStream := func(host, app string) (failed bool, echoed bool) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		var estCalled, failCalled atomic.Bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer c2.Close()
			rtr.routeStream(ctx, c2, echoAddr, host, app, nil,
				func() error {
					estCalled.Store(true)
					return nil
				},
				func() {
					failCalled.Store(true)
				},
			)
		}()

		_ = c1.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(c1, "PING")
		buf := make([]byte, 4)
		_, rErr := io.ReadFull(c1, buf)
		_ = c1.Close()
		<-done
		return failCalled.Load() && !estCalled.Load(), rErr == nil && string(buf) == "PING"
	}

	if failed, echoed := runRouteStream("daily-cloudcode-pa.googleapis.com", "antigravity-tools.exe"); !failed || echoed {
		t.Fatalf("expected fail-closed block for daily-cloudcode-pa.googleapis.com (failed=%v echoed=%v)", failed, echoed)
	}
	if failed, echoed := runRouteStream("chatgpt.com", "chrome.exe"); !failed || echoed {
		t.Fatalf("expected fail-closed block for chatgpt.com (failed=%v echoed=%v)", failed, echoed)
	}
	if failed, echoed := runRouteStream("8.47.69.0", "language_server.exe"); !failed || echoed {
		t.Fatalf("expected fail-closed block for language_server.exe (failed=%v echoed=%v)", failed, echoed)
	}
	if echoHits.Load() != 0 {
		t.Fatalf("expected ZERO direct physical dials for blocked strict AI targets while MasterEnabled=false, got %d", echoHits.Load())
	}

	// 2. Live SOCKS5 & HTTP CONNECT proxy tests with MasterEnabled=false for daily-cloudcode-pa.googleapis.com.
	sConn, sErr := net.DialTimeout("tcp", rtr.Addr(), 2*time.Second)
	if sErr != nil {
		t.Fatalf("dial socks5: %v", sErr)
	}
	_, _ = sConn.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	_, _ = io.ReadFull(sConn, greet)
	host := "daily-cloudcode-pa.googleapis.com"
	sReq := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, []byte(host)...)
	sReq = append(sReq, 0x01, 0xBB) // port 443
	_, _ = sConn.Write(sReq)
	rep := make([]byte, 10)
	_ = sConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, rErr := io.ReadFull(sConn, rep); rErr != nil || rep[1] == 0x00 {
		_ = sConn.Close()
		t.Fatalf("expected SOCKS5 failure reply for daily-cloudcode-pa while MasterEnabled=false, got err=%v rep=%x", rErr, rep)
	}
	_ = sConn.Close()

	// 3. HandleTunTargetForApp & DialForAntigravityEngine also fail closed when MasterEnabled=false.
	if _, err := rtr.HandleTunTargetForApp(ctx, echoAddr, "daily-cloudcode-pa.googleapis.com", "language_server.exe"); err == nil {
		t.Fatal("expected HandleTunTargetForApp to fail closed for strict AI host when MasterEnabled=false")
	}
	if _, _, err := rtr.DialForAntigravityEngine(ctx, "daily-cloudcode-pa.googleapis.com", 443, []byte("HELLO"), true); err == nil {
		t.Fatal("expected DialForAntigravityEngine to fail closed when MasterEnabled=false")
	}
	if echoHits.Load() != 0 {
		t.Fatalf("expected ZERO echo hits across TUN/AG fail-closed checks, got %d", echoHits.Load())
	}

	// 4. Normal non-AI direct target MUST continue working via laneDirectBypass when MasterEnabled=false.
	if failed, echoed := runRouteStream("example.com", "chrome.exe"); failed || !echoed {
		t.Fatalf("expected normal non-AI target to route direct cleanly when MasterEnabled=false (failed=%v echoed=%v)", failed, echoed)
	}
	loopbackSOCKS := dialViaSOCKS5(t, rtr.Addr(), echoHost, echoPort)
	assertEchoRoundtrip(t, loopbackSOCKS, "direct-non-ai-ok")
	_ = loopbackSOCKS.Close()

	logs := strings.Join(diag.GetLines(), "\n")
	if !strings.Contains(logs, "ROUTER: fail-closed blocked strict AI leak") {
		t.Fatalf("expected fail-closed diag log, got:\n%s", logs)
	}
}

func TestDialHedgedAlt_StrictAISkipsAIGeoBlockedAndPlaintextHTTPAndPrefersEncrypted(t *testing.T) {
	trueFlag := true

	t.Run("skips_aigeoblocked_as45102_entry_banned_and_plaintext_http_https", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		echoAddr, stopEcho := startLoopbackEchoServer(t)
		defer stopEcho()

		stallPort, stopStall := startStalledSOCKS5Backend(t, 2500*time.Millisecond)
		defer stopStall()
		geoBlockedPort, geoBlockedHits, stopGeoBlocked := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopGeoBlocked()
		asnBlockedPort, asnBlockedHits, stopASNBlocked := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopASNBlocked()
		entryBannedPort, entryBannedHits, stopEntryBanned := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopEntryBanned()
		httpsPort, httpsHits, stopHTTPS := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopHTTPS()
		httpPort, httpHits, stopHTTP := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopHTTP()
		cleanUSPort, cleanUSHits, stopCleanUS := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopCleanUS()

		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			{ID: "stalled_de", Protocol: "socks5", Host: "127.0.0.1", Port: stallPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 5},
			{ID: "ai_geoblocked_nl", Protocol: "socks5", Host: "127.0.0.1", Port: geoBlockedPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, AIGeoBlocked: &trueFlag, PingMs: 6},
			{ID: "as45102_fr", Protocol: "socks5", Host: "127.0.0.1", Port: asnBlockedPort, CountryCode: "FR", EgressASN: "AS45102 Alibaba (US) Technology Co., Ltd.", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 7},
			{ID: "entry_ru_se", Protocol: "socks5", Host: "127.0.0.1", Port: entryBannedPort, CountryCode: "SE", EntryCountry: "RU", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 8},
			{ID: "https_plain_gb", Protocol: "https", Host: "127.0.0.1", Port: httpsPort, CountryCode: "GB", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 9},
			{ID: "http_plain_fi", Protocol: "http", SourceURL: "custom", Host: "127.0.0.1", Port: httpPort, CountryCode: "FI", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 10},
			{ID: "clean_us", Protocol: "socks5", Host: "127.0.0.1", Port: cleanUSPort, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 40},
		})
		pm.SelectBestNode("AUTO")
		if act := pm.GetActiveNode(); act == nil || act.ID != "stalled_de" {
			t.Fatalf("expected activeNode=stalled_de, got %+v", act)
		}

		rtr := NewRouter(pm, nil, nil, dir)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		conn, usedNode, respBuf, err := dialOverseasAndReplayForApp(ctx, rtr, echoAddr, "daily-cloudcode-pa.googleapis.com", "language_server.exe", []byte("GET / HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com\r\n\r\n"), nil)
		if err != nil || conn == nil || usedNode == nil || usedNode.ID != "clean_us" || len(respBuf) == 0 {
			t.Fatalf("expected hedged strictAI dial to route via clean_us: used=%+v resp=%q err=%v", usedNode, string(respBuf), err)
		}
		_ = conn.Close()
		if cleanUSHits.Load() == 0 {
			t.Fatal("expected clean_us to receive hedged strictAI connection")
		}
		if geoBlockedHits.Load() != 0 || asnBlockedHits.Load() != 0 || entryBannedHits.Load() != 0 || httpsHits.Load() != 0 || httpHits.Load() != 0 {
			t.Fatalf("forbidden strictAI nodes were dialed! geoBlocked=%d as45102=%d entryRU=%d https=%d http=%d",
				geoBlockedHits.Load(), asnBlockedHits.Load(), entryBannedHits.Load(), httpsHits.Load(), httpHits.Load())
		}
	})

	t.Run("skips_socks5_when_encrypted_node_exists_in_strictAI", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		echoAddr, stopEcho := startLoopbackEchoServer(t)
		defer stopEcho()

		stallPort, stopStall := startStalledSOCKS5Backend(t, 2500*time.Millisecond)
		defer stopStall()
		socksPort, socksHits, stopSocks := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopSocks()

		encLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen enc: %v", err)
		}
		defer encLn.Close()
		var encHits atomic.Int32
		go func() {
			for {
				c, aErr := encLn.Accept()
				if aErr != nil {
					return
				}
				encHits.Add(1)
				_ = c.Close()
			}
		}()
		encPort := encLn.Addr().(*net.TCPAddr).Port

		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			{ID: "stalled_de", Protocol: "socks5", Host: "127.0.0.1", Port: stallPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 5},
			{ID: "socks5_nl_fast", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 8},
			{ID: "vless_us_enc", Protocol: "vless", Transport: "tcp", Security: "tls", UUID: "11111111-1111-1111-1111-111111111111", Host: "127.0.0.1", Port: encPort, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, GoogleClean: &trueFlag, CFClean: &trueFlag, PingMs: 35},
		})
		pm.SelectBestNode("AUTO")

		rtr := NewRouter(pm, nil, nil, dir)
		ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
		defer cancel()

		_, _, _, _ = dialOverseasAndReplayForApp(ctx, rtr, echoAddr, "daily-cloudcode-pa.googleapis.com", "language_server.exe", []byte("GET / HTTP/1.1\r\n\r\n"), nil)
		if encHits.Load() == 0 {
			t.Fatal("expected encrypted vless_us_enc candidate to be attempted in strictAI hedge")
		}
		if socksHits.Load() != 0 {
			t.Fatalf("expected plaintext socks5_nl_fast skipped when encrypted node exists in strictAI hedge, got socksHits=%d", socksHits.Load())
		}
	})
}

func TestSanitizePreloadedVerifiedPool_RejectsBannedEntryCountry(t *testing.T) {
	in := []harvester.ProxyNode{
		{
			ID:           "ru_entry_fake_cz",
			Protocol:     "vless",
			Host:         "cz-next.mediastvor.cc",
			Port:         443,
			CountryCode:  "CZ",
			EntryCountry: "RU",
			IsAlive:      true,
			E2EVerified:  true,
		},
		{
			ID:           "clean_de",
			Protocol:     "vless",
			Host:         "de.example.net",
			Port:         443,
			CountryCode:  "DE",
			EntryCountry: "DE",
			IsAlive:      true,
			E2EVerified:  true,
		},
	}
	out := sanitizePreloadedVerifiedPool(in)
	if len(out) != 1 || out[0].ID != "clean_de" {
		t.Fatalf("expected only clean_de after sanitizing RU entry relay, got %+v", out)
	}
}

func TestStart_EnrichAndPurgePreloadedPoisonedEntryNodes(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	strats := make([]desync.Strategy, 0, config.TargetDesyncPoolSize)
	for i := 0; i < config.TargetDesyncPoolSize; i++ {
		strats = append(strats, desync.Strategy{ID: 500 + i, Name: fmt.Sprintf("EntryPurge-S-%d", i), Type: 6, SplitPos: 2, Score: 90})
	}
	seedTestStrategies(t, dir, strats)

	origLookup := lookupEntryIPCountriesBatchFn
	origTombstones := checker.Tombstones
	checker.Tombstones = checker.NewTombstoneManager()
	t.Cleanup(func() {
		lookupEntryIPCountriesBatchFn = origLookup
		checker.Tombstones = origTombstones
	})

	var batchCalled atomic.Int32
	lookupEntryIPCountriesBatchFn = func(_ context.Context, hosts []string, directDial func(context.Context, string, string) (net.Conn, error)) map[string]string {
		batchCalled.Add(1)
		if directDial == nil {
			t.Fatal("expected enrichAndPurgePreloadedEntries to pass DialPhysicalOrDirect")
		}
		out := make(map[string]string, len(hosts))
		for _, h := range hosts {
			switch h {
			case "95.129.234.108", "cz-next.mediastvor.cc":
				out[h] = "RU"
			case "nl-real.example.net":
				out[h] = "NL"
			}
		}
		return out
	}

	poolPath := filepath.Join(dir, "data", "verified_overseas_pool.json")
	if err := os.MkdirAll(filepath.Dir(poolPath), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	legacyJSON := `[
  {"id":"vless_95.129.234.108_8443","protocol":"vless","host":"95.129.234.108","port":8443,"country_code":"AZ","is_alive":true,"e2e_verified":true,"ping_ms":27},
  {"id":"vless_cz_next","protocol":"vless","host":"cz-next.mediastvor.cc","port":443,"country_code":"CZ","is_alive":true,"e2e_verified":true,"ping_ms":35},
  {"id":"vless_nl_real","protocol":"vless","host":"nl-real.example.net","port":443,"country_code":"NL","is_alive":true,"e2e_verified":true,"ping_ms":45}
]`
	if err := os.WriteFile(poolPath, []byte(legacyJSON), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer dohSrv.Close()
	dohClient := dns.NewDoHClient(nil)
	dohClient.SetEndpoints([]string{dohSrv.URL})

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, dohClient, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	rtr.StrategyPool().SetIntervalsForTest(10 * time.Minute)
	rtr.DNSHealth().SetIntervalsForTest(10*time.Minute, 10*time.Minute, 10*time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	if batchCalled.Load() != 1 {
		t.Fatalf("expected lookupEntryIPCountriesBatchFn called once during Start(), got %d", batchCalled.Load())
	}
	nodes := pm.GetNodes()
	if len(nodes) != 1 || nodes[0].ID != "vless_nl_real" || nodes[0].EntryCountry != "NL" {
		t.Fatalf("expected only vless_nl_real (EntryCountry=NL) in RAM after Start(), got %+v", nodes)
	}
	if !checker.Tombstones.IsTombstoned("95.129.234.108") || !checker.Tombstones.IsTombstoned("cz-next.mediastvor.cc") {
		t.Fatal("expected poisoned RU-entry hosts to be tombstoned on Start()")
	}
	saved, err := harvester.LoadVerifiedPool(poolPath)
	if err != nil {
		t.Fatalf("LoadVerifiedPool: %v", err)
	}
	if len(saved) != 1 || saved[0].ID != "vless_nl_real" || saved[0].EntryCountry != "NL" {
		t.Fatalf("expected sanitized pool persisted to disk with EntryCountry=NL, got %+v", saved)
	}
}

func TestSyncTunBypasses_NoDoubleCallWhenResolveAddsNoNewIPs(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	origUpdate := updateProxyBypassesFn
	t.Cleanup(func() { updateProxyBypassesFn = origUpdate })

	var calls [][]string
	var mu sync.Mutex
	updateProxyBypassesFn = func(_ *tun.Manager, ips []net.IP) {
		strs := make([]string, len(ips))
		for i, ip := range ips {
			strs[i] = ip.String()
		}
		mu.Lock()
		calls = append(calls, strs)
		mu.Unlock()
	}

	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if len(raw) < 12 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		q, qErr := dns.ParseDNSQuestion(raw)
		if qErr != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var resp []byte
		if strings.EqualFold(q.Name, "new-relay.example.net") {
			resp, _ = dns.BuildDNSResponseA(raw, net.ParseIP("203.0.113.55"), 60)
		} else {
			// Duplicate of static node IP 198.51.100.10 -> should NOT trigger a second UpdateProxyBypasses call!
			resp, _ = dns.BuildDNSResponseA(raw, net.ParseIP("198.51.100.10"), 60)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	dohClient := dns.NewDoHClient(nil)
	dohClient.SetEndpoints([]string{dohSrv.URL})
	tunMgr := tun.NewManager("127.0.0.1:0", dohClient)
	rtr := NewRouter(nil, tunMgr, dohClient, dir)

	// Case 1: domain resolves ONLY to already-present IP 198.51.100.10 -> UpdateProxyBypasses called once.
	rtr.syncTunBypasses(context.Background(), []harvester.ProxyNode{
		{Host: "198.51.100.10", Port: 443},
		{Host: "dup-relay.example.net", Port: 443},
	})
	mu.Lock()
	c1 := len(calls)
	calls = nil
	mu.Unlock()
	if c1 != 1 {
		t.Fatalf("expected exactly 1 UpdateProxyBypasses call when resolved IP was already present, got %d", c1)
	}

	// Case 2: domain resolves to a NEW IP 203.0.113.55 -> UpdateProxyBypasses called twice, second contains both.
	rtr.syncTunBypasses(context.Background(), []harvester.ProxyNode{
		{Host: "198.51.100.10", Port: 443},
		{Host: "new-relay.example.net", Port: 443},
	})
	mu.Lock()
	c2 := append([][]string(nil), calls...)
	mu.Unlock()
	if len(c2) != 2 || len(c2[0]) != 1 || len(c2[1]) != 2 {
		t.Fatalf("expected 2 UpdateProxyBypasses calls with [1 IP] then [2 IPs], got %+v", c2)
	}
}

func startTestHybridSOCKS5Backend(t *testing.T, domainRedirectAddr string) (int, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hybrid socks5: %v", err)
	}
	var hits atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
					return
				}
				var dstHost string
				switch req[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					dstHost = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(conn, l[:]); err != nil {
						return
					}
					b := make([]byte, l[0])
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					dstHost = string(b)
				case 0x04:
					var ip [16]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					dstHost = net.IP(ip[:]).String()
				default:
					return
				}
				var p [2]byte
				if _, err := io.ReadFull(conn, p[:]); err != nil {
					return
				}
				dstPort := binary.BigEndian.Uint16(p[:])
				target := net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort)))
				if net.ParseIP(dstHost) == nil {
					target = domainRedirectAddr
				}
				hits.Add(1)
				up, dErr := (&net.Dialer{Timeout: 2 * time.Second}).Dial("tcp", target)
				if dErr != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				go func() {
					_, _ = io.Copy(up, conn)
					_ = up.Close()
				}()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &hits, func() {
		_ = ln.Close()
		<-done
	}
}

func TestRouter_ColdStartAntigravityProbeGate_HedgeGeminiClean_AndChromeUDP(t *testing.T) {
	// 1. Cold-start singleflight on-demand AI probe prevents HTTP 400 unverified nodes from serving Antigravity.
	t.Run("cold_start_singleflight_probes_and_gates_unverified", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		echoAddr, stopEcho := startLoopbackEchoServer(t)
		defer stopEcho()

		badTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":400,"message":"User location is not supported for the API use."}}`))
		}))
		defer badTLS.Close()
		goodTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer goodTLS.Close()

		badPort, badHits, stopBad := startTestHybridSOCKS5Backend(t, echoAddr)
		defer stopBad()
		goodPort, goodHits, stopGood := startTestHybridSOCKS5Backend(t, echoAddr)
		defer stopGood()

		trueFlag := true
		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			{ID: "de_bad_geo400", Protocol: "socks5", Host: "127.0.0.1", Port: badPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: false, CFClean: &trueFlag, PingMs: 10},
			{ID: "nl_good_ai", Protocol: "socks5", Host: "127.0.0.1", Port: goodPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: false, CFClean: &trueFlag, PingMs: 45},
		})
		if pm.HasReadyAntigravityNodes() {
			t.Fatal("expected HasReadyAntigravityNodes() == false before cold-start probe")
		}

		rtr := NewRouter(pm, nil, nil, dir)

		// Verify loopback-only short-circuit without hook runs instantaneously (<200ms).
		fastStart := time.Now()
		rtr.ensureAntigravityReadyOnColdStart(context.Background())
		if time.Since(fastStart) > 250*time.Millisecond {
			t.Fatalf("expected loopback-only cold-start fast skip, took %v", time.Since(fastStart))
		}

		var probeInvocations atomic.Int32
		rtr.agColdStartProbeFn = func(ctx context.Context, cands []harvester.ProxyNode, maxNodes int, timeout time.Duration) int {
			probeInvocations.Add(1)
			// Brief delay so concurrent goroutines exercise singleflight wait together.
			time.Sleep(80 * time.Millisecond)
			return rtr.probeTopAntigravityAIWithFn(ctx, cands, maxNodes, timeout, func(pCtx context.Context, node harvester.ProxyNode, dialFn checker.E2EDialFunc, pTimeout time.Duration) error {
				srv := goodTLS
				if node.ID == "de_bad_geo400" {
					srv = badTLS
				}
				tr := srv.Client().Transport.(*http.Transport).Clone()
				tr.DisableKeepAlives = true
				tr.DialContext = func(dCtx context.Context, _ string, addr string) (net.Conn, error) {
					return dialFn(dCtx, node, addr)
				}
				defer tr.CloseIdleConnections()
				req, reqErr := http.NewRequestWithContext(pCtx, http.MethodGet, srv.URL, nil)
				if reqErr != nil {
					return reqErr
				}
				resp, doErr := (&http.Client{Transport: tr, Timeout: pTimeout}).Do(req)
				if doErr != nil {
					return doErr
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusBadRequest && strings.Contains(strings.ToLower(string(body)), "user location is not supported") {
					return errors.New("HTTP 400 user location is not supported")
				}
				return nil
			})
		}

		const concurrentDials = 4
		var wg sync.WaitGroup
		errCh := make(chan error, concurrentDials)
		labelCh := make(chan string, concurrentDials)
		for i := 0; i < concurrentDials; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				dCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
				defer cancel()
				conn, label, err := rtr.DialForAntigravityEngine(dCtx, "daily-cloudcode-pa.googleapis.com", 443, []byte("GET / HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com\r\n\r\n"), false)
				if err != nil {
					errCh <- err
					return
				}
				_ = conn.Close()
				labelCh <- label
			}()
		}
		wg.Wait()
		close(errCh)
		close(labelCh)

		for err := range errCh {
			t.Fatalf("concurrent DialForAntigravityEngine failed: %v", err)
		}
		if probeInvocations.Load() != 1 {
			t.Fatalf("expected singleflight cold-start AI probe to execute once for %d concurrent dials, got %d", concurrentDials, probeInvocations.Load())
		}
		if !pm.HasReadyAntigravityNodes() {
			t.Fatal("expected HasReadyAntigravityNodes() == true after cold-start probe")
		}
		for label := range labelCh {
			if !strings.Contains(label, "NL ") {
				t.Fatalf("expected all concurrent dials to land on NL nl_good_ai, got %q", label)
			}
		}
		// badPort received 1 probe HTTP request and ZERO Antigravity engine payload dials!
		if badHits.Load() != 1 {
			t.Fatalf("expected de_bad_geo400 to receive only 1 cold-start probe and 0 engine dials, got %d hits", badHits.Load())
		}
		if goodHits.Load() != int32(1+concurrentDials) {
			t.Fatalf("expected nl_good_ai to receive 1 probe + %d engine dials, got %d", concurrentDials, goodHits.Load())
		}
	})

	// 2. dialHedgedAlt with needGemini skips GeminiClean=false and prefers GeminiClean=true over unprobed.
	t.Run("hedged_dial_needGemini_prefers_GeminiClean_true_and_skips_false", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		echoAddr, stopEcho := startLoopbackEchoServer(t)
		defer stopEcho()

		stallPort, stopStall := startStalledSOCKS5Backend(t, 2500*time.Millisecond)
		defer stopStall()
		dirtyGeminiPort, dirtyGeminiHits, stopDirtyGemini := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopDirtyGemini()
		unprobedPort, unprobedHits, stopUnprobed := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopUnprobed()
		cleanGeminiPort, cleanGeminiHits, stopCleanGemini := startLoopbackSOCKS5Backend(t, echoAddr)
		defer stopCleanGemini()

		trueFlag := true
		falseFlag := false
		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			{ID: "stalled_de", Protocol: "socks5", Host: "127.0.0.1", Port: stallPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, GeminiClean: &trueFlag, PingMs: 5},
			{ID: "dirty_gemini_nl", Protocol: "socks5", Host: "127.0.0.1", Port: dirtyGeminiPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, GeminiClean: &falseFlag, PingMs: 7},
			{ID: "unprobed_fr", Protocol: "socks5", Host: "127.0.0.1", Port: unprobedPort, CountryCode: "FR", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 12},
			{ID: "clean_gemini_us", Protocol: "socks5", Host: "127.0.0.1", Port: cleanGeminiPort, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, GeminiClean: &trueFlag, PingMs: 40},
		})
		pm.SelectBestNode("AUTO")
		if act := pm.GetActiveNode(); act == nil || act.ID != "stalled_de" {
			t.Fatalf("expected activeNode=stalled_de, got %+v", act)
		}

		rtr := NewRouter(pm, nil, nil, dir)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		conn, used, respBuf, err := dialOverseasAndReplayForApp(ctx, rtr, echoAddr, "optimizationguide-pa.googleapis.com", "chrome.exe", []byte("GET / HTTP/1.1\r\nHost: optimizationguide-pa.googleapis.com\r\n\r\n"), nil)
		if err != nil || conn == nil || used == nil || used.ID != "clean_gemini_us" || len(respBuf) == 0 {
			t.Fatalf("expected hedged dial for optimizationguide-pa.googleapis.com to pick clean_gemini_us, got used=%+v resp=%q err=%v", used, string(respBuf), err)
		}
		_ = conn.Close()
		if dirtyGeminiHits.Load() != 0 || unprobedHits.Load() != 0 || cleanGeminiHits.Load() == 0 {
			t.Fatalf("unexpected backend hits: dirtyGemini=%d unprobed=%d cleanGemini=%d", dirtyGeminiHits.Load(), unprobedHits.Load(), cleanGeminiHits.Load())
		}
	})

	// 3. Chrome AI hosts + GoogleAIHost always bypass UDP:443 when MasterEnabled=true and classify to laneOverseas.
	t.Run("chrome_ai_hosts_udp_bypass_and_strict_ai_routing", func(t *testing.T) {
		dir := setupIsolatedRouterConfig(t)
		rtr := NewRouter(nil, nil, nil, dir)
		chromeAIHosts := []string{
			"optimizationguide-pa.googleapis.com",
			"geller-pa.googleapis.com",
			"chromegemini-pa.googleapis.com",
			"proactivebackend-pa.googleapis.com",
			"clientservices.googleapis.com",
			"gemini.google.com",
			"aistudio.google.com",
		}

		if err := config.Update(func(c *config.AppConfig) {
			c.MasterEnabled = true
			c.OverseasEnabled = false
		}); err != nil {
			t.Fatalf("config.Update: %v", err)
		}
		for _, h := range chromeAIHosts {
			if !rtr.TunShouldBypassUDPForApp("142.250.74.14:443", h, "chrome.exe") {
				t.Fatalf("expected TunShouldBypassUDPForApp(%q) == true when MasterEnabled=true", h)
			}
			if !isStrictAIHostOrApp(h, "chrome.exe") {
				t.Fatalf("expected isStrictAIHostOrApp(%q) == true", h)
			}
		}

		if err := config.Update(func(c *config.AppConfig) {
			c.OverseasEnabled = true
		}); err != nil {
			t.Fatalf("config.Update: %v", err)
		}
		cfg := config.Get()
		for _, h := range chromeAIHosts {
			if lane, _ := rtr.classifyTarget(cfg, h+":443", h, "chrome.exe"); lane != laneOverseas {
				t.Fatalf("expected classifyTarget(%q) == laneOverseas, got %s", h, lane)
			}
		}

		if err := config.Update(func(c *config.AppConfig) {
			c.MasterEnabled = false
		}); err != nil {
			t.Fatalf("config.Update: %v", err)
		}
		if rtr.TunShouldBypassUDPForApp("142.250.74.14:443", "optimizationguide-pa.googleapis.com", "chrome.exe") {
			t.Fatal("expected TunShouldBypassUDPForApp == false when MasterEnabled=false")
		}
	})
}

func TestV210191PoolQualitySortingGraceDropAndDesktopAppRouting(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	rtr := NewRouter(nil, nil, nil, dir)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.YouTubeDesync = true
		c.DiscordDesync = true
		c.SmartAutoDetect = true
		c.AutoSmartDNS = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	// 1. selectLatencyFilteredPool ranks >=15 Mbps fast node ahead of 100 kbps turtle even when ping is lower.
	filtered := selectLatencyFilteredPool([]harvester.ProxyNode{
		{ID: "turtle_100k", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 35, SpeedMbps: 0.1},
		{ID: "fast_35m", Host: "198.51.100.2", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 95, SpeedMbps: 35.0},
		{ID: "unmeasured_ok", Host: "198.51.100.3", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 40, SpeedMbps: 0},
	})
	if len(filtered) != 3 || filtered[0].ID != "fast_35m" || filtered[len(filtered)-1].ID != "turtle_100k" {
		t.Fatalf("unexpected selectLatencyFilteredPool ordering: %+v", filtered)
	}

	// 2. collectGraceVerifiedNodes drops slow/turtle legacy nodes when >= 5 fresh E2E nodes exist.
	fresh5 := []harvester.ProxyNode{
		{ID: "e1", Host: "198.51.100.11", Port: 443, CountryCode: "DE"},
		{ID: "e2", Host: "198.51.100.12", Port: 443, CountryCode: "NL"},
		{ID: "e3", Host: "198.51.100.13", Port: 443, CountryCode: "FR"},
		{ID: "e4", Host: "198.51.100.14", Port: 443, CountryCode: "US"},
		{ID: "e5", Host: "198.51.100.15", Port: 443, CountryCode: "FI"},
	}
	sessionOld := []harvester.ProxyNode{
		{ID: "old_slow_ping", Host: "198.51.100.21", Port: 443, CountryCode: "DE", PingMs: 2200},
		{ID: "old_turtle", Host: "198.51.100.22", Port: 443, CountryCode: "NL", PingMs: 80, SpeedMbps: 0.15},
		{ID: "old_healthy", Host: "198.51.100.23", Port: 443, CountryCode: "SE", PingMs: 75, SpeedMbps: 22.0},
	}
	keptGrace := collectGraceVerifiedNodes(sessionOld, fresh5, nil, nil, nil, nil)
	if len(keptGrace) != 1 || keptGrace[0].ID != "old_healthy" {
		t.Fatalf("expected only old_healthy preserved in grace when >=5 E2E exist, got %+v", keptGrace)
	}

	// 3. REQ-23: desktop Windows apps & browsers route restricted targets properly while RU & LAN/DVA go direct.
	cfg := config.Get()
	cases := []struct {
		addr   string
		domain string
		app    string
		want   laneKind
	}{
		{"192.168.1.50:445", "dva", "explorer.exe", laneDirect},
		{"77.88.55.242:443", "gosuslugi.ru", "firefox.exe", laneDirect},
		{"142.250.74.14:443", "www.youtube.com", "ZennoBrowser.exe", laneDesync},
		{"172.217.114.4:443", "rr3---sn-4g5ednsz.googlevideo.com", "chrome.exe", laneDesync},
		{"162.159.135.42:443", "discord.com", "Discord.exe", laneOverseas},
		{"104.18.32.47:443", "chatgpt.com", "ChatGPT.exe", laneOverseas},
		{"104.18.32.48:443", "api.anthropic.com", "Claude.exe", laneOverseas},
		{"149.154.167.91:443", "", "Telegram.exe", laneOverseas},
		{"151.101.1.1:443", "api.spotify.com", "Spotify.exe", laneOverseas},
	}
	for _, tc := range cases {
		got, _ := rtr.classifyTarget(cfg, tc.addr, tc.domain, tc.app)
		if tc.want == laneAutoHeal && got != laneAutoHeal && got != laneSmartDNS && got != laneOverseas {
			t.Fatalf("classifyTarget(%q, %q, %q) = %s, want non-direct bypass lane", tc.addr, tc.domain, tc.app, got)
		} else if tc.want != laneAutoHeal && got != tc.want {
			t.Fatalf("classifyTarget(%q, %q, %q) = %s, want %s", tc.addr, tc.domain, tc.app, got, tc.want)
		}
	}
}

func TestV210192GracePruneAndRarePingCap(t *testing.T) {
	// 1. selectLatencyFilteredPool drops extreme >1600ms rare nodes when Tier0..2 has >=3 nodes, keeping <=1600ms rare fallback.
	pool := []harvester.ProxyNode{
		{ID: "de_fast", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 90, SpeedMbps: 25.0},
		{ID: "nl_fast", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 110, SpeedMbps: 20.0},
		{ID: "fi_fast", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "FI", IsAlive: true, E2EVerified: true, PingMs: 140, SpeedMbps: 18.0},
		{ID: "jp_1500", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "JP", IsAlive: true, E2EVerified: true, PingMs: 1500},
		{ID: "tw_1858", Protocol: "anytls", Host: "198.51.100.5", Port: 443, CountryCode: "TW", IsAlive: true, E2EVerified: true, PingMs: 1858},
	}
	filtered := selectLatencyFilteredPool(pool)
	kept := make(map[string]bool, len(filtered))
	for _, n := range filtered {
		kept[n.ID] = true
	}
	if !kept["jp_1500"] || kept["tw_1858"] {
		t.Fatalf("expected jp_1500 kept and extreme tw_1858 pruned, got %+v", kept)
	}

	// 2. collectGraceVerifiedNodes drops >1200ms and <1.5 Mbps nodes even with 2 fresh E2E nodes.
	fresh2 := []harvester.ProxyNode{
		{ID: "f1", Host: "198.51.100.11", Port: 443, CountryCode: "DE", PingMs: 80},
		{ID: "f2", Host: "198.51.100.12", Port: 443, CountryCode: "NL", PingMs: 95},
	}
	session := []harvester.ProxyNode{
		{ID: "old_ext", Host: "198.51.100.21", Port: 443, CountryCode: "TW", PingMs: 1858},
		{ID: "old_turtle", Host: "198.51.100.22", Port: 443, CountryCode: "HK", PingMs: 180, SpeedMbps: 0.4},
		{ID: "old_ok", Host: "198.51.100.23", Port: 443, CountryCode: "FR", PingMs: 110, SpeedMbps: 16.0},
	}
	grace := collectGraceVerifiedNodes(session, fresh2, nil, nil, nil, nil)
	if len(grace) != 1 || grace[0].ID != "old_ok" {
		t.Fatalf("expected only old_ok preserved with 2 fresh E2E nodes, got %+v", grace)
	}
}

func TestExecuteDesyncOrFallback_ReplayAndNonKernelYouTubeCooldown(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.YouTubeDesync = true
		c.OverseasEnabled = false
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	// Dead-on-first-write SOCKS5 node (simulates proxy/TSPU RST right after ClientHello) + healthy backup.
	dropLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen drop socks5: %v", err)
	}
	defer dropLn.Close()
	go func() {
		for {
			c, aErr := dropLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 32)
				n, rErr := conn.Read(buf)
				if rErr != nil || n < 3 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				_, _ = conn.Read(make([]byte, 256)) // CONNECT request
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				_, _ = conn.Read(make([]byte, 512)) // consume first ClientHello, then drop without response
			}(c)
		}
	}()
	dropPort := dropLn.Addr().(*net.TCPAddr).Port
	goodPort, goodHits, stopGood := startLoopbackSOCKS5Backend(t, echoAddr)
	defer stopGood()

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_drop_first", Protocol: "socks5", Host: "127.0.0.1", Port: dropPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10},
		{ID: "nl_good_backup", Protocol: "socks5", Host: "127.0.0.1", Port: goodPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 25},
	})
	pm.SelectBestNode("AUTO")
	rtr := NewRouter(pm, nil, nil, dir)
	_ = config.Update(func(c *config.AppConfig) { c.OverseasEnabled = false })

	// 1. Non-kernel cooldown tracks www.youtube.com without flipping global googlevideo media route; kernel mode ignores it.
	rtr.recordDesyncTargetFailure("www.youtube.com", true)
	if rtr.isDesyncTargetInCooldown("www.youtube.com", true) {
		t.Fatal("kernelActive=true must not place www.youtube.com in direct desync cooldown")
	}
	rtr.recordDesyncTargetFailure("www.youtube.com", false)
	if !rtr.isDesyncTargetInCooldown("www.youtube.com", false) {
		t.Fatal("expected kernelActive=false failure to enable cooldown for www.youtube.com")
	}
	if rtr.GetYouTubeMediaRoute() != "desync" {
		t.Fatalf("www.youtube.com non-kernel cooldown must not flip googlevideo media route, got %q", rtr.GetYouTubeMediaRoute())
	}
	rtr.clearVideoDesyncCooldown("www.youtube.com")
	if rtr.isDesyncTargetInCooldown("www.youtube.com", false) {
		t.Fatal("expected clearVideoDesyncCooldown to clear www.youtube.com")
	}

	// 2. Closed direct target enters executeDesyncOrFallback overseas path when OverseasEnabled=true and fails over via overseasFirstWriteConn.
	_ = config.Update(func(c *config.AppConfig) { c.OverseasEnabled = true })
	cfg := config.Get()
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead direct: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	clientSide, routerSide := net.Pipe()
	defer clientSide.Close()
	done := make(chan bool, 1)
	go func() {
		defer routerSide.Close()
		_, _, ok := rtr.executeDesyncOrFallback(context.Background(), routerSide, deadAddr, "www.youtube.com", "curl.exe", nil, cfg, func() error { return nil }, func() {})
		done <- ok
	}()

	_ = clientSide.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := clientSide.Write([]byte("hello-yt-failover")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	resp := make([]byte, 64)
	n, err := clientSide.Read(resp)
	if err != nil || string(resp[:n]) != "hello-yt-failover" {
		t.Fatalf("expected failover echo 'hello-yt-failover', got %q (err=%v)", string(resp[:n]), err)
	}
	_ = clientSide.Close()
	if !<-done || goodHits.Load() == 0 {
		t.Fatalf("expected executeDesyncOrFallback to recover via nl_good_backup (goodHits=%d)", goodHits.Load())
	}
}

func TestStage1PuzzlesAndSurvivalDirectBypass(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(cfg *config.AppConfig) {
		cfg.MasterEnabled = true
		cfg.OverseasEnabled = true
		cfg.YouTubeDesync = true
		cfg.AutoSmartDNS = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	rtr := NewRouter(nil, nil, nil, dir)
	cfg := config.Get()

	pnsCases := []struct {
		name    string
		addr    string
		domain  string
		appName string
		appPath string
		want    laneKind
	}{
		{
			name:    "launcher exe HTTP proxy foreign CDN",
			addr:    "ztmslg-cdn.hwrescdn.com:443",
			domain:  "ztmslg-cdn.hwrescdn.com",
			appName: "Puzzles && Survival.exe",
			appPath: `C:\Users\FEDMAN\AppData\Roaming\37games\Puzzles & Survival\Puzzles && Survival.exe`,
			want:    laneDirect,
		},
		{
			name:    "game.exe inside 37games tree raw IP TCP:8013",
			addr:    "82.23.136.122:8013",
			domain:  "",
			appName: "game.exe",
			appPath: `C:\Users\FEDMAN\AppData\Roaming\37games\Puzzles & Survival\v17\ztmslg\game.exe`,
			want:    laneDirect,
		},
		{
			name:    "downloader.exe inside 37games tree",
			addr:    "151.236.120.93:443",
			domain:  "",
			appName: "downloader.exe",
			appPath: `C:\Users\FEDMAN\AppData\Roaming\37games\Puzzles & Survival\downloader.exe`,
			want:    laneDirect,
		},
		{
			name:    "direct game domain without app path",
			addr:    "gpassport.pnsofficial.com:443",
			domain:  "gpassport.pnsofficial.com",
			appName: "curl.exe",
			want:    laneDirect,
		},
		{
			name:    "unrelated game.exe must NOT be forced to laneDirect",
			addr:    "api.othergame.com:443",
			domain:  "api.othergame.com",
			appName: "game.exe",
			appPath: `C:\Games\OtherStudio\game.exe`,
			want:    laneOverseas,
		},
		{
			name:    "unrelated game.exe to YouTube uses max-speed laneDesync under YouTubeDesync=true",
			addr:    "www.youtube.com:443",
			domain:  "www.youtube.com",
			appName: "game.exe",
			appPath: `C:\Games\OtherStudio\game.exe`,
			want:    laneDesync,
		},
	}

	for _, tc := range pnsCases {
		got, _ := rtr.classifyTargetWithPath(cfg, tc.addr, tc.domain, tc.appName, tc.appPath)
		if got != tc.want {
			t.Fatalf("%s: classifyTargetWithPath(%q, %q, %q, %q) = %s, want %s", tc.name, tc.addr, tc.domain, tc.appName, tc.appPath, got, tc.want)
		}
	}

	if rtr.TunShouldBypassUDPForApp("142.250.74.14:443", "gpassport.pnsofficial.com", "Puzzles && Survival.exe") {
		t.Fatal("expected Puzzles & Survival / direct game domain never to trigger UDP bypass")
	}
}

func TestBidirectionalSpeedHelpersAndPoolPrioritization(t *testing.T) {
	setupIsolatedRouterConfig(t)

	tier0Node := harvester.ProxyNode{ID: "tier0_nl", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 420, SpeedMbps: 22.0, UploadMbps: 18.5}
	fastDownUnmeasUp := harvester.ProxyNode{ID: "fast_down_de", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 80, SpeedMbps: 40.0, UploadMbps: 0}
	highPingBidir := harvester.ProxyNode{ID: "highping_fr", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "FR", IsAlive: true, E2EVerified: true, PingMs: 560, SpeedMbps: 30.0, UploadMbps: 25.0}
	emerg515 := harvester.ProxyNode{ID: "emerg_10m_se", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "SE", IsAlive: true, E2EVerified: true, PingMs: 60, SpeedMbps: 10.0, UploadMbps: 8.5}
	fastDownEmergUp := harvester.ProxyNode{ID: "fastdown_emergup_fi", Protocol: "vless", Host: "198.51.100.5", Port: 443, CountryCode: "FI", IsAlive: true, E2EVerified: true, PingMs: 55, SpeedMbps: 28.0, UploadMbps: 7.5}
	emerg15 := harvester.ProxyNode{ID: "emerg_2m_pl", Protocol: "vless", Host: "198.51.100.6", Port: 443, CountryCode: "PL", IsAlive: true, E2EVerified: true, PingMs: 50, SpeedMbps: 2.5, UploadMbps: 2.0}
	unmeasNode := harvester.ProxyNode{ID: "unmeas_at", Protocol: "vless", Host: "198.51.100.7", Port: 443, CountryCode: "AT", IsAlive: true, E2EVerified: true, PingMs: 40, SpeedMbps: 0, UploadMbps: 0}
	turtleUp := harvester.ProxyNode{ID: "turtle_up_us", Protocol: "vless", Host: "198.51.100.8", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 30, SpeedMbps: 35.0, UploadMbps: 0.4}
	turtleDown := harvester.ProxyNode{ID: "turtle_down_gb", Protocol: "vless", Host: "198.51.100.9", Port: 443, CountryCode: "GB", IsAlive: true, E2EVerified: true, PingMs: 25, SpeedMbps: 0.5, UploadMbps: 25.0}

	if !isRouterBidirectionalTier0Node(tier0Node) {
		t.Fatal("expected tier0Node (22/18.5 Mbps, 420ms <= 500ms) to satisfy isRouterBidirectionalTier0Node")
	}
	if isRouterBidirectionalTier0Node(fastDownUnmeasUp) || isRouterBidirectionalTier0Node(highPingBidir) || isRouterBidirectionalTier0Node(fastDownEmergUp) {
		t.Fatal("unexpected non-Tier0 node classified as bidirectional Tier 0")
	}
	if !isRouterSlowTurtle(turtleUp) || !isRouterSlowTurtle(turtleDown) {
		t.Fatal("expected both upload-turtle and download-turtle nodes flagged by isRouterSlowTurtle")
	}
	if isRouterSlowTurtle(tier0Node) || isRouterSlowTurtle(emerg15) || isRouterSlowTurtle(unmeasNode) {
		t.Fatal("unexpected healthy/unmeasured node flagged as slow turtle")
	}

	// Verify Tier 0 -> fast-download unmeasured-upload -> emergency 5-15 -> emergency >=1.5 -> unmeasured -> slow turtle.
	if got := verifiedSpeedPriorityTier(tier0Node); got != 0 {
		t.Fatalf("tier0Node tier = %d, want 0", got)
	}
	if got := verifiedSpeedPriorityTier(fastDownUnmeasUp); got != 1 {
		t.Fatalf("fastDownUnmeasUp tier = %d, want 1", got)
	}
	if got := verifiedSpeedPriorityTier(emerg515); got != 3 {
		t.Fatalf("emerg515 tier = %d, want 3", got)
	}
	if got := verifiedSpeedPriorityTier(fastDownEmergUp); got != 3 {
		t.Fatalf("fastDownEmergUp tier = %d, want 3", got)
	}
	if got := verifiedSpeedPriorityTier(emerg15); got != 4 {
		t.Fatalf("emerg15 tier = %d, want 4", got)
	}
	if got := verifiedSpeedPriorityTier(unmeasNode); got != 5 {
		t.Fatalf("unmeasNode tier = %d, want 5", got)
	}
	if got := verifiedSpeedPriorityTier(turtleUp); got != 6 {
		t.Fatalf("turtleUp tier = %d, want 6", got)
	}

	// selectLatencyFilteredPool ranks Tier 0 first even at 420ms ping, keeps emergency nodes, and pushes turtles behind unmeasured.
	filtered := selectLatencyFilteredPool([]harvester.ProxyNode{
		turtleDown, turtleUp, unmeasNode, emerg15, emerg515, fastDownEmergUp, fastDownUnmeasUp, tier0Node,
	})
	if len(filtered) != 8 {
		t.Fatalf("filtered len = %d, want 8", len(filtered))
	}
	if filtered[0].ID != "tier0_nl" {
		t.Fatalf("expected tier0_nl strictly first in selectLatencyFilteredPool, got %s", filtered[0].ID)
	}
	if filtered[1].ID != "fast_down_de" {
		t.Fatalf("expected fast_down_de second after Tier 0, got %s", filtered[1].ID)
	}
	if filtered[len(filtered)-1].ID != "turtle_down_gb" && filtered[len(filtered)-1].ID != "turtle_up_us" {
		t.Fatalf("expected slow turtles pushed to end, got tail %s", filtered[len(filtered)-1].ID)
	}

	// When Tier 0 is unavailable, emergency 5-15 and >= 1.5 nodes are retained in backup pool.
	backupOnly := selectLatencyFilteredPool([]harvester.ProxyNode{
		emerg15,
		emerg515,
		{ID: "backup_bw_de", Protocol: "vless", Host: "198.51.100.10", Port: 443, CountryCode: "DE", IsAlive: true, BrowserVerified: true, PingMs: 380},
		{ID: "backup_bw_fr", Protocol: "vless", Host: "198.51.100.11", Port: 443, CountryCode: "FR", IsAlive: true, BrowserVerified: true, PingMs: 410},
	})
	backupIDs := make(map[string]bool, len(backupOnly))
	for _, n := range backupOnly {
		backupIDs[n.ID] = true
	}
	if !backupIDs["emerg_10m_se"] || !backupIDs["emerg_2m_pl"] {
		t.Fatalf("expected emergency 5-15 and >=1.5 nodes retained as backup when Tier 0 unavailable, got %+v", backupIDs)
	}

	// prioritizeE2ECandidates prioritizes Tier 0 country (JP) ahead of non-Tier0 rank-0 country (DE) when truncating.
	jpTier0 := harvester.ProxyNode{ID: "jp_tier0", Protocol: "vless", Host: "198.51.100.20", Port: 443, CountryCode: "JP", IsAlive: true, E2EVerified: true, PingMs: 280, SpeedMbps: 24.0, UploadMbps: 20.0}
	deUnmeas := harvester.ProxyNode{ID: "de_unmeas", Protocol: "vless", Host: "198.51.100.21", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 40}
	deFastDown := harvester.ProxyNode{ID: "de_fast_down", Protocol: "vless", Host: "198.51.100.22", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 90, SpeedMbps: 30.0}
	picked := prioritizeE2ECandidates([]harvester.ProxyNode{deUnmeas, deFastDown, jpTier0}, 2)
	if len(picked) != 2 || picked[0].ID != "jp_tier0" || picked[1].ID != "de_fast_down" {
		t.Fatalf("unexpected prioritizeE2ECandidates order: %+v", picked)
	}

	// mergeUniqueNodes and selectDiverseVerifiedPool preserve UploadMbps across merges.
	merged := mergeUniqueNodes(
		[]harvester.ProxyNode{{ID: "dup_de", Protocol: "vless", Host: "198.51.100.30", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 60}},
		[]harvester.ProxyNode{{ID: "dup_de", Protocol: "vless", Host: "198.51.100.30", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 60, SpeedMbps: 26.0, UploadMbps: 19.5}},
	)
	if len(merged) != 1 || merged[0].SpeedMbps != 26.0 || merged[0].UploadMbps != 19.5 {
		t.Fatalf("expected mergeUniqueNodes to preserve SpeedMbps and UploadMbps, got %+v", merged)
	}
	diverse := selectDiverseVerifiedPool(append(merged, emerg515, emerg15), 10)
	if len(diverse) != 3 || diverse[0].ID != "dup_de" || diverse[0].UploadMbps != 19.5 {
		t.Fatalf("expected selectDiverseVerifiedPool to preserve UploadMbps & rank Tier 0 first, got %+v", diverse)
	}

	// collectGraceVerifiedNodes drops upload slow turtles while preserving UploadMbps on kept nodes.
	fresh2 := []harvester.ProxyNode{
		{ID: "f1", Host: "198.51.100.40", Port: 443, CountryCode: "DE", PingMs: 80},
		{ID: "f2", Host: "198.51.100.41", Port: 443, CountryCode: "NL", PingMs: 90},
	}
	session := []harvester.ProxyNode{
		{ID: "old_up_turtle", Host: "198.51.100.42", Port: 443, CountryCode: "FR", PingMs: 70, SpeedMbps: 30.0, UploadMbps: 0.4},
		{ID: "old_tier0", Host: "198.51.100.43", Port: 443, CountryCode: "SE", PingMs: 110, SpeedMbps: 21.0, UploadMbps: 17.5},
	}
	keptGrace := collectGraceVerifiedNodes(session, fresh2, nil, nil, nil, nil)
	if len(keptGrace) != 1 || keptGrace[0].ID != "old_tier0" || keptGrace[0].UploadMbps != 17.5 {
		t.Fatalf("expected only old_tier0 with UploadMbps=17.5 preserved in grace, got %+v", keptGrace)
	}
}

func TestRouterGetBidirectionalSpeedStatsAndCheckpointUploadSync(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)

	var nilRtr *Router
	t0Nil, emNil, minDownNil, minUpNil := nilRtr.GetBidirectionalSpeedStats()
	if t0Nil != 0 || emNil != 0 || minDownNil != config.TargetMinSpeedMbps || minUpNil != config.TargetMinUploadMbps {
		t.Fatalf("unexpected nil GetBidirectionalSpeedStats: (%d, %d, %.1f, %.1f)", t0Nil, emNil, minDownNil, minUpNil)
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_t0", Protocol: "socks5", Host: "198.51.100.1", Port: 1080, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 250, SpeedMbps: 22.0, UploadMbps: 18.0},
		{ID: "nl_highping", Protocol: "socks5", Host: "198.51.100.2", Port: 1080, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 620, SpeedMbps: 20.0, UploadMbps: 19.0},
		{ID: "fr_emerg", Protocol: "socks5", Host: "198.51.100.3", Port: 1080, CountryCode: "FR", IsAlive: true, E2EVerified: true, PingMs: 110, SpeedMbps: 8.5, UploadMbps: 6.0},
		{ID: "se_fastdown_noupload", Protocol: "socks5", Host: "198.51.100.4", Port: 1080, CountryCode: "SE", IsAlive: true, E2EVerified: true, PingMs: 90, SpeedMbps: 25.0, UploadMbps: 0},
		{ID: "fi_turtle_up", Protocol: "socks5", Host: "198.51.100.5", Port: 1080, CountryCode: "FI", IsAlive: true, E2EVerified: true, PingMs: 45, SpeedMbps: 30.0, UploadMbps: 0.5},
		{ID: "us_unmeas", Protocol: "socks5", Host: "198.51.100.6", Port: 1080, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 120, SpeedMbps: 0, UploadMbps: 0},
		{ID: "ru_banned_t0", Protocol: "socks5", Host: "198.51.100.7", Port: 1080, CountryCode: "RU", IsAlive: true, E2EVerified: true, PingMs: 30, SpeedMbps: 50.0, UploadMbps: 50.0},
	})
	rtr := NewRouter(pm, nil, nil, dir)

	tier0Nodes, emergencyNodes, minDown, minUp := rtr.GetBidirectionalSpeedStats()
	if tier0Nodes != 1 || emergencyNodes != 3 || minDown != config.TargetMinSpeedMbps || minUp != config.TargetMinUploadMbps {
		t.Fatalf("GetBidirectionalSpeedStats() = (%d, %d, %.1f, %.1f), want (1, 3, %.1f, %.1f)",
			tier0Nodes, emergencyNodes, minDown, minUp, config.TargetMinSpeedMbps, config.TargetMinUploadMbps)
	}
	// Existing GetSpeedStats must remain intact (counts >= 15 Mbps download alive non-banned = 4: de_t0, nl_highping, se_fastdown_noupload, fi_turtle_up).
	fastCnt, minSpd := rtr.GetSpeedStats()
	if fastCnt != 4 || minSpd != config.TargetMinSpeedMbps {
		t.Fatalf("GetSpeedStats() = (%d, %.1f), want (4, %.1f)", fastCnt, minSpd, config.TargetMinSpeedMbps)
	}

	// Verify checkpointVerifiedPool hydrates UploadMbps from pm cache and triggers ProbePoolSpeed
	// when >=5 fast-download nodes exist yet tier0Have < TargetFastSpeedNodes (missing UploadMbps).
	var benchHits atomic.Int32
	benchPayload := make([]byte, 32*1024)
	benchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		benchHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(benchPayload)
	}))
	defer benchSrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var g [2]byte
				if _, err := io.ReadFull(conn, g[:]); err != nil {
					return
				}
				m := make([]byte, g[1])
				if _, err := io.ReadFull(conn, m); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				var dstHost string
				switch hdr[3] {
				case 0x01:
					var ip [4]byte
					_, _ = io.ReadFull(conn, ip[:])
					dstHost = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					_, _ = io.ReadFull(conn, l[:])
					b := make([]byte, l[0])
					_, _ = io.ReadFull(conn, b)
					dstHost = string(b)
				case 0x04:
					var ip [16]byte
					_, _ = io.ReadFull(conn, ip[:])
					dstHost = net.IP(ip[:]).String()
				default:
					return
				}
				var p [2]byte
				_, _ = io.ReadFull(conn, p[:])
				dstPort := int(binary.BigEndian.Uint16(p[:]))
				if hdr[1] != 0x01 {
					_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				if ip := net.ParseIP(dstHost); !strings.EqualFold(dstHost, "localhost") && (ip == nil || !ip.IsLoopback()) {
					_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				up, err := net.DialTimeout("tcp", net.JoinHostPort(dstHost, strconv.Itoa(dstPort)), 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(up, conn) }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	_, socksPortStr, _ := net.SplitHostPort(ln.Addr().String())
	socksPort, _ := strconv.Atoi(socksPortStr)

	trueFlag := true
	pm2 := manager.NewManager(DialPhysicalOrDirect)
	pm2.SetBenchmarkURL(benchSrv.URL + "/dl")
	// Pre-populate pm2 with cached UploadMbps for cp_de_0 so checkpointVerifiedPool must hydrate it.
	pm2.SetNodes([]harvester.ProxyNode{
		{ID: "cp_de_0", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 40, SpeedMbps: 25.0, UploadMbps: 21.0},
	})
	rtr2 := NewRouter(pm2, nil, nil, dir)

	// 5 fast-download nodes (missing UploadMbps) + 1 unmeasured node: tier0Have=1 < 5 must trigger ProbePoolSpeed!
	waveNodes := []harvester.ProxyNode{
		{ID: "cp_de_0", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 40, SpeedMbps: 25.0},
		{ID: "cp_nl_1", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 45, SpeedMbps: 24.0},
		{ID: "cp_fr_2", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "FR", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 50, SpeedMbps: 23.0},
		{ID: "cp_se_3", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "SE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 55, SpeedMbps: 22.0},
		{ID: "cp_fi_4", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "FI", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 60, SpeedMbps: 21.0},
		{ID: "cp_pl_5", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "PL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 65},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rtr2.checkpointVerifiedPool(ctx, filepath.Join(dir, "data", "verified_overseas_pool.json"), waveNodes, false)

	if benchHits.Load() == 0 {
		t.Fatal("expected checkpointVerifiedPool to trigger ProbePoolSpeed when tier0Have < TargetFastSpeedNodes despite >=5 fast-download nodes")
	}
	var syncedDE *harvester.ProxyNode
	for _, n := range pm2.GetNodes() {
		if n.ID == "cp_de_0" {
			cp := n
			syncedDE = &cp
			break
		}
	}
	if syncedDE == nil || syncedDE.UploadMbps != 21.0 {
		t.Fatalf("expected cached UploadMbps=21.0 preserved on cp_de_0 after checkpointVerifiedPool, got %+v", syncedDE)
	}

	// 3. filterPoolForDiskSave drops slow measured (<15/15) backups from disk JSON once >=5 Tier 0 nodes exist,
	// while keeping them when <5 Tier 0 nodes exist.
	mixedPool := []harvester.ProxyNode{
		{ID: "t0_1", CountryCode: "DE", SpeedMbps: 25, UploadMbps: 20, PingMs: 80},
		{ID: "t0_2", CountryCode: "NL", SpeedMbps: 25, UploadMbps: 20, PingMs: 90},
		{ID: "t0_3", CountryCode: "FR", SpeedMbps: 25, UploadMbps: 20, PingMs: 100},
		{ID: "t0_4", CountryCode: "SE", SpeedMbps: 25, UploadMbps: 20, PingMs: 110},
		{ID: "t0_5", CountryCode: "FI", SpeedMbps: 25, UploadMbps: 20, PingMs: 120},
		{ID: "slow_emerg", CountryCode: "PL", SpeedMbps: 8, UploadMbps: 8, PingMs: 40},
		{ID: "asym_emerg", CountryCode: "US", SpeedMbps: 30, UploadMbps: 4, PingMs: 140},
		{ID: "unmeas_jp", CountryCode: "JP", PingMs: 200},
	}
	saved5 := filterPoolForDiskSave(mixedPool)
	if len(saved5) != 6 {
		t.Fatalf("expected filterPoolForDiskSave with >=5 Tier 0 to keep 5 Tier0 + 1 unmeasured (6 total), got %d", len(saved5))
	}
	for _, n := range saved5 {
		if n.ID == "slow_emerg" || n.ID == "asym_emerg" {
			t.Fatalf("expected slow/asymmetric node %s omitted from disk pool when >=5 Tier 0 exist", n.ID)
		}
	}
	fewPool := mixedPool[2:] // only 3 Tier 0 (<5)
	savedFew := filterPoolForDiskSave(fewPool)
	if len(savedFew) != len(fewPool) {
		t.Fatalf("expected filterPoolForDiskSave to preserve emergency backups when <5 Tier 0 exist, got %d want %d", len(savedFew), len(fewPool))
	}
}

func TestZennoControlPlaneRoutingAndZeroAILeaks(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	kbBytes, err := os.ReadFile(filepath.Join("..", "..", "data", "knowledge_base.json"))
	if err != nil {
		t.Fatalf("read real knowledge_base.json: %v", err)
	}
	kbCopyPath := filepath.Join(dir, "knowledge_base.json")
	if err := os.WriteFile(kbCopyPath, kbBytes, 0o600); err != nil {
		t.Fatalf("write temp knowledge_base.json: %v", err)
	}
	if err := kb.Init(kbCopyPath); err != nil {
		t.Fatalf("kb.Init(copy): %v", err)
	}

	_ = config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.AutoSmartDNS = true
		c.SmartDNSURL = "https://smartdns.local.test/dns-query"
	})

	rtr := NewRouter(nil, nil, nil, dir)

	zennoHosts := []string{
		"zennolab.com",
		"limitservice.zp.zenno.services",
		"sessions.zp.zenno.services",
		"deployment.zp.zenno.services",
		"auth.zp.zenno.services",
		"zenno.club",
	}
	zennoApps := []string{
		"ZennoLab.Platform.ZennoBrowser.Apps.exe",
		"ZennoLab.Platform.Supervisor.exe",
		"DeployAgent.exe",
		"ZennoPoster.exe",
	}
	for _, host := range zennoHosts {
		for _, app := range zennoApps {
			lane, _ := rtr.classifyTargetWithPath(config.Get(), host+":443", host, app, "")
			if lane != laneDirect {
				t.Fatalf("expected %s from %s -> laneDirect, got %s", host, app, lane)
			}
		}
		for _, browser := range []string{"chrome.exe", "msedge.exe", "zbe1.exe"} {
			lane, _ := rtr.classifyTargetWithPath(config.Get(), host+":443", host, browser, "")
			if lane != laneAutoHeal {
				t.Fatalf("expected %s from browser %s -> laneAutoHeal (never laneOverseas), got %s", host, browser, lane)
			}
		}
	}

	// Strict AI / Google-Auth MUST remain laneOverseas across zbe1.exe, chrome.exe, and ZennoLab platform apps.
	strictAIHosts := []string{
		"daily-cloudcode-pa.googleapis.com",
		"accounts.google.com",
		"gemini.google.com",
		"chatgpt.com",
	}
	for _, host := range strictAIHosts {
		for _, app := range []string{"zbe1.exe", "chrome.exe", "ZennoLab.Platform.ZennoBrowser.Apps.exe"} {
			lane, _ := rtr.classifyTargetWithPath(config.Get(), host+":443", host, app, "")
			if lane != laneOverseas {
				t.Fatalf("LEAK: expected %s from %s -> laneOverseas, got %s", host, app, lane)
			}
		}
	}

	// MasterEnabled=false must fail-closed block AI/Google-Auth from zbe1.exe as well.
	_ = config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = false
	})
	for _, host := range strictAIHosts {
		if _, err := rtr.HandleTunTargetForApp(context.Background(), "198.51.100.10:443", host, "zbe1.exe"); err == nil {
			t.Fatalf("expected fail-closed block for zbe1.exe -> %s when MasterEnabled=false", host)
		}
	}
}

func TestProbeTopAntigravityAIPrioritizesNonCDNAndFastPriorityWithEgressIP(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)

	cands := []harvester.ProxyNode{
		{ID: "cdn_zoom_de_20", Protocol: "vless", Host: "edge.zoom.us", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, EgressIP: "198.51.100.91", PingMs: 20},
		{ID: "cdn_pages_nl_25", Protocol: "vless", Host: "relay.pages.dev", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, EgressIP: "198.51.100.92", PingMs: 25},
		{ID: "cdn_workers_us_30", Protocol: "vless", Host: "cf.workers.dev", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, EgressIP: "198.51.100.93", PingMs: 30},
		{ID: "sg_slow_1331", Protocol: "vless", Host: "198.51.100.20", Port: 443, CountryCode: "SG", IsAlive: true, E2EVerified: true, EgressIP: "103.10.10.1", PingMs: 1331},
		{ID: "fr_slow_900", Protocol: "vless", Host: "198.51.100.21", Port: 443, CountryCode: "FR", IsAlive: true, E2EVerified: true, EgressIP: "185.10.10.4", PingMs: 900},
		{ID: "nl_fast_no_egress_420", Protocol: "vless", Host: "198.51.100.22", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, EgressIP: "", PingMs: 420},
		{ID: "nl_fast_egress_420", Protocol: "vless", Host: "198.51.100.23", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, EgressIP: "185.10.10.2", PingMs: 420},
		{ID: "de_fast_egress_240", Protocol: "vless", Host: "198.51.100.24", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, EgressIP: "185.10.10.1", PingMs: 240},
		{ID: "us_fast_egress_480", Protocol: "vless", Host: "198.51.100.25", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, EgressIP: "45.10.10.3", PingMs: 480},
	}
	pm.SetNodes(cands)

	var (
		mu         sync.Mutex
		probeOrder []string
	)
	cnt := rtr.probeTopAntigravityAIWithFn(context.Background(), cands, 4, time.Second, func(_ context.Context, node harvester.ProxyNode, _ checker.E2EDialFunc, _ time.Duration) error {
		mu.Lock()
		probeOrder = append(probeOrder, node.ID)
		mu.Unlock()
		return nil
	})
	if cnt != 4 || len(probeOrder) != 4 {
		t.Fatalf("expected 4 probed nodes, got cnt=%d order=%v", cnt, probeOrder)
	}
	probedSet := make(map[string]bool, len(probeOrder))
	for _, id := range probeOrder {
		probedSet[id] = true
	}
	for _, want := range []string{"de_fast_egress_240", "nl_fast_egress_420", "nl_fast_no_egress_420", "us_fast_egress_480"} {
		if !probedSet[want] {
			t.Fatalf("expected fast non-CDN Priority node %s in top 4, got %v", want, probeOrder)
		}
	}
	for _, unwanted := range []string{"cdn_zoom_de_20", "cdn_pages_nl_25", "cdn_workers_us_30", "sg_slow_1331", "fr_slow_900"} {
		if probedSet[unwanted] {
			t.Fatalf("unexpected slow/CDN node %s in top 4, got %v", unwanted, probeOrder)
		}
	}

	// Verify slow non-CDN nodes still rank strictly ahead of CDN relays when maxNodes includes them.
	cands2 := append([]harvester.ProxyNode(nil), cands...)
	for i := range cands2 {
		cands2[i].AIVerified = false
	}
	var order2 []string
	rtr.probeTopAntigravityAIWithFn(context.Background(), cands2, 6, time.Second, func(_ context.Context, node harvester.ProxyNode, _ checker.E2EDialFunc, _ time.Duration) error {
		mu.Lock()
		order2 = append(order2, node.ID)
		mu.Unlock()
		return nil
	})
	set2 := make(map[string]bool, len(order2))
	for _, id := range order2 {
		set2[id] = true
	}
	if !set2["fr_slow_900"] || !set2["sg_slow_1331"] {
		t.Fatalf("expected slow non-CDN nodes ahead of CDN nodes when maxNodes=6, got %v", order2)
	}
	for _, cdn := range []string{"cdn_zoom_de_20", "cdn_pages_nl_25", "cdn_workers_us_30"} {
		if set2[cdn] {
			t.Fatalf("expected CDN node %s ranked behind all non-CDN nodes when maxNodes=6, got %v", cdn, order2)
		}
	}
}

func TestColdStartAntigravityCooldownRecoveryAndBatchSize(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)

	var nodes []harvester.ProxyNode
	for i := 0; i < 14; i++ {
		nodes = append(nodes, harvester.ProxyNode{
			ID:          fmt.Sprintf("de_fast_%02d", i),
			Protocol:    "vless",
			Host:        fmt.Sprintf("198.51.100.%d", 10+i),
			Port:        443,
			CountryCode: "DE",
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      40 + i,
		})
	}
	pm.SetNodes(nodes)

	now := time.Now()
	cands, allLoopback := rtr.collectColdStartAntigravityCandidates(now)
	if allLoopback {
		t.Fatal("expected allLoopback == false for remote node IPs")
	}
	if len(cands) != 14 {
		t.Fatalf("expected cold-start batch >= 12 (got %d for 14 candidates)", len(cands))
	}

	// Put first 12 nodes on recent cooldown (< coldStartReprobeMinAge): untested remaining 2 MUST still be returned!
	rtr.agColdStartCooldown = make(map[string]time.Time)
	for i := 0; i < 12; i++ {
		rtr.agColdStartCooldown[manager.NodeKey(nodes[i])] = now.Add(coldStartAntigravityCooldown - 2*time.Second)
	}
	untestedCands, _ := rtr.collectColdStartAntigravityCandidates(now)
	if len(untestedCands) != 2 {
		t.Fatalf("expected 2 untested E2E nodes returned while 12 are on cooldown, got %d", len(untestedCands))
	}

	// If ALL nodes are on aged cooldown (>= coldStartReprobeMinAge), collectColdStartAntigravityCandidates recovers them instead of returning 0!
	for i := 0; i < 14; i++ {
		rtr.agColdStartCooldown[manager.NodeKey(nodes[i])] = now.Add(coldStartAntigravityCooldown - coldStartReprobeMinAge - time.Second)
	}
	recoveredCands, _ := rtr.collectColdStartAntigravityCandidates(now)
	if len(recoveredCands) != 14 {
		t.Fatalf("expected aged cooled-down candidates recovered when HasReadyAntigravityNodes()==false, got %d", len(recoveredCands))
	}
}

func TestExecuteAutoHealDirect_SmartDNSBackoffAndInactiveFastDirect(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	_, echoPortStr, _ := net.SplitHostPort(echoAddr)

	var slowCalls atomic.Int32
	cancelDurCh := make(chan time.Duration, 4)
	stalledDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slowCalls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		reqStart := time.Now()
		select {
		case <-r.Context().Done():
			cancelDurCh <- time.Since(reqStart)
		case <-time.After(2200 * time.Millisecond):
			cancelDurCh <- time.Since(reqStart)
		}
		w.WriteHeader(http.StatusGatewayTimeout)
	}))
	defer stalledDoH.Close()

	okDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, bErr := dns.BuildDNSResponseA(body, net.IPv4(198, 51, 100, 1), 60)
		if bErr != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer okDoH.Close()

	_ = config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = false
		c.AutoSmartDNS = true
		c.SmartDNSURL = "https://smartdns.local.test/dns-query"
	})

	runAutoHealAttempt := func(rtr *Router, targetHost, targetLabel, appName string, timeout time.Duration) (time.Duration, bool) {
		t.Helper()
		cSide, pSide := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, pSide)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		start := time.Now()
		_, _, ok := rtr.executeAutoHealDirect(
			ctx,
			cSide,
			net.JoinHostPort(targetHost, echoPortStr),
			targetLabel,
			appName,
			[]byte("PING"),
			config.Get(),
			func() error { return nil },
			func() {},
		)
		elapsed := time.Since(start)
		_ = cSide.Close()
		_ = pSide.Close()
		return elapsed, ok
	}

	// 1. When DNSHealth exists with ActiveSmartDNS == "", executeAutoHealDirect skips SmartDNS immediately.
	rtr1 := NewRouter(nil, nil, nil, dir)
	sd1 := dns.NewDoHClient(nil)
	sd1.SetEndpoints([]string{stalledDoH.URL})
	rtr1.SetSmartDNSClient(sd1)

	elapsed1, _ := runAutoHealAttempt(rtr1, "launch-app-fast.example.invalid", "launch-app-fast.example.invalid", "DeployAgent.exe", 300*time.Millisecond)
	if slowCalls.Load() != 0 {
		t.Fatalf("expected 0 SmartDNS calls when ActiveSmartDNS is empty, got %d", slowCalls.Load())
	}
	if elapsed1 > 500*time.Millisecond {
		t.Fatalf("expected immediate skip when ActiveSmartDNS is empty, took %v", elapsed1)
	}

	// 2. When DNSHealth is nil and SmartDNS stalls (>1200ms), first call caps at ~1200ms and sets negative backoff.
	rtr2 := NewRouter(nil, nil, nil, dir)
	rtr2.mu.Lock()
	rtr2.dnsHealth = nil
	rtr2.mu.Unlock()
	sd2 := dns.NewDoHClient(nil)
	sd2.SetEndpoints([]string{stalledDoH.URL})
	rtr2.SetSmartDNSClient(sd2)

	// Zenno control-plane domain must bypass SmartDNS even when DNSHealth is nil and backoff is clear.
	elapsedZenno, _ := runAutoHealAttempt(rtr2, "zenno-bypass-check.example.invalid", "zennolab.com", "chrome.exe", 300*time.Millisecond)
	if slowCalls.Load() != 0 || elapsedZenno > 500*time.Millisecond {
		t.Fatalf("expected zennolab.com to bypass SmartDNS (calls=%d elapsed=%v)", slowCalls.Load(), elapsedZenno)
	}

	_, _ = runAutoHealAttempt(rtr2, "launch-app-stalled.example.invalid", "launch-app-stalled.example.invalid", "chrome.exe", 2500*time.Millisecond)
	callsAfterFirst := slowCalls.Load()
	if callsAfterFirst != 1 {
		t.Fatalf("expected first call with nil DNSHealth to attempt SmartDNS once, got %d", callsAfterFirst)
	}
	select {
	case cancelDur := <-cancelDurCh:
		if cancelDur < 900*time.Millisecond || cancelDur > 1700*time.Millisecond {
			t.Fatalf("expected SmartDNS resolve timeout capped around 1200ms, got %v", cancelDur)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for stalledDoH handler cancellation")
	}
	if rtr2.smartDNSBackoffUntil.Load() <= time.Now().UnixNano() {
		t.Fatal("expected smartDNSBackoffUntil set after SmartDNS stall")
	}

	// Subsequent launch requests skip stalled SmartDNS completely during backoff.
	elapsed3, _ := runAutoHealAttempt(rtr2, "launch-app-stalled2.example.invalid", "launch-app-stalled2.example.invalid", "chrome.exe", 300*time.Millisecond)
	if slowCalls.Load() != callsAfterFirst {
		t.Fatalf("expected 0 SmartDNS calls during negative backoff, had %d now %d", callsAfterFirst, slowCalls.Load())
	}
	if elapsed3 > 500*time.Millisecond {
		t.Fatalf("expected backoff to skip stalled SmartDNS on subsequent launch calls, took %v", elapsed3)
	}

	// 3. Updating SmartDNS client clears backoff and resolves healthy loopback echo via SmartDNS cleanly.
	okClient := dns.NewDoHClient(nil)
	okClient.SetEndpoints([]string{okDoH.URL})
	rtr2.SetSmartDNSClient(okClient)
	setMockSmartDNSDialEcho(rtr2, "198.51.100.1", echoAddr)

	cSide, pSide := net.Pipe()
	echoErr := make(chan error, 1)
	go func() {
		defer pSide.Close()
		_ = pSide.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4)
		if _, rErr := io.ReadFull(pSide, buf); rErr != nil {
			echoErr <- rErr
			return
		}
		if string(buf) != "PING" {
			echoErr <- fmt.Errorf("unexpected echo %q", string(buf))
			return
		}
		echoErr <- nil
	}()
	ctxOk, cancelOk := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancelOk()
	_, _, okEcho := rtr2.executeAutoHealDirect(
		ctxOk,
		cSide,
		net.JoinHostPort("smart-autoheal-ok.example.com", echoPortStr),
		"smart-autoheal-ok.example.com",
		"chrome.exe",
		[]byte("PING"),
		config.Get(),
		func() error { return nil },
		func() {},
	)
	_ = cSide.Close()
	if rErr := <-echoErr; rErr != nil || !okEcho {
		t.Fatalf("expected healthy SmartDNS reset to echo PING cleanly, ok=%v err=%v", okEcho, rErr)
	}
}

func setMockSmartDNSDialEcho(rtr *Router, mockIPPrefix, echoAddr string) {
	rtr.mu.Lock()
	rtr.smartDNSTargetDialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, mockIPPrefix+":") {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, echoAddr)
		}
		return DialPhysicalOrDirect(ctx, network, addr)
	}
	rtr.mu.Unlock()
}

func TestWaitRouterWGWithContext_UnblocksOnCancelAndTimeout(t *testing.T) {
	var wg sync.WaitGroup
	release := make(chan struct{})
	defer close(release)

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-release
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	start := time.Now()
	completed := waitRouterWGWithContext(ctx, &wg, 60*time.Millisecond)
	elapsed := time.Since(start)
	if completed {
		t.Fatal("expected waitRouterWGWithContext to return false when worker stays blocked past grace")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("waitRouterWGWithContext took too long: %v", elapsed)
	}
}

func TestStalledDirectDesync_RotatesVideoStrategyOnSecondStall(t *testing.T) {
	setupIsolatedRouterConfig(t)
	pm := manager.NewManager(nil)
	rtr := NewRouter(pm, nil, nil, t.TempDir())
	pool := desync.NewStrategyPoolManager("", "", nil)
	pool.SetIntervalsForTest(time.Hour)
	cands := desync.GenerateCandidateStrategies()
	if len(cands) < 2 {
		t.Fatalf("expected >=2 candidate strategies, got %d", len(cands))
	}
	pool.ReportVideoSuccess(cands[1].Name, 50)
	pool.ReportVideoSuccess(cands[0].Name, 30)
	rtr.strategyPool = pool

	activeBefore := pool.Active()
	if _, rotated := pool.ReportVideoFailure(activeBefore.Name); rotated {
		t.Fatal("did not expect first video stall to rotate strategy immediately")
	}
	nextStrat, rotated := pool.ReportVideoFailure(activeBefore.Name)
	if !rotated || nextStrat.Name == "" || nextStrat.Name == activeBefore.Name {
		t.Fatalf("expected second video stall to rotate active strategy away from %q, got rotated=%v next=%q", activeBefore.Name, rotated, nextStrat.Name)
	}

	// Verify DemoteUnhealthyNodes clears hasFastMediaNodes on stale 33 Mbps ghost.
	ghost := harvester.ProxyNode{
		ID:          "ghost_de_33",
		Protocol:    "vless",
		Host:        "198.51.100.200",
		Port:        443,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      430,
		SpeedMbps:   33.8,
	}
	pm.SetNodes([]harvester.ProxyNode{ghost, stratFallbackSafeNode()})
	if !rtr.hasFastMediaNodes() {
		t.Fatal("expected hasFastMediaNodes == true before ghost demotion")
	}
	pm.DemoteUnhealthyNodes([]string{manager.NodeKey(ghost)})
	if rtr.hasFastMediaNodes() {
		t.Fatal("expected hasFastMediaNodes == false after ghost node demoted")
	}
}

func stratFallbackSafeNode() harvester.ProxyNode {
	return harvester.ProxyNode{
		ID:          "safe_nl_unmeasured",
		Protocol:    "vless",
		Host:        "198.51.100.201",
		Port:        443,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      120,
		SpeedMbps:   0,
	}
}

func TestMaintainPoolOrWarmup_RespectsRecentWorkingPoolCooldown(t *testing.T) {
	setupIsolatedRouterConfig(t)
	pm := manager.NewManager(nil)
	var nodes []harvester.ProxyNode
	for i := 0; i < 6; i++ {
		cf := true
		gg := true
		nodes = append(nodes, harvester.ProxyNode{
			ID:           fmt.Sprintf("live_de_%d", i),
			Protocol:     "vless",
			Host:         "127.0.0.1",
			Port:         443,
			CountryCode:  "DE",
			IsAlive:      true,
			E2EVerified:  true,
			CFClean:      &cf,
			GoogleClean:  &gg,
			ClaudeClean:  &gg,
			OpenAIClean:  &gg,
			GeminiClean:  &gg,
			UDPSupported: &gg,
			PingMs:       200,
			SpeedMbps:    18,
			UploadMbps:   16,
		})
	}
	pm.SetNodes(nodes)
	rtr := NewRouter(pm, nil, nil, t.TempDir())
	origWarmup := time.Now().Add(-2 * time.Minute)
	rtr.warmupMu.Lock()
	rtr.lastFullWarmupAt = origWarmup
	rtr.warmupMu.Unlock()
	rtr.SetWarmupState(false, true, 100, "sentinel-ready")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rtr.MaintainPoolOrWarmup(ctx)

	_, done, prog, status := rtr.GetWarmupState()
	if !done || prog != 100 || status != "sentinel-ready" {
		t.Fatalf("expected MaintainPoolOrWarmup to keep recent working pool state without resetting warmup, got done=%v prog=%d status=%q", done, prog, status)
	}
	rtr.warmupMu.RLock()
	afterWarmup := rtr.lastFullWarmupAt
	rtr.warmupMu.RUnlock()
	if !afterWarmup.Equal(origWarmup) {
		t.Fatalf("expected lastFullWarmupAt to remain unchanged during 8m cooldown, got %v -> %v", origWarmup, afterWarmup)
	}
	if ctx.Err() != nil {
		t.Fatalf("expected MaintainPoolOrWarmup with recent working pool to return quickly without running WarmupNodes: %v", ctx.Err())
	}
}
