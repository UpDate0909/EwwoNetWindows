package manager_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/protocols/shadowsocks"
)

// startLoopbackSOCKS5 starts a real RFC 1928 no-auth SOCKS5 proxy on 127.0.0.1:0
// that forwards TCP connections to the requested target address.
func startLoopbackSOCKS5(t *testing.T) (host string, port int, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5Conn(c)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, func() { _ = ln.Close() }
}

func handleSOCKS5Conn(c net.Conn) {
	defer c.Close()

	var greet [2]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil || greet[0] != 0x05 {
		return
	}
	methods := make([]byte, greet[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// Select no authentication (0x00).
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var targetHost string
	switch reqHdr[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(c, ip4[:]); err != nil {
			return
		}
		targetHost = net.IP(ip4[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		buf := make([]byte, l[0])
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		targetHost = string(buf)
	case 0x04:
		var ip16 [16]byte
		if _, err := io.ReadFull(c, ip16[:]); err != nil {
			return
		}
		targetHost = net.IP(ip16[:]).String()
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	targetPort := int(binary.BigEndian.Uint16(portBuf[:]))
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))

	upstream, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	// Reply success with bound address 127.0.0.1:0.
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}

	errCh := make(chan error, 2)
	go func() {
		_, e := io.Copy(upstream, c)
		errCh <- e
	}()
	go func() {
		_, e := io.Copy(c, upstream)
		errCh <- e
	}()
	<-errCh
}

func getUnusedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestToEndpointAndDialPolicies(t *testing.T) {
	mgr := manager.NewManager(nil)

	vlessNode := harvester.ProxyNode{
		Protocol:    "VLESS",
		Host:        "de.example.com",
		Port:        443,
		UUID:        "11223344-5566-7788-99aa-bbccddeeff00",
		Flow:        "xtls-rprx-vision",
		Transport:   "WS",
		Path:        "/ws",
		HostHeader:  "cdn.example.com",
		SNI:         "sni.example.com",
		Security:    "REALITY",
		PublicKey:   "pub-key-123",
		ShortID:     "abcd1234",
		Fingerprint: "chrome",
		Method:      "none",
		Remark:      "DE Reality",
		RawURL:      "vless://11223344-5566-7788-99aa-bbccddeeff00@de.example.com:443?allowInsecure=1&alpn=h2,http/1.1",
	}
	ep := mgr.ToEndpoint(vlessNode)
	if ep.Protocol != "vless" || ep.Host != "de.example.com" || ep.Port != 443 ||
		ep.Secret != vlessNode.UUID || ep.Flow != "xtls-rprx-vision" ||
		ep.Transport != "ws" || ep.Path != "/ws" || ep.HostHeader != "cdn.example.com" ||
		ep.SNI != "sni.example.com" || ep.Security != "reality" ||
		ep.PublicKey != "pub-key-123" || ep.ShortID != "abcd1234" ||
		ep.Fingerprint != "chrome" || ep.Method != "none" || !ep.Insecure ||
		len(ep.ALPN) != 2 || ep.ALPN[0] != "h2" {
		t.Fatalf("unexpected VLESS endpoint mapping: %+v", ep)
	}

	socksNode := harvester.ProxyNode{
		Protocol: "socks5",
		Host:     "127.0.0.1",
		Port:     1080,
		Username: "alice",
		Password: "secret",
	}
	if sEp := mgr.ToEndpoint(socksNode); sEp.Secret != "alice:secret" {
		t.Fatalf("expected socks5 Secret alice:secret, got %q", sEp.Secret)
	}

	// Blacklisted countries must be rejected immediately in DialNode.
	for _, bannedCC := range []string{"RU", "BY", "CN", "IR", "KP"} {
		_, err := mgr.DialNode(context.Background(), harvester.ProxyNode{
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        1080,
			CountryCode: bannedCC,
		}, "example.com:443")
		if err == nil {
			t.Fatalf("expected DialNode to reject blacklisted country %s", bannedCC)
		}
	}

	// Tombstoned hosts must be rejected immediately.
	tombHost := "tomb-test.example.invalid"
	checker.Tombstones.Add(tombHost, "test tombstone", time.Minute)
	defer checker.Tombstones.Remove(tombHost)
	if _, err := mgr.DialNode(context.Background(), harvester.ProxyNode{
		Protocol:    "socks5",
		Host:        tombHost,
		Port:        1080,
		CountryCode: "DE",
	}, "example.com:443"); err == nil {
		t.Fatal("expected DialNode to reject tombstoned host")
	}

	// Plaintext HTTP proxy must be rejected unless custom-added.
	plainHTTP := harvester.ProxyNode{
		ID:          "http_127.0.0.1_8080",
		Protocol:    "http",
		Host:        "127.0.0.1",
		Port:        8080,
		CountryCode: "DE",
		IsAlive:     true,
		PingMs:      10,
	}
	if _, err := mgr.DialNode(context.Background(), plainHTTP, "example.com:80"); err == nil {
		t.Fatal("expected DialNode to reject non-custom plaintext http proxy")
	}

	// Verify hot-swapping SetBaseDialer works when custom-added plaintext HTTP is allowed.
	var customDialCalled atomic.Bool
	mgr.AddCustomNodes([]harvester.ProxyNode{plainHTTP})
	mgr.SetBaseDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		customDialCalled.Store(true)
		return nil, errors.New("sentinel dial error")
	})
	_, err := mgr.DialNode(context.Background(), plainHTTP, "example.com:80")
	if err == nil || !customDialCalled.Load() {
		t.Fatalf("expected custom HTTP proxy to invoke hot-swapped base dialer, err=%v called=%v", err, customDialCalled.Load())
	}
}

func TestSelectBestNodeCountryPriorityAndZeroWhitelist(t *testing.T) {
	mgr := manager.NewManager(nil)

	pool := []harvester.ProxyNode{
		{ID: "ru_1", Protocol: "vless", Host: "ru.example.com", Port: 443, CountryCode: "RU", IsAlive: true, PingMs: 5},
		{ID: "cn_1", Protocol: "vless", Host: "cn.example.com", Port: 443, CountryCode: "CN", IsAlive: true, PingMs: 6},
		{ID: "br_1", Protocol: "vless", Host: "br.example.com", Port: 443, CountryCode: "BR", IsAlive: true, PingMs: 15},
		{ID: "sg_1", Protocol: "vless", Host: "sg.example.com", Port: 443, CountryCode: "SG", IsAlive: true, PingMs: 12},
		{ID: "ch_1", Protocol: "vless", Host: "ch.example.com", Port: 443, CountryCode: "CH", IsAlive: true, PingMs: 45},
		{ID: "nl_1", Protocol: "vless", Host: "nl.example.com", Port: 443, CountryCode: "NL", IsAlive: true, PingMs: 20},
		{ID: "de_slow", Protocol: "vless", Host: "de2.example.com", Port: 443, CountryCode: "DE", IsAlive: true, PingMs: 75},
		{ID: "de_fast", Protocol: "vless", Host: "de1.example.com", Port: 443, CountryCode: "DE", IsAlive: true, PingMs: 35},
		{ID: "de_dead", Protocol: "vless", Host: "de3.example.com", Port: 443, CountryCode: "DE", IsAlive: false, PingMs: 1},
	}

	mgr.SetNodes(pool)

	// Blacklisted nodes must never even be stored in the pool.
	for _, n := range mgr.GetNodes() {
		if n.CountryCode == "RU" || n.CountryCode == "CN" {
			t.Fatalf("blacklisted country %s leaked into pool", n.CountryCode)
		}
	}

	// AUTO must choose priority rank 0 (DE) with lowest PingMs (de_fast, 35ms), beating NL(20ms) and SG(12ms).
	best := mgr.SelectBestNode("AUTO")
	if best == nil || best.ID != "de_fast" {
		t.Fatalf("expected de_fast, got %+v", best)
	}

	// Explicit non-priority country selection ("CH") must be respected when alive.
	ch := mgr.SelectBestNode("CH")
	if ch == nil || ch.ID != "ch_1" {
		t.Fatalf("expected ch_1 for explicit CH selection, got %+v", ch)
	}

	// If explicit country has no alive nodes, fall back gracefully to priority countries.
	fallbackFromMissing := mgr.SelectBestNode("CA")
	if fallbackFromMissing == nil || fallbackFromMissing.ID != "de_fast" {
		t.Fatalf("expected fallback to de_fast when CA unavailable, got %+v", fallbackFromMissing)
	}

	// Zero Whitelist: when priority countries are absent, seamlessly select non-blacklisted fallback (SG 12ms < BR 15ms < CH 45ms).
	mgr.SwitchPool([]harvester.ProxyNode{
		{ID: "by_1", Protocol: "vless", Host: "by.example.com", Port: 443, CountryCode: "BY", IsAlive: true, PingMs: 3},
		{ID: "ir_1", Protocol: "vless", Host: "ir.example.com", Port: 443, CountryCode: "IR", IsAlive: true, PingMs: 4},
		{ID: "kp_1", Protocol: "vless", Host: "kp.example.com", Port: 443, CountryCode: "KP", IsAlive: true, PingMs: 5},
		{ID: "br_1", Protocol: "vless", Host: "br.example.com", Port: 443, CountryCode: "BR", IsAlive: true, PingMs: 15},
		{ID: "sg_1", Protocol: "vless", Host: "sg.example.com", Port: 443, CountryCode: "SG", IsAlive: true, PingMs: 12},
		{ID: "ch_1", Protocol: "vless", Host: "ch.example.com", Port: 443, CountryCode: "CH", IsAlive: true, PingMs: 45},
	})
	fb := mgr.SelectBestNode("AUTO")
	if fb == nil || fb.ID != "sg_1" {
		t.Fatalf("expected Zero-Whitelist fallback sg_1, got %+v", fb)
	}

	top := mgr.GetTopCountries()
	if len(top) != 3 || top[0].CountryCode != "SG" {
		t.Fatalf("expected 3 top fallback countries starting with SG, got %+v", top)
	}
}

func TestDialOverseasLoopbackSOCKS5FailoverAndRotate(t *testing.T) {
	// Start a real loopback TCP echo target server.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo target: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	// Dead SOCKS5 port (closed listener) + Alive loopback SOCKS5 proxy.
	deadPort := getUnusedPort(t)
	aliveHost, alivePort, closeSocks := startLoopbackSOCKS5(t)
	defer closeSocks()

	deadNode := harvester.ProxyNode{
		ID:          "socks5_dead_de",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        deadPort,
		CountryCode: "DE",
		IsAlive:     true,
		PingMs:      5, // Lower ping so it is elected first
	}
	aliveNode := harvester.ProxyNode{
		ID:          "socks5_alive_nl",
		Protocol:    "socks5",
		Host:        aliveHost,
		Port:        alivePort,
		CountryCode: "NL",
		IsAlive:     true,
		PingMs:      25,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{deadNode, aliveNode})
	first := mgr.SelectBestNode("AUTO")
	if first == nil || first.ID != deadNode.ID {
		t.Fatalf("expected deadNode to be elected first, got %+v", first)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	conn, usedNode, err := mgr.DialOverseas(ctx, targetAddr)
	if err != nil {
		t.Fatalf("DialOverseas failed: %v", err)
	}
	defer conn.Close()

	if usedNode == nil || usedNode.ID != aliveNode.ID {
		t.Fatalf("expected DialOverseas to fail over to %s, got %+v", aliveNode.ID, usedNode)
	}
	active := mgr.GetActiveNode()
	if active == nil || active.ID != aliveNode.ID {
		t.Fatalf("expected active node to update to %s, got %+v", aliveNode.ID, active)
	}

	payload := []byte("ewwonet-overseas-failover-echo")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write over proxied conn: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read over proxied conn: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", got, payload)
	}

	// Verify 3 consecutive RotateNode calls tombstone the dead node ID.
	mgr.RotateNode(deadNode.ID)
	mgr.RotateNode(deadNode.ID)
	defer checker.Tombstones.Remove(deadNode.ID)
	if !checker.Tombstones.IsTombstoned(deadNode.ID) {
		t.Fatalf("expected %s to be tombstoned after 3 consecutive RotateNode failures", deadNode.ID)
	}
}

func TestProbeEgressIPAndBenchmarkOverLoopbackSOCKS5(t *testing.T) {
	var probeHits atomic.Int32
	var returnFail atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/ip", func(w http.ResponseWriter, r *http.Request) {
		probeHits.Add(1)
		if returnFail.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"203.0.113.42","country_code":"DE"}`))
	})
	mux.HandleFunc("/bench", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(bytes.Repeat([]byte("A"), 256*1024))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	socksHost, socksPort, closeSocks := startLoopbackSOCKS5(t)
	defer closeSocks()

	socksNode := harvester.ProxyNode{
		ID:          "socks5_egress_de",
		Protocol:    "socks5",
		Host:        socksHost,
		Port:        socksPort,
		CountryCode: "DE",
		IsAlive:     true,
		PingMs:      10,
	}

	mgr := manager.NewManager(nil)
	mgr.SetEgressProbeURLs([]string{srv.URL + "/ip"})
	mgr.SetBenchmarkURL(srv.URL + "/bench")
	mgr.SetNodes([]harvester.ProxyNode{socksNode})
	mgr.SetActiveNode(&socksNode)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Real HTTP probe over DialNode -> loopback SOCKS5 -> httptest.Server
	ip, cc, flag, err := mgr.ProbeEgressIP(ctx)
	if err != nil {
		t.Fatalf("ProbeEgressIP failed: %v", err)
	}
	if ip != "203.0.113.42" || cc != "DE" || flag != "🇩🇪" {
		t.Fatalf("unexpected egress result: ip=%q cc=%q flag=%q", ip, cc, flag)
	}
	if hits := probeHits.Load(); hits != 1 {
		t.Fatalf("expected 1 HTTP probe hit, got %d", hits)
	}

	// 2. Cached result should be returned without hitting server again.
	ip2, cc2, flag2, err := mgr.ProbeEgressIP(ctx)
	if err != nil || ip2 != ip || cc2 != cc || flag2 != flag {
		t.Fatalf("cached ProbeEgressIP mismatch: ip=%q cc=%q flag=%q err=%v", ip2, cc2, flag2, err)
	}
	if hits := probeHits.Load(); hits != 1 {
		t.Fatalf("expected cached ProbeEgressIP not to re-hit server, got %d hits", hits)
	}

	// 3. ResetEgressCache forces a fresh probe; server error must return real error (Zero-Mock).
	mgr.ResetEgressCache()
	returnFail.Store(true)
	if fip, fcc, _, err := mgr.ProbeEgressIP(ctx); err == nil || fip != "" || fcc != "" {
		t.Fatalf("expected ProbeEgressIP error on HTTP 502, got ip=%q cc=%q err=%v", fip, fcc, err)
	}
	if hits := probeHits.Load(); hits != 2 {
		t.Fatalf("expected 2 HTTP probe hits after ResetEgressCache, got %d", hits)
	}

	// 4. Real timed speed benchmark over SOCKS5 node -> >0 Mbps; unreachable node -> 0 Mbps.
	mbps := mgr.BenchmarkNodeSpeed(ctx, socksNode)
	if mbps <= 0 {
		t.Fatalf("expected positive measured speed over loopback SOCKS5, got %v", mbps)
	}

	deadMbps := mgr.BenchmarkNodeSpeed(ctx, harvester.ProxyNode{
		ID:          "socks5_dead_bench",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        getUnusedPort(t),
		CountryCode: "NL",
	})
	if deadMbps != 0 {
		t.Fatalf("expected 0 Mbps for unreachable node, got %v", deadMbps)
	}
}

// startLoopbackSOCKS5UDPRelay starts a real RFC 1928 SOCKS5 proxy supporting CMD=0x03 (UDP ASSOCIATE)
// and forwards UDP datagrams to handler(targetAddr, payload) -> responsePayload.
func startLoopbackSOCKS5UDPRelay(t *testing.T, handler func(targetAddr string, payload []byte) []byte) (host string, port int, closeFn func()) {
	t.Helper()

	udpRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp relay: %v", err)
	}
	relayPort := udpRelay.LocalAddr().(*net.UDPAddr).Port

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = udpRelay.Close()
		t.Fatalf("listen socks5 tcp: %v", err)
	}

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
			respPayload := handler(targetAddr, payload)
			if len(respPayload) == 0 {
				continue
			}
			srcBytes, eErr := protocols.EncodeSOCKS5Addr(targetAddr)
			if eErr != nil {
				continue
			}
			pkt := make([]byte, 0, 3+len(srcBytes)+len(respPayload))
			pkt = append(pkt, 0x00, 0x00, 0x00)
			pkt = append(pkt, srcBytes...)
			pkt = append(pkt, respPayload...)
			_, _ = udpRelay.WriteToUDP(pkt, clientAddr)
		}
	}()

	go func() {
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
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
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
				if reqHdr[1] != 0x03 {
					_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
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

	tcpAddr := tcpLn.Addr().(*net.TCPAddr)
	return "127.0.0.1", tcpAddr.Port, func() {
		_ = tcpLn.Close()
		_ = udpRelay.Close()
	}
}

func TestDialNodePacket_HTTPRejectionAndSOCKS5UDP(t *testing.T) {
	mgr := manager.NewManager(nil)

	// Verify SetPacketListener / GetPacketListener hot-swap.
	var listenerCalled atomic.Bool
	mgr.SetPacketListener(func(ctx context.Context, network string) (net.PacketConn, error) {
		listenerCalled.Store(true)
		return protocols.DefaultPacketListener(ctx, network)
	})
	if mgr.GetPacketListener() == nil {
		t.Fatal("expected non-nil GetPacketListener")
	}

	// HTTP / HTTPS must be rejected immediately with ErrUDPNotSupported.
	for _, proto := range []string{"http", "https"} {
		_, err := mgr.DialNodePacket(context.Background(), harvester.ProxyNode{
			Protocol:    proto,
			Host:        "127.0.0.1",
			Port:        8080,
			CountryCode: "DE",
		}, "1.1.1.1:53")
		if !errors.Is(err, protocols.ErrUDPNotSupported) {
			t.Fatalf("expected ErrUDPNotSupported for %s, got %v", proto, err)
		}
	}

	// SOCKS5 UDP ASSOCIATE loopback via DialNodePacket must invoke custom packet listener and relay data.
	host, port, closeRelay := startLoopbackSOCKS5UDPRelay(t, func(targetAddr string, payload []byte) []byte {
		if targetAddr != "8.8.8.8:53" {
			return nil
		}
		return append([]byte("echo:"), payload...)
	})
	defer closeRelay()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pc, err := mgr.DialNodePacket(ctx, harvester.ProxyNode{
		ID:          "socks5_udp_de",
		Protocol:    "socks5",
		Host:        host,
		Port:        port,
		CountryCode: "DE",
		IsAlive:     true,
	}, "8.8.8.8:53")
	if err != nil {
		t.Fatalf("DialNodePacket socks5 failed: %v", err)
	}
	defer pc.Close()

	if !listenerCalled.Load() {
		t.Fatal("expected custom packetListener to be invoked by DialNodePacket")
	}

	if _, err := pc.WriteTo([]byte("ping-udp"), protocols.TargetAddr("8.8.8.8:53")); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom failed: %v", err)
	}
	if string(buf[:n]) != "echo:ping-udp" {
		t.Fatalf("unexpected UDP relay response: %q", string(buf[:n]))
	}
}

func TestProbeNodeUDP_LoopbackDNSResponder(t *testing.T) {
	var dnsQueryCount atomic.Int32
	host, port, closeRelay := startLoopbackSOCKS5UDPRelay(t, func(targetAddr string, payload []byte) []byte {
		if targetAddr != "1.1.1.1:53" || len(payload) < 12 {
			return nil
		}
		q, err := dns.ParseDNSQuestion(payload)
		if err != nil || q.Name != "one.one.one.one" || q.QType != dns.TypeA {
			return nil
		}
		dnsQueryCount.Add(1)
		resp, err := dns.BuildDNSResponseA(payload, net.IPv4(1, 1, 1, 1), 60)
		if err != nil {
			return nil
		}
		return resp
	})
	defer closeRelay()

	mgr := manager.NewManager(nil)
	node := harvester.ProxyNode{
		ID:          "socks5_dns_probe_de",
		Protocol:    "socks5",
		Host:        host,
		Port:        port,
		CountryCode: "DE",
		IsAlive:     true,
		PingMs:      15,
	}
	httpNode := harvester.ProxyNode{
		ID:          "http_no_udp_nl",
		Protocol:    "http",
		Host:        "127.0.0.1",
		Port:        8080,
		CountryCode: "NL",
		IsAlive:     true,
		PingMs:      5,
	}
	mgr.SetNodes([]harvester.ProxyNode{node, httpNode})

	if got := mgr.VerifiedUDPCount(); got != 0 {
		t.Fatalf("initial VerifiedUDPCount = %d, want 0", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := mgr.ProbeNodeUDP(ctx, &node); err != nil {
		t.Fatalf("ProbeNodeUDP failed: %v", err)
	}
	if node.UDPSupported == nil || !*node.UDPSupported {
		t.Fatalf("expected node.UDPSupported = true, got %v", node.UDPSupported)
	}
	if dnsQueryCount.Load() != 1 {
		t.Fatalf("expected 1 DNS query through UDP relay, got %d", dnsQueryCount.Load())
	}
	if got := mgr.VerifiedUDPCount(); got != 1 {
		t.Fatalf("VerifiedUDPCount after ProbeNodeUDP = %d, want 1", got)
	}

	// Probe on HTTP node must fail and mark UDPSupported = false.
	if err := mgr.ProbeNodeUDP(ctx, &httpNode); !errors.Is(err, protocols.ErrUDPNotSupported) {
		t.Fatalf("expected ErrUDPNotSupported for HTTP probe, got %v", err)
	}
	if httpNode.UDPSupported == nil || *httpNode.UDPSupported {
		t.Fatalf("expected httpNode.UDPSupported = false, got %v", httpNode.UDPSupported)
	}
	if got := mgr.VerifiedUDPCount(); got != 1 {
		t.Fatalf("VerifiedUDPCount = %d, want 1", got)
	}
}

func TestDialOverseasUDP_SkipsHTTPAndUnsupported(t *testing.T) {
	cfg := config.Get()
	origSel := cfg.SelectedCountry
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "AUTO"
	})
	defer func() {
		_ = config.Update(func(c *config.AppConfig) {
			c.SelectedCountry = origSel
		})
	}()

	host, port, closeRelay := startLoopbackSOCKS5UDPRelay(t, func(targetAddr string, payload []byte) []byte {
		return payload
	})
	defer closeRelay()

	falseFlag := false
	deadPort := getUnusedPort(t)

	httpNode := harvester.ProxyNode{
		ID:          "http_skip_de",
		Protocol:    "http",
		Host:        "127.0.0.1",
		Port:        getUnusedPort(t),
		CountryCode: "DE",
		IsAlive:     true,
		PingMs:      1,
	}
	udpUnsupportedNode := harvester.ProxyNode{
		ID:           "socks5_udp_false_de",
		Protocol:     "socks5",
		Host:         "127.0.0.1",
		Port:         getUnusedPort(t),
		CountryCode:  "DE",
		IsAlive:      true,
		PingMs:       2,
		UDPSupported: &falseFlag,
	}
	deadSocksNode := harvester.ProxyNode{
		ID:          "socks5_dead_de",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        deadPort,
		CountryCode: "DE",
		IsAlive:     true,
		PingMs:      5,
	}
	liveSocksNode := harvester.ProxyNode{
		ID:          "socks5_live_nl",
		Protocol:    "socks5",
		Host:        host,
		Port:        port,
		CountryCode: "NL",
		IsAlive:     true,
		PingMs:      30,
	}

	var dialedAddrs []string
	mgr := manager.NewManager(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialedAddrs = append(dialedAddrs, addr)
		return protocols.DefaultDialer(ctx, network, addr)
	})
	mgr.SetNodes([]harvester.ProxyNode{httpNode, udpUnsupportedNode, deadSocksNode, liveSocksNode})

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	pc, used, err := mgr.DialOverseasUDP(ctx, "8.8.8.8:443")
	if err != nil {
		t.Fatalf("DialOverseasUDP failed: %v", err)
	}
	defer pc.Close()

	if used == nil || used.ID != liveSocksNode.ID {
		t.Fatalf("expected DialOverseasUDP to select %s, got %+v", liveSocksNode.ID, used)
	}
	// UDP verification MUST require real UDP roundtrip traffic, not handshake alone.
	if mgr.VerifiedUDPCount() != 0 {
		t.Fatalf("expected VerifiedUDPCount() = 0 before real UDP packet roundtrip, got %d", mgr.VerifiedUDPCount())
	}

	// Ensure skipped httpNode and udpUnsupportedNode ports were never dialed.
	skippedHTTP := net.JoinHostPort(httpNode.Host, strconv.Itoa(httpNode.Port))
	skippedFalse := net.JoinHostPort(udpUnsupportedNode.Host, strconv.Itoa(udpUnsupportedNode.Port))
	for _, addr := range dialedAddrs {
		if addr == skippedHTTP || addr == skippedFalse {
			t.Fatalf("DialOverseasUDP should have skipped %s before dialing, dialedAddrs=%v", addr, dialedAddrs)
		}
	}

	// Echo roundtrip over returned PacketConn promotes UDPSupported to verified.
	if _, err := pc.WriteTo([]byte("overseas-udp-ok"), protocols.TargetAddr("8.8.8.8:443")); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "overseas-udp-ok" {
		t.Fatalf("ReadFrom mismatch: n=%d err=%v data=%q", n, err, string(buf[:n]))
	}
	if mgr.VerifiedUDPCount() != 1 {
		t.Fatalf("expected VerifiedUDPCount() = 1 after verified UDP roundtrip, got %d", mgr.VerifiedUDPCount())
	}
}

func TestListCandidateNodesDiverseAndGetNodeByKey(t *testing.T) {
	mgr := manager.NewManager(nil)

	pool := []harvester.ProxyNode{
		{ID: "de_1", Protocol: "vless", Host: "de1.example.com", Port: 443, CountryCode: "DE", IsAlive: true, PingMs: 30},
		{ID: "de_2", Protocol: "vless", Host: "de2.example.com", Port: 443, CountryCode: "DE", IsAlive: true, PingMs: 50},
		{ID: "nl_1", Protocol: "vless", Host: "nl1.example.com", Port: 443, CountryCode: "NL", IsAlive: true, PingMs: 15},
		{ID: "fr_1", Protocol: "vless", Host: "fr1.example.com", Port: 443, CountryCode: "FR", IsAlive: true, PingMs: 40},
		{ID: "sg_1", Protocol: "vless", Host: "sg1.example.com", Port: 443, CountryCode: "SG", IsAlive: true, PingMs: 10},
		{ID: "http_plain_de", Protocol: "http", Host: "http.example.com", Port: 8080, CountryCode: "DE", IsAlive: true, PingMs: 5},
		{ID: "dead_us", Protocol: "vless", Host: "us-dead.example.com", Port: 443, CountryCode: "US", IsAlive: false, PingMs: 12},
	}
	mgr.SetNodes(pool)

	if key := manager.NodeKey(pool[0]); key != "de_1" {
		t.Fatalf("expected NodeKey de_1, got %q", key)
	}
	if got, ok := mgr.GetNodeByKey("de_1"); !ok || got.Host != "de1.example.com" {
		t.Fatalf("expected GetNodeByKey(de_1) to succeed, got ok=%v node=%+v", ok, got)
	}
	if _, ok := mgr.GetNodeByKey("dead_us"); ok {
		t.Fatal("expected GetNodeByKey(dead_us) to return false for dead node")
	}
	if _, ok := mgr.GetNodeByKey("http_plain_de"); ok {
		t.Fatal("expected GetNodeByKey(http_plain_de) to reject non-custom plaintext HTTP node")
	}

	// Default limit=6 (pool has 5 eligible nodes); order must interleave countries by priority rank:
	// DE(rank 0) -> NL(rank 1) -> FR(rank 2) -> SG(rank 1000) -> DE second node (de_2).
	diverse := mgr.ListCandidateNodesDiverse(0, nil)
	wantOrder := []string{"de_1", "nl_1", "fr_1", "sg_1", "de_2"}
	if len(diverse) != len(wantOrder) {
		t.Fatalf("expected %d diverse candidates, got %d (%+v)", len(wantOrder), len(diverse), diverse)
	}
	for i, wantID := range wantOrder {
		if manager.NodeKey(diverse[i]) != wantID {
			t.Fatalf("diverse[%d] = %s, want %s", i, manager.NodeKey(diverse[i]), wantID)
		}
	}

	// Excluding de_1 and fr_1 must skip them cleanly and limit=2 caps output.
	filtered := mgr.ListCandidateNodesDiverse(2, map[string]bool{
		"de_1": true,
		"fr_1": true,
	})
	if len(filtered) != 2 || manager.NodeKey(filtered[0]) != "de_2" || manager.NodeKey(filtered[1]) != "nl_1" {
		t.Fatalf("unexpected filtered diverse list: %+v", filtered)
	}
}

func TestDialOverseasForHostStickyAndBlockedNodes(t *testing.T) {
	// Initialize isolated global KB for this test.
	kbDir := t.TempDir()
	if err := kb.Init(kbDir + "/knowledge_base.json"); err != nil {
		t.Fatalf("kb.Init failed: %v", err)
	}

	// Start real loopback TCP echo target.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	deHost, dePort, closeDE := startLoopbackSOCKS5(t)
	defer closeDE()
	nlHost, nlPort, closeNL := startLoopbackSOCKS5(t)
	defer closeNL()
	frHost, frPort, closeFR := startLoopbackSOCKS5(t)
	defer closeFR()

	deNode := harvester.ProxyNode{ID: "socks5_de_1", Protocol: "socks5", Host: deHost, Port: dePort, CountryCode: "DE", IsAlive: true, PingMs: 5}
	nlNode := harvester.ProxyNode{ID: "socks5_nl_1", Protocol: "socks5", Host: nlHost, Port: nlPort, CountryCode: "NL", IsAlive: true, PingMs: 25}
	frNode := harvester.ProxyNode{ID: "socks5_fr_1", Protocol: "socks5", Host: frHost, Port: frPort, CountryCode: "FR", IsAlive: true, PingMs: 40}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{deNode, nlNode, frNode})
	mgr.SetActiveNode(&deNode) // Global active node is DE.

	// 1. Sticky affinity: domain prefers NL even though global active node is DE.
	kb.SetDomainDecision("sticky.example.com", "overseas", "Overseas-Auto", "NL", "geo_ok_nl", map[string]string{
		"sticky_node_id": "socks5_nl_1",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn1, used1, err := mgr.DialOverseasForHost(ctx, targetAddr, "sticky.example.com")
	if err != nil {
		t.Fatalf("DialOverseasForHost sticky failed: %v", err)
	}
	_ = conn1.Close()
	if used1 == nil || used1.ID != "socks5_nl_1" {
		t.Fatalf("expected sticky node socks5_nl_1, got %+v", used1)
	}

	// 2. Blocked nodes: block DE and NL for blocked.example.com -> must skip DE (active) and NL and dial FR!
	kb.SetDomainDecision("blocked.example.com", "overseas", "Overseas-Auto", "DE", "probe", map[string]string{
		"sticky_node_id": "socks5_de_1",
	})
	kb.MarkNodeRejectedForDomain("blocked.example.com", "socks5_de_1")
	kb.MarkNodeRejectedForDomain("blocked.example.com", "socks5_nl_1")

	conn2, used2, err := mgr.DialOverseasForHost(ctx, targetAddr, "blocked.example.com")
	if err != nil {
		t.Fatalf("DialOverseasForHost blocked-skip failed: %v", err)
	}
	_ = conn2.Close()
	if used2 == nil || used2.ID != "socks5_fr_1" {
		t.Fatalf("expected DialOverseasForHost to skip blocked DE/NL and use socks5_fr_1, got %+v", used2)
	}
}

func TestProbeNodesE2EAndE2ERanking(t *testing.T) {
	cfg := config.Get()
	origSel := cfg.SelectedCountry
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "AUTO"
	})
	defer func() {
		_ = config.Update(func(c *config.AppConfig) {
			c.SelectedCountry = origSel
		})
	}()

	// Real local TLS server returning HTTP 204.
	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer tls204.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tls204.Certificate())

	// Fake open-TCP trap accepting and closing immediately.
	trapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen trap: %v", err)
	}
	defer trapLn.Close()
	go func() {
		for {
			c, err := trapLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	trapPort := trapLn.Addr().(*net.TCPAddr).Port

	socksHost, socksPort, closeSocks := startLoopbackSOCKS5(t)
	defer closeSocks()

	mgr := manager.NewManager(nil)
	mgr.SetAutoGeoIPOnE2E(false)
	mgr.SetE2EProbeTargets([]checker.E2EProbeTarget{
		{
			Addr:       tls204.Listener.Addr().String(),
			ServerName: "example.com",
			HostHeader: "example.com",
			Path:       "/generate_204",
			RootCAs:    pool,
		},
	})

	rawNodes := []harvester.ProxyNode{
		{ID: "trap_de", Protocol: "socks5", Host: "127.0.0.1", Port: trapPort, CountryCode: "DE", IsAlive: true, PingMs: 2},
		{ID: "banned_ru", Protocol: "socks5", Host: socksHost, Port: socksPort, CountryCode: "RU", IsAlive: true, PingMs: 1},
		{ID: "real_sg", Protocol: "socks5", Host: socksHost, Port: socksPort, CountryCode: "SG", IsAlive: true, PingMs: 45},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	verified := mgr.ProbeNodesE2E(ctx, rawNodes, 4, 2*time.Second)
	if len(verified) != 1 || verified[0].ID != "real_sg" || !verified[0].E2EVerified || verified[0].PingMs < 1 {
		t.Fatalf("expected only real_sg E2EVerified, got %+v", verified)
	}

	// Verify SwitchPool upgrades from unverified DE trap to E2EVerified SG node.
	mgr.SetNodes([]harvester.ProxyNode{rawNodes[0]})
	if best := mgr.SelectBestNode("AUTO"); best == nil || best.ID != "trap_de" {
		t.Fatalf("expected initial unverified node trap_de, got %+v", best)
	}
	mgr.SwitchPool(append([]harvester.ProxyNode{rawNodes[0]}, verified...))
	if active := mgr.GetActiveNode(); active == nil || active.ID != "real_sg" || !active.E2EVerified {
		t.Fatalf("expected SwitchPool to upgrade activeNode to E2EVerified real_sg, got %+v", active)
	}

	// Verify ListCandidateNodesDiverse ranks E2EVerified SG ahead of unverified DE trap.
	diverse := mgr.ListCandidateNodesDiverse(4, nil)
	if len(diverse) != 2 || diverse[0].ID != "real_sg" || diverse[1].ID != "trap_de" {
		t.Fatalf("expected ListCandidateNodesDiverse to rank real_sg before trap_de, got %+v", diverse)
	}
}

func TestDialOverseasRotatesUpToEightFallbacks(t *testing.T) {
	cfg := config.Get()
	origSel := cfg.SelectedCountry
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "AUTO"
	})
	defer func() {
		_ = config.Update(func(c *config.AppConfig) {
			c.SelectedCountry = origSel
		})
	}()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	// Create 8 failing DE nodes (positions 0..7) + 1 live SG fallback on position 8 (9th node).
	nodes := make([]harvester.ProxyNode, 0, 9)
	for i := 0; i < 8; i++ {
		deadID := "socks5_dead_rot_" + strconv.Itoa(i)
		defer checker.Tombstones.Remove(deadID)
		nodes = append(nodes, harvester.ProxyNode{
			ID:          deadID,
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        getUnusedPort(t),
			CountryCode: "DE",
			IsAlive:     true,
			PingMs:      i + 1,
		})
	}

	aliveHost, alivePort, closeSocks := startLoopbackSOCKS5(t)
	defer closeSocks()
	aliveNode := harvester.ProxyNode{
		ID:          "socks5_alive_9th_sg",
		Protocol:    "socks5",
		Host:        aliveHost,
		Port:        alivePort,
		CountryCode: "SG",
		IsAlive:     true,
		PingMs:      50,
	}
	nodes = append(nodes, aliveNode)

	mgr := manager.NewManager(nil)
	mgr.SetNodes(nodes)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, used, err := mgr.DialOverseas(ctx, targetAddr)
	if err != nil {
		t.Fatalf("DialOverseas should succeed on 9th node (8 rotations), got err=%v", err)
	}
	_ = conn.Close()
	if used == nil || used.ID != aliveNode.ID {
		t.Fatalf("expected 9th node %s, got %+v", aliveNode.ID, used)
	}
}

func TestProbeEgressIPOverwritesWrongRemarkCountry(t *testing.T) {
	socksHost, socksPort, closeSocks := startLoopbackSOCKS5(t)
	defer closeSocks()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ip":"45.12.34.56","country":"NL"}`)
	}))
	defer srv.Close()

	mgr := manager.NewManager(nil)
	mgr.SetEgressProbeURLs([]string{srv.URL})
	mgr.SetNodes([]harvester.ProxyNode{
		{
			ID:          "socks5_wrong_remark",
			Protocol:    "socks5",
			Host:        socksHost,
			Port:        socksPort,
			CountryCode: "HK",
			CountryName: "Гонконг",
			Flag:        "🇭🇰",
			IsAlive:     true,
			E2EVerified: true,
			PingMs:      20,
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ip, cc, flag, err := mgr.ProbeEgressIP(ctx)
	if err != nil {
		t.Fatalf("ProbeEgressIP failed: %v", err)
	}
	if ip != "45.12.34.56" || cc != "NL" || flag != "🇳🇱" {
		t.Fatalf("expected overwritten NL/45.12.34.56, got ip=%q cc=%q flag=%q", ip, cc, flag)
	}
	active := mgr.GetActiveNode()
	if active == nil || active.CountryCode != "NL" || active.CountryName != "Нидерланды" {
		t.Fatalf("expected activeNode CountryCode updated from HK -> NL, got %+v", active)
	}
}

func TestRemoveCustomNodeSlowAnchorTieringAndBannedEgress(t *testing.T) {
	// 1. Latency tiering: slow >1500ms Priority DE must lose to fast <800ms SG/NL, and SwitchPool keeps custom nodes.
	mgr := manager.NewManager(nil)
	customHY2 := harvester.ProxyNode{
		ID:          "hy2_cust",
		Protocol:    "hy2",
		Host:        "custom.example.com",
		Port:        8443,
		CountryCode: "SG",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      45,
		RawURL:      "hy2://pw@custom.example.com:8443",
	}
	slowPriority := harvester.ProxyNode{
		ID:          "vless_slow_de",
		Protocol:    "vless",
		Host:        "slow.de.example.com",
		Port:        443,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      2100,
	}
	mgr.AddCustomNodes([]harvester.ProxyNode{customHY2})
	mgr.SwitchPool([]harvester.ProxyNode{slowPriority})
	best := mgr.SelectBestNode("AUTO")
	if best == nil || best.ID != "hy2_cust" {
		t.Fatalf("expected fast custom SG (45ms) preserved across SwitchPool and beating 2100ms DE, got %+v", best)
	}

	// RemoveCustomNode normalizes scheme aliases (hysteria2 <-> hy2) and re-elects active node.
	if !mgr.RemoveCustomNode("hysteria2_custom.example.com:8443") {
		t.Fatal("expected RemoveCustomNode to remove hy2 node via hysteria2_host:port key")
	}
	if active := mgr.GetActiveNode(); active == nil || active.ID != "vless_slow_de" {
		t.Fatalf("expected fallback active node vless_slow_de after RemoveCustomNode, got %+v", active)
	}
	if mgr.RemoveCustomNode("hysteria2_custom.example.com:8443") {
		t.Fatal("expected second RemoveCustomNode call to return false")
	}

	// 2. ProbeEgressIP skips empty country responses and rejects/rotates blacklisted exit country.
	socksHost, socksPort, closeSocks := startLoopbackSOCKS5(t)
	defer closeSocks()

	mux := http.NewServeMux()
	mux.HandleFunc("/emptycc", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ip":"45.12.34.56"}`)
	})
	mux.HandleFunc("/bannedru", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ip":"91.1.2.3","country":"RU"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mgr2 := manager.NewManager(nil)
	mgr2.SetEgressProbeURLs([]string{srv.URL + "/emptycc", srv.URL + "/bannedru"})
	mgr2.SetNodes([]harvester.ProxyNode{
		{ID: "socks5_bad_exit", Protocol: "socks5", Host: socksHost, Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10},
		{ID: "socks5_backup", Protocol: "socks5", Host: socksHost, Port: socksPort + 1, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 25},
	})
	mgr2.SelectBestNode("AUTO")

	if _, _, _, err := mgr2.ProbeEgressIP(context.Background()); err == nil {
		t.Fatal("expected ProbeEgressIP to reject banned RU exit country")
	}
	if active := mgr2.GetActiveNode(); active == nil || active.ID != "socks5_backup" {
		t.Fatalf("expected active node rotated to socks5_backup after banned RU exit, got %+v", active)
	}
}

func TestAntigravityAllowedSummaryAndSwitchPoolPreservesAIVerified(t *testing.T) {
	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{
		{ID: "de_1", Protocol: "vless", Host: "de1.example.com", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25},
		{ID: "de_2", Protocol: "trojan", Host: "de2.example.com", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 35},
		{ID: "us_1", Protocol: "vless", Host: "us1.example.com", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 40},
		{ID: "hk_1", Protocol: "vless", Host: "hk1.example.com", Port: 443, CountryCode: "HK", IsAlive: true, E2EVerified: true, PingMs: 10},
		{ID: "mo_1", Protocol: "vless", Host: "mo1.example.com", Port: 443, CountryCode: "MO", IsAlive: true, E2EVerified: true, PingMs: 11},
		{ID: "md_1", Protocol: "vless", Host: "md1.example.com", Port: 443, CountryCode: "MD", IsAlive: true, E2EVerified: true, PingMs: 12},
		{ID: "af_1", Protocol: "vless", Host: "af1.example.com", Port: 443, CountryCode: "AF", IsAlive: true, E2EVerified: true, PingMs: 13},
		{ID: "sy_1", Protocol: "vless", Host: "sy1.example.com", Port: 443, CountryCode: "SY", IsAlive: true, E2EVerified: true, PingMs: 14},
		{ID: "cu_1", Protocol: "vless", Host: "cu1.example.com", Port: 443, CountryCode: "CU", IsAlive: true, E2EVerified: true, PingMs: 15},
		{ID: "mm_1", Protocol: "vless", Host: "mm1.example.com", Port: 443, CountryCode: "MM", IsAlive: true, E2EVerified: true, PingMs: 16},
		{ID: "ad_1", Protocol: "vless", Host: "ad1.example.com", Port: 443, CountryCode: "AD", IsAlive: true, E2EVerified: true, PingMs: 17},
		{ID: "mc_1", Protocol: "vless", Host: "mc1.example.com", Port: 443, CountryCode: "MC", IsAlive: true, E2EVerified: true, PingMs: 18},
		{ID: "sm_1", Protocol: "vless", Host: "sm1.example.com", Port: 443, CountryCode: "SM", IsAlive: true, E2EVerified: true, PingMs: 19},
		{ID: "va_1", Protocol: "vless", Host: "va1.example.com", Port: 443, CountryCode: "VA", IsAlive: true, E2EVerified: true, PingMs: 20},
		{ID: "dead_fr", Protocol: "vless", Host: "fr1.example.com", Port: 443, CountryCode: "FR", IsAlive: false, E2EVerified: true, PingMs: 15},
		{ID: "ne_1", Protocol: "vless", Host: "ne1.example.com", Port: 443, CountryCode: "NE", IsAlive: true, E2EVerified: true, PingMs: 90},
	})

	nodeCnt, countryCnt := mgr.AntigravityAllowedSummary()
	if nodeCnt != 4 || countryCnt != 3 {
		t.Fatalf("AntigravityAllowedSummary = (%d, %d), want (4, 3) for DE(2)+US(1)+NE(1)", nodeCnt, countryCnt)
	}

	// SetNodeAIVerified + SwitchPool preservation check.
	mgr.SetNodeAIVerified("us_1", true)
	mgr.SwitchPool([]harvester.ProxyNode{
		{ID: "us_1", Protocol: "vless", Host: "us1.example.com", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 40},
	})
	got, ok := mgr.GetNodeByKey("us_1")
	if !ok || !got.AIVerified {
		t.Fatalf("expected AIVerified preserved across SwitchPool for us_1, got ok=%v node=%+v", ok, got)
	}
}

func TestProbePoolUDP_PrioritizationHTTPMarkAndCap(t *testing.T) {
	// Loopback SOCKS5 UDP relay that answers DNS A query for one.one.one.one.
	host, port, closeRelay := startLoopbackSOCKS5UDPRelay(t, func(targetAddr string, payload []byte) []byte {
		if targetAddr == "1.1.1.1:53" && len(payload) >= 12 {
			resp, _ := dns.BuildDNSResponseA(payload, net.IPv4(1, 1, 1, 1), 60)
			return resp
		}
		return payload
	})
	defer closeRelay()

	mgr := manager.NewManager(nil)
	candidates := []harvester.ProxyNode{
		{ID: "http_node", Protocol: "http", Host: "127.0.0.1", Port: getUnusedPort(t), CountryCode: "DE", IsAlive: true, PingMs: 1},
		{ID: "https_node", Protocol: "https", Host: "127.0.0.1", Port: getUnusedPort(t), CountryCode: "DE", IsAlive: true, PingMs: 2},
		{ID: "vless_fast", Protocol: "vless", Host: "127.0.0.1", Port: getUnusedPort(t), CountryCode: "DE", IsAlive: true, PingMs: 5},
		{ID: "socks5_ok", Protocol: "socks5", Host: host, Port: port, CountryCode: "NL", IsAlive: true, PingMs: 40},
		{ID: "socks5_dead", Protocol: "socks5", Host: "127.0.0.1", Port: getUnusedPort(t), CountryCode: "US", IsAlive: true, PingMs: 60},
	}
	mgr.SetNodes(candidates)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// maxNodes = 2 probes socks5_ok + socks5_dead first, leaving vless_fast unprobed (nil),
	// while http_node & https_node are marked false without dialing.
	verifiedCnt := mgr.ProbePoolUDP(ctx, candidates, 2, 2)
	if verifiedCnt != 1 {
		t.Fatalf("ProbePoolUDP verifiedCnt = %d, want 1", verifiedCnt)
	}
	if candidates[0].UDPSupported == nil || *candidates[0].UDPSupported {
		t.Fatalf("expected http_node UDPSupported=false, got %v", candidates[0].UDPSupported)
	}
	if candidates[1].UDPSupported == nil || *candidates[1].UDPSupported {
		t.Fatalf("expected https_node UDPSupported=false, got %v", candidates[1].UDPSupported)
	}
	if candidates[2].UDPSupported != nil {
		t.Fatalf("expected vless_fast to remain unprobed (nil) under maxNodes=2, got %v", *candidates[2].UDPSupported)
	}
	if candidates[3].UDPSupported == nil || !*candidates[3].UDPSupported {
		t.Fatalf("expected socks5_ok UDPSupported=true, got %v", candidates[3].UDPSupported)
	}
	if candidates[4].UDPSupported == nil || *candidates[4].UDPSupported {
		t.Fatalf("expected socks5_dead UDPSupported=false, got %v", candidates[4].UDPSupported)
	}
	if mgr.VerifiedUDPCount() != 1 {
		t.Fatalf("expected manager VerifiedUDPCount=1, got %d", mgr.VerifiedUDPCount())
	}
}

func TestDialOverseasForAntigravityAndHostDelegation(t *testing.T) {
	kbDir := t.TempDir()
	if err := kb.Init(kbDir + "/knowledge_base.json"); err != nil {
		t.Fatalf("kb.Init failed: %v", err)
	}

	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "HK" // General internet allows HK; Antigravity MUST NOT!
	})
	defer func() {
		_ = config.Update(func(c *config.AppConfig) {
			c.SelectedCountry = origSel
		})
	}()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	hkHost, hkPort, closeHK := startLoopbackSOCKS5(t)
	defer closeHK()
	deHost, dePort, closeDE := startLoopbackSOCKS5(t)
	defer closeDE()
	usHost, usPort, closeUS := startLoopbackSOCKS5(t)
	defer closeUS()

	hkNode := harvester.ProxyNode{ID: "socks5_hk_1", Protocol: "socks5", Host: hkHost, Port: hkPort, CountryCode: "HK", IsAlive: true, E2EVerified: true, PingMs: 5}
	mdNode := harvester.ProxyNode{ID: "socks5_md_1", Protocol: "socks5", Host: hkHost, Port: hkPort, CountryCode: "MD", IsAlive: true, E2EVerified: true, PingMs: 6}
	deNode := harvester.ProxyNode{ID: "socks5_de_1", Protocol: "socks5", Host: deHost, Port: dePort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 30}
	usAINode := harvester.ProxyNode{ID: "socks5_us_ai", Protocol: "socks5", Host: usHost, Port: usPort, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 55}

	mgr := manager.NewManager(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Only unapproved countries (HK, MD) -> DialOverseasForAntigravity MUST fail with exact error,
	// while general DialOverseas still allows HK (Zero Whitelist intact!).
	mgr.SetNodes([]harvester.ProxyNode{hkNode, mdNode})
	if _, _, err := mgr.DialOverseasForAntigravity(ctx, targetAddr, "aicode.googleapis.com"); err == nil || !strings.Contains(err.Error(), "no Antigravity-allowed overseas proxy nodes available") {
		t.Fatalf("expected no Antigravity-allowed error when only HK/MD exist, got %v", err)
	}
	genConn, genNode, err := mgr.DialOverseasForHost(ctx, targetAddr, "example.com")
	if err != nil || genNode == nil || genNode.CountryCode != "HK" {
		t.Fatalf("Zero-Whitelist violation: general domain should still use HK, got node=%+v err=%v", genNode, err)
	}
	_ = genConn.Close()
	// While OpenAI host (chatgpt.com) enforces per-service country exclusion (rejects HK, keeps MD).
	aiNoHKConn, aiNoHKNode, err := mgr.DialOverseasForHost(ctx, targetAddr, "chatgpt.com")
	if err != nil || aiNoHKNode == nil || aiNoHKNode.CountryCode == "HK" {
		t.Fatalf("expected chatgpt.com to exclude HK per REQ-28 service rules, got node=%+v err=%v", aiNoHKNode, err)
	}
	_ = aiNoHKConn.Close()

	// 2. Add DE and AIVerified US; even with KB sticky pointing to HK and SelectedCountry=HK,
	// DialOverseasForHost on Antigravity domain delegates to DialOverseasForAntigravity and picks AIVerified US!
	kb.SetDomainDecision("aicode.googleapis.com", "overseas_tunnel", "Overseas-Tunnel", "HK", "test", map[string]string{
		"sticky_node_id": "socks5_hk_1",
	})
	mgr.SetNodes([]harvester.ProxyNode{hkNode, mdNode, deNode, usAINode})
	agConn, agNode, err := mgr.DialOverseasForHost(ctx, targetAddr, "aicode.googleapis.com")
	if err != nil {
		t.Fatalf("DialOverseasForHost(aicode.googleapis.com) failed: %v", err)
	}
	_ = agConn.Close()
	if agNode == nil || agNode.ID != "socks5_us_ai" {
		t.Fatalf("expected AIVerified US node socks5_us_ai for aicode.googleapis.com, got %+v", agNode)
	}

	// 3. SelectedCountry = DE (Antigravity-allowed, AIVerified=true) MUST be respected over US AIVerified.
	deVerifiedNode := deNode
	deVerifiedNode.AIVerified = true
	mgr.SetNodes([]harvester.ProxyNode{hkNode, mdNode, deVerifiedNode, usAINode})
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "DE"
	})
	agConnDE, agNodeDE, err := mgr.DialOverseasForAntigravity(ctx, targetAddr, "daily-cloudcode-pa.googleapis.com")
	if err != nil {
		t.Fatalf("DialOverseasForAntigravity(DE) failed: %v", err)
	}
	_ = agConnDE.Close()
	if agNodeDE == nil || agNodeDE.ID != "socks5_de_1" {
		t.Fatalf("expected SelectedCountry=DE -> socks5_de_1, got %+v", agNodeDE)
	}
}

func TestDialOverseasUDPForTarget_AntigravityAndSpeculative443Cap(t *testing.T) {
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "AUTO"
	})
	defer func() {
		_ = config.Update(func(c *config.AppConfig) {
			c.SelectedCountry = origSel
		})
	}()

	host, port, closeRelay := startLoopbackSOCKS5UDPRelay(t, func(targetAddr string, payload []byte) []byte {
		return payload
	})
	defer closeRelay()

	trueFlag := true
	falseFlag := false

	// 1. Antigravity UDP rejects HK/MD, prefers UDPSupported=true over nil.
	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{
		{ID: "hk_udp", Protocol: "socks5", Host: host, Port: port, CountryCode: "HK", IsAlive: true, UDPSupported: &trueFlag, PingMs: 5},
		{ID: "de_false", Protocol: "socks5", Host: host, Port: port, CountryCode: "DE", IsAlive: true, UDPSupported: &falseFlag, PingMs: 8},
		{ID: "nl_nil", Protocol: "socks5", Host: host, Port: port, CountryCode: "NL", IsAlive: true, PingMs: 12},
		{ID: "us_true", Protocol: "socks5", Host: host, Port: port, CountryCode: "US", IsAlive: true, UDPSupported: &trueFlag, PingMs: 60},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pc, used, err := mgr.DialOverseasUDPForTarget(ctx, "142.250.74.14:443", "aicode.googleapis.com", true)
	if err != nil {
		t.Fatalf("DialOverseasUDPForTarget failed: %v", err)
	}
	_ = pc.Close()
	if used == nil || used.ID != "us_true" {
		t.Fatalf("expected Antigravity UDP to reject HK & de_false and prefer verified us_true, got %+v", used)
	}

	// 2. Speculative unverified :443 attempts capped at 2!
	var dialCount atomic.Int32
	mgrCap := manager.NewManager(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCount.Add(1)
		return nil, errors.New("dial failed")
	})
	mgrCap.SetNodes([]harvester.ProxyNode{
		{ID: "de_1", Protocol: "socks5", Host: "198.51.100.1", Port: 1080, CountryCode: "DE", IsAlive: true, PingMs: 10},
		{ID: "nl_1", Protocol: "socks5", Host: "198.51.100.2", Port: 1080, CountryCode: "NL", IsAlive: true, PingMs: 20},
		{ID: "fr_1", Protocol: "socks5", Host: "198.51.100.3", Port: 1080, CountryCode: "FR", IsAlive: true, PingMs: 30},
		{ID: "us_1", Protocol: "socks5", Host: "198.51.100.4", Port: 1080, CountryCode: "US", IsAlive: true, PingMs: 40},
	})
	if _, _, err := mgrCap.DialOverseasUDPForTarget(ctx, "1.1.1.1:443", "example.com", false); err == nil {
		t.Fatal("expected error when all speculative :443 UDP nodes fail")
	}
	if dialCount.Load() != 2 {
		t.Fatalf("expected speculative unverified :443 UDP attempts capped at 2, got %d", dialCount.Load())
	}
}

func TestGoogleAIHostsRejectHKWhileExampleAllowsZeroWhitelist(t *testing.T) {
	kbDir := t.TempDir()
	if err := kb.Init(kbDir + "/knowledge_base.json"); err != nil {
		t.Fatalf("kb.Init failed: %v", err)
	}

	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "HK"
	})
	defer func() {
		_ = config.Update(func(c *config.AppConfig) {
			c.SelectedCountry = origSel
		})
	}()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	hkHost, hkPort, closeHK := startLoopbackSOCKS5(t)
	defer closeHK()
	deHost, dePort, closeDE := startLoopbackSOCKS5(t)
	defer closeDE()

	hkNode := harvester.ProxyNode{ID: "socks5_hk_ai", Protocol: "socks5", Host: hkHost, Port: hkPort, CountryCode: "HK", IsAlive: true, E2EVerified: true, PingMs: 4}
	deNode := harvester.ProxyNode{ID: "socks5_de_ai", Protocol: "socks5", Host: deHost, Port: dePort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 25}

	mgr := manager.NewManager(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// 1. Only HK in pool: gemini.google.com & aistudio.google.com MUST reject HK, while example.com still succeeds via HK!
	mgr.SetNodes([]harvester.ProxyNode{hkNode})
	for _, aiHost := range []string{"gemini.google.com", "aistudio.google.com", "flow.google.com"} {
		if _, _, err := mgr.DialOverseasForHost(ctx, targetAddr, aiHost); err == nil {
			t.Fatalf("expected %s to reject HK-only pool", aiHost)
		}
	}
	exConn, exNode, err := mgr.DialOverseasForHost(ctx, targetAddr, "example.com")
	if err != nil || exNode == nil || exNode.CountryCode != "HK" {
		t.Fatalf("Zero-Whitelist violation: example.com should still dial via HK, got node=%+v err=%v", exNode, err)
	}
	_ = exConn.Close()

	// 2. With DE added and SelectedCountry=HK: gemini.google.com & aistudio.google.com MUST route via DE, not HK.
	mgr.SetNodes([]harvester.ProxyNode{hkNode, deNode})
	for _, aiHost := range []string{"gemini.google.com", "aistudio.google.com"} {
		c, used, err := mgr.DialOverseasForHost(ctx, targetAddr, aiHost)
		if err != nil {
			t.Fatalf("DialOverseasForHost(%s) failed: %v", aiHost, err)
		}
		_ = c.Close()
		if used == nil || used.CountryCode != "DE" {
			t.Fatalf("expected %s to route via DE (rejecting HK), got %+v", aiHost, used)
		}
	}

	// example.com with SelectedCountry=HK still prefers HK (Zero-Whitelist preserved).
	cEx, uEx, err := mgr.DialOverseasForHost(ctx, targetAddr, "example.com")
	if err != nil || uEx == nil || uEx.CountryCode != "HK" {
		t.Fatalf("expected example.com to still use HK when SelectedCountry=HK, got node=%+v err=%v", uEx, err)
	}
	_ = cEx.Close()
}

func TestProbePoolCloudflareCleanWithFnAndCapabilitySummary(t *testing.T) {
	trueFlag := true
	falseFlag := false

	mgr := manager.NewManager(nil)
	candidates := []harvester.ProxyNode{
		{ID: "de_preclean", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 20},
		{ID: "nl_probe_clean", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 25},
		{ID: "fr_probe_dirty", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "FR", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 30},
		{ID: "us_unprobed_ai", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 40},
		{ID: "hk_ai_blocked", Protocol: "vless", Host: "198.51.100.5", Port: 443, CountryCode: "HK", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 10},
		{ID: "dead_de", Protocol: "vless", Host: "198.51.100.6", Port: 443, CountryCode: "DE", IsAlive: false, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 5},
	}
	mgr.SetNodes(candidates)

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var probedCount atomic.Int32

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Concurrency > 6 must be clamped <= 6, maxNodes = 2 must skip de_preclean (already non-nil) and hk_ai_blocked (already non-nil),
	// probing only nl_probe_clean (rank 1) and fr_probe_dirty (rank 2) while leaving us_unprobed_ai (rank 4) nil.
	cleanCnt := mgr.ProbePoolCloudflareCleanWithFn(ctx, candidates, 2, 20, func(ctx context.Context, node harvester.ProxyNode, _ checker.E2EDialFunc, _ time.Duration) error {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		probedCount.Add(1)
		time.Sleep(15 * time.Millisecond)

		if node.ID == "nl_probe_clean" {
			return nil
		}
		if node.ID == "us_unprobed_ai" {
			return context.DeadlineExceeded
		}
		return fmt.Errorf("%w: HTTP 403", checker.ErrCloudflareBlocked)
	})

	if maxInFlight.Load() > 6 {
		t.Fatalf("expected concurrency clamped <= 6, observed max %d", maxInFlight.Load())
	}
	if probedCount.Load() != 2 {
		t.Fatalf("expected 2 probed nodes under maxNodes=2, got %d", probedCount.Load())
	}
	// Total clean in candidates slice: de_preclean + nl_probe_clean + hk_ai_blocked + dead_de(already had trueFlag in slice) = 4
	if cleanCnt != 4 {
		t.Fatalf("ProbePoolCloudflareCleanWithFn returned %d, want 4", cleanCnt)
	}
	if candidates[1].CFClean == nil || !*candidates[1].CFClean {
		t.Fatalf("expected nl_probe_clean CFClean=true, got %v", candidates[1].CFClean)
	}
	if candidates[2].CFClean == nil || *candidates[2].CFClean {
		t.Fatalf("expected fr_probe_dirty CFClean=false, got %v", candidates[2].CFClean)
	}
	if candidates[3].CFClean != nil {
		t.Fatalf("expected us_unprobed_ai to stay nil under maxNodes=2, got %v", *candidates[3].CFClean)
	}
	// Dirty proxy must NOT be discarded or marked dead!
	if gotDirty, ok := mgr.GetNodeByKey("fr_probe_dirty"); !ok || !gotDirty.IsAlive || gotDirty.CFClean == nil || *gotDirty.CFClean {
		t.Fatalf("expected fr_probe_dirty preserved alive with CFClean=false, got ok=%v node=%+v", ok, gotDirty)
	}

	// Verify canceled parent batch context leaves unprobed CFClean == nil (does not falsely mark failed).
	canceledCtx, cancelFn := context.WithCancel(context.Background())
	canceledCandidates := []harvester.ProxyNode{
		{ID: "us_ctx_canceled", Protocol: "vless", Host: "198.51.100.77", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 25},
	}
	cancelFn()
	_ = mgr.ProbePoolCloudflareCleanWithFn(canceledCtx, canceledCandidates, 1, 2, func(context.Context, harvester.ProxyNode, checker.E2EDialFunc, time.Duration) error {
		return context.Canceled
	})
	if canceledCandidates[0].CFClean != nil {
		t.Fatalf("expected canceled parent ctx to leave CFClean == nil, got %v", *canceledCandidates[0].CFClean)
	}

	// Verify SwitchPool preserves SetNodeCFClean state.
	mgr.SetNodeCFClean("us_unprobed_ai", false)
	mgr.SwitchPool([]harvester.ProxyNode{
		{ID: "de_preclean", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 20},
		{ID: "nl_probe_clean", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 25},
		{ID: "fr_probe_dirty", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "FR", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 30},
		{ID: "us_unprobed_ai", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 40},
		{ID: "hk_ai_blocked", Protocol: "vless", Host: "198.51.100.5", Port: 443, CountryCode: "HK", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 10},
		{ID: "pl_ai_nil_cf", Protocol: "vless", Host: "198.51.100.7", Port: 443, CountryCode: "PL", IsAlive: true, E2EVerified: true, AIVerified: true, PingMs: 50},
		{ID: "dead_de", Protocol: "vless", Host: "198.51.100.6", Port: 443, CountryCode: "DE", IsAlive: false, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 5},
	})

	// CapabilitySummary:
	// - udpVerified: de_preclean + hk_ai_blocked = 2 (dead_de ignored)
	// - cfClean: de_preclean + nl_probe_clean + hk_ai_blocked = 3 (dead_de ignored)
	// - aiClean (Antigravity-allowed && AIVerified && (CFClean==nil || *CFClean)):
	//   de_preclean (true) + nl_probe_clean (true) + pl_ai_nil_cf (nil) = 3!
	//   (fr_probe_dirty is CFClean=false, us_unprobed_ai is CFClean=false, hk_ai_blocked is HK disallowed, dead_de is dead)
	udpCnt, cfCnt, aiCleanCnt := mgr.CapabilitySummary()
	if udpCnt != 2 || cfCnt != 3 || aiCleanCnt != 3 {
		t.Fatalf("CapabilitySummary() = (udp=%d, cf=%d, aiClean=%d), want (2, 3, 3)", udpCnt, cfCnt, aiCleanCnt)
	}

	// Verify ranking: SelectBestNode & ListCandidateNodesDiverse & AI ranking.
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "AUTO"
	})
	defer func() {
		_ = config.Update(func(c *config.AppConfig) {
			c.SelectedCountry = origSel
		})
	}()

	// Add a faster DE node that is CF-dirty; SelectBestNode must prefer CF-clean de_preclean.
	mgr.SetNodes([]harvester.ProxyNode{
		{ID: "de_dirty_fast", Protocol: "vless", Host: "198.51.100.10", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &falseFlag, PingMs: 5},
		{ID: "de_preclean", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, UDPSupported: &trueFlag, PingMs: 30},
		{ID: "nl_udp", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, UDPSupported: &trueFlag, PingMs: 40},
		{ID: "de_no_udp_fast", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 3},
	})
	if best := mgr.SelectBestNode("AUTO"); best == nil || best.ID != "de_preclean" {
		t.Fatalf("expected SelectBestNode to prefer AI+CF clean de_preclean over CF-dirty and unprobed, got %+v", best)
	}
	diverse := mgr.ListCandidateNodesDiverse(4, nil)
	if len(diverse) < 2 || diverse[0].UDPSupported == nil || !*diverse[0].UDPSupported || diverse[1].UDPSupported == nil || !*diverse[1].UDPSupported {
		t.Fatalf("expected ListCandidateNodesDiverse to rank UDPSupported=true nodes first, got %+v", diverse)
	}
}

func TestProbePoolSpeed_RankingAndSwitchPoolPreservation(t *testing.T) {
	trueFlag := true
	mgr := manager.NewManager(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("not needed")
	})

	pool := []harvester.ProxyNode{
		{ID: "de_slow", Protocol: "vless", Host: "198.51.100.11", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 40},
		{ID: "de_fast", Protocol: "vless", Host: "198.51.100.12", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 120},
		{ID: "de_medium", Protocol: "vless", Host: "198.51.100.13", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 30},
	}
	mgr.SetNodes(pool)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fastCnt := mgr.ProbePoolSpeedWithFn(ctx, pool, 3, 2, func(_ context.Context, n harvester.ProxyNode) float64 {
		switch n.ID {
		case "de_fast":
			return 18.5
		case "de_medium":
			return 8.0
		default:
			return 2.0
		}
	})
	if fastCnt != 1 {
		t.Fatalf("ProbePoolSpeedWithFn fast15Count = %d, want 1", fastCnt)
	}

	sumFast, sumMeasured := mgr.SpeedSummary()
	if sumFast != 1 || sumMeasured != 3 {
		t.Fatalf("SpeedSummary() = (fast=%d, measured=%d), want (1, 3)", sumFast, sumMeasured)
	}

	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

	best := mgr.SelectBestNode("AUTO")
	if best == nil || best.ID != "de_fast" {
		t.Fatalf("expected SelectBestNode to prefer >=15 Mbps de_fast, got %+v", best)
	}

	// SwitchPool with fresh unmeasured snapshot MUST preserve previously measured SpeedMbps.
	mgr.SwitchPool([]harvester.ProxyNode{
		{ID: "de_slow", Protocol: "vless", Host: "198.51.100.11", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 40},
		{ID: "de_fast", Protocol: "vless", Host: "198.51.100.12", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 120},
	})
	sumFast2, sumMeasured2 := mgr.SpeedSummary()
	if sumFast2 != 1 || sumMeasured2 != 2 {
		t.Fatalf("after SwitchPool SpeedSummary() = (%d, %d), want (1, 2)", sumFast2, sumMeasured2)
	}
}

func TestDuplicateEndpointCooldownSharingAndRecovery(t *testing.T) {
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	deadPort := getUnusedPort(t)
	dupHost, dupLivePort, closeDupLive := startLoopbackSOCKS5(t)
	defer closeDupLive()
	otherHost, otherLivePort, closeOtherLive := startLoopbackSOCKS5(t)
	defer closeOtherLive()

	// 1. Duplicate IDs pointing to the SAME dead proto:host:port share endpoint cooldown after failure,
	// while an unrelated listening port on 127.0.0.1 remains unaffected.
	dupDead1 := harvester.ProxyNode{ID: "dup_dead_1", Protocol: "vless", Host: "127.0.0.1", Port: deadPort, CountryCode: "GB", IsAlive: true, E2EVerified: true, PingMs: 10}
	dupDead2 := harvester.ProxyNode{ID: "dup_dead_2", Protocol: "vless", Host: "127.0.0.1", Port: deadPort, CountryCode: "GB", IsAlive: true, E2EVerified: true, PingMs: 12}
	aliveOther := harvester.ProxyNode{ID: "socks5_other_port", Protocol: "socks5", Host: otherHost, Port: otherLivePort, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 40}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{dupDead1, dupDead2, aliveOther})

	next := mgr.RotateNode("dup_dead_1")
	if next == nil || next.ID != aliveOther.ID {
		t.Fatalf("expected RotateNode(dup_dead_1) to skip duplicate endpoint dup_dead_2 and select %s, got %+v", aliveOther.ID, next)
	}
	if _, ok := mgr.GetNodeByKey("dup_dead_2"); ok {
		t.Fatal("expected GetNodeByKey(dup_dead_2) to return false while shared endpoint is in cooldown")
	}
	if _, ok := mgr.GetNodeByKey(aliveOther.ID); !ok {
		t.Fatal("expected GetNodeByKey on different 127.0.0.1 port to remain healthy")
	}
	diverse := mgr.ListCandidateNodesDiverse(10, nil)
	for _, cand := range diverse {
		if cand.ID == "dup_dead_1" || cand.ID == "dup_dead_2" {
			t.Fatalf("ListCandidateNodesDiverse leaked cooled-down duplicate endpoint %s", cand.ID)
		}
	}

	// Verify DialOverseas skips duplicate failing endpoint and connects via unrelated 127.0.0.1 port.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mgrFailover := manager.NewManager(nil)
	socksDup1 := harvester.ProxyNode{ID: "socks_dup_1", Protocol: "socks5", Host: "127.0.0.1", Port: deadPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 10}
	socksDup2 := harvester.ProxyNode{ID: "socks_dup_2", Protocol: "socks5", Host: "127.0.0.1", Port: deadPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 15}
	mgrFailover.SetNodes([]harvester.ProxyNode{socksDup1, socksDup2, aliveOther})
	// Force activeNode to socks_dup_2 while recording failure on socks_dup_1 -> DialOverseas must ignore stale activeNode on same endpoint.
	mgrFailover.SetActiveNode(&socksDup2)
	mgrFailover.RotateNode("socks_dup_1")
	conn, used, err := mgrFailover.DialOverseas(ctx, targetAddr)
	if err != nil {
		t.Fatalf("DialOverseas failed: %v", err)
	}
	_ = conn.Close()
	if used == nil || used.ID != aliveOther.ID {
		t.Fatalf("expected DialOverseas to skip cooled-down endpoint socks_dup_2 and dial %s, got %+v", aliveOther.ID, used)
	}

	// 2. DialOverseasForAntigravity must NOT re-dial duplicate host:port IDs in the same candidate list after failure.
	var dialAttempts atomic.Int32
	mgrAG := manager.NewManager(func(c context.Context, network, addr string) (net.Conn, error) {
		if addr == net.JoinHostPort("127.0.0.1", strconv.Itoa(deadPort)) {
			dialAttempts.Add(1)
			return nil, errors.New("refused")
		}
		return (&net.Dialer{}).DialContext(c, network, addr)
	})
	trueFlag := true
	agDup1 := harvester.ProxyNode{ID: "ag_dup_1", Protocol: "socks5", Host: "127.0.0.1", Port: deadPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 10}
	agDup2 := harvester.ProxyNode{ID: "ag_dup_2", Protocol: "socks5", Host: "127.0.0.1", Port: deadPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 12}
	agLive := harvester.ProxyNode{ID: "ag_live", Protocol: "socks5", Host: otherHost, Port: otherLivePort, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 50}
	mgrAG.SetNodes([]harvester.ProxyNode{agDup1, agDup2, agLive})

	agConn, agUsed, err := mgrAG.DialOverseasForAntigravity(ctx, targetAddr, "aicode.googleapis.com")
	if err != nil {
		t.Fatalf("DialOverseasForAntigravity failed: %v", err)
	}
	_ = agConn.Close()
	if agUsed == nil || agUsed.ID != agLive.ID {
		t.Fatalf("expected DialOverseasForAntigravity to fail over to %s, got %+v", agLive.ID, agUsed)
	}
	if dialAttempts.Load() != 1 {
		t.Fatalf("expected dead host:port to be attempted only once across duplicate IDs, got %d", dialAttempts.Load())
	}
	if _, ok := mgrAG.GetNodeByKey("ag_dup_2"); ok {
		t.Fatal("expected ag_dup_2 to be in endpoint cooldown after ag_dup_1 failed")
	}

	// 3. Successful DialNode on a cooled-down endpoint clears cooldown for both ID and shared endpoint.
	mgrRecover := manager.NewManager(nil)
	rec1 := harvester.ProxyNode{ID: "rec_1", Protocol: "socks5", Host: dupHost, Port: dupLivePort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 20}
	rec2 := harvester.ProxyNode{ID: "rec_2", Protocol: "socks5", Host: dupHost, Port: dupLivePort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 22}
	mgrRecover.SetNodes([]harvester.ProxyNode{rec1, rec2})
	mgrRecover.RotateNode("rec_1")
	if _, ok := mgrRecover.GetNodeByKey("rec_2"); ok {
		t.Fatal("expected rec_2 in cooldown after RotateNode(rec_1)")
	}
	recConn, err := mgrRecover.DialNode(ctx, rec1, targetAddr)
	if err != nil {
		t.Fatalf("DialNode(rec1) failed: %v", err)
	}
	_ = recConn.Close()
	if _, ok := mgrRecover.GetNodeByKey("rec_2"); !ok {
		t.Fatal("expected successful DialNode(rec1) to clear shared endpoint cooldown for rec_2")
	}
}

func TestFastLatencyCountAndLatencyTier300msPreference(t *testing.T) {
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

	var nilMgr *manager.ProtocolManager
	if nilMgr.FastLatencyCount(config.TargetMaxPingMs) != 0 {
		t.Fatal("expected nil ProtocolManager FastLatencyCount == 0")
	}

	mgr := manager.NewManager(nil)
	if mgr.FastLatencyCount(0) != 0 {
		t.Fatal("expected FastLatencyCount(0) == 0")
	}

	trueFlag := true
	mgr.SetNodes([]harvester.ProxyNode{
		{ID: "fast_120", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 120},
		{ID: "fast_300_edge", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 300},
		{ID: "slow_301", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 301},
		{ID: "unmeasured_0", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 0},
		{ID: "unverified_fast", Protocol: "vless", Host: "198.51.100.5", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: false, PingMs: 50},
		{ID: "dead_fast", Protocol: "vless", Host: "198.51.100.6", Port: 443, CountryCode: "DE", IsAlive: false, E2EVerified: true, PingMs: 30},
		{ID: "banned_ru", Protocol: "vless", Host: "198.51.100.7", Port: 443, CountryCode: "RU", IsAlive: true, E2EVerified: true, PingMs: 20},
		{ID: "plain_http", Protocol: "http", Host: "198.51.100.8", Port: 8080, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25},
	})
	if got := mgr.FastLatencyCount(config.TargetMaxPingMs); got != 2 {
		t.Fatalf("FastLatencyCount(300) = %d, want 2", got)
	}

	// SelectBestNode: <=300ms tier 0 (even lower-priority country FI) must beat 301-600ms tier 1 DE!
	mgr.SetNodes([]harvester.ProxyNode{
		{ID: "de_450", Protocol: "vless", Host: "198.51.100.11", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 450},
		{ID: "fi_250", Protocol: "vless", Host: "198.51.100.12", Port: 443, CountryCode: "FI", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 250},
	})
	best := mgr.SelectBestNode("AUTO")
	if best == nil || best.ID != "fi_250" {
		t.Fatalf("expected <=300ms fi_250 to outrank 450ms priority DE, got %+v", best)
	}

	// DialOverseasForAntigravity: <=300ms node strictly outranks 354-2048ms nodes within equal AI/CF capability tiers.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	slowHost1, slowPort1, closeSlow1 := startLoopbackSOCKS5(t)
	defer closeSlow1()
	slowHost2, slowPort2, closeSlow2 := startLoopbackSOCKS5(t)
	defer closeSlow2()
	fastHost, fastPort, closeFast := startLoopbackSOCKS5(t)
	defer closeFast()

	mgrAG := manager.NewManager(nil)
	mgrAG.SetNodes([]harvester.ProxyNode{
		{ID: "de_354", Protocol: "socks5", Host: slowHost1, Port: slowPort1, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 354},
		{ID: "nl_2048", Protocol: "socks5", Host: slowHost2, Port: slowPort2, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 2048},
		{ID: "fi_280", Protocol: "socks5", Host: fastHost, Port: fastPort, CountryCode: "FI", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 280},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, used, err := mgrAG.DialOverseasForAntigravity(ctx, echoLn.Addr().String(), "aicode.googleapis.com")
	if err != nil {
		t.Fatalf("DialOverseasForAntigravity failed: %v", err)
	}
	_ = conn.Close()
	if used == nil || used.ID != "fi_280" {
		t.Fatalf("expected DialOverseasForAntigravity to pick <=300ms fi_280 over 354ms/2048ms, got %+v", used)
	}
}

func TestToEndpointAmneziaWGAndDialValidation(t *testing.T) {
	mgr := manager.NewManager(nil)
	node := harvester.ProxyNode{
		ID:         "fi_awg_1",
		Protocol:   "awg",
		Host:       "198.51.100.77",
		Port:       51820,
		PrivateKey: "privKeyBase64==",
		PublicKey:  "peerPubKeyBase64==",
		Transport:  "udp",
		AWGJc:      4,
		AWGJmin:    40,
		AWGJmax:    70,
		AWGH1:      11,
		AWGH2:      22,
		AWGH3:      33,
		AWGH4:      44,
		IsAlive:    true,
	}

	ep := mgr.ToEndpoint(node)
	if ep.Protocol != "awg" || ep.PrivateKey != "privKeyBase64==" || ep.PublicKey != "peerPubKeyBase64==" ||
		ep.AWGJc != 4 || ep.AWGJmin != 40 || ep.AWGJmax != 70 ||
		ep.AWGH1 != 11 || ep.AWGH2 != 22 || ep.AWGH3 != 33 || ep.AWGH4 != 44 {
		t.Fatalf("ToEndpoint AWG field mismatch: %+v", ep)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := mgr.DialNode(ctx, node, "invalid-no-port"); err == nil || !strings.Contains(err.Error(), "invalid target address") {
		t.Fatalf("expected invalid target address error from AWG DialNode, got %v", err)
	}
	if _, err := mgr.DialNodePacket(ctx, node, "example.com:99999"); err == nil || !strings.Contains(err.Error(), "invalid target port") {
		t.Fatalf("expected invalid target port error from AWG DialNodePacket, got %v", err)
	}
}

func TestBrowserVerifiedFallbackVsAntigravityExclusion_SwitchPoolNonWipe_AndReadinessCounts(t *testing.T) {
	kbDir := t.TempDir()
	if err := kb.Init(kbDir + "/knowledge_base.json"); err != nil {
		t.Fatalf("kb.Init failed: %v", err)
	}

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	bwHost, bwPort, closeBW := startLoopbackSOCKS5(t)
	defer closeBW()
	udpHost, udpPort, closeUDPRelay := startLoopbackSOCKS5UDPRelay(t, func(_ string, payload []byte) []byte {
		return payload
	})
	defer closeUDPRelay()

	// 1. ProbeNodesE2ELayeredTracked puts GeoIP-502 working SOCKS5 into browserOnly.
	tls204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tls204.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tls204.Certificate())
	failGeo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer failGeo.Close()

	mgrProbe := manager.NewManager(nil)
	mgrProbe.SetE2EProbeTargets([]checker.E2EProbeTarget{{
		Addr:       tls204.Listener.Addr().String(),
		ServerName: "example.com",
		HostHeader: "example.com",
		Path:       "/generate_204",
		RootCAs:    pool,
	}})
	mgrProbe.SetEgressProbeURLs([]string{failGeo.URL})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e2eOut, bwOut, _ := mgrProbe.ProbeNodesE2ELayeredTracked(ctx, []harvester.ProxyNode{
		{ID: "de_bw_probe", Protocol: "socks5", Host: bwHost, Port: bwPort, CountryCode: "DE"},
	}, 2, 2*time.Second)
	if len(e2eOut) != 0 || len(bwOut) != 1 || !bwOut[0].BrowserVerified || bwOut[0].E2EVerified || !bwOut[0].IsAlive {
		t.Fatalf("expected de_bw_probe in browserOnly only, got e2e=%+v bw=%+v", e2eOut, bwOut)
	}

	// 2. BrowserVerified serves general DialOverseas/DialOverseasForHost and outranks TCP fallback,
	// while remaining strictly excluded from DialOverseasForAntigravity, AG UDP, and MaintainAntigravityPool.
	mgr := manager.NewManager(nil)
	tcpFallback := harvester.ProxyNode{ID: "de_tcp_fallback", Protocol: "socks5", Host: bwHost, Port: bwPort, CountryCode: "DE", IsAlive: true, PingMs: 5}
	browserOnlyDE := harvester.ProxyNode{ID: "de_browser_only", Protocol: "socks5", Host: bwHost, Port: bwPort, CountryCode: "DE", IsAlive: true, BrowserVerified: true, E2EVerified: false, PingMs: 45}
	browserOnlyUDP := harvester.ProxyNode{ID: "us_browser_udp", Protocol: "socks5", Host: udpHost, Port: udpPort, CountryCode: "US", IsAlive: true, BrowserVerified: true, E2EVerified: false, PingMs: 30}

	mgr.SetNodes([]harvester.ProxyNode{tcpFallback, browserOnlyDE, browserOnlyUDP})
	best := mgr.SelectBestNode("AUTO")
	if best == nil || (best.ID != "de_browser_only" && best.ID != "us_browser_udp") {
		t.Fatalf("expected BrowserVerified node to outrank unverified tcpFallback, got %+v", best)
	}

	// Replace with strictly BrowserVerified (!E2EVerified) nodes to verify general fallback vs Antigravity exclusion.
	mgr.SetNodes([]harvester.ProxyNode{browserOnlyDE, browserOnlyUDP})
	genConn, genNode, err := mgr.DialOverseasForHost(ctx, targetAddr, "example.com")
	if err != nil || genNode == nil || !genNode.BrowserVerified {
		t.Fatalf("expected DialOverseasForHost(example.com) to succeed via BrowserVerified node, got node=%+v err=%v", genNode, err)
	}
	_ = genConn.Close()

	// CRITICAL: Antigravity TCP, Antigravity UDP, and MaintainAntigravityPool MUST strictly reject BrowserVerified (!E2EVerified).
	if _, _, err := mgr.DialOverseasForAntigravity(ctx, targetAddr, "aicode.googleapis.com"); err == nil {
		t.Fatal("expected DialOverseasForAntigravity to reject BrowserVerified (!E2EVerified) nodes")
	}
	if _, _, err := mgr.DialOverseasUDPForTarget(ctx, "142.250.74.14:443", "aicode.googleapis.com", true); err == nil {
		t.Fatal("expected DialOverseasUDPForTarget(agOnly=true) to reject BrowserVerified (!E2EVerified) nodes")
	}
	mgr.MaintainAntigravityPool(ctx, []harvester.ProxyNode{browserOnlyDE, browserOnlyUDP}, nil)
	if agAct, agSpares, _ := mgr.GetAntigravityPoolSnapshot(); agAct != nil || len(agSpares) != 0 {
		t.Fatalf("expected MaintainAntigravityPool to exclude BrowserVerified (!E2EVerified) nodes, got active=%+v spares=%d", agAct, len(agSpares))
	}

	// Verify E2EVerified still outranks BrowserVerified when present.
	e2eNodeNL := harvester.ProxyNode{ID: "nl_e2e_ok", Protocol: "socks5", Host: bwHost, Port: bwPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, BrowserVerified: true, PingMs: 90}
	mgr.SafeMergePool([]harvester.ProxyNode{e2eNodeNL})
	if bestAfter := mgr.SelectBestNode("AUTO"); bestAfter == nil || bestAfter.ID != "nl_e2e_ok" {
		t.Fatalf("expected E2EVerified nl_e2e_ok to outrank BrowserVerified nodes, got %+v", bestAfter)
	}

	// 3. SwitchPool non-wipe protection: empty, dead, or unverified-only incoming snapshots MUST NOT wipe live E2E/Browser pool.
	mgr.SwitchPool(nil)
	if cnt := len(mgr.GetNodes()); cnt < 3 || mgr.GetActiveNode() == nil {
		t.Fatalf("expected SwitchPool(nil) not to wipe healthy pool, got len=%d active=%v", cnt, mgr.GetActiveNode())
	}
	mgr.SwitchPool([]harvester.ProxyNode{
		{ID: "dead_1", Protocol: "vless", Host: "198.51.100.55", Port: 443, CountryCode: "DE", IsAlive: false, E2EVerified: true},
		{ID: "tcp_only_2", Protocol: "vless", Host: "198.51.100.56", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: false, BrowserVerified: false},
	})
	if active := mgr.GetActiveNode(); active == nil || active.ID != "nl_e2e_ok" {
		t.Fatalf("expected SwitchPool with 0 usable verified/custom nodes to preserve nl_e2e_ok, got %+v", active)
	}

	// 4. ReadinessCounts() accurately counts dialable alive browser nodes and E2E + (CFClean||AIVerified) AI nodes.
	trueFlag := true
	falseFlag := false
	mgrReady := manager.NewManager(nil)
	mgrReady.SetNodes([]harvester.ProxyNode{
		{ID: "r_e2e_cf", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag},
		{ID: "r_e2e_ai", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &falseFlag},
		{ID: "r_e2e_plain", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true},
		{ID: "r_bw_cf", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "FR", IsAlive: true, BrowserVerified: true, E2EVerified: false, CFClean: &trueFlag},
		{ID: "r_plain_http", Protocol: "http", Host: "198.51.100.5", Port: 8080, CountryCode: "DE", IsAlive: true, BrowserVerified: true},
		{ID: "r_dead", Protocol: "vless", Host: "198.51.100.6", Port: 443, CountryCode: "DE", IsAlive: false, E2EVerified: true, AIVerified: true},
		{ID: "r_cooldown", Protocol: "vless", Host: "198.51.100.7", Port: 443, CountryCode: "SE", IsAlive: true, E2EVerified: true, AIVerified: true},
	})
	mgrReady.AddCustomNodes([]harvester.ProxyNode{
		{ID: "r_custom_http", Protocol: "http", Host: "198.51.100.8", Port: 8080, CountryCode: "FI", IsAlive: true, SourceURL: "custom"},
	})
	mgrReady.RotateNode("r_cooldown")
	browserCnt, aiCnt := mgrReady.ReadinessCounts()
	// Dialable alive: r_e2e_cf, r_e2e_ai, r_e2e_plain, r_bw_cf, r_custom_http = 5
	// AI neural nets (E2EVerified && (CFClean==true || AIVerified)): r_e2e_cf, r_e2e_ai = 2 (r_bw_cf excluded because !E2EVerified!)
	if browserCnt != 5 || aiCnt != 2 {
		t.Fatalf("ReadinessCounts() = (%d, %d), want (5, 2)", browserCnt, aiCnt)
	}
}

func TestV174ProtocolsToEndpointDispatchAndValidation(t *testing.T) {
	mgr := manager.NewManager(nil)

	// 1. ToEndpoint maps TUIC, AnyTLS, VLESS (xhttp/grpc/httpupgrade + mode/serviceName), and AWG 1.5/2.0 params.
	tuicNode := harvester.ProxyNode{
		Protocol:    "tuic",
		Host:        "198.51.100.41",
		Port:        443,
		UUID:        "11111111-1111-1111-1111-111111111111",
		Password:    "tuic-secret",
		Mode:        "native",
		Method:      "bbr",
		SNI:         "tuic.example.com",
		RawURL:      "tuic://11111111-1111-1111-1111-111111111111:tuic-secret@198.51.100.41:443?udp_relay_mode=native&alpn=h3,h2&allow_insecure=1",
	}
	tuicEp := mgr.ToEndpoint(tuicNode)
	if tuicEp.Protocol != "tuic" || tuicEp.Secret != tuicNode.UUID || tuicEp.Password != "tuic-secret" ||
		tuicEp.Mode != "native" || !tuicEp.Insecure || len(tuicEp.ALPN) != 2 {
		t.Fatalf("unexpected TUIC endpoint: %+v", tuicEp)
	}

	anytlsNode := harvester.ProxyNode{
		Protocol:    "anytls",
		Host:        "198.51.100.42",
		Port:        443,
		Password:    "anytls-pass",
		SNI:         "cdn.example.com",
		Fingerprint: "chrome",
	}
	anytlsEp := mgr.ToEndpoint(anytlsNode)
	if anytlsEp.Protocol != "anytls" || anytlsEp.Secret != "anytls-pass" || anytlsEp.SNI != "cdn.example.com" || anytlsEp.Fingerprint != "chrome" {
		t.Fatalf("unexpected AnyTLS endpoint: %+v", anytlsEp)
	}

	grpcNode := harvester.ProxyNode{
		Protocol:    "vless",
		Host:        "198.51.100.43",
		Port:        443,
		UUID:        "11111111-1111-1111-1111-111111111111",
		Transport:   "xhttp",
		Mode:        "packet-up",
		ServiceName: "mySvc",
	}
	grpcEp := mgr.ToEndpoint(grpcNode)
	if grpcEp.Transport != "xhttp" || grpcEp.Mode != "packet-up" || grpcEp.ServiceName != "mySvc" {
		t.Fatalf("unexpected VLESS xhttp endpoint: %+v", grpcEp)
	}

	awg15Node := harvester.ProxyNode{
		Protocol:   "amneziawg",
		Host:       "198.51.100.44",
		Port:       51820,
		PrivateKey: "cHJpdmF0ZQ==",
		PublicKey:  "cHVibGlj",
		AWGJc:      3,
		AWGJmin:    40,
		AWGJmax:    80,
		AWGS1:      15,
		AWGS2:      25,
		AWGI1:      "<b 0xf6ab>",
	}
	awgEp := mgr.ToEndpoint(awg15Node)
	if awgEp.AWGS1 != 15 || awgEp.AWGS2 != 25 || awgEp.AWGI1 != "<b 0xf6ab>" {
		t.Fatalf("unexpected AWG 1.5 endpoint: %+v", awgEp)
	}

	// 2. DialNode and DialNodePacket recognize "tuic" and "anytls" (validation errors come from tuic/anytls, never "unsupported protocol").
	badTuic := harvester.ProxyNode{Protocol: "tuic", Host: "198.51.100.45", Port: 443, UUID: "bad-uuid", CountryCode: "DE"}
	if _, err := mgr.DialNode(context.Background(), badTuic, "1.1.1.1:443"); err == nil || !strings.Contains(err.Error(), "tuic:") {
		t.Fatalf("expected tuic DialNode error, got %v", err)
	}
	if _, err := mgr.DialNodePacket(context.Background(), badTuic, "1.1.1.1:53"); err == nil || !strings.Contains(err.Error(), "tuic:") {
		t.Fatalf("expected tuic DialNodePacket error, got %v", err)
	}
	badAnyTLS := harvester.ProxyNode{Protocol: "anytls", Host: "198.51.100.46", Port: 443, CountryCode: "DE"}
	if _, err := mgr.DialNode(context.Background(), badAnyTLS, "bad-target"); err == nil || !strings.Contains(err.Error(), "anytls:") {
		t.Fatalf("expected anytls DialNode validation error, got %v", err)
	}
	if _, err := mgr.DialNodePacket(context.Background(), badAnyTLS, "bad-target"); err == nil || !strings.Contains(err.Error(), "anytls:") {
		t.Fatalf("expected anytls DialNodePacket validation error, got %v", err)
	}
	// Also verify DialNodePacket fast-fails closed/unreachable endpoints via AnyTLS under bounded ctx (no 21s+ hang).
	closedLn, lnErr := net.Listen("tcp", "127.0.0.1:0")
	if lnErr != nil {
		t.Fatalf("listen: %v", lnErr)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()
	dialCtx, dialCancel := context.WithTimeout(context.Background(), time.Second)
	defer dialCancel()
	badClosedAnyTLS := harvester.ProxyNode{Protocol: "anytls", Host: "127.0.0.1", Port: closedPort, CountryCode: "DE"}
	if _, err := mgr.DialNodePacket(dialCtx, badClosedAnyTLS, "1.1.1.1:53"); err == nil || !strings.Contains(err.Error(), "anytls:") {
		t.Fatalf("expected anytls DialNodePacket dial error on closed port, got %v", err)
	}
}

func TestDialOverseasForHost_PrefersHighSpeedForGoogleVideo(t *testing.T) {
	_, slowPort, closeSlow := startLoopbackSOCKS5(t)
	defer closeSlow()
	_, fastPort, closeFast := startLoopbackSOCKS5(t)
	defer closeFast()

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, aErr := targetLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var dialedSlow, dialedFast atomic.Int32
	pm := manager.NewManager(func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch addr {
		case fmt.Sprintf("127.0.0.1:%d", slowPort):
			dialedSlow.Add(1)
		case fmt.Sprintf("127.0.0.1:%d", fastPort):
			dialedFast.Add(1)
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, addr)
	})
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "slow_low_ping", Protocol: "socks5", Host: "127.0.0.1", Port: slowPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25, SpeedMbps: 1.5},
		{ID: "fast_4k_node", Protocol: "socks5", Host: "127.0.0.1", Port: fastPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 90, SpeedMbps: 38.0},
	})
	pm.SelectBestNode("AUTO")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, used, err := pm.DialOverseasForHost(ctx, targetLn.Addr().String(), "rr2---sn-test.googlevideo.com")
	if err != nil {
		t.Fatalf("DialOverseasForHost: %v", err)
	}
	defer conn.Close()

	if used == nil || used.ID != "fast_4k_node" {
		t.Fatalf("expected streaming host to select fast_4k_node (38 Mbps), got %+v", used)
	}
	if dialedFast.Load() != 1 || dialedSlow.Load() != 0 {
		t.Fatalf("unexpected dial counts fast=%d slow=%d", dialedFast.Load(), dialedSlow.Load())
	}
}

func TestMeasuredSpeedOutranksZeroMbpsTier0WhilePreservingZeroMbpsLatencyTier(t *testing.T) {
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

	trueFlag := true
	mgr := manager.NewManager(nil)

	// 1. Measured SpeedMbps > 0 within <=1200ms outranks 0.00 Mbps Tier-0 nodes in SelectBestNode.
	zeroDE := harvester.ProxyNode{ID: "de_238_zero", Protocol: "shadowsocks", Host: "18.170.224.59", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 238, SpeedMbps: 0}
	workingNL := harvester.ProxyNode{ID: "nl_450_fast", Protocol: "vless", Host: "198.51.100.51", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 450, SpeedMbps: 11.2}
	tooSlowDE := harvester.ProxyNode{ID: "de_1500_slow", Protocol: "vless", Host: "198.51.100.52", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 1500, SpeedMbps: 20.0}

	mgr.SetNodes([]harvester.ProxyNode{zeroDE, tooSlowDE, workingNL})
	if best := mgr.SelectBestNode("AUTO"); best == nil || best.ID != "nl_450_fast" {
		t.Fatalf("expected measured nl_450_fast (450ms, 11.2 Mbps) to beat 238ms 0 Mbps and 1500ms 20 Mbps, got %+v", best)
	}

	// 2. When all nodes have SpeedMbps == 0, <=300ms fi_250 still beats 301-600ms de_450.
	fi250 := harvester.ProxyNode{ID: "fi_250_zero", Protocol: "vless", Host: "198.51.100.53", Port: 443, CountryCode: "FI", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 250, SpeedMbps: 0}
	de450 := harvester.ProxyNode{ID: "de_450_zero", Protocol: "vless", Host: "198.51.100.54", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 450, SpeedMbps: 0}
	mgr.SetNodes([]harvester.ProxyNode{de450, fi250})
	if best := mgr.SelectBestNode("AUTO"); best == nil || best.ID != "fi_250_zero" {
		t.Fatalf("expected 0 Mbps fi_250_zero to outrank 0 Mbps de_450_zero, got %+v", best)
	}

	// 3. listAICandidates (via DialOverseasForHost on claude.ai) also picks measured working node over 0 Mbps Tier-0.
	kbDir := t.TempDir()
	if err := kb.Init(kbDir + "/knowledge_base.json"); err != nil {
		t.Fatalf("kb.Init failed: %v", err)
	}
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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	h1, p1, close1 := startLoopbackSOCKS5(t)
	defer close1()
	h2, p2, close2 := startLoopbackSOCKS5(t)
	defer close2()

	mgrAI := manager.NewManager(nil)
	mgrAI.SetNodes([]harvester.ProxyNode{
		{ID: "ai_de_238_zero", Protocol: "socks5", Host: h1, Port: p1, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 238, SpeedMbps: 0},
		{ID: "ai_nl_450_ok", Protocol: "socks5", Host: h2, Port: p2, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 450, SpeedMbps: 9.4},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, used, err := mgrAI.DialOverseasForHost(ctx, echoLn.Addr().String(), "claude.ai")
	if err != nil {
		t.Fatalf("DialOverseasForHost(claude.ai) failed: %v", err)
	}
	_ = conn.Close()
	if used == nil || used.ID != "ai_nl_450_ok" {
		t.Fatalf("expected claude.ai to pick measured ai_nl_450_ok over 0 Mbps ai_de_238_zero, got %+v", used)
	}
}

func TestShadowsocksDialNodeDoesNotClearCooldownUntilUpstreamSuccess(t *testing.T) {
	// Real loopback TCP server simulating a deferred-connect Shadowsocks endpoint that
	// accepts TCP + client AEAD header without verifying upstream reachability.
	ssLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ss: %v", err)
	}
	defer ssLn.Close()
	acceptedCh := make(chan int, 2)
	go func() {
		for {
			c, aErr := ssLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var buf [256]byte
				n, _ := conn.Read(buf[:])
				acceptedCh <- n
			}(c)
		}
	}()

	ssPort := ssLn.Addr().(*net.TCPAddr).Port
	ssNode := harvester.ProxyNode{
		ID:          "ss_deferred_de",
		Protocol:    "shadowsocks",
		Host:        "127.0.0.1",
		Port:        ssPort,
		Method:      "aes-256-gcm",
		Password:    "test-ss-password",
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      40,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{ssNode})
	mgr.SetActiveNode(&ssNode)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Mark speed-failed via ProbePoolSpeedWithFn returning 0, then record dial failure.
	pool := []harvester.ProxyNode{ssNode}
	_ = mgr.ProbePoolSpeedWithFn(ctx, pool, 1, 1, func(context.Context, harvester.ProxyNode) float64 {
		return 0
	})
	if !mgr.IsNodeSpeedFailed(ssNode.ID) {
		t.Fatal("expected ss_deferred_de to be marked speed-failed after 0 Mbps benchmark")
	}

	mgr.RecordDialFailure(&ssNode)
	if mgr.GetActiveNode() != nil {
		t.Fatalf("expected RecordDialFailure to clear activeNode, got %+v", mgr.GetActiveNode())
	}
	if _, ok := mgr.GetNodeByKey(ssNode.ID); ok {
		t.Fatal("expected ss_deferred_de to be in cooldown after RecordDialFailure")
	}

	// 2. DialNode on deferred-connect shadowsocks MUST NOT clear dial or speed-fail cooldown!
	conn, err := mgr.DialNode(ctx, ssNode, "93.184.216.34:443")
	if err != nil {
		t.Fatalf("DialNode(shadowsocks) failed: %v", err)
	}
	_ = conn.Close()
	select {
	case n := <-acceptedCh:
		if n <= 0 {
			t.Fatalf("expected shadowsocks AEAD header bytes on loopback listener, got %d", n)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for shadowsocks TCP accept and AEAD header read")
	}
	if _, ok := mgr.GetNodeByKey(ssNode.ID); ok {
		t.Fatal("expected DialNode(shadowsocks) NOT to wipe cooldown before real upstream bytes arrive")
	}
	if !mgr.IsNodeSpeedFailed(ssNode.ID) {
		t.Fatal("expected DialNode(shadowsocks) NOT to clear speedFailCooldown before real upstream bytes arrive")
	}

	// 3. RecordNodeUpstreamSuccess wipes both dial cooldown AND speedFailCooldown.
	mgr.RecordNodeUpstreamSuccess(&ssNode)
	if _, ok := mgr.GetNodeByKey(ssNode.ID); !ok {
		t.Fatal("expected RecordNodeUpstreamSuccess to clear shadowsocks failure cooldown")
	}
	if mgr.IsNodeSpeedFailed(ssNode.ID) {
		t.Fatal("expected RecordNodeUpstreamSuccess to clear speedFailCooldown")
	}
}

func TestProbePoolSpeedCooldownSkipsBrokenNodesNextWaveAndReadinessCounts(t *testing.T) {
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

	trueFlag := true
	mgr := manager.NewManager(nil)
	candidates := []harvester.ProxyNode{
		{ID: "de_broken_238", Protocol: "shadowsocks", Host: "18.170.224.59", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 238},
		{ID: "de_broken_240", Protocol: "shadowsocks", Host: "18.171.166.6", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 240},
		{ID: "nl_healthy_420", Protocol: "vless", Host: "198.51.100.61", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 420},
		{ID: "fr_healthy_460", Protocol: "vless", Host: "198.51.100.62", Port: 443, CountryCode: "FR", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 460},
	}
	mgr.SetNodes(candidates)

	var probeMu sync.Mutex
	probeCounts := make(map[string]int)
	benchFn := func(_ context.Context, n harvester.ProxyNode) float64 {
		probeMu.Lock()
		probeCounts[n.ID]++
		probeMu.Unlock()
		if strings.HasPrefix(n.ID, "de_broken_") {
			return 0
		}
		if n.ID == "nl_healthy_420" {
			return 16.4
		}
		return 12.1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Wave 1 (maxNodes=2): probes the two fastest-ping broken DE nodes, both return 0 -> speedFailCooldown recorded.
	fast1 := mgr.ProbePoolSpeedWithFn(ctx, candidates, 2, 2, benchFn)
	if fast1 != 0 {
		t.Fatalf("expected 0 fast nodes after wave 1, got %d", fast1)
	}
	if !mgr.IsNodeSpeedFailed("de_broken_238") || !mgr.IsNodeSpeedFailed("de_broken_240") {
		t.Fatalf("expected both broken DE nodes to be marked speed-failed")
	}
	if mgr.IsNodeSpeedFailed("nl_healthy_420") {
		t.Fatalf("expected unprobed nl_healthy_420 not to be speed-failed")
	}

	// ReadinessCounts MUST exclude nodes currently in speedFailCooldown!
	browserCnt, aiCnt := mgr.ReadinessCounts()
	if browserCnt != 2 || aiCnt != 2 {
		t.Fatalf("expected ReadinessCounts() = (2, 2) excluding 2 speed-failed nodes, got (%d, %d)", browserCnt, aiCnt)
	}

	// Wave 2 (maxNodes=2): MUST skip speed-failed broken DE nodes and measure the remaining healthy NL/FR nodes!
	fast2 := mgr.ProbePoolSpeedWithFn(ctx, candidates, 2, 2, benchFn)
	if fast2 != 1 {
		t.Fatalf("expected 1 >=15 Mbps node after wave 2, got %d", fast2)
	}
	if probeCounts["de_broken_238"] != 1 || probeCounts["de_broken_240"] != 1 ||
		probeCounts["nl_healthy_420"] != 1 || probeCounts["fr_healthy_460"] != 1 {
		t.Fatalf("expected each node probed exactly once across 2 waves, got %+v", probeCounts)
	}

	if best := mgr.SelectBestNode("AUTO"); best == nil || best.ID != "nl_healthy_420" {
		t.Fatalf("expected SelectBestNode to elect nl_healthy_420 over speed-failed DE nodes, got %+v", best)
	}
}

func TestProbePoolGoogleCleanAndSharedActiveExitForGoogleAndAIHosts(t *testing.T) {
	kbDir := t.TempDir()
	if err := kb.Init(kbDir + "/knowledge_base.json"); err != nil {
		t.Fatalf("kb.Init failed: %v", err)
	}
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

	trueFlag := true
	mgr := manager.NewManager(nil)
	candidates := []harvester.ProxyNode{
		{ID: "de_g_dirty", Protocol: "vless", Host: "198.51.100.71", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 20, SpeedMbps: 18},
		{ID: "nl_g_clean", Protocol: "vless", Host: "198.51.100.72", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 35, SpeedMbps: 16},
	}
	mgr.SetNodes(candidates)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	gCleanCnt := mgr.ProbePoolGoogleCleanWithFn(ctx, candidates, 2, 10, func(_ context.Context, n harvester.ProxyNode, _ checker.E2EDialFunc, _ time.Duration) error {
		if n.ID == "de_g_dirty" {
			return checker.ErrGoogleSearchBlocked
		}
		return nil
	})
	if gCleanCnt != 1 {
		t.Fatalf("ProbePoolGoogleCleanWithFn = %d, want 1", gCleanCnt)
	}
	if candidates[0].GoogleClean == nil || *candidates[0].GoogleClean {
		t.Fatalf("expected de_g_dirty GoogleClean=false, got %v", candidates[0].GoogleClean)
	}
	if candidates[1].GoogleClean == nil || !*candidates[1].GoogleClean {
		t.Fatalf("expected nl_g_clean GoogleClean=true, got %v", candidates[1].GoogleClean)
	}

	// SwitchPool must preserve GoogleClean flags and SelectBestNode must prefer nl_g_clean over de_g_dirty.
	mgr.SwitchPool([]harvester.ProxyNode{
		{ID: "de_g_dirty", Protocol: "vless", Host: "198.51.100.71", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 20, SpeedMbps: 18},
		{ID: "nl_g_clean", Protocol: "vless", Host: "198.51.100.72", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 35, SpeedMbps: 16},
	})
	if best := mgr.SelectBestNode("AUTO"); best == nil || best.ID != "nl_g_clean" {
		t.Fatalf("expected SelectBestNode to rank GoogleClean=true nl_g_clean above GoogleClean=false de_g_dirty, got %+v", best)
	}

	// Shared exit IP across www.google.com, gemini.google.com, claude.ai, assets.claude.ai when m.activeNode is eligible.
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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	hActive, pActive, closeActive := startLoopbackSOCKS5(t)
	defer closeActive()
	hOther, pOther, closeOther := startLoopbackSOCKS5(t)
	defer closeOther()

	activeShared := harvester.ProxyNode{
		ID:          "de_shared_active",
		Protocol:    "socks5",
		Host:        hActive,
		Port:        pActive,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      80,
		SpeedMbps:   18.0,
	}
	otherAI := harvester.ProxyNode{
		ID:          "us_other_ai",
		Protocol:    "socks5",
		Host:        hOther,
		Port:        pOther,
		CountryCode: "US",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      30,
		SpeedMbps:   25.0,
	}

	mgrShared := manager.NewManager(nil)
	mgrShared.SetNodes([]harvester.ProxyNode{activeShared, otherAI})
	mgrShared.SetActiveNode(&activeShared)

	for _, host := range []string{"www.google.com", "gemini.google.com", "claude.ai", "assets.claude.ai"} {
		c, used, dErr := mgrShared.DialOverseasForHost(ctx, echoLn.Addr().String(), host)
		if dErr != nil {
			t.Fatalf("DialOverseasForHost(%s) failed: %v", host, dErr)
		}
		_ = c.Close()
		if used == nil || used.ID != activeShared.ID {
			t.Fatalf("expected %s to share stable activeNode %s, got %+v", host, activeShared.ID, used)
		}
	}

	// Explicit KB stickyID must still take precedence over activeNode.
	kb.SetDomainDecision("claude.ai", "overseas", "Overseas-Auto", "US", "sticky_test", map[string]string{
		"sticky_node_id": otherAI.ID,
	})
	cSticky, usedSticky, err := mgrShared.DialOverseasForHost(ctx, echoLn.Addr().String(), "claude.ai")
	if err != nil {
		t.Fatalf("DialOverseasForHost(claude.ai sticky) failed: %v", err)
	}
	_ = cSticky.Close()
	if usedSticky == nil || usedSticky.ID != otherAI.ID {
		t.Fatalf("expected explicit KB sticky %s to override activeNode, got %+v", otherAI.ID, usedSticky)
	}
}

func TestDialOverseasForHost_QUICCapTimeoutAndSkipToTCP(t *testing.T) {
	kbDir := t.TempDir()
	kb.Init(kbDir)
	t.Cleanup(func() { kb.Init("") })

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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	hSocks, pSocks, stopSocks := startLoopbackSOCKS5(t)
	defer stopSocks()

	// Bind 3 loopback UDP sockets that silently drop all packets (simulating blackholed QUIC).
	var hyPorts [3]int
	for i := range hyPorts {
		pc, lErr := net.ListenPacket("udp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("listen udp %d: %v", i, lErr)
		}
		defer pc.Close()
		hyPorts[i] = pc.LocalAddr().(*net.UDPAddr).Port
	}

	trueFlag := true
	candidates := []harvester.ProxyNode{
		{ID: "hy2_1", Protocol: "hysteria2", Host: "127.0.0.1", Port: hyPorts[0], CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 20},
		{ID: "hy2_2", Protocol: "hysteria2", Host: "127.0.0.1", Port: hyPorts[1], CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 21},
		{ID: "hy2_3", Protocol: "hysteria2", Host: "127.0.0.1", Port: hyPorts[2], CountryCode: "FR", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 22},
		{ID: "tcp_ok", Protocol: "socks5", Host: hSocks, Port: pSocks, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 450},
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes(candidates)

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	conn, used, dErr := mgr.DialOverseasForHost(ctx, echoLn.Addr().String(), "claude.ai")
	elapsed := time.Since(start)
	if dErr != nil {
		t.Fatalf("expected fallback to TCP socks5 node after 2 QUIC timeouts, got err=%v in %v", dErr, elapsed)
	}
	_ = conn.Close()
	if used == nil || used.ID != "tcp_ok" {
		t.Fatalf("expected DialOverseasForHost to land on tcp_ok, got %+v", used)
	}
	// 2 QUIC nodes * 2.2s = ~4.4s; previously 3 * 5s = 15s (or 4 * 5s = 20s).
	if elapsed >= 7*time.Second {
		t.Fatalf("expected QUIC timeout cap + 2-fail skip to finish under 7s, took %v", elapsed)
	}
}

func TestHasFastMediaNodes_FilteringAndSpeedThresholds(t *testing.T) {
	var nilMgr *manager.ProtocolManager
	if nilMgr.HasFastMediaNodes(15.0) {
		t.Fatal("expected nil ProtocolManager.HasFastMediaNodes == false")
	}

	mgr := manager.NewManager(nil)
	// Below threshold, dead, banned RU -> false
	mgr.SetNodes([]harvester.ProxyNode{
		{ID: "slow_14", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, PingMs: 30, SpeedMbps: 14.9},
		{ID: "dead_50", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "DE", IsAlive: false, PingMs: 30, SpeedMbps: 50.0},
		{ID: "ru_50", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "RU", IsAlive: true, PingMs: 30, SpeedMbps: 50.0},
	})
	if mgr.HasFastMediaNodes(15.0) {
		t.Fatal("expected HasFastMediaNodes(15.0) == false when no alive non-banned node >= 15 Mbps")
	}

	// Tombstoned fast node -> false
	tombHost := "198.51.100.4"
	tombNode := harvester.ProxyNode{ID: "tomb_40", Protocol: "vless", Host: tombHost, Port: 443, CountryCode: "NL", IsAlive: true, PingMs: 40, SpeedMbps: 40.0}
	checker.Tombstones.Add(tombHost, "test tombstone", time.Minute)
	t.Cleanup(func() { checker.Tombstones = checker.NewTombstoneManager() })
	mgr.SetNodes([]harvester.ProxyNode{tombNode})
	if mgr.HasFastMediaNodes(15.0) {
		t.Fatal("expected tombstoned fast node not to satisfy HasFastMediaNodes")
	}

	// Alive healthy 25 Mbps node -> true, until put into dial cooldown -> false
	fastNode := harvester.ProxyNode{ID: "nl_fast_25", Protocol: "vless", Host: "198.51.100.5", Port: 443, CountryCode: "NL", IsAlive: true, PingMs: 40, SpeedMbps: 25.0}
	mgr.SetNodes([]harvester.ProxyNode{fastNode})
	if !mgr.HasFastMediaNodes(15.0) {
		t.Fatal("expected HasFastMediaNodes(15.0) == true for healthy 25 Mbps node")
	}
	if mgr.HasFastMediaNodes(30.0) {
		t.Fatal("expected HasFastMediaNodes(30.0) == false when max speed is 25 Mbps")
	}

	mgr.RecordDialFailure(&fastNode)
	if mgr.HasFastMediaNodes(15.0) {
		t.Fatal("expected node in failure cooldown not to satisfy HasFastMediaNodes")
	}
}

func TestDialOverseasForHost_YouTubePrefersMeasuredFastTCPNodeOverZeroMbpsE2E(t *testing.T) {
	kbDir := t.TempDir()
	_ = kb.Init(kbDir)
	t.Cleanup(func() { kb.Init("") })

	_, zeroPort, closeZero := startLoopbackSOCKS5(t)
	defer closeZero()
	_, fastPort, closeFast := startLoopbackSOCKS5(t)
	defer closeFast()

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, aErr := targetLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	pm := manager.NewManager(nil)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "e2e_zero_mbps", Protocol: "socks5", Host: "127.0.0.1", Port: zeroPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 20, SpeedMbps: 0},
		{ID: "bw_40_mbps", Protocol: "socks5", Host: "127.0.0.1", Port: fastPort, CountryCode: "NL", IsAlive: true, BrowserVerified: true, E2EVerified: false, PingMs: 120, SpeedMbps: 40.0},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, used, err := pm.DialOverseasForHost(ctx, targetLn.Addr().String(), "www.youtube.com")
	if err != nil {
		t.Fatalf("DialOverseasForHost(www.youtube.com): %v", err)
	}
	_ = conn.Close()
	if used == nil || used.ID != "bw_40_mbps" {
		t.Fatalf("expected YouTube dial to select measured 40 Mbps TCP node over 0 Mbps E2E node, got %+v", used)
	}
}

func TestGoogleAndAICandidates_RejectFlaggedActiveAndPreferGoogleCFCleanFast15(t *testing.T) {
	kbDir := t.TempDir()
	_ = kb.Init(kbDir)
	t.Cleanup(func() { kb.Init("") })

	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	h1, p1, stop1 := startLoopbackSOCKS5(t)
	defer stop1()
	h2, p2, stop2 := startLoopbackSOCKS5(t)
	defer stop2()
	h3, p3, stop3 := startLoopbackSOCKS5(t)
	defer stop3()

	trueFlag := true
	falseFlag := false

	dirtyActive := harvester.ProxyNode{
		ID:          "de_dirty_active",
		Protocol:    "socks5",
		Host:        h1,
		Port:        p1,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		PingMs:      20,
		SpeedMbps:   40.0,
	}
	unprobedFast := harvester.ProxyNode{
		ID:          "nl_unprobed",
		Protocol:    "socks5",
		Host:        h2,
		Port:        p2,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		PingMs:      30,
		SpeedMbps:   30.0,
	}
	goldenNode := harvester.ProxyNode{
		ID:          "us_golden_15",
		Protocol:    "socks5",
		Host:        h3,
		Port:        p3,
		CountryCode: "US",
		IsAlive:     true,
		E2EVerified: true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      110,
		SpeedMbps:   22.0,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{dirtyActive, unprobedFast, goldenNode})
	mgr.SetActiveNode(&dirtyActive)
	// Flag activeNode via SetNodeGoogleClean(id, false) so eligibleActiveForSharedAI MUST reject it.
	mgr.SetNodeGoogleClean(dirtyActive.ID, false)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// Gemini and Claude MUST reject flagged dirtyActive and prefer goldenNode (GoogleClean=true && CFClean=true && >=15 Mbps).
	for _, host := range []string{"gemini.google.com", "claude.ai"} {
		c, used, dErr := mgr.DialOverseasForHost(ctx, echoLn.Addr().String(), host)
		if dErr != nil {
			t.Fatalf("DialOverseasForHost(%s) failed: %v", host, dErr)
		}
		_ = c.Close()
		if used == nil || used.ID != goldenNode.ID {
			t.Fatalf("expected %s to reject dirtyActive and pick %s, got %+v", host, goldenNode.ID, used)
		}
	}

	// Verify CFClean=false node is also deprioritized below clean nodes.
	goldenNode.CFClean = &falseFlag
	mgr.SetNodes([]harvester.ProxyNode{goldenNode, unprobedFast})
	c2, used2, err2 := mgr.DialOverseasForAntigravity(ctx, echoLn.Addr().String(), "gemini.google.com")
	if err2 != nil {
		t.Fatalf("DialOverseasForAntigravity failed: %v", err2)
	}
	_ = c2.Close()
	if used2 == nil || used2.ID != unprobedFast.ID {
		t.Fatalf("expected CFClean=false node deprioritized behind %s, got %+v", unprobedFast.ID, used2)
	}
}

func TestProbePoolSpeedWithFn_PrioritizesTCPAndAWGOverUnmeasuredQUIC(t *testing.T) {
	trueFlag := true
	mgr := manager.NewManager(nil)
	candidates := []harvester.ProxyNode{
		{ID: "hy2_unclean_20", Protocol: "hysteria2", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 20},
		{ID: "tuic_slowping_450", Protocol: "tuic", Host: "198.51.100.2", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 450},
		{ID: "vless_150", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 150},
		{ID: "awg_180", Protocol: "amneziawg", Host: "198.51.100.4", Port: 51820, CountryCode: "FI", IsAlive: true, E2EVerified: true, PingMs: 180},
	}
	mgr.SetNodes(candidates)

	var probed []string
	var mu sync.Mutex
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	fastCnt := mgr.ProbePoolSpeedWithFn(ctx, candidates, 2, 1, func(_ context.Context, n harvester.ProxyNode) float64 {
		mu.Lock()
		probed = append(probed, n.ID)
		mu.Unlock()
		return 20.0
	})
	if fastCnt != 2 {
		t.Fatalf("expected 2 fast nodes from budget=2, got %d", fastCnt)
	}
	probedSet := map[string]bool{}
	for _, id := range probed {
		probedSet[id] = true
	}
	if len(probed) != 2 || !probedSet["vless_150"] || !probedSet["awg_180"] {
		t.Fatalf("expected non-QUIC vless_150 & awg_180 benchmarked ahead of unmeasured/slow-ping QUIC, got %v", probed)
	}

	// Clean low-ping (CFClean && PingMs <= 300) QUIC node IS eligible alongside non-QUIC nodes.
	candidates2 := []harvester.ProxyNode{
		{ID: "hy2_clean_80", Protocol: "hysteria2", Host: "198.51.100.10", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 80},
		{ID: "vless_unprobed_200", Protocol: "vless", Host: "198.51.100.11", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 200},
	}
	mgr2 := manager.NewManager(nil)
	mgr2.SetNodes(candidates2)
	var probed2 []string
	_ = mgr2.ProbePoolSpeedWithFn(ctx, candidates2, 1, 1, func(_ context.Context, n harvester.ProxyNode) float64 {
		probed2 = append(probed2, n.ID)
		return 18.0
	})
	if len(probed2) != 1 || probed2[0] != "hy2_clean_80" {
		t.Fatalf("expected CFClean && <=300ms hy2_clean_80 not to be deprioritized, got %v", probed2)
	}
}

func TestRotateNode_DeduplicatesConcurrentStaleRotationStorm(t *testing.T) {
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

	nlHost, nlPort, closeNL := startLoopbackSOCKS5(t)
	defer closeNL()
	frHost, frPort, closeFR := startLoopbackSOCKS5(t)
	defer closeFR()

	var egressHits atomic.Int32
	egressSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		egressHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ip":"45.12.34.99","country":"NL"}`)
	}))
	defer egressSrv.Close()

	deadDE := harvester.ProxyNode{
		ID:          "storm_dead_de",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        getUnusedPort(t),
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      5,
	}
	defer checker.Tombstones.Remove(deadDE.ID)

	aliveNL := harvester.ProxyNode{
		ID:          "storm_alive_nl",
		Protocol:    "socks5",
		Host:        nlHost,
		Port:        nlPort,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      30,
	}
	aliveFR := harvester.ProxyNode{
		ID:          "storm_alive_fr",
		Protocol:    "socks5",
		Host:        frHost,
		Port:        frPort,
		CountryCode: "FR",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      90,
	}
	browserOnlyFakeNL := harvester.ProxyNode{
		ID:              "storm_bw_fake_us",
		Protocol:        "socks5",
		Host:            frHost,
		Port:            frPort,
		CountryCode:     "US",
		IsAlive:         true,
		BrowserVerified: true,
		E2EVerified:     false,
		PingMs:          2,
	}
	bannedRemarkRU := harvester.ProxyNode{
		ID:          "storm_banned_ru_remark",
		Protocol:    "socks5",
		Host:        "198.51.100.77",
		Port:        9150,
		CountryCode: "NL",
		Remark:      "Fake NL [RU] Saratov",
		IsAlive:     true,
		E2EVerified: false,
		PingMs:      1,
	}
	bannedRU := harvester.ProxyNode{
		ID:          "storm_banned_ru",
		Protocol:    "socks5",
		Host:        "198.51.100.78",
		Port:        9150,
		CountryCode: "RU",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      1,
	}
	zeroWhitelistBR := harvester.ProxyNode{
		ID:          "storm_br_ok",
		Protocol:    "socks5",
		Host:        "198.51.100.79",
		Port:        443,
		CountryCode: "BR",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      150,
	}

	mgr := manager.NewManager(nil)
	mgr.SetEgressProbeURLs([]string{egressSrv.URL})
	mgr.SetNodes([]harvester.ProxyNode{
		deadDE,
		aliveNL,
		aliveFR,
		browserOnlyFakeNL,
		bannedRemarkRU,
		bannedRU,
		zeroWhitelistBR,
	})

	// SetNodes must strictly reject banned RU and remark-disguised RU while keeping Global Zero Whitelist BR.
	var hasBR bool
	for _, n := range mgr.GetNodes() {
		if n.ID == bannedRU.ID || n.ID == bannedRemarkRU.ID {
			t.Fatalf("banned node leaked past SetNodes: %+v", n)
		}
		if n.ID == zeroWhitelistBR.ID {
			hasBR = true
		}
	}
	if !hasBR {
		t.Fatal("expected non-banned BR node to remain in pool (Zero Whitelist intact)")
	}

	// SelectBestNode with SelectedCountry="US" (which only has browserOnlyFakeNL) must still choose E2EVerified over !E2EVerified.
	if bestUS := mgr.SelectBestNode("US"); bestUS == nil || !bestUS.E2EVerified {
		t.Fatalf("expected SelectBestNode(US) to reject !E2EVerified browserOnlyFakeNL when E2EVerified exists, got %+v", bestUS)
	}

	// Set initial active node to deadDE and launch 48 concurrent RotateNode(deadDE.ID) calls.
	mgr.SetActiveNode(&deadDE)

	const callers = 48
	startCh := make(chan struct{})
	results := make([]*harvester.ProxyNode, callers)
	var wg sync.WaitGroup
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func(idx int) {
			defer wg.Done()
			<-startCh
			results[idx] = mgr.RotateNode(deadDE.ID)
		}(i)
	}
	close(startCh)
	wg.Wait()

	for i, res := range results {
		if res == nil || res.ID != aliveNL.ID {
			t.Fatalf("caller %d got unexpected node %+v, want %s", i, res, aliveNL.ID)
		}
	}

	active := mgr.GetActiveNode()
	if active == nil || active.ID != aliveNL.ID {
		t.Fatalf("expected activeNode to stabilize on %s without churning, got %+v", aliveNL.ID, active)
	}
	if _, ok := mgr.GetNodeByKey(aliveNL.ID); !ok {
		t.Fatalf("expected rotated active node %s to remain completely healthy and not cooled down", aliveNL.ID)
	}

	// Warm egress cache on aliveNL, then fire repeated stale RotateNode(deadDE.ID) calls.
	// Deduplicated rotations must NOT reset aliveNL's egress cache or trigger extra HTTP probes.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ip, cc, _, err := mgr.ProbeEgressIP(ctx)
	if err != nil || ip != "45.12.34.99" || cc != "NL" {
		t.Fatalf("ProbeEgressIP on %s failed: ip=%q cc=%q err=%v", aliveNL.ID, ip, cc, err)
	}
	if hits := egressHits.Load(); hits != 1 {
		t.Fatalf("expected 1 egress HTTP hit before stale rotations, got %d", hits)
	}

	for i := 0; i < 10; i++ {
		if res := mgr.RotateNode(deadDE.ID); res == nil || res.ID != aliveNL.ID {
			t.Fatalf("stale RotateNode(%s) #%d returned %+v, want %s", deadDE.ID, i, res, aliveNL.ID)
		}
	}

	ip2, cc2, _, err2 := mgr.ProbeEgressIP(ctx)
	if err2 != nil || ip2 != ip || cc2 != cc {
		t.Fatalf("cached ProbeEgressIP failed after deduplicated stale rotations: %v", err2)
	}
	if hits := egressHits.Load(); hits != 1 {
		t.Fatalf("expected stale RotateNode(%s) calls NOT to reset egress cache (hits=%d, want 1)", deadDE.ID, hits)
	}
}

func startLoopbackShadowsocks(t *testing.T, method, password string) (host string, port int, hits *atomic.Int32, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen shadowsocks: %v", err)
	}
	hitCnt := &atomic.Int32{}

	readSSAddr := func(r io.Reader) (string, error) {
		var atyp [1]byte
		if _, err := io.ReadFull(r, atyp[:]); err != nil {
			return "", err
		}
		var h string
		switch atyp[0] {
		case 0x01:
			var ip [4]byte
			if _, err := io.ReadFull(r, ip[:]); err != nil {
				return "", err
			}
			h = net.IP(ip[:]).String()
		case 0x03:
			var l [1]byte
			if _, err := io.ReadFull(r, l[:]); err != nil {
				return "", err
			}
			buf := make([]byte, l[0])
			if _, err := io.ReadFull(r, buf); err != nil {
				return "", err
			}
			h = string(buf)
		case 0x04:
			var ip [16]byte
			if _, err := io.ReadFull(r, ip[:]); err != nil {
				return "", err
			}
			h = net.IP(ip[:]).String()
		default:
			return "", io.ErrUnexpectedEOF
		}
		var pb [2]byte
		if _, err := io.ReadFull(r, pb[:]); err != nil {
			return "", err
		}
		return net.JoinHostPort(h, strconv.Itoa(int(binary.BigEndian.Uint16(pb[:])))), nil
	}

	go func() {
		for {
			raw, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				srvConn, err := shadowsocks.NewAEADConn(c, method, password)
				if err != nil {
					return
				}
				target, err := readSSAddr(srvConn)
				if err != nil {
					return
				}
				hitCnt.Add(1)
				up, err := net.DialTimeout("tcp", target, 2*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				errCh := make(chan error, 2)
				go func() {
					_, e := io.Copy(up, srvConn)
					errCh <- e
				}()
				go func() {
					_, e := io.Copy(srvConn, up)
					errCh <- e
				}()
				<-errCh
			}(raw)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, hitCnt, func() { _ = ln.Close() }
}

func TestDialOverseasForAntigravity_ExcludesPlaintextSocks5WhenEncryptedExists(t *testing.T) {
	kbDir := t.TempDir()
	if err := kb.Init(kbDir + "/knowledge_base.json"); err != nil {
		t.Fatalf("kb.Init failed: %v", err)
	}
	t.Cleanup(func() { kb.Init("") })

	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "DE" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	// Real loopback SOCKS5 listener that MUST NEVER be dialed when encrypted nodes exist.
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	defer socksLn.Close()
	var socksHits atomic.Int32
	go func() {
		for {
			c, aErr := socksLn.Accept()
			if aErr != nil {
				return
			}
			socksHits.Add(1)
			go handleSOCKS5Conn(c)
		}
	}()
	socksPort := socksLn.Addr().(*net.TCPAddr).Port

	const ssMethod = "aes-128-gcm"
	const ssPassword = "ag-encrypted-test-pw"
	ssHost, ssPort, ssHits, stopSS := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopSS()

	trueFlag := true
	socksDE := harvester.ProxyNode{
		ID:          "socks5_de_fast",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        socksPort,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      5,
		SpeedMbps:   80.0,
	}
	ssCZ := harvester.ProxyNode{
		ID:          "ss_cz_enc",
		Protocol:    "shadowsocks",
		Method:      ssMethod,
		Password:    ssPassword,
		Host:        ssHost,
		Port:        ssPort,
		CountryCode: "CZ",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		PingMs:      90,
		SpeedMbps:   20.0,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{socksDE, ssCZ})
	// Force both activeNode AND KB sticky node to point to plaintext socks5_de_fast, with SelectedCountry=DE.
	mgr.SetActiveNode(&socksDE)
	kb.SetDomainDecision("gemini.google.com", "overseas_tunnel", "Overseas-Tunnel", "DE", "test", map[string]string{
		"sticky_node_id": socksDE.ID,
	})
	kb.SetDomainDecision("daily-cloudcode-pa.googleapis.com", "overseas_tunnel", "Overseas-Tunnel", "DE", "test", map[string]string{
		"sticky_node_id": socksDE.ID,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, host := range []string{"gemini.google.com", "daily-cloudcode-pa.googleapis.com"} {
		conn, used, dErr := mgr.DialOverseasForAntigravity(ctx, targetAddr, host)
		if dErr != nil {
			t.Fatalf("DialOverseasForAntigravity(%s) failed: %v", host, dErr)
		}
		payload := []byte("encrypted-tunnel-echo-" + host)
		if _, wErr := conn.Write(payload); wErr != nil {
			_ = conn.Close()
			t.Fatalf("write(%s): %v", host, wErr)
		}
		got := make([]byte, len(payload))
		if _, rErr := io.ReadFull(conn, got); rErr != nil {
			_ = conn.Close()
			t.Fatalf("read(%s): %v", host, rErr)
		}
		_ = conn.Close()
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch for %s: got %q, want %q", host, got, payload)
		}
		if used == nil || used.ID != ssCZ.ID {
			t.Fatalf("expected %s to use encrypted %s (excluding socks5_de_fast), got %+v", host, ssCZ.ID, used)
		}
	}

	if socksHits.Load() != 0 {
		t.Fatalf("expected 0 dials to plaintext socks5 when encrypted nodes exist, got %d", socksHits.Load())
	}
	if ssHits.Load() != 2 {
		t.Fatalf("expected 2 real encrypted Shadowsocks relay hits, got %d", ssHits.Load())
	}

	// Synthetic compatibility: if pool contains ONLY socks5 nodes, DialOverseasForAntigravity still works.
	mgrSocksOnly := manager.NewManager(nil)
	mgrSocksOnly.SetNodes([]harvester.ProxyNode{socksDE})
	cSocks, uSocks, sErr := mgrSocksOnly.DialOverseasForAntigravity(ctx, targetAddr, "gemini.google.com")
	if sErr != nil || cSocks == nil || uSocks == nil || uSocks.ID != socksDE.ID {
		t.Fatalf("expected synthetic socks5-only pool compatibility, got node=%+v err=%v", uSocks, sErr)
	}
	_ = cSocks.Close()
}

func TestEntryCountryRU_AndAIGeoBlockedMetadataPreservation(t *testing.T) {
	mgr := manager.NewManager(nil)

	trueFlag := true
	czFakeRU := harvester.ProxyNode{
		ID:           "cz-fake",
		Protocol:     "vless",
		Host:         "cz-fake.example.com",
		Port:         443,
		CountryCode:  "CZ",
		EntryCountry: "RU",
		IsAlive:      true,
		E2EVerified:  true,
		PingMs:       10,
		SpeedMbps:    40.0,
	}
	deClean := harvester.ProxyNode{
		ID:           "de_clean_meta",
		Protocol:     "vless",
		Host:         "198.51.100.11",
		Port:         443,
		CountryCode:  "DE",
		EntryCountry: "DE",
		EgressASN:    "AS24940 Hetzner Online GmbH",
		IsAlive:      true,
		E2EVerified:  true,
		PingMs:       45,
		SpeedMbps:    25.0,
	}
	usAlibaba := harvester.ProxyNode{
		ID:           "us_alibaba_meta",
		Protocol:     "vless",
		Host:         "47.90.206.169",
		Port:         443,
		CountryCode:  "US",
		EntryCountry: "US",
		EgressASN:    "AS45102 Alibaba (US) Technology Co., Ltd.",
		AIGeoBlocked: &trueFlag,
		IsAlive:      true,
		E2EVerified:  true,
		PingMs:       20,
		SpeedMbps:    35.0,
	}

	// SetNodes, SafeMergePool, SwitchPool, and DialNode must strictly reject EntryCountry=RU.
	mgr.SetNodes([]harvester.ProxyNode{czFakeRU, deClean, usAlibaba})
	if _, ok := mgr.GetNodeByKey("cz-fake"); ok {
		t.Fatal("expected SetNodes to reject EntryCountry=RU node cz-fake")
	}
	if _, err := mgr.DialNode(context.Background(), czFakeRU, "example.com:443"); err == nil {
		t.Fatal("expected DialNode to reject EntryCountry=RU node cz-fake")
	}

	mgr.SafeMergePool([]harvester.ProxyNode{czFakeRU})
	if _, ok := mgr.GetNodeByKey("cz-fake"); ok {
		t.Fatal("expected SafeMergePool to reject EntryCountry=RU node cz-fake")
	}

	// SafeMergePool & SwitchPool MUST preserve EntryCountry, EgressASN, and AIGeoBlocked when incoming snapshots omit them.
	dePartial := harvester.ProxyNode{
		ID:          "de_clean_meta",
		Protocol:    "vless",
		Host:        "198.51.100.11",
		Port:        443,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      42,
	}
	usPartial := harvester.ProxyNode{
		ID:          "us_alibaba_meta",
		Protocol:    "vless",
		Host:        "47.90.206.169",
		Port:        443,
		CountryCode: "US",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      19,
	}
	mgr.SafeMergePool([]harvester.ProxyNode{dePartial, usPartial})

	gotDE, ok := mgr.GetNodeByKey("de_clean_meta")
	if !ok || gotDE.EntryCountry != "DE" || gotDE.EgressASN != "AS24940 Hetzner Online GmbH" {
		t.Fatalf("expected SafeMergePool to preserve EntryCountry & EgressASN on de_clean_meta, got ok=%v node=%+v", ok, gotDE)
	}
	gotUS, ok := mgr.GetNodeByKey("us_alibaba_meta")
	if !ok || gotUS.EntryCountry != "US" || gotUS.EgressASN != "AS45102 Alibaba (US) Technology Co., Ltd." || gotUS.AIGeoBlocked == nil || !*gotUS.AIGeoBlocked {
		t.Fatalf("expected SafeMergePool to preserve EntryCountry, EgressASN & AIGeoBlocked on us_alibaba_meta, got ok=%v node=%+v", ok, gotUS)
	}

	// SwitchPool also preserves metadata when incoming snapshot omits those fields.
	mgr.SwitchPool([]harvester.ProxyNode{dePartial, usPartial})
	gotUS2, ok2 := mgr.GetNodeByKey("us_alibaba_meta")
	if !ok2 || gotUS2.EgressASN == "" || gotUS2.AIGeoBlocked == nil || !*gotUS2.AIGeoBlocked {
		t.Fatalf("expected SwitchPool to preserve EgressASN & AIGeoBlocked, got ok=%v node=%+v", ok2, gotUS2)
	}
}

func TestAlibabaHTTPS_AndAIGeoBlocked_ExclusionFromAIAndDemotionInSelectBestAndRotate(t *testing.T) {
	kbDir := t.TempDir()
	if err := kb.Init(kbDir + "/knowledge_base.json"); err != nil {
		t.Fatalf("kb.Init failed: %v", err)
	}
	t.Cleanup(func() { kb.Init("") })

	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	const ssMethod = "aes-128-gcm"
	const ssPassword = "ag-clean-de-password"
	deHost, dePort, deHits, stopDE := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopDE()

	trueFlag := true
	httpsAlibaba := harvester.ProxyNode{
		ID:           "https_47.90.206.169_7615_9f4974a1",
		Protocol:     "https",
		Host:         "127.0.0.1",
		Port:         getUnusedPort(t),
		CountryCode:  "US",
		EgressASN:    "AS45102 Alibaba (US) Technology Co., Ltd.",
		AIGeoBlocked: &trueFlag,
		IsAlive:      true,
		E2EVerified:  true,
		AIVerified:   true,
		CFClean:      &trueFlag,
		GoogleClean:  &trueFlag,
		PingMs:       5,
		SpeedMbps:    80.0,
	}
	vlessAlibaba := harvester.ProxyNode{
		ID:          "vless_as45102_us",
		Protocol:    "vless",
		Host:        "127.0.0.1",
		Port:        getUnusedPort(t),
		CountryCode: "US",
		EgressASN:   "AS45102 Alibaba (US) Technology Co., Ltd.",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      8,
		SpeedMbps:   70.0,
	}
	ssCleanBR := harvester.ProxyNode{
		ID:          "ss_clean_br",
		Protocol:    "shadowsocks",
		Method:      ssMethod,
		Password:    ssPassword,
		Host:        deHost,
		Port:        dePort,
		CountryCode: "BR",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      190,
		SpeedMbps:   11.0,
	}

	// 1. Even when the only clean encrypted node is non-priority BR (190ms), SelectBestNode (AUTO & US)
	// and RotateNode MUST NEVER pick https_47.90.206.169 or AS45102 Alibaba!
	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{httpsAlibaba, vlessAlibaba, ssCleanBR})

	if best := mgr.SelectBestNode("AUTO"); best == nil || best.ID != ssCleanBR.ID {
		t.Fatalf("expected SelectBestNode(AUTO) to pick clean encrypted %s over Alibaba HTTPS/AS45102, got %+v", ssCleanBR.ID, best)
	}
	if bestUS := mgr.SelectBestNode("US"); bestUS == nil || bestUS.ID != ssCleanBR.ID {
		t.Fatalf("expected SelectBestNode(US) NOT to pick Alibaba HTTPS/AS45102 when clean encrypted exists, got %+v", bestUS)
	}

	// If httpsAlibaba was previously active, RotateNode must switch onto ssCleanBR.
	mgr.SetActiveNode(&httpsAlibaba)
	if rotated := mgr.RotateNode("some_failed_id"); rotated == nil || rotated.ID != ssCleanBR.ID {
		t.Fatalf("expected RotateNode never to stay on httpsAlibaba, want %s, got %+v", ssCleanBR.ID, rotated)
	}

	// Zero-Whitelist check: when ZERO encrypted non-blocked nodes exist, general SelectBestNode can still use vlessAlibaba.
	mgrZeroWL := manager.NewManager(nil)
	mgrZeroWL.SetNodes([]harvester.ProxyNode{vlessAlibaba})
	if fb := mgrZeroWL.SelectBestNode("AUTO"); fb == nil || fb.ID != vlessAlibaba.ID {
		t.Fatalf("expected Zero-Whitelist general fallback when zero clean encrypted nodes exist, got %+v", fb)
	}
	// Yet DialOverseasForAntigravity MUST still reject AS45102 Alibaba!
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if _, _, agErr := mgrZeroWL.DialOverseasForAntigravity(ctx, targetAddr, "gemini.google.com"); agErr == nil {
		t.Fatal("expected DialOverseasForAntigravity to strictly reject AS45102 Alibaba node")
	}

	// 2. DialOverseasForAntigravity & DialOverseasForHost reject httpsAlibaba & vlessAlibaba (even as sticky/active)
	// and dial clean encrypted Tier-0 DE over marginal TH.
	thHost, thPort, thHits, stopTH := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopTH()

	thMarginal := harvester.ProxyNode{
		ID:          "th-xi",
		Protocol:    "shadowsocks",
		Method:      ssMethod,
		Password:    ssPassword,
		Host:        thHost,
		Port:        thPort,
		CountryCode: "TH",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      15,
		SpeedMbps:   50.0,
	}
	deTier0 := harvester.ProxyNode{
		ID:          "ss_de_tier0",
		Protocol:    "shadowsocks",
		Method:      ssMethod,
		Password:    ssPassword,
		Host:        deHost,
		Port:        dePort,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		PingMs:      140,
		SpeedMbps:   10.0,
	}

	mgrAI := manager.NewManager(nil)
	mgrAI.SetNodes([]harvester.ProxyNode{httpsAlibaba, vlessAlibaba, thMarginal, deTier0})
	// Force thMarginal as activeNode (simulating hasFastClean trap) and httpsAlibaba as KB sticky.
	mgrAI.SetActiveNode(&thMarginal)
	kb.SetDomainDecision("gemini.google.com", "overseas_tunnel", "Overseas-Tunnel", "US", "test", map[string]string{
		"sticky_node_id": httpsAlibaba.ID,
	})
	kb.SetDomainDecision("daily-cloudcode-pa.googleapis.com", "overseas_tunnel", "Overseas-Tunnel", "US", "test", map[string]string{
		"sticky_node_id": vlessAlibaba.ID,
	})

	for _, host := range []string{"gemini.google.com", "daily-cloudcode-pa.googleapis.com"} {
		conn, used, dErr := mgrAI.DialOverseasForAntigravity(ctx, targetAddr, host)
		if dErr != nil {
			t.Fatalf("DialOverseasForAntigravity(%s) failed: %v", host, dErr)
		}
		payload := []byte("ag-tier0-echo-" + host)
		if _, wErr := conn.Write(payload); wErr != nil {
			_ = conn.Close()
			t.Fatalf("write(%s): %v", host, wErr)
		}
		got := make([]byte, len(payload))
		if _, rErr := io.ReadFull(conn, got); rErr != nil {
			_ = conn.Close()
			t.Fatalf("read(%s): %v", host, rErr)
		}
		_ = conn.Close()
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch for %s: got %q, want %q", host, got, payload)
		}
		if used == nil || used.ID != deTier0.ID {
			t.Fatalf("expected %s to pick Tier-0 clean encrypted %s over Alibaba/TH, got %+v", host, deTier0.ID, used)
		}
	}
	if thHits.Load() != 0 {
		t.Fatalf("expected 0 dials to marginal TH when Tier-0 DE exists, got %d", thHits.Load())
	}
	if deHits.Load() != 2 {
		t.Fatalf("expected 2 real Shadowsocks dials to Tier-0 DE, got %d", deHits.Load())
	}
}

func TestRecordDialFailure_ReelectsActiveNodeDemotesStaleSpeedAndBackfillsNilActive(t *testing.T) {
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

	kbDir := t.TempDir()
	_ = kb.Init(kbDir + "/knowledge_base.json")
	t.Cleanup(func() { _ = kb.Init("") })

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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	deadPort := getUnusedPort(t)
	deHost, dePort, closeDE := startLoopbackSOCKS5(t)
	defer closeDE()
	nlHost, nlPort, closeNL := startLoopbackSOCKS5(t)
	defer closeNL()

	// 1. Failing active node with high stale SpeedMbps=22.03 must immediately trigger re-election
	//    to healthy backup (never leaving GetActiveNode()==nil!) AND mark speedFailCooldown.
	brokenActive := harvester.ProxyNode{
		ID:          "broken_fast_de",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        deadPort,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      20,
		SpeedMbps:   22.03,
	}
	healthyBackup := harvester.ProxyNode{
		ID:          "healthy_nl",
		Protocol:    "socks5",
		Host:        nlHost,
		Port:        nlPort,
		CountryCode: "NL",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      80,
		SpeedMbps:   8.5,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{brokenActive, healthyBackup})
	mgr.SetActiveNode(&brokenActive)

	mgr.RecordDialFailure(&brokenActive)
	act := mgr.GetActiveNode()
	if act == nil || act.ID != healthyBackup.ID {
		t.Fatalf("expected RecordDialFailure to immediately re-elect %s (no nil blackout), got %+v", healthyBackup.ID, act)
	}
	if !mgr.IsNodeSpeedFailed(brokenActive.ID) {
		t.Fatalf("expected RecordDialFailure to mark stale-speed node %s in speedFailCooldown", brokenActive.ID)
	}

	// Even after dial cooldown is cleared via SetNodes or recovery wait, speedFailCooldown must keep brokenActive demoted behind healthyBackup.
	mgr.SetNodes([]harvester.ProxyNode{brokenActive, healthyBackup})
	if best := mgr.SelectBestNode("AUTO"); best == nil || best.ID != healthyBackup.ID {
		t.Fatalf("expected speedFailCooldown to keep %s demoted behind %s, got %+v", brokenActive.ID, healthyBackup.ID, best)
	}

	// 2. DialOverseasForHost: when activeNode is nil and host-affinity candidate succeeds, activeNode is backfilled.
	mgrBackfill := manager.NewManager(nil)
	deNode := harvester.ProxyNode{
		ID:          "de_backfill",
		Protocol:    "socks5",
		Host:        deHost,
		Port:        dePort,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      30,
		SpeedMbps:   18.0,
	}
	mgrBackfill.SetNodes([]harvester.ProxyNode{deNode, healthyBackup})
	mgrBackfill.SetActiveNode(nil)
	if mgrBackfill.GetActiveNode() != nil {
		t.Fatal("precondition: expected activeNode nil")
	}

	kb.SetDomainDecision("backfill.example.com", "overseas", "Overseas-Auto", "DE", "test", map[string]string{
		"sticky_node_id": deNode.ID,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	c, used, err := mgrBackfill.DialOverseasForHost(ctx, targetAddr, "backfill.example.com")
	if err != nil || c == nil || used == nil || used.ID != deNode.ID {
		t.Fatalf("DialOverseasForHost backfill failed: node=%+v err=%v", used, err)
	}
	_ = c.Close()
	if act2 := mgrBackfill.GetActiveNode(); act2 == nil || act2.ID != deNode.ID {
		t.Fatalf("expected DialOverseasForHost to backfill activeNode=%s when nil, got %+v", deNode.ID, act2)
	}

	// 3. DialOverseasForAntigravity strictly demotes AZ/KZ/UZ below Tier-0 DE even if AZ has higher SpeedMbps & lower PingMs.
	rawAZHost, rawAZPort, stopAZ := startLoopbackSOCKS5(t)
	defer stopAZ()
	var azHits atomic.Int32
	azCountLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen az proxy counter: %v", err)
	}
	defer azCountLn.Close()
	go func() {
		for {
			c, aErr := azCountLn.Accept()
			if aErr != nil {
				return
			}
			azHits.Add(1)
			go func(src net.Conn) {
				defer src.Close()
				dst, dErr := net.Dial("tcp", net.JoinHostPort(rawAZHost, strconv.Itoa(rawAZPort)))
				if dErr != nil {
					return
				}
				defer dst.Close()
				go io.Copy(dst, src)
				_, _ = io.Copy(src, dst)
			}(c)
		}
	}()
	azHost := "127.0.0.1"
	azPort := azCountLn.Addr().(*net.TCPAddr).Port
	trueFlag := true
	azNode := harvester.ProxyNode{
		ID:          "az_fast_marginal",
		Protocol:    "socks5",
		Host:        azHost,
		Port:        azPort,
		CountryCode: "AZ",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		PingMs:      20,
		SpeedMbps:   40.0,
	}
	deSlowClean := harvester.ProxyNode{
		ID:          "de_slower_tier0",
		Protocol:    "socks5",
		Host:        deHost,
		Port:        dePort,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		AIVerified:  true,
		PingMs:      150,
		SpeedMbps:   12.0,
	}
	mgrAZ := manager.NewManager(nil)
	mgrAZ.SetNodes([]harvester.ProxyNode{azNode, deSlowClean})
	mgrAZ.SetActiveNode(&azNode)
	cAZ, usedAZ, err := mgrAZ.DialOverseasForAntigravity(ctx, targetAddr, "daily-cloudcode-pa.googleapis.com")
	if err != nil || cAZ == nil || usedAZ == nil || usedAZ.ID != deSlowClean.ID {
		t.Fatalf("expected DialOverseasForAntigravity to prefer Tier-0 DE over marginal AZ, got node=%+v err=%v", usedAZ, err)
	}
	_ = cAZ.Close()
	if azHits.Load() != 0 {
		t.Fatalf("expected 0 dials to marginal AZ when Tier-0 DE exists, got %d", azHits.Load())
	}
}

func TestDialOverseasForHostServiceAwareClaudeAndOpenAI(t *testing.T) {
	kbDir := t.TempDir()
	if err := kb.Init(kbDir + "/knowledge_base.json"); err != nil {
		t.Fatalf("kb.Init failed: %v", err)
	}
	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) {
		c.SelectedCountry = "AUTO"
	})
	defer func() {
		_ = config.Update(func(c *config.AppConfig) {
			c.SelectedCountry = origSel
		})
	}()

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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	hkHost, hkPort, closeHK := startLoopbackSOCKS5(t)
	defer closeHK()
	deHost, dePort, closeDE := startLoopbackSOCKS5(t)
	defer closeDE()
	nlHost, nlPort, closeNL := startLoopbackSOCKS5(t)
	defer closeNL()

	falseFlag := false
	trueFlag := true
	hkSlow := harvester.ProxyNode{
		ID: "hk_slow_active", Protocol: "socks5", Host: hkHost, Port: hkPort, CountryCode: "HK",
		IsAlive: true, E2EVerified: true, CFClean: &trueFlag, ClaudeClean: &falseFlag, OpenAIClean: &falseFlag, PingMs: 2045,
	}
	deClaude := harvester.ProxyNode{
		ID: "de_claude_ok", Protocol: "socks5", Host: deHost, Port: dePort, CountryCode: "DE",
		IsAlive: true, E2EVerified: true, CFClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &falseFlag, PingMs: 120,
	}
	nlOpenAI := harvester.ProxyNode{
		ID: "nl_openai_ok", Protocol: "socks5", Host: nlHost, Port: nlPort, CountryCode: "NL",
		IsAlive: true, E2EVerified: true, CFClean: &trueFlag, ClaudeClean: &falseFlag, OpenAIClean: &trueFlag, PingMs: 130,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{hkSlow, deClaude, nlOpenAI})
	mgr.SetActiveNode(&hkSlow)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Claude hosts must prefer de_claude_ok (ClaudeClean=true), skipping slow/Claude-blocked hkSlow.
	cClaude, nClaude, err := mgr.DialOverseasForHost(ctx, targetAddr, "claude.ai")
	if err != nil || nClaude == nil || nClaude.ID != deClaude.ID {
		t.Fatalf("expected de_claude_ok for claude.ai, got node=%+v err=%v", nClaude, err)
	}
	_ = cClaude.Close()

	// OpenAI hosts must prefer nl_openai_ok (OpenAIClean=true), skipping deClaude (OpenAIClean=false) & hkSlow.
	cOpenAI, nOpenAI, err := mgr.DialOverseasForHost(ctx, targetAddr, "api.openai.com")
	if err != nil || nOpenAI == nil || nOpenAI.ID != nlOpenAI.ID {
		t.Fatalf("expected nl_openai_ok for api.openai.com, got node=%+v err=%v", nOpenAI, err)
	}
	_ = cOpenAI.Close()

	// Verify ProbePoolClaudeCleanWithFn and ProbePoolOpenAICleanWithFn persist capability flags.
	unprobed := []harvester.ProxyNode{
		{ID: "fi_unprobed", Protocol: "socks5", Host: deHost, Port: dePort, CountryCode: "FI", IsAlive: true, E2EVerified: true, PingMs: 80},
	}
	mgr2 := manager.NewManager(nil)
	mgr2.SetNodes(unprobed)
	cCnt := mgr2.ProbePoolClaudeCleanWithFn(ctx, unprobed, 1, 1, func(_ context.Context, _ harvester.ProxyNode, _ checker.E2EDialFunc, _ time.Duration) error {
		return nil
	})
	oCnt := mgr2.ProbePoolOpenAICleanWithFn(ctx, unprobed, 1, 1, func(_ context.Context, _ harvester.ProxyNode, _ checker.E2EDialFunc, _ time.Duration) error {
		return errors.New("blocked")
	})
	if cCnt != 1 || oCnt != 0 {
		t.Fatalf("expected claudeClean=1 openaiClean=0, got claude=%d openai=%d", cCnt, oCnt)
	}
	stored, ok := mgr2.GetNodeByKey("fi_unprobed")
	if !ok || stored == nil || stored.ClaudeClean == nil || !*stored.ClaudeClean || stored.OpenAIClean == nil || *stored.OpenAIClean {
		t.Fatalf("expected persisted ClaudeClean=true & OpenAIClean=false on stored node, got %+v", stored)
	}
}

func TestGeminiClean_ChromeAIHostsAndProbePersistence(t *testing.T) {
	kbDir := t.TempDir()
	_ = kb.Init(kbDir)
	t.Cleanup(func() { kb.Init("") })

	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	hkHost, hkPort, closeHK := startLoopbackSOCKS5(t)
	defer closeHK()
	deHost, dePort, closeDE := startLoopbackSOCKS5(t)
	defer closeDE()
	nlHost, nlPort, closeNL := startLoopbackSOCKS5(t)
	defer closeNL()

	trueFlag := true
	falseFlag := false
	hkActive := harvester.ProxyNode{
		ID: "hk_chrome_ai_blocked", Protocol: "socks5", Host: hkHost, Port: hkPort, CountryCode: "HK",
		IsAlive: true, E2EVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, GeminiClean: &trueFlag, PingMs: 5, SpeedMbps: 40,
	}
	deGeminiDirty := harvester.ProxyNode{
		ID: "de_gemini_dirty", Protocol: "socks5", Host: deHost, Port: dePort, CountryCode: "DE",
		IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, GeminiClean: &falseFlag, PingMs: 12, SpeedMbps: 35,
	}
	nlGeminiClean := harvester.ProxyNode{
		ID: "nl_gemini_clean", Protocol: "socks5", Host: nlHost, Port: nlPort, CountryCode: "NL",
		IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag, GeminiClean: &trueFlag, PingMs: 80, SpeedMbps: 18,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{hkActive, deGeminiDirty, nlGeminiClean})
	mgr.SetActiveNode(&hkActive)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Chrome AI & Web Gemini hosts MUST reject HK and GeminiClean=false, picking nl_gemini_clean.
	chromeAndWebHosts := []string{
		"optimizationguide-pa.googleapis.com",
		"geller-pa.googleapis.com",
		"chromegemini-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"clientservices.googleapis.com",
		"gemini.google.com",
		"aistudio.google.com",
		"makersuite.google.com",
		"flow.google.com",
		"notebooklm.google.com",
	}
	for _, host := range chromeAndWebHosts {
		c, used, dErr := mgr.DialOverseasForHost(ctx, targetAddr, host)
		if dErr != nil {
			t.Fatalf("DialOverseasForHost(%s) failed: %v", host, dErr)
		}
		_ = c.Close()
		if used == nil || used.ID != nlGeminiClean.ID {
			t.Fatalf("expected %s to route via %s (skipping HK & GeminiClean=false), got %+v", host, nlGeminiClean.ID, used)
		}
	}

	// Verify ProbePoolGeminiCleanWithFn persists GeminiClean across SafeMergePool & SwitchPool.
	unprobed := []harvester.ProxyNode{
		{ID: "fi_gemini_probe", Protocol: "socks5", Host: nlHost, Port: nlPort, CountryCode: "FI", IsAlive: true, E2EVerified: true, PingMs: 60},
		{ID: "fr_gemini_fail", Protocol: "socks5", Host: deHost, Port: dePort, CountryCode: "FR", IsAlive: true, E2EVerified: true, PingMs: 70},
	}
	mgr2 := manager.NewManager(nil)
	mgr2.SetNodes(unprobed)
	cnt := mgr2.ProbePoolGeminiCleanWithFn(ctx, unprobed, 2, 2, func(_ context.Context, n harvester.ProxyNode, _ checker.E2EDialFunc, _ time.Duration) error {
		if n.ID == "fr_gemini_fail" {
			return checker.ErrGeminiGeoBlocked
		}
		return nil
	})
	if cnt != 1 {
		t.Fatalf("expected ProbePoolGeminiCleanWithFn clean count=1, got %d", cnt)
	}
	mgr2.SafeMergePool([]harvester.ProxyNode{
		{ID: "fi_gemini_probe", Protocol: "socks5", Host: nlHost, Port: nlPort, CountryCode: "FI", IsAlive: true, E2EVerified: true, PingMs: 60},
		{ID: "fr_gemini_fail", Protocol: "socks5", Host: deHost, Port: dePort, CountryCode: "FR", IsAlive: true, E2EVerified: true, PingMs: 70},
	})
	if got, ok := mgr2.GetNodeByKey("fi_gemini_probe"); !ok || got.GeminiClean == nil || !*got.GeminiClean {
		t.Fatalf("expected persisted GeminiClean=true on fi_gemini_probe, got ok=%v node=%+v", ok, got)
	}
	if got, ok := mgr2.GetNodeByKey("fr_gemini_fail"); !ok || got.GeminiClean == nil || *got.GeminiClean {
		t.Fatalf("expected persisted GeminiClean=false on fr_gemini_fail, got ok=%v node=%+v", ok, got)
	}
}

func TestDialOverseasForAntigravity_StrictAIVerifiedGateAndSyntheticCompat(t *testing.T) {
	kbDir := t.TempDir()
	_ = kb.Init(kbDir)
	t.Cleanup(func() { kb.Init("") })

	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	const ssMethod = "aes-128-gcm"
	const ssPassword = "strict-ai-gate-pw"
	deHost, dePort, deHits, stopDE := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopDE()
	nlHost, nlPort, nlHits, stopNL := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopNL()
	frHost, frPort, frHits, stopFR := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopFR()
	usHost, usPort, usHits, stopUS := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopUS()

	trueFlag := true
	deUnverified := harvester.ProxyNode{
		ID: "ss_de_unverified", Protocol: "shadowsocks", Method: ssMethod, Password: ssPassword,
		Host: deHost, Port: dePort, CountryCode: "DE",
		IsAlive: true, E2EVerified: true, AIVerified: false, CFClean: &trueFlag, PingMs: 5, SpeedMbps: 50,
	}
	nlStickyUnverified := harvester.ProxyNode{
		ID: "ss_nl_sticky_unverified", Protocol: "shadowsocks", Method: ssMethod, Password: ssPassword,
		Host: nlHost, Port: nlPort, CountryCode: "NL",
		IsAlive: true, E2EVerified: true, AIVerified: false, CFClean: &trueFlag, PingMs: 8, SpeedMbps: 45,
	}
	frActiveUnverified := harvester.ProxyNode{
		ID: "ss_fr_active_unverified", Protocol: "shadowsocks", Method: ssMethod, Password: ssPassword,
		Host: frHost, Port: frPort, CountryCode: "FR",
		IsAlive: true, E2EVerified: true, AIVerified: false, CFClean: &trueFlag, PingMs: 7, SpeedMbps: 48,
	}
	usAIVerified := harvester.ProxyNode{
		ID: "ss_us_ai_verified", Protocol: "shadowsocks", Method: ssMethod, Password: ssPassword,
		Host: usHost, Port: usPort, CountryCode: "US",
		IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, GeminiClean: &trueFlag, PingMs: 95, SpeedMbps: 18,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{deUnverified, nlStickyUnverified, frActiveUnverified, usAIVerified})
	mgr.SetActiveNode(&frActiveUnverified)
	if !mgr.HasReadyAntigravityNodes() {
		t.Fatal("expected HasReadyAntigravityNodes() == true when usAIVerified is present")
	}

	for _, host := range []string{"daily-cloudcode-pa.googleapis.com", "optimizationguide-pa.googleapis.com", "gemini.google.com"} {
		kb.SetDomainDecision(host, "overseas_tunnel", "Overseas-Tunnel", "NL", "test", map[string]string{
			"sticky_node_id": nlStickyUnverified.ID,
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, host := range []string{"daily-cloudcode-pa.googleapis.com", "optimizationguide-pa.googleapis.com", "gemini.google.com"} {
		c, used, dErr := mgr.DialOverseasForAntigravity(ctx, targetAddr, host)
		if dErr != nil {
			t.Fatalf("DialOverseasForAntigravity(%s) failed: %v", host, dErr)
		}
		payload := []byte("strict-ai-gate-echo-" + host)
		if _, wErr := c.Write(payload); wErr != nil {
			_ = c.Close()
			t.Fatalf("write(%s): %v", host, wErr)
		}
		got := make([]byte, len(payload))
		if _, rErr := io.ReadFull(c, got); rErr != nil {
			_ = c.Close()
			t.Fatalf("read(%s): %v", host, rErr)
		}
		_ = c.Close()
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch(%s): got %q, want %q", host, got, payload)
		}
		if used == nil || used.ID != usAIVerified.ID {
			t.Fatalf("expected %s to bypass unverified active/sticky/fast nodes and pick %s, got %+v", host, usAIVerified.ID, used)
		}
	}
	if deHits.Load() != 0 || nlHits.Load() != 0 || frHits.Load() != 0 || usHits.Load() != 3 {
		t.Fatalf("expected 0 unverified hits and 3 verified hits, got de=%d nl=%d fr=%d us=%d",
			deHits.Load(), nlHits.Load(), frHits.Load(), usHits.Load())
	}

	// SelectedCountry=DE: when DE has both unverified and verified nodes, strictly pick DE verified.
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "DE" })
	deAIVerified := harvester.ProxyNode{
		ID: "ss_de_ai_verified", Protocol: "shadowsocks", Method: ssMethod, Password: ssPassword,
		Host: nlHost, Port: nlPort, CountryCode: "DE",
		IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 85, SpeedMbps: 20,
	}
	mgr.SetNodes([]harvester.ProxyNode{deUnverified, deAIVerified, usAIVerified})
	cDE, uDE, errDE := mgr.DialOverseasForAntigravity(ctx, targetAddr, "daily-cloudcode-pa.googleapis.com")
	if errDE != nil || uDE == nil || uDE.ID != deAIVerified.ID {
		t.Fatalf("expected SelectedCountry=DE to pick %s over unverified DE, got %+v err=%v", deAIVerified.ID, uDE, errDE)
	}
	dePayload := []byte("de-verified-echo")
	if _, wErr := cDE.Write(dePayload); wErr != nil {
		_ = cDE.Close()
		t.Fatalf("write(DE): %v", wErr)
	}
	deGot := make([]byte, len(dePayload))
	if _, rErr := io.ReadFull(cDE, deGot); rErr != nil {
		_ = cDE.Close()
		t.Fatalf("read(DE): %v", rErr)
	}
	_ = cDE.Close()
	if !bytes.Equal(deGot, dePayload) {
		t.Fatalf("DE echo mismatch: got %q, want %q", deGot, dePayload)
	}
	if deHits.Load() != 0 || nlHits.Load() != 1 {
		t.Fatalf("expected 0 hits on unverified DE node and 1 hit on verified DE node, got de=%d nl=%d", deHits.Load(), nlHits.Load())
	}

	// Strict Antigravity fail-closed: when ALL nodes have AIVerified=false, HasReadyAntigravityNodes() == false
	// and DialOverseasForAntigravity on strict Antigravity hosts MUST fail closed rather than leaking.
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	mgrSynth := manager.NewManager(nil)
	mgrSynth.SetNodes([]harvester.ProxyNode{deUnverified})
	if mgrSynth.HasReadyAntigravityNodes() {
		t.Fatal("expected HasReadyAntigravityNodes() == false when all nodes have AIVerified=false")
	}
	if cSynth, uSynth, errSynth := mgrSynth.DialOverseasForAntigravity(ctx, targetAddr, "daily-cloudcode-pa.googleapis.com"); errSynth == nil {
		_ = cSynth.Close()
		t.Fatalf("expected strict fail-closed error when AIVerified=0, got node=%+v", uSynth)
	}
}

func TestSelectBestNode_Rejects100KbpsAnd2200msGarbageOverFastNodes(t *testing.T) {
	trueFlag := true
	mgr := manager.NewManager(nil)

	turtle100Kbps := harvester.ProxyNode{
		ID: "de_100kbps_turtle", Protocol: "vless", Host: "198.51.100.81", Port: 443,
		CountryCode: "DE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 2200, SpeedMbps: 0.1,
	}
	slow1Mbps := harvester.ProxyNode{
		ID: "nl_900kbps_slow", Protocol: "vless", Host: "198.51.100.82", Port: 443,
		CountryCode: "NL", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 180, SpeedMbps: 0.9,
	}
	healthyZero := harvester.ProxyNode{
		ID: "fr_75ms_healthy", Protocol: "vless", Host: "198.51.100.83", Port: 443,
		CountryCode: "FR", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 75, SpeedMbps: 0,
	}
	fastNode := harvester.ProxyNode{
		ID: "se_60ms_25mbps", Protocol: "vless", Host: "198.51.100.84", Port: 443,
		CountryCode: "SE", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 60, SpeedMbps: 25.0,
	}

	// Without fastNode, healthy 75ms FR node must still beat both 0.9 Mbps and 2200ms/0.1 Mbps garbage.
	mgr.SetNodes([]harvester.ProxyNode{turtle100Kbps, slow1Mbps, healthyZero})
	if best := mgr.SelectBestNode("AUTO"); best == nil || best.ID != healthyZero.ID {
		t.Fatalf("expected healthy 75ms node to beat 100kbps/900kbps/2200ms garbage, got %+v", best)
	}

	// SafeMergePool with incoming slow nodes must preserve healthy activeNode and elect 25 Mbps fast node when present.
	mgr.SetNodes([]harvester.ProxyNode{fastNode, healthyZero})
	_ = mgr.SelectBestNode("AUTO")
	mgr.SafeMergePool([]harvester.ProxyNode{turtle100Kbps, slow1Mbps})
	if best := mgr.GetActiveNode(); best == nil || best.ID != fastNode.ID {
		t.Fatalf("expected SafeMergePool to keep fast active node %s, got %+v", fastNode.ID, best)
	}
}

func TestDialOverseasForHost_FastMediaDoesNotPreferDeferredBrokenTCPOverLiveActiveQUIC(t *testing.T) {
	kbDir := t.TempDir()
	_ = kb.Init(kbDir)
	t.Cleanup(func() { kb.Init("") })

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, aErr := targetLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	_, activePort, closeActive := startLoopbackSOCKS5(t)
	defer closeActive()
	deadRefusedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead: %v", err)
	}
	deadPort := deadRefusedLn.Addr().(*net.TCPAddr).Port
	_ = deadRefusedLn.Close()

	// Note: shadowsocks has isDeferredConnectProtocol == true, whereas socks5/activeNode connects immediately;
	// simulate speed-failed broken deferred TCP node at lower ping vs live active node.
	pm := manager.NewManager(nil)
	brokenSS := harvester.ProxyNode{
		ID: "ss_broken_0mbps", Protocol: "shadowsocks", Method: "aes-256-gcm", Password: "secret",
		Host: "127.0.0.1", Port: deadPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 25, SpeedMbps: 0,
	}
	liveFast := harvester.ProxyNode{
		ID: "live_active_fast", Protocol: "socks5",
		Host: "127.0.0.1", Port: activePort, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 95, SpeedMbps: 28.0,
	}
	pm.SetNodes([]harvester.ProxyNode{brokenSS, liveFast})
	pm.SetActiveNode(&liveFast)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, used, err := pm.DialOverseasForHost(ctx, targetLn.Addr().String(), "rr1---sn-4g5e6nzz.googlevideo.com")
	if err != nil {
		t.Fatalf("DialOverseasForHost(googlevideo): %v", err)
	}
	_ = conn.Close()
	if used == nil || used.ID != liveFast.ID {
		t.Fatalf("expected googlevideo dial to use live 28 Mbps node, got %+v", used)
	}
}

func TestBenchmarkNodeSpeed_MeasuresPartialDownloadOnDeadline(t *testing.T) {
	// Serve 128 KB immediately, then pause so context deadline triggers before EOF:
	// BenchmarkNodeSpeed must record genuine measured Mbps instead of discarding bytes to 0.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		chunk := bytes.Repeat([]byte("A"), 128*1024)
		_, _ = w.Write(chunk)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()

	socksHost, socksPort, stopSocks := startLoopbackSOCKS5(t)
	defer stopSocks()

	mgr := manager.NewManager(nil)
	mgr.SetBenchmarkURL(srv.URL + "/partial-fast")
	node := harvester.ProxyNode{
		ID: "partial_speed", Protocol: "socks5", Host: socksHost, Port: socksPort,
		CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 35,
	}
	mgr.SetNodes([]harvester.ProxyNode{node})

	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	mbps := mgr.BenchmarkNodeSpeed(ctx, node)
	if mbps <= 0 {
		t.Fatalf("expected positive measured Mbps for >=64KB partial download before deadline, got %.2f", mbps)
	}
}

func TestSelectBestNode_PrefersEncryptedOverPlaintextSocks5EvenWhenCFClean(t *testing.T) {
	trueFlag := true
	falseFlag := false
	mgr := manager.NewManager(nil)

	sgSocks := harvester.ProxyNode{
		ID: "sg_socks5_clean", Protocol: "socks5", Host: "198.51.100.10", Port: 5555,
		CountryCode: "SG", IsAlive: true, E2EVerified: true, BrowserVerified: true,
		CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 1040, SpeedMbps: 5.66,
	}
	fiVless := harvester.ProxyNode{
		ID: "fi_vless_18mbps", Protocol: "vless", Host: "198.51.100.11", Port: 443,
		CountryCode: "FI", IsAlive: true, E2EVerified: true, BrowserVerified: true,
		CFClean: &falseFlag, GoogleClean: &trueFlag, PingMs: 473, SpeedMbps: 18.22,
	}
	usVless := harvester.ProxyNode{
		ID: "us_vless_12mbps", Protocol: "vless", Host: "198.51.100.12", Port: 443,
		CountryCode: "US", IsAlive: true, E2EVerified: true, BrowserVerified: true,
		CFClean: &trueFlag, GoogleClean: &falseFlag, PingMs: 838, SpeedMbps: 12.89,
	}

	mgr.SetNodes([]harvester.ProxyNode{sgSocks, usVless, fiVless})
	best := mgr.SelectBestNode("AUTO")
	if best == nil || best.ID == sgSocks.ID || best.Protocol == "socks5" {
		t.Fatalf("expected SelectBestNode to never choose plaintext socks5 when encrypted nodes exist, got %+v", best)
	}

	// Socks5-only fallback remains operational when zero encrypted non-blocked nodes exist.
	mgrSocksOnly := manager.NewManager(nil)
	mgrSocksOnly.SetNodes([]harvester.ProxyNode{sgSocks})
	if fb := mgrSocksOnly.SelectBestNode("AUTO"); fb == nil || fb.ID != sgSocks.ID {
		t.Fatalf("expected socks5 fallback when pool has zero encrypted nodes, got %+v", fb)
	}
}

func TestBenchmarkNodeUploadAndBidirectional_RealHTTPTest(t *testing.T) {
	socksHost, socksPort, stopSocks := startLoopbackSOCKS5(t)
	defer stopSocks()

	const expectedWarmupSize = 4 * 1024
	const expectedUploadSize = 1 * 1024 * 1024
	expectedWarmupPrefix := []byte("EWWOWARM")
	expectedPrefix := []byte("EWWO1MB_")

	var dlMode atomic.Int32 // 0=fast 256KB, 1=slow <1.5Mbps (16KB over 200ms)
	var upMode atomic.Int32 // 0=200 OK, 1=503 error, 2=throttled ~4Mbps, 3=hung, 4=250ms high-RTT 10Gbps link
	var upHits atomic.Int32
	var gotBodyLen atomic.Int64
	var deterministicOK atomic.Bool

	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dlMode.Load() == 1 {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("S"), 16*1024))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			time.Sleep(200 * time.Millisecond)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("D"), 512*1024))
	}))
	defer dlSrv.Close()

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upHits.Add(1)
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, expectedUploadSize+64))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		isWarmup := len(body) == expectedWarmupSize && bytes.Equal(body, bytes.Repeat(expectedWarmupPrefix, expectedWarmupSize/len(expectedWarmupPrefix)))
		if !isWarmup {
			gotBodyLen.Store(int64(len(body)))
			isDet := len(body) == expectedUploadSize && bytes.Equal(body, bytes.Repeat(expectedPrefix, expectedUploadSize/len(expectedPrefix)))
			deterministicOK.Store(isDet)
		}

		switch upMode.Load() {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			if !isWarmup {
				time.Sleep(500 * time.Millisecond)
			}
			w.WriteHeader(http.StatusOK)
		case 3:
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		case 4:
			time.Sleep(250 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer upSrv.Close()

	node := harvester.ProxyNode{
		ID:          "bi_socks_de",
		Protocol:    "socks5",
		Host:        socksHost,
		Port:        socksPort,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      45,
	}

	// 1. BenchmarkNodeUploadSpeed verifies deterministic 1MB POST payload and HTTP 2xx requirement.
	mgr := manager.NewManager(nil)
	mgr.SetBenchmarkURL(dlSrv.URL + "/dl")
	mgr.SetUploadBenchmarkURL(upSrv.URL + "/up")
	mgr.SetNodes([]harvester.ProxyNode{node})

	upCtx, upCancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer upCancel()

	upMbps := mgr.BenchmarkNodeUploadSpeed(upCtx, node)
	if upMbps <= 0 || gotBodyLen.Load() != expectedUploadSize || !deterministicOK.Load() {
		t.Fatalf("expected >0 upload Mbps with deterministic 1MB payload, got up=%.2f len=%d det=%v", upMbps, gotBodyLen.Load(), deterministicOK.Load())
	}

	// Verify 250ms high-RTT link still yields >= 15 Mbps Tier 0 speed with 1MB + RTT calibration (no 8.4 Mbps 256KB RTT distortion).
	upMode.Store(4)
	highRTTUp := mgr.BenchmarkNodeUploadSpeed(upCtx, node)
	if highRTTUp < config.TargetMinUploadMbps {
		t.Fatalf("expected 250ms RTT loopback link to measure >= 15 Mbps via 1MB keep-alive RTT calibration, got %.2f Mbps", highRTTUp)
	}

	// Non-2xx returns 0 cleanly.
	upMode.Store(1)
	if failUp := mgr.BenchmarkNodeUploadSpeed(upCtx, node); failUp != 0 {
		t.Fatalf("expected HTTP 503 upload to return 0, got %.2f", failUp)
	}

	// Hung upload server is bounded by internal <=9s timeout even with context.Background().
	upMode.Store(3)
	toStart := time.Now()
	if toUp := mgr.BenchmarkNodeUploadSpeed(context.Background(), node); toUp != 0 {
		t.Fatalf("expected hung upload to time out and return 0, got %.2f", toUp)
	}
	if toElapsed := time.Since(toStart); toElapsed > 10200*time.Millisecond {
		t.Fatalf("expected internal <=9s upload timeout, took %v", toElapsed)
	}

	// 2. BenchmarkNodeBidirectional: when download >= 1.5 Mbps and upload fails/unreachable, downMbps succeeds and upMbps=0 cleanly.
	ctx := upCtx
	deadUploadPort := getUnusedPort(t)
	mgr.SetUploadBenchmarkURL(fmt.Sprintf("http://127.0.0.1:%d/unreachable", deadUploadPort))
	downOnly, upUnreach := mgr.BenchmarkNodeBidirectional(ctx, node)
	if downOnly < config.EmergencyMinSpeedMbps || upUnreach != 0 {
		t.Fatalf("expected down>=1.5 and up=0 on unreachable upload, got down=%.2f up=%.2f", downOnly, upUnreach)
	}
	if mgr.IsNodeSpeedFailed(node.ID) {
		t.Fatal("expected unreachable upload NOT to mark download-healthy node speed-failed")
	}

	// When download < 1.5 Mbps, upload benchmark is skipped.
	upHits.Store(0)
	dlMode.Store(1)
	mgr.SetUploadBenchmarkURL(upSrv.URL + "/up")
	upMode.Store(0)
	slowDown, slowUp := mgr.BenchmarkNodeBidirectional(ctx, node)
	if slowDown >= config.EmergencyMinSpeedMbps || slowUp != 0 || upHits.Load() != 0 {
		t.Fatalf("expected slow download (<1.5 Mbps) to skip upload benchmark, got down=%.2f up=%.2f upHits=%d", slowDown, slowUp, upHits.Load())
	}

	// 3. ProbePoolSpeedWithFn(..., nil) populates BOTH SpeedMbps and UploadMbps on unmeasured nodes,
	// and backfills missing UploadMbps on existing fast-download nodes (>=15 Mbps, UploadMbps=0).
	dlMode.Store(0)
	upMode.Store(0)
	unmeasured := harvester.ProxyNode{
		ID: "bi_unmeasured_de", Protocol: "socks5", Host: socksHost, Port: socksPort,
		CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 40,
	}
	fastDownMissingUp := harvester.ProxyNode{
		ID: "bi_missing_up_nl", Protocol: "socks5", Host: socksHost, Port: socksPort,
		CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 60, SpeedMbps: 22.5, UploadMbps: 0,
	}
	pool := []harvester.ProxyNode{unmeasured, fastDownMissingUp}
	mgr2 := manager.NewManager(nil)
	mgr2.SetBenchmarkURL(dlSrv.URL + "/dl")
	mgr2.SetUploadBenchmarkURL(upSrv.URL + "/up")
	mgr2.SetNodes(pool)

	fastCnt := mgr2.ProbePoolSpeedWithFn(ctx, pool, 4, 2, nil)
	if fastCnt != 2 {
		t.Fatalf("expected 2 fast-download nodes after bidirectional ProbePoolSpeedWithFn(nil), got %d (%+v)", fastCnt, pool)
	}
	if pool[0].SpeedMbps <= 0 || pool[0].UploadMbps <= 0 {
		t.Fatalf("expected unmeasured node to receive both SpeedMbps & UploadMbps, got %+v", pool[0])
	}
	if pool[1].SpeedMbps != 22.5 || pool[1].UploadMbps <= 0 {
		t.Fatalf("expected existing 22.5 Mbps node to keep SpeedMbps and backfill UploadMbps, got %+v", pool[1])
	}

	// UploadMbps survives SwitchPool & SafeMergePool with unmeasured snapshots.
	mgr2.SwitchPool([]harvester.ProxyNode{
		{ID: unmeasured.ID, Protocol: "socks5", Host: socksHost, Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 40},
		{ID: fastDownMissingUp.ID, Protocol: "socks5", Host: socksHost, Port: socksPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 60},
	})
	stored0, ok0 := mgr2.GetNodeByKey(unmeasured.ID)
	stored1, ok1 := mgr2.GetNodeByKey(fastDownMissingUp.ID)
	if !ok0 || stored0.UploadMbps <= 0 || !ok1 || stored1.UploadMbps <= 0 || stored1.SpeedMbps != 22.5 {
		t.Fatalf("expected SwitchPool to preserve UploadMbps & SpeedMbps, got s0=%+v s1=%+v", stored0, stored1)
	}

	// 4. BidirectionalSpeedSummary vs SpeedSummary accuracy.
	mgrSum := manager.NewManager(nil)
	mgrSum.SetNodes([]harvester.ProxyNode{
		{ID: "t0_ok", Protocol: "vless", Host: "198.51.100.1", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 120, SpeedMbps: 20.0, UploadMbps: 18.0},
		{ID: "asym_40_3", Protocol: "vless", Host: "198.51.100.2", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 50, SpeedMbps: 40.0, UploadMbps: 3.0},
		{ID: "emerg_10_10", Protocol: "vless", Host: "198.51.100.3", Port: 443, CountryCode: "FR", IsAlive: true, E2EVerified: true, PingMs: 80, SpeedMbps: 10.0, UploadMbps: 10.0},
		{ID: "highping_20_20", Protocol: "vless", Host: "198.51.100.4", Port: 443, CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 650, SpeedMbps: 20.0, UploadMbps: 20.0},
		{ID: "turtle_up", Protocol: "vless", Host: "198.51.100.5", Port: 443, CountryCode: "GB", IsAlive: true, E2EVerified: true, PingMs: 40, SpeedMbps: 40.0, UploadMbps: 0.8},
		{ID: "unmeas", Protocol: "vless", Host: "198.51.100.6", Port: 443, CountryCode: "FI", IsAlive: true, E2EVerified: true, PingMs: 40, SpeedMbps: 0, UploadMbps: 0},
	})
	t0Cnt, emCnt, measCnt := mgrSum.BidirectionalSpeedSummary()
	if t0Cnt != 1 || emCnt != 3 || measCnt != 5 {
		t.Fatalf("BidirectionalSpeedSummary() = (tier0=%d, emerg=%d, measured=%d), want (1, 3, 5)", t0Cnt, emCnt, measCnt)
	}
	f15Cnt, sMeasCnt := mgrSum.SpeedSummary()
	if f15Cnt != 4 || sMeasCnt != 5 {
		t.Fatalf("SpeedSummary() = (fast15=%d, measured=%d), want (4, 5)", f15Cnt, sMeasCnt)
	}
}

func TestStrictTier0PrimaryAndEmergencyFallbackAndPerServiceAICountries(t *testing.T) {
	kbDir := t.TempDir()
	_ = kb.Init(kbDir)
	t.Cleanup(func() { _ = kb.Init("") })

	origSel := config.Get().SelectedCountry
	_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = "AUTO" })
	defer func() {
		_ = config.Update(func(c *config.AppConfig) { c.SelectedCountry = origSel })
	}()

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
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	const ssMethod = "aes-128-gcm"
	const ssPassword = "tier0-test-pw"
	fiHost, fiPort, fiHits, stopFI := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopFI()
	deHost, dePort, _, stopDE := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopDE()
	nlHost, nlPort, nlHits, stopNL := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopNL()

	trueFlag := true
	tier0FI := harvester.ProxyNode{
		ID: "fi_tier0_18_18", Protocol: "shadowsocks", Method: ssMethod, Password: ssPassword,
		Host: fiHost, Port: fiPort, CountryCode: "FI", IsAlive: true, E2EVerified: true,
		CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 380, SpeedMbps: 18.0, UploadMbps: 18.0,
	}
	asymDE := harvester.ProxyNode{
		ID: "de_asym_40_3", Protocol: "shadowsocks", Method: ssMethod, Password: ssPassword,
		Host: deHost, Port: dePort, CountryCode: "DE", IsAlive: true, E2EVerified: true,
		CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 25, SpeedMbps: 40.0, UploadMbps: 3.0,
	}
	emergNL := harvester.ProxyNode{
		ID: "nl_emerg_10_10", Protocol: "shadowsocks", Method: ssMethod, Password: ssPassword,
		Host: nlHost, Port: nlPort, CountryCode: "NL", IsAlive: true, E2EVerified: true,
		CFClean: &trueFlag, GoogleClean: &trueFlag, PingMs: 40, SpeedMbps: 10.0, UploadMbps: 10.0,
	}
	unmeasUS := harvester.ProxyNode{
		ID: "us_unmeas_0_0", Protocol: "vless", Host: "198.51.100.20", Port: 443,
		CountryCode: "US", IsAlive: true, E2EVerified: true, PingMs: 20, SpeedMbps: 0, UploadMbps: 0,
	}
	turtleFR := harvester.ProxyNode{
		ID: "fr_turtle_40_08", Protocol: "vless", Host: "198.51.100.21", Port: 443,
		CountryCode: "FR", IsAlive: true, E2EVerified: true, PingMs: 15, SpeedMbps: 40.0, UploadMbps: 0.8,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{asymDE, emergNL, unmeasUS, turtleFR, tier0FI})

	// 1. Strict Tier 0 primary gate: SelectBestNode("AUTO") selects FI (18/18 <=500ms) over lower-ping 40/3 DE and 10/10 NL.
	if best := mgr.SelectBestNode("AUTO"); best == nil || best.ID != tier0FI.ID {
		t.Fatalf("expected Strict Tier 0 %s to beat asymmetric 40/3 and emergency 10/10, got %+v", tier0FI.ID, best)
	}

	// Explicit selectedCountry="NL" (no Tier 0 nodes in NL) falls back cleanly to NL emergency node instead of ignoring NL.
	if bestNL := mgr.SelectBestNode("NL"); bestNL == nil || bestNL.ID != emergNL.ID {
		t.Fatalf("expected explicit SelectBestNode(NL) to select %s from in-memory emergency pool, got %+v", emergNL.ID, bestNL)
	}

	// Restore AUTO & verify ListCandidateNodesDiverse places Tier 0 first across diverse list.
	if bestAuto := mgr.SelectBestNode("AUTO"); bestAuto == nil || bestAuto.ID != tier0FI.ID {
		t.Fatalf("expected SelectBestNode(AUTO) back on %s, got %+v", tier0FI.ID, bestAuto)
	}
	diverse := mgr.ListCandidateNodesDiverse(5, nil)
	if len(diverse) == 0 || diverse[0].ID != tier0FI.ID {
		t.Fatalf("expected ListCandidateNodesDiverse to rank Tier 0 %s first, got %+v", tier0FI.ID, diverse)
	}

	// Unprobed high-latency (2730ms) HK node must NEVER beat a low-ping Priority NL node even when NL has GoogleClean=false.
	mgrHighPingCheck := manager.NewManager(nil)
	falseFlagLocal := false
	mgrHighPingCheck.SetNodes([]harvester.ProxyNode{
		{ID: "hk_unmeas_2730", Protocol: "vless", Host: "198.51.100.70", Port: 443, CountryCode: "HK", IsAlive: true, E2EVerified: true, PingMs: 2730},
		{ID: "nl_22ms_gdirty", Protocol: "vless", Host: "198.51.100.71", Port: 443, CountryCode: "NL", IsAlive: true, E2EVerified: true, GoogleClean: &falseFlagLocal, PingMs: 22},
	})
	if bestLowPing := mgrHighPingCheck.SelectBestNode("AUTO"); bestLowPing == nil || bestLowPing.ID != "nl_22ms_gdirty" {
		t.Fatalf("expected 22ms NL to beat 2730ms unmeasured HK despite GoogleClean=false, got %+v", bestLowPing)
	}

	// Streaming / media routing (YouTube) picks Tier 0 FI over asymmetric 40/3 DE and 10/10 NL.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cYT, uYT, err := mgr.DialOverseasForHost(ctx, targetAddr, "www.youtube.com")
	if err != nil || uYT == nil || uYT.ID != tier0FI.ID {
		t.Fatalf("expected www.youtube.com to route via Tier 0 %s, got node=%+v err=%v", tier0FI.ID, uYT, err)
	}
	ytPayload := []byte("yt-tier0-echo")
	if _, wErr := cYT.Write(ytPayload); wErr != nil {
		_ = cYT.Close()
		t.Fatalf("write cYT: %v", wErr)
	}
	ytGot := make([]byte, len(ytPayload))
	if _, rErr := io.ReadFull(cYT, ytGot); rErr != nil {
		_ = cYT.Close()
		t.Fatalf("read cYT: %v", rErr)
	}
	_ = cYT.Close()
	if !bytes.Equal(ytGot, ytPayload) {
		t.Fatalf("cYT echo mismatch: got %q, want %q", ytGot, ytPayload)
	}
	if fiHits.Load() != 1 {
		t.Fatalf("expected 1 hit on Tier 0 FI, got %d", fiHits.Load())
	}

	// 2. When Tier 0 enters cooldown (RotateNode), emergency in-memory nodes take over automatically:
	// 5-15 (nl_emerg_10_10) -> >=1.5 (de_asym_40_3) -> unmeasured (us_unmeas_0_0) -> <1.5 (fr_turtle_40_08).
	next := mgr.RotateNode(tier0FI.ID)
	if next == nil || next.ID != emergNL.ID {
		t.Fatalf("expected fallback after Tier 0 cooldown to 5-15 %s (over 40/3, 0/0, 40/0.8), got %+v", emergNL.ID, next)
	}
	mgr.RotateNode(emergNL.ID)
	if next2 := mgr.GetActiveNode(); next2 == nil || next2.ID != asymDE.ID {
		t.Fatalf("expected next emergency fallback to 40/3 %s, got %+v", asymDE.ID, next2)
	}
	mgr.RotateNode(asymDE.ID)
	if next3 := mgr.GetActiveNode(); next3 == nil || next3.ID != unmeasUS.ID {
		t.Fatalf("expected unmeasured %s to beat turtle-upload %s, got %+v", unmeasUS.ID, turtleFR.ID, next3)
	}

	// Verify YouTube fallback after Tier 0 exclusion still succeeds via in-memory emergency backup.
	mgrFB := manager.NewManager(nil)
	mgrFB.SetNodes([]harvester.ProxyNode{asymDE, emergNL})
	cYT2, uYT2, err := mgrFB.DialOverseasForHost(ctx, targetAddr, "www.youtube.com")
	if err != nil || uYT2 == nil || uYT2.ID != emergNL.ID {
		t.Fatalf("expected YouTube emergency fallback to pick 10/10 %s over 40/3 %s, got node=%+v err=%v", emergNL.ID, asymDE.ID, uYT2, err)
	}
	yt2Payload := []byte("yt-emerg-echo")
	if _, wErr := cYT2.Write(yt2Payload); wErr != nil {
		_ = cYT2.Close()
		t.Fatalf("write cYT2: %v", wErr)
	}
	yt2Got := make([]byte, len(yt2Payload))
	if _, rErr := io.ReadFull(cYT2, yt2Got); rErr != nil {
		_ = cYT2.Close()
		t.Fatalf("read cYT2: %v", rErr)
	}
	_ = cYT2.Close()
	if !bytes.Equal(yt2Got, yt2Payload) {
		t.Fatalf("cYT2 echo mismatch: got %q, want %q", yt2Got, yt2Payload)
	}
	if nlHits.Load() != 1 {
		t.Fatalf("expected 1 hit on emergency NL node, got %d", nlHits.Load())
	}

	// 3. ListAICandidatesForDomain: enforces config.IsServiceCountryAllowed for AI services while preserving Zero-Whitelist for general web.
	hkNode := harvester.ProxyNode{
		ID: "hk_fast_25_25", Protocol: "vless", Host: "198.51.100.30", Port: 443,
		CountryCode: "HK", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag,
		PingMs: 25, SpeedMbps: 25.0, UploadMbps: 25.0,
	}
	mdNode := harvester.ProxyNode{
		ID: "md_fast_25_25", Protocol: "vless", Host: "198.51.100.31", Port: 443,
		CountryCode: "MD", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, GoogleClean: &trueFlag,
		PingMs: 30, SpeedMbps: 25.0, UploadMbps: 25.0,
	}
	mgrAI := manager.NewManager(nil)
	mgrAI.SetNodes([]harvester.ProxyNode{hkNode, mdNode, asymDE, emergNL, tier0FI})

	for _, aiHost := range []string{"claude.ai", "api.openai.com", "gemini.google.com", "daily-cloudcode-pa.googleapis.com"} {
		cands := mgrAI.ListAICandidatesForDomain(aiHost, 10, nil)
		if len(cands) == 0 {
			t.Fatalf("expected non-empty AI candidates for %s", aiHost)
		}
		if cands[0].ID != tier0FI.ID {
			t.Fatalf("expected Tier 0 %s first for %s, got %+v", tier0FI.ID, aiHost, cands[0])
		}
		for _, c := range cands {
			if c.CountryCode == "HK" {
				t.Fatalf("expected ListAICandidatesForDomain(%s) to exclude HK, got %+v", aiHost, c)
			}
			if (aiHost == "gemini.google.com" || aiHost == "daily-cloudcode-pa.googleapis.com") && c.CountryCode == "MD" {
				t.Fatalf("expected Antigravity/Gemini host %s to exclude MD, got %+v", aiHost, c)
			}
		}
	}

	// General browsing domain preserves strict Zero-Whitelist (allows HK and MD).
	genCands := mgrAI.ListAICandidatesForDomain("example.com", 10, nil)
	foundHK := false
	for _, c := range genCands {
		if c.CountryCode == "HK" {
			foundHK = true
			break
		}
	}
	if !foundHK {
		t.Fatalf("expected general domain example.com to preserve Zero-Whitelist and include HK, got %+v", genCands)
	}

	// 4. DialOverseasForHost blocker checks:
	// (a) Per-service country enforcement on real DialOverseasForHost (HK rejected for claude.ai/chatgpt.com/gemini.google.com, allowed for general web).
	// (b) Strict Tier 0 beats emergency sticky_node_id in DialOverseasForHost when Tier 0 node exists.
	// (c) Auto-promotion immediately moves activeNode off emergency backup as soon as a Tier 0 node completes UploadMbps measurement.
	hkHost, hkPort, hkHits, stopHK := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopHK()
	tier0GBHost, tier0GBPort, gbHits, stopGB := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopGB()
	emergFRHost, emergFRPort, frHits, stopFR := startLoopbackShadowsocks(t, ssMethod, ssPassword)
	defer stopFR()

	hkSS := harvester.ProxyNode{
		ID: "ss_hk_dial_fast", Protocol: "shadowsocks", Host: hkHost, Port: hkPort,
		Method: ssMethod, Password: ssPassword, CountryCode: "HK", IsAlive: true, E2EVerified: true,
		CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag,
		PingMs: 20, SpeedMbps: 40.0, UploadMbps: 40.0,
	}
	gbTier0 := harvester.ProxyNode{
		ID: "ss_gb_tier0", Protocol: "shadowsocks", Host: tier0GBHost, Port: tier0GBPort,
		Method: ssMethod, Password: ssPassword, CountryCode: "GB", IsAlive: true, E2EVerified: true,
		CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag,
		PingMs: 90, SpeedMbps: 25.0, UploadMbps: 22.0,
	}
	frEmerg := harvester.ProxyNode{
		ID: "ss_fr_emerg", Protocol: "shadowsocks", Host: emergFRHost, Port: emergFRPort,
		Method: ssMethod, Password: ssPassword, CountryCode: "FR", IsAlive: true, E2EVerified: true,
		CFClean: &trueFlag, GoogleClean: &trueFlag, ClaudeClean: &trueFlag, OpenAIClean: &trueFlag, GeminiClean: &trueFlag,
		PingMs: 35, SpeedMbps: 10.0, UploadMbps: 10.0,
	}

	mgrDial := manager.NewManager(nil)
	mgrDial.SetNodes([]harvester.ProxyNode{hkSS, frEmerg, gbTier0})
	// Force KB sticky on HK for claude.ai and on emergency FR for chatgpt.com.
	kb.SetDomainDecision("claude.ai", "overseas", "shadowsocks", "HK", "test_hk_sticky", map[string]string{"sticky_node_id": hkSS.ID})
	kb.SetDomainDecision("chatgpt.com", "overseas", "shadowsocks", "FR", "test_fr_sticky", map[string]string{"sticky_node_id": frEmerg.ID})
	mgrDial.SetActiveNode(&frEmerg) // Also verify non-Tier0 activeNode defers to Tier 0 for AI hosts.

	cClaude, uClaude, err := mgrDial.DialOverseasForHost(ctx, targetAddr, "claude.ai")
	if err != nil || uClaude == nil || uClaude.ID != gbTier0.ID {
		t.Fatalf("expected DialOverseasForHost(claude.ai) to skip HK sticky and pick Tier 0 GB, got node=%+v err=%v", uClaude, err)
	}
	var aiEcho [2]byte
	if _, wErr := cClaude.Write([]byte("ai")); wErr != nil {
		_ = cClaude.Close()
		t.Fatalf("write cClaude: %v", wErr)
	}
	if _, rErr := io.ReadFull(cClaude, aiEcho[:]); rErr != nil {
		_ = cClaude.Close()
		t.Fatalf("read cClaude: %v", rErr)
	}
	_ = cClaude.Close()
	if hkHits.Load() != 0 {
		t.Fatalf("expected 0 dials to HK node on claude.ai, got %d", hkHits.Load())
	}

	cGPT, uGPT, err := mgrDial.DialOverseasForHost(ctx, targetAddr, "chatgpt.com")
	if err != nil || uGPT == nil || uGPT.ID != gbTier0.ID {
		t.Fatalf("expected DialOverseasForHost(chatgpt.com) to promote Tier 0 GB ahead of emergency FR sticky, got node=%+v err=%v", uGPT, err)
	}
	if _, wErr := cGPT.Write([]byte("ai")); wErr != nil {
		_ = cGPT.Close()
		t.Fatalf("write cGPT: %v", wErr)
	}
	if _, rErr := io.ReadFull(cGPT, aiEcho[:]); rErr != nil {
		_ = cGPT.Close()
		t.Fatalf("read cGPT: %v", rErr)
	}
	_ = cGPT.Close()
	if frHits.Load() != 0 || gbHits.Load() < 2 {
		t.Fatalf("expected 0 emergency FR hits when Tier 0 GB succeeded, got frHits=%d gbHits=%d", frHits.Load(), gbHits.Load())
	}

	// Auto-promotion: start active on frEmerg while gbPending is initially unmeasured (0/0); once ProbePoolSpeed measures >=15/15 Tier 0, active promotes automatically.
	gbPending := gbTier0
	gbPending.ID = "ss_gb_promoted"
	gbPending.SpeedMbps = 0
	gbPending.UploadMbps = 0
	mgrAuto := manager.NewManager(nil)
	mgrAuto.SetNodes([]harvester.ProxyNode{frEmerg, gbPending})
	actBefore := mgrAuto.SelectBestNode("AUTO")
	if actBefore == nil || actBefore.ID != frEmerg.ID {
		t.Fatalf("expected initial best without Tier 0 to pick lower-ping frEmerg, got %+v", actBefore)
	}
	dlSrvPromo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("D"), 512*1024))
	}))
	defer dlSrvPromo.Close()
	upSrvPromo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upSrvPromo.Close()
	mgrAuto.SetBenchmarkURL(dlSrvPromo.URL)
	mgrAuto.SetUploadBenchmarkURL(upSrvPromo.URL)
	promoCtx, promoCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer promoCancel()
	_ = mgrAuto.ProbePoolSpeedWithFn(promoCtx, []harvester.ProxyNode{gbPending}, 2, 1, nil)
	actAfter := mgrAuto.GetActiveNode()
	if actAfter == nil || actAfter.ID != gbPending.ID || actAfter.UploadMbps < config.TargetMinUploadMbps {
		t.Fatalf("expected immediate auto-promotion back to newly measured Tier 0 %s, got %+v", gbPending.ID, actAfter)
	}
}

func TestDialOverseasForHost_AIServiceFailsClosedWhenOnlyHKAvailable(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	hkHost, hkPort, hkHits, stopHK := startLoopbackShadowsocks(t, "aes-256-gcm", "pw-hk-only")
	defer stopHK()

	trueFlag := true
	hkNode := harvester.ProxyNode{
		ID:          "ss_hk_only",
		Protocol:    "shadowsocks",
		Host:        hkHost,
		Port:        hkPort,
		Method:      "aes-256-gcm",
		Password:    "pw-hk-only",
		CountryCode: "HK",
		IsAlive:     true,
		E2EVerified: true,
		CFClean:     &trueFlag,
		GoogleClean: &trueFlag,
		ClaudeClean: &trueFlag,
		OpenAIClean: &trueFlag,
		GeminiClean: &trueFlag,
		SpeedMbps:   42.0,
		UploadMbps:  42.0,
		PingMs:      35,
	}

	mgr := manager.NewManager(nil)
	mgr.SetNodes([]harvester.ProxyNode{hkNode})
	if active := mgr.SelectBestNode("AUTO"); active == nil || active.ID != hkNode.ID {
		t.Fatalf("expected activeNode=%s for general traffic, got %+v", hkNode.ID, active)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// General web traffic must still succeed via the HK node (Zero general whitelist).
	genConn, genNode, genErr := mgr.DialOverseasForHost(ctx, echoLn.Addr().String(), "example.com")
	if genErr != nil {
		t.Fatalf("expected general web host to succeed on HK node, got err=%v", genErr)
	}
	var genEcho [2]byte
	_, _ = genConn.Write([]byte("ok"))
	_, _ = io.ReadFull(genConn, genEcho[:])
	_ = genConn.Close()
	if genNode == nil || genNode.ID != hkNode.ID {
		t.Fatalf("expected HK node for general web, got %+v", genNode)
	}
	if hkHits.Load() == 0 {
		t.Fatalf("expected general web traffic to dial HK Shadowsocks node")
	}

	// Country-restricted AI services must fail closed with ErrServiceCountryRestricted
	// instead of falling back to m.DialOverseas (which would leak onto the HK activeNode).
	for _, aiHost := range []string{"claude.ai", "chatgpt.com", "gemini.google.com"} {
		c, used, aiErr := mgr.DialOverseasForHost(ctx, echoLn.Addr().String(), aiHost)
		if c != nil {
			_ = c.Close()
		}
		if !errors.Is(aiErr, manager.ErrServiceCountryRestricted) {
			t.Fatalf("expected ErrServiceCountryRestricted for %s when only HK is available, got node=%+v err=%v", aiHost, used, aiErr)
		}
	}
	if hkHits.Load() != 1 {
		t.Fatalf("expected HK node hits to remain 1 (zero AI traffic leaked onto HK), got %d", hkHits.Load())
	}
}

func TestCooldownFailureClearsStaleFastSpeed_AndDemoteUnhealthyNodes(t *testing.T) {
	mgr := manager.NewManager(nil)
	ghost := harvester.ProxyNode{
		ID:          "ghost_fast_33",
		Protocol:    "vless",
		Host:        "198.51.100.88",
		Port:        443,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      420,
		SpeedMbps:   33.8,
		UploadMbps:  18.0,
	}
	healthySlow := harvester.ProxyNode{
		ID:          "de_healthy_slow",
		Protocol:    "vless",
		Host:        "198.51.100.89",
		Port:        443,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      280,
		SpeedMbps:   0,
	}
	mgr.SetNodes([]harvester.ProxyNode{ghost, healthySlow})
	if !mgr.HasFastMediaNodes(10.0) {
		t.Fatal("expected HasFastMediaNodes(10.0) == true initially")
	}

	// Single dial failure puts ghost in cooldown and clears speedFailCooldown temporarily,
	// second failure wipes stale SpeedMbps/UploadMbps completely.
	mgr.RecordDialFailure(&ghost)
	mgr.RecordDialFailure(&ghost)

	for _, n := range mgr.GetNodes() {
		if manager.NodeKey(n) == manager.NodeKey(ghost) {
			if n.SpeedMbps != 0 || n.UploadMbps != 0 {
				t.Fatalf("expected >=2 failures to wipe stale SpeedMbps/UploadMbps, got down=%.2f up=%.2f", n.SpeedMbps, n.UploadMbps)
			}
		}
	}
	if mgr.HasFastMediaNodes(10.0) {
		t.Fatal("expected HasFastMediaNodes(10.0) == false after stale fast node failed repeatedly")
	}

	// DemoteUnhealthyNodes must similarly clear stale speeds + E2EVerified on dead fast nodes
	// while keeping HealthyPoolSummary accurate.
	ghost.SpeedMbps = 33.8
	ghost.E2EVerified = true
	mgr.SetNodes([]harvester.ProxyNode{ghost, healthySlow})
	if demoted := mgr.DemoteUnhealthyNodes([]string{manager.NodeKey(ghost)}); demoted != 1 {
		t.Fatalf("expected DemoteUnhealthyNodes to demote 1 node, got %d", demoted)
	}
	e2eCnt, ccCnt, fastPingCnt, fastMediaCnt := mgr.HealthyPoolSummary(10.0)
	if e2eCnt != 1 || ccCnt != 1 || fastPingCnt != 1 || fastMediaCnt != 0 {
		t.Fatalf("unexpected HealthyPoolSummary after demote: e2e=%d cc=%d fastPing=%d fastMedia=%d", e2eCnt, ccCnt, fastPingCnt, fastMediaCnt)
	}
}

func TestResponsiveMediaSpeedRanking_HighPingDoesNotBeatLowPingPriority(t *testing.T) {
	mgr := manager.NewManager(nil)
	slowHighPingLK := harvester.ProxyNode{
		ID:          "lk_high_ping_6mbps",
		Protocol:    "vless",
		Host:        "198.51.100.70",
		Port:        80,
		CountryCode: "LK",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      1016,
		SpeedMbps:   6.75,
	}
	fastPriorityDE := harvester.ProxyNode{
		ID:          "de_fast_ping_unmeasured",
		Protocol:    "vmess",
		Host:        "198.51.100.71",
		Port:        8080,
		CountryCode: "DE",
		IsAlive:     true,
		E2EVerified: true,
		PingMs:      283,
		SpeedMbps:   0,
	}
	mgr.SetNodes([]harvester.ProxyNode{slowHighPingLK, fastPriorityDE})
	best := mgr.SelectBestNode("AUTO")
	if best == nil || best.ID != fastPriorityDE.ID {
		t.Fatalf("expected 283ms DE priority node to beat 1016ms LK 6.75Mbps node, got %+v", best)
	}
}

func TestProbePoolSpeedWithFn_DoesNotHangOnStuckWorker(t *testing.T) {
	mgr := manager.NewManager(nil)
	unblock := make(chan struct{})
	defer close(unblock)

	cands := []harvester.ProxyNode{
		{ID: "stuck_worker", Protocol: "socks5", Host: "127.0.0.1", Port: 1080, CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 40},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	cnt := mgr.ProbePoolSpeedWithFn(ctx, cands, 1, 1, func(pCtx context.Context, _ harvester.ProxyNode) float64 {
		<-unblock
		return 0
	})
	elapsed := time.Since(start)
	if cnt != 0 {
		t.Fatalf("expected 0 fast nodes on timed-out worker, got %d", cnt)
	}
	// Context expired at 100ms + 2s grace max = ~2.1s, never hangs forever.
	if elapsed > 4*time.Second {
		t.Fatalf("expected ProbePoolSpeedWithFn to return within grace window after ctx cancel, took %v", elapsed)
	}
}
