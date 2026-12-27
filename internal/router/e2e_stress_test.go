package router

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/protocols/trojan"
)

func setupStressRouterEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := config.Load(filepath.Join(dir, "ewwonet_config.json")); err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := kb.Init(filepath.Join(dir, "knowledge_base.json")); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}

	strats := make([]desync.Strategy, 0, config.TargetDesyncPoolSize)
	for i := 0; i < config.TargetDesyncPoolSize; i++ {
		strats = append(strats, desync.Strategy{
			ID:             400 + i,
			Name:           fmt.Sprintf("StressStrat-%02d", i),
			Type:           6,
			SplitPos:       2 + (i % 4),
			TLSRecPos:      -104,
			Score:          90 - i,
			LastMeasuredMs: int64(10 + i),
		})
	}
	seedTestStrategies(t, dir, strats)

	origTombstones := checker.Tombstones
	checker.Tombstones = checker.NewTombstoneManager()
	t.Cleanup(func() {
		checker.Tombstones = origTombstones
	})

	return dir
}

func generateStressTLSCert(t *testing.T, dnsNames []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, pool
}

func startRealTLSHTTPTarget(t *testing.T, dnsNames []string, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	cert, pool := generateStressTLSCert(t, dnsNames)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, pool
}

func pipeProxyBidirectional(c1, c2 net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copySide(c2, c1)
	go copySide(c1, c2)
	wg.Wait()
}

func readSOCKS5AddrFromWire(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	var host string
	switch atyp[0] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var dl [1]byte
		if _, err := io.ReadFull(r, dl[:]); err != nil {
			return "", err
		}
		buf := make([]byte, int(dl[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = string(buf)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", fmt.Errorf("unsupported ATYP 0x%02x", atyp[0])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:])))), nil
}

// startRealTrojanTLSProxyServer runs an in-process Trojan-over-TLS proxy server that
// performs a real TLS handshake, verifies SHA-224(password) in constant time, decodes
// the Trojan target header, and pipes traffic to routeTarget(targetAddr).
func startRealTrojanTLSProxyServer(
	t *testing.T,
	password string,
	sni string,
	routeTarget func(targetAddr string) (string, bool),
) (int, *atomic.Int32, *[]string, *sync.Mutex, func()) {
	t.Helper()
	cert, _ := generateStressTLSCert(t, []string{sni})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("trojan tls.Listen: %v", err)
	}

	wantHash := []byte(trojan.HashPassword(password))
	var hits atomic.Int32
	var mu sync.Mutex
	var seenTargets []string
	var wg sync.WaitGroup
	done := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

				var auth [58]byte
				if _, err := io.ReadFull(conn, auth[:]); err != nil {
					return
				}
				if subtle.ConstantTimeCompare(auth[:56], wantHash) != 1 || auth[56] != '\r' || auth[57] != '\n' {
					return
				}

				var cmd [1]byte
				if _, err := io.ReadFull(conn, cmd[:]); err != nil || cmd[0] != trojan.CmdTCP {
					return
				}
				targetAddr, err := readSOCKS5AddrFromWire(conn)
				if err != nil {
					return
				}
				var crlf [2]byte
				if _, err := io.ReadFull(conn, crlf[:]); err != nil || crlf[0] != '\r' || crlf[1] != '\n' {
					return
				}
				_ = conn.SetDeadline(time.Time{})

				mu.Lock()
				seenTargets = append(seenTargets, targetAddr)
				mu.Unlock()

				dialAddr, ok := routeTarget(targetAddr)
				if !ok {
					return
				}
				up, err := net.DialTimeout("tcp", dialAddr, 3*time.Second)
				if err != nil {
					return
				}
				defer up.Close()

				hits.Add(1)
				pipeProxyBidirectional(conn, up)
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	return port, &hits, &seenTargets, &mu, func() {
		_ = ln.Close()
		<-done
		wg.Wait()
	}
}

// startRealVLESSTLSProxyServer runs an in-process VLESS-over-TLS proxy server that
// performs a real TLS handshake, verifies the 16-byte VLESS UUID, decodes VLESS v0
// target addressing, writes the [0x00, 0x00] VLESS response header, and pipes traffic.
func startRealVLESSTLSProxyServer(
	t *testing.T,
	uuidStr string,
	sni string,
	routeTarget func(targetAddr string) (string, bool),
) (int, *atomic.Int32, *[]string, *sync.Mutex, func()) {
	t.Helper()
	clean := strings.ReplaceAll(strings.TrimSpace(uuidStr), "-", "")
	uuidBytes, err := hex.DecodeString(clean)
	if err != nil || len(uuidBytes) != 16 {
		t.Fatalf("invalid uuid %q: %v", uuidStr, err)
	}

	cert, _ := generateStressTLSCert(t, []string{sni})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("vless tls.Listen: %v", err)
	}

	var hits atomic.Int32
	var mu sync.Mutex
	var seenTargets []string
	var wg sync.WaitGroup
	done := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

				var hdr [18]byte // ver(1) + uuid(16) + addonsLen(1)
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x00 {
					return
				}
				if subtle.ConstantTimeCompare(hdr[1:17], uuidBytes) != 1 {
					return
				}
				if hdr[17] > 0 {
					if _, err := io.CopyN(io.Discard, conn, int64(hdr[17])); err != nil {
						return
					}
				}

				var cp [4]byte // cmd(1) + port(2) + atyp(1)
				if _, err := io.ReadFull(conn, cp[:]); err != nil || cp[0] != 0x01 {
					return
				}
				port := int(binary.BigEndian.Uint16(cp[1:3]))
				var host string
				switch cp[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x02:
					var dl [1]byte
					if _, err := io.ReadFull(conn, dl[:]); err != nil {
						return
					}
					dom := make([]byte, int(dl[0]))
					if _, err := io.ReadFull(conn, dom); err != nil {
						return
					}
					host = string(dom)
				case 0x03:
					var ip [16]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				default:
					return
				}
				_ = conn.SetDeadline(time.Time{})

				targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
				mu.Lock()
				seenTargets = append(seenTargets, targetAddr)
				mu.Unlock()

				dialAddr, ok := routeTarget(targetAddr)
				if !ok {
					return
				}
				up, err := net.DialTimeout("tcp", dialAddr, 3*time.Second)
				if err != nil {
					return
				}
				defer up.Close()

				if _, err := conn.Write([]byte{0x00, 0x00}); err != nil {
					return
				}
				hits.Add(1)
				pipeProxyBidirectional(conn, up)
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	return port, &hits, &seenTargets, &mu, func() {
		_ = ln.Close()
		<-done
		wg.Wait()
	}
}

// startBlackholeSOCKS5Trap completes SOCKS5 greeting + CONNECT cleanly, records target,
// reads initial client bytes if any, and immediately closes with EOF to test roundtrip healing.
func startBlackholeSOCKS5Trap(t *testing.T) (int, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole socks5: %v", err)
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
				if _, err := io.ReadFull(conn, make([]byte, int(greet[1]))); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				switch req[3] {
				case 0x01:
					_, _ = io.ReadFull(conn, make([]byte, 4))
				case 0x03:
					var lb [1]byte
					_, _ = io.ReadFull(conn, lb[:])
					_, _ = io.ReadFull(conn, make([]byte, int(lb[0])))
				case 0x04:
					_, _ = io.ReadFull(conn, make([]byte, 16))
				default:
					return
				}
				_, _ = io.ReadFull(conn, make([]byte, 2))
				hits.Add(1)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				var peek [16]byte
				_, _ = conn.Read(peek[:])
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &hits, func() {
		_ = ln.Close()
		<-done
	}
}

func startRouteFilteredSOCKS5Server(
	t *testing.T,
	routeTarget func(targetAddr string) (string, bool),
) (int, *atomic.Int32, *[]string, *sync.Mutex, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5 server: %v", err)
	}
	var hits atomic.Int32
	var mu sync.Mutex
	var targets []string
	var wg sync.WaitGroup
	done := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 {
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, int(greet[1]))); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[1] != 0x01 {
					return
				}
				var host string
				switch reqHdr[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x03:
					var lb [1]byte
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					dom := make([]byte, int(lb[0]))
					if _, err := io.ReadFull(conn, dom); err != nil {
						return
					}
					host = string(dom)
				case 0x04:
					var ip [16]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				default:
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
					return
				}
				targetAddr := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:]))))
				mu.Lock()
				targets = append(targets, targetAddr)
				mu.Unlock()

				dialAddr, ok := routeTarget(targetAddr)
				if !ok {
					_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				up, err := net.DialTimeout("tcp", dialAddr, 3*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				hits.Add(1)
				if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				pipeProxyBidirectional(conn, up)
			}(c)
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port, &hits, &targets, &mu, func() {
		_ = ln.Close()
		<-done
		wg.Wait()
	}
}

func TestRouterE2E_ProxyChainAndFailover(t *testing.T) {
	dir := setupStressRouterEnv(t)

	// Real deterministic 64 KB payloads verified end-to-end via SHA-256.
	httpPayload := bytes.Repeat([]byte("EWWONET-HTTP-E2E-PAYLOAD-0123456789ABCDEF|"), 1500)
	httpSum := sha256.Sum256(httpPayload)
	httpsPayload := bytes.Repeat([]byte("EWWONET-HTTPS-CONNECT-TLS-INTEGRITY-987654|"), 1500)
	httpsSum := sha256.Sum256(httpsPayload)

	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Body-SHA256", hex.EncodeToString(httpSum[:]))
		w.Header().Set("X-Target-Path", r.URL.Path)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(httpPayload)
	}))
	defer httpTarget.Close()

	httpsTarget, certPool := startRealTLSHTTPTarget(t,
		[]string{"chatgpt.com", "api.ipify.org", "example.com"},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Body-SHA256", hex.EncodeToString(httpsSum[:]))
			w.Header().Set("X-Target-Host", r.Host)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(httpsPayload)
		}),
	)

	routeFn := func(targetAddr string) (string, bool) {
		h, p, err := net.SplitHostPort(targetAddr)
		if err != nil {
			return "", false
		}
		switch {
		case strings.EqualFold(h, "api.ipify.org") && p == "80":
			return httpTarget.Listener.Addr().String(), true
		case (strings.EqualFold(h, "chatgpt.com") || strings.EqualFold(h, "api.ipify.org")) && p == "443":
			return httpsTarget.Listener.Addr().String(), true
		default:
			return "", false
		}
	}

	t.Run("ClosedPrimaryToTrojanTLSSecondary", func(t *testing.T) {
		trojanPass := "trojan-e2e-secret"
		trojanPort, trojanHits, seenTargets, targetsMu, stopTrojan := startRealTrojanTLSProxyServer(t, trojanPass, "trojan.e2e.local", routeFn)
		defer stopTrojan()

		deadPort := getUnusedTestPort(t)
		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			{
				ID:          "dead_de_primary",
				Protocol:    "trojan",
				Host:        "127.0.0.1",
				Port:        deadPort,
				Password:    trojanPass,
				SNI:         "trojan.e2e.local",
				Security:    "tls",
				CountryCode: "DE",
				IsAlive:     true,
				E2EVerified: true,
				PingMs:      4,
				RawURL:      fmt.Sprintf("trojan://%s@127.0.0.1:%d?security=tls&sni=trojan.e2e.local&allowInsecure=1", trojanPass, deadPort),
			},
			{
				ID:          "live_nl_trojan",
				Protocol:    "trojan",
				Host:        "127.0.0.1",
				Port:        trojanPort,
				Password:    trojanPass,
				SNI:         "trojan.e2e.local",
				Security:    "tls",
				CountryCode: "NL",
				IsAlive:     true,
				E2EVerified: true,
				PingMs:      25,
				RawURL:      fmt.Sprintf("trojan://%s@127.0.0.1:%d?security=tls&sni=trojan.e2e.local&allowInsecure=1", trojanPass, trojanPort),
			},
		})
		if best := pm.SelectBestNode("AUTO"); best == nil || best.ID != "dead_de_primary" {
			t.Fatalf("expected dead_de_primary initially active, got %+v", best)
		}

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

		proxyURL, err := url.Parse("http://" + rtr.Addr())
		if err != nil {
			t.Fatalf("parse proxy URL: %v", err)
		}
		client := &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				DisableKeepAlives: true,
				TLSClientConfig: &tls.Config{
					RootCAs:    certPool,
					MinVersion: tls.VersionTLS12,
				},
			},
		}

		// 1. Plain HTTP GET through local HTTP proxy -> failover from dead DE -> healthy Trojan-TLS NL -> real HTTP server.
		respHTTP, err := client.Get("http://api.ipify.org/e2e-plain-get")
		if err != nil {
			t.Fatalf("HTTP GET via router proxy failed: %v", err)
		}
		bodyHTTP, readErr := io.ReadAll(respHTTP.Body)
		_ = respHTTP.Body.Close()
		if readErr != nil || respHTTP.StatusCode != http.StatusOK {
			t.Fatalf("HTTP GET status=%d err=%v", respHTTP.StatusCode, readErr)
		}
		if !bytes.Equal(bodyHTTP, httpPayload) || respHTTP.Header.Get("X-Body-SHA256") != hex.EncodeToString(httpSum[:]) {
			t.Fatalf("HTTP GET body integrity mismatch: len=%d want=%d header=%q", len(bodyHTTP), len(httpPayload), respHTTP.Header.Get("X-Body-SHA256"))
		}

		// 2. HTTPS CONNECT TLS through local HTTP proxy -> real TLS verification -> Trojan-TLS NL -> real TLS target.
		respHTTPS, err := client.Get("https://chatgpt.com/e2e-tls-connect")
		if err != nil {
			t.Fatalf("HTTPS CONNECT GET via router proxy failed: %v", err)
		}
		bodyHTTPS, readErr := io.ReadAll(respHTTPS.Body)
		_ = respHTTPS.Body.Close()
		if readErr != nil || respHTTPS.StatusCode != http.StatusOK {
			t.Fatalf("HTTPS GET status=%d err=%v", respHTTPS.StatusCode, readErr)
		}
		if !bytes.Equal(bodyHTTPS, httpsPayload) || respHTTPS.Header.Get("X-Body-SHA256") != hex.EncodeToString(httpsSum[:]) {
			t.Fatalf("HTTPS GET body integrity mismatch: len=%d want=%d header=%q", len(bodyHTTPS), len(httpsPayload), respHTTPS.Header.Get("X-Body-SHA256"))
		}

		if trojanHits.Load() < 2 {
			t.Fatalf("expected >= 2 connections handled by Trojan-TLS secondary, got %d", trojanHits.Load())
		}
		targetsMu.Lock()
		gotTargets := append([]string(nil), *seenTargets...)
		targetsMu.Unlock()
		if len(gotTargets) < 2 {
			t.Fatalf("expected Trojan backend to see both targets, got %v", gotTargets)
		}
		active := pm.GetActiveNode()
		if active == nil || active.ID != "live_nl_trojan" {
			t.Fatalf("expected active node rotated to live_nl_trojan, got %+v", active)
		}
	})

	t.Run("BlackholeFirstRoundtripPrimaryToVLESSTLSSecondary", func(t *testing.T) {
		vlessUUID := "11111111-2222-3333-4444-555555555555"
		vlessPort, vlessHits, _, _, stopVLESS := startRealVLESSTLSProxyServer(t, vlessUUID, "vless.e2e.local", routeFn)
		defer stopVLESS()

		trapPort, trapHits, stopTrap := startBlackholeSOCKS5Trap(t)
		defer stopTrap()

		pm := manager.NewManager(DialPhysicalOrDirect)
		pm.SetNodes([]harvester.ProxyNode{
			{
				ID:          "trap_fr_blackhole",
				Protocol:    "socks5",
				Host:        "127.0.0.1",
				Port:        trapPort,
				CountryCode: "FR",
				IsAlive:     true,
				E2EVerified: true,
				PingMs:      3,
			},
			{
				ID:          "live_us_vless_tls",
				Protocol:    "vless",
				Host:        "127.0.0.1",
				Port:        vlessPort,
				UUID:        vlessUUID,
				Transport:   "tcp",
				Security:    "tls",
				SNI:         "vless.e2e.local",
				CountryCode: "US",
				IsAlive:     true,
				E2EVerified: true,
				PingMs:      28,
				RawURL:      fmt.Sprintf("vless://%s@127.0.0.1:%d?security=tls&sni=vless.e2e.local&allowInsecure=1", vlessUUID, vlessPort),
			},
		})
		if best := pm.SelectBestNode("AUTO"); best == nil || best.ID != "trap_fr_blackhole" {
			t.Fatalf("expected trap_fr_blackhole initially active, got %+v", best)
		}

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

		proxyURL, _ := url.Parse("http://" + rtr.Addr())
		client := &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				DisableKeepAlives: true,
				TLSClientConfig: &tls.Config{
					RootCAs:    certPool,
					MinVersion: tls.VersionTLS12,
				},
			},
		}

		// Plain HTTP GET hits blackhole trap first -> overseasFirstWriteConn heals & replays onto VLESS-TLS secondary!
		resp1, err := client.Get("http://api.ipify.org/heal-http")
		if err != nil {
			t.Fatalf("HTTP GET blackhole failover failed: %v", err)
		}
		b1, _ := io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK || !bytes.Equal(b1, httpPayload) {
			t.Fatalf("HTTP GET blackhole integrity failure: status=%d len=%d", resp1.StatusCode, len(b1))
		}

		// HTTPS CONNECT hits healed active node VLESS-TLS secondary cleanly!
		resp2, err := client.Get("https://chatgpt.com/heal-tls")
		if err != nil {
			t.Fatalf("HTTPS CONNECT via healed VLESS-TLS failed: %v", err)
		}
		b2, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK || !bytes.Equal(b2, httpsPayload) {
			t.Fatalf("HTTPS CONNECT integrity failure: status=%d len=%d", resp2.StatusCode, len(b2))
		}

		if trapHits.Load() < 1 {
			t.Fatalf("expected blackhole trap to be dialed at least once before failover, got %d", trapHits.Load())
		}
		if vlessHits.Load() < 2 {
			t.Fatalf("expected VLESS-TLS secondary to serve >= 2 healed requests, got %d", vlessHits.Load())
		}
		active := pm.GetActiveNode()
		if active == nil || active.ID != "live_us_vless_tls" {
			t.Fatalf("expected active node rotated to live_us_vless_tls, got %+v", active)
		}
	})
}

func TestRouterE2E_AntigravityIsolationUnderConcurrency(t *testing.T) {
	dir := setupStressRouterEnv(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.AIRouting = true
		c.SelectedCountry = "HK" // General traffic allowed on HK; Antigravity MUST reject HK and RU/BY/CN!
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	agDomains := []string{
		"generativelanguage.googleapis.com",
		"aicode.googleapis.com",
		"gemini.google.com",
		"daily-cloudcode-pa.googleapis.com",
	}
	browserDomains := []string{
		"chatgpt.com",
		"claude.ai",
		"api.ipify.org",
	}
	allSANs := append(append([]string(nil), agDomains...), browserDomains...)

	tlsTarget, certPool := startRealTLSHTTPTarget(t, allSANs, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"host":%q,"path":%q}`, r.Host, r.URL.Path)
	}))
	targetAddr := tlsTarget.Listener.Addr().String()

	// Trap backends for banned countries (RU, BY, CN): any connection to these is a fatal isolation breach.
	ruPort, ruHits, _, _, stopRU := startRouteFilteredSOCKS5Server(t, func(string) (string, bool) { return targetAddr, true })
	defer stopRU()
	byPort, byHits, _, _, stopBY := startRouteFilteredSOCKS5Server(t, func(string) (string, bool) { return targetAddr, true })
	defer stopBY()
	cnPort, cnHits, _, _, stopCN := startRouteFilteredSOCKS5Server(t, func(string) (string, bool) { return targetAddr, true })
	defer stopCN()

	// HK backend permits general browser/non-AG traffic, rejects & counts any Antigravity bleed.
	var hkAntigravityBleed atomic.Int32
	hkPort, hkHits, _, _, stopHK := startRouteFilteredSOCKS5Server(t, func(dst string) (string, bool) {
		h, _, _ := net.SplitHostPort(dst)
		if isAntigravityDomain(h) {
			hkAntigravityBleed.Add(1)
			return "", false
		}
		return targetAddr, true
	})
	defer stopHK()

	// Failing primary US Antigravity node forces rotation onto healthy DE / NL nodes.
	deadUSPort := getUnusedTestPort(t)
	dePort, deHits, deTargets, deMu, stopDE := startRealTrojanTLSProxyServer(t, "ag-de-pass", "de.ag.local", func(string) (string, bool) {
		return targetAddr, true
	})
	defer stopDE()
	nlPort, nlHits, nlTargets, nlMu, stopNL := startRealTrojanTLSProxyServer(t, "ag-nl-pass", "nl.ag.local", func(string) (string, bool) {
		return targetAddr, true
	})
	defer stopNL()

	trueFlag := true
	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		// Inject banned RU/BY/CN nodes to verify SetNodes strips them immediately.
		{ID: "banned_ru", Protocol: "socks5", Host: "127.0.0.1", Port: ruPort, CountryCode: "RU", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 1},
		{ID: "banned_by", Protocol: "socks5", Host: "127.0.0.1", Port: byPort, CountryCode: "BY", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 1},
		{ID: "banned_cn", Protocol: "socks5", Host: "127.0.0.1", Port: cnPort, CountryCode: "CN", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 1},
		{ID: "hk_browser", Protocol: "socks5", Host: "127.0.0.1", Port: hkPort, CountryCode: "HK", IsAlive: true, E2EVerified: true, PingMs: 4},
		{ID: "us_ag_dead", Protocol: "socks5", Host: "127.0.0.1", Port: deadUSPort, CountryCode: "US", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 5},
		{ID: "de_ag_live", Protocol: "trojan", Host: "127.0.0.1", Port: dePort, Password: "ag-de-pass", SNI: "de.ag.local", Security: "tls", CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 22, RawURL: fmt.Sprintf("trojan://ag-de-pass@127.0.0.1:%d?security=tls&sni=de.ag.local&allowInsecure=1", dePort)},
		{ID: "nl_ag_live", Protocol: "trojan", Host: "127.0.0.1", Port: nlPort, Password: "ag-nl-pass", SNI: "nl.ag.local", Security: "tls", CountryCode: "NL", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 30, RawURL: fmt.Sprintf("trojan://ag-nl-pass@127.0.0.1:%d?security=tls&sni=nl.ag.local&allowInsecure=1", nlPort)},
	})
	for _, n := range pm.GetNodes() {
		if config.IsCountryBanned(n.CountryCode) {
			t.Fatalf("banned country node leaked into pool: %+v", n)
		}
	}
	pm.SelectBestNode("HK")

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

	proxyURL, _ := url.Parse("http://" + rtr.Addr())

	const workers = 20
	const itersPerWorker = 4
	var wg sync.WaitGroup
	errCh := make(chan error, workers*itersPerWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			client := &http.Client{
				Timeout: 10 * time.Second,
				Transport: &http.Transport{
					Proxy:             http.ProxyURL(proxyURL),
					DisableKeepAlives: true,
					TLSClientConfig: &tls.Config{
						RootCAs:    certPool,
						MinVersion: tls.VersionTLS12,
					},
				},
			}
			isAGWorker := workerID%2 == 0
			for iter := 0; iter < itersPerWorker; iter++ {
				if isAGWorker {
					dom := agDomains[(workerID+iter)%len(agDomains)]
					resp, err := client.Get(fmt.Sprintf("https://%s/v1/ag?w=%d&i=%d", dom, workerID, iter))
					if err != nil {
						errCh <- fmt.Errorf("AG worker %d/%d (%s): %w", workerID, iter, dom, err)
						continue
					}
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), dom) {
						errCh <- fmt.Errorf("AG worker %d/%d (%s) bad resp status=%d body=%q", workerID, iter, dom, resp.StatusCode, string(body))
					}
				} else {
					dom := browserDomains[(workerID+iter)%len(browserDomains)]
					resp, err := client.Get(fmt.Sprintf("https://%s/browser?w=%d&i=%d", dom, workerID, iter))
					if err != nil {
						errCh <- fmt.Errorf("browser worker %d/%d (%s): %w", workerID, iter, dom, err)
						continue
					}
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), dom) {
						errCh <- fmt.Errorf("browser worker %d/%d (%s) bad resp status=%d body=%q", workerID, iter, dom, resp.StatusCode, string(body))
					}
				}
			}
		}(w)
	}

	// Simultaneously attempt banned node additions to verify concurrent pool isolation.
	stopMutate := make(chan struct{})
	var mutateWG sync.WaitGroup
	mutateWG.Add(1)
	go func() {
		defer mutateWG.Done()
		for {
			select {
			case <-stopMutate:
				return
			default:
				pm.AddCustomNodes([]harvester.ProxyNode{
					{ID: "late_ru", Protocol: "socks5", Host: "127.0.0.1", Port: ruPort, CountryCode: "RU", IsAlive: true, E2EVerified: true, AIVerified: true},
					{ID: "late_cn", Protocol: "socks5", Host: "127.0.0.1", Port: cnPort, CountryCode: "CN", IsAlive: true, E2EVerified: true, AIVerified: true},
				})
				time.Sleep(15 * time.Millisecond)
			}
		}
	}()

	wg.Wait()
	close(stopMutate)
	mutateWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent isolation failure: %v", err)
	}
	if ruHits.Load() != 0 || byHits.Load() != 0 || cnHits.Load() != 0 {
		t.Fatalf("CRITICAL: traffic bled into banned countries! ru=%d by=%d cn=%d", ruHits.Load(), byHits.Load(), cnHits.Load())
	}
	if hkAntigravityBleed.Load() != 0 {
		t.Fatalf("CRITICAL: Antigravity domain bled into HK node %d times", hkAntigravityBleed.Load())
	}
	if hkHits.Load() == 0 {
		t.Fatalf("expected general browser traffic to use HK under SelectedCountry=HK, got hkHits=0")
	}
	totalAGHits := deHits.Load() + nlHits.Load()
	if totalAGHits < (workers/2)*itersPerWorker {
		t.Fatalf("expected >= %d Antigravity requests handled by DE/NL, got %d (de=%d nl=%d)",
			(workers/2)*itersPerWorker, totalAGHits, deHits.Load(), nlHits.Load())
	}

	deMu.Lock()
	nlMu.Lock()
	for _, dst := range append(append([]string(nil), *deTargets...), *nlTargets...) {
		h, _, _ := net.SplitHostPort(dst)
		if !isAntigravityDomain(h) && h != "chatgpt.com" && h != "claude.ai" && h != "api.ipify.org" {
			nlMu.Unlock()
			deMu.Unlock()
			t.Fatalf("unexpected target seen on AG node: %s", dst)
		}
	}
	nlMu.Unlock()
	deMu.Unlock()

	// Verify strict failure when only HK + banned countries remain (never fall back to HK or RU/BY/CN!).
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "banned_ru_only", Protocol: "socks5", Host: "127.0.0.1", Port: ruPort, CountryCode: "RU", IsAlive: true, E2EVerified: true, AIVerified: true},
		{ID: "hk_only", Protocol: "socks5", Host: "127.0.0.1", Port: hkPort, CountryCode: "HK", IsAlive: true, E2EVerified: true},
	})
	pm.SelectBestNode("HK")
	if _, _, err := pm.DialOverseasForAntigravity(ctx, "generativelanguage.googleapis.com:443", "generativelanguage.googleapis.com"); err == nil {
		t.Fatal("expected DialOverseasForAntigravity to fail when only HK/RU nodes exist")
	}
	if ruHits.Load() != 0 || hkAntigravityBleed.Load() != 0 {
		t.Fatalf("bleed detected during negative isolation check: ru=%d hkAG=%d", ruHits.Load(), hkAntigravityBleed.Load())
	}
}

func TestRouterAndManager_HeavyConcurrencyStress(t *testing.T) {
	dir := setupStressRouterEnv(t)

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "stress-ok")
	}))
	defer httpTarget.Close()

	socksPort, _, _, _, stopSocks := startRouteFilteredSOCKS5Server(t, func(targetAddr string) (string, bool) {
		if strings.HasSuffix(targetAddr, ":80") {
			return httpTarget.Listener.Addr().String(), true
		}
		return echoAddr, true
	})
	defer stopSocks()

	trueFlag := true
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	rtr.StrategyPool().SetIntervalsForTest(10 * time.Minute)
	rtr.DNSHealth().SetIntervalsForTest(10*time.Minute, 10*time.Minute, 10*time.Minute)

	baseGoroutines := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer rtr.Stop()

	seedPool := func(offset int) []harvester.ProxyNode {
		return []harvester.ProxyNode{
			{ID: fmt.Sprintf("de_%d", offset), Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "DE", IsAlive: true, E2EVerified: true, AIVerified: true, CFClean: &trueFlag, PingMs: 15 + (offset % 20)},
			{ID: fmt.Sprintf("nl_%d", offset), Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "NL", IsAlive: true, E2EVerified: true, CFClean: &trueFlag, PingMs: 25 + (offset % 20)},
			{ID: fmt.Sprintf("us_%d", offset), Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "US", IsAlive: true, BrowserVerified: true, PingMs: 40},
			{ID: "ru_must_drop", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort, CountryCode: "RU", IsAlive: true, E2EVerified: true, PingMs: 1},
		}
	}
	pm.SetNodes(seedPool(0))
	pm.SelectBestNode("AUTO")

	const totalWorkers = 50
	const stressDuration = 2500 * time.Millisecond
	stopAt := time.Now().Add(stressDuration)

	var panicCount atomic.Int32
	var invariantErrMu sync.Mutex
	var invariantErr error
	recordInvariantErr := func(err error) {
		invariantErrMu.Lock()
		if invariantErr == nil {
			invariantErr = err
		}
		invariantErrMu.Unlock()
	}

	proxyAddr := rtr.Addr()
	if proxyAddr == "" {
		t.Fatal("expected non-empty rtr.Addr()")
	}
	proxyURL, _ := url.Parse("http://" + proxyAddr)

	var wg sync.WaitGroup
	for i := 0; i < totalWorkers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					panicCount.Add(1)
					recordInvariantErr(fmt.Errorf("worker %d panicked: %v", id, rec))
				}
			}()

			httpClient := &http.Client{
				Timeout: 3 * time.Second,
				Transport: &http.Transport{
					Proxy:             http.ProxyURL(proxyURL),
					DisableKeepAlives: true,
				},
			}

			step := 0
			for time.Now().Before(stopAt) {
				step++
				switch id % 5 {
				case 0:
					// Pool replacements and merges
					nodes := seedPool((id*31 + step) % 7)
					switch step % 4 {
					case 0:
						pm.SetNodes(nodes)
					case 1:
						pm.SwitchPool(nodes)
					case 2:
						pm.SafeMergePool(nodes)
					case 3:
						pm.SelectBestNode("AUTO")
					}
				case 1:
					// Custom node add/remove & rotation
					custID := fmt.Sprintf("custom_fi_%d_%d", id, step%3)
					customNode := harvester.ProxyNode{
						ID:          custID,
						Protocol:    "socks5",
						Host:        "127.0.0.1",
						Port:        socksPort,
						CountryCode: "FI",
						IsAlive:     true,
						SourceURL:   "custom",
						RawURL:      fmt.Sprintf("socks5://127.0.0.1:%d#%s", socksPort, custID),
					}
					pm.AddCustomNodes([]harvester.ProxyNode{customNode})
					if step%2 == 0 {
						pm.RemoveCustomNode(custID)
					} else {
						pm.RotateNode(fmt.Sprintf("us_%d", step%7))
					}
				case 2:
					// Readiness & pool invariants check
					b, a := pm.ReadinessCounts()
					if a < 0 || b < 0 || a > b {
						recordInvariantErr(fmt.Errorf("readiness invariant violated: browser=%d ai=%d", b, a))
						return
					}
					rb, ra := rtr.GetReadinessCounts()
					if ra < 0 || rb < 0 || ra > rb {
						recordInvariantErr(fmt.Errorf("router readiness invariant violated: browser=%d ai=%d", rb, ra))
						return
					}
					for _, n := range pm.GetNodes() {
						if config.IsCountryBanned(n.CountryCode) {
							recordInvariantErr(fmt.Errorf("banned country %s leaked into pool", n.CountryCode))
							return
						}
					}
					if act := pm.GetActiveNode(); act != nil && config.IsCountryBanned(act.CountryCode) {
						recordInvariantErr(fmt.Errorf("banned country %s leaked into activeNode", act.CountryCode))
						return
					}
				case 3:
					// Router state & telemetry queries
					_ = rtr.Addr()
					_, _, _, _ = rtr.GetWarmupState()
					_, _, _, _, _, _ = rtr.GetAutonomyStats()
					_, _ = rtr.GetSpeedStats()
					_, _, _ = rtr.GetYouTubeStats()
					_ = pm.GetTopCountries()
					_, _, _ = pm.CapabilitySummary()
				case 4:
					// Real proxy traffic (direct LAN HTTP GET + CONNECT echo)
					if step%2 == 0 {
						resp, err := httpClient.Get(httpTarget.URL + "/ping")
						if err == nil {
							_, _ = io.Copy(io.Discard, resp.Body)
							_ = resp.Body.Close()
						}
					} else {
						conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
						if err == nil {
							_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
							_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)
							br := bufio.NewReader(conn)
							if resp, rErr := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); rErr == nil {
								_ = resp.Body.Close()
								if resp.StatusCode == http.StatusOK {
									_, _ = io.WriteString(conn, "stress")
									var buf [6]byte
									_, _ = io.ReadFull(br, buf[:])
								}
							}
							_ = conn.Close()
						}
					}
				}
				runtime.Gosched()
			}
		}(i)
	}

	doneWait := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneWait)
	}()

	select {
	case <-doneWait:
	case <-time.After(15 * time.Second):
		t.Fatal("concurrency stress test deadlocked (timed out waiting for 50 workers)")
	}

	if panicCount.Load() != 0 {
		t.Fatalf("observed %d panics during concurrency stress test (first: %v)", panicCount.Load(), invariantErr)
	}
	if invariantErr != nil {
		t.Fatalf("invariant violation during concurrency stress test: %v", invariantErr)
	}

	// Clean Stop() and goroutine leak check.
	if err := rtr.Stop(); err != nil {
		t.Fatalf("rtr.Stop failed: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			break
		}
		runtime.Gosched()
		time.Sleep(25 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+4 {
		t.Fatalf("goroutine leak after heavy concurrency stress Stop(): before=%d after=%d", baseGoroutines, after)
	}
}

// TestRouterStartCtxCancelDoesNotDeadlock verifies that canceling the context passed to Router.Start(ctx)
// cleanly shuts down the router without self-deadlocking in r.wg.Wait().
func TestRouterStartCtxCancelDoesNotDeadlock(t *testing.T) {
	dir := setupStressRouterEnv(t)
	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, dir)
	rtr.SetListenAddr("127.0.0.1:0")
	rtr.StrategyPool().SetIntervalsForTest(10 * time.Minute)
	rtr.DNSHealth().SetIntervalsForTest(10*time.Minute, 10*time.Minute, 10*time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}

	// Cancel ctx directly BEFORE calling rtr.Stop() and allow the Start(ctx) watcher goroutine
	// to run first — it must not self-deadlock on r.wg.Wait() inside r.Stop()!
	cancel()
	time.Sleep(100 * time.Millisecond)

	stopped := make(chan error, 1)
	go func() {
		stopped <- rtr.Stop()
	}()

	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("rtr.Stop after ctx cancel returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DEADLOCK: Router.Start(ctx) watcher self-deadlocked in r.Stop() -> r.wg.Wait() when ctx was canceled")
	}
}
