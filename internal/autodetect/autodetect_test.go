package autodetect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols/manager"
)

func setupAutodetectEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if _, err := config.Load(filepath.Join(dir, "ewwonet_config.json")); err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := kb.Init(filepath.Join(dir, "knowledge_base.json")); err != nil {
		t.Fatalf("kb.Init: %v", err)
	}
}

func startLocalSOCKS5ToTarget(t *testing.T, upstreamAddr string) (int, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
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
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, hdr[1])); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[1] != 0x01 {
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

				up, err := net.DialTimeout("tcp", upstreamAddr, 2*time.Second)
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

	return ln.Addr().(*net.TCPAddr).Port, &hits, func() {
		_ = ln.Close()
		<-done
	}
}

func buildCertPool(srvs ...*httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, s := range srvs {
		if s != nil && s.Certificate() != nil {
			pool.AddCert(s.Certificate())
		}
	}
	return pool
}

func TestClassifyHTTPResponse(t *testing.T) {
	t.Run("HTTP 451 geo block", func(t *testing.T) {
		cls := ClassifyHTTPResponse(http.StatusUnavailableForLegalReasons, nil, "https://example.com/", []byte("Unavailable for legal reasons"))
		if cls.Verdict != VerdictGeoBlocked || cls.Reason != "geo_451" {
			t.Fatalf("got %+v, want geo_blocked/geo_451", cls)
		}
	})

	t.Run("Cloudflare CF-Mitigated challenge 403", func(t *testing.T) {
		h := http.Header{}
		h.Set("Server", "cloudflare")
		h.Set("CF-Mitigated", "challenge")
		cls := ClassifyHTTPResponse(http.StatusForbidden, h, "https://example.com/", []byte("<title>Just a moment...</title>"))
		if cls.Verdict != VerdictAntiBot || cls.Reason != "antibot_cf" {
			t.Fatalf("got %+v, want anti_bot/antibot_cf", cls)
		}
	})

	t.Run("Cloudflare JS challenge 200", func(t *testing.T) {
		h := http.Header{}
		h.Set("Server", "cloudflare")
		body := []byte(`<html><script src="/cdn-cgi/challenge-platform/h/g/orchestrate"></script><div id="cf-browser-verification">Checking your browser</div></html>`)
		cls := ClassifyHTTPResponse(http.StatusOK, h, "https://example.com/", body)
		if cls.Verdict != VerdictAntiBot || cls.Reason != "antibot_cf" {
			t.Fatalf("got %+v, want anti_bot/antibot_cf", cls)
		}
	})

	t.Run("Normal 403 login page anti-false-positive", func(t *testing.T) {
		h := http.Header{}
		h.Set("Server", "cloudflare")
		cls := ClassifyHTTPResponse(http.StatusForbidden, h, "https://example.com/login", []byte("Please sign in with OAuth to view your dashboard."))
		if cls.Verdict != VerdictAccessible || cls.Reason != "direct_ok" {
			t.Fatalf("got %+v, want accessible/direct_ok", cls)
		}
	})

	t.Run("Geo block body 403 and redirect", func(t *testing.T) {
		cls := ClassifyHTTPResponse(http.StatusForbidden, nil, "https://example.com/", []byte("Sorry, this service is not available in your country."))
		if cls.Verdict != VerdictGeoBlocked || cls.Reason != "geo_403" {
			t.Fatalf("got %+v, want geo_blocked/geo_403", cls)
		}

		clsRedir := ClassifyHTTPResponse(http.StatusOK, nil, "https://example.com/geo-block", []byte("Unavailable"))
		if clsRedir.Verdict != VerdictGeoBlocked || clsRedir.Reason != "geo_redirect" {
			t.Fatalf("got %+v, want geo_blocked/geo_redirect", clsRedir)
		}
	})

	t.Run("Russian DPI block stub page", func(t *testing.T) {
		body := []byte("Доступ к информационному ресурсу ограничен на основании ФЗ. Подробнее: eais.rkn.gov.ru")
		cls := ClassifyHTTPResponse(http.StatusOK, nil, "http://warning.rt.ru/", body)
		if cls.Verdict != VerdictDPIBlockPage || cls.Reason != "dpi_block_page" {
			t.Fatalf("got %+v, want dpi_block_page", cls)
		}
	})

	t.Run("Normal 200 OK", func(t *testing.T) {
		h := http.Header{}
		h.Set("Server", "cloudflare")
		cls := ClassifyHTTPResponse(http.StatusOK, h, "https://example.com/", []byte("<html><body>Hello world</body></html>"))
		if cls.Verdict != VerdictAccessible || cls.Reason != "direct_ok" {
			t.Fatalf("got %+v, want accessible/direct_ok", cls)
		}
	})
}

func TestDetector_ProbeLadder_GeoRejectCountry1BindCountry2(t *testing.T) {
	setupAutodetectEnv(t)

	// 1. Direct server returns geo-403.
	directSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "This service is not available in your country.")
	}))
	defer directSrv.Close()

	// 2. Country-1 (DE) overseas server hits Cloudflare anti-bot challenge.
	cfSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("CF-Mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<title>Just a moment...</title><div id='cf-browser-verification'></div>")
	}))
	defer cfSrv.Close()

	// 3. Country-2 (NL) overseas server returns clean 200 OK.
	cleanSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<html><body>Clean Overseas Response</body></html>")
	}))
	defer cleanSrv.Close()

	dePort, deHits, stopDE := startLocalSOCKS5ToTarget(t, cfSrv.Listener.Addr().String())
	defer stopDE()
	nlPort, nlHits, stopNL := startLocalSOCKS5ToTarget(t, cleanSrv.Listener.Addr().String())
	defer stopNL()

	pm := manager.NewManager(nil)
	nodeDE := harvester.ProxyNode{
		ID:          "node_de_cf",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        dePort,
		CountryCode: "DE",
		IsAlive:     true,
		PingMs:      10,
	}
	nodeNL := harvester.ProxyNode{
		ID:          "node_nl_clean",
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        nlPort,
		CountryCode: "NL",
		IsAlive:     true,
		PingMs:      25,
	}
	pm.SetNodes([]harvester.ProxyNode{nodeDE, nodeNL})
	pm.SelectBestNode("AUTO")

	det := NewDetector(Config{
		PM:          pm,
		ProbeScheme: "https",
		RootCAs:     buildCertPool(directSrv, cfSrv, cleanSrv),
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "example.com:") {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, directSrv.Listener.Addr().String())
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
		},
	})
	defer det.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	report := det.ProbeDomainNow(ctx, "example.com")
	if report.Policy != "overseas" {
		t.Fatalf("expected policy=overseas, got %+v", report)
	}
	if report.ExitCountry != "NL" {
		t.Fatalf("expected exit_country=NL, got %+v", report)
	}
	if report.StickyNodeID != manager.NodeKey(nodeNL) {
		t.Fatalf("expected sticky_node_id=%s, got %s", manager.NodeKey(nodeNL), report.StickyNodeID)
	}
	if report.TestedNodes != 2 {
		t.Fatalf("expected tested_nodes=2, got %d", report.TestedNodes)
	}
	if report.DirectMs <= 0 || report.OverseasMs <= 0 {
		t.Fatalf("expected real positive DirectMs and OverseasMs, got %+v", report)
	}
	if deHits.Load() < 1 || nlHits.Load() < 1 {
		t.Fatalf("expected both SOCKS5 backends to be hit, got de=%d nl=%d", deHits.Load(), nlHits.Load())
	}

	stickyID, excluded := kb.GetPreferredNodeForDomain("example.com")
	if stickyID != manager.NodeKey(nodeNL) {
		t.Fatalf("KB sticky node = %q, want %q", stickyID, manager.NodeKey(nodeNL))
	}
	if !excluded[manager.NodeKey(nodeDE)] {
		t.Fatalf("expected %s to be marked rejected in KB, excluded=%v", manager.NodeKey(nodeDE), excluded)
	}
	if kb.CountAutoDetected() != 1 {
		t.Fatalf("CountAutoDetected = %d, want 1", kb.CountAutoDetected())
	}
}

func TestDetector_ProbeDirectOK(t *testing.T) {
	setupAutodetectEnv(t)

	directSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "Direct accessible site")
	}))
	defer directSrv.Close()

	det := NewDetector(Config{
		ProbeScheme: "https",
		RootCAs:     buildCertPool(directSrv),
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, directSrv.Listener.Addr().String())
		},
	})
	defer det.Stop()

	report := det.ProbeDomainNow(context.Background(), "example.com")
	if report.Policy != "direct" || report.ProbeReason != "direct_ok" {
		t.Fatalf("expected policy=direct/direct_ok, got %+v", report)
	}
	if report.DirectMs <= 0 {
		t.Fatalf("expected positive DirectMs, got %d", report.DirectMs)
	}

	rec, ok := kb.Lookup("example.com")
	if !ok || rec.RoutingPolicy != "direct" || rec.OptimalParams["auto_detected"] != "true" {
		t.Fatalf("unexpected KB record: ok=%v rec=%+v", ok, rec)
	}
}

func TestDetector_SmartDNSStep(t *testing.T) {
	setupAutodetectEnv(t)

	directBlockedSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "Not available in your country")
	}))
	defer directBlockedSrv.Close()

	smartOKSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "SmartDNS unlocked content")
	}))
	defer smartOKSrv.Close()

	_, smartPort, _ := net.SplitHostPort(smartOKSrv.Listener.Addr().String())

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

	smartDNS := dns.NewDoHClient(nil)
	smartDNS.SetEndpoints([]string{dohSrv.URL})

	det := NewDetector(Config{
		SmartDNS:    smartDNS,
		ProbeScheme: "https",
		RootCAs:     buildCertPool(directBlockedSrv, smartOKSrv),
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "198.51.100.1:") {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, smartOKSrv.Listener.Addr().String())
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, directBlockedSrv.Listener.Addr().String())
		},
	})
	defer det.Stop()

	report := det.ProbeDomainNow(context.Background(), "example.com:"+smartPort)
	if report.Policy != "smartdns" || report.ProbeReason != "smartdns_ok" {
		t.Fatalf("expected smartdns/smartdns_ok, got %+v", report)
	}
	if report.SmartDNSMs <= 0 {
		t.Fatalf("expected positive SmartDNSMs, got %+v", report)
	}
}

func TestDetector_ObserveAndStopZeroLeaks(t *testing.T) {
	setupAutodetectEnv(t)

	var probeStarted atomic.Bool
	blockCh := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeStarted.Store(true)
		select {
		case <-r.Context().Done():
			return
		case <-blockCh:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	defer close(blockCh)

	det := NewDetector(Config{
		ProbeScheme: "https",
		RootCAs:     buildCertPool(srv),
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})

	// Ignored domains should never enter inFlight.
	det.ObserveDomainAsync("", 443)
	det.ObserveDomainAsync("127.0.0.1", 443)
	det.ObserveDomainAsync("localhost", 443)
	det.ObserveDomainAsync("ya.ru", 443)
	det.ObserveDomainAsync("youtube.com", 443)
	det.ObserveDomainAsync("rr1.googlevideo.com", 443)

	det.mu.Lock()
	if len(det.inFlight) != 0 {
		det.mu.Unlock()
		t.Fatalf("expected 0 inFlight for ignored domains, got %d", len(det.inFlight))
	}
	det.mu.Unlock()

	// Eligible foreign domain enters background probe and is cancelled cleanly by Stop().
	det.ObserveDomainAsync("example.com", 443)
	deadline := time.Now().Add(2 * time.Second)
	for !probeStarted.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !probeStarted.Load() {
		t.Fatal("expected background probe to start")
	}

	stopDone := make(chan struct{})
	go func() {
		det.Stop()
		close(stopDone)
	}()

	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Detector.Stop() did not finish cleanly")
	}

	det.mu.Lock()
	remaining := len(det.inFlight)
	det.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 inFlight probes after Stop(), got %d", remaining)
	}
}

func TestDetector_DesyncFallbackStep(t *testing.T) {
	setupAutodetectEnv(t)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "Healed via Desync")
	}))
	defer srv.Close()

	det := NewDetector(Config{
		ProbeScheme: "https",
		RootCAs:     buildCertPool(srv),
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("simulated TCP reset by DPI")
		},
		DesyncDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	defer det.Stop()

	report := det.ProbeDomainNow(context.Background(), "example.com")
	if report.Policy != "desync" || report.ProbeReason != "dpi_desync" || report.DesyncMs <= 0 {
		t.Fatalf("expected desync/dpi_desync with DesyncMs>0, got %+v", report)
	}

	rec, ok := kb.Lookup("example.com")
	if !ok || rec.RoutingPolicy != "desync" || rec.OptimalParams["probe_reason"] != "dpi_desync" {
		t.Fatalf("unexpected KB record after desync probe: ok=%v rec=%+v", ok, rec)
	}
}

func TestDetector_AutoSmartDNSWithoutManualURL(t *testing.T) {
	setupAutodetectEnv(t)

	if err := config.Update(func(c *config.AppConfig) {
		c.AutoSmartDNS = true
		c.SmartDNSURL = ""
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	directBlockedSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "Not available in your country")
	}))
	defer directBlockedSrv.Close()

	smartOKSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "Auto SmartDNS unlocked content")
	}))
	defer smartOKSrv.Close()

	_, smartPort, _ := net.SplitHostPort(smartOKSrv.Listener.Addr().String())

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

	smartDNS := dns.NewDoHClient(nil)
	smartDNS.SetEndpoints([]string{dohSrv.URL})

	det := NewDetector(Config{
		SmartDNS:    smartDNS,
		ProbeScheme: "https",
		RootCAs:     buildCertPool(directBlockedSrv, smartOKSrv),
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "198.51.100.1:") {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, smartOKSrv.Listener.Addr().String())
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, directBlockedSrv.Listener.Addr().String())
		},
	})
	defer det.Stop()

	report := det.ProbeDomainNow(context.Background(), "auto-smart.example.com:"+smartPort)
	if report.Policy != "smartdns" || report.ProbeReason != "smartdns_ok" || report.SmartDNSMs <= 0 {
		t.Fatalf("expected smartdns/smartdns_ok with SmartDNSMs>0, got %+v", report)
	}
	rec, ok := kb.Lookup("auto-smart.example.com")
	if !ok || rec.RoutingPolicy != "smartdns" || rec.ConnectionMethod != "smartdns" ||
		rec.OptimalParams["auto_detected"] != "true" || rec.OptimalParams["probe_reason"] != "smartdns_ok" {
		t.Fatalf("unexpected KB record after auto-smartdns probe: ok=%v rec=%+v", ok, rec)
	}
}

func TestClassifierRejectsBlockingHTTPStatusesAndSmartDNSAllIPsPort80(t *testing.T) {
	setupAutodetectEnv(t)

	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		cls := ClassifyHTTPResponse(status, nil, "https://blocked.example.com/", []byte("Access denied"))
		if cls.Verdict == VerdictAccessible {
			t.Fatalf("status %d must not classify as VerdictAccessible: %+v", status, cls)
		}
	}

	// Non-HTTP port (22 SSH) must be skipped by ObserveDomainAsync.
	detPortSkip := NewDetector(Config{
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			t.Fatalf("unexpected probe dial for non-HTTP port addr=%s", addr)
			return nil, errors.New("unexpected")
		},
	})
	detPortSkip.ObserveDomainAsync("ssh.example.com", 22)
	detPortSkip.Stop()

	// SmartDNS returning 2 IPs where first fails and second succeeds over HTTP port 80 must recover.
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "HTTP 80 OK")
	}))
	defer httpSrv.Close()

	// Build raw multi-A DNS response using miekg? No, pack two A RRs cleanly via custom response or reuse BuildDNSResponseA + second A answer.
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		baseResp, err := dns.BuildDNSResponseA(body, net.IPv4(198, 51, 100, 2), 60)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Increment ANCOUNT to 2 and append second A answer (pointer 0xc00c, type A=1, class IN=1, ttl=60, rdlen=4, 127.0.0.1).
		baseResp[7] = 2
		secondAns := []byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 198, 51, 100, 1}
		baseResp = append(baseResp, secondAns...)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(baseResp)
	}))
	defer dohSrv.Close()

	smartDNS := dns.NewDoHClient(nil)
	smartDNS.SetEndpoints([]string{dohSrv.URL})
	if err := config.Update(func(c *config.AppConfig) {
		c.AutoSmartDNS = true
		c.SmartDNSURL = dohSrv.URL
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	det := NewDetector(Config{
		SmartDNS:    smartDNS,
		ProbeScheme: "https",
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "198.51.100.2:") {
				return nil, errors.New("first smartdns IP unreachable")
			}
			if strings.HasPrefix(addr, "198.51.100.1:") {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, httpSrv.Listener.Addr().String())
			}
			return nil, errors.New("direct blocked")
		},
	})
	defer det.Stop()

	report := det.ProbeDomainNow(context.Background(), "http://port80.example.com:80")
	if report.Policy != "smartdns" || report.ProbeReason != "smartdns_ok" {
		t.Fatalf("expected SmartDNS fallback IP on http://:80 to succeed, got %+v", report)
	}
}

func TestAutoDetectMultiStrategyDesyncAndStrictAISkip(t *testing.T) {
	setupAutodetectEnv(t)

	// 1. When primary DesyncDial fails DPI bypass, Detector cycles ListDesyncDialers() and persists winning strategy.
	okSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "UNBLOCKED_BY_ALT_DESYNC")
	}))
	defer okSrv.Close()
	blkSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "Access restricted")
	}))
	defer blkSrv.Close()

	det := NewDetector(Config{
		ProbeScheme: "https",
		RootCAs:     buildCertPool(okSrv, blkSrv),
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("connection reset by peer")
		},
		DesyncDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, blkSrv.Listener.Addr().String())
		},
		ListDesyncDialers: func() []NamedDesyncDialer {
			return []NamedDesyncDialer{
				{
					Name: "alt-strat-bad",
					Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
						return nil, errors.New("alt1 reset")
					},
				},
				{
					Name: "TLSRec-SNI1B+FakeOOB",
					Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
						return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, okSrv.Listener.Addr().String())
					},
				},
			}
		},
	})
	defer det.Stop()

	rep := det.ProbeDomainNow(context.Background(), "example.com")
	if rep.Policy != "desync" || rep.DesyncStrategy != "TLSRec-SNI1B+FakeOOB" {
		t.Fatalf("expected desync via TLSRec-SNI1B+FakeOOB, got %+v", rep)
	}
	rec, ok := kb.Lookup("example.com")
	if !ok || rec.RoutingPolicy != "desync" || rec.OptimalParams["desync_strategy"] != "TLSRec-SNI1B+FakeOOB" {
		t.Fatalf("expected KB OptimalParams[desync_strategy]=TLSRec-SNI1B+FakeOOB, got ok=%v rec=%+v", ok, rec)
	}

	// 2. Strict AI domains (claude.ai, chatgpt.com) MUST skip Direct/Desync/SmartDNS completely and use Overseas!
	if err := config.Update(func(c *config.AppConfig) {
		c.OverseasEnabled = true
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	claudeKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "claude.ai"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"claude.ai"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &claudeKey.PublicKey, claudeKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	claudeCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	claudeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "CLAUDE_OVERSEAS_OK")
	}))
	claudeSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: claudeKey}},
	}
	claudeSrv.StartTLS()
	defer claudeSrv.Close()

	claudePool := x509.NewCertPool()
	claudePool.AddCert(claudeCert)

	s5Port, s5Hits, closeS5 := startLocalSOCKS5ToTarget(t, claudeSrv.Listener.Addr().String())
	defer closeS5()

	trueFlag := true
	pm := manager.NewManager(nil)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID: "de_claude_clean", Protocol: "socks5", Host: "127.0.0.1", Port: s5Port, CountryCode: "DE",
			IsAlive: true, E2EVerified: true, CFClean: &trueFlag, ClaudeClean: &trueFlag, PingMs: 40,
		},
	})
	var directCalls atomic.Int32
	detAI := NewDetector(Config{
		PM:          pm,
		ProbeScheme: "https",
		RootCAs:     claudePool,
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			directCalls.Add(1)
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, claudeSrv.Listener.Addr().String())
		},
	})
	defer detAI.Stop()

	aiRep := detAI.ProbeDomainNow(context.Background(), "claude.ai")
	if directCalls.Load() != 0 {
		t.Fatalf("expected 0 direct/SmartDNS dials for strict AI host claude.ai, got %d", directCalls.Load())
	}
	if s5Hits.Load() == 0 || aiRep.Policy != "overseas" || aiRep.StickyNodeID != "de_claude_clean" {
		t.Fatalf("expected claude.ai routed to overseas node de_claude_clean, got hits=%d rep=%+v", s5Hits.Load(), aiRep)
	}
}

func TestAutoDetectAntiFalse403UniformUpstreamDirect(t *testing.T) {
	setupAutodetectEnv(t)

	if isEligibleAutoDetectDomain("ztmslg-cdn.hwrescdn.com") || isEligibleAutoDetectDomain("gpassport.pnsofficial.com") {
		t.Fatal("direct game domains must be skipped by background AutoDetect")
	}

	// Simulate a CDN root (e.g. nginx serving assets at subpath) returning bare HTTP 403
	// identically to BOTH Direct and overseas exit nodes without geo-block phrases or anti-bot headers.
	cdn403Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<html><head><title>403 Forbidden</title></head><body><center>nginx</center></body></html>")
	}))
	defer cdn403Srv.Close()

	dePort, deHits, stopDE := startLocalSOCKS5ToTarget(t, cdn403Srv.Listener.Addr().String())
	defer stopDE()
	nlPort, nlHits, stopNL := startLocalSOCKS5ToTarget(t, cdn403Srv.Listener.Addr().String())
	defer stopNL()

	pm := manager.NewManager(nil)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_node", Protocol: "socks5", Host: "127.0.0.1", Port: dePort, CountryCode: "DE", IsAlive: true, PingMs: 40},
		{ID: "nl_node", Protocol: "socks5", Host: "127.0.0.1", Port: nlPort, CountryCode: "NL", IsAlive: true, PingMs: 50},
	})

	det := NewDetector(Config{
		PM:          pm,
		ProbeScheme: "https",
		RootCAs:     buildCertPool(cdn403Srv),
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, cdn403Srv.Listener.Addr().String())
		},
	})
	defer det.Stop()

	rep := det.ProbeDomainNow(context.Background(), "cdn-assets.example.com")
	if deHits.Load() == 0 && nlHits.Load() == 0 {
		t.Fatal("expected overseas nodes to confirm upstream bare 403")
	}
	if rep.Policy != "direct" || rep.ProbeReason != "direct_http_403_upstream" {
		t.Fatalf("expected uniform bare 403 across Direct+Overseas to classify direct/direct_http_403_upstream, got %+v", rep)
	}
	rec, ok := kb.Lookup("cdn-assets.example.com")
	_, excluded := det.getPreferredNode("cdn-assets.example.com")
	if !ok || rec.RoutingPolicy != "direct" || len(excluded) != 0 {
		t.Fatalf("expected KB direct record with zero smeared excluded nodes, got ok=%v rec=%+v excluded=%v", ok, rec, excluded)
	}
}
