package router

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/amneziawg"
	"ewwonet/internal/protocols/manager"
	"ewwonet/internal/protocols/masque"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
)

type deadlineRecordingConn struct {
	net.Conn
	mu            sync.Mutex
	readDeadlines []time.Time
}

func (c *deadlineRecordingConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadlines = append(c.readDeadlines, t)
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func TestShouldBypassAndroidForeignQUIC443ForOS_AndTunBypassWithUDPRelay(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.YouTubeDesync = true
		c.DirectApps = []string{"qbittorrent.exe", "com.example.direct"}
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}
	cfg := config.Get()

	cases := []struct {
		name   string
		goos   string
		dst    string
		domain string
		app    string
		cfg    config.AppConfig
		want   bool
	}{
		{name: "windows_never_bypasses", goos: "windows", dst: "104.18.32.47:443", domain: "ewwonet.ewwo.workers.dev", app: "chrome.exe", cfg: cfg, want: false},
		{name: "android_workers_dev", goos: "android", dst: "104.18.32.47:443", domain: "ewwonet.ewwo.workers.dev", app: "com.android.chrome", cfg: cfg, want: true},
		{name: "android_qwen_webview", goos: "android", dst: "47.246.1.10:443", domain: "chat.qwen.ai", app: "com.google.android.webview", cfg: cfg, want: true},
		{name: "android_gms", goos: "android", dst: "142.250.74.10:443", domain: "android.googleapis.com", app: "com.google.android.gms", cfg: cfg, want: true},
		{name: "android_numbuster", goos: "android", dst: "93.184.216.34:443", domain: "api.numbuster.com", app: "com.numbuster.android", cfg: cfg, want: true},
		{name: "android_raw_foreign_ip", goos: "android", dst: "1.1.1.1:443", domain: "", app: "com.android.chrome", cfg: cfg, want: true},
		{name: "android_tun_fake_ip", goos: "android", dst: "198.18.0.55:443", domain: "", app: "com.android.chrome", cfg: cfg, want: true},
		{name: "android_non_443", goos: "android", dst: "1.1.1.1:8443", domain: "example.com", app: "com.android.chrome", cfg: cfg, want: false},
		{name: "android_master_off", goos: "android", dst: "1.1.1.1:443", domain: "example.com", app: "com.android.chrome", cfg: func() config.AppConfig { c := cfg; c.MasterEnabled = false; return c }(), want: false},
		{name: "android_overseas_off", goos: "android", dst: "1.1.1.1:443", domain: "example.com", app: "com.android.chrome", cfg: func() config.AppConfig { c := cfg; c.OverseasEnabled = false; return c }(), want: false},
		{name: "android_lan_ip", goos: "android", dst: "192.168.1.5:443", domain: "", app: "com.android.chrome", cfg: cfg, want: false},
		{name: "android_loopback_ip", goos: "android", dst: "127.0.0.1:443", domain: "", app: "com.android.chrome", cfg: cfg, want: false},
		{name: "android_ru_domain", goos: "android", dst: "77.88.55.242:443", domain: "ya.ru", app: "com.android.chrome", cfg: cfg, want: false},
		{name: "android_raw_ru_ip", goos: "android", dst: "77.88.55.242:443", domain: "", app: "com.android.chrome", cfg: cfg, want: false},
		{name: "android_connectivity_check", goos: "android", dst: "142.250.74.10:443", domain: "connectivitycheck.android.com", app: "com.android.chrome", cfg: cfg, want: false},
		{name: "android_direct_game", goos: "android", dst: "52.1.2.3:443", domain: "gpassport.pnsofficial.com", app: "com.game.app", cfg: cfg, want: false},
		{name: "android_zenno", goos: "android", dst: "185.1.2.3:443", domain: "auth.zp.zenno.services", app: "com.android.chrome", cfg: cfg, want: false},
		{name: "android_direct_app", goos: "android", dst: "1.1.1.1:443", domain: "example.com", app: "com.example.direct", cfg: cfg, want: false},
		{name: "android_self_process", goos: "android", dst: "1.1.1.1:443", domain: "example.com", app: "ewwonet_core", cfg: cfg, want: false},
	}

	for _, tc := range cases {
		if got := shouldBypassAndroidForeignQUIC443ForOS(tc.goos, tc.dst, tc.domain, tc.app, tc.cfg); got != tc.want {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	// Even when a working UDP relay node exists, Android TUN bypasses foreign UDP:443 for TCP fallback,
	// whereas Windows keeps general foreign UDP:443 enabled.
	trueFlag := true
	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{
		{ID: "de_udp_relay", Protocol: "vless", Host: "198.51.100.30", Port: 443, CountryCode: "DE", IsAlive: true, E2EVerified: true, UDPSupported: &trueFlag, PingMs: 30, SpeedMbps: 25},
	})
	rtr := NewRouter(pm, nil, nil, dir)
	if !rtr.hasWorkingOverseasUDPRelay() {
		t.Fatal("expected hasWorkingOverseasUDPRelay() == true")
	}

	if !rtr.tunShouldBypassUDPForAppForOS("android", "104.18.32.47:443", "ewwonet.ewwo.workers.dev", "com.android.chrome") {
		t.Fatal("expected Android workers.dev QUIC UDP:443 bypassed even with UDP relay")
	}
	if !rtr.tunShouldBypassUDPForAppForOS("android", "93.184.216.34:443", "api.numbuster.com", "com.numbuster.android") {
		t.Fatal("expected Android NumBuster QUIC UDP:443 bypassed even with UDP relay")
	}
	if rtr.tunShouldBypassUDPForAppForOS("android", "77.88.55.242:443", "", "com.android.chrome") {
		t.Fatal("expected raw Russian IPv4 NOT bypassed on Android")
	}
	if rtr.tunShouldBypassUDPForAppForOS("windows", "93.184.216.34:443", "example.com", "chrome.exe") {
		t.Fatal("expected Windows general foreign QUIC UDP:443 NOT bypassed")
	}
}

func TestPostHandshakeReadTimeoutForTarget_WireDeadlines(t *testing.T) {
	if overseasPostHandshakeReadTimeout != 6*time.Second {
		t.Fatalf("overseasPostHandshakeReadTimeout = %v, want 6s", overseasPostHandshakeReadTimeout)
	}
	if got := postHandshakeReadTimeoutForTarget("chat.qwen.ai", "com.android.chrome"); got != 180*time.Second {
		t.Fatalf("postHandshakeReadTimeoutForTarget(chat.qwen.ai) = %v, want 180s", got)
	}
	if got := postHandshakeReadTimeoutForTarget("passport.qwen.ai", ""); got != 180*time.Second {
		t.Fatalf("postHandshakeReadTimeoutForTarget(passport.qwen.ai) = %v, want 180s", got)
	}
	if got := postHandshakeReadTimeoutForTarget("dashscope-intl.aliyuncs.com", ""); got != 180*time.Second {
		t.Fatalf("postHandshakeReadTimeoutForTarget(dashscope) = %v, want 180s", got)
	}
	for _, h := range []string{"alogus.umeng.com", "alogsus.umeng.com", "umeng.com", "ecs.aliyun.com", "oss.aliyuncs.com", "cdn.alicdn.com", "qwen-api.example.com", "daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "jetski-webchannel.googleapis.com"} {
		if got := postHandshakeReadTimeoutForTarget(h, ""); got != 180*time.Second {
			t.Fatalf("postHandshakeReadTimeoutForTarget(%s) = %v, want 180s", h, got)
		}
	}
	if got := postHandshakeReadTimeoutForTarget("1.2.3.4", "com.qwen.app"); got != 180*time.Second {
		t.Fatalf("postHandshakeReadTimeoutForTarget(com.qwen.app) = %v, want 180s", got)
	}
	if got := postHandshakeReadTimeoutForTarget("104.18.32.47", "Cursor.exe"); got != 180*time.Second {
		t.Fatalf("postHandshakeReadTimeoutForTarget(Cursor.exe) = %v, want 180s", got)
	}
	if got := postHandshakeReadTimeoutForTarget("104.18.32.47", "language_server.exe"); got != 180*time.Second {
		t.Fatalf("postHandshakeReadTimeoutForTarget(language_server.exe) = %v, want 180s", got)
	}
	if got := postHandshakeReadTimeoutForTarget("www.youtube.com", "chrome.exe"); got != 6*time.Second {
		t.Fatalf("postHandshakeReadTimeoutForTarget(youtube) = %v, want 6s", got)
	}
	if got := postHandshakeReadTimeoutForTarget("example.com", "chrome.exe"); got != 6*time.Second {
		t.Fatalf("postHandshakeReadTimeoutForTarget(example.com) = %v, want 6s", got)
	}

	// Verify real socket deadline armed by overseasFirstWriteConn after TLS ServerHello + app request.
	checkArmedDeadline := func(targetLabel, appName string, wantMin, wantMax time.Duration) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			defer c.Close()
			buf := make([]byte, 512)
			_, _ = c.Read(buf) // ClientHello
			_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00})
			_, _ = c.Read(buf) // App HTTP/TLS request
			_, _ = c.Write([]byte("OK"))
		}()

		rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		recConn := &deadlineRecordingConn{Conn: rawConn}
		oc := newOverseasFirstWriteConn(recConn, nil, ln.Addr().String(), targetLabel, nil, false)
		oc.appName = appName
		defer oc.Close()

		hello := desync.GenerateFakeClientHello(targetLabel)
		if _, err := oc.Write(hello); err != nil {
			t.Fatalf("write hello: %v", err)
		}
		resp := make([]byte, 64)
		if _, err := oc.Read(resp); err != nil {
			t.Fatalf("read ServerHello: %v", err)
		}
		beforePost := time.Now()
		if _, err := oc.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
			t.Fatalf("write post-handshake request: %v", err)
		}
		_, _ = oc.Read(resp)
		<-srvDone

		recConn.mu.Lock()
		defer recConn.mu.Unlock()
		var armed time.Duration
		found := false
		for _, dl := range recConn.readDeadlines {
			if dl.IsZero() {
				continue
			}
			d := dl.Sub(beforePost)
			if d >= 5*time.Second {
				armed = d
				found = true
			}
		}
		if !found || armed < wantMin || armed > wantMax {
			t.Fatalf("%s (%s): armed post-handshake deadline=%v (found=%v), want in [%v, %v]",
				targetLabel, appName, armed, found, wantMin, wantMax)
		}
	}

	checkArmedDeadline("chat.qwen.ai", "com.android.chrome", 178*time.Second, 182*time.Second)
	checkArmedDeadline("alogus.umeng.com", "com.qwen.app", 178*time.Second, 182*time.Second)
	checkArmedDeadline("daily-cloudcode-pa.googleapis.com", "language_server.exe", 178*time.Second, 182*time.Second)
	checkArmedDeadline("example.com", "chrome.exe", 4500*time.Millisecond, 7500*time.Millisecond)
}

func TestDialOverseasForTarget_CloudflareWorkersSkipsMASQUEAheadOfNonCDN(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.YouTubeDesync = true
		c.SelectedCountry = "AUTO"
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	const testSNI = "consumer-masque.cloudflareclient.com"
	cert, rootCAs := generateRouterTestCert(t, testSNI)
	leafParsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	spkiB64 := base64.StdEncoding.EncodeToString(leafParsed.RawSubjectPublicKeyInfo)

	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"cf-masque-order","token":"tok","config":{"peers":[{"public_key":"`+spkiB64+`","endpoint":{"v4":"127.0.0.1:443","ports":[443]}}],"interface":{"addresses":{"v4":"172.16.0.88"}}}}`)
	}))
	defer regSrv.Close()

	srvTLS := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequestClientCert,
	})
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", srvTLS, &quic.Config{
		EnableDatagrams: true,
		Allow0RTT:       true,
		MaxIdleTimeout:  15 * time.Second,
	})
	if err != nil {
		t.Fatalf("quic.ListenAddrEarly: %v", err)
	}

	const connectIPMTU = 1280
	const connectIPPktOff = 16
	var masqueTCPAccepts atomic.Int32
	var h3WG sync.WaitGroup
	h3Srv := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto != "connect-ip" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tunSrv, tnetSrv, sErr := amneziawg.CreateNetTUN(
				[]netip.Addr{netip.MustParseAddr("198.51.100.60")},
				[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
				connectIPMTU,
			)
			if sErr != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			echoLn, lErr := tnetSrv.ListenTCPAddrPort(netip.MustParseAddrPort("198.51.100.60:443"))
			if lErr != nil {
				_ = tunSrv.Close()
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			str, stErr := w.(http3.HTTPStreamer).HTTPStream()
			if stErr != nil {
				_ = echoLn.Close()
				_ = tunSrv.Close()
				return
			}
			_, _ = str.Write(masque.BuildAddressAssignCapsule(0, netip.MustParsePrefix("172.16.0.10/32")))

			h3WG.Add(1)
			defer h3WG.Done()
			defer func() {
				_ = echoLn.Close()
				_ = tunSrv.Close()
				_ = str.Close()
			}()

			go func() {
				for {
					c, aErr := echoLn.Accept()
					if aErr != nil {
						return
					}
					masqueTCPAccepts.Add(1)
					go func(cn net.Conn) {
						defer cn.Close()
						_, _ = io.Copy(cn, cn)
					}(c)
				}
			}()
			go func() {
				buf := make([]byte, connectIPPktOff+connectIPMTU+256)
				sizes := make([]int, 1)
				for {
					n, rErr := tunSrv.Read([][]byte{buf}, sizes, connectIPPktOff)
					if rErr != nil {
						return
					}
					if n < 1 || sizes[0] <= 0 {
						continue
					}
					dg := make([]byte, 1+sizes[0])
					dg[0] = 0x00
					copy(dg[1:], buf[connectIPPktOff:connectIPPktOff+sizes[0]])
					if sErr := str.SendDatagram(dg); sErr != nil {
						return
					}
				}
			}()
			writeBuf := make([]byte, connectIPPktOff+65536)
			for {
				dg, rErr := str.ReceiveDatagram(r.Context())
				if rErr != nil {
					return
				}
				ctxID, off, pErr := quicvarint.Parse(dg)
				if pErr != nil || ctxID != 0 {
					continue
				}
				ipPkt := dg[off:]
				copy(writeBuf[connectIPPktOff:], ipPkt)
				_, _ = tunSrv.Write([][]byte{writeBuf[:connectIPPktOff+len(ipPkt)]}, connectIPPktOff)
			}
		}),
	}
	srvDone := make(chan error, 1)
	go func() { srvDone <- h3Srv.ServeListener(ln) }()
	defer func() {
		_ = ln.Close()
		_ = h3Srv.Close()
		h3WG.Wait()
		select {
		case <-srvDone:
		case <-time.After(2 * time.Second):
		}
	}()

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()
	socksPort, recordedTargets, recMu, stopSocks := startRecordingLoopbackSOCKS5Backend(t, echoAddr)
	defer stopSocks()

	loopbackDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host != "127.0.0.1" && host != "::1" && host != "localhost" {
			return nil, errors.New("offline test dialer")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	pm := manager.NewManager(loopbackDial)
	pm.SetNodes([]harvester.ProxyNode{
		{
			ID: "de_non_cdn", Protocol: "socks5", Host: "127.0.0.1", Port: socksPort,
			CountryCode: "DE", EgressASN: "AS24940 Hetzner", IsAlive: true, E2EVerified: true, SpeedMbps: 20.0, PingMs: 120,
		},
	})
	pm.SelectBestNode("AUTO")

	rtr := NewRouter(pm, nil, nil, dir)
	regPool := x509.NewCertPool()
	regPool.AddCert(regSrv.Certificate())
	rtr.MASQUE().SetEndpointsForTest(ln.Addr().String(), regSrv.URL+"/v0a2158/reg", testSNI, rootCAs)
	rtr.MASQUE().SetHTTPClient(&http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: regPool},
		},
	})
	rtr.MASQUE().SetPhysicalBinders(
		loopbackDial,
		func(ctx context.Context, network string) (net.PacketConn, error) {
			return net.ListenPacket(network, "127.0.0.1:0")
		},
		func(ctx context.Context, host string) ([]net.IP, error) {
			if strings.Contains(strings.ToLower(host), "workers.dev") {
				return []net.IP{net.ParseIP("198.51.100.60")}, nil
			}
			return nil, errors.New("offline dns")
		},
		nil,
	)

	probeCtx, probeCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer probeCancel()
	if _, err := rtr.MASQUE().Probe(probeCtx); err != nil {
		t.Fatalf("MASQUE Probe: %v", err)
	}

	// Make ToolMASQUE rank #1 on ChannelGeneral in channelSelector.
	rtr.ChannelSelector().RecordSuccess(ChannelGeneral, ToolMASQUE, 5, 100, 100)
	rtr.ChannelSelector().RecordSuccess(ChannelGeneral, ToolTier0Proxy, 120, 20, 20)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Cloudflare Workers target MUST skip ToolMASQUE first-choice and route through non-CDN SOCKS5.
	c1, n1, err := rtr.dialOverseasForTargetForOS(ctx, "android", echoAddr, "ewwonet.ewwo.workers.dev", "com.android.chrome")
	if err != nil {
		t.Fatalf("dialOverseasForTargetForOS(workers.dev) failed: %v", err)
	}
	assertEchoRoundtrip(t, c1, "workers-non-cdn")
	_ = c1.Close()
	if n1 == nil || n1.ID != "de_non_cdn" {
		t.Fatalf("expected non-CDN node de_non_cdn, got %+v", n1)
	}
	if masqueTCPAccepts.Load() != 0 {
		t.Fatalf("expected ToolMASQUE NOT picked ahead of non-CDN node for workers.dev, accepts=%d", masqueTCPAccepts.Load())
	}
	recMu.Lock()
	if len(*recordedTargets) != 1 {
		t.Fatalf("expected 1 SOCKS5 hit, got %v", *recordedTargets)
	}
	recMu.Unlock()

	// 2. When regular non-CDN SOCKS5 fails, ToolMASQUE remains available strictly as fallback.
	stopSocks()
	c2, n2, err2 := rtr.dialOverseasForTargetForOS(ctx, "android", "198.51.100.60:443", "ewwonet.ewwo.workers.dev", "com.android.chrome")
	if err2 != nil {
		t.Fatalf("expected MASQUE fallback when regular non-CDN nodes fail, got err=%v", err2)
	}
	assertEchoRoundtrip(t, c2, "workers-masque-fallback")
	_ = c2.Close()
	if n2 == nil || n2.Protocol != "masque" || masqueTCPAccepts.Load() == 0 {
		t.Fatalf("expected masque fallback node after regular non-CDN failed, got node=%+v accepts=%d", n2, masqueTCPAccepts.Load())
	}
}

func TestAndroidGoogleSignIn_UnifiesGMSAndWebViewOAuthExitIP(t *testing.T) {
	dir := setupIsolatedRouterConfig(t)
	if err := config.Update(func(c *config.AppConfig) {
		c.MasterEnabled = true
		c.OverseasEnabled = true
		c.SelectedCountry = "AUTO"
	}); err != nil {
		t.Fatalf("config.Update: %v", err)
	}

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	s1Port, s1Targets, s1Mu, stopS1 := startRecordingLoopbackSOCKS5Backend(t, echoAddr)
	defer stopS1()
	s2Port, s2Targets, s2Mu, stopS2 := startRecordingLoopbackSOCKS5Backend(t, echoAddr)
	defer stopS2()

	node1 := harvester.ProxyNode{
		ID: "de_oauth_1", Protocol: "socks5", Host: "127.0.0.1", Port: s1Port,
		CountryCode: "DE", IsAlive: true, E2EVerified: true, PingMs: 15, SpeedMbps: 25.0,
	}
	node2 := harvester.ProxyNode{
		ID: "nl_oauth_2", Protocol: "socks5", Host: "127.0.0.1", Port: s2Port,
		CountryCode: "NL", IsAlive: true, E2EVerified: true, PingMs: 20, SpeedMbps: 20.0,
	}

	pm := manager.NewManager(DialPhysicalOrDirect)
	pm.SetNodes([]harvester.ProxyNode{node1, node2})
	pm.SetActiveNode(&node1)

	rtr := NewRouter(pm, nil, nil, dir)

	// Verify cross-node hedge suppression on Android for GMS/OAuth companion hosts.
	if !rtr.shouldDisableCrossNodeHedgeForOAuthForOS("android", "android.clients.google.com", "com.google.android.gms", false) {
		t.Fatal("expected hedge disabled for Android GMS companion host")
	}
	if !rtr.shouldDisableCrossNodeHedgeForOAuthForOS("android", "cryptauth-pa.googleapis.com", "com.google.android.gms", false) {
		t.Fatal("expected hedge disabled for Android cryptauth companion host")
	}
	if rtr.shouldDisableCrossNodeHedgeForOAuthForOS("windows", "cryptauth-pa.googleapis.com", "", false) {
		t.Fatal("expected Windows not to treat Android GMS companion host as Android OAuth pin without active pin")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Android accounts.google.com falls back to general node1 and pins it for 10m.
	cAcc, usedAcc, errAcc := rtr.dialOverseasForTargetForOS(ctx, "android", echoAddr, "accounts.google.com", "com.android.chrome")
	if errAcc != nil || usedAcc == nil || usedAcc.ID != node1.ID {
		t.Fatalf("accounts.google.com expected %s, got node=%+v err=%v", node1.ID, usedAcc, errAcc)
	}
	assertEchoRoundtrip(t, cAcc, "webview-oauth")
	_ = cAcc.Close()

	// Flip activeNode to node2 to prove GMS companion hosts stay pinned to node1 (single IP!).
	pm.SetActiveNode(&node2)

	gmsHosts := []string{
		"android.clients.google.com",
		"android.googleapis.com",
		"cryptauth-pa.googleapis.com",
		"people-pa.googleapis.com",
		"identitytoolkit.googleapis.com",
		"securetoken.googleapis.com",
		"firebaseinstallations.googleapis.com",
		"oauth2.googleapis.com",
		"play.googleapis.com",
		"play.google.com",
		"oauthaccountmanager.googleapis.com",
		"www.googleapis.com",
		"apis.google.com",
		"clientservices.googleapis.com",
		"www.gstatic.com",
	}
	for _, host := range gmsHosts {
		if !shouldShareAndroidGoogleOAuthPinForOS("android", host) {
			t.Fatalf("expected shouldShareAndroidGoogleOAuthPinForOS(android, %q) == true", host)
		}
		if shouldShareAndroidGoogleOAuthPinForOS("windows", host) {
			t.Fatalf("expected shouldShareAndroidGoogleOAuthPinForOS(windows, %q) == false", host)
		}
		cGMS, usedGMS, errGMS := rtr.dialOverseasForTargetForOS(ctx, "android", echoAddr, host, "com.google.android.gms")
		if errGMS != nil {
			t.Fatalf("dialOverseasForTargetForOS(%s) failed: %v", host, errGMS)
		}
		assertEchoRoundtrip(t, cGMS, "gms-"+host)
		_ = cGMS.Close()
		if usedGMS == nil || usedGMS.ID != node1.ID {
			t.Fatalf("expected %s to share OAuth pinned node %s, got %+v", host, node1.ID, usedGMS)
		}
	}

	s1Mu.Lock()
	s1Count := len(*s1Targets)
	s1Mu.Unlock()
	s2Mu.Lock()
	s2Count := len(*s2Targets)
	s2Mu.Unlock()
	if s1Count != 1+len(gmsHosts) || s2Count != 0 {
		t.Fatalf("expected all Android OAuth + GMS requests on node1 (s1=%d s2=%d)", s1Count, s2Count)
	}

	// 2. If pinned node1 dies, GMS never fail-closes: seamlessly falls back to node2 and updates pin.
	stopS1()
	cFailover, usedFailover, errFailover := rtr.dialOverseasForTargetForOS(ctx, "android", echoAddr, "android.clients.google.com", "com.google.android.gms")
	if errFailover != nil {
		t.Fatalf("expected GMS seamless failover when pinned node dies, got err=%v", errFailover)
	}
	assertEchoRoundtrip(t, cFailover, "gms-failover")
	_ = cFailover.Close()
	if usedFailover == nil || usedFailover.ID != node2.ID {
		t.Fatalf("expected GMS failover onto %s, got %+v", node2.ID, usedFailover)
	}
	if gotPin := pm.PinnedAntigravityOAuthNodeKey(); gotPin != manager.NodeKey(node2) {
		t.Fatalf("expected pin updated to %s after failover, got %q", manager.NodeKey(node2), gotPin)
	}
}
