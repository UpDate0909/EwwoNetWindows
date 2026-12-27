package masque

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"golang.org/x/crypto/curve25519"
)

func generateTestCertAndPool(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand.Int: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, pool
}

func generateTestX25519B64(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	var priv [32]byte
	if _, err := io.ReadFull(rand.Reader, priv[:]); err != nil {
		t.Fatalf("read random key: %v", err)
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("curve25519.X25519: %v", err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub)
}

func TestIsIsolatedFromWARP_RejectsAllAIAndGoogleAndLocalDomains(t *testing.T) {
	isolatedCases := []struct {
		name    string
		host    string
		appName string
	}{
		{name: "antigravity_domain", host: "antigravity.google"},
		{name: "antigravity_dev", host: "antigravity.dev"},
		{name: "antigravity_aicode", host: "aicode.googleapis.com"},
		{name: "antigravity_cloudcode", host: "daily-cloudcode-pa.googleapis.com"},
		{name: "antigravity_app", host: "discord.com", appName: "Antigravity.exe"},
		{name: "language_server_app", host: "discord.com", appName: "language_server_windows_x64.exe"},
		{name: "gemini", host: "gemini.google.com"},
		{name: "google_flow", host: "flow.google.com"},
		{name: "google_labs", host: "labs.google"},
		{name: "google_aistudio", host: "aistudio.google.com"},
		{name: "google_notebooklm", host: "notebooklm.google.com"},
		{name: "google_search", host: "www.google.com"},
		{name: "google_accounts", host: "accounts.google.com"},
		{name: "google_yt_accounts", host: "accounts.youtube.com"},
		{name: "claude_ai", host: "claude.ai"},
		{name: "claude_subdomain", host: "assets.claude.ai"},
		{name: "anthropic_com", host: "anthropic.com"},
		{name: "anthropic_api", host: "api.anthropic.com"},
		{name: "claude_app", host: "discord.com", appName: "Claude.exe"},
		{name: "chatgpt_com", host: "chatgpt.com"},
		{name: "chatgpt_sub", host: "ab.chatgpt.com"},
		{name: "openai_com", host: "openai.com"},
		{name: "openai_api", host: "api.openai.com"},
		{name: "oaistatic", host: "cdn.oaistatic.com"},
		{name: "oaiusercontent", host: "files.oaiusercontent.com"},
		{name: "chatgpt_app", host: "discord.com", appName: "ChatGPT.exe"},
		{name: "openai_app", host: "discord.com", appName: "openai-cli.exe"},
		{name: "codex_app", host: "discord.com", appName: "codex.exe"},
		{name: "russian_ya", host: "ya.ru"},
		{name: "russian_vk", host: "vk.com"},
		{name: "loopback_ipv4", host: "127.0.0.1"},
		{name: "lan_ipv4", host: "192.168.1.50"},
		{name: "localhost", host: "localhost"},
		{name: "direct_game", host: "37games.com"},
		{name: "connectivity_check", host: "msftconnecttest.com"},
	}

	for _, tc := range isolatedCases {
		if !IsIsolatedFromWARP(tc.host, tc.appName) {
			t.Fatalf("%s (%q, %q): expected IsIsolatedFromWARP=true, got false", tc.name, tc.host, tc.appName)
		}
	}

	allowedCases := []struct {
		host    string
		appName string
	}{
		{host: "youtube.com", appName: ""},
		{host: "www.youtube.com", appName: "chrome.exe"},
		{host: "googlevideo.com", appName: ""},
		{host: "discord.com", appName: "Discord.exe"},
		{host: "rutracker.org", appName: ""},
		{host: "1.1.1.1", appName: ""},
	}
	for _, tc := range allowedCases {
		if IsIsolatedFromWARP(tc.host, tc.appName) {
			t.Fatalf("expected (%q, %q) to be allowed (IsIsolatedFromWARP=false), got true", tc.host, tc.appName)
		}
	}

	// Verify Dial functions reject isolated domains BEFORE opening any socket.
	mgr := NewManager("")
	mgr.SetEndpointsForTest("127.0.0.1:1", "", DefaultMASQUESNI, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	for _, tc := range isolatedCases {
		hostPort := net.JoinHostPort(tc.host, "443")
		if _, err := mgr.DialConnectUDP(ctx, tc.host, tc.appName, hostPort); !errors.Is(err, ErrWARPIsolatedDomain) {
			t.Fatalf("Manager.DialConnectUDP(%q, %q): got %v, want ErrWARPIsolatedDomain", tc.host, tc.appName, err)
		}
		if _, err := mgr.Dial(ctx, tc.host, tc.appName, hostPort); !errors.Is(err, ErrWARPIsolatedDomain) {
			t.Fatalf("Manager.Dial(%q, %q): got %v, want ErrWARPIsolatedDomain", tc.host, tc.appName, err)
		}
		if _, err := DialUDP(ctx, "127.0.0.1:1", DefaultMASQUESNI, tc.host, tc.appName, hostPort, nil, nil); !errors.Is(err, ErrWARPIsolatedDomain) {
			t.Fatalf("DialUDP(%q, %q): got %v, want ErrWARPIsolatedDomain", tc.host, tc.appName, err)
		}
		if _, _, err := DialProxyConnectUDP(ctx, "127.0.0.1:1", DefaultMASQUESNI, tc.host, tc.appName, hostPort, nil, nil); !errors.Is(err, ErrWARPIsolatedDomain) {
			t.Fatalf("DialProxyConnectUDP(%q, %q): got %v, want ErrWARPIsolatedDomain", tc.host, tc.appName, err)
		}
	}

	mgr.SetProbeTargetForTest("www.google.com:443")
	if _, err := mgr.Probe(ctx); !errors.Is(err, ErrWARPIsolatedDomain) {
		t.Fatalf("Manager.Probe on isolated target: got %v, want ErrWARPIsolatedDomain", err)
	}
}

func TestRegisterIdentity_RealHTTPTLSAndPersistence(t *testing.T) {
	_, peerPubB64 := generateTestX25519B64(t)
	var seenReq atomic.Int32
	var receivedKey atomic.Value

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenReq.Add(1)
		if r.Method != http.MethodPost {
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
			t.Errorf("unexpected content-type %q", ct)
		}

		var body struct {
			Key       string `json:"key"`
			InstallID string `json:"install_id"`
			FCMToken  string `json:"fcm_token"`
			ToS       string `json:"tos"`
			Model     string `json:"model"`
			Type      string `json:"type"`
			Locale    string `json:"locale"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if body.Key == "" || body.ToS == "" || body.Model != "Windows" || body.Type != "Windows" || body.Locale != "en_US" {
			t.Errorf("unexpected registration payload: %+v", body)
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		spkiDER, err := base64.StdEncoding.DecodeString(body.Key)
		if err != nil {
			t.Errorf("base64 decode key: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pubAny, err := x509.ParsePKIXPublicKey(spkiDER)
		if err != nil {
			t.Errorf("ParsePKIXPublicKey: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ecPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() {
			t.Errorf("expected ECDSA P-256 public key, got %T", pubAny)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receivedKey.Store(body.Key)

		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"id":    "dev-warp-98765",
			"token": "tok-secret-abc",
			"account": map[string]any{
				"id":      "acct-111",
				"license": "lic-warp-plus-xyz",
			},
			"config": map[string]any{
				"peers": []map[string]any{
					{
						"public_key": peerPubB64,
						"endpoint": map[string]any{
							"v4":    "162.159.192.1:2408",
							"v6":    "[2606:4700:d0::a29f:c001]:2408",
							"ports": []int{500, 1701, 2408, 4500},
						},
					},
				},
				"interface": map[string]any{
					"addresses": map[string]any{
						"v4": "172.16.0.2",
						"v6": "2606:4700:110:8a2a::2",
					},
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	creds, err := RegisterIdentity(ctx, srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("RegisterIdentity: %v", err)
	}
	if seenReq.Load() != 1 {
		t.Fatalf("expected 1 registration request, got %d", seenReq.Load())
	}
	if creds.DeviceID != "dev-warp-98765" || creds.LicenseKey != "lic-warp-plus-xyz" || creds.Token != "tok-secret-abc" {
		t.Fatalf("unexpected credential metadata: %+v", creds)
	}
	if creds.PublicKey != receivedKey.Load().(string) {
		t.Fatalf("stored PublicKey mismatch")
	}
	if creds.EndpointV4 != "162.159.192.1" || creds.EndpointPort != 2408 {
		t.Fatalf("unexpected endpoint: %s:%d", creds.EndpointV4, creds.EndpointPort)
	}
	if creds.ClientIPv4 != "172.16.0.2" || creds.ClientIPv6 != "2606:4700:110:8a2a::2" {
		t.Fatalf("unexpected client addresses: v4=%q v6=%q", creds.ClientIPv4, creds.ClientIPv6)
	}

	// Verify X25519 private/public consistency.
	wgPriv, err := base64.StdEncoding.DecodeString(creds.WGPrivateKey)
	if err != nil || len(wgPriv) != 32 {
		t.Fatalf("invalid WGPrivateKey: err=%v len=%d", err, len(wgPriv))
	}
	wgPub, err := base64.StdEncoding.DecodeString(creds.WGPublicKey)
	if err != nil || len(wgPub) != 32 {
		t.Fatalf("invalid WGPublicKey: err=%v len=%d", err, len(wgPub))
	}
	derivedPub, err := curve25519.X25519(wgPriv, curve25519.Basepoint)
	if err != nil || !bytes.Equal(derivedPub, wgPub) {
		t.Fatalf("WGPublicKey does not match curve25519(WGPrivateKey)")
	}

	// Atomic SaveCredentials & LoadCredentials round-trip.
	dir := t.TempDir()
	credPath := filepath.Join(dir, "nested", "warp_credentials.json")
	if err := SaveCredentials(credPath, creds); err != nil {
		t.Fatalf("SaveCredentials: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(credPath))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "warp_credentials.json" {
		t.Fatalf("expected only warp_credentials.json after atomic save, got %+v", entries)
	}

	loaded, err := LoadCredentials(credPath)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if loaded != creds {
		t.Fatalf("loaded credentials differ:\n got: %+v\nwant: %+v", loaded, creds)
	}

	// Verify Manager auto-loads persisted credentials from disk without re-registering.
	mgr := NewManager(credPath)
	cached, ok := mgr.Credentials()
	if !ok || cached != creds {
		t.Fatalf("NewManager did not load credentials from disk: ok=%v cached=%+v", ok, cached)
	}
	node, err := mgr.BuildWarpPlusNode(ctx, "nl")
	if err != nil {
		t.Fatalf("Manager.BuildWarpPlusNode: %v", err)
	}
	if node.CountryCode != "NL" || node.Protocol != "amneziawg" {
		t.Fatalf("unexpected BuildWarpPlusNode result: %+v", node)
	}
	if seenReq.Load() != 1 {
		t.Fatalf("expected cached credentials to avoid extra HTTP request, got %d requests", seenReq.Load())
	}

	// Verify endpoint.v4 without inline port resolves via ports list and HTTP error status fails cleanly.
	altSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/err" {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("rate limited"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "dev-no-port",
			"token": "tok-2",
			"config": map[string]any{
				"peers": []map[string]any{
					{
						"public_key": peerPubB64,
						"endpoint": map[string]any{
							"v4":    "162.159.192.2",
							"ports": []int{500, 1701, 2408, 4500},
						},
					},
				},
				"interface": map[string]any{
					"addresses": map[string]any{
						"v4": "172.16.0.3",
					},
				},
			},
		})
	}))
	defer altSrv.Close()

	altCreds, err := RegisterIdentity(ctx, altSrv.Client(), altSrv.URL+"/ok")
	if err != nil {
		t.Fatalf("RegisterIdentity without inline port: %v", err)
	}
	if altCreds.EndpointV4 != "162.159.192.2" || altCreds.EndpointPort != 2408 {
		t.Fatalf("unexpected fallback endpoint: %s:%d", altCreds.EndpointV4, altCreds.EndpointPort)
	}
	if _, err := RegisterIdentity(ctx, altSrv.Client(), altSrv.URL+"/err"); err == nil {
		t.Fatalf("expected error on HTTP 429 registration response")
	}
}

func TestDialMASQUEConnectUDP_RealHTTP3LoopbackAndDatagramEcho(t *testing.T) {
	const testSNI = "consumer-masque.cloudflareclient.com"
	cert, rootCAs := generateTestCertAndPool(t, testSNI)

	serverTLS := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	serverQUIC := &quic.Config{
		EnableDatagrams: true,
		Allow0RTT:       true,
		MaxIdleTimeout:  15 * time.Second,
	}
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", serverTLS, serverQUIC)
	if err != nil {
		t.Fatalf("quic.ListenAddrEarly: %v", err)
	}

	var connectCount atomic.Int32
	var invalidRequests atomic.Int32
	var srvHandlersWG sync.WaitGroup

	h3Srv := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto != "connect-udp" ||
				!strings.HasPrefix(r.URL.Path, "/.well-known/masque/udp/") ||
				r.Header.Get("Capsule-Protocol") != "?1" {
				invalidRequests.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			connectCount.Add(1)
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)

			streamer, ok := w.(http3.HTTPStreamer)
			if !ok {
				t.Errorf("ResponseWriter does not implement http3.HTTPStreamer")
				return
			}
			str, err := streamer.HTTPStream()
			if err != nil {
				return
			}

			srvHandlersWG.Add(1)
			defer srvHandlersWG.Done()
			defer str.Close()

			for {
				dg, err := str.ReceiveDatagram(r.Context())
				if err != nil {
					return
				}
				ctxID, n, parseErr := quicvarint.Parse(dg)
				if parseErr != nil || ctxID != 0 {
					continue
				}
				echo := make([]byte, 0, 1+5+len(dg)-n)
				echo = append(echo, 0x00)
				echo = append(echo, []byte("ECHO:")...)
				echo = append(echo, dg[n:]...)
				// Send a non-zero context ID datagram first to ensure client skips non-UDP contexts cleanly.
				_ = str.SendDatagram([]byte{0x02, 0xde, 0xad, 0xbe, 0xef})
				if err := str.SendDatagram(echo); err != nil {
					return
				}
			}
		}),
	}

	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- h3Srv.ServeListener(ln)
	}()
	defer func() {
		_ = ln.Close()
		_ = h3Srv.Close()
		srvHandlersWG.Wait()
		select {
		case <-srvErrCh:
		case <-time.After(2 * time.Second):
			t.Errorf("http3.Server did not stop within timeout")
		}
	}()

	endpointAddr := ln.Addr().String()
	mgr := NewManager(filepath.Join(t.TempDir(), "warp_credentials.json"))
	mgr.SetEndpointsForTest(endpointAddr, "", testSNI, rootCAs)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Probe() updates Status cleanly.
	rttMs, err := mgr.Probe(ctx)
	if err != nil {
		t.Fatalf("Manager.Probe: %v", err)
	}
	if rttMs < 1 {
		t.Fatalf("expected Probe RTT >= 1ms, got %d", rttMs)
	}
	st := mgr.Status()
	if !st.Ready || st.Mode != ModeUsqueH3 || st.Endpoint != endpointAddr || st.PingMs != rttMs || st.ActiveConns != 0 || st.LastError != "" {
		t.Fatalf("unexpected Status after Probe: %+v", st)
	}

	// Let one-time runtime/quic-go setup settle before measuring goroutine baseline.
	time.Sleep(50 * time.Millisecond)
	baselineGoroutines := runtime.NumGoroutine()

	// 2. Isolated domains must still be blocked cleanly without hitting server.
	beforeIsolated := connectCount.Load()
	if _, err := mgr.DialConnectUDP(ctx, "www.google.com", "chrome.exe", "www.google.com:443"); !errors.Is(err, ErrWARPIsolatedDomain) {
		t.Fatalf("expected ErrWARPIsolatedDomain for www.google.com, got %v", err)
	}
	if connectCount.Load() != beforeIsolated {
		t.Fatalf("server was contacted for isolated domain")
	}

	// 3. DialConnectUDP + bidirectional RFC 9298 datagram echo + zero goroutine leak across iterations.
	for iter := 0; iter < 3; iter++ {
		conn, err := mgr.DialConnectUDP(ctx, "discord.com", "Discord.exe", "discord.com:443")
		if err != nil {
			t.Fatalf("iter %d DialConnectUDP: %v", iter, err)
		}
		if st := mgr.Status(); st.ActiveConns != 1 || !st.Ready || st.Mode != ModeUsqueH3 {
			_ = conn.Close()
			t.Fatalf("iter %d expected ActiveConns=1, got %+v", iter, st)
		}

		// Verify genuine crypto/rand payload round-trip integrity.
		var randPart [32]byte
		if _, err := io.ReadFull(rand.Reader, randPart[:]); err != nil {
			_ = conn.Close()
			t.Fatalf("rand.Reader: %v", err)
		}
		payload := append([]byte("masque-udp-test-"), randPart[:]...)
		n, err := conn.Write(payload)
		if err != nil || n != len(payload) {
			_ = conn.Close()
			t.Fatalf("iter %d Write: n=%d err=%v", iter, n, err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 2048)
		rn, err := conn.Read(buf)
		if err != nil {
			_ = conn.Close()
			t.Fatalf("iter %d Read: %v", iter, err)
		}
		want := append([]byte("ECHO:"), payload...)
		if !bytes.Equal(buf[:rn], want) {
			_ = conn.Close()
			t.Fatalf("iter %d echo mismatch: got %x want %x", iter, buf[:rn], want)
		}

		// Verify read deadline expiration when idle, then verify connection still works after clearing deadline.
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		if _, err := conn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			_ = conn.Close()
			t.Fatalf("iter %d expected os.ErrDeadlineExceeded, got %v", iter, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		followUp := []byte("post-timeout-ok")
		if _, err := conn.Write(followUp); err != nil {
			_ = conn.Close()
			t.Fatalf("iter %d post-timeout Write: %v", iter, err)
		}
		rn2, err := conn.Read(buf)
		if err != nil {
			_ = conn.Close()
			t.Fatalf("iter %d post-timeout Read: %v", iter, err)
		}
		if !bytes.Equal(buf[:rn2], append([]byte("ECHO:"), followUp...)) {
			_ = conn.Close()
			t.Fatalf("iter %d post-timeout echo mismatch: %q", iter, buf[:rn2])
		}

		if err := conn.Close(); err != nil {
			t.Fatalf("iter %d Close: %v", iter, err)
		}
		if st := mgr.Status(); st.ActiveConns != 0 {
			t.Fatalf("iter %d expected ActiveConns=0 after Close, got %d", iter, st.ActiveConns)
		}
		if _, err := conn.Write(payload); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("iter %d expected net.ErrClosed on Write after Close, got %v", iter, err)
		}
		if _, err := conn.Read(buf); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("iter %d expected net.ErrClosed on Read after Close, got %v", iter, err)
		}
	}

	// Verify direct DialMASQUEConnectUDP PacketConn interface with caller-supplied localUDP socket.
	localSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer localSock.Close()

	mConn, directRTT, err := DialMASQUEConnectUDP(ctx, endpointAddr, testSNI, "93.184.216.34:443", &tls.Config{RootCAs: rootCAs}, localSock)
	if err != nil {
		t.Fatalf("DialMASQUEConnectUDP: %v", err)
	}
	if directRTT < 1 {
		_ = mConn.Close()
		t.Fatalf("expected directRTT >= 1ms, got %d", directRTT)
	}
	msg := []byte("packetconn-ping")
	if _, err := mConn.WriteTo(msg, nil); err != nil {
		_ = mConn.Close()
		t.Fatalf("WriteTo: %v", err)
	}
	_ = mConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	recvBuf := make([]byte, 512)
	rn, addr, err := mConn.ReadFrom(recvBuf)
	if err != nil {
		_ = mConn.Close()
		t.Fatalf("ReadFrom: %v", err)
	}
	if addr == nil || addr.String() != "93.184.216.34:443" {
		_ = mConn.Close()
		t.Fatalf("unexpected ReadFrom remote addr %v", addr)
	}
	if !bytes.Equal(recvBuf[:rn], append([]byte("ECHO:"), msg...)) {
		_ = mConn.Close()
		t.Fatalf("PacketConn echo mismatch: %q", recvBuf[:rn])
	}
	if err := mConn.Close(); err != nil {
		t.Fatalf("mConn.Close: %v", err)
	}

	if invalidRequests.Load() != 0 {
		t.Fatalf("server observed %d invalid CONNECT-UDP requests", invalidRequests.Load())
	}

	// Verify zero goroutine leak after closing all client connections.
	leakDeadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baselineGoroutines && time.Now().Before(leakDeadline) {
		runtime.Gosched()
		time.Sleep(15 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baselineGoroutines {
		t.Fatalf("goroutine leak detected: baseline=%d after=%d", baselineGoroutines, after)
	}
}

func TestBuildWarpPlusNode_ValidAmneziaWGParameters(t *testing.T) {
	wgPrivB64, wgPubB64 := generateTestX25519B64(t)
	_, peerPubB64 := generateTestX25519B64(t)

	creds := Credentials{
		DeviceID:      "dev-1",
		WGPrivateKey:  wgPrivB64,
		WGPublicKey:   wgPubB64,
		PeerPublicKey: peerPubB64,
		EndpointV4:    "162.159.192.1",
		EndpointPort:  2408,
		ClientIPv4:    "172.16.0.2",
	}

	node, err := BuildWarpPlusNode(creds, "de")
	if err != nil {
		t.Fatalf("BuildWarpPlusNode: %v", err)
	}
	if node.Protocol != "amneziawg" {
		t.Fatalf("Protocol = %q, want amneziawg", node.Protocol)
	}
	if node.Host != "162.159.192.1" || node.Port != 2408 {
		t.Fatalf("unexpected Host/Port: %s:%d", node.Host, node.Port)
	}
	if node.PrivateKey != wgPrivB64 || node.PublicKey != peerPubB64 {
		t.Fatalf("unexpected keys on ProxyNode")
	}
	if node.CountryCode != "DE" || !node.IsAlive || node.UDPSupported == nil || !*node.UDPSupported {
		t.Fatalf("unexpected metadata: %+v", node)
	}
	if node.AWGJc != 4 || node.AWGJmin != 40 || node.AWGJmax != 70 {
		t.Fatalf("unexpected AWG junk bounds: Jc=%d Jmin=%d Jmax=%d", node.AWGJc, node.AWGJmin, node.AWGJmax)
	}
	if node.AWGH1 != 1 || node.AWGH2 != 2 || node.AWGH3 != 3 || node.AWGH4 != 4 || node.AWGS1 != 0 || node.AWGS2 != 0 {
		t.Fatalf("unexpected AWG headers/padding: H=%d,%d,%d,%d S=%d,%d",
			node.AWGH1, node.AWGH2, node.AWGH3, node.AWGH4, node.AWGS1, node.AWGS2)
	}

	awgCfg, err := BuildWarpPlusAwgConfig(creds)
	if err != nil {
		t.Fatalf("BuildWarpPlusAwgConfig: %v", err)
	}
	if awgCfg.Endpoint != "162.159.192.1:2408" || awgCfg.Jc != 4 || awgCfg.Jmin != 40 || awgCfg.Jmax != 70 {
		t.Fatalf("unexpected AwgNodeConfig: %+v", awgCfg)
	}

	// Verify validation rejects malformed host/port/keys.
	zeroKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	badCases := []struct {
		name string
		mod  func(*Credentials)
	}{
		{name: "empty_endpoint", mod: func(c *Credentials) { c.EndpointV4 = "" }},
		{name: "zero_port", mod: func(c *Credentials) { c.EndpointPort = 0 }},
		{name: "bad_port", mod: func(c *Credentials) { c.EndpointPort = 70000 }},
		{name: "bad_wg_priv_b64", mod: func(c *Credentials) { c.WGPrivateKey = "not-base64!" }},
		{name: "short_wg_priv", mod: func(c *Credentials) { c.WGPrivateKey = base64.StdEncoding.EncodeToString([]byte("short")) }},
		{name: "zero_wg_priv", mod: func(c *Credentials) { c.WGPrivateKey = zeroKey }},
		{name: "empty_peer_pub", mod: func(c *Credentials) { c.PeerPublicKey = "" }},
		{name: "zero_peer_pub", mod: func(c *Credentials) { c.PeerPublicKey = zeroKey }},
	}
	for _, tc := range badCases {
		bad := creds
		tc.mod(&bad)
		if _, err := BuildWarpPlusNode(bad, "DE"); err == nil {
			t.Fatalf("%s: expected BuildWarpPlusNode error, got nil", tc.name)
		}
	}
}

func TestBuildMASQUETLSConfig_CloudflarePeerVerifyAndMTLS(t *testing.T) {
	// 1. CWE-295 regression guard: forged self-signed cert claiming O=Cloudflare, Inc. + valid SAN
	// WITHOUT matching SPKI pin or system root CA MUST BE REJECTED.
	cfKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	cfTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10),
		Subject:      pkix.Name{CommonName: "masque.cloudflareclient.com", Organization: []string{"Cloudflare, Inc."}},
		Issuer:       pkix.Name{CommonName: "2024-02-27 Self-Signed Root", Organization: []string{"Cloudflare, Inc."}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"masque.cloudflareclient.com"},
	}
	cfDER, err := x509.CreateCertificate(rand.Reader, cfTmpl, cfTmpl, &cfKey.PublicKey, cfKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	if err := verifyCloudflareMASQUEPeerCert(DefaultMASQUESNI, [][]byte{cfDER}, "", nil); err == nil {
		t.Fatalf("CWE-295 violation: forged self-signed cert with O=Cloudflare, Inc. passed without SPKI pin")
	}

	// Matching SPKI pin (either via extraPins SHA-256 hex or enrolled base64 SPKI PeerPublicKey) must pass.
	parsedCF, _ := x509.ParseCertificate(cfDER)
	cfSPKIHash := sha256.Sum256(parsedCF.RawSubjectPublicKeyInfo)
	cfSPKIB64 := base64.StdEncoding.EncodeToString(parsedCF.RawSubjectPublicKeyInfo)
	pins := map[string]struct{}{hex.EncodeToString(cfSPKIHash[:]): {}}

	if err := verifyCloudflareMASQUEPeerCert(DefaultMASQUESNI, [][]byte{cfDER}, "", pins); err != nil {
		t.Fatalf("expected pinned SPKI MASQUE leaf to pass verification, got %v", err)
	}
	if err := verifyCloudflareMASQUEPeerCert(DefaultMASQUESNI, [][]byte{cfDER}, cfSPKIB64, nil); err != nil {
		t.Fatalf("expected enrolled base64 SPKI PeerPublicKey to pass verification, got %v", err)
	}

	// Different MITM key claiming O=Cloudflare, Inc. and SAN=masque.cloudflareclient.com must still be rejected even with pins set.
	mitmKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(mitm): %v", err)
	}
	mitmTmpl := *cfTmpl
	mitmTmpl.SerialNumber = big.NewInt(11)
	mitmDER, _ := x509.CreateCertificate(rand.Reader, &mitmTmpl, &mitmTmpl, &mitmKey.PublicKey, mitmKey)
	if err := verifyCloudflareMASQUEPeerCert(DefaultMASQUESNI, [][]byte{mitmDER}, cfSPKIB64, pins); err == nil {
		t.Fatalf("expected unpinned MITM cert with forged O=Cloudflare, Inc. to be rejected")
	}

	// Pinned key with mismatched SAN must also be rejected.
	badSANTmpl := *cfTmpl
	badSANTmpl.DNSNames = []string{"evil.example.com"}
	badSANDER, _ := x509.CreateCertificate(rand.Reader, &badSANTmpl, &badSANTmpl, &cfKey.PublicKey, cfKey)
	if err := verifyCloudflareMASQUEPeerCert(DefaultMASQUESNI, [][]byte{badSANDER}, cfSPKIB64, pins); err == nil {
		t.Fatalf("expected SAN mismatch cert to be rejected even with matching SPKI")
	}

	// Cloudflare wire model: private CA-signed single leaf cert (certs=1, private CA omitted from rawCerts).
	// Pinned CA-signed leaf must PASS (fixing CRYPTO_ERROR 0x12a); unpinned CA-signed leaf must FAIL.
	privateCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(ca): %v", err)
	}
	privateCATmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "2024-02-27 Self-Signed Root", Organization: []string{"Cloudflare, Inc."}, Country: []string{"US"}},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caSignedLeafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "masque.cloudflareclient.com"},
		Issuer:       privateCATmpl.Subject,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"masque.cloudflareclient.com"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	caSignedDER, err := x509.CreateCertificate(rand.Reader, caSignedLeafTmpl, privateCATmpl, &cfKey.PublicKey, privateCAKey)
	if err != nil {
		t.Fatalf("CreateCertificate(caSignedLeaf): %v", err)
	}
	if err := verifyCloudflareMASQUEPeerCert(DefaultMASQUESNI, [][]byte{caSignedDER}, "", pins); err != nil {
		t.Fatalf("expected pinned single CA-signed leaf cert (CA omitted) to pass, got %v", err)
	}
	if err := verifyCloudflareMASQUEPeerCert(DefaultMASQUESNI, [][]byte{caSignedDER}, "", nil); err == nil {
		t.Fatalf("expected unpinned single CA-signed leaf cert (CA omitted) to be rejected")
	}

	// 2. Loaded ECDSA identity automatically populates mTLS Certificates in buildMASQUETLSConfig.
	ecDER, _ := x509.MarshalECPrivateKey(cfKey)
	spkiDER, _ := x509.MarshalPKIXPublicKey(&cfKey.PublicKey)
	wgPriv, wgPub := generateTestX25519B64(t)
	_, peerPub := generateTestX25519B64(t)
	credFile := filepath.Join(t.TempDir(), "warp_credentials.json")
	if err := SaveCredentials(credFile, Credentials{
		DeviceID:      "dev-mtls",
		PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})),
		PublicKey:     base64.StdEncoding.EncodeToString(spkiDER),
		WGPrivateKey:  wgPriv,
		WGPublicKey:   wgPub,
		PeerPublicKey: peerPub,
		ClientIPv4:    "172.16.0.2",
		EndpointV4:    "162.159.198.1",
		EndpointPort:  443,
	}); err != nil {
		t.Fatalf("SaveCredentials: %v", err)
	}
	mgr := NewManager(credFile)
	tlsCfg := mgr.buildMASQUETLSConfig(DefaultMASQUESNI, nil)
	if len(tlsCfg.Certificates) != 1 {
		t.Fatalf("expected 1 mTLS client certificate from persisted key, got %d", len(tlsCfg.Certificates))
	}
}

func TestEnsureCredentials_RotatesPastStalledFallbackProxy(t *testing.T) {
	// Simulate Cloudflare Russia edge behavior: direct path stalls/fails, fallback #1 connects TCP
	// then stalls awaiting HTTP headers (like a dead deferred-connect VLESS node), and fallback #2 succeeds.
	_, peerPub := generateTestX25519B64(t)
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"dev-rot","token":"tok-rot","account":{"license":"lic-rot","account_type":"unlimited"},"config":{"peers":[{"public_key":"`+peerPub+`","endpoint":{"v4":"162.159.198.2:0"}}],"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8a36:df61:102a:1754:f801"}}}}`)
	}))
	defer goodSrv.Close()

	stalledLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer stalledLn.Close()
	go func() {
		for {
			c, aErr := stalledLn.Accept()
			if aErr != nil {
				return
			}
			// Keep connection open without responding until client closes on timeout.
			go func(conn net.Conn) {
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
			}(c)
		}
	}()

	goodHostPort := strings.TrimPrefix(goodSrv.URL, "http://")
	credFile := filepath.Join(t.TempDir(), "warp_credentials.json")
	mgr := NewManager(credFile)
	mgr.mu.Lock()
	mgr.regURL = "http://mock-cf-reg.invalid/reg"
	mgr.regRetryTimeout = 250 * time.Millisecond
	mgr.mu.Unlock()

	var fallbackCalls atomic.Int32
	mgr.SetPhysicalBinders(
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("simulated direct TSPU block")
		},
		nil,
		nil,
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			n := fallbackCalls.Add(1)
			if n == 1 {
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", stalledLn.Addr().String())
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", goodHostPort)
		},
	)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	creds, err := mgr.EnsureCredentials(ctx)
	if err != nil {
		t.Fatalf("EnsureCredentials failed to rotate past stalled fallback proxy: %v", err)
	}
	if creds.DeviceID != "dev-rot" || creds.ClientIPv4 != "172.16.0.2" {
		t.Fatalf("unexpected credentials after fallback rotation: %+v", creds)
	}
	if fallbackCalls.Load() < 2 {
		t.Fatalf("expected >=2 fallback attempts to rotate past stalled proxy, got %d", fallbackCalls.Load())
	}
}
