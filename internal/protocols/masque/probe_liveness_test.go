package masque

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/protocols/amneziawg"

	"github.com/apernet/quic-go/quicvarint"
	"golang.org/x/net/http2"
)

func generateTestECKeyPEM(t *testing.T) (privPEM, pubB64 string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	privBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	return string(privBytes), base64.StdEncoding.EncodeToString(pubDER)
}

func TestProbe_RejectsShallowTCPWithoutHTTPSPayload(t *testing.T) {
	const testSNI = "consumer-masque.cloudflareclient.com"
	h2Cert, h2CAs := generateTestCertAndPool(t, testSNI)
	liveCert, liveCAs := generateTestCertAndPool(t, "127.0.0.1")

	leafParsed, err := x509.ParseCertificate(h2Cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	leafSPKIDigest := sha256.Sum256(leafParsed.RawSubjectPublicKeyInfo)
	leafSPKIHex := hex.EncodeToString(leafSPKIDigest[:])
	leafSPKIB64 := base64.StdEncoding.EncodeToString(leafParsed.RawSubjectPublicKeyInfo)

	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "cf-h2-liveness",
			"token": "tok-h2-liveness",
			"config": map[string]any{
				"peers": []map[string]any{
					{
						"public_key": leafSPKIB64,
						"endpoint": map[string]any{
							"v4":    "162.159.198.1:443",
							"ports": []int{443},
						},
					},
				},
				"interface": map[string]any{
					"addresses": map[string]any{
						"v4": "172.16.0.77",
					},
				},
			},
		})
	}))
	defer regSrv.Close()

	// mode 0: shallow TCP:80 works + TLS:443 handshake finishes, then stalls with 0 HTTP bytes (TSPU behavior).
	// mode 1: 1st HTTPS request succeeds, 2nd HTTPS stream stalls after handshake (Dial2 stall).
	// mode 2: both consecutive HTTPS /cdn-cgi/trace requests succeed.
	var mode atomic.Int32
	mode.Store(0)
	var httpsGetReceived atomic.Int32

	lnCtx, lnCancel := context.WithCancel(context.Background())
	defer lnCancel()

	const connectIPMTU = 1280
	var srvWG sync.WaitGroup
	h2Mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Header.Get("cf-connect-proto") != "cf-connect-ip" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		tunSrv, tnetSrv, sErr := amneziawg.CreateNetTUN(
			[]netip.Addr{netip.MustParseAddr("198.51.100.40")},
			[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
			connectIPMTU,
		)
		if sErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		ln80, l80Err := tnetSrv.ListenTCPAddrPort(netip.MustParseAddrPort("198.51.100.40:80"))
		ln443, l443Err := tnetSrv.ListenTCPAddrPort(netip.MustParseAddrPort("198.51.100.40:443"))
		if l80Err != nil || l443Err != nil {
			if ln80 != nil {
				_ = ln80.Close()
			}
			if ln443 != nil {
				_ = ln443.Close()
			}
			_ = tunSrv.Close()
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}

		srvWG.Add(1)
		defer srvWG.Done()
		defer func() {
			_ = ln80.Close()
			_ = ln443.Close()
			_ = tunSrv.Close()
		}()

		// Port 80 shallow TCP responder.
		go func() {
			for {
				c, aErr := ln80.Accept()
				if aErr != nil {
					return
				}
				go func(cn net.Conn) {
					defer cn.Close()
					_, _ = io.Copy(cn, cn)
				}(c)
			}
		}()

		// Port 443 TLS responder enforcing TSPU-like post-Finished stall or real HTTPS trace response.
		var sessionReqSeq atomic.Int32
		go func() {
			for {
				c, aErr := ln443.Accept()
				if aErr != nil {
					return
				}
				go func(raw net.Conn) {
					defer raw.Close()
					seq := sessionReqSeq.Add(1)
					tc := tls.Server(raw, &tls.Config{
						Certificates: []tls.Certificate{liveCert},
						NextProtos:   []string{"http/1.1"},
					})
					if hsErr := tc.Handshake(); hsErr != nil {
						return
					}
					br := bufio.NewReader(tc)
					for {
						line, rErr := br.ReadString('\n')
						if rErr != nil {
							return
						}
						if line == "\r\n" || line == "\n" {
							break
						}
					}
					httpsGetReceived.Add(1)
					curMode := mode.Load()
					if curMode == 0 || (curMode == 1 && seq >= 2) {
						// Stall silently after Client Finished + GET (identical to TSPU 0-byte drop).
						select {
						case <-lnCtx.Done():
						case <-r.Context().Done():
						case <-time.After(4 * time.Second):
						}
						return
					}
					body := "fl=123\nwarp=on\nip=172.16.0.9\n"
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
					_, _ = io.WriteString(tc, resp)
				}(c)
			}
		}()

		// TUN -> H2 response writer
		go func() {
			buf := make([]byte, connectIPPacketOffset+connectIPMTU+256)
			sizes := make([]int, 1)
			for {
				n, rErr := tunSrv.Read([][]byte{buf}, sizes, connectIPPacketOffset)
				if rErr != nil || n < 1 || sizes[0] <= 0 {
					return
				}
				pkt := buf[connectIPPacketOffset : connectIPPacketOffset+sizes[0]]
				frame := quicvarint.Append(nil, 0)
				frame = quicvarint.Append(frame, uint64(len(pkt)))
				frame = append(frame, pkt...)
				if _, wErr := w.Write(frame); wErr != nil {
					return
				}
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
			}
		}()

		// H2 request body -> TUN writer
		qr := quicvarint.NewReader(r.Body)
		writeBuf := make([]byte, connectIPPacketOffset+65536)
		for {
			cType, cErr := quicvarint.Read(qr)
			if cErr != nil {
				return
			}
			cLen, lErr := quicvarint.Read(qr)
			if lErr != nil || cLen > 65536 {
				return
			}
			cb := make([]byte, int(cLen))
			if _, fErr := io.ReadFull(r.Body, cb); fErr != nil {
				return
			}
			if cType == 0 && len(cb) > 0 {
				copy(writeBuf[connectIPPacketOffset:], cb)
				_, _ = tunSrv.Write([][]byte{writeBuf[:connectIPPacketOffset+len(cb)]}, connectIPPacketOffset)
			}
		}
	})

	h2Srv := &http2.Server{}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{h2Cert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	var connsMu sync.Mutex
	var srvConns []net.Conn
	defer func() {
		lnCancel()
		_ = ln.Close()
		connsMu.Lock()
		for _, cn := range srvConns {
			_ = cn.Close()
		}
		connsMu.Unlock()
		srvWG.Wait()
	}()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			connsMu.Lock()
			srvConns = append(srvConns, c)
			connsMu.Unlock()
			go func(cn net.Conn) {
				defer cn.Close()
				if tc, ok := cn.(*tls.Conn); ok {
					if hsErr := tc.Handshake(); hsErr != nil {
						return
					}
				}
				h2Srv.ServeConn(cn, &http2.ServeConnOpts{
					Context: lnCtx,
					Handler: h2Mux,
				})
			}(c)
		}
	}()

	mgr := NewManager("")
	mgr.SetEndpointsForTest(ln.Addr().String(), regSrv.URL+"/v0a2158/reg", testSNI, h2CAs)
	mgr.SetPinnedSPKIsForTest([]string{leafSPKIHex})
	regPool := x509.NewCertPool()
	regPool.AddCert(regSrv.Certificate())
	mgr.SetHTTPClient(&http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: regPool},
		},
	})
	mgr.SetPhysicalBinders(
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		func(ctx context.Context, network string) (net.PacketConn, error) {
			return nil, errors.New("offline udp blocked in H2 liveness test")
		},
		nil,
		nil,
	)
	mgr.preferH2.Store(true)
	mgr.mu.Lock()
	mgr.livenessTarget = "198.51.100.40:443"
	mgr.livenessCAs = liveCAs
	mgr.mu.Unlock()

	// Phase 1: Shallow TCP:80 and TLS handshake succeed, HTTP response stalls -> MUST report Ready=false.
	p1Ctx, p1Cancel := context.WithTimeout(context.Background(), 6*time.Second)
	_, err = mgr.Probe(p1Ctx)
	p1Cancel()
	if err == nil {
		t.Fatalf("expected Probe to fail when HTTPS response stalls with 0 payload bytes")
	}
	if httpsGetReceived.Load() < 1 {
		t.Fatalf("expected Probe to complete TLS handshake and send HTTP GET before failing, got hits=%d", httpsGetReceived.Load())
	}
	if st := mgr.Status(); st.Ready || st.Mode != ModeIdle || !strings.Contains(st.LastError, "HTTPS data blocked") {
		t.Fatalf("expected Ready=false ModeIdle with HTTPS data blocked error, got %+v", st)
	}

	// Phase 2: 1st HTTPS stream passes, 2nd HTTPS stream stalls -> MUST STILL report Ready=false.
	mode.Store(1)
	p2Ctx, p2Cancel := context.WithTimeout(context.Background(), 8*time.Second)
	_, err = mgr.Probe(p2Ctx)
	p2Cancel()
	if err == nil {
		t.Fatalf("expected Probe to fail when 2nd consecutive HTTPS stream stalls")
	}
	if st := mgr.Status(); st.Ready {
		t.Fatalf("expected Ready=false when 2nd consecutive HTTPS stream fails, got %+v", st)
	}

	// Phase 3: Both HTTPS streams return HTTP 200 /cdn-cgi/trace -> Probe succeeds with Ready=true.
	mode.Store(2)
	p3Ctx, p3Cancel := context.WithTimeout(context.Background(), 8*time.Second)
	rtt, err := mgr.Probe(p3Ctx)
	p3Cancel()
	if err != nil {
		t.Fatalf("expected Probe to pass once both HTTPS streams succeed, got %v", err)
	}
	st := mgr.Status()
	if !st.Ready || st.Mode != ModeUsqueH2ConnectIP || rtt <= 0 {
		t.Fatalf("expected Ready=true ModeUsqueH2ConnectIP rtt>0, got rtt=%d st=%+v", rtt, st)
	}
}

func TestEnsureWireGuardCredentials_SeparatesFromMASQUEPatchedCreds(t *testing.T) {
	dir := t.TempDir()
	credPath := filepath.Join(dir, "warp_credentials.json")
	privB64, pubB64 := generateTestX25519B64(t)
	ecPrivPEM, ecPubB64 := generateTestECKeyPEM(t)
	patched := Credentials{
		DeviceID:            "masque-patched-dev",
		Token:               "tok-masque",
		PrivateKeyPEM:       ecPrivPEM,
		PublicKey:           ecPubB64,
		WGPrivateKey:        privB64,
		WGPublicKey:         pubB64,
		PeerPublicKey:       "orig-wg-peer",
		MASQUEPeerPublicKey: "revoked-by-masque-patch",
		MASQUEEndpointV4:    "162.159.198.1",
		MASQUEEnrolled:      true,
		EndpointV4:          "162.159.198.1",
		EndpointPort:        443,
		ClientIPv4:          "172.16.0.2",
		CreatedAt:           time.Now().UTC().Format(time.RFC3339),
	}
	if err := SaveCredentials(credPath, patched); err != nil {
		t.Fatalf("SaveCredentials: %v", err)
	}

	_, wgServerPub := generateTestX25519B64(t)
	var postCount atomic.Int32
	var patchCount atomic.Int32
	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			patchCount.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		postCount.Add(1)
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		var req cfRegRequest
		_ = json.Unmarshal(body, &req)
		if req.TunType != "" || strings.EqualFold(req.KeyType, "secp256r1") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "pure-wg-dev",
			"token": "tok-pure-wg",
			"config": map[string]any{
				"peers": []map[string]any{
					{
						"public_key": wgServerPub,
						"endpoint": map[string]any{
							"v4":    "162.159.192.2:2408",
							"ports": []int{2408},
						},
					},
				},
				"interface": map[string]any{
					"addresses": map[string]any{
						"v4": "172.16.0.88",
					},
				},
			},
		})
	}))
	defer regSrv.Close()

	mgr := NewManager(credPath)
	mgr.SetEndpointsForTest("", regSrv.URL+"/v0a4471/reg", "", nil)
	mgr.SetHTTPClient(regSrv.Client())

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	wgCreds, err := mgr.EnsureWireGuardCredentials(ctx)
	if err != nil {
		t.Fatalf("EnsureWireGuardCredentials: %v", err)
	}
	if postCount.Load() != 1 || patchCount.Load() != 0 {
		t.Fatalf("expected 1 POST and 0 PATCH for pure-WG registration, got post=%d patch=%d", postCount.Load(), patchCount.Load())
	}
	if wgCreds.DeviceID != "pure-wg-dev" || wgCreds.MASQUEPeerPublicKey != "" || wgCreds.EndpointPort != 2408 {
		t.Fatalf("unexpected pure-WG credentials: %+v", wgCreds)
	}
	wgFile := suffixCredentialPath(credPath, "_wg")
	loadedWG, err := LoadCredentials(wgFile)
	if err != nil || !bytes.Equal([]byte(loadedWG.DeviceID), []byte("pure-wg-dev")) {
		t.Fatalf("expected persisted pure-WG credentials in %s, err=%v loaded=%+v", wgFile, err, loadedWG)
	}
	loadedMASQUE, ok := mgr.Credentials()
	if !ok || loadedMASQUE.DeviceID != "masque-patched-dev" || loadedMASQUE.MASQUEPeerPublicKey != "revoked-by-masque-patch" {
		t.Fatalf("expected MASQUE credentials preserved separately, got ok=%v creds=%+v", ok, loadedMASQUE)
	}
}
