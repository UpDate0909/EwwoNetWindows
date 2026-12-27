package desync

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSocketTTLDisorderAndRestore(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	received := make(chan []byte, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			received <- nil
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		b, _ := io.ReadAll(conn)
		received <- b
	}()

	rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	tcpConn, ok := rawConn.(*net.TCPConn)
	if !ok {
		_ = rawConn.Close()
		t.Fatalf("expected *net.TCPConn, got %T", rawConn)
	}
	defer tcpConn.Close()

	origTTL, err := InspectSocketTTL(tcpConn)
	if err != nil || origTTL <= 0 {
		t.Fatalf("InspectSocketTTL failed: ttl=%d err=%v", origTTL, err)
	}

	// Verify low-TTL arm + symmetric restoration on the live OS socket descriptor.
	restore, armed := setSocketLowTTL(tcpConn, 2)
	if origTTL > 2 {
		if !armed {
			t.Fatalf("expected setSocketLowTTL to arm when origTTL=%d > 2", origTTL)
		}
		curTTL, gErr := InspectSocketTTL(tcpConn)
		if gErr != nil || curTTL != 2 {
			restore()
			t.Fatalf("expected socket TTL lowered to 2 while armed, got %d (err=%v)", curTTL, gErr)
		}
		restore()
		afterTTL, gErr := InspectSocketTTL(tcpConn)
		if gErr != nil || afterTTL != origTTL {
			t.Fatalf("expected restored socket TTL=%d, got %d (err=%v)", origTTL, afterTTL, gErr)
		}
	} else {
		restore()
	}

	hello := GenerateFakeClientHello("www.youtube.com")
	strat := Strategy{
		ID:           4201,
		Name:         "Sock-TTL2-Dis+R-201-S2-d1ms",
		Type:         6,
		Engine:       "socket",
		FakeTTL:      2,
		Disorder:     true,
		TLSRecPos:    -201,
		SplitPos:     2,
		SplitDelayMs: 1,
		Score:        65,
	}
	if strat.IsKernelStrategy() {
		t.Fatalf("expected Engine=socket strategy to report IsKernelStrategy() == false")
	}

	if err := ApplyStrategy(tcpConn, hello, strat); err != nil {
		t.Fatalf("ApplyStrategy on *net.TCPConn failed: %v", err)
	}
	afterStrategyTTL, err := InspectSocketTTL(tcpConn)
	if err != nil || afterStrategyTTL != origTTL {
		t.Fatalf("socket TTL after ApplyStrategy = %d (err=%v), want original %d", afterStrategyTTL, err, origTTL)
	}
	_ = tcpConn.Close()

	got := <-received
	wantPayload := SplitTLSRecords(hello, strat.TLSRecPos)
	if len(got) != len(wantPayload) || string(got) != string(wantPayload) {
		t.Fatalf("server received corrupted/incomplete ClientHello: got %dB, want %dB", len(got), len(wantPayload))
	}
}

func TestBenchmarkVideoHTTPSAndPoolAdmitSocketByeDPIStrategies(t *testing.T) {
	tlsCfg := makeSelfSignedTLSConfigForHosts(t, "rr1---sn-test.googlevideo.com", "www.youtube.com")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/generate_204", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	cert, err := x509.ParseCertificate(tlsCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	ctx := WithBenchmarkRootCAs(context.Background(), roots)

	strat := Strategy{
		ID:           4202,
		Name:         "Sock-TTL2-Dis+R-201-S2-d1ms",
		Type:         6,
		Engine:       "socket",
		FakeTTL:      2,
		Disorder:     true,
		TLSRecPos:    -201,
		SplitPos:     2,
		SplitDelayMs: 1,
		Score:        65,
	}
	ms, err := BenchmarkVideoHTTPSWithDialer(ctx, host, port, "rr1---sn-test.googlevideo.com", strat, nil)
	if err != nil || ms <= 0 {
		t.Fatalf("BenchmarkVideoHTTPSWithDialer(Sock-TTL2-Dis) failed: ms=%d err=%v", ms, err)
	}

	// Ensure StrategyPoolManager with kernelEnabled=false (Android mode) admits Engine:"socket" strategies with FakeTTL > 0.
	dir := t.TempDir()
	mgr := NewStrategyPoolManager(filepath.Join(dir, "pool.json"), filepath.Join(dir, "active.json"), nil)
	mgr.SetKernelEnabled(false)
	mgr.SetRootCAsForTest(roots)
	mgr.SetBenchFuncForTest(func(_ context.Context, _ string, _ int, cand Strategy) (int64, error) {
		if cand.IsKernelStrategy() {
			return 0, errors.New("kernel engine disabled")
		}
		if strings.HasPrefix(cand.Name, "Sock-TTL2-Dis") {
			return 12, nil
		}
		if strings.HasPrefix(cand.Name, "Sock-TTL") {
			return 24, nil
		}
		return 35, nil
	})
	if added := mgr.ReplenishNow(context.Background()); added <= 0 {
		t.Fatalf("expected non-kernel ReplenishNow to admit strategies, added=%d", added)
	}
	foundSocketTTL := false
	for _, s := range mgr.List() {
		if strings.HasPrefix(s.Name, "Sock-TTL") && s.FakeTTL > 0 && s.Disorder && !s.IsKernelStrategy() {
			foundSocketTTL = true
			break
		}
	}
	if !foundSocketTTL {
		t.Fatalf("expected non-kernel pool to admit Engine=socket ByeDPI FakeTTL strategies, got %+v", mgr.List())
	}
}

func TestGenerateByeDPISocketMutationsAndEvolution(t *testing.T) {
	if !(&Strategy{Engine: "windivert", FakeTTL: 4}).IsKernelStrategy() {
		t.Fatal("expected Engine=windivert to be kernel strategy")
	}
	if !(&Strategy{FakeTTL: 4}).IsKernelStrategy() {
		t.Fatal("expected legacy FakeTTL>0 without Engine=socket to remain kernel strategy")
	}
	if (&Strategy{Engine: "socket", FakeTTL: 3, Disorder: true, OOB: true}).IsKernelStrategy() {
		t.Fatal("expected Engine=socket ByeDPI strategy to report IsKernelStrategy() == false")
	}

	muts := GenerateDynamicMutationsForPlatform(nil, nil, 0, false, true)
	var sawTTLDis, sawOOB, sawDisOOB bool
	for _, m := range muts {
		if m.IsKernelStrategy() {
			t.Fatalf("non-kernel mutation %q must not report IsKernelStrategy() == true", m.Name)
		}
		if strings.HasPrefix(m.Name, "Sock-Mut-TTL") && m.Disorder && m.FakeTTL > 0 && !m.OOB {
			sawTTLDis = true
		}
		if strings.HasPrefix(m.Name, "Sock-Mut-OOB") && m.OOB && !m.Disorder {
			sawOOB = true
		}
		if strings.HasPrefix(m.Name, "Sock-Mut-TTL") && m.Disorder && m.FakeTTL > 0 && m.OOB {
			sawDisOOB = true
		}
	}
	if !sawTTLDis || !sawOOB || !sawDisOOB {
		t.Fatalf("expected all ByeDPI non-kernel mutation families (TTLDis=%v OOB=%v DisOOB=%v)", sawTTLDis, sawOOB, sawDisOOB)
	}

	winner := Strategy{
		ID:        4202,
		Name:      "Sock-TTL2-Dis+R-201-S2-d1ms",
		Type:      6,
		Engine:    "socket",
		FakeTTL:   2,
		Disorder:  true,
		TLSRecPos: -201,
		SplitPos:  2,
		Score:     65,
	}
	evolved := GenerateEvolvedMutationsForPlatform([]Strategy{winner}, map[string]struct{}{winner.Name: {}}, nil, 4, false, true)
	var sawEvolveDis, sawEvolveOOB bool
	for _, ev := range evolved {
		if strings.HasPrefix(ev.Name, "Evolve-Sock-") && ev.Engine == "socket" && ev.FakeTTL > 0 && ev.Disorder {
			if ev.OOB {
				sawEvolveOOB = true
			} else {
				sawEvolveDis = true
			}
		}
	}
	if !sawEvolveDis || !sawEvolveOOB {
		t.Fatalf("expected socket winner evolution for both Dis (%v) and DisOOB (%v)", sawEvolveDis, sawEvolveOOB)
	}

	if got := effectiveSocketFakeTTLForOS("android", 1); got != 2 {
		t.Fatalf("expected effectiveSocketFakeTTLForOS(android, 1) == 2, got %d", got)
	}
	if got := effectiveSocketFakeTTLForOS("windows", 1); got != 1 {
		t.Fatalf("expected effectiveSocketFakeTTLForOS(windows, 1) == 1, got %d", got)
	}
	ttl1Sock := Strategy{Name: "Sock-TTL1-Dis+R-201-S2-d1ms", Engine: "socket", FakeTTL: 1, Disorder: true}
	if !isDisallowedSavedSocketStrategyForOS("android", ttl1Sock) {
		t.Fatal("expected Android to reject persisted Sock-TTL1 socket strategy on load")
	}
	if isDisallowedSavedSocketStrategyForOS("windows", ttl1Sock) {
		t.Fatal("did not expect non-Android OS to disallow Sock-TTL1 on load")
	}
	wdStrat := Strategy{Name: "WD-TTL2-FakeTLS-Seq64K-MD-S2", Engine: "windivert", FakeTTL: 2, Disorder: true}
	if !isDisallowedSavedSocketStrategyForOS("android", wdStrat) {
		t.Fatal("expected Android to reject persisted WinDivert kernel strategy on load")
	}
	if isDisallowedSavedSocketStrategyForOS("windows", wdStrat) {
		t.Fatal("did not expect Windows to reject WinDivert strategy on load")
	}
}
