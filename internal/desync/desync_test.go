package desync

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/config"
)

func TestTLSClientHelloParseAndSplit(t *testing.T) {
	hello := GenerateFakeClientHello("www.youtube.com")
	if !IsTLSClientHello(hello) {
		t.Fatal("GenerateFakeClientHello did not produce a valid TLS ClientHello")
	}

	start, end, sni := FindSNIOffset(hello)
	if sni != "www.youtube.com" || start <= 0 || end <= start {
		t.Fatalf("FindSNIOffset failed: start=%d end=%d sni=%q", start, end, sni)
	}
	if string(hello[start:end]) != "www.youtube.com" {
		t.Fatalf("SNI slice mismatch: %q", string(hello[start:end]))
	}

	// Split at SNI midpoint (-104)
	split := SplitTLSRecords(hello, -104)
	if len(split) != len(hello)+5 {
		t.Fatalf("expected split length %d, got %d", len(hello)+5, len(split))
	}
	if split[0] != 0x16 {
		t.Fatalf("expected first record type 0x16, got 0x%02x", split[0])
	}
	len1 := int(binary.BigEndian.Uint16(split[3:5]))
	rec2Off := 5 + len1
	if rec2Off+5 >= len(split) || split[rec2Off] != 0x16 {
		t.Fatalf("expected second TLS record at offset %d", rec2Off)
	}
	len2 := int(binary.BigEndian.Uint16(split[rec2Off+3 : rec2Off+5]))
	if len1+len2 != len(hello)-5 {
		t.Fatalf("split record lengths %d + %d != original %d", len1, len2, len(hello)-5)
	}
}

func TestLoadRealDesyncStrategies(t *testing.T) {
	strats, err := LoadStrategies(filepath.Join("..", "..", "data", "working_desync_strategies.json"))
	if err != nil {
		t.Fatalf("LoadStrategies failed: %v", err)
	}
	if len(strats) == 0 {
		t.Fatal("expected non-empty working_desync_strategies.json")
	}
	active, err := LoadActiveStrategy(filepath.Join("..", "..", "data", "working_desync_strategy.json"))
	if err != nil {
		t.Fatalf("LoadActiveStrategy failed: %v", err)
	}
	if active.Name == "" {
		t.Fatal("expected active strategy name")
	}
}

func makeSelfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "youtube.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"youtube.com", "www.youtube.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
}

func TestBenchmarkStrategyRealTLSServer(t *testing.T) {
	tlsCfg := makeSelfSignedTLSConfig(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen failed: %v", err)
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
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	strat := DefaultStrategies()[0]
	ms, err := BenchmarkStrategyWithSNI(context.Background(), host, port, "www.youtube.com", strat)
	if err != nil {
		t.Fatalf("BenchmarkStrategyWithSNI failed: %v", err)
	}
	if ms <= 0 {
		t.Fatalf("expected positive latency ms, got %d", ms)
	}
}

func TestDirectPipeRealCounters(t *testing.T) {
	ResetCounters()
	if GetBytesUp() != 0 || GetBytesDown() != 0 || GetSpeedDownFormatted() != "0 B/s" {
		t.Fatalf("expected zeroed initial counters")
	}

	c1, c2 := net.Pipe()
	r1, r2 := net.Pipe()

	done := make(chan struct{})
	var up, down int64
	var pipeErr error
	go func() {
		up, down, pipeErr = DirectPipe(c2, r1)
		close(done)
	}()

	payloadUp := bytes.Repeat([]byte("A"), 4096)
	payloadDown := bytes.Repeat([]byte("B"), 8192)

	readUp := make(chan []byte, 1)
	go func() {
		buf := make([]byte, len(payloadUp))
		_, _ = r2.Read(buf)
		readUp <- buf
		_, _ = r2.Write(payloadDown)
		_ = r2.Close()
	}()

	if _, err := c1.Write(payloadUp); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	<-readUp

	gotDown := make([]byte, len(payloadDown))
	total := 0
	for total < len(payloadDown) {
		n, err := c1.Read(gotDown[total:])
		total += n
		if err != nil {
			break
		}
	}
	_ = c1.Close()
	<-done

	if pipeErr != nil {
		t.Fatalf("DirectPipe error: %v", pipeErr)
	}
	if up != 4096 || down != 8192 {
		t.Fatalf("unexpected DirectPipe counts: up=%d down=%d", up, down)
	}
	if GetBytesUp() != 4096 || GetBytesDown() != 8192 {
		t.Fatalf("unexpected global counters: up=%d down=%d", GetBytesUp(), GetBytesDown())
	}
	if GetBytesDownFormatted() != "8.0 KB" {
		t.Fatalf("unexpected formatted bytes down: %q", GetBytesDownFormatted())
	}
}

func TestDirectPipeSlowServerAfterClientCloseWrite(t *testing.T) {
	// Real loopback TCP listeners so CloseWrite() half-close is exercised end-to-end.
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("srv listen: %v", err)
	}
	defer srvLn.Close()

	wantResp := bytes.Repeat([]byte("Z"), 16384)
	go func() {
		c, err := srvLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.ReadAll(c)
		// Sleep longer than the old buggy 200ms read deadline!
		time.Sleep(350 * time.Millisecond)
		_, _ = c.Write(wantResp)
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer proxyLn.Close()

	pipeDone := make(chan error, 1)
	go func() {
		clientSide, err := proxyLn.Accept()
		if err != nil {
			pipeDone <- err
			return
		}
		defer clientSide.Close()
		remoteSide, err := net.Dial("tcp", srvLn.Addr().String())
		if err != nil {
			pipeDone <- err
			return
		}
		defer remoteSide.Close()
		_, _, pipeErr := DirectPipeContext(context.Background(), clientSide, remoteSide)
		pipeDone <- pipeErr
	}()

	clientConn, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer clientConn.Close()

	_, _ = clientConn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	_ = clientConn.(*net.TCPConn).CloseWrite()

	got, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("client ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, wantResp) {
		t.Fatalf("slow server response truncated after half-close: got %d bytes, want %d", len(got), len(wantResp))
	}
	if pErr := <-pipeDone; pErr != nil {
		t.Fatalf("DirectPipeContext returned error: %v", pErr)
	}
}

type writeCountConn struct {
	net.Conn
	writes atomic.Int32
}

func (w *writeCountConn) Write(p []byte) (int, error) {
	w.writes.Add(1)
	return w.Conn.Write(p)
}

func TestApplyStrategyDisorderAndSelectBestStrategyWithDialer(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wc := &writeCountConn{Conn: c1}
	hello := GenerateFakeClientHello("www.youtube.com")

	received := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(c2)
		received <- b
	}()

	strat := Strategy{
		Name:      "disorder-test",
		SplitPos:  2,
		TLSRecPos: -104,
		Disorder:  true,
	}
	if err := ApplyStrategy(wc, hello, strat); err != nil {
		t.Fatalf("ApplyStrategy failed: %v", err)
	}
	_ = c1.Close()

	got := <-received
	if wc.writes.Load() < 3 {
		t.Fatalf("expected >= 3 segmented writes for Disorder strategy, got %d", wc.writes.Load())
	}
	if len(got) != len(hello)+5 {
		t.Fatalf("unexpected total written bytes: got %d, want %d", len(got), len(hello)+5)
	}

	// Verify SelectBestStrategyWithDialer uses the provided dialer.
	tlsCfg := makeSelfSignedTLSConfig(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen failed: %v", err)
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
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	var dialCalls atomic.Int32
	best, ms, err := SelectBestStrategyWithDialer(context.Background(), host, port, nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCalls.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})
	if err != nil {
		t.Fatalf("SelectBestStrategyWithDialer failed: %v", err)
	}
	if best.Name == "" || ms <= 0 || dialCalls.Load() == 0 {
		t.Fatalf("unexpected SelectBestStrategyWithDialer result: best=%+v ms=%d dialCalls=%d", best, ms, dialCalls.Load())
	}
}

func TestGenerateCandidateStrategiesCatalog(t *testing.T) {
	c1 := GenerateCandidateStrategies()
	c2 := GenerateCandidateStrategies()
	if len(c1) < 64 {
		t.Fatalf("expected >= 64 candidate strategies, got %d", len(c1))
	}
	if len(c1) != len(c2) {
		t.Fatalf("expected deterministic catalog size, got %d vs %d", len(c1), len(c2))
	}

	seenNames := make(map[string]bool, len(c1))
	seenRec := make(map[int]bool)
	seenSplit := make(map[int]bool)
	seenDelay := make(map[int]bool)
	var sawDisorderFalse, sawDisorderTrue, sawOOBFalse, sawOOBTrue bool

	for i, s := range c1 {
		if s.Name == "" || s.ID <= 0 || seenNames[s.Name] {
			t.Fatalf("invalid or duplicate strategy at %d: %+v", i, s)
		}
		if s.Name != c2[i].Name || s.TLSRecPos != c2[i].TLSRecPos || s.SplitPos != c2[i].SplitPos {
			t.Fatalf("non-deterministic strategy at %d: %+v vs %+v", i, s, c2[i])
		}
		seenNames[s.Name] = true
		seenRec[s.TLSRecPos] = true
		seenSplit[s.SplitPos] = true
		seenDelay[s.SplitDelayMs] = true
		if s.Disorder {
			sawDisorderTrue = true
		} else {
			sawDisorderFalse = true
		}
		if s.OOB {
			sawOOBTrue = true
		} else {
			sawOOBFalse = true
		}
	}

	for _, rec := range []int{-104, -80, -40, 0, 5, 24} {
		if !seenRec[rec] {
			t.Fatalf("missing TLSRecPos=%d in candidate catalog", rec)
		}
	}
	for _, sp := range []int{1, 2, 3, 5, 8, 12, 16, -1} {
		if !seenSplit[sp] {
			t.Fatalf("missing SplitPos=%d in candidate catalog", sp)
		}
	}
	for _, d := range []int{0, 1, 2, 4} {
		if !seenDelay[d] {
			t.Fatalf("missing SplitDelayMs=%d in candidate catalog", d)
		}
	}
	if !sawDisorderFalse || !sawDisorderTrue || !sawOOBFalse || !sawOOBTrue {
		t.Fatalf("expected Disorder and OOB boolean variants in catalog")
	}
}

func TestStrategyPoolManager_ReplenishRankFailurePromotePersistAndStop(t *testing.T) {
	dir := t.TempDir()
	poolPath := filepath.Join(dir, "working_desync_strategies.json")
	activePath := filepath.Join(dir, "working_desync_strategy.json")

	catalog := GenerateCandidateStrategies()
	// Assign deterministic latencies so catalog[2] is fastest (7ms), catalog[1] is 2nd fastest (12ms),
	// catalog[0] is 18ms, and remaining strategies are >= 25ms.
	latencies := make(map[string]int64, len(catalog))
	for i, s := range catalog {
		switch i {
		case 2:
			latencies[s.Name] = 7
		case 1:
			latencies[s.Name] = 12
		case 0:
			latencies[s.Name] = 18
		default:
			latencies[s.Name] = int64(25 + i)
		}
	}
	fastestName := catalog[2].Name
	standby2Name := catalog[1].Name

	var mu sync.Mutex
	broken := map[string]bool{}

	mgr := NewStrategyPoolManager(poolPath, activePath, nil)
	if mgr.TargetCount() != config.TargetDesyncPoolSize || mgr.TargetCount() != 31 {
		t.Fatalf("TargetCount() = %d, want 31", mgr.TargetCount())
	}
	mgr.SetIntervalsForTest(time.Hour)
	mgr.SetBenchFuncForTest(func(ctx context.Context, host string, port int, strat Strategy) (int64, error) {
		mu.Lock()
		isBroken := broken[strat.Name]
		mu.Unlock()
		if isBroken {
			return 0, errors.New("simulated DPI reset")
		}
		if ms, ok := latencies[strat.Name]; ok {
			return ms, nil
		}
		return 100, nil
	})

	added := mgr.ReplenishNow(context.Background())
	if added != 31 || mgr.Count() != 31 {
		t.Fatalf("expected 31 strategies replenished, got added=%d count=%d", added, mgr.Count())
	}

	active := mgr.Active()
	if active.Name != fastestName || active.LastMeasuredMs != 7 {
		t.Fatalf("expected Active() to pick fastest %q (7ms), got %+v", fastestName, active)
	}
	list := mgr.List()
	if len(list) != 31 || list[1].Name != standby2Name {
		t.Fatalf("expected 2nd standby to be %q, got len=%d list[1]=%+v", standby2Name, len(list), list[1])
	}

	// Verify RotateNext cycles through standbys without blocking I/O.
	rot1, ok := mgr.RotateNext()
	if !ok || rot1.Name != standby2Name {
		t.Fatalf("RotateNext() = %+v ok=%v, want %q", rot1, ok, standby2Name)
	}
	mgr.ReportSuccess(rot1.Name, 11)
	// Rotate back or verify ReportSuccess recorded 11ms.
	var foundRot1 bool
	for _, s := range mgr.List() {
		if s.Name == standby2Name && s.LastMeasuredMs == 11 {
			foundRot1 = true
		}
	}
	if !foundRot1 {
		t.Fatalf("expected ReportSuccess to update LastMeasuredMs=11 for %q", standby2Name)
	}

	// Start background worker so ReportFailure triggers immediate replenishment.
	baseGoroutines := runtime.NumGoroutine()
	mgr.Start(context.Background())

	mu.Lock()
	broken[fastestName] = true
	mu.Unlock()

	next, promoted := mgr.ReportFailure(fastestName)
	if !promoted || next.Name != standby2Name {
		mgr.Stop()
		t.Fatalf("ReportFailure(%q) expected immediate promotion of %q, got next=%+v promoted=%v", fastestName, standby2Name, next, promoted)
	}
	if mgr.Active().Name != standby2Name {
		mgr.Stop()
		t.Fatalf("Active() after ReportFailure = %q, want %q", mgr.Active().Name, standby2Name)
	}

	// Wait for background replenisher to replace dead slot back to 31 (1 active + 30 backups) with a fresh candidate.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.Count() == 31 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if mgr.Count() != 31 {
		mgr.Stop()
		t.Fatalf("expected background replenisher to restore Count()=31, got %d", mgr.Count())
	}
	for _, s := range mgr.List() {
		if s.Name == fastestName {
			mgr.Stop()
			t.Fatalf("failed strategy %q should have been replaced by a fresh candidate", fastestName)
		}
	}

	mgr.Stop()
	// Double Stop must be safe.
	mgr.Stop()

	leakDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(leakDeadline) {
		if runtime.NumGoroutine() <= baseGoroutines+1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseGoroutines+1 {
		t.Fatalf("goroutine leak after StrategyPoolManager.Stop: base=%d after=%d", baseGoroutines, got)
	}

	// Atomic persistence reload check on fresh manager.
	reloaded := NewStrategyPoolManager(poolPath, activePath, nil)
	if reloaded.Count() != 31 {
		t.Fatalf("expected reloaded pool Count()=31, got %d", reloaded.Count())
	}
	if reloaded.Active().Name != standby2Name {
		t.Fatalf("expected reloaded Active()=%q, got %q", standby2Name, reloaded.Active().Name)
	}
}

func TestStrategyPoolManager_RealTLSServerAndSetDialer(t *testing.T) {
	tlsCfg := makeSelfSignedTLSConfig(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	var dialCalls atomic.Int32
	mgr := NewStrategyPoolManager("", "", nil)
	mgr.SetDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCalls.Add(1)
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
	})

	added := mgr.ReplenishNow(context.Background())
	if added != 31 || mgr.Count() != 31 {
		t.Fatalf("expected 31 real TLS-verified strategies, got added=%d count=%d", added, mgr.Count())
	}
	if dialCalls.Load() < 31 || mgr.Active().LastMeasuredMs <= 0 {
		t.Fatalf("expected >=31 real dials and positive LastMeasuredMs, dials=%d ms=%d", dialCalls.Load(), mgr.Active().LastMeasuredMs)
	}
}

func TestSplitTLSRecords_SNIMultiChunkReassembly(t *testing.T) {
	sniHost := "rr2---sn-aigzrnse.googlevideo.com"
	hello := GenerateFakeClientHello(sniHost)
	origPayload := hello[5:]

	for _, chunkMode := range []struct {
		pos       int
		maxSNIRec int
	}{
		{-201, 1},
		{-202, 2},
		{-204, 4},
	} {
		chunked := SplitTLSRecords(hello, chunkMode.pos)
		if len(chunked) <= len(hello)+10 {
			t.Fatalf("SplitTLSRecords(%d) did not split SNI into multiple records: orig=%d got=%d", chunkMode.pos, len(hello), len(chunked))
		}
		var reassembled []byte
		pos := 0
		recCount := 0
		tinyRecs := 0
		for pos+5 <= len(chunked) {
			if chunked[pos] != 0x16 {
				t.Fatalf("chunk %d record %d unexpected content type 0x%02x", chunkMode.pos, recCount, chunked[pos])
			}
			rLen := int(binary.BigEndian.Uint16(chunked[pos+3 : pos+5]))
			if pos+5+rLen > len(chunked) {
				t.Fatalf("chunk %d record %d overflows buffer", chunkMode.pos, recCount)
			}
			if rLen <= chunkMode.maxSNIRec {
				tinyRecs++
			}
			reassembled = append(reassembled, chunked[pos+5:pos+5+rLen]...)
			pos += 5 + rLen
			recCount++
		}
		if pos != len(chunked) {
			t.Fatalf("chunk %d trailing unparsed bytes: pos=%d len=%d", chunkMode.pos, pos, len(chunked))
		}
		if !bytes.Equal(reassembled, origPayload) {
			t.Fatalf("chunk %d reassembled handshake mismatch (len %d vs %d)", chunkMode.pos, len(reassembled), len(origPayload))
		}
		minExpectedTiny := len(sniHost) / chunkMode.maxSNIRec
		if tinyRecs < minExpectedTiny {
			t.Fatalf("chunk %d expected >= %d tiny SNI records, got %d", chunkMode.pos, minExpectedTiny, tinyRecs)
		}
	}
}

func TestStrategyPoolManager_VideoVerifiedRankingAndStandbyDiversity(t *testing.T) {
	dir := t.TempDir()
	poolPath := filepath.Join(dir, "working_desync_strategies.json")
	activePath := filepath.Join(dir, "working_desync_strategy.json")

	// Seed legacy unverified -104 strategies alongside one fast -104 candidate.
	legacy := []Strategy{
		{ID: 101, Name: "Legacy-SNIMid-Fast", Type: 6, SplitPos: 2, TLSRecPos: -104, Score: 55, LastMeasuredMs: 12},
		{ID: 102, Name: "Legacy-SNIMid-Alt", Type: 6, SplitPos: 3, TLSRecPos: -104, Score: 54, LastMeasuredMs: 25},
		{ID: 201, Name: "TLSRec-SNI1B+Split-2-d1ms", Type: 6, SplitPos: 2, SplitDelayMs: 1, TLSRecPos: -201, Score: 65, LastMeasuredMs: 45},
	}
	if err := SaveStrategies(poolPath, legacy); err != nil {
		t.Fatalf("SaveStrategies: %v", err)
	}

	mgr := NewStrategyPoolManager(poolPath, activePath, nil)
	// Before video verification, fastest LastMeasuredMs (12ms) leads.
	if got := mgr.Active().Name; got != "Legacy-SNIMid-Fast" {
		t.Fatalf("pre-video Active = %q, want Legacy-SNIMid-Fast", got)
	}

	// Diverse standby selection must escape identical TLSRecPos=-104 clones.
	diverse := mgr.SelectDiverseStandby(legacy[0], 2)
	if len(diverse) == 0 || diverse[0].TLSRecPos != -201 {
		t.Fatalf("SelectDiverseStandby did not prioritize distinct TLSRecPos=-201: %+v", diverse)
	}

	// Once TLSRec-SNI1B passes real googlevideo.com, VideoVerified MUST outrank faster unverified -104.
	mgr.ReportVideoSuccess("TLSRec-SNI1B+Split-2-d1ms", 42)
	if got := mgr.Active(); got.Name != "TLSRec-SNI1B+Split-2-d1ms" || !got.VideoVerified {
		t.Fatalf("expected VideoVerified SNI1B active, got %+v", got)
	}

	// Verify ObserveVideoTarget caps and deduplicates googlevideo endpoints.
	mgr.ObserveVideoTarget("74.125.168.199:443", "rr2---sn-aigzrnse.googlevideo.com")
	mgr.ObserveVideoTarget("74.125.168.199:443", "rr2---sn-aigzrnse.googlevideo.com")
	mgr.ObserveVideoTarget("185.221.46.46:443", "rr3---sn-nx5pm-3ggl.googlevideo.com")
	mgr.ObserveVideoTarget("173.194.151.65:443", "rr1---sn-aj5go5-53.googlevideo.com")
	mgr.ObserveVideoTarget("www.youtube.com:443", "www.youtube.com") // ignored cleanly
	mgr.mu.RLock()
	obsLen := len(mgr.observedVideo)
	mgr.mu.RUnlock()
	if obsLen != 3 {
		t.Fatalf("observedVideo len = %d, want 3", obsLen)
	}
}

type writeSizesConn struct {
	net.Conn
	sizes []int
}

func (w *writeSizesConn) Write(p []byte) (int, error) {
	w.sizes = append(w.sizes, len(p))
	return w.Conn.Write(p)
}

func buildLateSNIPQClientHello(t *testing.T, sni string, padBeforeSNI int) []byte {
	t.Helper()
	base := GenerateFakeClientHello(sni)
	sniStart, _, found := FindSNIOffset(base)
	if found != sni || sniStart <= 0 {
		t.Fatalf("base hello missing SNI %q: start=%d found=%q", sni, sniStart, found)
	}
	// Find extensions total length field (right before extension 0x0000).
	pos := 9 + 2 + 32
	pos += 1 + int(base[pos])
	pos += 2 + int(binary.BigEndian.Uint16(base[pos:pos+2]))
	pos += 1 + int(base[pos])
	extTotalOff := pos
	extTotal := int(binary.BigEndian.Uint16(base[extTotalOff : extTotalOff+2]))

	dummyExt := make([]byte, 4+padBeforeSNI)
	binary.BigEndian.PutUint16(dummyExt[0:2], 0xFF01)
	binary.BigEndian.PutUint16(dummyExt[2:4], uint16(padBeforeSNI))

	out := make([]byte, 0, len(base)+len(dummyExt))
	out = append(out, base[:extTotalOff+2]...)
	out = append(out, dummyExt...)
	out = append(out, base[extTotalOff+2:]...)

	delta := len(dummyExt)
	recLen := int(binary.BigEndian.Uint16(out[3:5])) + delta
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))
	hsLen := ((int(out[6]) << 16) | (int(out[7]) << 8) | int(out[8])) + delta
	out[6] = byte(hsLen >> 16)
	out[7] = byte(hsLen >> 8)
	out[8] = byte(hsLen)
	binary.BigEndian.PutUint16(out[extTotalOff:extTotalOff+2], uint16(extTotal+delta))
	return out
}

func TestApplyStrategy_LargePQChromeClientHelloCutsSNIMid(t *testing.T) {
	sniHost := "rr5---sn-aj5goc-5x.c.youtube.com"
	hello := buildLateSNIPQClientHello(t, sniHost, 1650)
	sniStart, sniEnd, found := FindSNIOffset(hello)
	if found != sniHost || sniStart < 1500 {
		t.Fatalf("expected late SNI >= 1500B (Chrome PQ MSS overflow), got start=%d end=%d sni=%q", sniStart, sniEnd, found)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wc := &writeSizesConn{Conn: c1}
	received := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(c2)
		received <- b
	}()

	strat := DefaultStrategies()[0]
	if strat.Disorder {
		t.Fatalf("expected clean non-disorder primary strategy, got %+v", strat)
	}
	if err := ApplyStrategy(wc, hello, strat); err != nil {
		t.Fatalf("ApplyStrategy failed: %v", err)
	}
	_ = c1.Close()

	got := <-received
	if len(wc.sizes) < 3 {
		t.Fatalf("expected >= 3 TCP segments (SplitPos + SNI-midpoint cut) on large PQ Chrome ClientHello, got %d (%v)", len(wc.sizes), wc.sizes)
	}
	if wc.sizes[0] != strat.SplitPos {
		t.Fatalf("first TCP cut = %d, want SplitPos=%d", wc.sizes[0], strat.SplitPos)
	}
	// Verify second cut lands cleanly after 1500B inside the chunked SNI area, never sending all SNI records in one tail write.
	if wc.sizes[1] < 1500 || wc.sizes[2] < 20 {
		t.Fatalf("expected second TCP cut inside late SNI (>1500B) with non-empty tail, got sizes=%v", wc.sizes)
	}

	// Reassemble split TLS records back to original ClientHello handshake payload.
	var reassembled []byte
	for pos := 0; pos+5 <= len(got); {
		if got[pos] != 0x16 {
			t.Fatalf("unexpected record type 0x%02x at %d", got[pos], pos)
		}
		rLen := int(binary.BigEndian.Uint16(got[pos+3 : pos+5]))
		reassembled = append(reassembled, got[pos+5:pos+5+rLen]...)
		pos += 5 + rLen
	}
	if !bytes.Equal(reassembled, hello[5:]) {
		t.Fatalf("reassembled handshake mismatch: got %d bytes, want %d", len(reassembled), len(hello)-5)
	}
}

func TestDefaultStrategiesPrioritizeDelayedSNI1BAndObserveCYoutube(t *testing.T) {
	defs := DefaultStrategies()
	if len(defs) < 3 {
		t.Fatalf("expected >= 3 default strategies, got %d", len(defs))
	}
	if defs[0].Name != "TLSRec-SNI1B+Split-2-d1ms" || defs[0].SplitDelayMs < 1 {
		t.Fatalf("expected delayed TLSRec-SNI1B+Split-2-d1ms at index 0, got %+v", defs[0])
	}
	if defs[1].SplitDelayMs < 1 || defs[2].SplitDelayMs < 1 {
		t.Fatalf("expected top 3 default strategies to enforce SplitDelayMs >= 1 to avoid TSO coalescing, got %+v / %+v", defs[1], defs[2])
	}

	var hasCYT bool
	for _, tgt := range defaultVideoBenchTargets {
		if strings.HasSuffix(tgt.sni, ".c.youtube.com") {
			hasCYT = true
			break
		}
	}
	if !hasCYT {
		t.Fatalf("expected defaultVideoBenchTargets to include a Shorts c.youtube.com probe target, got %+v", defaultVideoBenchTargets)
	}

	mgr := NewStrategyPoolManager("", "", nil)
	mgr.ObserveVideoTarget("173.194.151.65:443", "rr1---sn-aj5go5-53.c.youtube.com")
	mgr.mu.RLock()
	defer mgr.mu.RUnlock()
	if len(mgr.observedVideo) == 0 || mgr.observedVideo[0].sni != "rr1---sn-aj5go5-53.c.youtube.com" {
		t.Fatalf("expected ObserveVideoTarget to record c.youtube.com target, got %+v", mgr.observedVideo)
	}
}

func TestVideoVerifiedPrefersExplicitSmallSplitOverSNIMid(t *testing.T) {
	dir := t.TempDir()
	poolPath := filepath.Join(dir, "working_desync_strategies.json")
	activePath := filepath.Join(dir, "working_desync_strategy.json")

	// Seed a VideoVerified SplitPos=-1 (single-cut SNIMid) slightly faster (25ms) alongside
	// VideoVerified explicit positive small SplitPos=2 (55ms, within 50ms margin).
	seeded := []Strategy{
		{
			ID: 210, Name: "TLSRec-SNI4B+Split-SNIMid-d2ms", Type: 6,
			SplitPos: -1, SplitDelayMs: 2, TLSRecPos: -204, Score: 60,
			VideoVerified: true, VideoMeasuredMs: 25, LastMeasuredMs: 25,
		},
		{
			ID: 201, Name: "TLSRec-SNI1B+Split-2-d1ms", Type: 6,
			SplitPos: 2, SplitDelayMs: 1, TLSRecPos: -201, Score: 68,
			VideoVerified: true, VideoMeasuredMs: 55, LastMeasuredMs: 55,
		},
		{
			ID: 205, Name: "TLSRec-SNI1B+Split-2-d2ms", Type: 6,
			SplitPos: 2, SplitDelayMs: 2, TLSRecPos: -201, Score: 67,
			VideoVerified: true, VideoMeasuredMs: 65, LastMeasuredMs: 65,
		},
	}
	if err := SaveStrategies(poolPath, seeded); err != nil {
		t.Fatalf("SaveStrategies: %v", err)
	}

	mgr := NewStrategyPoolManager(poolPath, activePath, nil)
	if got := mgr.Active(); got.Name != "TLSRec-SNI1B+Split-2-d1ms" || got.SplitPos != 2 {
		t.Fatalf("expected explicit small SplitPos=2 to outrank SplitPos=-1 within 50ms, got %+v", got)
	}

	// Verify real repo data files lead cleanly with WinDivert 2.2 kernel strategy id:722
	// followed by ByeDPI socket TTL disorder + TLSRec fallback cohort.
	strats, err := LoadStrategies(filepath.Join("..", "..", "data", "working_desync_strategies.json"))
	if err != nil {
		t.Fatalf("LoadStrategies: %v", err)
	}
	var kernelStrats, socketStrats []Strategy
	for _, s := range strats {
		if s.IsKernelStrategy() {
			kernelStrats = append(kernelStrats, s)
		} else {
			socketStrats = append(socketStrats, s)
		}
	}
	if len(kernelStrats) == 0 || kernelStrats[0].ID != 722 || kernelStrats[0].Name != "WD-TTL2-FakeTLS-Seq10K-MD-S2" {
		t.Fatalf("unexpected kernel strategy seed in working_desync_strategies.json: %+v", kernelStrats)
	}
	if len(socketStrats) < 3 || socketStrats[0].ID != 4201 || socketStrats[0].Name != "Sock-TTL2-Dis+R-201-S2-d1ms" || socketStrats[1].ID != 4219 || socketStrats[2].ID != 4202 {
		t.Fatalf("unexpected socket fallback leading order in working_desync_strategies.json: %+v", socketStrats[:min(3, len(socketStrats))])
	}
	active, err := LoadActiveStrategy(filepath.Join("..", "..", "data", "working_desync_strategy.json"))
	if err != nil {
		t.Fatalf("LoadActiveStrategy: %v", err)
	}
	if active.ID != 722 || !active.IsKernelStrategy() {
		t.Fatalf("unexpected working_desync_strategy.json active entry: %+v", active)
	}
}

func TestApplyStrategy_MultiCutAndDelayClamp(t *testing.T) {
	sniHost := "rr2---sn-aj5go5-53.googlevideo.com"
	hello := GenerateFakeClientHello(sniHost)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wc := &writeSizesConn{Conn: c1}
	received := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(c2)
		received <- b
	}()

	strat := Strategy{
		ID:           201,
		Name:         "TLSRec-SNI1B+Split-2-d1ms",
		Type:         6,
		SplitPos:     2,
		SplitDelayMs: 1,
		TLSRecPos:    -201,
	}
	if err := ApplyStrategy(wc, hello, strat); err != nil {
		t.Fatalf("ApplyStrategy multi-cut failed: %v", err)
	}
	_ = c1.Close()

	got := <-received
	if len(wc.sizes) < 5 || len(wc.sizes) > 6 {
		t.Fatalf("expected 4-5 cuts (5-6 segments) on TLSRec-SNI1B+Split-2, got %d segments: %v", len(wc.sizes), wc.sizes)
	}
	if wc.sizes[0] != 2 {
		t.Fatalf("first segment = %d, want 2", wc.sizes[0])
	}
	for i, sz := range wc.sizes {
		if sz <= 0 {
			t.Fatalf("zero-length segment at %d: %v", i, wc.sizes)
		}
	}
	expected := SplitTLSRecords(hello, strat.TLSRecPos)
	if !bytes.Equal(got, expected) {
		t.Fatalf("ordered segment write mismatch: got %d bytes, want %d", len(got), len(expected))
	}

	// Verify SplitDelayMs > 3ms clamps per-cut delay so total multi-cut burst stays crisp (~<=12ms + jitter).
	c3, c4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	go func() { _, _ = io.Copy(io.Discard, c4) }()

	slowStrat := strat
	slowStrat.SplitDelayMs = 150
	start := time.Now()
	if err := ApplyStrategy(c3, hello, slowStrat); err != nil {
		t.Fatalf("ApplyStrategy clamped delay failed: %v", err)
	}
	elapsed := time.Since(start)
	// Unclamped 5 cuts * 150ms = 750ms; clamped 2ms * 5 even under 15.625ms Windows timer ticks stays well below 250ms.
	if elapsed > 250*time.Millisecond {
		t.Fatalf("expected multi-cut delay clamp (2ms*5 instead of 150ms*5), took %v", elapsed)
	}
}

func TestCompareStrategies_DelayedBeatsZeroDelayWithin40msAndHTTPVerified(t *testing.T) {
	dir := t.TempDir()
	poolPath := filepath.Join(dir, "working_desync_strategies.json")
	activePath := filepath.Join(dir, "working_desync_strategy.json")

	seeded := []Strategy{
		{
			ID: 202, Name: "TLSRec-SNI1B+Split-2-d0ms", Type: 6,
			SplitPos: 2, SplitDelayMs: 0, TLSRecPos: -201, Score: 69,
			VideoVerified: true, HTTPVerified: true, VideoMeasuredMs: 20, LastMeasuredMs: 20,
		},
		{
			ID: 201, Name: "TLSRec-SNI1B+Split-2-d1ms", Type: 6,
			SplitPos: 2, SplitDelayMs: 1, TLSRecPos: -201, Score: 68,
			VideoVerified: true, HTTPVerified: true, VideoMeasuredMs: 55, LastMeasuredMs: 55,
		},
		{
			ID: 205, Name: "TLSRec-SNI1B+Split-2-d2ms", Type: 6,
			SplitPos: 2, SplitDelayMs: 2, TLSRecPos: -201, Score: 67,
			VideoVerified: true, HTTPVerified: false, VideoMeasuredMs: 10, LastMeasuredMs: 10,
		},
	}
	if err := SaveStrategies(poolPath, seeded); err != nil {
		t.Fatalf("SaveStrategies: %v", err)
	}

	mgr := NewStrategyPoolManager(poolPath, activePath, nil)
	got := mgr.Active()
	if got.Name != "TLSRec-SNI1B+Split-2-d1ms" {
		t.Fatalf("expected HTTPVerified d1ms (55ms) to outrank d0ms (20ms, diff 35ms <= 40ms) and unverified d2ms, got %+v", got)
	}
	list := mgr.List()
	if len(list) != 3 || list[1].Name != "TLSRec-SNI1B+Split-2-d0ms" || list[2].Name != "TLSRec-SNI1B+Split-2-d2ms" {
		t.Fatalf("unexpected ranking order: %+v", list)
	}

	// Verify repo working_desync_strategies.json validates both WinDivert kernel strategies
	// (either MultiSplit+MultiDisorder scramblers or AutoTTL/FakeTTL + FakeTLS decoys) and
	// SplitPos 1..2 SplitDelayMs 1..2 socket fallbacks.
	diskStrats, err := LoadStrategies(filepath.Join("..", "..", "data", "working_desync_strategies.json"))
	if err != nil {
		t.Fatalf("LoadStrategies: %v", err)
	}
	for _, s := range diskStrats {
		if s.IsKernelStrategy() {
			validNoFake := s.MultiDisorder && s.MultiSplit > 0
			validFake := (s.AutoTTL || s.FakeTTL > 0) && s.FakeTLS
			if (!validNoFake && !validFake) || s.TLSRecPos > -104 {
				t.Fatalf("invalid kernel strategy in working_desync_strategies.json: %+v", s)
			}
			continue
		}
		if s.SplitPos < 1 || s.SplitPos > 2 || s.SplitDelayMs < 1 || s.SplitDelayMs > 2 || s.TLSRecPos > -104 {
			t.Fatalf("invalid seeded socket strategy in working_desync_strategies.json: %+v", s)
		}
		if s.Engine == "socket" && (s.FakeTTL < 1 || s.FakeTTL > 5 || !s.Disorder) {
			t.Fatalf("invalid seeded ByeDPI socket strategy in working_desync_strategies.json: %+v", s)
		}
	}
}

func TestGenerateTLS12ClientHello_And_DiverseMechanismStandby(t *testing.T) {
	hello12 := GenerateTLS12ClientHello("www.youtube.com")
	if len(hello12) != 192 || hello12[0] != 0x16 || hello12[1] != 0x03 || hello12[2] != 0x03 || hello12[5] != 0x01 {
		t.Fatalf("invalid Schannel TLS 1.2 ClientHello: len=%d prefix=%x", len(hello12), hello12[:min(8, len(hello12))])
	}
	sniStart, sniEnd, sni := FindSNIOffset(hello12)
	if !IsTLSClientHello(hello12) || sni != "www.youtube.com" || sniStart != 101 || sniEnd != 116 {
		t.Fatalf("TLS 1.2 ClientHello SNI mismatch: valid=%v start=%d end=%d sni=%q", IsTLSClientHello(hello12), sniStart, sniEnd, sni)
	}
	// Must NOT advertise TLS 1.3 cipher 0x1301 so DPI evaluates authentic compact TLS 1.2 profile.
	if bytes.Contains(hello12, []byte{0x13, 0x01}) {
		t.Fatalf("TLS 1.2 ClientHello unexpectedly advertises TLS 1.3 cipher suite")
	}

	dir := t.TempDir()
	mgr := NewStrategyPoolManager(filepath.Join(dir, "pool.json"), filepath.Join(dir, "active.json"), nil)
	mgr.mu.Lock()
	mgr.pool = []Strategy{
		{ID: 201, Name: "TLSRec-SNI1B+Split-2-d1ms", Type: 6, SplitPos: 2, SplitDelayMs: 1, TLSRecPos: -201, Score: 68, LastMeasuredMs: 90, VideoVerified: true, HTTPVerified: true},
		{ID: 205, Name: "TLSRec-SNI1B+Split-2-d2ms", Type: 6, SplitPos: 2, SplitDelayMs: 2, TLSRecPos: -201, Score: 67, LastMeasuredMs: 92, VideoVerified: true, HTTPVerified: true},
		{ID: 4201, Name: "Sock-TTL2-Dis+R-201-S2-d1ms", Type: 6, Engine: "socket", FakeTTL: 2, Disorder: true, SplitPos: 2, SplitDelayMs: 1, TLSRecPos: -201, Score: 72, LastMeasuredMs: 130, VideoVerified: true, HTTPVerified: true},
		{ID: 722, Name: "WD-TTL2-FakeTLS-Seq10K-MD-S2", Type: 7, Engine: "windivert", FakeTTL: 2, FakeSeqOffset: -10000, FakeTLS: true, MultiSplit: 4, MultiDisorder: true, Disorder: true, SplitPos: 2, TLSRecPos: -201, Score: 99, LastMeasuredMs: 110, VideoVerified: true, HTTPVerified: true, TLS12Verified: true},
	}
	sortStrategiesByRank(mgr.pool)
	mgr.mu.Unlock()

	if top := mgr.pool[0]; top.Name != "WD-TTL2-FakeTLS-Seq10K-MD-S2" {
		t.Fatalf("expected TLS12Verified kernel strategy ranked #1 ahead of faster TLS13-only TLSRec, got %+v", top)
	}

	diverse := mgr.SelectDiverseStandby(mgr.pool[1], 2)
	if len(diverse) != 2 {
		t.Fatalf("SelectDiverseStandby len = %d, want 2: %+v", len(diverse), diverse)
	}
	for _, s := range diverse {
		if s.Name == "TLSRec-SNI1B+Split-2-d2ms" {
			t.Fatalf("SelectDiverseStandby failed to skip same-mechanism -201 clone when distinct TTL/MultiDisorder standbys exist: %+v", diverse)
		}
	}

	kernelStandby := mgr.SelectDiverseStandby(mgr.pool[0], 2)
	if len(kernelStandby) == 0 || kernelStandby[0].Engine != "socket" {
		t.Fatalf("expected SelectDiverseStandby for failing kernel strategy to prioritize ByeDPI socket Disorder standby, got %+v", kernelStandby)
	}
}

func makeSelfSignedTLSConfigForHosts(t *testing.T, hosts ...string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: hosts[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     hosts,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
}

func TestBenchmarkVideoHTTPSWithDialer_RealTLSServerAndStartupUpgrade(t *testing.T) {
	tlsCfg := makeSelfSignedTLSConfigForHosts(t,
		"rr1---sn-test.googlevideo.com",
		"rr2---sn-aj5go5-53.c.youtube.com",
		"rr2---sn-aj5go5-53.googlevideo.com",
		"r1---sn-4g5e6nzz.googlevideo.com",
		"rr5---sn-q4fl6nd6.googlevideo.com",
		"manifest.googlevideo.com",
	)
	var statusCode atomic.Int32
	statusCode.Store(http.StatusNoContent)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(statusCode.Load()))
	}))
	srv.TLS = tlsCfg
	srv.StartTLS()
	defer srv.Close()

	cert, err := x509.ParseCertificate(tlsCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	certPool := x509.NewCertPool()
	certPool.AddCert(cert)

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	strat := DefaultStrategies()[0]

	// 1. Real TLS handshake + HTTP 204 passes BenchmarkVideoHTTPSWithDialer.
	ctx := WithBenchmarkRootCAs(context.Background(), certPool)
	ms, err := BenchmarkVideoHTTPSWithDialer(ctx, host, port, "rr1---sn-test.googlevideo.com", strat, nil)
	if err != nil || ms <= 0 {
		t.Fatalf("BenchmarkVideoHTTPSWithDialer failed: ms=%d err=%v", ms, err)
	}

	// 2. HTTP 503 fails BenchmarkVideoHTTPSWithDialer.
	statusCode.Store(http.StatusServiceUnavailable)
	if _, err := BenchmarkVideoHTTPSWithDialer(ctx, host, port, "rr1---sn-test.googlevideo.com", strat, nil); err == nil {
		t.Fatal("expected BenchmarkVideoHTTPSWithDialer to reject HTTP 503")
	}
	statusCode.Store(http.StatusNoContent)

	// 3. Raw 6-byte ServerHello-only loopback server fails BenchmarkVideoHTTPSWithDialer
	//    while remaining backwards-compatible with BenchmarkStrategyWithSNIDialer.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("raw listen: %v", err)
	}
	defer rawLn.Close()
	go func() {
		for {
			c, aErr := rawLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				for {
					_ = conn.SetReadDeadline(time.Now().Add(35 * time.Millisecond))
					n, rErr := conn.Read(buf)
					if n == 0 || rErr != nil {
						break
					}
				}
				_ = conn.SetReadDeadline(time.Time{})
				_, _ = conn.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00})
			}(c)
		}
	}()
	rawHost, rawPortStr, _ := net.SplitHostPort(rawLn.Addr().String())
	rawPort, _ := strconv.Atoi(rawPortStr)
	if _, err := BenchmarkStrategyWithSNIDialer(context.Background(), rawHost, rawPort, "www.youtube.com", strat, nil); err != nil {
		t.Fatalf("BenchmarkStrategyWithSNIDialer legacy ServerHello failed: %v", err)
	}
	if _, err := BenchmarkVideoHTTPSWithDialer(ctx, rawHost, rawPort, "rr1---sn-test.googlevideo.com", strat, nil); err == nil {
		t.Fatal("expected BenchmarkVideoHTTPSWithDialer to fail on raw 6B ServerHello server")
	}

	// 4. StrategyPoolManager.Start() triggers needStartupUpgrade when pool lacks HTTPVerified,
	//    upgrading existing strategies with VideoVerified=true & HTTPVerified=true.
	dir := t.TempDir()
	poolPath := filepath.Join(dir, "working_desync_strategies.json")
	activePath := filepath.Join(dir, "working_desync_strategy.json")
	legacy := []Strategy{
		{ID: 201, Name: "TLSRec-SNI1B+Split-2-d1ms", Type: 6, SplitPos: 2, SplitDelayMs: 1, TLSRecPos: -201, Score: 68, VideoVerified: true, HTTPVerified: false},
	}
	if err := SaveStrategies(poolPath, legacy); err != nil {
		t.Fatalf("SaveStrategies: %v", err)
	}

	mgr := NewStrategyPoolManager(poolPath, activePath, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	})
	mgr.SetRootCAsForTest(certPool)
	mgr.Start(context.Background())
	defer mgr.Stop()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if act := mgr.Active(); act.HTTPVerified && act.VideoVerified && mgr.Count() == 31 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	act := mgr.Active()
	if !act.HTTPVerified || !act.VideoVerified || mgr.Count() != 31 {
		t.Fatalf("expected startup upgrade to populate 31 VideoVerified+HTTPVerified strategies, got count=%d active=%+v", mgr.Count(), act)
	}
}

func TestStrategyPoolManager_EvolveNowAndIsolatedZeroFlip(t *testing.T) {
	dir := t.TempDir()
	poolPath := filepath.Join(dir, "working_desync_strategies.json")
	activePath := filepath.Join(dir, "working_desync_strategy.json")

	mgr := NewStrategyPoolManager(poolPath, activePath, nil)
	mgr.SetIntervalsForTest(time.Hour)
	mgr.SetKernelEnabled(true)

	// Guard GlobalKernelEngine active strategy against background mutation during probe/evolve.
	ke := GlobalKernelEngine()
	sentinelGlobal := KernelStrategies()[0]
	prevActive := ke.ActiveStrategy()
	restoreFlag := ke.SetActiveForTest(ke.IsActive())
	ke.SetActiveStrategy(sentinelGlobal)
	t.Cleanup(func() {
		restoreFlag()
		ke.SetActiveStrategy(prevActive)
	})

	// Seed 31 strategies: active (12ms) + 29 solid (45ms) + 1 slow backup (480ms).
	seed := make([]Strategy, 0, config.TargetDesyncPoolSize)
	seed = append(seed, Strategy{
		ID: 201, Name: "TLSRec-SNI1B+Split-2-d1ms", Type: 6, SplitPos: 2, SplitDelayMs: 1, TLSRecPos: -201,
		HTTPVerified: true, VideoVerified: true, LastMeasuredMs: 12, VideoMeasuredMs: 14, Score: 68,
	})
	for i := 1; i < config.TargetDesyncPoolSize-1; i++ {
		seed = append(seed, Strategy{
			ID: 500 + i, Name: fmt.Sprintf("Seed-Backup-%02d", i), Type: 6, SplitPos: 2, SplitDelayMs: 1, TLSRecPos: -202,
			HTTPVerified: true, VideoVerified: true, LastMeasuredMs: 45, VideoMeasuredMs: 45, Score: 60,
		})
	}
	slowName := "Seed-Slow-Backup"
	seed = append(seed, Strategy{
		ID: 599, Name: slowName, Type: 6, SplitPos: 5, SplitDelayMs: 4, TLSRecPos: -104,
		HTTPVerified: false, VideoVerified: false, LastMeasuredMs: 480, Score: 40,
	})
	if err := SaveStrategies(poolPath, seed); err != nil {
		t.Fatalf("SaveStrategies: %v", err)
	}
	if err := SaveActiveStrategy(activePath, seed[0]); err != nil {
		t.Fatalf("SaveActiveStrategy: %v", err)
	}

	mgr = NewStrategyPoolManager(poolPath, activePath, nil)
	mgr.SetIntervalsForTest(time.Hour)
	if mgr.Count() != 31 {
		t.Fatalf("expected seeded pool size 31 (1 active + 30 backups), got %d", mgr.Count())
	}

	// Custom benchFn verifies evolved mutant completes in 9ms (< 480ms slow backup)
	// and never calls GlobalKernelEngine().SetActiveStrategy during background evaluation.
	var benchCalls atomic.Int32
	mgr.SetBenchFuncForTest(func(ctx context.Context, host string, port int, strat Strategy) (int64, error) {
		benchCalls.Add(1)
		if ke.ActiveStrategy().Name != sentinelGlobal.Name {
			t.Errorf("background benchmark disturbed GlobalKernelEngine active strategy: %q", ke.ActiveStrategy().Name)
		}
		if strings.HasPrefix(strat.Name, "Evolve-") {
			return 9, nil
		}
		return 60, nil
	})

	evolvedCount := mgr.EvolveNow(context.Background(), 6)
	if evolvedCount <= 0 || benchCalls.Load() == 0 {
		t.Fatalf("expected EvolveNow to test and swap in faster evolved strategy, evolved=%d calls=%d", evolvedCount, benchCalls.Load())
	}
	if mgr.Count() != 31 {
		t.Fatalf("expected pool size to stay 31 after evolution, got %d", mgr.Count())
	}
	hasEvolve := false
	hasSlow := false
	for _, s := range mgr.List() {
		if strings.HasPrefix(s.Name, "Evolve-") {
			hasEvolve = true
		}
		if s.Name == slowName {
			hasSlow = true
		}
	}
	if !hasEvolve || hasSlow {
		t.Fatalf("expected faster Evolve-* mutant to replace %q, hasEvolve=%v hasSlow=%v", slowName, hasEvolve, hasSlow)
	}

	// Instant failover promotes top standby synchronously and signals replenish.
	activeBeforeFail := mgr.Active().Name
	next, promoted := mgr.ReportFailure(activeBeforeFail)
	if !promoted || next.Name == "" || next.Name == activeBeforeFail {
		t.Fatalf("expected immediate standby failover on ReportFailure(%q), got next=%+v promoted=%v", activeBeforeFail, next, promoted)
	}
}

func TestStrategyPoolManager_AuditPreservesKernelWhenInactive(t *testing.T) {
	ke := GlobalKernelEngine()
	t.Cleanup(ke.SetActiveForTest(false))

	dir := t.TempDir()
	poolPath := filepath.Join(dir, "working_desync_strategies.json")
	activePath := filepath.Join(dir, "working_desync_strategy.json")

	// Seed 2 kernel strategies + 1 working socket strategy on loopback TLS server.
	tlsCfg := makeSelfSignedTLSConfig(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	seed := append(KernelStrategies()[:2], Strategy{
		ID: 201, Name: "TLSRec-SNI1B+Split-2-d1ms", Type: 6, SplitPos: 2, SplitDelayMs: 1, TLSRecPos: -201, Score: 68,
	})
	if err := SaveStrategies(poolPath, seed); err != nil {
		t.Fatalf("SaveStrategies: %v", err)
	}

	mgr := NewStrategyPoolManager(poolPath, activePath, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
	})
	mgr.auditPool(context.Background())

	kernelKept := 0
	for _, s := range mgr.List() {
		if s.IsKernelStrategy() {
			kernelKept++
		}
	}
	if kernelKept != 2 || mgr.Count() < 2 {
		t.Fatalf("expected auditPool to preserve 2 kernel strategies while WinDivert is inactive, kept=%d total=%d", kernelKept, mgr.Count())
	}
}

func TestStrategyPoolManager_AuditDoesNotShrinkPoolWhenKernelInactive(t *testing.T) {
	ke := GlobalKernelEngine()
	t.Cleanup(ke.SetActiveForTest(false))

	dir := t.TempDir()
	poolPath := filepath.Join(dir, "working_desync_strategies.json")
	activePath := filepath.Join(dir, "working_desync_strategy.json")

	diskStrats, err := LoadStrategies(filepath.Join("..", "..", "data", "working_desync_strategies.json"))
	if err != nil {
		t.Fatalf("LoadStrategies: %v", err)
	}
	if len(diskStrats) != config.TargetDesyncPoolSize {
		t.Fatalf("expected %d disk strategies, got %d", config.TargetDesyncPoolSize, len(diskStrats))
	}
	if err := SaveStrategies(poolPath, diskStrats); err != nil {
		t.Fatalf("SaveStrategies: %v", err)
	}
	if err := SaveActiveStrategy(activePath, diskStrats[0]); err != nil {
		t.Fatalf("SaveActiveStrategy: %v", err)
	}

	// Simulate unreachable DPI-blocked targets while WinDivert is inactive:
	// auditPool must preserve all 31 strategies instead of shrinking 31 -> 16 on disk.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	mgr := NewStrategyPoolManager(poolPath, activePath, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 50 * time.Millisecond}).DialContext(ctx, "tcp", deadAddr)
	})
	mgr.auditPool(context.Background())

	if mgr.Count() != config.TargetDesyncPoolSize {
		t.Fatalf("expected auditPool to keep full %d strategies without WinDivert, got %d", config.TargetDesyncPoolSize, mgr.Count())
	}
	reloaded, err := LoadStrategies(poolPath)
	if err != nil || len(reloaded) != config.TargetDesyncPoolSize {
		t.Fatalf("expected reloaded pool to keep %d strategies on disk, got %d (err=%v)", config.TargetDesyncPoolSize, len(reloaded), err)
	}
}

func TestStrategyPoolManager_RespectsShouldRunBackgroundProbeGate(t *testing.T) {
	mgr := NewStrategyPoolManager("", "", nil)
	var benchCalls atomic.Int32
	mgr.SetBenchFuncForTest(func(ctx context.Context, host string, port int, s Strategy) (int64, error) {
		benchCalls.Add(1)
		return 15, nil
	})
	mgr.SetShouldRunBackgroundProbe(func() bool { return false })
	mgr.SetIntervalsForTest(30 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	mgr.Start(ctx)
	time.Sleep(110 * time.Millisecond)
	cancel()
	mgr.Stop()

	if got := benchCalls.Load(); got != 0 {
		t.Fatalf("expected 0 background benchmark calls when probe gate is false, got %d", got)
	}
}

func TestBenchPrimaryResolved(t *testing.T) {
	if benchPrimaryResolved(nil) {
		t.Fatal("expected false for nil context")
	}
	if benchPrimaryResolved(context.Background()) {
		t.Fatal("expected false when resolved hosts map is missing")
	}
	ctxOnlyVideo := context.WithValue(context.Background(), benchResolvedHostsKey{}, map[string]string{
		"manifest.googlevideo.com": "142.251.1.1",
	})
	if benchPrimaryResolved(ctxOnlyVideo) {
		t.Fatal("expected false when primary web target is unresolved")
	}
	ctxReady := context.WithValue(context.Background(), benchResolvedHostsKey{}, map[string]string{
		defaultPoolBenchTargets[0].addr: "142.251.152.4",
	})
	if !benchPrimaryResolved(ctxReady) {
		t.Fatal("expected true when primary web target has IPv4 resolved")
	}
}

func TestStrategyPoolManager_ReportVideoFailureRotatesOnTwoStalls(t *testing.T) {
	mgr := NewStrategyPoolManager("", "", nil)
	mgr.SetIntervalsForTest(time.Hour)
	stratA := Strategy{ID: 901, Name: "SplitOnly-A", Type: 6, Engine: "socket", SplitPos: 1, TLSRecPos: -201, VideoVerified: true, Score: 90}
	stratB := Strategy{ID: 902, Name: "TTLDisorder-B", Type: 5, Engine: "socket", SplitPos: 2, FakeTTL: 3, Disorder: true, TLSRecPos: 0, VideoVerified: true, Score: 85}
	mgr.mu.Lock()
	mgr.pool = []Strategy{stratA, stratB}
	mgr.active = stratA
	mgr.mu.Unlock()

	if _, rotated := mgr.ReportVideoFailure(stratA.Name); rotated {
		t.Fatal("expected first video stall strike NOT to rotate strategy immediately")
	}
	next, rotated := mgr.ReportVideoFailure(stratA.Name)
	if !rotated || next.Name != stratB.Name {
		t.Fatalf("expected second video stall strike to rotate from %s to distinct standby %s, got rotated=%v next=%s",
			stratA.Name, stratB.Name, rotated, next.Name)
	}
	if cur := mgr.Active(); cur.Name != stratB.Name {
		t.Fatalf("expected active strategy to be updated to %s, got %s", stratB.Name, cur.Name)
	}
}
