package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func buildTestAResponse(id uint16, domain string, ip [4]byte, ttl uint32) []byte {
	q := BuildDNSQuery(id, domain, TypeA)
	out := make([]byte, len(q))
	copy(out, q)
	binary.BigEndian.PutUint16(out[2:4], 0x8180)
	binary.BigEndian.PutUint16(out[6:8], 1)
	ans := make([]byte, 16)
	binary.BigEndian.PutUint16(ans[0:2], 0xC00C)
	binary.BigEndian.PutUint16(ans[2:4], TypeA)
	binary.BigEndian.PutUint16(ans[4:6], 1)
	binary.BigEndian.PutUint32(ans[6:10], ttl)
	binary.BigEndian.PutUint16(ans[10:12], 4)
	copy(ans[12:16], ip[:])
	return append(out, ans...)
}

func TestDoHClientExchangeStaggeredRaceBeatsSlowEndpoints(t *testing.T) {
	slowSrv1 := newTestWireDoHServer(t, 2500*time.Millisecond, "a")
	defer slowSrv1.Close()
	slowSrv2 := newTestWireDoHServer(t, 2500*time.Millisecond, "a")
	defer slowSrv2.Close()

	var fastHits atomic.Int32
	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fastHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		if len(body) < 2 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		qid := binary.BigEndian.Uint16(body[0:2])
		pkt := buildTestAResponse(qid, "race.example.org", [4]byte{93, 184, 216, 34}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(pkt)
	}))
	defer fastSrv.Close()

	client := NewDoHClient(nil)
	client.SetEndpoints([]string{slowSrv1.URL, slowSrv2.URL, fastSrv.URL})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	start := time.Now()
	resp, err := client.Exchange(ctx, BuildDNSQuery(0x4242, "race.example.org", TypeA))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("staggered DoH Exchange failed: %v (elapsed=%v)", err, elapsed)
	}
	ips, _ := ExtractAnswerIPs(resp)
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected DoH answer IPs: %v", ips)
	}
	if fastHits.Load() != 1 {
		t.Fatalf("expected fast 3rd endpoint hit=1, got %d", fastHits.Load())
	}
	if elapsed >= 1500*time.Millisecond {
		t.Fatalf("expected staggered race to rescue fast 3rd endpoint in <1.5s, took %v", elapsed)
	}
}

func TestDoHClientStaleCacheFallbackOnOutageAndSkipsDeadIP(t *testing.T) {
	var failUpstream atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failUpstream.Load() {
			http.Error(w, "temporary outage", http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		qid := binary.BigEndian.Uint16(body[0:2])
		pkt := buildTestAResponse(qid, "stale.example.org", [4]byte{198, 51, 100, 77}, 30)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(pkt)
	}))
	defer srv.Close()

	client := NewDoHClient(nil)
	client.SetEndpoints([]string{srv.URL})

	resp1, err := client.Exchange(context.Background(), BuildDNSQuery(0x1111, "stale.example.org", TypeA))
	if err != nil {
		t.Fatalf("initial Exchange failed: %v", err)
	}
	ips1, _ := ExtractAnswerIPs(resp1)
	if len(ips1) != 1 || ips1[0].String() != "198.51.100.77" {
		t.Fatalf("unexpected initial IPs: %v", ips1)
	}

	// Expire primary cache entry while upstream is in outage -> stale fallback should rescue.
	key := cacheKey{name: "stale.example.org", qtype: TypeA, qclass: 1}
	client.mu.Lock()
	e := client.cache[key]
	e.expiresAt = time.Now().Add(-time.Second)
	client.cache[key] = e
	client.mu.Unlock()
	failUpstream.Store(true)

	resp2, err := client.Exchange(context.Background(), BuildDNSQuery(0x2222, "stale.example.org", TypeA))
	if err != nil {
		t.Fatalf("expected stale fallback during upstream outage, got err=%v", err)
	}
	if binary.BigEndian.Uint16(resp2[0:2]) != 0x2222 {
		t.Fatalf("expected rewritten query ID 0x2222, got 0x%x", binary.BigEndian.Uint16(resp2[0:2]))
	}
	ips2, _ := ExtractAnswerIPs(resp2)
	if len(ips2) != 1 || !ips2[0].Equal(net.ParseIP("198.51.100.77")) {
		t.Fatalf("unexpected stale IPs: %v", ips2)
	}

	// Marking the IP dead MUST prevent stale cache from returning the dead IP.
	client.MarkDeadIP("198.51.100.77", time.Minute)
	if _, err := client.Exchange(context.Background(), BuildDNSQuery(0x3333, "stale.example.org", TypeA)); err == nil {
		t.Fatal("expected error instead of returning dead IP from stale cache")
	}
}

func TestDoHClientRaceSkipsFastSinkholeEndpoint(t *testing.T) {
	var sinkholeHits atomic.Int32
	fastSinkhole := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sinkholeHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		if len(body) < 2 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		qid := binary.BigEndian.Uint16(body[0:2])
		pkt := buildTestAResponse(qid, "mc.yandex.ru", [4]byte{0, 0, 0, 0}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(pkt)
	}))
	defer fastSinkhole.Close()

	var cleanHits atomic.Int32
	cleanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		if len(body) < 2 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		qid := binary.BigEndian.Uint16(body[0:2])
		pkt := buildTestAResponse(qid, "mc.yandex.ru", [4]byte{77, 88, 21, 119}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(pkt)
	}))
	defer cleanSrv.Close()

	client := NewDoHClient(nil)
	client.SetEndpoints([]string{fastSinkhole.URL, cleanSrv.URL})

	resp, err := client.Exchange(context.Background(), BuildDNSQuery(0x7171, "mc.yandex.ru", TypeA))
	if err != nil {
		t.Fatalf("expected race to fail over from fast 0.0.0.0 sinkhole to clean endpoint: %v", err)
	}
	ips, _ := ExtractAnswerIPs(resp)
	if len(ips) != 1 || ips[0].String() != "77.88.21.119" {
		t.Fatalf("unexpected DoH race answer IPs: %v", ips)
	}
	if sinkholeHits.Load() != 1 || cleanHits.Load() != 1 {
		t.Fatalf("expected both endpoints queried (sinkhole=1, clean=1), got sinkhole=%d clean=%d", sinkholeHits.Load(), cleanHits.Load())
	}
}
