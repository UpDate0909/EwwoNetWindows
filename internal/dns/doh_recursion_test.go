package dns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestBootstrapIPFilterPreventsRecursionAndSkipsGeoForStaticDoH(t *testing.T) {
	bootstrapIPFilterMu.RLock()
	origFn := bootstrapIPBannedFn
	bootstrapIPFilterMu.RUnlock()
	t.Cleanup(func() {
		SetBootstrapIPBlacklistChecker(origFn)
	})

	var calls atomic.Int32
	SetBootstrapIPBlacklistChecker(func(ctx context.Context, ips []string) map[string]bool {
		calls.Add(1)
		// Re-enter filterAllowedBootstrapIPs: must short-circuit instead of recursing infinitely.
		got := filterAllowedBootstrapIPs(ctx, []string{"203.0.113.10"})
		if len(got) != 1 || got[0] != "203.0.113.10" {
			t.Errorf("expected re-entrant filter to pass IP through without recursion, got %v", got)
		}
		return nil
	})

	// 1. Dynamic IP invokes checker once, while nested call short-circuits.
	res := filterAllowedBootstrapIPs(context.Background(), []string{"203.0.113.20"})
	if len(res) != 1 || res[0] != "203.0.113.20" {
		t.Fatalf("unexpected filtered result: %v", res)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly 1 checker call, got %d", calls.Load())
	}

	// 2. Curated BootstrapDoHIPs (e.g. cloudflare-dns.com) must NEVER call remote GeoIP checker.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	calls.Store(0)
	dialFn := NewPhysicalBootstrapDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	})
	conn, err := dialFn(context.Background(), "tcp", net.JoinHostPort("cloudflare-dns.com", port))
	if err != nil {
		t.Fatalf("bootstrap dial failed: %v", err)
	}
	_ = conn.Close()
	if calls.Load() != 0 {
		t.Fatalf("curated static DoH host must not invoke bootstrapIPBannedFn, got %d calls", calls.Load())
	}
}
