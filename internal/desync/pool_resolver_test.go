package desync

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
)

func TestResolveBenchHostListPassUsesInjectedResolver(t *testing.T) {
	var called atomic.Int32
	fn := func(ctx context.Context, host string) ([]net.IP, error) {
		called.Add(1)
		return []net.IP{net.ParseIP("198.51.100.7")}, nil
	}
	res := resolveBenchHostListPass(context.Background(), []string{"example.invalid"}, fn)
	if called.Load() != 1 {
		t.Fatalf("expected injected resolver called once, got %d", called.Load())
	}
	if got := res["example.invalid"]; got != "198.51.100.7" {
		t.Fatalf("expected 198.51.100.7, got %q", got)
	}
}
