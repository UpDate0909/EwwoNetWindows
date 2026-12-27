package tun

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func resetAGCoexistForTest(t *testing.T) {
	t.Helper()
	agToolMu.Lock()
	origProbe := externalAGProbeFunc
	origDetector := externalAGDetectorFn
	origCompat := internalAGCompatActiveFn
	agToolCheckedAt = time.Time{}
	agToolCached = false
	agToolMu.Unlock()

	t.Cleanup(func() {
		agToolMu.Lock()
		externalAGProbeFunc = origProbe
		externalAGDetectorFn = origDetector
		internalAGCompatActiveFn = origCompat
		agToolCheckedAt = time.Time{}
		agToolCached = false
		agToolMu.Unlock()
	})
}

func TestAGCoexistDefaultProbePort53129AndSelfCompatSuppression(t *testing.T) {
	resetAGCoexistForTest(t)

	if agToolProxyAddr != "127.0.0.1:53129" {
		t.Fatalf("agToolProxyAddr = %q, want 127.0.0.1:53129", agToolProxyAddr)
	}

	// Bind real listener on 127.0.0.1:53129 when free, or verify live listener already accepting on 127.0.0.1:53129,
	// so all three real 127.0.0.1:53129 probe & self-compat suppression checks run unconditionally without skipping.
	if ln, err := net.Listen("tcp4", agToolProxyAddr); err == nil {
		defer ln.Close()
		go func() {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				_ = c.Close()
			}
		}()
	} else {
		probeConn, dialErr := net.DialTimeout("tcp4", agToolProxyAddr, 500*time.Millisecond)
		if dialErr != nil {
			// Skip self-listen assert only if another OS process binds 53129 but stalls under CPU load; re-check once cleanly.
			probeConn, dialErr = net.DialTimeout("tcp4", agToolProxyAddr, time.Second)
			if dialErr != nil {
				t.Fatalf("127.0.0.1:53129 unavailable (listen err=%v, dial err=%v)", err, dialErr)
			}
		}
		_ = probeConn.Close()
	}

	// 1. With internal compat inactive and external detector nil, default probe sees 127.0.0.1:53129 -> true.
	SetExternalAGDetector(nil)
	SetInternalAGCompatActiveFn(func() bool { return false })
	if !IsExternalAGToolActive() {
		t.Fatal("expected IsExternalAGToolActive=true when 127.0.0.1:53129 is listening and compat is inactive")
	}

	// 2. Self-compat suppression: when internal compat holds 127.0.0.1:53129 and external detector returns false,
	// default probe MUST NOT dial 127.0.0.1:53129 and MUST return false.
	var extFlag atomic.Bool
	SetExternalAGDetector(func() bool { return extFlag.Load() })
	SetInternalAGCompatActiveFn(func() bool { return true })
	if IsExternalAGToolActive() {
		t.Fatal("expected self-compat suppression to prevent self-detection on 127.0.0.1:53129")
	}

	// 3. Unless external detector says true (e.g. Toolhelp32 detected ag_dns.exe), then it MUST return true.
	extFlag.Store(true)
	agToolMu.Lock()
	agToolCheckedAt = time.Time{}
	agToolMu.Unlock()
	if !IsExternalAGToolActive() {
		t.Fatal("expected IsExternalAGToolActive=true when external detector returns true despite compat active")
	}
}

func TestAGCoexistExternalDetectorAndSubnets(t *testing.T) {
	resetAGCoexistForTest(t)

	// 1. External detector active -> AGServerSubnets & relay hostnames must match.
	SetExternalAGDetector(func() bool { return true })
	SetInternalAGCompatActiveFn(func() bool { return true })

	if !IsExternalAGToolActive() {
		t.Fatal("expected IsExternalAGToolActive=true when external detector is true")
	}
	if len(AGServerSubnets) != 8 {
		t.Fatalf("expected 8 AGServerSubnets, got %d", len(AGServerSubnets))
	}
	for _, s := range AGServerSubnets {
		ip := net.ParseIP(s.IP).To4()
		if ip == nil {
			t.Fatalf("invalid subnet IP %q", s.IP)
		}
		sample := net.IPv4(ip[0], ip[1], ip[2], 42).String()
		if !IsExternalAGServerEndpoint(sample, "") {
			t.Fatalf("expected %s to match AGServerSubnets (%s/%s)", sample, s.IP, s.Mask)
		}
	}
	if !IsExternalAGServerEndpoint("1.2.3.4", "relay.nova-app.eu") {
		t.Fatal("expected relay.nova-app.eu to match external AG server infra")
	}
	if !IsExternalAGServerEndpoint("1.2.3.4:443", "us1.ag-proxy.example:443") {
		t.Fatal("expected ag-proxy host to match external AG server infra")
	}
	if IsExternalAGServerEndpoint("8.8.8.8", "dns.google") {
		t.Fatal("unexpected AG match for 8.8.8.8 / dns.google")
	}

	// 2. When external detector is false and compat active, zero-leak standalone mode disables AG bypass.
	SetExternalAGDetector(func() bool { return false })
	SetInternalAGCompatActiveFn(func() bool { return true })

	if IsExternalAGToolActive() {
		t.Fatal("expected IsExternalAGToolActive=false when external detector is false and compat is active")
	}
	if IsExternalAGServerEndpoint("185.251.90.12", "") {
		t.Fatal("expected AG subnet bypass disabled in standalone mode")
	}
	if IsExternalAGServerEndpoint("1.2.3.4", "relay.nova-app.eu") {
		t.Fatal("expected AG domain bypass disabled in standalone mode")
	}
}

func TestLookupFastIPBounded(t *testing.T) {
	if got := LookupFastIPBounded("1.1.1.1:443", 100*time.Millisecond); got != "1.1.1.1" {
		t.Fatalf("LookupFastIPBounded(1.1.1.1:443) = %q, want 1.1.1.1", got)
	}
	if got := LookupFastIPBounded("", 100*time.Millisecond); got != "" {
		t.Fatalf("LookupFastIPBounded('') = %q, want empty", got)
	}
	if got := LookupFastIPBounded("::1", 100*time.Millisecond); got != "" {
		t.Fatalf("LookupFastIPBounded('::1') = %q, want empty for IPv6", got)
	}
}
