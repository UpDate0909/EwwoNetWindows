//go:build !windows

package tun

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestManagerCloseFDNowAndStopBounded(t *testing.T) {
	origCloseTimeout := netstackCloseTimeout
	origPumpTimeout := tunPumpWaitTimeout
	netstackCloseTimeout = 250 * time.Millisecond
	tunPumpWaitTimeout = 250 * time.Millisecond
	t.Cleanup(func() {
		netstackCloseTimeout = origCloseTimeout
		tunPumpWaitTimeout = origPumpTimeout
	})

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	defer unix.Close(fds[1])

	mgr := NewManager("127.0.0.1:0", nil)
	mgr.SetDialTarget(func(ctx context.Context, network, dstAddr, sni string) (net.Conn, error) {
		time.Sleep(5 * time.Second)
		return nil, context.DeadlineExceeded
	})

	if err := mgr.StartWithFD(context.Background(), fds[0], 1400); err != nil {
		t.Fatalf("StartWithFD: %v", err)
	}
	if !mgr.IsRunning() {
		t.Fatal("expected Manager.IsRunning() = true after StartWithFD")
	}

	start := time.Now()
	if err := mgr.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("Stop took %v; expected bounded fast teardown", elapsed)
	}
	if mgr.IsRunning() {
		t.Fatal("expected Manager.IsRunning() = false after Stop")
	}
}
