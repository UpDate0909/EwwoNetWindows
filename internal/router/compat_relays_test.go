package router

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"ewwonet/internal/protocols/manager"
)

func reserveFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestRouter_DynamicCompatRelaysForwardStopAndReportConflicts(t *testing.T) {
	setupIsolatedRouterConfig(t)

	echoAddr, stopEcho := startLoopbackEchoServer(t)
	defer stopEcho()

	pm := manager.NewManager(DialPhysicalOrDirect)
	rtr := NewRouter(pm, nil, nil, t.TempDir())
	rtr.SetListenAddr("127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rtr.Start(ctx); err != nil {
		t.Fatalf("rtr.Start: %v", err)
	}
	defer func() { _ = rtr.Stop() }()

	// Occupy one port to verify SyncCompatRelays reports conflict instead of crashing.
	busyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen busy: %v", err)
	}
	defer busyLn.Close()
	busyPort := busyLn.Addr().(*net.TCPAddr).Port

	deadPort := reserveFreeLoopbackPort(t)
	active, failed := rtr.SyncCompatRelays(ctx, []int{deadPort, busyPort}, map[int][]string{
		deadPort: {"Gemini.exe"},
		busyPort: {"OtherApp.exe"},
	})
	if len(active) != 1 || active[0] != deadPort {
		t.Fatalf("expected active=[%d], got %v", deadPort, active)
	}
	if _, ok := failed[busyPort]; !ok {
		t.Fatalf("expected busyPort %d reported in failed map, got %v", busyPort, failed)
	}

	// Idempotent second call keeps the relay bound with zero churn.
	active2, _ := rtr.SyncCompatRelays(ctx, []int{deadPort}, nil)
	if len(active2) != 1 || active2[0] != deadPort {
		t.Fatalf("expected idempotent active=[%d], got %v", deadPort, active2)
	}

	// Real HTTP CONNECT traffic through the dynamic compatibility port reaches the echo server.
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", deadPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial compat relay: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("expected 200 Connection Established, got %q err=%v", statusLine, err)
	}
	for {
		line, hErr := br.ReadString('\n')
		if hErr != nil {
			t.Fatalf("read header: %v", hErr)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	payload := []byte("HELLO-FROM-COMPAT-RELAY")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q want %q", got, payload)
	}

	// StopCompatRelays immediately closes the listener.
	rtr.StopCompatRelays()
	if ports := rtr.CompatRelayPorts(); len(ports) != 0 {
		t.Fatalf("expected no active compat relays after stop, got %v", ports)
	}
	if c2, dErr := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", deadPort), 400*time.Millisecond); dErr == nil {
		_ = c2.Close()
		t.Fatalf("expected deadPort %d closed after StopCompatRelays", deadPort)
	}
}
