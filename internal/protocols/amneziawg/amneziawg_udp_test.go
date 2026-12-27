package amneziawg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestAwgManager_DialUDPAndPacketValidation(t *testing.T) {
	var nilMgr *AwgManager
	if _, err := nilMgr.DialUDP("1.1.1.1", 53); err == nil {
		t.Fatalf("expected error on nil AwgManager.DialUDP")
	}
	if _, err := nilMgr.DialPacket("1.1.1.1", 53); err == nil {
		t.Fatalf("expected error on nil AwgManager.DialPacket")
	}

	mgr := &AwgManager{stopChan: make(chan struct{})}
	if _, err := mgr.DialUDP("1.1.1.1", 0); err == nil {
		t.Fatalf("expected error for invalid port 0")
	}
	if _, err := mgr.DialPacket("1.1.1.1", 70000); err == nil {
		t.Fatalf("expected error for invalid port 70000")
	}
	if _, err := mgr.DialUDP("1.1.1.1", 53); err == nil {
		t.Fatalf("expected error for stopped AwgManager.DialUDP")
	}
	if _, err := mgr.DialPacket("1.1.1.1", 53); err == nil {
		t.Fatalf("expected error for stopped AwgManager.DialPacket")
	}
	if _, err := DialNodeConfigUDP(AwgNodeConfig{}, "1.1.1.1", 53, time.Second); err == nil {
		t.Fatalf("expected error when keys missing and global Instance is nil")
	}
	if _, err := DialPacketConfig(AwgNodeConfig{}, "1.1.1.1", 53, time.Second); err == nil {
		t.Fatalf("expected error when keys missing and global Instance is nil for DialPacketConfig")
	}
}

func TestAwgNodeManagerBoundsAndFailureRetirement(t *testing.T) {
	StopNodeManagers()
	t.Cleanup(StopNodeManagers)

	nodeManagersMu.Lock()
	for i := 0; i < 6; i++ {
		nodeManagers[fmt.Sprintf("k-%d", i)] = &AwgManager{stopChan: make(chan struct{})}
	}
	evicted := evictExcessNodeManagersLocked(maxCachedNodeManagers)
	remaining := len(nodeManagers)
	nodeManagersMu.Unlock()

	for _, old := range evicted {
		old.Stop()
	}
	if remaining != maxCachedNodeManagers-1 || len(evicted) != 3 {
		t.Fatalf("expected eviction down to %d entries (evicted=3), got remaining=%d evicted=%d",
			maxCachedNodeManagers-1, remaining, len(evicted))
	}

	cfg := AwgNodeConfig{
		Endpoint:      "198.51.100.10:51820",
		PrivateKey:    "priv",
		PeerPublicKey: "pub",
	}
	key := cfg.cacheKey()
	stoppedMgr := &AwgManager{stopChan: make(chan struct{})}
	stoppedMgr.cooldownUntil.Store(time.Now().Add(time.Minute).Unix())

	nodeManagersMu.Lock()
	nodeManagers[key] = stoppedMgr
	nodeManagersMu.Unlock()

	if _, err := DialNodeConfigUDP(cfg, "1.1.1.1", 53, time.Second); err == nil {
		t.Fatalf("expected error from cooldown manager")
	}
	nodeManagersMu.Lock()
	_, stillPresent := nodeManagers[key]
	nodeManagersMu.Unlock()
	if stillPresent {
		t.Fatalf("expected failing/cooldown node manager to be removed from nodeManagers")
	}

	// Verify DialPacketConfig also retires cooldown/stopped managers.
	nodeManagersMu.Lock()
	nodeManagers[key] = stoppedMgr
	nodeManagersMu.Unlock()
	if _, err := DialPacketConfig(cfg, "1.1.1.1", 53, time.Second); err == nil {
		t.Fatalf("expected DialPacketConfig error from cooldown manager")
	}
	nodeManagersMu.Lock()
	_, stillPresentPkt := nodeManagers[key]
	nodeManagersMu.Unlock()
	if stillPresentPkt {
		t.Fatalf("expected failing/cooldown PacketConn node manager to be removed from nodeManagers")
	}

	// Verify TCP DialNodeConfig path also retires cooldown/stopped managers and cleans failed StartEmbedded.
	nodeManagersMu.Lock()
	nodeManagers[key] = stoppedMgr
	nodeManagersMu.Unlock()
	if _, err := DialNodeConfig(cfg, "1.1.1.1", 443, time.Second); err == nil {
		t.Fatalf("expected TCP DialNodeConfig error from cooldown manager")
	}
	nodeManagersMu.Lock()
	_, stillPresentTCP := nodeManagers[key]
	nodeManagersMu.Unlock()
	if stillPresentTCP {
		t.Fatalf("expected failing/cooldown TCP node manager to be removed from nodeManagers")
	}

	badCfg := AwgNodeConfig{
		Endpoint:      "198.51.100.10:51820",
		PrivateKey:    "!!!invalid-base64!!!",
		PeerPublicKey: "pub",
	}
	if _, err := DialNodeConfig(badCfg, "1.1.1.1", 443, time.Second); err == nil {
		t.Fatalf("expected error when StartEmbedded fails in DialNodeConfig")
	}
	nodeManagersMu.Lock()
	_, badPresent := nodeManagers[badCfg.cacheKey()]
	nodeManagersMu.Unlock()
	if badPresent {
		t.Fatalf("failed StartEmbedded manager must not be cached in nodeManagers")
	}
}

func TestAwgPacketConn_ReadFromWriteToWithNonUDPAddr(t *testing.T) {
	tunDev, tnet, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("172.16.0.2")}, nil, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN: %v", err)
	}
	defer tunDev.Close()

	srvConn, err := tnet.ListenUDPAddrPort(netip.MustParseAddrPort("172.16.0.2:10530"))
	if err != nil {
		t.Fatalf("ListenUDPAddrPort: %v", err)
	}
	defer srvConn.Close()

	srvErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 1024)
		n, addr, rErr := srvConn.ReadFrom(buf)
		if rErr != nil {
			srvErr <- rErr
			return
		}
		_, wErr := srvConn.WriteTo(buf[:n], addr)
		srvErr <- wErr
	}()

	uConn, err := tnet.DialUDP(nil, &net.UDPAddr{IP: net.ParseIP("172.16.0.2"), Port: 10530})
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}

	fixedRemote := &net.UDPAddr{IP: net.IPv4(172, 16, 0, 2), Port: 10530}
	var pc net.PacketConn = &awgPacketConn{conn: uConn, remote: fixedRemote}
	defer pc.Close()

	_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
	payload := []byte("packetconn-non-udpaddr-test")

	// Deliberately pass a non-*net.UDPAddr to WriteTo; awgPacketConn must not panic.
	if _, err := pc.WriteTo(payload, dummyTargetAddr("172.16.0.2:10530")); err != nil {
		t.Fatalf("awgPacketConn.WriteTo: %v", err)
	}
	buf := make([]byte, 256)
	n, raddr, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("awgPacketConn.ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("echo mismatch: got %q want %q", buf[:n], payload)
	}
	if raddr != fixedRemote {
		t.Fatalf("expected fixed remote %v, got %v", fixedRemote, raddr)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("UDP echo server error: %v", err)
	}
}

func TestResolveAwgEndpoint_RejectsInvalidWithoutOSDNS(t *testing.T) {
	t.Cleanup(func() { SetResolver(nil) })

	got, err := resolveAwgEndpoint("198.51.100.1:51820")
	if err != nil || got != "198.51.100.1:51820" {
		t.Fatalf("expected IP endpoint passthrough, got %q err=%v", got, err)
	}
	gotV6, err := resolveAwgEndpoint("[2001:db8::1]:51820")
	if err != nil || gotV6 != "[2001:db8::1]:51820" {
		t.Fatalf("expected IPv6 endpoint passthrough, got %q err=%v", gotV6, err)
	}
	if _, err := resolveAwgEndpoint("bad-endpoint-no-port"); err == nil {
		t.Fatalf("expected error for endpoint without port")
	}
	if _, err := resolveAwgEndpoint("198.51.100.1:0"); err == nil {
		t.Fatalf("expected error for port 0")
	}

	SetResolver(func(ctx context.Context, host string) (string, error) {
		return "", errors.New("doh unavailable")
	})
	if _, err := resolveAwgEndpoint("vpn.example.com:51820"); err == nil {
		t.Fatalf("expected error when DoH resolver fails without OS DNS fallback")
	}
}

func TestCollectActiveEndpointIPs_DeduplicatesGlobalAndNodePool(t *testing.T) {
	StopNodeManagers()
	t.Cleanup(func() {
		StopNodeManagers()
		instanceMu.Lock()
		Instance = nil
		instanceMu.Unlock()
	})

	instanceMu.Lock()
	Instance = &AwgManager{isRunning: true, endpointIP: "203.0.113.10"}
	instanceMu.Unlock()

	nodeManagersMu.Lock()
	nodeManagers["n1"] = &AwgManager{isRunning: true, endpointIP: "198.51.100.5"}
	nodeManagers["n2"] = &AwgManager{isRunning: true, endpointIP: "203.0.113.10"} // duplicate
	nodeManagers["n3"] = &AwgManager{isRunning: false, endpointIP: "192.0.2.99"}  // stopped
	nodeManagersMu.Unlock()

	got := CollectActiveEndpointIPs()
	want := []string{"198.51.100.5", "203.0.113.10"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CollectActiveEndpointIPs mismatch: got %v want %v", got, want)
	}

	// Clear fake test managers before StopNodeManagers since they have nil dev/tnet.
	nodeManagersMu.Lock()
	nodeManagers = make(map[string]*AwgManager)
	nodeManagersMu.Unlock()
}
