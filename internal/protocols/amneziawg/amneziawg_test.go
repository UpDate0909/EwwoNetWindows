package amneziawg

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"ewwonet/internal/tun"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	wgtun "github.com/amnezia-vpn/amneziawg-go/tun"
	"golang.org/x/crypto/curve25519"
)

func generateWGKeypair(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	var priv [32]byte
	if _, err := io.ReadFull(rand.Reader, priv[:]); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("curve25519: %v", err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub)
}

func TestAwgNodeConfig_CacheKeyDiffersByParams(t *testing.T) {
	c1 := AwgNodeConfig{Endpoint: "198.51.100.1:51820", PrivateKey: "a", PeerPublicKey: "b", Jc: 4}
	c2 := AwgNodeConfig{Endpoint: "198.51.100.1:51820", PrivateKey: "c", PeerPublicKey: "b", Jc: 4}
	c3 := AwgNodeConfig{Endpoint: "198.51.100.1:51820", PrivateKey: "a", PeerPublicKey: "b", Jc: 5, H1: 12345}
	if c1.cacheKey() == c2.cacheKey() {
		t.Fatalf("expected distinct cache keys for distinct private keys")
	}
	if c1.cacheKey() == c3.cacheKey() {
		t.Fatalf("expected distinct cache keys for distinct AWG parameters")
	}
}

func TestAwgManager_SafeLifecycleAndHandleSocks5Deadline(t *testing.T) {
	mgr := &AwgManager{stopChan: make(chan struct{})}
	mgr.Stop()
	mgr.Stop()

	if _, err := mgr.Dial("2001:db8::1", 443); err == nil {
		t.Fatalf("expected Dial on stopped AwgManager to return error")
	}
	if ips := mgr.ActiveEndpointIPs(); len(ips) != 0 {
		t.Fatalf("expected no active endpoint IPs on stopped manager, got %v", ips)
	}

	clientPipe, serverPipe := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.handleSocks5(serverPipe)
	}()
	_ = clientPipe.SetDeadline(time.Now().Add(time.Second))
	_, _ = clientPipe.Write([]byte{0x04})
	<-done
	_ = clientPipe.Close()

	StopNodeManagers()
}

func TestAwgNetstack_CreateReadWriteCloseLifecycle(t *testing.T) {
	localIP := netip.MustParseAddr("172.16.0.2")
	dnsIP := netip.MustParseAddr("1.1.1.1")
	tunDev, tnet, err := CreateNetTUN([]netip.Addr{localIP}, []netip.Addr{dnsIP}, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN failed: %v", err)
	}

	if name, err := tunDev.Name(); err != nil || name == "" {
		t.Fatalf("unexpected Name(): %q, err=%v", name, err)
	}
	if mtu, err := tunDev.MTU(); err != nil || mtu != 1280 {
		t.Fatalf("unexpected MTU(): %d, err=%v", mtu, err)
	}
	if bs := tunDev.BatchSize(); bs != 1 {
		t.Fatalf("expected BatchSize=1, got %d", bs)
	}
	if tunDev.File() != nil {
		t.Fatalf("expected nil File() for userspace netstack")
	}

	select {
	case ev := <-tunDev.Events():
		if ev != wgtun.EventUp {
			t.Fatalf("expected EventUp, got %v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for EventUp")
	}

	// Verify HandleLocal TCP echo through DialContextTCP (using net.ParseIP 16-byte v4-in-v6 slice).
	ln, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP("172.16.0.2"), Port: 9123})
	if err != nil {
		t.Fatalf("ListenTCP failed: %v", err)
	}
	defer ln.Close()

	srvDone := make(chan error, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			srvDone <- aErr
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		n, rErr := c.Read(buf)
		if rErr != nil {
			srvDone <- rErr
			return
		}
		_, wErr := c.Write(buf[:n])
		srvDone <- wErr
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cli, err := tnet.DialContextTCP(ctx, &net.TCPAddr{IP: net.ParseIP("172.16.0.2"), Port: 9123})
	if err != nil {
		t.Fatalf("DialContextTCP failed: %v", err)
	}
	payload := []byte("gvisor-2026-awg-netstack-ok")
	if _, err := cli.Write(payload); err != nil {
		t.Fatalf("TCP write failed: %v", err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(cli, reply); err != nil {
		t.Fatalf("TCP read failed: %v", err)
	}
	_ = cli.Close()
	if !bytes.Equal(reply, payload) {
		t.Fatalf("echo mismatch: got %q want %q", reply, payload)
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("server error: %v", err)
	}

	// Trigger outbound packet emission via WriteNotify -> tunDev.Read by dialing a remote IP.
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer dialCancel()
	go func() {
		c, dErr := tnet.DialContextTCPAddrPort(dialCtx, netip.MustParseAddrPort("198.51.100.10:443"))
		if dErr == nil && c != nil {
			_ = c.Close()
		}
	}()

	const offset = 16
	readBuf := make([]byte, offset+2048)
	sizes := make([]int, 1)
	readDone := make(chan error, 1)
	go func() {
		n, rErr := tunDev.Read([][]byte{readBuf}, sizes, offset)
		if rErr != nil {
			readDone <- rErr
			return
		}
		if n != 1 || sizes[0] < 20 || readBuf[offset]>>4 != 4 {
			readDone <- fmt.Errorf("unexpected outbound packet: n=%d size=%d ver=%d", n, sizes[0], readBuf[offset]>>4)
			return
		}
		readDone <- nil
	}()

	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("tunDev.Read failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for outbound packet from WriteNotify")
	}

	// Verify Write rejects unknown IP version cleanly.
	badPkt := make([]byte, offset+20)
	badPkt[offset] = 0x30
	if _, err := tunDev.Write([][]byte{badPkt}, offset); !errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Fatalf("expected EAFNOSUPPORT for invalid IP version, got %v", err)
	}

	// Verify concurrent Read unblocks cleanly on Close without deadlock or panic.
	blockedDone := make(chan error, 1)
	go func() {
		_, rErr := tunDev.Read([][]byte{readBuf}, sizes, offset)
		blockedDone <- rErr
	}()
	time.Sleep(30 * time.Millisecond)

	if err := tunDev.Close(); err != nil {
		t.Fatalf("tunDev.Close failed: %v", err)
	}
	if err := tunDev.Close(); err != nil {
		t.Fatalf("second tunDev.Close failed: %v", err)
	}

	select {
	case rErr := <-blockedDone:
		if !errors.Is(rErr, os.ErrClosed) {
			t.Fatalf("expected os.ErrClosed after Close(), got %v", rErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not unblock after Close()")
	}

	// Events channel must be closed.
	select {
	case _, ok := <-tunDev.Events():
		if ok {
			t.Fatal("expected Events() channel to be closed after Close()")
		}
	case <-time.After(time.Second):
		t.Fatal("Events() channel did not close")
	}
}

func TestAwgManager_StartEmbeddedSetResolverAndActiveEndpoints(t *testing.T) {
	StopNodeManagers()
	t.Cleanup(func() {
		SetResolver(nil)
		StopNodeManagers()
		if inst := getGlobalInstance(); inst != nil {
			inst.Stop()
		}
		instanceMu.Lock()
		Instance = nil
		instanceMu.Unlock()
	})

	privA, _ := generateWGKeypair(t)
	_, pubB := generateWGKeypair(t)

	SetResolver(func(ctx context.Context, host string) (string, error) {
		if host == "awg-test.example" {
			return "127.0.0.1", nil
		}
		return "", fmt.Errorf("doh blocked in test for %s", host)
	})

	if _, err := resolveAwgEndpoint("unresolvable.example:51820"); err == nil {
		t.Fatal("expected error when custom DoH resolver rejects host (no OS DNS fallback)")
	}

	// Find a free TCP port for SOCKS5 listener and a local UDP sink port.
	udpSink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	defer udpSink.Close()

	tcpProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen TCP failed: %v", err)
	}
	socksPort := tcpProbe.Addr().(*net.TCPAddr).Port
	_ = tcpProbe.Close()

	mgr := Init(socksPort)
	if err := mgr.StartEmbedded(privA, pubB, "awg-test.example:"+strconv.Itoa(udpSink.LocalAddr().(*net.UDPAddr).Port),
		3, 12, 24, 100001, 100002, 100003, 100004, 0, 0, 0, 0, "", "", "", "", ""); err != nil {
		t.Fatalf("StartEmbedded failed: %v", err)
	}

	ips := mgr.ActiveEndpointIPs()
	if len(ips) != 1 || ips[0] != "127.0.0.1" {
		t.Fatalf("expected ActiveEndpointIPs=[127.0.0.1], got %v", ips)
	}
	allIPs := CollectActiveEndpointIPs()
	if len(allIPs) != 1 || allIPs[0] != "127.0.0.1" {
		t.Fatalf("expected CollectActiveEndpointIPs=[127.0.0.1], got %v", allIPs)
	}

	mgr.Stop()
	if len(mgr.ActiveEndpointIPs()) != 0 {
		t.Fatalf("expected no active IPs after Stop(), got %v", mgr.ActiveEndpointIPs())
	}
	if len(CollectActiveEndpointIPs()) != 0 {
		t.Fatalf("expected empty CollectActiveEndpointIPs after Stop(), got %v", CollectActiveEndpointIPs())
	}
}

func TestAwgManager_RealEndToEndAmneziaWGTunnelTCPAndUDP(t *testing.T) {
	StopNodeManagers()
	t.Cleanup(func() {
		SetResolver(nil)
		StopNodeManagers()
	})

	privA, pubA := generateWGKeypair(t)
	privB, pubB := generateWGKeypair(t)
	privAHex, err := base64ToHex(privA)
	if err != nil {
		t.Fatalf("privA hex: %v", err)
	}
	pubAHex, err := base64ToHex(pubA)
	if err != nil {
		t.Fatalf("pubA hex: %v", err)
	}
	privBHex, err := base64ToHex(privB)
	if err != nil {
		t.Fatalf("privB hex: %v", err)
	}
	_ = privAHex

	// Reserve a loopback UDP port for Peer B, then immediately close probe and bind Peer B's wg device.
	udpProbe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket probe: %v", err)
	}
	peerBPort := udpProbe.LocalAddr().(*net.UDPAddr).Port
	_ = udpProbe.Close()

	// Build Peer B using our gVisor 2026 CreateNetTUN + amneziawg-go/device.
	tunB, tnetB, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("172.16.0.1")}, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN B: %v", err)
	}
	devB := device.NewDevice(tunB, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "[AWG-B] "))
	defer devB.Close()

	const (
		jc, jmin, jmax = 2, 16, 32
		h1, h2, h3, h4 = 101111, 102222, 103333, 104444
	)
	uapiB := fmt.Sprintf(
		"private_key=%s\nlisten_port=%d\njc=%d\njmin=%d\njmax=%d\ns1=0\ns2=0\nh1=%d\nh2=%d\nh3=%d\nh4=%d\npublic_key=%s\nallowed_ip=172.16.0.2/32\n",
		privBHex, peerBPort, jc, jmin, jmax, h1, h2, h3, h4, pubAHex,
	)
	if err := devB.IpcSet(uapiB); err != nil {
		t.Fatalf("devB IpcSet: %v", err)
	}
	if err := devB.Up(); err != nil {
		t.Fatalf("devB Up: %v", err)
	}

	// Start TCP & UDP echo servers inside Peer B's tunnel netstack.
	tcpLn, err := tnetB.ListenTCPAddrPort(netip.MustParseAddrPort("172.16.0.1:9000"))
	if err != nil {
		t.Fatalf("Peer B ListenTCP: %v", err)
	}
	defer tcpLn.Close()

	go func() {
		for {
			c, aErr := tcpLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpSrv, err := tnetB.ListenUDPAddrPort(netip.MustParseAddrPort("172.16.0.1:9001"))
	if err != nil {
		t.Fatalf("Peer B ListenUDP: %v", err)
	}
	defer udpSrv.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, rErr := udpSrv.ReadFrom(buf)
			if rErr != nil {
				return
			}
			_, _ = udpSrv.WriteTo(buf[:n], raddr)
		}
	}()

	// Dial through Peer A using DialNodeConfig (TCP) and DialPacketConfig (UDP PacketConn).
	cfg := AwgNodeConfig{
		Endpoint:      fmt.Sprintf("127.0.0.1:%d", peerBPort),
		PrivateKey:    privA,
		PeerPublicKey: pubB,
		Jc:            jc,
		Jmin:          jmin,
		Jmax:          jmax,
		H1:            h1,
		H2:            h2,
		H3:            h3,
		H4:            h4,
	}

	tcpConn, err := DialNodeConfig(cfg, "172.16.0.1", 9000, 4*time.Second)
	if err != nil {
		t.Fatalf("DialNodeConfig TCP over real AWG tunnel failed: %v", err)
	}
	defer tcpConn.Close()

	_ = tcpConn.SetDeadline(time.Now().Add(4 * time.Second))
	tcpMsg := []byte("real-amneziawg-tcp-tunnel-payload")
	if _, err := tcpConn.Write(tcpMsg); err != nil {
		t.Fatalf("AWG TCP write failed: %v", err)
	}
	tcpReply := make([]byte, len(tcpMsg))
	if _, err := io.ReadFull(tcpConn, tcpReply); err != nil {
		t.Fatalf("AWG TCP read failed: %v", err)
	}
	if !bytes.Equal(tcpReply, tcpMsg) {
		t.Fatalf("AWG TCP echo mismatch: got %q want %q", tcpReply, tcpMsg)
	}

	pktConn, err := DialPacketConfig(cfg, "172.16.0.1", 9001, 4*time.Second)
	if err != nil {
		t.Fatalf("DialPacketConfig over real AWG tunnel failed: %v", err)
	}
	defer pktConn.Close()

	_ = pktConn.SetDeadline(time.Now().Add(4 * time.Second))
	udpMsg := []byte("real-amneziawg-udp-packet-payload")
	if _, err := pktConn.WriteTo(udpMsg, dummyTargetAddr("172.16.0.1:9001")); err != nil {
		t.Fatalf("AWG PacketConn WriteTo failed: %v", err)
	}
	udpBuf := make([]byte, 256)
	n, fromAddr, err := pktConn.ReadFrom(udpBuf)
	if err != nil {
		t.Fatalf("AWG PacketConn ReadFrom failed: %v", err)
	}
	if !bytes.Equal(udpBuf[:n], udpMsg) {
		t.Fatalf("AWG PacketConn echo mismatch: got %q want %q", udpBuf[:n], udpMsg)
	}
	udpFrom, ok := fromAddr.(*net.UDPAddr)
	if !ok || udpFrom.IP.String() != "172.16.0.1" || udpFrom.Port != 9001 {
		t.Fatalf("expected fixed remote *net.UDPAddr 172.16.0.1:9001, got %T %v", fromAddr, fromAddr)
	}
}

type dummyTargetAddr string

func (a dummyTargetAddr) Network() string { return "udp" }
func (a dummyTargetAddr) String() string  { return string(a) }

type spyBind struct {
	openCalled  bool
	bind4Calls  int
	bind6Calls  int
	boundIf4    uint32
	boundIf6    uint32
	failBind4   error
	failBind6   error
	closedCount int
}

func (s *spyBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	s.openCalled = true
	return nil, 51820, nil
}
func (s *spyBind) Close() error                       { s.closedCount++; return nil }
func (s *spyBind) SetMark(uint32) error               { return nil }
func (s *spyBind) Send([][]byte, conn.Endpoint) error { return nil }
func (s *spyBind) ParseEndpoint(st string) (conn.Endpoint, error) {
	return conn.NewStdNetBind().ParseEndpoint(st)
}
func (s *spyBind) BatchSize() int { return 1 }
func (s *spyBind) BindSocketToInterface4(ifIndex uint32, _ bool) error {
	s.bind4Calls++
	s.boundIf4 = ifIndex
	return s.failBind4
}
func (s *spyBind) BindSocketToInterface6(ifIndex uint32, _ bool) error {
	s.bind6Calls++
	s.boundIf6 = ifIndex
	return s.failBind6
}

func TestPhysicalBoundBindAndNotifyEndpointHook(t *testing.T) {
	origPhys := tun.GetPhysicalInterfaceIndex()
	origTun := tun.GetTunInterfaceIndex()
	t.Cleanup(func() {
		tun.SetPhysicalInterfaceIndex(origPhys)
		tun.SetTunInterfaceIndex(origTun)
		SetNotifyEndpointHook(nil)
		SetResolver(nil)
		StopNodeManagers()
	})

	// 1. Non-loopback endpoint binds both v4/v6 sockets to resolved physical ifIndex on Open.
	tun.SetPhysicalInterfaceIndex(42)
	tun.SetTunInterfaceIndex(0)
	spy := &spyBind{}
	b := wrapPhysicalBoundBind(spy, "198.51.100.10")
	if _, port, err := b.Open(0); err != nil || port != 51820 {
		t.Fatalf("Open(198.51.100.10) failed: port=%d err=%v", port, err)
	}
	if !spy.openCalled || spy.bind4Calls != 1 || spy.bind6Calls != 1 || spy.boundIf4 != 42 || spy.boundIf6 != 42 {
		t.Fatalf("expected physical interface bind ifIndex=42 on both v4/v6, got %+v", spy)
	}

	// Send with refreshed physical ifIndex triggers re-bind before Send.
	tun.SetPhysicalInterfaceIndex(77)
	ep, err := b.ParseEndpoint("198.51.100.10:51820")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	if err := b.Send([][]byte{[]byte("pkt")}, ep); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if spy.boundIf4 != 77 || spy.boundIf6 != 77 {
		t.Fatalf("expected Send to re-bind to refreshed ifIndex=77, got v4=%d v6=%d", spy.boundIf4, spy.boundIf6)
	}
	_ = b.Close()

	// 2. Loopback endpoint skips physical NIC binding so local E2E tests work even with physIf set.
	spyLoop := &spyBind{}
	bLoop := wrapPhysicalBoundBind(spyLoop, "127.0.0.1")
	if _, _, err := bLoop.Open(0); err != nil {
		t.Fatalf("Open(127.0.0.1) failed: %v", err)
	}
	if spyLoop.bind4Calls != 0 || spyLoop.bind6Calls != 0 {
		t.Fatalf("expected loopback endpoint to skip physical bind, got v4=%d v6=%d", spyLoop.bind4Calls, spyLoop.bind6Calls)
	}
	_ = bLoop.Close()

	// 3. Failed v4 bind on IPv4 endpoint must fail Open and close inner bind rather than looping into TUN.
	spyFail := &spyBind{failBind4: errors.New("setsockopt denied")}
	bFail := wrapPhysicalBoundBind(spyFail, "203.0.113.5")
	if _, _, err := bFail.Open(0); err == nil {
		t.Fatal("expected Open to fail when required v4 physical bind fails")
	}
	if spyFail.closedCount != 1 {
		t.Fatalf("expected inner Close() on bind failure, closedCount=%d", spyFail.closedCount)
	}

	// 4. Real StdNetBind smoke check & rapid Open/Close stress with real physical NIC index (if present on host).
	tun.SetPhysicalInterfaceIndex(origPhys)
	if phys := tun.ResolvePhysicalInterfaceIndex(); phys != 0 {
		realStd := wrapPhysicalBoundBind(nil, "198.51.100.10")
		pbNil, ok := realStd.(*physicalBoundBind)
		if !ok {
			t.Fatalf("wrapPhysicalBoundBind(nil) returned %T, want *physicalBoundBind", realStd)
		}
		if _, isStd := pbNil.inner.(*conn.StdNetBind); !isStd {
			t.Fatalf("wrapPhysicalBoundBind(nil) inner = %T, want *conn.StdNetBind", pbNil.inner)
		}
		if _, p, oErr := realStd.Open(0); oErr != nil || p == 0 {
			t.Fatalf("real StdNetBind Open failed: p=%d err=%v", p, oErr)
		}
		_ = realStd.Close()

		for i := 0; i < 20; i++ {
			realDef := newPhysicalBoundBind("198.51.100.10")
			pb, ok := realDef.(*physicalBoundBind)
			if !ok {
				t.Fatalf("newPhysicalBoundBind returned %T, want *physicalBoundBind", realDef)
			}
			if _, isStd := pb.inner.(*conn.StdNetBind); !isStd {
				t.Fatalf("newPhysicalBoundBind inner = %T, want *conn.StdNetBind (no WinRingBind)", pb.inner)
			}
			if _, p, oErr := realDef.Open(0); oErr != nil || p == 0 {
				t.Fatalf("iteration %d: newPhysicalBoundBind Open failed: p=%d err=%v", i, p, oErr)
			}
			if cErr := realDef.Close(); cErr != nil {
				t.Fatalf("iteration %d: newPhysicalBoundBind Close failed: %v", i, cErr)
			}
		}
	}

	// 5. StartEmbedded fires SetNotifyEndpointHook with resolved endpoint IP before dev.Up().
	var hookIPs []string
	var hookWasNotRunning bool
	privA, _ := generateWGKeypair(t)
	_, pubB := generateWGKeypair(t)
	SetResolver(func(ctx context.Context, host string) (string, error) {
		if host == "hook-ep.example" {
			return "127.0.0.1", nil
		}
		return "", fmt.Errorf("unexpected host %s", host)
	})
	mgr := &AwgManager{stopChan: make(chan struct{})}
	SetNotifyEndpointHook(func(ip string) {
		hookIPs = append(hookIPs, ip)
		// Verify CollectActiveEndpointIPs() does NOT deadlock when called from inside the hook!
		_ = CollectActiveEndpointIPs()
		hookWasNotRunning = !mgr.hasActiveTunnel()
	})
	if err := mgr.StartEmbedded(privA, pubB, "hook-ep.example:51820", 2, 12, 24, 1001, 1002, 1003, 1004, 0, 0, 0, 0, "", "", "", "", ""); err != nil {
		t.Fatalf("StartEmbedded hook test failed: %v", err)
	}
	defer mgr.Stop()

	if len(hookIPs) != 1 || hookIPs[0] != "127.0.0.1" {
		t.Fatalf("NotifyEndpointHook got %v, want [127.0.0.1]", hookIPs)
	}
	if !hookWasNotRunning {
		t.Fatal("expected NotifyEndpointHook to fire BEFORE dev.Up() / active state")
	}
}
