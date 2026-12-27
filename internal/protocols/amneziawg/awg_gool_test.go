package amneziawg

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
)

func TestWarpInWarp_ChainedDualHopBind(t *testing.T) {
	StopNodeManagers()
	t.Cleanup(StopNodeManagers)

	priv1Cli, pub1Cli := generateWGKeypair(t)
	priv1Srv, pub1Srv := generateWGKeypair(t)
	priv2Cli, pub2Cli := generateWGKeypair(t)
	priv2Srv, pub2Srv := generateWGKeypair(t)

	// Helper to reserve an unused loopback UDP port for local test peer servers.
	allocUDPPort := func() int {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("allocUDPPort: %v", err)
		}
		p := pc.LocalAddr().(*net.UDPAddr).Port
		_ = pc.Close()
		return p
	}
	port1 := allocUDPPort()
	port2 := allocUDPPort()

	// 1. Bring up Hop-1 Server with an in-tunnel UDP relay forwarding Hop-2 encrypted WG datagrams to Hop-2 Server.
	tun1Srv, tnet1Srv, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("172.16.0.1")}, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN hop1 srv: %v", err)
	}
	dev1Srv := device.NewDevice(tun1Srv, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "[GOOL-H1-SRV] "))
	defer dev1Srv.Close()

	priv1SrvHex, _ := base64ToHex(priv1Srv)
	pub1CliHex, _ := base64ToHex(pub1Cli)
	if err := dev1Srv.IpcSet(fmt.Sprintf(
		"private_key=%s\nlisten_port=%d\njc=2\njmin=16\njmax=32\nh1=101111\nh2=102222\nh3=103333\nh4=104444\npublic_key=%s\nallowed_ip=172.16.0.2/32\n",
		priv1SrvHex, port1, pub1CliHex,
	)); err != nil {
		t.Fatalf("dev1Srv IpcSet: %v", err)
	}
	if err := dev1Srv.Up(); err != nil {
		t.Fatalf("dev1Srv Up: %v", err)
	}

	// 2. Bring up Hop-2 Server on port2 with an in-tunnel TCP echo server at 172.16.0.1:9151.
	tun2Srv, tnet2Srv, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("172.16.0.1")}, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN hop2 srv: %v", err)
	}
	dev2Srv := device.NewDevice(tun2Srv, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "[GOOL-H2-SRV] "))
	defer dev2Srv.Close()

	priv2SrvHex, _ := base64ToHex(priv2Srv)
	pub2CliHex, _ := base64ToHex(pub2Cli)
	if err := dev2Srv.IpcSet(fmt.Sprintf(
		"private_key=%s\nlisten_port=%d\njc=2\njmin=16\njmax=32\nh1=201111\nh2=202222\nh3=203333\nh4=204444\npublic_key=%s\nallowed_ip=172.16.0.2/32\n",
		priv2SrvHex, port2, pub2CliHex,
	)); err != nil {
		t.Fatalf("dev2Srv IpcSet: %v", err)
	}
	if err := dev2Srv.Up(); err != nil {
		t.Fatalf("dev2Srv Up: %v", err)
	}

	// UDP relay inside Hop-1 netstack bridging Hop-1 inner traffic -> Hop-2 UDP Server on 127.0.0.1:port2.
	relayInnerUDP, err := tnet1Srv.ListenUDPAddrPort(netip.MustParseAddrPort("172.16.0.1:9200"))
	if err != nil {
		t.Fatalf("tnet1Srv.ListenUDPAddrPort: %v", err)
	}
	defer relayInnerUDP.Close()

	relayOuterUDP, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port2})
	if err != nil {
		t.Fatalf("DialUDP hop2 srv: %v", err)
	}
	defer relayOuterUDP.Close()

	var clientHopAddrMu syncAddr
	var inPkts, outPkts atomicInt
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, rErr := relayInnerUDP.ReadFrom(buf)
			if rErr != nil {
				return
			}
			inPkts.inc()
			clientHopAddrMu.set(from)
			_, _ = relayOuterUDP.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rErr := relayOuterUDP.Read(buf)
			if rErr != nil {
				return
			}
			outPkts.inc()
			if dst := clientHopAddrMu.get(); dst != nil {
				_, _ = relayInnerUDP.WriteTo(buf[:n], dst)
			}
		}
	}()

	tcpLn, err := tnet2Srv.ListenTCPAddrPort(netip.MustParseAddrPort("172.16.0.1:9151"))
	if err != nil {
		t.Fatalf("tnet2Srv.ListenTCPAddrPort: %v", err)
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

	hop1Cfg := AwgNodeConfig{
		Endpoint:      fmt.Sprintf("127.0.0.1:%d", port1),
		PrivateKey:    priv1Cli,
		PeerPublicKey: pub1Srv,
		Jc:            2, Jmin: 16, Jmax: 32,
		H1: 101111, H2: 102222, H3: 103333, H4: 104444,
	}
	// Hop-2 connects INSIDE Hop-1 to the Hop-1 relay endpoint 172.16.0.1:9200.
	hop2Cfg := AwgNodeConfig{
		Endpoint:      "172.16.0.1:9200",
		PrivateKey:    priv2Cli,
		PeerPublicKey: pub2Srv,
		Jc:            2, Jmin: 16, Jmax: 32,
		H1: 201111, H2: 202222, H3: 203333, H4: 204444,
	}

	c, err := DialChainedNodeConfigs(hop1Cfg, hop2Cfg, "172.16.0.1", 9151, 5*time.Second)
	if err != nil {
		t.Fatalf("DialChainedNodeConfigs (WARP-in-WARP) failed (relayIn=%d relayOut=%d): %v", inPkts.val(), outPkts.val(), err)
	}
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	want := []byte("WARP-IN-WARP-GOOL-OK")
	if _, err := c.Write(want); err != nil {
		t.Fatalf("write over WARP-in-WARP: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read over WARP-in-WARP: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("echo = %q, want %q", string(got), string(want))
	}
}

type syncAddr struct {
	mu   sync.RWMutex
	addr net.Addr
}

func (s *syncAddr) set(a net.Addr) {
	s.mu.Lock()
	s.addr = a
	s.mu.Unlock()
}

func (s *syncAddr) get() net.Addr {
	s.mu.RLock()
	a := s.addr
	s.mu.RUnlock()
	return a
}

type atomicInt struct{ v atomic.Int32 }

func (a *atomicInt) inc() { a.v.Add(1) }
func (a *atomicInt) val() int32 { return a.v.Load() }
