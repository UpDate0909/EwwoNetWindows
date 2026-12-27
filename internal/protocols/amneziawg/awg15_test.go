package amneziawg

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
)

func TestBuildAwgUAPIConfig_ZeroOverheadAndAWG15(t *testing.T) {
	privHex := strings.Repeat("aa", 32)
	pubHex := strings.Repeat("bb", 32)
	ep := "198.51.100.1:51820"

	// 1. All AWG 1.0 and 1.5/2.0 params zero/empty (and whitespace-only I1) -> pure WireGuard UAPI.
	wgOnly, err := buildAwgUAPIConfig(privHex, pubHex, ep, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, "  \t ", "", "", "", "")
	if err != nil {
		t.Fatalf("buildAwgUAPIConfig(wgOnly) failed: %v", err)
	}
	wantWGOnly := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
		privHex, pubHex, ep,
	)
	if wgOnly != wantWGOnly {
		t.Fatalf("pure WireGuard UAPI mismatch:\ngot:\n%s\nwant:\n%s", wgOnly, wantWGOnly)
	}

	// 2. AWG 1.5 / 2.0 fields S1..S4 and I1..I5 emitted cleanly when non-zero/non-empty.
	awg15, err := buildAwgUAPIConfig(
		privHex, pubHex, ep,
		3, 16, 32,
		101111, 102222, 103333, 104444,
		15, 25, 35, 45,
		"  <b 0xf6ab><c><r 8>  ", "<t>", "<r 16>", "<c>", "<b 0xdeadbeef>",
	)
	if err != nil {
		t.Fatalf("buildAwgUAPIConfig(awg15) failed: %v", err)
	}
	for _, wantLine := range []string{
		"jc=3\n",
		"jmin=16\n",
		"jmax=32\n",
		"s1=15\n",
		"s2=25\n",
		"s3=35\n",
		"s4=45\n",
		"h1=101111\n",
		"h2=102222\n",
		"h3=103333\n",
		"h4=104444\n",
		"i1=<b 0xf6ab><c><r 8>\n",
		"i2=<t>\n",
		"i3=<r 16>\n",
		"i4=<c>\n",
		"i5=<b 0xdeadbeef>\n",
	} {
		if !strings.Contains(awg15, wantLine) {
			t.Fatalf("expected %q in AWG 1.5/2.0 UAPI output:\n%s", wantLine, awg15)
		}
	}

	// 3. Single I1 param alone activates AWG UAPI block with zero S3/S4 noise.
	onlyI1, err := buildAwgUAPIConfig(privHex, pubHex, ep, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, "<b 0xf6ab><c><r 8>", "", "", "", "")
	if err != nil {
		t.Fatalf("buildAwgUAPIConfig(onlyI1) failed: %v", err)
	}
	if !strings.Contains(onlyI1, "i1=<b 0xf6ab><c><r 8>\n") || strings.Contains(onlyI1, "s3=") || strings.Contains(onlyI1, "s4=") {
		t.Fatalf("unexpected onlyI1 UAPI output:\n%s", onlyI1)
	}
}

func TestAwgValidation_RangesNewlineInjectionAndLength(t *testing.T) {
	privHex := strings.Repeat("aa", 32)
	pubHex := strings.Repeat("bb", 32)
	ep := "198.51.100.1:51820"
	mgr := &AwgManager{stopChan: make(chan struct{})}

	// S1..S4 range validation: [0..65535]
	if _, err := buildAwgUAPIConfig(privHex, pubHex, ep, 0, 0, 0, 0, 0, 0, 0, 65535, 65535, 65535, 65535, "", "", "", "", ""); err != nil {
		t.Fatalf("expected S1..S4=65535 to pass validation, got %v", err)
	}
	for idx, s := range [][4]int{
		{-1, 0, 0, 0},
		{0, -1, 0, 0},
		{0, 0, -1, 0},
		{0, 0, 0, -1},
		{65536, 0, 0, 0},
		{0, 65536, 0, 0},
		{0, 0, 65536, 0},
		{0, 0, 0, 65536},
	} {
		if _, err := buildAwgUAPIConfig(privHex, pubHex, ep, 0, 0, 0, 0, 0, 0, 0, s[0], s[1], s[2], s[3], "", "", "", "", ""); err == nil {
			t.Fatalf("case %d: expected buildAwgUAPIConfig to reject out-of-range S=%v", idx, s)
		}
		if err := mgr.StartEmbedded("priv", "pub", ep, 0, 0, 0, 0, 0, 0, 0, s[0], s[1], s[2], s[3], "", "", "", "", ""); err == nil {
			t.Fatalf("case %d: expected StartEmbedded to reject out-of-range S=%v", idx, s)
		}
	}

	// UAPI injection rejection across all I1..I5 (including trailing newline before trim!).
	injections := []string{
		"<b 0x01>\npublic_key=evil",
		"<b 0x01>\rpublic_key=evil",
		"<b 0x01>\r\n",
		"\n<b 0x01>",
		"<b 0x01>\x00",
	}
	for slot := 0; slot < 5; slot++ {
		for _, bad := range injections {
			var args [5]string
			args[slot] = bad
			if _, err := buildAwgUAPIConfig(privHex, pubHex, ep, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, args[0], args[1], args[2], args[3], args[4]); err == nil {
				t.Fatalf("slot i%d: expected buildAwgUAPIConfig to reject injection %q", slot+1, bad)
			}
			if err := mgr.StartEmbedded("priv", "pub", ep, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, args[0], args[1], args[2], args[3], args[4]); err == nil {
				t.Fatalf("slot i%d: expected StartEmbedded to reject injection %q", slot+1, bad)
			}
		}
	}

	// Max 2048-byte limit for trimmed I1..I5
	okMax := strings.Repeat("a", 2048)
	tooLong := strings.Repeat("a", 2049)
	if _, err := buildAwgUAPIConfig(privHex, pubHex, ep, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, " "+okMax+" ", "", "", "", ""); err != nil {
		t.Fatalf("expected 2048-byte trimmed spec to pass, got %v", err)
	}
	if _, err := buildAwgUAPIConfig(privHex, pubHex, ep, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, "", "", tooLong, "", ""); err == nil {
		t.Fatal("expected 2049-byte spec to be rejected")
	}
	if err := mgr.StartEmbedded("priv", "pub", ep, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, "", "", "", tooLong, ""); err == nil {
		t.Fatal("expected StartEmbedded to reject 2049-byte spec")
	}
}

func TestAwgDeviceIpcSet_RealAmneziaWGv104Ingestion(t *testing.T) {
	privA, pubA := generateWGKeypair(t)
	privB, pubB := generateWGKeypair(t)
	privAHex, err := base64ToHex(privA)
	if err != nil {
		t.Fatalf("privA hex: %v", err)
	}
	pubBHex, err := base64ToHex(pubB)
	if err != nil {
		t.Fatalf("pubB hex: %v", err)
	}

	// 1. Direct device.Device.IpcSet ingestion of AWG 1.5 (s1, s2, i1=<b 0xf6ab><c><r 8>) into amneziawg-go v1.0.4.
	tunDev, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("172.16.0.2")}, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN: %v", err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "[AWG15-TEST] "))
	defer dev.Close()

	uapiConf, err := buildAwgUAPIConfig(
		privAHex, pubBHex, "127.0.0.1:51820",
		2, 16, 32,
		101111, 102222, 103333, 104444,
		15, 25, 0, 0,
		"<b 0xf6ab><c><r 8>", "", "", "", "",
	)
	if err != nil {
		t.Fatalf("buildAwgUAPIConfig: %v", err)
	}
	if err := dev.IpcSet(uapiConf); err != nil {
		t.Fatalf("dev.IpcSet(AWG 1.5) failed: %v\nconfig:\n%s", err, uapiConf)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("dev.Up failed: %v", err)
	}
	gotIPC, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("dev.IpcGet failed: %v", err)
	}
	for _, want := range []string{"s1=15\n", "s2=25\n", "i1=<b 0xf6ab><c><r 8>\n"} {
		if !strings.Contains(gotIPC, want) {
			t.Fatalf("expected %q in device IpcGet output:\n%s", want, gotIPC)
		}
	}

	// Verify amneziawg-go v1.0.4 rejects AWG 2.0 s3/s4 keys when non-zero (honest upstream check).
	uapiWithS3S4, err := buildAwgUAPIConfig(
		privAHex, pubBHex, "127.0.0.1:51820",
		2, 16, 32,
		101111, 102222, 103333, 104444,
		15, 25, 12, 24,
		"<b 0xf6ab><c><r 8>", "", "", "", "",
	)
	if err != nil {
		t.Fatalf("buildAwgUAPIConfig(s3/s4): %v", err)
	}
	if !strings.Contains(uapiWithS3S4, "s3=12\n") || !strings.Contains(uapiWithS3S4, "s4=24\n") {
		t.Fatalf("expected s3=12 and s4=24 in buildAwgUAPIConfig output:\n%s", uapiWithS3S4)
	}
	if err := dev.IpcSet(uapiWithS3S4); err == nil {
		t.Fatalf("expected amneziawg-go v1.0.4 IpcSet to reject unsupported s3/s4 keys, but it succeeded")
	}

	// 2. End-to-end real two-peer AWG 1.5 tunnel handshake & TCP echo with S1=15, S2=25, I1=<b 0xf6ab><c><r 8>.
	StopNodeManagers()
	t.Cleanup(StopNodeManagers)

	pubAHex, err := base64ToHex(pubA)
	if err != nil {
		t.Fatalf("pubA hex: %v", err)
	}
	privBHex, err := base64ToHex(privB)
	if err != nil {
		t.Fatalf("privB hex: %v", err)
	}

	udpProbe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket probe: %v", err)
	}
	peerBPort := udpProbe.LocalAddr().(*net.UDPAddr).Port
	_ = udpProbe.Close()

	tunB, tnetB, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("172.16.0.1")}, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN B: %v", err)
	}
	devB := device.NewDevice(tunB, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "[AWG15-B] "))
	defer devB.Close()

	uapiB := fmt.Sprintf(
		"private_key=%s\nlisten_port=%d\njc=2\njmin=16\njmax=32\ns1=15\ns2=25\nh1=101111\nh2=102222\nh3=103333\nh4=104444\ni1=<b 0xf6ab><c><r 8>\npublic_key=%s\nallowed_ip=172.16.0.2/32\n",
		privBHex, peerBPort, pubAHex,
	)
	if err := devB.IpcSet(uapiB); err != nil {
		t.Fatalf("devB IpcSet: %v", err)
	}
	if err := devB.Up(); err != nil {
		t.Fatalf("devB Up: %v", err)
	}

	tcpLn, err := tnetB.ListenTCPAddrPort(netip.MustParseAddrPort("172.16.0.1:9150"))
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

	cfg := AwgNodeConfig{
		Endpoint:      fmt.Sprintf("127.0.0.1:%d", peerBPort),
		PrivateKey:    privA,
		PeerPublicKey: pubB,
		Jc:            2,
		Jmin:          16,
		Jmax:          32,
		H1:            101111,
		H2:            102222,
		H3:            103333,
		H4:            104444,
		S1:            15,
		S2:            25,
		I1:            "<b 0xf6ab><c><r 8>",
	}

	tcpConn, err := DialNodeConfig(cfg, "172.16.0.1", 9150, 4*time.Second)
	if err != nil {
		t.Fatalf("DialNodeConfig over AWG 1.5 tunnel failed: %v", err)
	}
	defer tcpConn.Close()

	_ = tcpConn.SetDeadline(time.Now().Add(4 * time.Second))
	msg := []byte("real-amneziawg-1.5-cps-handshake-echo")
	if _, err := tcpConn.Write(msg); err != nil {
		t.Fatalf("AWG 1.5 TCP write failed: %v", err)
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(tcpConn, reply); err != nil {
		t.Fatalf("AWG 1.5 TCP read failed: %v", err)
	}
	if !bytes.Equal(reply, msg) {
		t.Fatalf("AWG 1.5 echo mismatch: got %q want %q", reply, msg)
	}
}

func TestMakeNodeKey_AWG15Isolation(t *testing.T) {
	base := AwgNodeConfig{
		Endpoint:      "198.51.100.1:51820",
		PrivateKey:    "privA",
		PeerPublicKey: "pubB",
		Jc:            2,
		Jmin:          16,
		Jmax:          32,
		H1:            101111,
		H2:            102222,
		H3:            103333,
		H4:            104444,
		S1:            15,
		S2:            25,
		S3:            35,
		S4:            45,
		I1:            "<b 0xf6ab><c><r 8>",
		I2:            "<t>",
		I3:            "<r 8>",
		I4:            "<c>",
		I5:            "<b 0x01>",
	}
	baseKey := makeNodeKey(base)
	if baseKey != base.cacheKey() {
		t.Fatalf("cacheKey() mismatch with makeNodeKey(): %q != %q", base.cacheKey(), baseKey)
	}

	// Horizontal padding normalization preserves identical effective key.
	padded := base
	padded.I1 = "  " + base.I1 + "\t"
	if makeNodeKey(padded) != baseKey {
		t.Fatalf("expected horizontal whitespace trim normalization in makeNodeKey")
	}

	// Every AWG 1.5/2.0 field change produces a distinct key.
	mutations := []struct {
		name string
		fn   func(*AwgNodeConfig)
	}{
		{"S1", func(c *AwgNodeConfig) { c.S1 = 16 }},
		{"S2", func(c *AwgNodeConfig) { c.S2 = 26 }},
		{"S3", func(c *AwgNodeConfig) { c.S3 = 36 }},
		{"S4", func(c *AwgNodeConfig) { c.S4 = 46 }},
		{"I1", func(c *AwgNodeConfig) { c.I1 = "<b 0xf6ac><c><r 8>" }},
		{"I2", func(c *AwgNodeConfig) { c.I2 = "<c>" }},
		{"I3", func(c *AwgNodeConfig) { c.I3 = "<r 9>" }},
		{"I4", func(c *AwgNodeConfig) { c.I4 = "<t>" }},
		{"I5", func(c *AwgNodeConfig) { c.I5 = "<b 0x02>" }},
		{"I1_newline", func(c *AwgNodeConfig) { c.I1 = base.I1 + "\n" }},
	}
	seen := map[string]string{baseKey: "base"}
	for _, m := range mutations {
		c := base
		m.fn(&c)
		k := makeNodeKey(c)
		if prev, dup := seen[k]; dup {
			t.Fatalf("key collision between %s and %s: %s", prev, m.name, k)
		}
		seen[k] = m.name
	}

	// Length-prefixed SHA-256 hashing prevents delimiter boundary collisions.
	d1 := AwgNodeConfig{Endpoint: "1.1.1.1:51820", PrivateKey: "a", PeerPublicKey: "b", I1: "x|y", I2: "z"}
	d2 := AwgNodeConfig{Endpoint: "1.1.1.1:51820", PrivateKey: "a", PeerPublicKey: "b", I1: "x", I2: "y|z"}
	if makeNodeKey(d1) == makeNodeKey(d2) {
		t.Fatal("expected delimiter-safe distinct keys for I1/I2")
	}
}
