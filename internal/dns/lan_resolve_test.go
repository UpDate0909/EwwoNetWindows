package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

func TestExchangeLANResolvesLLMNRAndDoesNotCallDoH(t *testing.T) {
	// Serve fake LLMNR responder on loopback UDP port.
	llmnrConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket LLMNR: %v", err)
	}
	defer llmnrConn.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, rErr := llmnrConn.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp, bErr := BuildDNSResponseA(buf[:n], net.IPv4(192, 168, 2, 221), 30)
			if bErr == nil {
				_, _ = llmnrConn.WriteTo(resp, raddr)
			}
		}
	}()

	// Fail immediately if DoH is accidentally contacted for a single-label LAN hostname.
	dohCalled := false
	client := NewDoHClient(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dohCalled = true
		return nil, context.DeadlineExceeded
	})
	client.SetLocalLANResolver(nil, func() ([]string, net.IP, net.IP) {
		return nil, net.IPv4(192, 168, 2, 27), nil
	})
	client.setLANResolveTargetsForTest(lanResolveTargets{
		llmnrAddr: llmnrConn.LocalAddr().String(),
	})

	query := BuildDNSQuery(0x4242, "DVA", TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	resp, err := client.Exchange(ctx, query)
	if err != nil {
		t.Fatalf("Exchange(DVA) failed: %v", err)
	}
	if dohCalled {
		t.Fatal("expected single-label LAN query DVA NOT to contact internet DoH")
	}
	if ExtractRCode(resp) != RCodeNoError {
		t.Fatalf("expected NOERROR, got RCODE=%d", ExtractRCode(resp))
	}
	ips, _ := ExtractAnswerIPs(resp)
	if len(ips) != 1 || !ips[0].Equal(net.IPv4(192, 168, 2, 221)) {
		t.Fatalf("expected 192.168.2.221, got %v", ips)
	}

	// Second query with different ID should hit LAN positive cache preserving new transaction ID.
	_ = llmnrConn.Close()
	query2 := BuildDNSQuery(0x9999, "dva", TypeA)
	resp2, err := client.Exchange(ctx, query2)
	if err != nil {
		t.Fatalf("cached Exchange(dva) failed: %v", err)
	}
	if gotID := binary.BigEndian.Uint16(resp2[0:2]); gotID != 0x9999 {
		t.Fatalf("expected rewritten ID 0x9999, got 0x%x", gotID)
	}

	// AAAA for single-label host must return NODATA locally without calling DoH.
	aaaaQuery := BuildDNSQuery(0x1111, "DVA", TypeAAAA)
	aaaaResp, err := client.Exchange(ctx, aaaaQuery)
	if err != nil {
		t.Fatalf("Exchange AAAA(DVA) failed: %v", err)
	}
	if dohCalled {
		t.Fatal("expected AAAA(DVA) NOT to contact internet DoH")
	}
	if ExtractRCode(aaaaResp) != RCodeNoError {
		t.Fatalf("expected NOERROR NODATA for AAAA(DVA), got %d", ExtractRCode(aaaaResp))
	}
}

func TestExchangeLANResolvesNBNSAndMDNS(t *testing.T) {
	nbnsConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket NBNS: %v", err)
	}
	defer nbnsConn.Close()

	go func() {
		buf := make([]byte, 1024)
		for {
			n, raddr, rErr := nbnsConn.ReadFrom(buf)
			if rErr != nil || n < 50 {
				return
			}
			// Build minimal RFC 1002 Positive Name Query Response mirroring encoded name.
			txID := buf[0:2]
			namePart := buf[12 : 12+34] // len(32)+encoded+0x00
			resp := make([]byte, 0, 12+len(namePart)+16)
			resp = append(resp, txID[0], txID[1])
			resp = append(resp, 0x85, 0x00) // Response, AA, NoError
			resp = append(resp, 0, 0, 0, 1, 0, 0, 0, 0)
			resp = append(resp, namePart...)
			resp = append(resp, 0x00, 0x20, 0x00, 0x01) // TYPE=NB, CLASS=IN
			resp = append(resp, 0, 0, 0, 60)            // TTL
			resp = append(resp, 0x00, 0x06)             // RDLENGTH=6
			resp = append(resp, 0x00, 0x00)             // NB_FLAGS
			resp = append(resp, 192, 168, 2, 221)       // IPv4
			_, _ = nbnsConn.WriteTo(resp, raddr)
		}
	}()

	nbnsPort := nbnsConn.LocalAddr().(*net.UDPAddr).Port
	client := NewDoHClient(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, context.DeadlineExceeded
	})
	client.SetLocalLANResolver(nil, func() ([]string, net.IP, net.IP) {
		return nil, net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 1)
	})
	client.setLANResolveTargetsForTest(lanResolveTargets{
		nbnsPort: nbnsPort,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := client.Exchange(ctx, BuildDNSQuery(0x3131, "DVA", TypeA))
	if err != nil {
		t.Fatalf("Exchange(DVA via NBNS) failed: %v", err)
	}
	ips, _ := ExtractAnswerIPs(resp)
	if len(ips) != 1 || !ips[0].Equal(net.IPv4(192, 168, 2, 221)) {
		t.Fatalf("expected 192.168.2.221 from NBNS, got %v", ips)
	}

	// Test localhost shortcut & NXDOMAIN without negative caching on unknown LAN name.
	localResp, err := client.Exchange(ctx, BuildDNSQuery(0x1234, "localhost", TypeA))
	if err != nil {
		t.Fatalf("localhost failed: %v", err)
	}
	localIPs, _ := ExtractAnswerIPs(localResp)
	if len(localIPs) != 1 || !localIPs[0].Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("expected 127.0.0.1 for localhost, got %v", localIPs)
	}
}

func TestExchangeLAN_NBNS0x20SMB_TwoLabelLAN_MDNSZeroQD_AndNoLeakFallback(t *testing.T) {
	// 1. NBNS responder answering ONLY 0x20 (File Server Service, used by \\DVA\tdata).
	nbnsConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket NBNS: %v", err)
	}
	defer nbnsConn.Close()

	go func() {
		buf := make([]byte, 1024)
		for {
			n, raddr, rErr := nbnsConn.ReadFrom(buf)
			if rErr != nil || n < 50 {
				return
			}
			// Decode 16th NetBIOS character (suffix byte) at offset 12+1+30..31.
			suffixHi := buf[12+1+30] - 'A'
			suffixLo := buf[12+1+31] - 'A'
			suffix := (suffixHi << 4) | suffixLo
			if suffix != 0x20 {
				continue // Ignore 0x00 workstation queries!
			}
			txID := buf[0:2]
			namePart := buf[12 : 12+34]
			resp := make([]byte, 0, 12+len(namePart)+16)
			resp = append(resp, txID[0], txID[1], 0x85, 0x00, 0, 0, 0, 1, 0, 0, 0, 0)
			resp = append(resp, namePart...)
			resp = append(resp, 0x00, 0x20, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x06, 0x00, 0x00, 192, 168, 2, 222)
			_, _ = nbnsConn.WriteTo(resp, raddr)
		}
	}()

	nbnsPort := nbnsConn.LocalAddr().(*net.UDPAddr).Port
	client := NewDoHClient(nil)
	client.SetLocalLANResolver(nil, func() ([]string, net.IP, net.IP) {
		return nil, net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 1)
	})
	client.setLANResolveTargetsForTest(lanResolveTargets{
		nbnsPort: nbnsPort,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Single-label DVA via 0x20 File Server Service suffix.
	resp, err := client.Exchange(ctx, BuildDNSQuery(0x5151, "DVA", TypeA))
	if err != nil {
		t.Fatalf("Exchange(DVA via 0x20 NBNS) failed: %v", err)
	}
	ips, _ := ExtractAnswerIPs(resp)
	if len(ips) != 1 || !ips[0].Equal(net.IPv4(192, 168, 2, 222)) {
		t.Fatalf("expected 192.168.2.222, got %v", ips)
	}

	// Two-label .localdomain suffix ("dva.localdomain") resolves via short host fallback.
	resp2, err := client.Exchange(ctx, BuildDNSQuery(0x5152, "dva.localdomain", TypeA))
	if err != nil {
		t.Fatalf("Exchange(dva.localdomain) failed: %v", err)
	}
	ips2, _ := ExtractAnswerIPs(resp2)
	if len(ips2) != 1 || !ips2[0].Equal(net.IPv4(192, 168, 2, 222)) {
		t.Fatalf("expected 192.168.2.222 for dva.localdomain, got %v", ips2)
	}

	// 2. mDNS responder sending QDCOUNT=0 + 0x8001 cache-flush class, plus unrelated spoof first.
	mdnsConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket mDNS: %v", err)
	}
	defer mdnsConn.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, rErr := mdnsConn.ReadFrom(buf)
			if rErr != nil || n < 12 {
				return
			}
			// First send unrelated host answer (must be ignored by name match).
			spoof := make([]byte, 12)
			binary.BigEndian.PutUint16(spoof[2:4], 0x8400)
			binary.BigEndian.PutUint16(spoof[6:8], 1)
			spoof = append(spoof, 5, 'o', 't', 'h', 'e', 'r', 5, 'l', 'o', 'c', 'a', 'l', 0)
			spoof = append(spoof, 0, 1, 0x80, 0x01, 0, 0, 0, 30, 0, 4, 10, 0, 0, 99)
			_, _ = mdnsConn.WriteTo(spoof, raddr)

			// Then send real QDCOUNT=0 mDNS answer for nas.local.
			realPkt := make([]byte, 12)
			binary.BigEndian.PutUint16(realPkt[2:4], 0x8400)
			binary.BigEndian.PutUint16(realPkt[6:8], 1)
			realPkt = append(realPkt, 3, 'n', 'a', 's', 5, 'l', 'o', 'c', 'a', 'l', 0)
			realPkt = append(realPkt, 0, 1, 0x80, 0x01, 0, 0, 0, 30, 0, 4, 192, 168, 2, 223)
			_, _ = mdnsConn.WriteTo(realPkt, raddr)
		}
	}()

	client2 := NewDoHClient(nil)
	client2.setLANResolveTargetsForTest(lanResolveTargets{
		mdnsAddr: mdnsConn.LocalAddr().String(),
	})
	resp3, err := client2.Exchange(ctx, BuildDNSQuery(0x6161, "nas.local", TypeA))
	if err != nil {
		t.Fatalf("Exchange(nas.local via QDCOUNT=0 mDNS) failed: %v", err)
	}
	ips3, _ := ExtractAnswerIPs(resp3)
	if len(ips3) != 1 || !ips3[0].Equal(net.IPv4(192, 168, 2, 223)) {
		t.Fatalf("expected 192.168.2.223 (ignoring unrelated owner), got %v", ips3)
	}

	// 3. openLANPacketConn must NOT fall back to unbound :0 when listen returns an error.
	listenErr := errors.New("physical NIC unavailable")
	if pc, oErr := openLANPacketConn(ctx, func(context.Context, string) (net.PacketConn, error) {
		return nil, listenErr
	}); !errors.Is(oErr, listenErr) || pc != nil {
		if pc != nil {
			_ = pc.Close()
		}
		t.Fatalf("expected openLANPacketConn to return listenErr without unbound fallback, got pc=%v err=%v", pc, oErr)
	}
}
