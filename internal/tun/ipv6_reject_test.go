package tun

import (
	"bytes"
	"net"
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"ewwonet/internal/dns"
)

func buildTestIPv6TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, flags header.TCPFlags) []byte {
	pkt := make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize)
	srcAddr := tcpip.AddrFrom16Slice(srcIP.To16())
	dstAddr := tcpip.AddrFrom16Slice(dstIP.To16())

	ip6 := header.IPv6(pkt[:header.IPv6MinimumSize])
	ip6.Encode(&header.IPv6Fields{
		PayloadLength:     header.TCPMinimumSize,
		TransportProtocol: header.TCPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           srcAddr,
		DstAddr:           dstAddr,
	})

	tcpHdr := header.TCP(pkt[header.IPv6MinimumSize:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seq,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, srcAddr, dstAddr, header.TCPMinimumSize)
	tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(pseudo))
	return pkt
}

func buildTestIPv6UDPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	pkt := make([]byte, header.IPv6MinimumSize+udpLen)
	srcAddr := tcpip.AddrFrom16Slice(srcIP.To16())
	dstAddr := tcpip.AddrFrom16Slice(dstIP.To16())

	ip6 := header.IPv6(pkt[:header.IPv6MinimumSize])
	ip6.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(udpLen),
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           srcAddr,
		DstAddr:           dstAddr,
	})

	udpHdr := header.UDP(pkt[header.IPv6MinimumSize:])
	udpHdr.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(pkt[header.IPv6MinimumSize+header.UDPMinimumSize:], payload)
	pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, srcAddr, dstAddr, uint16(udpLen))
	payloadCsum := checksum.Checksum(payload, pseudo)
	udpHdr.SetChecksum(^udpHdr.CalculateChecksum(payloadCsum))
	return pkt
}

func TestIPv6ActiveReject_TCPSynUDPMtuAndIgnoredPackets(t *testing.T) {
	var (
		mu      sync.Mutex
		written [][]byte
	)

	doh := dns.NewDoHClient(nil)
	ns, err := NewNetstack(NetstackConfig{
		MTU:       1500,
		TunnelIP:  net.ParseIP(TunIPv4Addr),
		DNSClient: doh,
		WritePacket: func(pkt []byte) error {
			mu.Lock()
			written = append(written, append([]byte(nil), pkt...))
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	defer ns.Close()

	takeWritten := func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		out := written
		written = nil
		return out
	}

	srcIP := net.ParseIP("2001:db8::10")
	dstIP := net.ParseIP("2606:4700:4700::1111")

	// 1. TCPv6 SYN -> immediate TCP RST+ACK with swapped IPs/ports, Seq=0, Ack=synSeq+1, DataOffset=20, Window=0, valid checksum.
	const synSeq uint32 = 0x12345678
	tcpSyn := buildTestIPv6TCPPacket(srcIP, dstIP, 54321, 443, synSeq, header.TCPFlagSyn)
	ns.InjectInboundPacket(tcpSyn)

	pkts := takeWritten()
	if len(pkts) != 1 {
		t.Fatalf("expected 1 RST+ACK packet for TCPv6 SYN, got %d", len(pkts))
	}
	rstPkt := pkts[0]
	if len(rstPkt) != header.IPv6MinimumSize+header.TCPMinimumSize {
		t.Fatalf("RST+ACK packet len = %d, want %d", len(rstPkt), header.IPv6MinimumSize+header.TCPMinimumSize)
	}
	outIP := header.IPv6(rstPkt[:header.IPv6MinimumSize])
	if !outIP.IsValid(len(rstPkt)) || outIP.NextHeader() != uint8(header.TCPProtocolNumber) {
		t.Fatalf("invalid IPv6 header on RST+ACK: nextHdr=%d", outIP.NextHeader())
	}
	if !bytes.Equal(outIP.SourceAddressSlice(), dstIP.To16()) || !bytes.Equal(outIP.DestinationAddressSlice(), srcIP.To16()) {
		t.Fatalf("unexpected swapped IPv6 addresses: src=%s dst=%s", net.IP(outIP.SourceAddressSlice()), net.IP(outIP.DestinationAddressSlice()))
	}
	outTCP := header.TCP(rstPkt[header.IPv6MinimumSize:])
	if outTCP.SourcePort() != 443 || outTCP.DestinationPort() != 54321 {
		t.Fatalf("unexpected swapped TCP ports: %d -> %d", outTCP.SourcePort(), outTCP.DestinationPort())
	}
	if outTCP.SequenceNumber() != 0 || outTCP.AckNumber() != synSeq+1 {
		t.Fatalf("unexpected Seq/Ack: seq=%d ack=%d, want seq=0 ack=%d", outTCP.SequenceNumber(), outTCP.AckNumber(), synSeq+1)
	}
	if outTCP.DataOffset() != header.TCPMinimumSize || outTCP.WindowSize() != 0 {
		t.Fatalf("unexpected DataOffset=%d Window=%d", outTCP.DataOffset(), outTCP.WindowSize())
	}
	if outTCP.Flags() != (header.TCPFlagRst | header.TCPFlagAck) {
		t.Fatalf("unexpected TCP flags=0x%02x, want RST|ACK", uint8(outTCP.Flags()))
	}
	if !outTCP.IsChecksumValid(outIP.SourceAddress(), outIP.DestinationAddress(), 0, 0) {
		t.Fatal("invalid TCPv6 RST+ACK checksum over IPv6 pseudo-header")
	}

	// 2. UDPv6 (including oversized >1280 packet) -> ICMPv6 Destination Unreachable Code 4 truncated <=1280 bytes with valid checksum.
	bigPayload := bytes.Repeat([]byte("QUIC"), 360) // 1440 bytes -> total packet 1488 bytes > 1280
	udpPkt := buildTestIPv6UDPPacket(srcIP, dstIP, 55000, 443, bigPayload)
	ns.InjectInboundPacket(udpPkt)

	pkts = takeWritten()
	if len(pkts) != 1 {
		t.Fatalf("expected 1 ICMPv6 Port Unreachable packet for UDPv6, got %d", len(pkts))
	}
	icmpPkt := pkts[0]
	if len(icmpPkt) != header.IPv6MinimumMTU {
		t.Fatalf("oversized UDPv6 ICMPv6 error len = %d, want %d", len(icmpPkt), header.IPv6MinimumMTU)
	}
	icmpIP := header.IPv6(icmpPkt[:header.IPv6MinimumSize])
	if !icmpIP.IsValid(len(icmpPkt)) || icmpIP.NextHeader() != uint8(header.ICMPv6ProtocolNumber) {
		t.Fatalf("invalid IPv6 header on ICMPv6 error: nextHdr=%d", icmpIP.NextHeader())
	}
	if !bytes.Equal(icmpIP.SourceAddressSlice(), dstIP.To16()) || !bytes.Equal(icmpIP.DestinationAddressSlice(), srcIP.To16()) {
		t.Fatalf("unexpected swapped IPv6 addresses on ICMPv6: src=%s dst=%s", net.IP(icmpIP.SourceAddressSlice()), net.IP(icmpIP.DestinationAddressSlice()))
	}
	icmpBody := icmpPkt[header.IPv6MinimumSize:]
	icmpHdr := header.ICMPv6(icmpBody[:header.ICMPv6DstUnreachableMinimumSize])
	if icmpHdr.Type() != header.ICMPv6DstUnreachable || icmpHdr.Code() != header.ICMPv6PortUnreachable {
		t.Fatalf("unexpected ICMPv6 Type/Code: type=%d code=%d, want type=1 code=4", icmpHdr.Type(), icmpHdr.Code())
	}
	invoking := icmpBody[header.ICMPv6DstUnreachableMinimumSize:]
	wantInvokingLen := header.IPv6MinimumMTU - header.IPv6MinimumSize - header.ICMPv6DstUnreachableMinimumSize
	if !bytes.Equal(invoking, udpPkt[:wantInvokingLen]) {
		t.Fatalf("embedded invoking packet mismatch (len=%d)", len(invoking))
	}
	fullXsum := checksum.Checksum(icmpBody, header.PseudoHeaderChecksum(
		header.ICMPv6ProtocolNumber,
		icmpIP.SourceAddress(),
		icmpIP.DestinationAddress(),
		uint16(len(icmpBody)),
	))
	if fullXsum != 0xffff {
		t.Fatalf("invalid ICMPv6 checksum over IPv6 pseudo-header: fullSum=0x%04x, want 0xffff", fullXsum)
	}

	// 3. Other non-ICMPv6 IPv6 protocol (e.g. NextHeader=47 GRE) -> ICMPv6 Destination Unreachable Code 1.
	grePkt := make([]byte, header.IPv6MinimumSize+8)
	header.IPv6(grePkt[:header.IPv6MinimumSize]).Encode(&header.IPv6Fields{
		PayloadLength:     8,
		TransportProtocol: 47,
		HopLimit:          64,
		SrcAddr:           tcpip.AddrFrom16Slice(srcIP.To16()),
		DstAddr:           tcpip.AddrFrom16Slice(dstIP.To16()),
	})
	ns.InjectInboundPacket(grePkt)
	pkts = takeWritten()
	if len(pkts) != 1 {
		t.Fatalf("expected 1 ICMPv6 Code 1 packet for other IPv6 protocol, got %d", len(pkts))
	}
	code1Hdr := header.ICMPv6(pkts[0][header.IPv6MinimumSize : header.IPv6MinimumSize+header.ICMPv6DstUnreachableMinimumSize])
	if code1Hdr.Type() != header.ICMPv6DstUnreachable || code1Hdr.Code() != header.ICMPv6Prohibited {
		t.Fatalf("unexpected ICMPv6 Type/Code for non-UDP/non-TCP: type=%d code=%d, want type=1 code=1", code1Hdr.Type(), code1Hdr.Code())
	}

	// 4. Ignored packets: zero-filled 40-byte header, ICMPv6 (58), multicast dst (ff02::1),
	//    unspecified src/dst, truncated headers, TCP RST / ACK.
	zeroPkt := make([]byte, 40)
	zeroPkt[0] = 0x60
	ns.InjectInboundPacket(zeroPkt)

	icmpv6Echo := make([]byte, header.IPv6MinimumSize+header.ICMPv6MinimumSize)
	header.IPv6(icmpv6Echo[:header.IPv6MinimumSize]).Encode(&header.IPv6Fields{
		PayloadLength:     header.ICMPv6MinimumSize,
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           tcpip.AddrFrom16Slice(srcIP.To16()),
		DstAddr:           tcpip.AddrFrom16Slice(dstIP.To16()),
	})
	ns.InjectInboundPacket(icmpv6Echo)

	mcastUDP := buildTestIPv6UDPPacket(srcIP, net.ParseIP("ff02::1"), 5353, 5353, []byte("mdns"))
	ns.InjectInboundPacket(mcastUDP)

	unspecSrcUDP := buildTestIPv6UDPPacket(net.IPv6unspecified, dstIP, 55001, 443, []byte("x"))
	ns.InjectInboundPacket(unspecSrcUDP)

	tcpRst := buildTestIPv6TCPPacket(srcIP, dstIP, 54321, 443, 1, header.TCPFlagRst|header.TCPFlagAck)
	ns.InjectInboundPacket(tcpRst)

	tcpSynAck := buildTestIPv6TCPPacket(srcIP, dstIP, 54321, 443, 1, header.TCPFlagSyn|header.TCPFlagAck)
	ns.InjectInboundPacket(tcpSynAck)

	truncIP := make([]byte, header.IPv6MinimumSize)
	header.IPv6(truncIP).Encode(&header.IPv6Fields{
		PayloadLength:     100, // exceeds actual packet size
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           tcpip.AddrFrom16Slice(srcIP.To16()),
		DstAddr:           tcpip.AddrFrom16Slice(dstIP.To16()),
	})
	ns.InjectInboundPacket(truncIP)

	if ignored := takeWritten(); len(ignored) != 0 {
		t.Fatalf("expected 0 packets for ignored IPv6 frames, got %d", len(ignored))
	}

	if got := ns.Stats().DroppedIPv6; got != 10 {
		t.Fatalf("DroppedIPv6 = %d, want 10", got)
	}
}
