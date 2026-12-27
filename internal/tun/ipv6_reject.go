package tun

import (
	"net"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const ipv6DefaultHopLimit = 64

// rejectIPv6Packet constructs and writes an immediate active rejection packet
// back into the TUN device for dropped outbound IPv6 flows (TCP RST+ACK for TCP SYN,
// ICMPv6 Destination Unreachable Code 4 for UDP, or Code 1 otherwise) so OS sockets
// fail over to IPv4 immediately instead of stalling until connect/QUIC timeout.
func rejectIPv6Packet(raw []byte, writePacket func([]byte) error) {
	if writePacket == nil || len(raw) < header.IPv6MinimumSize {
		return
	}
	if raw[0]>>4 != header.IPv6Version {
		return
	}

	ip6 := header.IPv6(raw)
	if !ip6.IsValid(len(raw)) {
		return
	}

	srcAddr := ip6.SourceAddress()
	dstAddr := ip6.DestinationAddress()
	srcSlice := srcAddr.AsSlice()
	dstSlice := dstAddr.AsSlice()
	if len(srcSlice) != header.IPv6AddressSize || len(dstSlice) != header.IPv6AddressSize {
		return
	}

	srcIP := net.IP(srcSlice)
	dstIP := net.IP(dstSlice)
	if srcIP.IsUnspecified() || dstIP.IsUnspecified() || dstIP.IsMulticast() || srcIP.IsMulticast() {
		return
	}

	pktLen := header.IPv6MinimumSize + int(ip6.PayloadLength())
	origPkt := raw[:pktLen]
	payload := origPkt[header.IPv6MinimumSize:]
	nextHdr := ip6.NextHeader()

	// Never reply to ICMPv6 packets (prevents ICMPv6 feedback loops).
	if nextHdr == uint8(header.ICMPv6ProtocolNumber) {
		return
	}

	if nextHdr == uint8(header.TCPProtocolNumber) {
		if len(payload) < header.TCPMinimumSize {
			return
		}
		tcpHdr := header.TCP(payload)
		doff := int(tcpHdr.DataOffset())
		if doff < header.TCPMinimumSize || doff > len(payload) {
			return
		}
		flags := uint8(tcpHdr.Flags())
		if flags&0x02 != 0 && flags&0x14 == 0 {
			writeIPv6TCPRstAck(srcAddr, dstAddr, tcpHdr, writePacket)
		}
		return
	}

	code := header.ICMPv6Prohibited
	if nextHdr == uint8(header.UDPProtocolNumber) {
		if len(payload) < header.UDPMinimumSize {
			return
		}
		code = header.ICMPv6PortUnreachable
	}

	writeICMPv6DstUnreachable(srcAddr, dstAddr, code, origPkt, writePacket)
}

func writeIPv6TCPRstAck(origSrc, origDst tcpip.Address, origTCP header.TCP, writePacket func([]byte) error) {
	pkt := make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize)

	outIP := header.IPv6(pkt[:header.IPv6MinimumSize])
	outIP.Encode(&header.IPv6Fields{
		PayloadLength:     header.TCPMinimumSize,
		TransportProtocol: header.TCPProtocolNumber,
		HopLimit:          ipv6DefaultHopLimit,
		SrcAddr:           origDst,
		DstAddr:           origSrc,
	})

	outTCP := header.TCP(pkt[header.IPv6MinimumSize:])
	outTCP.Encode(&header.TCPFields{
		SrcPort:    origTCP.DestinationPort(),
		DstPort:    origTCP.SourcePort(),
		SeqNum:     0,
		AckNum:     origTCP.SequenceNumber() + 1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst | header.TCPFlagAck,
		WindowSize: 0,
	})

	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, origDst, origSrc, header.TCPMinimumSize)
	outTCP.SetChecksum(^outTCP.CalculateChecksum(pseudo))

	_ = writePacket(pkt)
}

func writeICMPv6DstUnreachable(origSrc, origDst tcpip.Address, code header.ICMPv6Code, origPkt []byte, writePacket func([]byte) error) {
	const maxInvokingBytes = header.IPv6MinimumMTU - header.IPv6MinimumSize - header.ICMPv6DstUnreachableMinimumSize
	invoking := origPkt
	if len(invoking) > maxInvokingBytes {
		invoking = invoking[:maxInvokingBytes]
	}

	icmpLen := header.ICMPv6DstUnreachableMinimumSize + len(invoking)
	pkt := make([]byte, header.IPv6MinimumSize+icmpLen)

	outIP := header.IPv6(pkt[:header.IPv6MinimumSize])
	outIP.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(icmpLen),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          ipv6DefaultHopLimit,
		SrcAddr:           origDst,
		DstAddr:           origSrc,
	})

	outICMP := header.ICMPv6(pkt[header.IPv6MinimumSize : header.IPv6MinimumSize+header.ICMPv6DstUnreachableMinimumSize])
	outICMP.SetType(header.ICMPv6DstUnreachable)
	outICMP.SetCode(code)
	outICMP.SetTypeSpecific(0)
	copy(pkt[header.IPv6MinimumSize+header.ICMPv6DstUnreachableMinimumSize:], invoking)

	payloadCsum := checksum.Checksum(invoking, 0)
	outICMP.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header:      outICMP,
		Src:         origDst,
		Dst:         origSrc,
		PayloadCsum: payloadCsum,
		PayloadLen:  len(invoking),
	}))

	_ = writePacket(pkt)
}
