package tun

import (
	"context"
	"net"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func buildTestIPv4TCPSYN(srcIP, dstIP net.IP, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pkt)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4Slice(srcIP.To4()),
		DstAddr:     tcpip.AddrFrom4Slice(dstIP.To4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	tcpHdr := header.TCP(pkt[header.IPv4MinimumSize:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	ps := header.PseudoHeaderChecksum(
		header.TCPProtocolNumber,
		ip.SourceAddress(),
		ip.DestinationAddress(),
		uint16(len(tcpHdr)),
	)
	tcpHdr.SetChecksum(^checksum.Combine(ps, checksum.Checksum(tcpHdr, 0)))
	return pkt
}

func TestNetstackCloseBoundedWhenDialIgnoresContext(t *testing.T) {
	origTimeout := netstackCloseTimeout
	netstackCloseTimeout = 300 * time.Millisecond
	t.Cleanup(func() { netstackCloseTimeout = origTimeout })

	dialEntered := make(chan struct{})
	releaseDial := make(chan struct{})
	t.Cleanup(func() { close(releaseDial) })

	ns, err := NewNetstack(NetstackConfig{
		MTU:      1400,
		TunnelIP: net.ParseIP("198.18.0.2"),
		DialTarget: func(ctx context.Context, network, dstAddr, sni string) (net.Conn, error) {
			select {
			case <-dialEntered:
			default:
				close(dialEntered)
			}
			// Simulate a hung dial/DNS handshake that ignores context cancellation.
			<-releaseDial
			return nil, context.DeadlineExceeded
		},
		WritePacket: func(pkt []byte) error {
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}

	syn := buildTestIPv4TCPSYN(net.ParseIP("198.18.0.2"), net.ParseIP("1.1.1.1"), 41234, 443)
	ns.InjectInboundPacket(syn)

	// Allow gVisor forwarder to complete TCP 3-way handshake? Without ACK, relayTCP waits on handshake,
	// so directly spawn a tracked goroutine on ns.wg to also prove Close() never hangs even during active dial.
	ns.wg.Add(1)
	go func() {
		defer ns.wg.Done()
		_, _ = ns.dialFn(context.Background(), "tcp", "1.1.1.1:443", "example.com")
	}()

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DialTarget to start")
	}

	start := time.Now()
	if err := ns.Close(); err != nil {
		t.Fatalf("ns.Close: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("ns.Close blocked for %v; expected bounded return <= 1.2s", elapsed)
	}
}
