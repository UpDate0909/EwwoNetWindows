package desync

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func buildTestIPv4TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags, ttl uint8, window uint16, payload []byte) []byte {
	total := 20 + 20 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45 // IPv4, IHL=20
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	pkt[8] = ttl
	pkt[9] = 6 // TCP
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50 // DataOffset=20
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], window)
	copy(tcp[20:], payload)

	finalizePacketChecksums(pkt, 4, 20, false)
	return pkt
}

func buildTestIPv6TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, flags, hopLimit uint8, payload []byte) []byte {
	total := 40 + 20 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(20+len(payload)))
	pkt[6] = 6
	pkt[7] = hopLimit
	copy(pkt[8:24], srcIP.To16())
	copy(pkt[24:40], dstIP.To16())

	tcp := pkt[40:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 0x50
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)

	finalizePacketChecksums(pkt, 6, 40, false)
	return pkt
}

func TestHopEstimator_AutoTTL(t *testing.T) {
	he := NewHopEstimator()
	// Observed TTL=55 -> initial=64 -> 9 hops -> fake TTL clamped to 9-2 = 7
	if hops := he.ObserveSYNACKTTL("142.250.74.142", 55); hops != 9 {
		t.Fatalf("expected 9 hops for observed TTL 55, got %d", hops)
	}
	ttl := he.EstimateFakeTTL("142.250.74.142", Strategy{AutoTTL: true, FakeTTL: 4})
	if ttl != 7 {
		t.Fatalf("expected autottl 7 for 9 hops, got %d", ttl)
	}

	// Observed TTL=122 -> initial=128 -> 6 hops -> fake TTL = 4
	he.ObserveSYNACKTTL("173.194.222.100", 122)
	if got := he.EstimateFakeTTL("173.194.222.100", Strategy{AutoTTL: true}); got != 4 {
		t.Fatalf("expected autottl 4 for 6 hops, got %d", got)
	}
}

func TestBuildKernelDesyncPackets_FakeTTLBadSumSeqDisorderAndWinSize(t *testing.T) {
	he := NewHopEstimator()
	he.ObserveSYNACKTTL("142.250.74.142", 56) // 8 hops -> autottl = 6

	hello := GenerateFakeClientHello("rr2---sn-aj5go5-53.c.youtube.com")
	raw := buildTestIPv4TCPPacket(
		net.ParseIP("192.168.1.50"),
		net.ParseIP("142.250.74.142"),
		51000,
		443,
		100000,
		1,
		0x18,
		64,
		64240,
		hello,
	)

	strat := Strategy{
		Name:          "WD-Test-All",
		Engine:        "windivert",
		AutoTTL:       true,
		BadSum:        true,
		FakeSeqOffset: -65536,
		WindowSize:    256,
		MultiSplit:    3,
		MultiDisorder: true,
		Disorder:      true,
		FakeTLS:       true,
		SplitPos:      2,
	}

	specs, ok := BuildKernelDesyncPackets(raw, strat, he)
	if !ok {
		t.Fatal("expected BuildKernelDesyncPackets to modify YouTube ClientHello packet")
	}
	if len(specs) < 3 {
		t.Fatalf("expected >= 3 packets (1 fake + >= 2 split segments), got %d", len(specs))
	}

	fakeSpec := specs[0]
	if !fakeSpec.IsFake || !fakeSpec.HasBadTCPCks {
		t.Fatalf("expected first packet to be fake with bad TCP checksum: %+v", fakeSpec)
	}
	fp, fOK := parseTCPIPPacket(fakeSpec.Raw)
	if !fOK {
		t.Fatal("failed to parse fake packet")
	}
	if fp.ttl != 6 {
		t.Fatalf("expected fake TTL=6 from autottl, got %d", fp.ttl)
	}
	if fp.seq != uint32(100000-65536) {
		t.Fatalf("expected shifted fake seq=%d, got %d", 100000-65536, fp.seq)
	}
	if fp.window != 256 {
		t.Fatalf("expected clamped window 256, got %d", fp.window)
	}
	actualTCPCks := binary.BigEndian.Uint16(fakeSpec.Raw[fp.ipHdrLen+16 : fp.ipHdrLen+18])
	validTCPCks := ComputeTCPChecksum(fakeSpec.Raw, fp)
	if actualTCPCks == validTCPCks {
		t.Fatalf("expected corrupted BadSum TCP checksum to differ from valid %#04x", validTCPCks)
	}

	// Real segments must come in reverse order (MultiDisorder=true), reassemble to exact ClientHello, and have valid checksums!
	realSegs := specs[1:]
	var prevSeq uint32 = ^uint32(0)
	reconstructed := make([]byte, len(hello))
	totalRealPayload := 0
	for idx, sp := range realSegs {
		if sp.IsFake {
			t.Fatalf("unexpected fake spec at idx %d", idx)
		}
		rp, rOK := parseTCPIPPacket(sp.Raw)
		if !rOK {
			t.Fatalf("failed parsing real segment %d", idx)
		}
		if rp.ttl != 64 {
			t.Fatalf("real segment TTL must stay 64, got %d", rp.ttl)
		}
		if rp.seq >= prevSeq {
			t.Fatalf("expected MultiDisorder strictly descending seq order, seg %d seq=%d prev=%d", idx, rp.seq, prevSeq)
		}
		prevSeq = rp.seq
		gotIP := binary.BigEndian.Uint16(sp.Raw[10:12])
		if wantIP := ComputeIPv4Checksum(sp.Raw[:rp.ipHdrLen]); gotIP != wantIP {
			t.Fatalf("segment %d IPv4 checksum mismatch: got %#04x want %#04x", idx, gotIP, wantIP)
		}
		gotTCP := binary.BigEndian.Uint16(sp.Raw[rp.ipHdrLen+16 : rp.ipHdrLen+18])
		if wantTCP := ComputeTCPChecksum(sp.Raw, rp); gotTCP != wantTCP {
			t.Fatalf("segment %d TCP checksum mismatch: got %#04x want %#04x", idx, gotTCP, wantTCP)
		}
		segPayload := sp.Raw[rp.payloadOff:rp.totalLen]
		off := int(rp.seq - 100000)
		copy(reconstructed[off:off+len(segPayload)], segPayload)
		totalRealPayload += len(segPayload)
	}
	if totalRealPayload != len(hello) {
		t.Fatalf("reassembled payload length %d != original %d", totalRealPayload, len(hello))
	}
	if string(reconstructed) != string(hello) {
		t.Fatal("reassembled segments did not match original TLS ClientHello byte-for-byte")
	}
}

func TestBuildKernelDesyncPackets_IPv6AndSYNWinsize(t *testing.T) {
	synPkt := buildTestIPv6TCPPacket(
		net.ParseIP("2001:db8::1"),
		net.ParseIP("2a00:1450:4001::1"),
		50000,
		443,
		42,
		0x02, // SYN
		64,
		nil,
	)
	specs, ok := BuildKernelDesyncPackets(synPkt, Strategy{WindowSize: 128}, nil)
	if !ok || len(specs) != 1 {
		t.Fatalf("expected SYN packet modified with WindowSize=128, got ok=%v len=%d", ok, len(specs))
	}
	p, okParse := parseTCPIPPacket(specs[0].Raw)
	if !okParse || p.window != 128 {
		t.Fatalf("expected IPv6 SYN window=128, got ok=%v win=%d", okParse, p.window)
	}
	gotTCP := binary.BigEndian.Uint16(specs[0].Raw[p.ipHdrLen+16 : p.ipHdrLen+18])
	if wantTCP := ComputeTCPChecksum(specs[0].Raw, p); gotTCP != wantTCP {
		t.Fatalf("IPv6 TCP checksum mismatch: got %#04x want %#04x", gotTCP, wantTCP)
	}
}

func TestKernelHelpers_PrivateLANAndYouTubeDomains(t *testing.T) {
	if !isPrivateOrLANIP(net.ParseIP("192.168.1.10")) || !isPrivateOrLANIP(net.ParseIP("198.18.0.1")) || !isPrivateOrLANIP(net.ParseIP("127.0.0.1")) {
		t.Fatal("expected LAN / Wintun / loopback IPs to be excluded from WinDivert packet rewrites")
	}
	if isPrivateOrLANIP(net.ParseIP("142.250.74.142")) {
		t.Fatal("public IP misclassified as private/LAN")
	}
	for _, host := range []string{"www.youtube.com", "i.ytimg.com", "rr2---sn-4g5e6nzz.googlevideo.com", "rr2---sn-aj5go5-53.c.youtube.com", "youtubei.googleapis.com"} {
		if !IsYouTubeKernelDomain(host) {
			t.Fatalf("expected %s to match IsYouTubeKernelDomain", host)
		}
	}
	for _, host := range []string{"online.sberbank.ru", "daily-cloudcode-pa.googleapis.com", "chatgpt.com", "claude.ai"} {
		if IsYouTubeKernelDomain(host) {
			t.Fatalf("did not expect non-YouTube host %s to match IsYouTubeKernelDomain", host)
		}
	}
}

func TestGenerateCandidateStrategiesAndDynamicMutations(t *testing.T) {
	all := GenerateCandidateStrategies()
	if len(all) < 120 {
		t.Fatalf("expected >= 120 kernel+userspace strategies, got %d", len(all))
	}
	kernelCount := 0
	for _, s := range all {
		if s.IsKernelStrategy() {
			kernelCount++
		}
	}
	if kernelCount < 40 {
		t.Fatalf("expected rich WinDivert kernel strategy catalog (>= 40), got %d", kernelCount)
	}

	existing := map[string]struct{}{}
	for _, k := range KernelStrategies() {
		existing[k.Name] = struct{}{}
	}
	muts := GenerateDynamicMutations(existing, nil, 7, true)
	if len(muts) < 24 {
		t.Fatalf("expected >= 24 dynamically synthesized strategies for hop=7, got %d", len(muts))
	}
	for _, m := range muts {
		if _, dup := existing[m.Name]; dup {
			t.Fatalf("mutation %q collided with existing strategy", m.Name)
		}
		if !strings.HasPrefix(m.Name, "WD-Mut-") {
			t.Fatalf("expected kernel mutation prefix WD-Mut-, got %q", m.Name)
		}
	}
}
