package desync

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
)

// PacketInjectionSpec represents a single outgoing raw IP/TCP packet prepared for WinDivert injection.
type PacketInjectionSpec struct {
	Raw          []byte
	IsFake       bool
	HasBadTCPCks bool
}

// KernelStats reports live measured WinDivert 2.2 engine metrics (zero simulation).
type KernelStats struct {
	Active         bool   `json:"active"`
	PhysicalIfIdx  uint32 `json:"physical_if_idx"`
	ActiveStrategy string `json:"active_strategy"`
	LastError      string `json:"last_error,omitempty"`
	PacketsSeen    int64  `json:"packets_seen"`
	PacketsApplied int64  `json:"packets_applied"`
	FakesInjected  int64  `json:"fakes_injected"`
	SplitsInjected int64  `json:"splits_injected"`
	SYNACKObserved int64  `json:"synack_observed"`
}

// HopEstimator records inbound TCP SYN-ACK TTL values per remote IP to compute authentic hop distance for AutoTTL.
type HopEstimator struct {
	mu   sync.RWMutex
	hops map[string]int
}

// NewHopEstimator creates an empty HopEstimator.
func NewHopEstimator() *HopEstimator {
	return &HopEstimator{hops: make(map[string]int)}
}

// InferInitialTTL maps an observed wire TTL to the closest standard OS initial TTL (64, 128, or 255).
func InferInitialTTL(observed uint8) int {
	switch {
	case observed == 0:
		return 64
	case observed <= 64:
		return 64
	case observed <= 128:
		return 128
	default:
		return 255
	}
}

// ObserveSYNACKTTL stores estimated hop count for remoteIP from an observed SYN-ACK TTL.
func (h *HopEstimator) ObserveSYNACKTTL(remoteIP string, observedTTL uint8) int {
	if h == nil || observedTTL == 0 {
		return 0
	}
	initTTL := InferInitialTTL(observedTTL)
	dist := initTTL - int(observedTTL)
	if dist < 1 {
		dist = 1
	}
	key := strings.TrimSpace(remoteIP)
	if key == "" {
		return dist
	}
	h.mu.Lock()
	h.hops[key] = dist
	if len(h.hops) > 4096 {
		// Evict arbitrary excess entries cleanly without blocking callers.
		removed := 0
		for k := range h.hops {
			delete(h.hops, k)
			removed++
			if removed >= 1024 {
				break
			}
		}
	}
	h.mu.Unlock()
	return dist
}

// MedianHops returns a deterministic observed hop distance for remoteIP (or 0 if never seen).
func (h *HopEstimator) MedianHops(remoteIP string) int {
	if h == nil {
		return 0
	}
	key := strings.TrimSpace(remoteIP)
	h.mu.RLock()
	defer h.mu.RUnlock()
	if dist, ok := h.hops[key]; ok {
		return dist
	}
	return 0
}

// EstimateFakeTTL computes a safe low TTL (clamped 2..9) for fake DPI decoy packets so the decoy
// passes local ISP middleboxes while expiring before reaching the target origin server.
func (h *HopEstimator) EstimateFakeTTL(remoteIP string, strat Strategy) uint8 {
	if strat.AutoTTL && h != nil {
		if hops := h.MedianHops(remoteIP); hops >= 3 {
			ttl := hops - 2
			if ttl < 2 {
				ttl = 2
			}
			if ttl > 9 {
				ttl = 9
			}
			return uint8(ttl)
		}
	}
	if strat.FakeTTL > 0 {
		ttl := strat.FakeTTL
		if ttl < 1 {
			ttl = 1
		}
		if ttl > 64 {
			ttl = 64
		}
		return uint8(ttl)
	}
	return 4
}

type parsedTCPIP struct {
	version    int
	ipHdrLen   int
	tcpHdrLen  int
	payloadOff int
	totalLen   int
	ttl        uint8
	proto      uint8
	srcIP      net.IP
	dstIP      net.IP
	srcPort    uint16
	dstPort    uint16
	seq        uint32
	ack        uint32
	flags      uint8
	window     uint16
	ipID       uint16
}

func parseTCPIPPacket(raw []byte) (parsedTCPIP, bool) {
	if len(raw) < 40 {
		return parsedTCPIP{}, false
	}
	ver := int(raw[0] >> 4)
	var p parsedTCPIP
	p.version = ver

	switch ver {
	case 4:
		ihl := int(raw[0]&0x0F) * 4
		if ihl < 20 || len(raw) < ihl+20 {
			return parsedTCPIP{}, false
		}
		totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
		if totalLen < ihl+20 || totalLen > len(raw) {
			totalLen = len(raw)
		}
		if raw[9] != 6 { // IPPROTO_TCP
			return parsedTCPIP{}, false
		}
		p.ipHdrLen = ihl
		p.totalLen = totalLen
		p.ipID = binary.BigEndian.Uint16(raw[4:6])
		p.ttl = raw[8]
		p.proto = raw[9]
		p.srcIP = net.IP(append([]byte(nil), raw[12:16]...))
		p.dstIP = net.IP(append([]byte(nil), raw[16:20]...))
	case 6:
		if len(raw) < 60 || raw[6] != 6 { // NextHeader == TCP (no extension headers fast-path)
			return parsedTCPIP{}, false
		}
		pLen := int(binary.BigEndian.Uint16(raw[4:6]))
		totalLen := 40 + pLen
		if totalLen < 60 || totalLen > len(raw) {
			totalLen = len(raw)
		}
		p.ipHdrLen = 40
		p.totalLen = totalLen
		p.ttl = raw[7]
		p.proto = raw[6]
		p.srcIP = net.IP(append([]byte(nil), raw[8:24]...))
		p.dstIP = net.IP(append([]byte(nil), raw[24:40]...))
	default:
		return parsedTCPIP{}, false
	}

	tcpOff := p.ipHdrLen
	dataOff := int(raw[tcpOff+12]>>4) * 4
	if dataOff < 20 || tcpOff+dataOff > p.totalLen {
		return parsedTCPIP{}, false
	}
	p.tcpHdrLen = dataOff
	p.payloadOff = tcpOff + dataOff
	p.srcPort = binary.BigEndian.Uint16(raw[tcpOff : tcpOff+2])
	p.dstPort = binary.BigEndian.Uint16(raw[tcpOff+2 : tcpOff+4])
	p.seq = binary.BigEndian.Uint32(raw[tcpOff+4 : tcpOff+8])
	p.ack = binary.BigEndian.Uint32(raw[tcpOff+8 : tcpOff+12])
	p.flags = raw[tcpOff+13]
	p.window = binary.BigEndian.Uint16(raw[tcpOff+14 : tcpOff+16])
	return p, true
}

func isPrivateOrLANIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 127 || ip4[0] == 10 || ip4[0] == 0 {
			return true
		}
		if ip4[0] == 169 && ip4[1] == 254 {
			return true
		}
		if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
			return true
		}
		if ip4[0] == 192 && ip4[1] == 168 {
			return true
		}
		// RFC 2544 / Wintun synthetic benchmark subnet 198.18.0.0/15
		if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return true
		}
		return ip4.IsMulticast()
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() || ip.IsMulticast()
}

// ComputeIPv4Checksum calculates the RFC 791 header checksum for an IPv4 header slice.
func ComputeIPv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		if i == 10 {
			continue // skip checksum field itself
		}
		sum += uint32(hdr[i])<<8 | uint32(hdr[i+1])
	}
	if len(hdr)%2 == 1 {
		sum += uint32(hdr[len(hdr)-1]) << 8
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ComputeTCPChecksum calculates the RFC 793/2460 TCP checksum over IPv4 or IPv6 pseudo-header + TCP segment.
func ComputeTCPChecksum(pkt []byte, p parsedTCPIP) uint16 {
	if len(pkt) < p.payloadOff {
		return 0
	}
	tcpSeg := pkt[p.ipHdrLen:p.totalLen]
	var sum uint32

	if p.version == 4 {
		for i := 12; i < 20; i += 2 {
			sum += uint32(pkt[i])<<8 | uint32(pkt[i+1])
		}
	} else {
		for i := 8; i < 40; i += 2 {
			sum += uint32(pkt[i])<<8 | uint32(pkt[i+1])
		}
	}
	sum += uint32(6) // IPPROTO_TCP
	sum += uint32(len(tcpSeg))

	for i := 0; i+1 < len(tcpSeg); i += 2 {
		if i == 16 {
			continue // skip TCP checksum field at offset 16..17
		}
		sum += uint32(tcpSeg[i])<<8 | uint32(tcpSeg[i+1])
	}
	if len(tcpSeg)%2 == 1 {
		sum += uint32(tcpSeg[len(tcpSeg)-1]) << 8
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func finalizePacketChecksums(raw []byte, ver int, ipHdrLen int, corruptTCP bool) {
	if ver == 4 && len(raw) >= ipHdrLen {
		binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)))
		binary.BigEndian.PutUint16(raw[10:12], 0)
		binary.BigEndian.PutUint16(raw[10:12], ComputeIPv4Checksum(raw[:ipHdrLen]))
	} else if ver == 6 && len(raw) >= 40 {
		binary.BigEndian.PutUint16(raw[4:6], uint16(len(raw)-40))
	}
	p, ok := parseTCPIPPacket(raw)
	if !ok {
		return
	}
	tcpOff := p.ipHdrLen
	binary.BigEndian.PutUint16(raw[tcpOff+16:tcpOff+18], 0)
	cksum := ComputeTCPChecksum(raw, p)
	if corruptTCP {
		cksum ^= 0xA55A
	}
	binary.BigEndian.PutUint16(raw[tcpOff+16:tcpOff+18], cksum)
}

func buildTCPSegmentFromTemplate(orig []byte, p parsedTCPIP, seq uint32, ttl uint8, ipID uint16, window uint16, psh bool, payload []byte, corruptTCPChecksum bool) []byte {
	hdrLen := p.payloadOff
	pkt := make([]byte, hdrLen+len(payload))
	copy(pkt[:hdrLen], orig[:hdrLen])
	if len(payload) > 0 {
		copy(pkt[hdrLen:], payload)
	}

	if p.version == 4 {
		binary.BigEndian.PutUint16(pkt[4:6], ipID)
		if ttl > 0 {
			pkt[8] = ttl
		}
	} else if ttl > 0 {
		pkt[7] = ttl
	}

	tcpOff := p.ipHdrLen
	binary.BigEndian.PutUint32(pkt[tcpOff+4:tcpOff+8], seq)
	if !psh {
		pkt[tcpOff+13] &^= 0x08 // clear PSH on intermediate split segments if desired
	}
	if window > 0 {
		binary.BigEndian.PutUint16(pkt[tcpOff+14:tcpOff+16], window)
	}

	finalizePacketChecksums(pkt, p.version, p.ipHdrLen, corruptTCPChecksum)
	return pkt
}

// ExtractHTTPRequestHost parses the HTTP Host header from a plaintext HTTP request payload.
func ExtractHTTPRequestHost(payload []byte) string {
	if len(payload) < 12 {
		return ""
	}
	head := string(payload)
	if len(head) > 1024 {
		head = head[:1024]
	}
	if !strings.HasPrefix(head, "GET ") && !strings.HasPrefix(head, "HEAD ") && !strings.HasPrefix(head, "POST ") && !strings.HasPrefix(head, "CONNECT ") {
		return ""
	}
	for _, line := range strings.Split(head, "\n") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if len(trimmed) > 5 && strings.EqualFold(trimmed[:5], "host:") {
			val := strings.TrimSpace(trimmed[5:])
			if h, _, err := net.SplitHostPort(val); err == nil {
				return strings.ToLower(strings.TrimSpace(h))
			}
			return strings.ToLower(val)
		}
	}
	return ""
}

// IsYouTubeKernelDomain returns true when host belongs to YouTube, Shorts, GoogleVideo, or YT CDN/API domains.
func IsYouTubeKernelDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	for _, suf := range []string{
		"youtube.com",
		"youtu.be",
		"googlevideo.com",
		"ytimg.com",
		"ggpht.com",
		"youtubei.googleapis.com",
		"youtube.googleapis.com",
		"jnn-pa.googleapis.com",
		"yt3.googleusercontent.com",
		"yt4.googleusercontent.com",
		"redirector.gvt1.com",
	} {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return true
		}
	}
	return false
}

// computeKernelSplitBounds computes sorted multi-cut byte offsets within payload targeting TLS record/SNI boundaries.
func computeKernelSplitBounds(payload []byte, strat Strategy) []int {
	if len(payload) <= 2 {
		return nil
	}
	isHello := IsTLSClientHello(payload)
	sniStart, sniEnd, _ := FindSNIOffset(payload)
	sniMid := -1
	if sniStart > 0 && sniEnd > sniStart {
		sniMid = (sniStart + sniEnd) / 2
	}

	bounds := make([]int, 0, 8)
	addBound := func(pos int) {
		if pos <= 0 || pos >= len(payload) {
			return
		}
		for _, b := range bounds {
			if b == pos {
				return
			}
		}
		bounds = append(bounds, pos)
	}

	if strat.SplitPos > 0 && strat.SplitPos < len(payload) {
		addBound(strat.SplitPos)
	} else if sniMid > 0 {
		addBound(sniMid)
	} else {
		addBound(len(payload) / 2)
	}

	targetSplits := strat.MultiSplit
	if targetSplits <= 0 && (strat.MultiDisorder || strat.Disorder || strat.IsKernelStrategy()) {
		targetSplits = 3
	}
	if isHello && targetSplits >= 2 {
		if len(payload) > 5 {
			addBound(5)
		}
		if sniStart > 0 {
			addBound(sniStart)
		}
		if sniMid > 0 {
			addBound(sniMid)
		}
		if targetSplits >= 3 && sniEnd > 0 {
			addBound(sniEnd)
		}
	} else if targetSplits >= 3 && len(payload) > 16 {
		addBound(len(payload) / 3)
		addBound((len(payload) * 2) / 3)
	}

	// Insertion sort deterministic tiny slice
	for i := 1; i < len(bounds); i++ {
		v := bounds[i]
		j := i - 1
		for j >= 0 && bounds[j] > v {
			bounds[j+1] = bounds[j]
			j--
		}
		bounds[j+1] = v
	}
	if len(bounds) > 5 {
		bounds = bounds[:5]
	}
	return bounds
}

// BuildKernelDesyncPackets builds the sequence of WinDivert raw packets to inject for an outbound
// TLS ClientHello or HTTP packet using fake TTL / AutoTTL, badsum, TCP seq/ack shift,
// multi-split, multi-disorder, fake TLS ClientHello, and window-size manipulation.
// Returns (nil, false) when the packet does not need modification and should pass unmodified.
func BuildKernelDesyncPackets(raw []byte, strat Strategy, hops *HopEstimator) ([]PacketInjectionSpec, bool) {
	p, ok := parseTCPIPPacket(raw)
	if !ok {
		return nil, false
	}

	payload := raw[p.payloadOff:p.totalLen]
	// SYN packet with WindowSize strategy: clamp TCP receive window to force fragmented ServerHello.
	isSYN := (p.flags & 0x02) != 0
	isACKOnly := len(payload) == 0
	if isSYN && isACKOnly && strat.WindowSize > 0 {
		win := uint16(strat.WindowSize)
		mod := buildTCPSegmentFromTemplate(raw, p, p.seq, p.ttl, p.ipID, win, false, nil, false)
		return []PacketInjectionSpec{{Raw: mod}}, true
	}
	if len(payload) == 0 {
		return nil, false
	}

	isHello := IsTLSClientHello(payload)
	if !isHello && (p.dstPort != 80 || ExtractHTTPRequestHost(payload) == "") {
		return nil, false
	}

	// Only rewrite initial ClientHello or HTTP request packets cleanly.
	winClamp := uint16(0)
	if strat.WindowSize > 0 {
		winClamp = uint16(strat.WindowSize)
	}

	var out []PacketInjectionSpec

	// 1. Optional fake decoy packet (fake TLS ClientHello / AutoTTL or FakeTTL / BadSum / FakeSeqOffset)
	if strat.FakeTLS || strat.AutoTTL || strat.FakeTTL > 0 || strat.BadSum || strat.FakeSeqOffset != 0 {
		fakePayload := payload
		if isHello && strat.FakeTLS {
			// Never repeat the blocked SNI (e.g. www.youtube.com) inside the fake packet:
			// stateful DPI blackholes the 5-tuple once it observes an intact blocked SNI.
			// Compact TLS 1.2 ClientHello (189B) fits cleanly within any 192B+ TLS hello
			// (including Windows Schannel) without record truncation.
			decoyHost := "www.iana.org"
			fakeHello := GenerateTLS12ClientHello(decoyHost)
			if len(fakeHello) > len(payload) {
				fakeHello = fakeHello[:len(payload)]
			}
			fakePayload = fakeHello
		}
		fakeTTL := uint8(4)
		if hops != nil {
			fakeTTL = hops.EstimateFakeTTL(p.dstIP.String(), strat)
		} else if strat.FakeTTL > 0 {
			fakeTTL = uint8(strat.FakeTTL)
		}
		fakeSeq := uint32(int64(p.seq) + int64(strat.FakeSeqOffset))
		fakeIPID := p.ipID - 1
		if fakeIPID == p.ipID {
			fakeIPID++
		}
		fakePkt := buildTCPSegmentFromTemplate(raw, p, fakeSeq, fakeTTL, fakeIPID, winClamp, true, fakePayload, strat.BadSum)
		out = append(out, PacketInjectionSpec{
			Raw:          fakePkt,
			IsFake:       true,
			HasBadTCPCks: strat.BadSum,
		})
	}

	// 2. Multi-split / Multi-disorder real payload segments
	bounds := computeKernelSplitBounds(payload, strat)
	if len(bounds) == 0 {
		realPkt := buildTCPSegmentFromTemplate(raw, p, p.seq, p.ttl, p.ipID, winClamp, true, payload, false)
		out = append(out, PacketInjectionSpec{Raw: realPkt})
		return out, true
	}

	type tcpSeg struct {
		seqOffset uint32
		data      []byte
		isLast    bool
	}
	segs := make([]tcpSeg, 0, len(bounds)+1)
	prev := 0
	for _, b := range bounds {
		segs = append(segs, tcpSeg{
			seqOffset: uint32(prev),
			data:      payload[prev:b],
			isLast:    false,
		})
		prev = b
	}
	segs = append(segs, tcpSeg{
		seqOffset: uint32(prev),
		data:      payload[prev:],
		isLast:    true,
	})

	useDisorder := strat.MultiDisorder || strat.Disorder
	if useDisorder && len(segs) > 1 {
		for idx := len(segs) - 1; idx >= 0; idx-- {
			seg := segs[idx]
			pkt := buildTCPSegmentFromTemplate(
				raw,
				p,
				p.seq+seg.seqOffset,
				p.ttl,
				p.ipID+uint16(idx+1),
				winClamp,
				seg.isLast,
				seg.data,
				false,
			)
			out = append(out, PacketInjectionSpec{Raw: pkt})
		}
	} else {
		for idx, seg := range segs {
			pkt := buildTCPSegmentFromTemplate(
				raw,
				p,
				p.seq+seg.seqOffset,
				p.ttl,
				p.ipID+uint16(idx+1),
				winClamp,
				seg.isLast,
				seg.data,
				false,
			)
			out = append(out, PacketInjectionSpec{Raw: pkt})
		}
	}

	return out, true
}

func formatKernelFilter(physIf uint32, inboundSYNACK bool) string {
	ifCond := ""
	if physIf > 0 {
		ifCond = "ifIdx == " + strconv.FormatUint(uint64(physIf), 10) + " and "
	}
	if inboundSYNACK {
		return "inbound and " + ifCond + "!loopback and tcp and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack"
	}
	return "outbound and " + ifCond + "!loopback and tcp and (tcp.DstPort == 443 or tcp.DstPort == 80) and (tcp.PayloadLength > 0 or tcp.Syn)"
}
