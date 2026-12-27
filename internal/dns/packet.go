package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeSVCB  uint16 = 64
	TypeHTTPS uint16 = 65

	ClassIN uint16 = 1

	RCodeNoError     = 0
	RCodeFormatError = 1
	RCodeServFail    = 2
	RCodeNXDomain    = 3
	RCodeRefused     = 5
)

// AnswerRecord represents a single parsed Resource Record from a DNS Answer section.
type AnswerRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	IP    net.IP
	CNAME string
}

// DNSQuestion represents the parsed header ID and first question of a DNS wire packet.
type DNSQuestion struct {
	ID          uint16
	Name        string
	QType       uint16
	QClass      uint16
	QuestionEnd int
}

// ParseDNSQuestion parses the DNS header and the first question section from a raw DNS packet.
func ParseDNSQuestion(pkt []byte) (DNSQuestion, error) {
	if len(pkt) < 12 {
		return DNSQuestion{}, errors.New("dns packet too short (<12 bytes)")
	}
	id := binary.BigEndian.Uint16(pkt[0:2])
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return DNSQuestion{}, errors.New("dns packet has no questions")
	}

	name, nextOff, err := decodeDNSName(pkt, 12)
	if err != nil {
		return DNSQuestion{}, fmt.Errorf("decode qname: %w", err)
	}
	if nextOff+4 > len(pkt) {
		return DNSQuestion{}, errors.New("dns question truncated before qtype/qclass")
	}

	qType := binary.BigEndian.Uint16(pkt[nextOff : nextOff+2])
	qClass := binary.BigEndian.Uint16(pkt[nextOff+2 : nextOff+4])

	return DNSQuestion{
		ID:          id,
		Name:        strings.ToLower(strings.TrimSuffix(name, ".")),
		QType:       qType,
		QClass:      qClass,
		QuestionEnd: nextOff + 4,
	}, nil
}

func decodeDNSName(pkt []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(pkt) {
		return "", 0, errors.New("offset out of range")
	}

	var labels []string
	cur := offset
	nextAfterFirstPtr := -1
	jumps := 0

	for {
		if cur >= len(pkt) {
			return "", 0, errors.New("unexpected end of dns name")
		}
		length := int(pkt[cur])
		if length == 0 {
			if nextAfterFirstPtr < 0 {
				nextAfterFirstPtr = cur + 1
			}
			break
		}
		// Compression pointer (11xxxxxx)
		if length&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, errors.New("truncated dns compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3FFF)
			if ptr >= len(pkt) {
				return "", 0, errors.New("dns compression pointer out of bounds")
			}
			if nextAfterFirstPtr < 0 {
				nextAfterFirstPtr = cur + 2
			}
			cur = ptr
			jumps++
			if jumps > 16 {
				return "", 0, errors.New("dns compression pointer loop detected")
			}
			continue
		}
		if length&0xC0 != 0 {
			return "", 0, errors.New("invalid dns label bits")
		}
		cur++
		if cur+length > len(pkt) {
			return "", 0, errors.New("dns label exceeds packet length")
		}
		labels = append(labels, string(pkt[cur:cur+length]))
		cur += length
	}

	return strings.Join(labels, "."), nextAfterFirstPtr, nil
}

func buildHeaderAndQuestion(query []byte, rcode uint16, anCount uint16) ([]byte, error) {
	q, err := ParseDNSQuestion(query)
	if err != nil {
		return nil, err
	}
	resp := make([]byte, q.QuestionEnd)
	copy(resp, query[:q.QuestionEnd])

	// Preserve RD (0x0100) and CD (0x0010) from query flags.
	reqFlags := binary.BigEndian.Uint16(query[2:4])
	flags := uint16(0x8000) | (reqFlags & 0x0110) | uint16(0x0080) | (rcode & 0x000F)
	binary.BigEndian.PutUint16(resp[0:2], q.ID)
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], 1)       // QDCOUNT
	binary.BigEndian.PutUint16(resp[6:8], anCount) // ANCOUNT
	binary.BigEndian.PutUint16(resp[8:10], 0)      // NSCOUNT
	binary.BigEndian.PutUint16(resp[10:12], 0)     // ARCOUNT
	return resp, nil
}

// BuildDNSResponseA constructs a wire-format DNS A record response for query.
func BuildDNSResponseA(query []byte, ip net.IP, ttl uint32) ([]byte, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, errors.New("BuildDNSResponseA requires an IPv4 address")
	}
	headerAndQ, err := buildHeaderAndQuestion(query, RCodeNoError, 1)
	if err != nil {
		return nil, err
	}

	// Answer RR: 2B ptr (0xC00C) + 2B type + 2B class + 4B ttl + 2B rdlen + 4B IP = 16B
	out := make([]byte, len(headerAndQ)+16)
	copy(out, headerAndQ)
	off := len(headerAndQ)
	binary.BigEndian.PutUint16(out[off:off+2], 0xC00C)
	binary.BigEndian.PutUint16(out[off+2:off+4], TypeA)
	binary.BigEndian.PutUint16(out[off+4:off+6], ClassIN)
	binary.BigEndian.PutUint32(out[off+6:off+10], ttl)
	binary.BigEndian.PutUint16(out[off+10:off+12], 4)
	copy(out[off+12:off+16], ip4)
	return out, nil
}

// BuildEmptyDNSResponse constructs a NOERROR DNS response with 0 answers (NODATA).
func BuildEmptyDNSResponse(query []byte) ([]byte, error) {
	return buildHeaderAndQuestion(query, RCodeNoError, 0)
}

// BuildNXDomainDNSResponse constructs an NXDOMAIN DNS response.
func BuildNXDomainDNSResponse(query []byte) ([]byte, error) {
	return buildHeaderAndQuestion(query, RCodeNXDomain, 0)
}

// BuildServFailResponse constructs a SERVFAIL DNS response.
func BuildServFailResponse(query []byte) ([]byte, error) {
	return buildHeaderAndQuestion(query, RCodeServFail, 0)
}

// BuildDNSQuery constructs a standard recursive DNS query packet for domain and qtype.
func BuildDNSQuery(id uint16, domain string, qtype uint16) []byte {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	var buf []byte
	buf = make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1

	if domain != "" {
		for _, label := range strings.Split(domain, ".") {
			if len(label) == 0 || len(label) > 63 {
				continue
			}
			buf = append(buf, byte(len(label)))
			buf = append(buf, []byte(label)...)
		}
	}
	buf = append(buf, 0) // root terminator

	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], ClassIN)
	buf = append(buf, tail...)
	return buf
}

// RewriteQueryID returns a copy of a DNS wire packet with its transaction ID replaced.
func RewriteQueryID(pkt []byte, id uint16) []byte {
	if len(pkt) < 2 {
		return pkt
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	binary.BigEndian.PutUint16(cp[0:2], id)
	return cp
}

// ExtractRCode returns the RCODE (0..15) from a raw DNS wire packet, or -1 if invalid.
func ExtractRCode(pkt []byte) int {
	if len(pkt) < 12 {
		return -1
	}
	return int(binary.BigEndian.Uint16(pkt[2:4]) & 0x000F)
}

// ExtractAnswerRecords parses all ClassIN answer Resource Records from a DNS response packet,
// supporting both standard (QDCOUNT >= 1) and mDNS (QDCOUNT == 0) responses and masking the mDNS
// cache-flush bit (0x8000) from RR CLASS.
func ExtractAnswerRecords(pkt []byte) ([]AnswerRecord, error) {
	if len(pkt) < 12 {
		return nil, errors.New("dns packet too short (<12 bytes)")
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if anCount == 0 {
		return nil, nil
	}

	off := 12
	for i := 0; i < qdCount; i++ {
		if off >= len(pkt) {
			return nil, errors.New("dns question section truncated")
		}
		_, nextOff, err := decodeDNSName(pkt, off)
		if err != nil || nextOff+4 > len(pkt) {
			return nil, errors.New("invalid dns question section")
		}
		off = nextOff + 4
	}

	out := make([]AnswerRecord, 0, anCount)
	for i := 0; i < anCount && off < len(pkt); i++ {
		owner, nextOff, err := decodeDNSName(pkt, off)
		if err != nil || nextOff+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[nextOff : nextOff+2])
		rrClass := binary.BigEndian.Uint16(pkt[nextOff+2 : nextOff+4])
		ttl := binary.BigEndian.Uint32(pkt[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[nextOff+8 : nextOff+10]))
		rdataOff := nextOff + 10
		if rdataOff+rdLen > len(pkt) {
			break
		}

		// Mask mDNS cache-flush bit (0x8000) when verifying ClassIN.
		if rrClass&0x7FFF == ClassIN {
			rec := AnswerRecord{
				Name:  strings.ToLower(strings.TrimSuffix(owner, ".")),
				Type:  rrType,
				Class: rrClass & 0x7FFF,
				TTL:   ttl,
			}
			switch rrType {
			case TypeA:
				if rdLen == 4 {
					ip := make(net.IP, 4)
					copy(ip, pkt[rdataOff:rdataOff+4])
					rec.IP = ip
				}
			case TypeAAAA:
				if rdLen == 16 {
					ip := make(net.IP, 16)
					copy(ip, pkt[rdataOff:rdataOff+16])
					rec.IP = ip
				}
			case TypeCNAME:
				if target, _, cErr := decodeDNSName(pkt, rdataOff); cErr == nil {
					rec.CNAME = strings.ToLower(strings.TrimSuffix(target, "."))
				}
			}
			out = append(out, rec)
		}
		off = rdataOff + rdLen
	}
	return out, nil
}

// ExtractAnswerMinTTL returns the minimum TTL among all ClassIN answer records in pkt.
func ExtractAnswerMinTTL(pkt []byte) (uint32, bool) {
	records, err := ExtractAnswerRecords(pkt)
	if err != nil || len(records) == 0 {
		return 0, false
	}
	var minTTL uint32
	seen := false
	for _, rec := range records {
		if !seen || rec.TTL < minTTL {
			minTTL = rec.TTL
			seen = true
		}
	}
	return minTTL, seen
}

// ExtractAnswerIPs extracts ClassIN IPv4/IPv6 answer IPs and the minimum TTL from a DNS response packet.
// Works cleanly for both QDCOUNT >= 1 and QDCOUNT == 0 (RFC 6762 mDNS) responses and preserves TTL == 0.
func ExtractAnswerIPs(pkt []byte) ([]net.IP, uint32) {
	records, err := ExtractAnswerRecords(pkt)
	if err != nil || len(records) == 0 {
		return nil, 0
	}
	var ips []net.IP
	var minTTL uint32
	seenTTL := false
	for _, rec := range records {
		if !seenTTL || rec.TTL < minTTL {
			minTTL = rec.TTL
			seenTTL = true
		}
		if rec.IP != nil {
			ips = append(ips, rec.IP)
		}
	}
	return ips, minTTL
}

// ExtractEDNS0MaxUDPSize inspects a DNS query packet for an EDNS0 OPT record (type 41)
// and returns the maximum UDP payload size clamped to [512, 1232] (default 512 without EDNS0).
func ExtractEDNS0MaxUDPSize(query []byte) int {
	const (
		defaultUDP = 512
		maxEDNSUDP = 1232
		typeOPT    = 41
	)
	if len(query) < 12 {
		return defaultUDP
	}
	qdCount := int(binary.BigEndian.Uint16(query[4:6]))
	anCount := int(binary.BigEndian.Uint16(query[6:8]))
	nsCount := int(binary.BigEndian.Uint16(query[8:10]))
	arCount := int(binary.BigEndian.Uint16(query[10:12]))
	if arCount == 0 {
		return defaultUDP
	}

	off := 12
	for i := 0; i < qdCount && off < len(query); i++ {
		_, nextOff, err := decodeDNSName(query, off)
		if err != nil || nextOff+4 > len(query) {
			return defaultUDP
		}
		off = nextOff + 4
	}
	skipRRs := anCount + nsCount
	for i := 0; i < skipRRs && off < len(query); i++ {
		_, nextOff, err := decodeDNSName(query, off)
		if err != nil || nextOff+10 > len(query) {
			return defaultUDP
		}
		rdLen := int(binary.BigEndian.Uint16(query[nextOff+8 : nextOff+10]))
		off = nextOff + 10 + rdLen
		if off > len(query) {
			return defaultUDP
		}
	}
	for i := 0; i < arCount && off < len(query); i++ {
		_, nextOff, err := decodeDNSName(query, off)
		if err != nil || nextOff+10 > len(query) {
			return defaultUDP
		}
		rrType := binary.BigEndian.Uint16(query[nextOff : nextOff+2])
		rrClass := binary.BigEndian.Uint16(query[nextOff+2 : nextOff+4])
		rdLen := int(binary.BigEndian.Uint16(query[nextOff+8 : nextOff+10]))
		if rrType == typeOPT {
			sz := int(rrClass)
			if sz < defaultUDP {
				return defaultUDP
			}
			if sz > maxEDNSUDP {
				return maxEDNSUDP
			}
			return sz
		}
		off = nextOff + 10 + rdLen
	}
	return defaultUDP
}

// BuildTruncatedResponse constructs a TC=1 truncated DNS response for UDP fallback to TCP.
func BuildTruncatedResponse(query, fullResp []byte, maxBytes int) []byte {
	if len(fullResp) < 12 {
		return fullResp
	}
	// Preserve ID and RCODE, set QR=1 (0x8000) and TC=1 (0x0200), clear answer/authority/additional sections.
	if q, err := ParseDNSQuestion(query); err == nil && q.QuestionEnd <= maxBytes && q.QuestionEnd <= len(query) {
		out := make([]byte, q.QuestionEnd)
		copy(out, query[:q.QuestionEnd])
		flags := binary.BigEndian.Uint16(fullResp[2:4]) | 0x8200
		binary.BigEndian.PutUint16(out[0:2], q.ID)
		binary.BigEndian.PutUint16(out[2:4], flags)
		binary.BigEndian.PutUint16(out[4:6], 1)
		binary.BigEndian.PutUint16(out[6:8], 0)
		binary.BigEndian.PutUint16(out[8:10], 0)
		binary.BigEndian.PutUint16(out[10:12], 0)
		return out
	}
	out := make([]byte, 12)
	copy(out, fullResp[:12])
	flags := binary.BigEndian.Uint16(out[2:4]) | 0x8200
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 0)
	binary.BigEndian.PutUint16(out[6:8], 0)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out
}
