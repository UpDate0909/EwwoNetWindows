//go:build !windows

package sysproxy

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

const dnsProbeHost = "dns.msftncsi.com"

var probeTxSeq atomic.Uint32

// SetDNSDirty is a no-op on non-Windows platforms.
func SetDNSDirty(_ bool) error { return nil }

// IsDNSDirty returns false on non-Windows platforms.
func IsDNSDirty() bool { return false }

// RecoverStaleDNSOnStartup is a no-op on non-Windows platforms.
func RecoverStaleDNSOnStartup() (bool, error) { return false, nil }

// IsEwwoNetDNSToken reports whether ip matches one of EwwoNet's local/tunnel DNS tokens.
func IsEwwoNetDNSToken(ip string) bool {
	s := strings.TrimSpace(ip)
	if s == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	switch strings.ToLower(s) {
	case "127.0.0.1", "198.18.0.2", "127.65.0.53", "::1":
		return true
	}
	parsed := net.ParseIP(s)
	if parsed == nil {
		return false
	}
	if ip4 := parsed.To4(); ip4 != nil {
		switch ip4.String() {
		case "127.0.0.1", "198.18.0.2", "127.65.0.53":
			return true
		}
		return false
	}
	return parsed.Equal(net.IPv6loopback)
}

func buildDNSProbePacket(txID uint16, host string) []byte {
	pkt := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for _, label := range strings.Split(strings.Trim(host, "."), ".") {
		if label != "" && len(label) <= 63 {
			pkt = append(append(pkt, byte(len(label))), label...)
		}
	}
	return append(pkt, 0, 0, 1, 0, 1)
}

func isValidDNSProbeResp(resp []byte, txID uint16) bool {
	return len(resp) >= 12 &&
		binary.BigEndian.Uint16(resp[0:2]) == txID &&
		(resp[2]&0x80) != 0
}

// ProbeLocalDNSReady sends a real wire-DNS A-query over UDP (with TCP fallback).
func ProbeLocalDNSReady(addr string) bool {
	target := strings.TrimSpace(addr)
	if target == "" {
		return false
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		cleanIP := strings.Trim(target, "[]")
		if net.ParseIP(cleanIP) != nil {
			target = net.JoinHostPort(cleanIP, "53")
		} else {
			target = net.JoinHostPort(target, "53")
		}
	}

	v := uint16(0x4577 + probeTxSeq.Add(1))
	if v == 0 {
		v = 0x4577
	}
	pkt := buildDNSProbePacket(v, dnsProbeHost)

	if c, err := net.DialTimeout("udp", target, 150*time.Millisecond); err == nil {
		_ = c.SetDeadline(time.Now().Add(180 * time.Millisecond))
		buf := make([]byte, 512)
		if _, wErr := c.Write(pkt); wErr == nil {
			if n, rErr := c.Read(buf); rErr == nil && isValidDNSProbeResp(buf[:n], v) {
				_ = c.Close()
				return true
			}
		}
		_ = c.Close()
	}

	c, err := net.DialTimeout("tcp", target, 150*time.Millisecond)
	if err != nil {
		return false
	}
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(180 * time.Millisecond))
	framed := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(pkt)))
	copy(framed[2:], pkt)
	if _, err = c.Write(framed); err != nil {
		return false
	}
	var lenBuf [2]byte
	if _, err = io.ReadFull(c, lenBuf[:]); err != nil {
		return false
	}
	rLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rLen < 12 || rLen > 4096 {
		return false
	}
	resp := make([]byte, rLen)
	if _, err = io.ReadFull(c, resp); err != nil {
		return false
	}
	return isValidDNSProbeResp(resp, v)
}

// WaitForLocalSmartDNS waits up to maxWait for a local DNS listener to answer wire-DNS queries.
func WaitForLocalSmartDNS(addr string, maxWait time.Duration) bool {
	if maxWait <= 0 {
		return ProbeLocalDNSReady(addr)
	}
	deadline := time.Now().Add(maxWait)
	for {
		if ProbeLocalDNSReady(addr) {
			return true
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return false
		}
		if rem < 150*time.Millisecond {
			time.Sleep(rem)
		} else {
			time.Sleep(150 * time.Millisecond)
		}
	}
}
