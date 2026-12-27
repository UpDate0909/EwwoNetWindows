package desync

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const pipeBufferSize = 32 * 1024

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, pipeBufferSize)
		return &b
	},
}

// TrafficTracker maintains real-time atomic byte and throughput counters.
type TrafficTracker struct {
	bytesUp   atomic.Int64
	bytesDown atomic.Int64

	speedMu      sync.Mutex
	windowStart  time.Time
	windowUp     int64
	windowDown   int64
	lastUpRate   float64
	lastDownRate float64
}

var globalTraffic = &TrafficTracker{
	windowStart: time.Now(),
}

func (t *TrafficTracker) addUp(n int64) {
	if n <= 0 {
		return
	}
	t.bytesUp.Add(n)
	t.speedMu.Lock()
	t.rollWindowLocked(time.Now())
	t.windowUp += n
	t.speedMu.Unlock()
}

func (t *TrafficTracker) addDown(n int64) {
	if n <= 0 {
		return
	}
	t.bytesDown.Add(n)
	t.speedMu.Lock()
	t.rollWindowLocked(time.Now())
	t.windowDown += n
	t.speedMu.Unlock()
}

func (t *TrafficTracker) rollWindowLocked(now time.Time) {
	if t.windowStart.IsZero() {
		t.windowStart = now
		return
	}
	elapsed := now.Sub(t.windowStart)
	if elapsed >= time.Second {
		secs := elapsed.Seconds()
		t.lastUpRate = float64(t.windowUp) / secs
		t.lastDownRate = float64(t.windowDown) / secs
		t.windowUp = 0
		t.windowDown = 0
		t.windowStart = now
	}
}

func (t *TrafficTracker) ratesBytesPerSec() (upBps, downBps float64) {
	now := time.Now()
	t.speedMu.Lock()
	defer t.speedMu.Unlock()

	if t.windowStart.IsZero() {
		return 0, 0
	}
	elapsed := now.Sub(t.windowStart)
	if elapsed >= 2*time.Second && t.windowUp == 0 && t.windowDown == 0 {
		t.lastUpRate = 0
		t.lastDownRate = 0
		return 0, 0
	}
	if elapsed >= time.Second {
		secs := elapsed.Seconds()
		t.lastUpRate = float64(t.windowUp) / secs
		t.lastDownRate = float64(t.windowDown) / secs
		t.windowUp = 0
		t.windowDown = 0
		t.windowStart = now
		return t.lastUpRate, t.lastDownRate
	}
	// Blend current active window or previous second's measured rate.
	if t.windowUp > 0 || t.windowDown > 0 {
		secs := elapsed.Seconds()
		if secs < 0.1 {
			secs = 0.1
		}
		curUp := float64(t.windowUp) / secs
		curDown := float64(t.windowDown) / secs
		if curUp > t.lastUpRate {
			upBps = curUp
		} else {
			upBps = t.lastUpRate
		}
		if curDown > t.lastDownRate {
			downBps = curDown
		} else {
			downBps = t.lastDownRate
		}
		return upBps, downBps
	}
	return t.lastUpRate, t.lastDownRate
}

// GetBytesUp returns total uploaded bytes observed across DirectPipe.
func GetBytesUp() int64 {
	return globalTraffic.bytesUp.Load()
}

// GetBytesDown returns total downloaded bytes observed across DirectPipe.
func GetBytesDown() int64 {
	return globalTraffic.bytesDown.Load()
}

// GetBytesUpFormatted returns a human-readable total upload size string.
func GetBytesUpFormatted() string {
	return FormatBytes(GetBytesUp())
}

// GetBytesDownFormatted returns a human-readable total download size string.
func GetBytesDownFormatted() string {
	return FormatBytes(GetBytesDown())
}

// GetSpeedDownMBs returns current measured download speed in MB/s (0 when idle).
func GetSpeedDownMBs() float64 {
	_, down := globalTraffic.ratesBytesPerSec()
	return down / (1024 * 1024)
}

// GetSpeedUpMBs returns current measured upload speed in MB/s (0 when idle).
func GetSpeedUpMBs() float64 {
	up, _ := globalTraffic.ratesBytesPerSec()
	return up / (1024 * 1024)
}

// GetSpeedDownFormatted returns formatted download throughput (e.g. "12.4 MB/s" or "0 B/s").
func GetSpeedDownFormatted() string {
	_, down := globalTraffic.ratesBytesPerSec()
	return FormatSpeed(down)
}

// GetSpeedUpFormatted returns formatted upload throughput (e.g. "1.2 MB/s" or "0 B/s").
func GetSpeedUpFormatted() string {
	up, _ := globalTraffic.ratesBytesPerSec()
	return FormatSpeed(up)
}

// ResetCounters resets global traffic counters (intended for unit tests).
func ResetCounters() {
	globalTraffic.bytesUp.Store(0)
	globalTraffic.bytesDown.Store(0)
	globalTraffic.speedMu.Lock()
	globalTraffic.windowStart = time.Now()
	globalTraffic.windowUp = 0
	globalTraffic.windowDown = 0
	globalTraffic.lastUpRate = 0
	globalTraffic.lastDownRate = 0
	globalTraffic.speedMu.Unlock()
}

// FormatBytes formats a byte count into B / KB / MB / GB.
func FormatBytes(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const unit = 1024.0
	f := float64(b)
	switch {
	case f < unit:
		return fmt.Sprintf("%d B", b)
	case f < unit*unit:
		return fmt.Sprintf("%.1f KB", f/unit)
	case f < unit*unit*unit:
		return fmt.Sprintf("%.2f MB", f/(unit*unit))
	default:
		return fmt.Sprintf("%.2f GB", f/(unit*unit*unit))
	}
}

// FormatSpeed formats a bytes-per-second rate into B/s / KB/s / MB/s.
func FormatSpeed(bytesPerSec float64) string {
	if bytesPerSec <= 0 {
		return "0 B/s"
	}
	const unit = 1024.0
	switch {
	case bytesPerSec < unit:
		return fmt.Sprintf("%.0f B/s", bytesPerSec)
	case bytesPerSec < unit*unit:
		return fmt.Sprintf("%.1f KB/s", bytesPerSec/unit)
	default:
		return fmt.Sprintf("%.2f MB/s", bytesPerSec/(unit*unit))
	}
}

// IsTLSClientHello checks if data begins with a TLS Handshake ClientHello record.
func IsTLSClientHello(data []byte) bool {
	if len(data) < 6 {
		return false
	}
	return data[0] == 0x16 && data[1] == 0x03 && data[2] <= 0x04 && data[5] == 0x01
}

// FindSNIOffset parses a TLS ClientHello packet and returns the [start, end) offsets
// of the SNI hostname inside data along with the hostname string. Returns (-1, -1, "") if absent.
func FindSNIOffset(data []byte) (int, int, string) {
	if !IsTLSClientHello(data) || len(data) < 44 {
		return -1, -1, ""
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	recEnd := 5 + recLen
	if recEnd > len(data) {
		recEnd = len(data)
	}

	// Handshake header: 1B type + 3B length
	pos := 9
	// ClientVersion (2B) + Random (32B)
	pos += 2 + 32
	if pos >= recEnd {
		return -1, -1, ""
	}

	// SessionID
	sessLen := int(data[pos])
	pos += 1 + sessLen
	if pos+2 > recEnd {
		return -1, -1, ""
	}

	// CipherSuites
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > recEnd {
		return -1, -1, ""
	}

	// CompressionMethods
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > recEnd {
		return -1, -1, ""
	}

	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > recEnd {
		extEnd = recEnd
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 { // server_name
			if extLen < 5 {
				return -1, -1, ""
			}
			listLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			sniPos := pos + 2
			sniEnd := sniPos + listLen
			if sniEnd > pos+extLen {
				sniEnd = pos + extLen
			}
			for sniPos+3 <= sniEnd {
				nameType := data[sniPos]
				nameLen := int(binary.BigEndian.Uint16(data[sniPos+1 : sniPos+3]))
				nameStart := sniPos + 3
				if nameStart+nameLen > sniEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					return nameStart, nameStart + nameLen, string(data[nameStart : nameStart+nameLen])
				}
				sniPos = nameStart + nameLen
			}
		}
		pos += extLen
	}
	return -1, -1, ""
}

// SplitTLSRecords splits a single TLS Handshake record into multiple valid TLS Handshake records.
// Positive splitPos splits at that offset inside the record payload. Special codes:
//   -104: split into 2 TLS records at the SNI hostname midpoint
//   -201..-216: split across the entire SNI hostname into (-splitPos-200)-byte TLS records
// Any other negative splitPos splits relative to the end of the payload.
func SplitTLSRecords(data []byte, splitPos int) []byte {
	out, _ := splitTLSRecordsWithSNI(data, splitPos)
	return out
}

// splitTLSRecordsWithSNI splits data into multiple TLS records and also returns the byte offset
// inside the returned packet corresponding to the original SNI hostname midpoint (-1 if unknown).
func splitTLSRecordsWithSNI(data []byte, splitPos int) ([]byte, int) {
	out, _, mid, _ := splitTLSRecordsWithSNIRange(data, splitPos)
	return out, mid
}

// splitTLSRecordsWithSNIRange splits data into multiple TLS records and returns the byte offsets
// inside the returned packet for the pre-SNI record start, SNI midpoint, and post-SNI end (-1 if unknown).
func splitTLSRecordsWithSNIRange(data []byte, splitPos int) ([]byte, int, int, int) {
	if len(data) < 7 || data[0] != 0x16 {
		cp := make([]byte, len(data))
		copy(cp, data)
		return cp, -1, -1, -1
	}

	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recLen < 2 || 5+recLen > len(data) {
		cp := make([]byte, len(data))
		copy(cp, data)
		return cp, -1, -1, -1
	}

	payload := data[5 : 5+recLen]
	trailing := data[5+recLen:]

	origStart, origEnd, _ := FindSNIOffset(data)
	sRel := -1
	midRel := -1
	eRel := -1
	if origStart > 5 && origEnd > origStart && origEnd <= 5+recLen {
		sRel = origStart - 5
		midRel = ((origStart + origEnd) / 2) - 5
		eRel = origEnd - 5
	}

	if splitPos <= -201 && splitPos >= -216 {
		sniChunk := -splitPos - 200
		if sRel > 0 && eRel > sRel {
			var bounds []int
			if sRel > 2 {
				bounds = append(bounds, 2, sRel)
			} else {
				bounds = append(bounds, sRel)
			}
			for pos := sRel + sniChunk; pos < eRel; pos += sniChunk {
				bounds = append(bounds, pos)
			}
			if eRel < recLen {
				bounds = append(bounds, eRel)
			}

			out := make([]byte, 0, len(data)+5*(len(bounds)+1))
			prev := 0
			mappedStart := -1
			mappedMid := -1
			mappedEnd := -1
			for _, b := range bounds {
				if b <= prev || b >= recLen {
					continue
				}
				recStart := len(out)
				if mappedStart < 0 && prev >= sRel {
					mappedStart = recStart
				}
				seg := payload[prev:b]
				out = append(out, 0x16, data[1], data[2], byte(len(seg)>>8), byte(len(seg)))
				out = append(out, seg...)
				if mappedMid < 0 && midRel > prev && midRel <= b {
					mappedMid = recStart + 5 + (midRel - prev)
				}
				if mappedEnd < 0 && b >= eRel {
					mappedEnd = len(out)
				}
				prev = b
			}
			recStart := len(out)
			if mappedStart < 0 && prev >= sRel {
				mappedStart = recStart
			}
			rem := payload[prev:]
			out = append(out, 0x16, data[1], data[2], byte(len(rem)>>8), byte(len(rem)))
			out = append(out, rem...)
			if mappedMid < 0 && midRel > prev {
				mappedMid = recStart + 5 + (midRel - prev)
			}
			if mappedEnd < 0 && eRel > prev {
				mappedEnd = recStart + 5 + (eRel - prev)
			}
			out = append(out, trailing...)
			return out, mappedStart, mappedMid, mappedEnd
		}
	}

	p := splitPos
	if p < 0 {
		if p == -104 && midRel > 0 {
			p = midRel
		}
		if p <= 0 {
			p = recLen + splitPos
		}
		if p <= 0 || p >= recLen {
			p = recLen / 2
		}
	} else if p == 0 || p >= recLen {
		p = recLen / 2
	}
	if p < 1 {
		p = 1
	}
	if p >= recLen {
		p = recLen - 1
	}

	rem := recLen - p
	out := make([]byte, 0, len(data)+5)
	// First TLS record
	out = append(out, 0x16, data[1], data[2], byte(p>>8), byte(p))
	out = append(out, payload[:p]...)
	// Second TLS record
	out = append(out, 0x16, data[1], data[2], byte(rem>>8), byte(rem))
	out = append(out, payload[p:]...)
	out = append(out, trailing...)

	mapOffset := func(rel int) int {
		if rel <= 0 {
			return -1
		}
		if rel <= p {
			return 5 + rel
		}
		return 5 + rel + 5
	}
	return out, mapOffset(sRel), mapOffset(midRel), mapOffset(eRel)
}

// GenerateFakeClientHello builds a valid TLS 1.2/1.3 ClientHello packet for the specified SNI.
func GenerateFakeClientHello(sni string) []byte {
	return buildClientHello(sni, true)
}

// GenerateTLS12ClientHello builds a compact TLS 1.2 ClientHello packet (matching Windows Schannel
// / curl.exe profiles that bypass-only TLS 1.3 probes can miss against stateful DPI).
func GenerateTLS12ClientHello(sni string) []byte {
	return buildClientHello(sni, false)
}

func buildClientHello(sni string, tls13 bool) []byte {
	var body []byte
	// client_version = TLS 1.2 (0x0303)
	body = append(body, 0x03, 0x03)

	// 32-byte client random
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)

	if tls13 {
		// 32-byte legacy_session_id (TLS 1.3 middlebox compatibility)
		sessID := make([]byte, 32)
		_, _ = rand.Read(sessID)
		body = append(body, 32)
		body = append(body, sessID...)
	} else {
		// Compact TLS 1.2 ClientHello uses zero-length session ID.
		body = append(body, 0x00)
	}

	// Cipher suites
	var ciphers []uint16
	if tls13 {
		ciphers = []uint16{
			0x1301, // TLS_AES_128_GCM_SHA256
			0x1302, // TLS_AES_256_GCM_SHA384
			0x1303, // TLS_CHACHA20_POLY1305_SHA256
			0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
			0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
			0xC02C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
			0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
		}
	} else {
		// Authentic Windows Schannel TLS 1.2 cipher list.
		ciphers = []uint16{
			0xC02C, 0xC02B, 0xC030, 0xC02F,
			0x009F, 0x009E,
			0xC024, 0xC023, 0xC028, 0xC027,
			0xC00A, 0xC009, 0xC014, 0xC013,
			0x009D, 0x009C, 0x003D, 0x003C,
			0x0035, 0x002F, 0x000A,
		}
	}
	body = appendUint16(body, uint16(len(ciphers)*2))
	for _, cs := range ciphers {
		body = appendUint16(body, cs)
	}

	// Compression methods: null
	body = append(body, 0x01, 0x00)

	// Build extensions
	var exts []byte
	if sni != "" && net.ParseIP(sni) == nil {
		sniBytes := []byte(sni)
		sniExtLen := 2 + 1 + 2 + len(sniBytes)
		exts = appendUint16(exts, 0x0000)
		exts = appendUint16(exts, uint16(sniExtLen))
		exts = appendUint16(exts, uint16(1+2+len(sniBytes)))
		exts = append(exts, 0x00)
		exts = appendUint16(exts, uint16(len(sniBytes)))
		exts = append(exts, sniBytes...)
	}

	if tls13 {
		// ec_point_formats (0x000B)
		exts = appendUint16(exts, 0x000B)
		exts = appendUint16(exts, 2)
		exts = append(exts, 1, 0)

		// supported_groups (0x000A): x25519 (0x001D), secp256r1 (0x0017)
		exts = appendUint16(exts, 0x000A)
		exts = appendUint16(exts, 6)
		exts = appendUint16(exts, 4)
		exts = appendUint16(exts, 0x001D)
		exts = appendUint16(exts, 0x0017)

		// signature_algorithms (0x000D)
		sigAlgs := []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501}
		exts = appendUint16(exts, 0x000D)
		exts = appendUint16(exts, uint16(2+len(sigAlgs)*2))
		exts = appendUint16(exts, uint16(len(sigAlgs)*2))
		for _, sa := range sigAlgs {
			exts = appendUint16(exts, sa)
		}

		// supported_versions (0x002B): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
		exts = appendUint16(exts, 0x002B)
		exts = appendUint16(exts, 5)
		exts = append(exts, 4)
		exts = appendUint16(exts, 0x0304)
		exts = appendUint16(exts, 0x0303)

		// key_share (0x0033) with a real ephemeral X25519 public key
		if priv, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
			pub := priv.PublicKey().Bytes()
			entryLen := 2 + 2 + len(pub)
			exts = appendUint16(exts, 0x0033)
			exts = appendUint16(exts, uint16(2+entryLen))
			exts = appendUint16(exts, uint16(entryLen))
			exts = appendUint16(exts, 0x001D)
			exts = appendUint16(exts, uint16(len(pub)))
			exts = append(exts, pub...)
		}
	} else {
		// Schannel extension order: supported_groups (x25519, p256, p384), ec_point_formats,
		// signature_algorithms, session_ticket, ALPN http/1.1, extended_master_secret, renegotiation_info.
		exts = appendUint16(exts, 0x000A)
		exts = appendUint16(exts, 8)
		exts = appendUint16(exts, 6)
		exts = appendUint16(exts, 0x001D)
		exts = appendUint16(exts, 0x0017)
		exts = appendUint16(exts, 0x0018)

		exts = appendUint16(exts, 0x000B)
		exts = appendUint16(exts, 2)
		exts = append(exts, 1, 0)

		sigAlgs := []uint16{0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0202, 0x0601, 0x0603}
		exts = appendUint16(exts, 0x000D)
		exts = appendUint16(exts, uint16(2+len(sigAlgs)*2))
		exts = appendUint16(exts, uint16(len(sigAlgs)*2))
		for _, sa := range sigAlgs {
			exts = appendUint16(exts, sa)
		}

		exts = appendUint16(exts, 0x0023)
		exts = appendUint16(exts, 0)

		alpnProto := []byte("http/1.1")
		exts = appendUint16(exts, 0x0010)
		exts = appendUint16(exts, uint16(2+1+len(alpnProto)))
		exts = appendUint16(exts, uint16(1+len(alpnProto)))
		exts = append(exts, byte(len(alpnProto)))
		exts = append(exts, alpnProto...)

		exts = appendUint16(exts, 0x0017)
		exts = appendUint16(exts, 0)

		exts = appendUint16(exts, 0xFF01)
		exts = appendUint16(exts, 1)
		exts = append(exts, 0)
	}

	body = appendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	// Handshake header: ClientHello (0x01) + 3B length
	hsLen := len(body)
	hs := make([]byte, 0, 4+hsLen)
	hs = append(hs, 0x01, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	hs = append(hs, body...)

	// TLS Record header: Handshake (0x16), record version (0x0301 for TLS 1.3 compat, 0x0303 for Schannel TLS 1.2), 2B length
	recVerMinor := byte(0x01)
	if !tls13 {
		recVerMinor = 0x03
	}
	recLen := len(hs)
	rec := make([]byte, 0, 5+recLen)
	rec = append(rec, 0x16, 0x03, recVerMinor, byte(recLen>>8), byte(recLen))
	rec = append(rec, hs...)
	return rec
}

func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func localTCPPort(conn net.Conn) (uint16, bool) {
	if conn == nil {
		return 0, false
	}
	if fw, ok := conn.(*firstWriteDesyncConn); ok && fw.Conn != nil {
		return localTCPPort(fw.Conn)
	}
	if ta, ok := conn.LocalAddr().(*net.TCPAddr); ok && ta != nil && ta.Port > 0 && ta.Port <= 65535 {
		return uint16(ta.Port), true
	}
	return 0, false
}

// ApplyStrategyIsolated applies strat strictly to conn for background benchmarking or
// standby failover probing. When WinDivert KernelEngine is active, it registers an isolated
// per-local-port override instead of mutating global ActiveStrategy so active user flows are untouched.
func ApplyStrategyIsolated(conn net.Conn, clientHello []byte, strat Strategy) (func(), error) {
	return applyStrategyWithIsolation(conn, clientHello, strat, true)
}

// ApplyStrategy applies TLS record splitting, TCP_NODELAY, multi-cut TCP segmentation,
// and unprivileged ByeDPI-class socket desync (IP_TTL/IPV6_UNICAST_HOPS disorder with
// guaranteed TTL restoration, plus MSG_OOB urgent bytes on POSIX/Android sockets) when
// running without a WinDivert kernel driver.
func ApplyStrategy(conn net.Conn, clientHello []byte, strat Strategy) error {
	_, err := applyStrategyWithIsolation(conn, clientHello, strat, false)
	return err
}

func applyStrategyWithIsolation(conn net.Conn, clientHello []byte, strat Strategy, isolated bool) (func(), error) {
	cleanup := func() {}
	if conn == nil {
		return cleanup, errors.New("nil connection")
	}
	if len(clientHello) == 0 {
		return cleanup, nil
	}

	if tcpConn, ok := unwrapTCPConn(conn); ok {
		_ = tcpConn.SetNoDelay(true)
	}

	if k := GlobalKernelEngine(); k != nil && k.IsActive() {
		if raddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && raddr != nil {
			k.AllowTargetIP(raddr.IP)
		}
		if IsTLSClientHello(clientHello) {
			if _, _, sni := FindSNIOffset(clientHello); sni != "" {
				k.AllowTargetDomain(sni)
			}
		}
		if isolated {
			if srcPort, hasPort := localTCPPort(conn); hasPort {
				k.SetSocketStrategyOverride(srcPort, strat)
				cleanup = func() {
					k.ClearSocketStrategyOverride(srcPort)
				}
			}
		}
		// When WinDivert 2.2 kernel engine owns a kernel strategy, send the ClientHello intact
		// so kernel-level SNI parsing, AutoTTL FakeTLS, BadSum, and raw TCP splitting apply once cleanly
		// (using global ActiveStrategy for active pool traffic or per-port override for isolated/domain traffic).
		if strat.IsKernelStrategy() {
			n, err := writeAll(conn, clientHello)
			globalTraffic.addUp(int64(n))
			return cleanup, err
		}
	}

	payload := clientHello
	isHello := IsTLSClientHello(payload)
	mappedSNIStart := -1
	mappedSNIMid := -1
	mappedSNIEnd := -1
	if strat.TLSRecPos != 0 && isHello {
		payload, mappedSNIStart, mappedSNIMid, mappedSNIEnd = splitTLSRecordsWithSNIRange(payload, strat.TLSRecPos)
	} else if sniStart, sniEnd, _ := FindSNIOffset(payload); sniStart > 0 && sniEnd > sniStart {
		mappedSNIStart = sniStart
		mappedSNIMid = (sniStart + sniEnd) / 2
		mappedSNIEnd = sniEnd
	}

	splitAt := strat.SplitPos
	if splitAt <= 0 || splitAt >= len(payload) {
		if mappedSNIMid > 0 && mappedSNIMid < len(payload) {
			splitAt = mappedSNIMid
		} else {
			splitAt = len(payload) / 2
		}
	}

	if splitAt <= 0 || splitAt >= len(payload) {
		n, err := writeAll(conn, payload)
		globalTraffic.addUp(int64(n))
		return cleanup, err
	}

	// Build deterministic multi-cut TCP segments (up to 4-5 cuts spanning splitAt,
	// pre-SNI/first-record boundary, mappedSNIMid, post-SNI offset, and tail midpoint)
	// so TSPU DPI never receives an intact TLS record header or SNI hostname in one segment.
	cuts := []int{splitAt}
	addCut := func(pos int) {
		if len(cuts) >= 5 {
			return
		}
		last := cuts[len(cuts)-1]
		if pos > last+4 && pos < len(payload)-2 {
			cuts = append(cuts, pos)
		}
	}

	multiCutEligible := isHello && strat.SplitPos > 0 &&
		(strat.TLSRecPos <= -200 || strat.Disorder || strat.OOB || len(payload) > 900)
	if multiCutEligible {
		if strat.TLSRecPos > -200 && strat.TLSRecPos != 0 && len(payload) > 5 && payload[0] == 0x16 {
			rec1Len := int(binary.BigEndian.Uint16(payload[3:5]))
			addCut(5 + rec1Len)
		}
		if mappedSNIStart > 0 {
			addCut(mappedSNIStart)
		}
		if mappedSNIMid > 0 {
			addCut(mappedSNIMid)
		}
		if mappedSNIEnd > 0 {
			addCut(mappedSNIEnd)
		} else if mappedSNIMid > 0 {
			addCut(mappedSNIMid + 16)
		}
		if len(cuts) == 1 {
			addCut(len(payload) / 4)
			addCut(len(payload) / 2)
			addCut((len(payload) * 3) / 4)
		} else if len(cuts) < 5 {
			last := cuts[len(cuts)-1]
			if len(payload)-last >= 48 {
				addCut(last + (len(payload)-last)/2)
			}
		}
	} else {
		secondCut := 0
		if strat.Disorder || strat.OOB {
			if strat.TLSRecPos != 0 && len(payload) > 5 && payload[0] == 0x16 {
				rec1Len := int(binary.BigEndian.Uint16(payload[3:5]))
				if boundary := 5 + rec1Len; boundary > splitAt && boundary < len(payload) {
					secondCut = boundary
				}
			}
			if secondCut == 0 && mappedSNIMid > splitAt && mappedSNIMid < len(payload) {
				secondCut = mappedSNIMid
			}
		} else if (strat.TLSRecPos <= -200 || len(payload) > 900) && mappedSNIMid > splitAt+8 && mappedSNIMid < len(payload)-4 {
			secondCut = mappedSNIMid
		}
		if secondCut > splitAt && secondCut < len(payload) {
			cuts = append(cuts, secondCut)
		}
	}

	err := applySocketDesyncWrites(conn, payload, cuts, strat, isHello)
	return cleanup, err
}

func writeAll(w io.Writer, data []byte) (int, error) {
	total := 0
	for total < len(data) {
		n, err := w.Write(data[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// DirectPipe relays bidirectional traffic between client and remote with real atomic byte counting.
func DirectPipe(client, remote net.Conn) (bytesUp int64, bytesDown int64, err error) {
	return DirectPipeContext(context.Background(), client, remote)
}

const halfCloseDrainIdleTimeout = 15 * time.Second

// DirectPipeContext relays bidirectional traffic until EOF, error, or context cancellation.
func DirectPipeContext(ctx context.Context, client, remote net.Conn) (bytesUp int64, bytesDown int64, err error) {
	if client == nil || remote == nil {
		return 0, 0, errors.New("DirectPipe requires non-nil connections")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = client.Close()
			_ = remote.Close()
		})
	}

	stopWatch := context.AfterFunc(ctx, closeBoth)
	defer stopWatch()

	var (
		upCount          atomic.Int64
		downCount        atomic.Int64
		clientReadDrain  atomic.Bool
		remoteReadDrain  atomic.Bool
		errCh            = make(chan error, 2)
	)

	copySide := func(dst, src net.Conn, isUp bool, myDrainFlag, dstDrainFlag *atomic.Bool) {
		bufPtr := bufPool.Get().(*[]byte)
		buf := *bufPtr
		defer bufPool.Put(bufPtr)

		for {
			if myDrainFlag.Load() {
				_ = src.SetReadDeadline(time.Now().Add(halfCloseDrainIdleTimeout))
			}
			nr, rErr := src.Read(buf)
			if nr > 0 {
				nw, wErr := writeAll(dst, buf[:nr])
				if nw > 0 {
					if isUp {
						upCount.Add(int64(nw))
						globalTraffic.addUp(int64(nw))
					} else {
						downCount.Add(int64(nw))
						globalTraffic.addDown(int64(nw))
					}
				}
				if wErr != nil {
					closeBoth()
					errCh <- wErr
					return
				}
			}
			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					if cw, ok := dst.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
						errCh <- nil
						return
					}
					// Half-close unsupported by dst: allow a generous 15s idle drain instead of cutting off responses.
					dstDrainFlag.Store(true)
					_ = dst.SetReadDeadline(time.Now().Add(halfCloseDrainIdleTimeout))
					errCh <- nil
					return
				}
				closeBoth()
				errCh <- rErr
				return
			}
		}
	}

	go copySide(remote, client, true, &clientReadDrain, &remoteReadDrain)
	go copySide(client, remote, false, &remoteReadDrain, &clientReadDrain)

	err1 := <-errCh
	err2 := <-errCh

	if err1 != nil {
		err = err1
	} else {
		err = err2
	}
	return upCount.Load(), downCount.Load(), err
}
