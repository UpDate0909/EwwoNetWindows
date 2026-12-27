package desync

import (
	"net"
	"runtime"
	"time"
)

const defaultByeDPIOOBByte byte = 'a'

func unwrapTCPConn(conn net.Conn) (*net.TCPConn, bool) {
	for conn != nil {
		if tc, ok := conn.(*net.TCPConn); ok {
			return tc, true
		}
		switch w := conn.(type) {
		case *firstWriteDesyncConn:
			conn = w.Conn
		case interface{ NetConn() net.Conn }:
			next := w.NetConn()
			if next == conn {
				return nil, false
			}
			conn = next
		default:
			return nil, false
		}
	}
	return nil, false
}

func isTCPIPv6Socket(tcpConn *net.TCPConn) bool {
	if tcpConn == nil {
		return false
	}
	if ra, ok := tcpConn.RemoteAddr().(*net.TCPAddr); ok && ra != nil && ra.IP != nil {
		return ra.IP.To4() == nil
	}
	return false
}

func clampByeDPITTL(ttl int) int {
	if ttl < 1 {
		return 1
	}
	if ttl > 8 {
		return 8
	}
	return ttl
}

// applySocketDesyncWrites transmits segmented TLS/HTTP payload over conn using
// unprivileged ByeDPI-compatible OS socket manipulations when available:
//   - IP_TTL / IPV6_UNICAST_HOPS Disorder on *net.TCPConn when strat.Disorder && strat.FakeTTL > 0
//   - MSG_OOB urgent byte on Unix/Android *net.TCPConn when strat.OOB && isHello
//   - Clean fallback to segmented writeAll for mocks (net.Pipe) or standard split strategies.
func applySocketDesyncWrites(conn net.Conn, payload []byte, cuts []int, strat Strategy, isHello bool) error {
	delay := time.Duration(strat.SplitDelayMs) * time.Millisecond
	if delay > 0 && len(cuts) > 2 {
		if delay > 3*time.Millisecond {
			delay = 4 * time.Millisecond
		}
		const maxMultiCutBurst = 12 * time.Millisecond
		if total := delay * time.Duration(len(cuts)); total > maxMultiCutBurst {
			delay = maxMultiCutBurst / time.Duration(len(cuts))
			if delay < time.Millisecond {
				delay = time.Millisecond
			}
		}
	}

	tcpConn, isTCP := unwrapTCPConn(conn)
	if isTCP && len(cuts) > 0 && isHello && ((strat.Disorder && strat.FakeTTL > 0) || (strat.OOB && supportsSocketOOB())) {
		if err := sendFirstByeDPIChunk(tcpConn, conn, payload[:cuts[0]], strat); err != nil {
			return err
		}
		segDelay := delay
		if strat.Disorder && strat.FakeTTL > 0 && segDelay < time.Millisecond {
			// Ensure TCP/IP stack pushes the lowered-TTL first segment cleanly before subsequent segments.
			segDelay = time.Millisecond
		}
		if segDelay > 0 {
			time.Sleep(segDelay)
		}
		prev := cuts[0]
		for _, cut := range cuts[1:] {
			n, err := writeAll(conn, payload[prev:cut])
			globalTraffic.addUp(int64(n))
			if err != nil {
				return err
			}
			prev = cut
			if delay > 0 {
				time.Sleep(delay)
			}
		}
		nTail, err := writeAll(conn, payload[prev:])
		globalTraffic.addUp(int64(nTail))
		return err
	}

	prev := 0
	for _, cut := range cuts {
		n, err := writeAll(conn, payload[prev:cut])
		globalTraffic.addUp(int64(n))
		if err != nil {
			return err
		}
		prev = cut
		if delay > 0 {
			time.Sleep(delay)
		}
	}
	nTail, err := writeAll(conn, payload[prev:])
	globalTraffic.addUp(int64(nTail))
	return err
}

func effectiveSocketFakeTTLForOS(goos string, ttl int) int {
	if goos == "android" && ttl > 0 && ttl < 2 {
		return 2
	}
	return ttl
}

func sendFirstByeDPIChunk(tcpConn *net.TCPConn, writer net.Conn, chunk []byte, strat Strategy) error {
	if strat.Disorder && strat.FakeTTL > 0 {
		restoreTTL, armed := setSocketLowTTL(tcpConn, effectiveSocketFakeTTLForOS(runtime.GOOS, strat.FakeTTL))
		defer restoreTTL()

		var (
			n   int
			err error
		)
		if strat.OOB && supportsSocketOOB() {
			n, err = writeChunkWithOOB(tcpConn, chunk)
		} else {
			n, err = writeAll(writer, chunk)
		}
		globalTraffic.addUp(int64(n))
		if armed {
			restoreTTL()
		}
		return err
	}

	if strat.OOB && supportsSocketOOB() {
		n, err := writeChunkWithOOB(tcpConn, chunk)
		globalTraffic.addUp(int64(n))
		return err
	}

	n, err := writeAll(writer, chunk)
	globalTraffic.addUp(int64(n))
	return err
}
