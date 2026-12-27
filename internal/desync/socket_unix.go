//go:build unix || linux || android

package desync

import (
	"errors"
	"net"
	"sync"

	"golang.org/x/sys/unix"
)

func supportsSocketOOB() bool {
	return true
}

// InspectSocketTTL reads the current IPv4 IP_TTL or IPv6 IPV6_UNICAST_HOPS option
// configured on a POSIX/Android TCP socket.
func InspectSocketTTL(conn *net.TCPConn) (int, error) {
	if conn == nil {
		return 0, errors.New("desync: nil tcp conn")
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		ttl    int
		getErr error
	)
	isV6 := isTCPIPv6Socket(conn)
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		ttl, _, _, getErr = querySocketTTLUnix(int(fd), isV6)
	}); ctrlErr != nil {
		return 0, ctrlErr
	}
	return ttl, getErr
}

func querySocketTTLUnix(fd int, preferV6 bool) (ttl int, level int, opt int, err error) {
	if preferV6 {
		if v, e := unix.GetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS); e == nil && v > 0 {
			return v, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, nil
		}
		if v, e := unix.GetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL); e == nil && v > 0 {
			return v, unix.IPPROTO_IP, unix.IP_TTL, nil
		} else {
			return 0, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, e
		}
	}
	if v, e := unix.GetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL); e == nil && v > 0 {
		return v, unix.IPPROTO_IP, unix.IP_TTL, nil
	} else {
		if v6, e6 := unix.GetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS); e6 == nil && v6 > 0 {
			return v6, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, nil
		}
		return 0, unix.IPPROTO_IP, unix.IP_TTL, e
	}
}

func setSocketLowTTL(conn *net.TCPConn, lowTTL int) (func(), bool) {
	noop := func() {}
	if conn == nil || lowTTL <= 0 {
		return noop, false
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return noop, false
	}

	targetTTL := clampByeDPITTL(lowTTL)
	isV6 := isTCPIPv6Socket(conn)

	var (
		origTTL   int
		usedLevel int
		usedOpt   int
		armed     bool
	)
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		var getErr error
		origTTL, usedLevel, usedOpt, getErr = querySocketTTLUnix(int(fd), isV6)
		if getErr != nil || origTTL <= 0 {
			origTTL = 64
			if isV6 {
				usedLevel, usedOpt = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
			} else {
				usedLevel, usedOpt = unix.IPPROTO_IP, unix.IP_TTL
			}
		}
		if targetTTL >= origTTL {
			return
		}
		if setErr := unix.SetsockoptInt(int(fd), usedLevel, usedOpt, targetTTL); setErr == nil {
			armed = true
		}
	}); ctrlErr != nil || !armed {
		return noop, false
	}

	var once sync.Once
	restore := func() {
		once.Do(func() {
			_ = rawConn.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), usedLevel, usedOpt, origTTL)
			})
		})
	}
	return restore, true
}

func writeChunkWithOOB(conn *net.TCPConn, chunk []byte) (int, error) {
	if len(chunk) == 0 {
		return 0, nil
	}
	if conn == nil || len(chunk) > 512 {
		return writeAll(conn, chunk)
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return writeAll(conn, chunk)
	}

	oobBuf := make([]byte, len(chunk)+1)
	copy(oobBuf, chunk)
	oobBuf[len(chunk)] = defaultByeDPIOOBByte

	var (
		sent  int
		opErr error
	)
	rawErr := rawConn.Write(func(fd uintptr) bool {
		n, e := unix.SendmsgN(int(fd), oobBuf, nil, nil, unix.MSG_OOB)
		if e == unix.EAGAIN || e == unix.EWOULDBLOCK {
			return false
		}
		sent = n
		opErr = e
		return true
	})

	if rawErr != nil && sent == 0 {
		return writeAll(conn, chunk)
	}
	if opErr != nil && sent == 0 {
		if errors.Is(opErr, unix.EOPNOTSUPP) || errors.Is(opErr, unix.EINVAL) || errors.Is(opErr, unix.ENOPROTOOPT) {
			return writeAll(conn, chunk)
		}
		return 0, opErr
	}
	if sent == len(oobBuf) {
		return len(chunk), nil
	}
	if sent > 0 && sent <= len(chunk) {
		// Linux marked a real ClientHello byte (chunk[sent-1]) as TCP urgent data; peers
		// with SO_OOBINLINE=0 drop that byte and corrupt TLS framing. Fail cleanly so caller retries.
		return sent, errors.New("partial MSG_OOB write landed inside TLS payload")
	}
	return writeAll(conn, chunk)
}
