//go:build windows

package desync

import (
	"errors"
	"net"
	"sync"

	"golang.org/x/sys/windows"
)

func supportsSocketOOB() bool {
	return false
}

// InspectSocketTTL reads the current IPv4 IP_TTL or IPv6 IPV6_UNICAST_HOPS option
// configured on a Windows TCP socket.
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
		ttl, _, _, getErr = querySocketTTLWindows(windows.Handle(fd), isV6)
	}); ctrlErr != nil {
		return 0, ctrlErr
	}
	return ttl, getErr
}

func querySocketTTLWindows(fd windows.Handle, preferV6 bool) (ttl int, level int, opt int, err error) {
	if preferV6 {
		if v, e := windows.GetsockoptInt(fd, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS); e == nil && v > 0 {
			return v, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, nil
		}
		if v, e := windows.GetsockoptInt(fd, windows.IPPROTO_IP, windows.IP_TTL); e == nil && v > 0 {
			return v, windows.IPPROTO_IP, windows.IP_TTL, nil
		} else {
			return 0, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, e
		}
	}
	if v, e := windows.GetsockoptInt(fd, windows.IPPROTO_IP, windows.IP_TTL); e == nil && v > 0 {
		return v, windows.IPPROTO_IP, windows.IP_TTL, nil
	} else {
		if v6, e6 := windows.GetsockoptInt(fd, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS); e6 == nil && v6 > 0 {
			return v6, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, nil
		}
		return 0, windows.IPPROTO_IP, windows.IP_TTL, e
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
		origTTL, usedLevel, usedOpt, getErr = querySocketTTLWindows(windows.Handle(fd), isV6)
		if getErr != nil || origTTL <= 0 {
			origTTL = 128
			if isV6 {
				usedLevel, usedOpt = windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS
			} else {
				usedLevel, usedOpt = windows.IPPROTO_IP, windows.IP_TTL
			}
		}
		if targetTTL >= origTTL {
			return
		}
		if setErr := windows.SetsockoptInt(windows.Handle(fd), usedLevel, usedOpt, targetTTL); setErr == nil {
			armed = true
		}
	}); ctrlErr != nil || !armed {
		return noop, false
	}

	var once sync.Once
	restore := func() {
		once.Do(func() {
			_ = rawConn.Control(func(fd uintptr) {
				_ = windows.SetsockoptInt(windows.Handle(fd), usedLevel, usedOpt, origTTL)
			})
		})
	}
	return restore, true
}

func writeChunkWithOOB(conn *net.TCPConn, chunk []byte) (int, error) {
	return writeAll(conn, chunk)
}
