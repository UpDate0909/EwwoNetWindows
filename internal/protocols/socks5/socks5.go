package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"ewwonet/internal/protocols"
)

const (
	cmdConnect      byte = 0x01
	cmdUDPAssociate byte = 0x03
)

var udpReadPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

// Dial connects to targetAddr through a SOCKS5 proxy endpoint (RFC 1928 / RFC 1929).
func Dial(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialWithDialer(ctx, ep, targetAddr, protocols.DefaultDialer)
}

func extractCredentials(ep protocols.Endpoint) (string, string, bool) {
	if ep.Username != "" || ep.Password != "" {
		return ep.Username, ep.Password, true
	}
	if ep.Secret != "" {
		user, pass, _ := strings.Cut(ep.Secret, ":")
		return user, pass, true
	}
	return "", "", false
}

// DialWithDialer connects to targetAddr through a SOCKS5 proxy using dialer.
func DialWithDialer(ctx context.Context, ep protocols.Endpoint, targetAddr string, dialer protocols.DialFunc) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dialer == nil {
		dialer = protocols.DefaultDialer
	}
	if ep.Host == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, fmt.Errorf("socks5: invalid endpoint %s:%d", ep.Host, ep.Port)
	}

	addrBytes, err := protocols.EncodeSOCKS5Addr(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	conn, err := dialer(ctx, "tcp", ep.Address())
	if err != nil {
		return nil, fmt.Errorf("socks5: dial %s: %w", ep.Address(), err)
	}

	user, pass, hasAuth := extractCredentials(ep)
	if _, err := handshakeCmd(ctx, conn, user, pass, hasAuth, cmdConnect, addrBytes); err != nil {
		_ = conn.Close()
		return nil, err
	}

	return &socks5Conn{Conn: conn}, nil
}

type socks5Conn struct {
	net.Conn
}

func (c *socks5Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// DialPacket establishes a SOCKS5 UDP ASSOCIATE relay session to targetAddr.
func DialPacket(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialPacketWithDialer(ctx, protocols.DefaultDialer, protocols.DefaultPacketListener, ep, targetAddr)
}

func udpAssociateClientAddr(ctrlConn net.Conn) []byte {
	isV6 := false
	for _, a := range []net.Addr{ctrlConn.LocalAddr(), ctrlConn.RemoteAddr()} {
		if ta, ok := a.(*net.TCPAddr); ok && ta.IP != nil {
			if ta.IP.To4() == nil {
				isV6 = true
			}
			break
		}
	}
	if isV6 {
		// ATYP 0x04 + 16 zero bytes (::) + 2 zero port bytes
		return []byte{0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	}
	return []byte{0x01, 0, 0, 0, 0, 0, 0}
}

// DialPacketWithDialer establishes a SOCKS5 UDP ASSOCIATE relay session using dialer and listenPacket.
func DialPacketWithDialer(ctx context.Context, dialer protocols.DialFunc, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dialer == nil {
		dialer = protocols.DefaultDialer
	}
	if listenPacket == nil {
		listenPacket = protocols.DefaultPacketListener
	}
	if ep.Host == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, fmt.Errorf("socks5: invalid endpoint %s:%d", ep.Host, ep.Port)
	}
	if _, err := protocols.EncodeSOCKS5Addr(targetAddr); err != nil {
		return nil, fmt.Errorf("socks5: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	ctrlConn, err := dialer(ctx, "tcp", ep.Address())
	if err != nil {
		return nil, fmt.Errorf("socks5: dial %s: %w", ep.Address(), err)
	}

	user, pass, hasAuth := extractCredentials(ep)
	bndAddr, err := handshakeCmd(ctx, ctrlConn, user, pass, hasAuth, cmdUDPAssociate, udpAssociateClientAddr(ctrlConn))
	if err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}

	bndHost, bndPortStr, err := net.SplitHostPort(bndAddr)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5: invalid bound UDP address %q: %w", bndAddr, err)
	}
	bndPort, portErr := strconv.Atoi(bndPortStr)
	if portErr != nil || bndPort <= 0 || bndPort > 65535 {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5: invalid bound UDP port %q", bndPortStr)
	}
	if bndIP := net.ParseIP(bndHost); (bndIP != nil && bndIP.IsUnspecified()) || strings.TrimSpace(bndHost) == "" {
		if tcpAddr, ok := ctrlConn.RemoteAddr().(*net.TCPAddr); ok && tcpAddr.IP != nil {
			bndHost = tcpAddr.IP.String()
		} else if ctrlConn.RemoteAddr() != nil {
			if rh, _, splitErr := net.SplitHostPort(ctrlConn.RemoteAddr().String()); splitErr == nil && rh != "" {
				bndHost = rh
			} else {
				bndHost = ep.Host
			}
		} else {
			bndHost = ep.Host
		}
	}

	relayAddr, err := protocols.ResolveUDPAddrWithDialer(ctx, dialer, bndHost, bndPort)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5: resolve UDP relay %s:%d: %w", bndHost, bndPort, err)
	}

	udpNet := "udp"
	if relayAddr.IP != nil && relayAddr.IP.To4() != nil {
		udpNet = "udp4"
	}
	udpConn, err := listenPacket(ctx, udpNet)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5: listen local UDP: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = udpConn.Close()
		_ = ctrlConn.Close()
		return nil, err
	}

	pc := &socks5PacketConn{
		udpConn:       udpConn,
		ctrlConn:      ctrlConn,
		relayAddr:     relayAddr,
		defaultTarget: targetAddr,
		watchDone:     make(chan struct{}),
	}
	go pc.watchControlConn()
	return pc, nil
}

func handshakeCmd(ctx context.Context, conn net.Conn, user, pass string, hasAuth bool, cmd byte, addrBytes []byte) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	wrapErr := func(err error) error {
		stopCancel()
		if cErr := ctx.Err(); cErr != nil {
			return fmt.Errorf("socks5: %w (%w)", cErr, err)
		}
		return err
	}

	var greeting []byte
	if hasAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}

	if _, err := conn.Write(greeting); err != nil {
		return "", wrapErr(fmt.Errorf("socks5: write greeting: %w", err))
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return "", wrapErr(fmt.Errorf("socks5: read method selection: %w", err))
	}
	if methodResp[0] != 0x05 {
		stopCancel()
		return "", fmt.Errorf("socks5: unexpected version 0x%02x", methodResp[0])
	}

	switch methodResp[1] {
	case 0x00:
		// No authentication required.
	case 0x02:
		if !hasAuth {
			stopCancel()
			return "", errors.New("socks5: server requested username/password auth, but secret is empty")
		}
		if err := userPassAuth(conn, user, pass); err != nil {
			return "", wrapErr(err)
		}
	case 0xFF:
		stopCancel()
		return "", errors.New("socks5: no acceptable authentication methods")
	default:
		stopCancel()
		return "", fmt.Errorf("socks5: unsupported auth method 0x%02x", methodResp[1])
	}

	req := make([]byte, 0, 3+len(addrBytes))
	req = append(req, 0x05, cmd, 0x00)
	req = append(req, addrBytes...)
	if _, err := conn.Write(req); err != nil {
		return "", wrapErr(fmt.Errorf("socks5: write request: %w", err))
	}

	var replyHdr [4]byte
	if _, err := io.ReadFull(conn, replyHdr[:]); err != nil {
		return "", wrapErr(fmt.Errorf("socks5: read reply: %w", err))
	}
	if replyHdr[0] != 0x05 {
		stopCancel()
		return "", fmt.Errorf("socks5: unexpected reply version 0x%02x", replyHdr[0])
	}
	if replyHdr[1] != 0x00 {
		stopCancel()
		return "", fmt.Errorf("socks5: request rejected: %s (code 0x%02x)", replyCodeText(replyHdr[1]), replyHdr[1])
	}

	var host string
	switch replyHdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return "", wrapErr(fmt.Errorf("socks5: read bound IPv4: %w", err))
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return "", wrapErr(fmt.Errorf("socks5: read bound IPv6: %w", err))
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return "", wrapErr(fmt.Errorf("socks5: read bound domain length: %w", err))
		}
		if lenBuf[0] == 0 {
			stopCancel()
			return "", errors.New("socks5: empty bound domain")
		}
		dom := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(conn, dom); err != nil {
			return "", wrapErr(fmt.Errorf("socks5: read bound domain: %w", err))
		}
		host = string(dom)
	default:
		stopCancel()
		return "", fmt.Errorf("socks5: invalid bound address type 0x%02x", replyHdr[3])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return "", wrapErr(fmt.Errorf("socks5: read bound port: %w", err))
	}
	if !stopCancel() {
		return "", fmt.Errorf("socks5: %w", ctx.Err())
	}
	_ = conn.SetDeadline(time.Time{})
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

type socks5PacketConn struct {
	udpConn       net.PacketConn
	ctrlConn      net.Conn
	relayAddr     *net.UDPAddr
	defaultTarget string
	closeOnce     sync.Once
	closeErr      error
	watchDone     chan struct{}
}

func (c *socks5PacketConn) watchControlConn() {
	defer close(c.watchDone)
	var buf [16]byte
	for {
		if _, err := c.ctrlConn.Read(buf[:]); err != nil {
			c.closeHandles()
			return
		}
	}
}

func (c *socks5PacketConn) closeHandles() {
	c.closeOnce.Do(func() {
		if c.udpConn != nil {
			c.closeErr = c.udpConn.Close()
		}
		if c.ctrlConn != nil {
			_ = c.ctrlConn.Close()
		}
	})
}

func (c *socks5PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := udpReadPool.Get().(*[]byte)
	raw := *bufPtr
	defer udpReadPool.Put(bufPtr)

	for {
		n, _, err := c.udpConn.ReadFrom(raw)
		if err != nil {
			return 0, nil, err
		}
		if n < 4 {
			continue
		}
		if raw[2] != 0x00 {
			// Drop fragmented SOCKS5 UDP datagrams per RFC 1928.
			continue
		}
		srcAddr, consumed, err := protocols.DecodeSOCKS5Addr(raw[3:n])
		if err != nil {
			continue
		}
		payload := raw[3+consumed : n]
		copied := copy(p, payload)
		if len(payload) > len(p) {
			return copied, protocols.TargetAddr(srcAddr), io.ErrShortBuffer
		}
		return copied, protocols.TargetAddr(srcAddr), nil
	}
}

func (c *socks5PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	dst := c.defaultTarget
	if addr != nil {
		if s := strings.TrimSpace(addr.String()); s != "" {
			dst = s
		}
	}
	addrBytes, err := protocols.EncodeSOCKS5Addr(dst)
	if err != nil {
		return 0, fmt.Errorf("socks5: %w", err)
	}
	pkt := make([]byte, 0, 3+len(addrBytes)+len(p))
	pkt = append(pkt, 0x00, 0x00, 0x00)
	pkt = append(pkt, addrBytes...)
	pkt = append(pkt, p...)

	if _, err := c.udpConn.WriteTo(pkt, c.relayAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socks5PacketConn) Close() error {
	c.closeHandles()
	if c.watchDone != nil {
		<-c.watchDone
	}
	return c.closeErr
}

func (c *socks5PacketConn) LocalAddr() net.Addr                { return c.udpConn.LocalAddr() }
func (c *socks5PacketConn) SetDeadline(t time.Time) error      { return c.udpConn.SetDeadline(t) }
func (c *socks5PacketConn) SetReadDeadline(t time.Time) error  { return c.udpConn.SetReadDeadline(t) }
func (c *socks5PacketConn) SetWriteDeadline(t time.Time) error { return c.udpConn.SetWriteDeadline(t) }

func userPassAuth(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return errors.New("socks5: username or password exceeds 255 bytes")
	}
	buf := make([]byte, 0, 3+len(user)+len(pass))
	buf = append(buf, 0x01, byte(len(user)))
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)

	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("socks5: write user/pass auth: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5: read auth response: %w", err)
	}
	if resp[0] != 0x01 {
		return fmt.Errorf("socks5: unexpected auth response version 0x%02x", resp[0])
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5: authentication failed (status 0x%02x)", resp[1])
	}
	return nil
}

func replyCodeText(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown error"
	}
}
