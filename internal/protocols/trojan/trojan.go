package trojan

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"

	"ewwonet/internal/protocols"
)

const (
	CmdTCP byte = 0x01
	CmdUDP byte = 0x03
)

// HashPassword returns the lowercase 56-byte SHA-224 hex digest used by Trojan.
func HashPassword(password string) string {
	sum := sha256.Sum224([]byte(password))
	return hex.EncodeToString(sum[:])
}

// EncodeHeaderWithCmd builds the Trojan request header:
// SHA224(password)_hex + "\r\n" + cmd + SOCKS5_ADDR + "\r\n".
func EncodeHeaderWithCmd(password string, cmd byte, targetAddr string) ([]byte, error) {
	addrBytes, err := protocols.EncodeSOCKS5Addr(targetAddr)
	if err != nil {
		return nil, err
	}
	pwHash := HashPassword(password)
	hdr := make([]byte, 0, len(pwHash)+2+1+len(addrBytes)+2)
	hdr = append(hdr, pwHash...)
	hdr = append(hdr, '\r', '\n', cmd)
	hdr = append(hdr, addrBytes...)
	hdr = append(hdr, '\r', '\n')
	return hdr, nil
}

// EncodeHeader builds the Trojan TCP CONNECT request header.
func EncodeHeader(password, targetAddr string) ([]byte, error) {
	return EncodeHeaderWithCmd(password, CmdTCP, targetAddr)
}

// ClientHelloID maps a fingerprint name to a uTLS ClientHelloID.
func ClientHelloID(fp string) utls.ClientHelloID {
	return protocols.ResolveClientHelloID(fp)
}

// Dial connects to targetAddr through a Trojan endpoint over TLS/uTLS (and optional WebSocket).
func Dial(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialWithDialer(ctx, ep, targetAddr, protocols.DefaultDialer)
}

// DialWithDialer connects to targetAddr through Trojan using dialer.
func DialWithDialer(ctx context.Context, ep protocols.Endpoint, targetAddr string, dialer protocols.DialFunc) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return dialWithCmd(ctx, dialer, ep, CmdTCP, targetAddr)
}

// DialPacket opens a Trojan UDP-over-stream PacketConn to targetAddr.
func DialPacket(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialPacketWithDialer(ctx, protocols.DefaultDialer, ep, targetAddr)
}

// DialPacketWithDialer opens a Trojan UDP-over-stream PacketConn to targetAddr using dialer.
func DialPacketWithDialer(ctx context.Context, dialer protocols.DialFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := dialWithCmd(ctx, dialer, ep, CmdUDP, targetAddr)
	if err != nil {
		return nil, err
	}
	return &trojanPacketConn{
		Conn:          conn,
		defaultTarget: targetAddr,
	}, nil
}

func dialWithCmd(ctx context.Context, dialer protocols.DialFunc, ep protocols.Endpoint, cmd byte, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dialer == nil {
		dialer = protocols.DefaultDialer
	}
	if ep.Host == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, fmt.Errorf("trojan: invalid endpoint %s:%d", ep.Host, ep.Port)
	}
	sec := strings.ToLower(strings.TrimSpace(ep.Security))
	switch sec {
	case "", "tls", "none":
	default:
		return nil, fmt.Errorf("trojan: unsupported security %q", ep.Security)
	}
	transport := strings.ToLower(strings.TrimSpace(ep.Transport))
	switch transport {
	case "", "tcp", "raw", "ws":
	default:
		return nil, fmt.Errorf("trojan: unsupported transport %q", ep.Transport)
	}
	header, err := EncodeHeaderWithCmd(ep.Secret, cmd, targetAddr)
	if err != nil {
		return nil, fmt.Errorf("trojan: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	conn, err := dialer(ctx, "tcp", ep.Address())
	if err != nil {
		return nil, fmt.Errorf("trojan: dial %s: %w", ep.Address(), err)
	}

	rawConn := conn
	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})

	if sec == "" || sec == "tls" {
		alpn := ep.ALPN
		if transport == "ws" {
			alpn = []string{"http/1.1"}
		}
		uConn, err := protocols.DialUTLS(ctx, conn, ep.EffectiveSNI(), ep.Insecure, alpn, ClientHelloID(ep.Fingerprint))
		if err != nil {
			stopCancel()
			_ = conn.Close()
			if cErr := ctx.Err(); cErr != nil {
				return nil, fmt.Errorf("trojan: tls handshake: %w (%w)", cErr, err)
			}
			return nil, fmt.Errorf("trojan: tls handshake: %w", err)
		}
		conn = uConn
	}

	if transport == "ws" {
		wsConn, err := protocols.WSUpgrade(ctx, conn, ep.EffectiveHostHeader(), ep.Path)
		if err != nil {
			stopCancel()
			_ = conn.Close()
			if cErr := ctx.Err(); cErr != nil {
				return nil, fmt.Errorf("trojan: %w (%w)", cErr, err)
			}
			return nil, fmt.Errorf("trojan: %w", err)
		}
		conn = wsConn
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(header); err != nil {
		stopCancel()
		_ = conn.Close()
		if cErr := ctx.Err(); cErr != nil {
			return nil, fmt.Errorf("trojan: write header: %w (%w)", cErr, err)
		}
		return nil, fmt.Errorf("trojan: write header: %w", err)
	}
	if !stopCancel() {
		_ = conn.Close()
		return nil, fmt.Errorf("trojan: %w", ctx.Err())
	}
	_ = conn.SetDeadline(time.Time{})
	return &trojanConn{Conn: conn}, nil
}

type trojanConn struct {
	net.Conn
}

func (c *trojanConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type trojanPacketConn struct {
	net.Conn
	defaultTarget string
	readMu        sync.Mutex
	writeMu       sync.Mutex
}

func (c *trojanPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > 65535 {
		return 0, errors.New("trojan: UDP payload exceeds 65535 bytes")
	}
	dst := c.defaultTarget
	if addr != nil {
		if s := strings.TrimSpace(addr.String()); s != "" {
			dst = s
		}
	}
	addrBytes, err := protocols.EncodeSOCKS5Addr(dst)
	if err != nil {
		return 0, fmt.Errorf("trojan: %w", err)
	}

	frame := make([]byte, 0, len(addrBytes)+4+len(p))
	frame = append(frame, addrBytes...)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(p)))
	frame = append(frame, lenBuf[:]...)
	frame = append(frame, '\r', '\n')
	frame = append(frame, p...)

	c.writeMu.Lock()
	_, err = c.Conn.Write(frame)
	c.writeMu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *trojanPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	srcAddr, err := readSOCKS5AddrFromReader(c.Conn)
	if err != nil {
		return 0, nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	if hdr[2] != '\r' || hdr[3] != '\n' {
		return 0, nil, errors.New("trojan: invalid UDP packet CRLF")
	}
	pktLen := int(binary.BigEndian.Uint16(hdr[:2]))
	if pktLen == 0 {
		return 0, protocols.TargetAddr(srcAddr), nil
	}
	if pktLen > len(buf) {
		n, err := io.ReadFull(c.Conn, buf)
		if err != nil {
			return n, nil, err
		}
		if _, err := io.CopyN(io.Discard, c.Conn, int64(pktLen-len(buf))); err != nil {
			return n, nil, err
		}
		return n, protocols.TargetAddr(srcAddr), io.ErrShortBuffer
	}
	if _, err := io.ReadFull(c.Conn, buf[:pktLen]); err != nil {
		return 0, nil, err
	}
	return pktLen, protocols.TargetAddr(srcAddr), nil
}

func readSOCKS5AddrFromReader(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	var host string
	switch atyp[0] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var domLen [1]byte
		if _, err := io.ReadFull(r, domLen[:]); err != nil {
			return "", err
		}
		if domLen[0] == 0 {
			return "", errors.New("trojan: empty domain in UDP packet")
		}
		dom := make([]byte, domLen[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", err
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", fmt.Errorf("trojan: unsupported UDP ATYP 0x%02x", atyp[0])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}
