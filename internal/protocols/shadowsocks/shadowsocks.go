package shadowsocks

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"ewwonet/internal/protocols"
)

const maxPayloadSize = 0x3FFF

type cipherSpec struct {
	keySize  int
	saltSize int
	newAEAD  func(key []byte) (cipher.AEAD, error)
}

func lookupCipher(method string) (cipherSpec, error) {
	lower := strings.ToLower(strings.TrimSpace(method))
	if strings.HasPrefix(lower, "2022-") {
		return cipherSpec{}, fmt.Errorf("shadowsocks: Shadowsocks 2022 cipher %q is not supported", method)
	}
	switch lower {
	case "aes-128-gcm":
		return cipherSpec{
			keySize:  16,
			saltSize: 16,
			newAEAD: func(key []byte) (cipher.AEAD, error) {
				block, err := aes.NewCipher(key)
				if err != nil {
					return nil, err
				}
				return cipher.NewGCM(block)
			},
		}, nil
	case "aes-256-gcm":
		return cipherSpec{
			keySize:  32,
			saltSize: 32,
			newAEAD: func(key []byte) (cipher.AEAD, error) {
				block, err := aes.NewCipher(key)
				if err != nil {
					return nil, err
				}
				return cipher.NewGCM(block)
			},
		}, nil
	case "chacha20-ietf-poly1305", "chacha20-poly1305":
		return cipherSpec{
			keySize:  32,
			saltSize: 32,
			newAEAD:  chacha20poly1305.New,
		}, nil
	default:
		return cipherSpec{}, fmt.Errorf("shadowsocks: unsupported or invalid cipher %q", method)
	}
}

// EVPBytesToKey derives a master key of length keyLen from password using OpenSSL EVP_BytesToKey (MD5).
func EVPBytesToKey(password string, keyLen int) []byte {
	var b, prev []byte
	h := md5.New()
	for len(b) < keyLen {
		h.Reset()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		b = append(b, prev...)
	}
	return b[:keyLen]
}

// DeriveSubkey derives an AEAD subkey using HKDF-SHA1 with info "ss-subkey".
func DeriveSubkey(masterKey, salt []byte, keyLen int) ([]byte, error) {
	subkey := make([]byte, keyLen)
	r := hkdf.New(sha1.New, masterKey, salt, []byte("ss-subkey"))
	if _, err := io.ReadFull(r, subkey); err != nil {
		return nil, err
	}
	return subkey, nil
}

// Dial connects to targetAddr through a Shadowsocks AEAD endpoint.
func Dial(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialWithDialer(ctx, ep, targetAddr, protocols.DefaultDialer)
}

// DialPacket opens a Shadowsocks AEAD UDP PacketConn to targetAddr.
func DialPacket(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialPacketWithDialerAndListener(ctx, nil, protocols.DefaultPacketListener, ep, targetAddr)
}

// DialPacketWithListener opens a Shadowsocks AEAD UDP PacketConn using listenPacket.
func DialPacketWithListener(ctx context.Context, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialPacketWithDialerAndListener(ctx, nil, listenPacket, ep, targetAddr)
}

// DialPacketWithDialerAndListener opens a Shadowsocks AEAD UDP PacketConn using dialer for
// endpoint DNS resolution (when host is a domain) and listenPacket for the local UDP socket.
func DialPacketWithDialerAndListener(ctx context.Context, dialer protocols.DialFunc, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if isSS2022Method(ep.Method) {
		return dialSS2022PacketWithDialerAndListener(ctx, dialer, listenPacket, ep, targetAddr)
	}
	if listenPacket == nil {
		listenPacket = protocols.DefaultPacketListener
	}
	if ep.Host == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, fmt.Errorf("shadowsocks: invalid endpoint %s:%d", ep.Host, ep.Port)
	}
	if strings.TrimSpace(ep.Plugin) != "" {
		return nil, fmt.Errorf("shadowsocks: SIP003 plugin %q is not supported", ep.Plugin)
	}
	spec, err := lookupCipher(ep.Method)
	if err != nil {
		return nil, err
	}
	if _, _, err := protocols.ParseTargetAddr(targetAddr); err != nil {
		return nil, fmt.Errorf("shadowsocks: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	remoteAddr, err := protocols.ResolveUDPAddrWithDialer(ctx, dialer, ep.Host, ep.Port)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks: resolve %s: %w", ep.Address(), err)
	}
	udpNet := "udp"
	if remoteAddr.IP != nil && remoteAddr.IP.To4() != nil {
		udpNet = "udp4"
	}
	udpConn, err := listenPacket(ctx, udpNet)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks: listen local UDP: %w", err)
	}

	return &ssPacketConn{
		udpConn:       udpConn,
		remoteAddr:    remoteAddr,
		spec:          spec,
		masterKey:     EVPBytesToKey(ep.Secret, spec.keySize),
		defaultTarget: targetAddr,
	}, nil
}

// DialWithDialer connects to targetAddr through Shadowsocks AEAD using dialer.
func DialWithDialer(ctx context.Context, ep protocols.Endpoint, targetAddr string, dialer protocols.DialFunc) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if isSS2022Method(ep.Method) {
		return dialSS2022WithDialer(ctx, ep, targetAddr, dialer)
	}
	if dialer == nil {
		dialer = protocols.DefaultDialer
	}
	if ep.Host == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, fmt.Errorf("shadowsocks: invalid endpoint %s:%d", ep.Host, ep.Port)
	}
	if strings.TrimSpace(ep.Plugin) != "" {
		return nil, fmt.Errorf("shadowsocks: SIP003 plugin %q is not supported", ep.Plugin)
	}
	spec, err := lookupCipher(ep.Method)
	if err != nil {
		return nil, err
	}
	addrHeader, err := protocols.EncodeSOCKS5Addr(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	rawConn, err := dialer(ctx, "tcp", ep.Address())
	if err != nil {
		return nil, fmt.Errorf("shadowsocks: dial %s: %w", ep.Address(), err)
	}

	if err := ctx.Err(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	ssConn := WrapConn(rawConn, spec, EVPBytesToKey(ep.Secret, spec.keySize))
	if _, err := ssConn.Write(addrHeader); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("shadowsocks: send target address: %w", err)
	}

	_ = rawConn.SetDeadline(time.Time{})
	return ssConn, nil
}

// NewAEADConn wraps an existing net.Conn with Shadowsocks AEAD framing for method and password.
func NewAEADConn(conn net.Conn, method, password string) (net.Conn, error) {
	spec, err := lookupCipher(method)
	if err != nil {
		return nil, err
	}
	return WrapConn(conn, spec, EVPBytesToKey(password, spec.keySize)), nil
}

// WrapConn wraps conn with Shadowsocks AEAD chunked encryption using masterKey.
func WrapConn(conn net.Conn, spec cipherSpec, masterKey []byte) net.Conn {
	return &aeadConn{
		Conn:      conn,
		spec:      spec,
		masterKey: masterKey,
	}
}

type aeadConn struct {
	net.Conn
	spec      cipherSpec
	masterKey []byte

	readMu    sync.Mutex
	readAEAD  cipher.AEAD
	readNonce []byte
	readBuf   bytes.Buffer

	writeMu    sync.Mutex
	writeAEAD  cipher.AEAD
	writeNonce []byte
}

func incrementNonce(nonce []byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			break
		}
	}
}

func (c *aeadConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *aeadConn) prepareWriter() ([]byte, error) {
	if c.writeAEAD != nil {
		return nil, nil
	}
	salt := make([]byte, c.spec.saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("shadowsocks: generate salt: %w", err)
	}
	subkey, err := DeriveSubkey(c.masterKey, salt, c.spec.keySize)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks: derive write subkey: %w", err)
	}
	aead, err := c.spec.newAEAD(subkey)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks: init write cipher: %w", err)
	}
	c.writeAEAD = aead
	c.writeNonce = make([]byte, aead.NonceSize())
	return salt, nil
}

func (c *aeadConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	saltPrefix, err := c.prepareWriter()
	if err != nil {
		return 0, err
	}

	overhead := c.writeAEAD.Overhead()
	written := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > maxPayloadSize {
			chunkLen = maxPayloadSize
		}
		chunk := p[:chunkLen]
		p = p[chunkLen:]

		var lenPlain [2]byte
		binary.BigEndian.PutUint16(lenPlain[:], uint16(chunkLen))

		out := make([]byte, len(saltPrefix), len(saltPrefix)+2+overhead+chunkLen+overhead)
		if len(saltPrefix) > 0 {
			copy(out, saltPrefix)
			saltPrefix = nil
		}
		out = c.writeAEAD.Seal(out, c.writeNonce, lenPlain[:], nil)
		incrementNonce(c.writeNonce)
		out = c.writeAEAD.Seal(out, c.writeNonce, chunk, nil)
		incrementNonce(c.writeNonce)

		if _, err := c.Conn.Write(out); err != nil {
			return written, err
		}
		written += chunkLen
	}
	return written, nil
}

func (c *aeadConn) initReader() error {
	if c.readAEAD != nil {
		return nil
	}
	salt := make([]byte, c.spec.saltSize)
	if _, err := io.ReadFull(c.Conn, salt); err != nil {
		return err
	}
	subkey, err := DeriveSubkey(c.masterKey, salt, c.spec.keySize)
	if err != nil {
		return fmt.Errorf("shadowsocks: derive read subkey: %w", err)
	}
	aead, err := c.spec.newAEAD(subkey)
	if err != nil {
		return fmt.Errorf("shadowsocks: init read cipher: %w", err)
	}
	c.readAEAD = aead
	c.readNonce = make([]byte, aead.NonceSize())
	return nil
}

func (c *aeadConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}

	if err := c.initReader(); err != nil {
		return 0, err
	}

	overhead := c.readAEAD.Overhead()
	encLen := make([]byte, 2+overhead)
	if _, err := io.ReadFull(c.Conn, encLen); err != nil {
		return 0, err
	}
	lenBuf, err := c.readAEAD.Open(nil, c.readNonce, encLen, nil)
	if err != nil {
		return 0, fmt.Errorf("shadowsocks: decrypt chunk length: %w", err)
	}
	incrementNonce(c.readNonce)

	payloadLen := int(binary.BigEndian.Uint16(lenBuf))
	if payloadLen == 0 || payloadLen > maxPayloadSize {
		return 0, fmt.Errorf("shadowsocks: invalid payload chunk length %d", payloadLen)
	}

	encPayload := make([]byte, payloadLen+overhead)
	if _, err := io.ReadFull(c.Conn, encPayload); err != nil {
		return 0, err
	}
	plain, err := c.readAEAD.Open(nil, c.readNonce, encPayload, nil)
	if err != nil {
		return 0, fmt.Errorf("shadowsocks: decrypt payload: %w", err)
	}
	incrementNonce(c.readNonce)

	if len(plain) <= len(p) {
		copy(p, plain)
		return len(plain), nil
	}
	n := copy(p, plain)
	c.readBuf.Write(plain[n:])
	return n, nil
}

var ssUDPPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

type ssPacketConn struct {
	udpConn       net.PacketConn
	remoteAddr    *net.UDPAddr
	spec          cipherSpec
	masterKey     []byte
	defaultTarget string
}

func (c *ssPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	dst := c.defaultTarget
	if addr != nil {
		if s := strings.TrimSpace(addr.String()); s != "" {
			dst = s
		}
	}
	addrBytes, err := protocols.EncodeSOCKS5Addr(dst)
	if err != nil {
		return 0, fmt.Errorf("shadowsocks: %w", err)
	}

	salt := make([]byte, c.spec.saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return 0, fmt.Errorf("shadowsocks: generate salt: %w", err)
	}
	subkey, err := DeriveSubkey(c.masterKey, salt, c.spec.keySize)
	if err != nil {
		return 0, fmt.Errorf("shadowsocks: derive subkey: %w", err)
	}
	aead, err := c.spec.newAEAD(subkey)
	if err != nil {
		return 0, fmt.Errorf("shadowsocks: init cipher: %w", err)
	}

	plain := make([]byte, len(addrBytes)+len(p))
	copy(plain, addrBytes)
	copy(plain[len(addrBytes):], p)

	nonce := make([]byte, aead.NonceSize())
	out := make([]byte, c.spec.saltSize, c.spec.saltSize+len(plain)+aead.Overhead())
	copy(out, salt)
	out = aead.Seal(out, nonce, plain, nil)

	if _, err := c.udpConn.WriteTo(out, c.remoteAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *ssPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := ssUDPPool.Get().(*[]byte)
	raw := *bufPtr
	defer ssUDPPool.Put(bufPtr)

	for {
		n, _, err := c.udpConn.ReadFrom(raw)
		if err != nil {
			return 0, nil, err
		}
		if n <= c.spec.saltSize {
			continue
		}
		salt := raw[:c.spec.saltSize]
		subkey, err := DeriveSubkey(c.masterKey, salt, c.spec.keySize)
		if err != nil {
			continue
		}
		aead, err := c.spec.newAEAD(subkey)
		if err != nil {
			continue
		}
		if n < c.spec.saltSize+aead.Overhead()+7 {
			continue
		}
		nonce := make([]byte, aead.NonceSize())
		plain, err := aead.Open(nil, nonce, raw[c.spec.saltSize:n], nil)
		if err != nil {
			continue
		}
		srcAddr, consumed, err := protocols.DecodeSOCKS5Addr(plain)
		if err != nil {
			continue
		}
		payload := plain[consumed:]
		copied := copy(p, payload)
		if len(payload) > len(p) {
			return copied, protocols.TargetAddr(srcAddr), io.ErrShortBuffer
		}
		return copied, protocols.TargetAddr(srcAddr), nil
	}
}

func (c *ssPacketConn) Close() error                       { return c.udpConn.Close() }
func (c *ssPacketConn) LocalAddr() net.Addr                { return c.udpConn.LocalAddr() }
func (c *ssPacketConn) SetDeadline(t time.Time) error      { return c.udpConn.SetDeadline(t) }
func (c *ssPacketConn) SetReadDeadline(t time.Time) error  { return c.udpConn.SetReadDeadline(t) }
func (c *ssPacketConn) SetWriteDeadline(t time.Time) error { return c.udpConn.SetWriteDeadline(t) }
