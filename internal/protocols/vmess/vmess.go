package vmess

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/fnv"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"ewwonet/internal/protocols"
)

const (
	vmessMagicUUID = "c48619fe-8f02-49e0-b9e9-edf763e17e21"

	CmdTCP byte = 0x01
	CmdUDP byte = 0x02

	secAES128GCM        byte = 0x03
	secChaCha20Poly1305 byte = 0x04
	secNone             byte = 0x05

	optChunkStream byte = 0x01
	maxChunkPlain       = 0x3FFF
)

// ParseUUID parses a standard 36-char or 32-hex-char UUID into 16 bytes.
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("vmess: invalid UUID length (%q)", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("vmess: invalid UUID hex (%q): %w", s, err)
	}
	copy(out[:], b)
	return out, nil
}

// CmdKey computes MD5(UUID || "c48619fe-8f02-49e0-b9e9-edf763e17e21").
func CmdKey(uuid [16]byte) [16]byte {
	h := md5.New()
	h.Write(uuid[:])
	h.Write([]byte(vmessMagicUUID))
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

// KDF implements the VMess AEAD recursively nested HMAC-SHA256 key derivation function.
func KDF(key []byte, path ...string) []byte {
	current := func() hash.Hash {
		return hmac.New(sha256.New, []byte("VMess AEAD KDF"))
	}
	for _, p := range path {
		prev := current
		salt := []byte(p)
		current = func() hash.Hash {
			return hmac.New(prev, salt)
		}
	}
	h := current()
	h.Write(key)
	return h.Sum(nil)
}

func resolveSecurity(method string) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "", "auto", "aes-128-gcm":
		return secAES128GCM, nil
	case "chacha20-poly1305", "chacha20-ietf-poly1305":
		return secChaCha20Poly1305, nil
	case "none", "zero":
		return secNone, nil
	default:
		return 0, fmt.Errorf("vmess: unsupported security method %q", method)
	}
}

// BuildAuthID builds and AES-128-ECB encrypts the 16-byte VMess AEAD AuthID.
func BuildAuthID(cmdKey [16]byte, ts time.Time) ([16]byte, error) {
	var authID [16]byte
	var plain [16]byte
	binary.BigEndian.PutUint64(plain[0:8], uint64(ts.Unix()))
	if _, err := io.ReadFull(rand.Reader, plain[8:12]); err != nil {
		return authID, err
	}
	// IEEE CRC32 checksum over timestamp + 4 random bytes.
	crc := crc32IEEE(plain[:12])
	binary.BigEndian.PutUint32(plain[12:16], crc)

	key := KDF(cmdKey[:], "AES Auth ID Encryption")[:16]
	block, err := aes.NewCipher(key)
	if err != nil {
		return authID, err
	}
	block.Encrypt(authID[:], plain[:])
	return authID, nil
}

func crc32IEEE(data []byte) uint32 {
	var crc uint32 = 0xFFFFFFFF
	for _, b := range data {
		crc ^= uint32(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0xEDB88320
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

// HeaderParams holds the plaintext VMess request header fields needed for session crypto.
type HeaderParams struct {
	BodyIV     [16]byte
	BodyKey    [16]byte
	RespV      byte
	Security   byte
	Cmd        byte
	TargetAddr string
}

// EncodeRequestHeader encodes the plaintext VMess command header including FNV1a-32 checksum.
func EncodeRequestHeader(params HeaderParams) ([]byte, error) {
	host, port, err := protocols.ParseTargetAddr(params.TargetAddr)
	if err != nil {
		return nil, err
	}

	var padLenByte [1]byte
	if _, err := io.ReadFull(rand.Reader, padLenByte[:]); err != nil {
		return nil, err
	}
	padLen := int(padLenByte[0] & 0x0F)

	cmd := params.Cmd
	if cmd == 0 {
		cmd = CmdTCP
	}

	buf := make([]byte, 0, 64+len(host)+padLen)
	buf = append(buf, 0x01) // Version 1
	buf = append(buf, params.BodyIV[:]...)
	buf = append(buf, params.BodyKey[:]...)
	buf = append(buf, params.RespV)
	buf = append(buf, optChunkStream)
	buf = append(buf, byte((padLen<<4)|(int(params.Security)&0x0F)))
	buf = append(buf, 0x00) // Reserved
	buf = append(buf, cmd)

	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	buf = append(buf, portBuf[:]...)

	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf = append(buf, 0x01)
			buf = append(buf, ip4...)
		} else if ip16 := ip.To16(); ip16 != nil {
			buf = append(buf, 0x03)
			buf = append(buf, ip16...)
		} else {
			return nil, fmt.Errorf("vmess: invalid IP %q", host)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("vmess: invalid domain length for %q", host)
		}
		buf = append(buf, 0x02, byte(len(host)))
		buf = append(buf, host...)
	}

	if padLen > 0 {
		pad := make([]byte, padLen)
		if _, err := io.ReadFull(rand.Reader, pad); err != nil {
			return nil, err
		}
		buf = append(buf, pad...)
	}

	h := fnv.New32a()
	_, _ = h.Write(buf)
	var sumBuf [4]byte
	binary.BigEndian.PutUint32(sumBuf[:], h.Sum32())
	buf = append(buf, sumBuf[:]...)
	return buf, nil
}

// SealAEADRequest wraps authID + encrypted header length + connNonce + encrypted header.
func SealAEADRequest(cmdKey [16]byte, authID [16]byte, connNonce [8]byte, headerPlain []byte) ([]byte, error) {
	lenKey := KDF(cmdKey[:], "VMess Header AEAD Key_Length", string(authID[:]), string(connNonce[:]))[:16]
	lenNonce := KDF(cmdKey[:], "VMess Header AEAD Nonce_Length", string(authID[:]), string(connNonce[:]))[:12]

	lenBlock, err := aes.NewCipher(lenKey)
	if err != nil {
		return nil, err
	}
	lenGCM, err := cipher.NewGCM(lenBlock)
	if err != nil {
		return nil, err
	}
	var lenPlain [2]byte
	binary.BigEndian.PutUint16(lenPlain[:], uint16(len(headerPlain)))
	encLen := lenGCM.Seal(nil, lenNonce, lenPlain[:], authID[:])

	hdrKey := KDF(cmdKey[:], "VMess Header AEAD Key", string(authID[:]), string(connNonce[:]))[:16]
	hdrNonce := KDF(cmdKey[:], "VMess Header AEAD Nonce", string(authID[:]), string(connNonce[:]))[:12]

	hdrBlock, err := aes.NewCipher(hdrKey)
	if err != nil {
		return nil, err
	}
	hdrGCM, err := cipher.NewGCM(hdrBlock)
	if err != nil {
		return nil, err
	}
	encHdr := hdrGCM.Seal(nil, hdrNonce, headerPlain, authID[:])

	out := make([]byte, 0, len(authID)+len(encLen)+len(connNonce)+len(encHdr))
	out = append(out, authID[:]...)
	out = append(out, encLen...)
	out = append(out, connNonce[:]...)
	out = append(out, encHdr...)
	return out, nil
}

// Dial connects to targetAddr through a VMess AEAD endpoint.
func Dial(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialWithDialer(ctx, ep, targetAddr, protocols.DefaultDialer)
}

// DialWithDialer connects to targetAddr through VMess AEAD using dialer.
func DialWithDialer(ctx context.Context, ep protocols.Endpoint, targetAddr string, dialer protocols.DialFunc) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return dialWithCmd(ctx, dialer, ep, CmdTCP, targetAddr)
}

// DialPacket opens a VMess AEAD UDP PacketConn to targetAddr.
func DialPacket(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialPacketWithDialer(ctx, protocols.DefaultDialer, ep, targetAddr)
}

// DialPacketWithDialer opens a VMess AEAD UDP PacketConn to targetAddr using dialer.
func DialPacketWithDialer(ctx context.Context, dialer protocols.DialFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	vc, err := dialWithCmd(ctx, dialer, ep, CmdUDP, targetAddr)
	if err != nil {
		return nil, err
	}
	return &vmessPacketConn{
		conn:       vc,
		targetAddr: targetAddr,
	}, nil
}

func dialWithCmd(ctx context.Context, dialer protocols.DialFunc, ep protocols.Endpoint, cmd byte, targetAddr string) (*vmessConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dialer == nil {
		dialer = protocols.DefaultDialer
	}
	if ep.Host == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, fmt.Errorf("vmess: invalid endpoint %s:%d", ep.Host, ep.Port)
	}
	uuid, err := ParseUUID(ep.Secret)
	if err != nil {
		return nil, err
	}
	sec, err := resolveSecurity(ep.Method)
	if err != nil {
		return nil, err
	}
	transport := strings.ToLower(strings.TrimSpace(ep.Transport))
	switch transport {
	case "", "tcp", "raw", "ws":
	default:
		return nil, fmt.Errorf("vmess: unsupported transport %q", ep.Transport)
	}
	tlsMode := strings.ToLower(strings.TrimSpace(ep.Security))
	switch tlsMode {
	case "", "none", "tls":
	default:
		return nil, fmt.Errorf("vmess: unsupported security %q", ep.Security)
	}

	var params HeaderParams
	params.Security = sec
	params.Cmd = cmd
	params.TargetAddr = targetAddr
	if _, err := io.ReadFull(rand.Reader, params.BodyIV[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, params.BodyKey[:]); err != nil {
		return nil, err
	}
	var respV [1]byte
	if _, err := io.ReadFull(rand.Reader, respV[:]); err != nil {
		return nil, err
	}
	params.RespV = respV[0]

	headerPlain, err := EncodeRequestHeader(params)
	if err != nil {
		return nil, fmt.Errorf("vmess: %w", err)
	}

	cmdKey := CmdKey(uuid)
	authID, err := BuildAuthID(cmdKey, time.Now())
	if err != nil {
		return nil, err
	}
	var connNonce [8]byte
	if _, err := io.ReadFull(rand.Reader, connNonce[:]); err != nil {
		return nil, err
	}
	sealedReq, err := SealAEADRequest(cmdKey, authID, connNonce, headerPlain)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	conn, err := dialer(ctx, "tcp", ep.Address())
	if err != nil {
		return nil, fmt.Errorf("vmess: dial %s: %w", ep.Address(), err)
	}

	if tlsMode == "tls" {
		alpn := ep.ALPN
		if transport == "ws" {
			alpn = []string{"http/1.1"}
		}
		uConn, err := protocols.DialUTLS(ctx, conn, ep.EffectiveSNI(), ep.Insecure, alpn, protocols.ResolveClientHelloID(ep.Fingerprint))
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("vmess: tls handshake: %w", err)
		}
		conn = uConn
	}

	if transport == "ws" {
		wsConn, err := protocols.WSUpgrade(ctx, conn, ep.EffectiveHostHeader(), ep.Path)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("vmess: %w", err)
		}
		conn = wsConn
	}

	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(sealedReq); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("vmess: write AEAD request header: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})

	vc, err := newVMessConn(conn, params)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return vc, nil
}

func makeChunkAEAD(sec byte, key16 [16]byte) (cipher.AEAD, error) {
	switch sec {
	case secAES128GCM:
		block, err := aes.NewCipher(key16[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case secChaCha20Poly1305:
		h1 := md5.Sum(key16[:])
		h2 := md5.Sum(h1[:])
		var key32 [32]byte
		copy(key32[:16], h1[:])
		copy(key32[16:], h2[:])
		return chacha20poly1305.New(key32[:])
	case secNone:
		return nil, nil
	default:
		return nil, fmt.Errorf("vmess: invalid chunk security 0x%02x", sec)
	}
}

type vmessConn struct {
	net.Conn
	security byte

	reqIV      [16]byte
	respBodyIV [16]byte
	respKey    [16]byte
	respV      byte

	writeMu        sync.Mutex
	writeAEAD      cipher.AEAD
	writeCount     uint16
	writeExhausted bool

	readMu        sync.Mutex
	respParsed    bool
	readAEAD      cipher.AEAD
	readCount     uint16
	readExhausted bool
	readEOF       bool
	readErr       error
	readBuf       bytes.Buffer
}

func (c *vmessConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func newVMessConn(conn net.Conn, params HeaderParams) (*vmessConn, error) {
	writeAEAD, err := makeChunkAEAD(params.Security, params.BodyKey)
	if err != nil {
		return nil, err
	}
	respKeySum := sha256.Sum256(params.BodyKey[:])
	respIVSum := sha256.Sum256(params.BodyIV[:])
	var respKey, respIV [16]byte
	copy(respKey[:], respKeySum[:16])
	copy(respIV[:], respIVSum[:16])

	readAEAD, err := makeChunkAEAD(params.Security, respKey)
	if err != nil {
		return nil, err
	}

	return &vmessConn{
		Conn:       conn,
		security:   params.Security,
		reqIV:      params.BodyIV,
		respBodyIV: respIV,
		respKey:    respKey,
		respV:      params.RespV,
		writeAEAD:  writeAEAD,
		readAEAD:   readAEAD,
	}, nil
}

func (c *vmessConn) chunkNonce(iv [16]byte, count uint16) [12]byte {
	var nonce [12]byte
	binary.BigEndian.PutUint16(nonce[0:2], count)
	copy(nonce[2:12], iv[2:12])
	return nonce
}

func (c *vmessConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxChunkPlain {
			n = maxChunkPlain
		}
		chunk := p[:n]
		p = p[n:]

		if c.security == secNone {
			var frame bytes.Buffer
			var lenBuf [2]byte
			binary.BigEndian.PutUint16(lenBuf[:], uint16(n))
			frame.Write(lenBuf[:])
			frame.Write(chunk)
			if _, err := c.Conn.Write(frame.Bytes()); err != nil {
				return written, err
			}
			written += n
			continue
		}

		if c.writeExhausted {
			return written, errors.New("vmess: AEAD write nonce space exhausted")
		}
		nonce := c.chunkNonce(c.reqIV, c.writeCount)

		overhead := c.writeAEAD.Overhead()
		out := make([]byte, 2, 2+n+overhead)
		binary.BigEndian.PutUint16(out[:2], uint16(n+overhead))
		out = c.writeAEAD.Seal(out, nonce[:], chunk, nil)
		if _, err := c.Conn.Write(out); err != nil {
			return written, err
		}
		if c.writeCount == 0xFFFF {
			c.writeExhausted = true
		} else {
			c.writeCount++
		}
		written += n
	}
	return written, nil
}

func (c *vmessConn) readResponseHeader() error {
	respLenKey := KDF(c.respKey[:], "AEAD Resp Header Len Key")[:16]
	respLenIV := KDF(c.respBodyIV[:], "AEAD Resp Header Len IV")[:12]

	lenBlock, err := aes.NewCipher(respLenKey)
	if err != nil {
		return err
	}
	lenGCM, err := cipher.NewGCM(lenBlock)
	if err != nil {
		return err
	}

	var encLen [18]byte
	if _, err := io.ReadFull(c.Conn, encLen[:]); err != nil {
		return err
	}
	lenBytes, err := lenGCM.Open(nil, respLenIV, encLen[:], nil)
	if err != nil {
		return fmt.Errorf("vmess: decrypt response header length: %w", err)
	}
	hdrLen := int(binary.BigEndian.Uint16(lenBytes))
	if hdrLen < 4 {
		return fmt.Errorf("vmess: invalid response header length %d", hdrLen)
	}

	respHdrKey := KDF(c.respKey[:], "AEAD Resp Header Key")[:16]
	respHdrIV := KDF(c.respBodyIV[:], "AEAD Resp Header IV")[:12]

	hdrBlock, err := aes.NewCipher(respHdrKey)
	if err != nil {
		return err
	}
	hdrGCM, err := cipher.NewGCM(hdrBlock)
	if err != nil {
		return err
	}

	encHdr := make([]byte, hdrLen+hdrGCM.Overhead())
	if _, err := io.ReadFull(c.Conn, encHdr); err != nil {
		return err
	}
	hdrPlain, err := hdrGCM.Open(nil, respHdrIV, encHdr, nil)
	if err != nil {
		return fmt.Errorf("vmess: decrypt response header: %w", err)
	}
	if len(hdrPlain) < 4 || hdrPlain[0] != c.respV {
		return errors.New("vmess: response header verification mismatch")
	}
	c.respParsed = true
	return nil
}

func (c *vmessConn) readChunkLocked() ([]byte, error) {
	if c.readEOF {
		return nil, io.EOF
	}
	if c.readErr != nil {
		return nil, c.readErr
	}
	if !c.respParsed {
		if err := c.readResponseHeader(); err != nil {
			c.readErr = err
			return nil, err
		}
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(c.Conn, lenBuf[:]); err != nil {
		return nil, err
	}
	chunkLen := int(binary.BigEndian.Uint16(lenBuf[:]))

	if c.security == secNone {
		if chunkLen == 0 {
			c.readEOF = true
			return nil, io.EOF
		}
		plain := make([]byte, chunkLen)
		if _, err := io.ReadFull(c.Conn, plain); err != nil {
			return nil, err
		}
		return plain, nil
	}

	overhead := c.readAEAD.Overhead()
	if chunkLen < overhead {
		c.readErr = fmt.Errorf("vmess: invalid AEAD chunk length %d", chunkLen)
		return nil, c.readErr
	}
	if c.readExhausted {
		c.readErr = errors.New("vmess: AEAD read nonce space exhausted")
		return nil, c.readErr
	}

	enc := make([]byte, chunkLen)
	if _, err := io.ReadFull(c.Conn, enc); err != nil {
		return nil, err
	}
	nonce := c.chunkNonce(c.respBodyIV, c.readCount)
	if c.readCount == 0xFFFF {
		c.readExhausted = true
	} else {
		c.readCount++
	}

	plain, err := c.readAEAD.Open(nil, nonce[:], enc, nil)
	if err != nil {
		c.readErr = fmt.Errorf("vmess: decrypt chunk: %w", err)
		return nil, c.readErr
	}
	if len(plain) == 0 {
		c.readEOF = true
		return nil, io.EOF
	}
	return plain, nil
}

func (c *vmessConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}

	plain, err := c.readChunkLocked()
	if err != nil {
		return 0, err
	}

	n := copy(p, plain)
	if n < len(plain) {
		c.readBuf.Write(plain[n:])
	}
	return n, nil
}

type vmessPacketConn struct {
	conn       *vmessConn
	targetAddr string
}

func (c *vmessPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.conn.readMu.Lock()
	plain, err := c.conn.readChunkLocked()
	c.conn.readMu.Unlock()
	if err != nil {
		return 0, nil, err
	}

	n := copy(p, plain)
	if len(plain) > len(p) {
		return n, protocols.TargetAddr(c.targetAddr), io.ErrShortBuffer
	}
	return n, protocols.TargetAddr(c.targetAddr), nil
}

func (c *vmessPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr != nil {
		if s := strings.TrimSpace(addr.String()); s != "" && !strings.EqualFold(s, c.targetAddr) {
			return 0, fmt.Errorf("vmess: connected UDP socket cannot write to %q (bound to %q)", s, c.targetAddr)
		}
	}
	if len(p) > maxChunkPlain {
		return 0, fmt.Errorf("vmess: UDP payload %d exceeds max chunk size %d", len(p), maxChunkPlain)
	}
	return c.conn.Write(p)
}

func (c *vmessPacketConn) Close() error                       { return c.conn.Close() }
func (c *vmessPacketConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *vmessPacketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *vmessPacketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *vmessPacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
