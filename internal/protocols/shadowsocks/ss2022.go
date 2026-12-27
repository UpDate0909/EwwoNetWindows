package shadowsocks

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"ewwonet/internal/protocols"
)

const (
	ss2022HeaderTypeClient byte = 0
	ss2022HeaderTypeServer byte = 1

	ss2022MaxPaddingLen    = 900
	ss2022MaxTimestampSkew = 30
	ss2022MaxReadChunkSize = 0xFFFF

	ss2022ContextSessionSubkey  = "shadowsocks 2022 session subkey"
	ss2022ContextIdentitySubkey = "shadowsocks 2022 identity subkey"
)

type ss2022CipherSpec struct {
	method   string
	keySize  int
	saltSize int
	isChaCha bool
	newAEAD  func(key []byte) (cipher.AEAD, error)
}

func isSS2022Method(method string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(method)), "2022-")
}

func lookupSS2022Cipher(method string) (ss2022CipherSpec, error) {
	lower := strings.ToLower(strings.TrimSpace(method))
	switch lower {
	case "2022-blake3-aes-128-gcm":
		return ss2022CipherSpec{
			method:   lower,
			keySize:  16,
			saltSize: 16,
			newAEAD:  newAESGCM,
		}, nil
	case "2022-blake3-aes-256-gcm":
		return ss2022CipherSpec{
			method:   lower,
			keySize:  32,
			saltSize: 32,
			newAEAD:  newAESGCM,
		}, nil
	case "2022-blake3-chacha20-poly1305":
		return ss2022CipherSpec{
			method:   lower,
			keySize:  32,
			saltSize: 32,
			isChaCha: true,
			newAEAD:  chacha20poly1305.New,
		}, nil
	default:
		return ss2022CipherSpec{}, fmt.Errorf("shadowsocks 2022: unsupported cipher %q", method)
	}
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func decodeSS2022PSKs(ep protocols.Endpoint, keySize int) ([][]byte, error) {
	secret := strings.TrimSpace(ep.Secret)
	if secret == "" {
		secret = strings.TrimSpace(ep.Password)
	}
	if secret == "" {
		return nil, errors.New("shadowsocks 2022: empty pre-shared key")
	}

	parts := strings.Split(secret, ":")
	keys := make([][]byte, 0, len(parts))
	for idx, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("shadowsocks 2022: empty PSK segment at index %d", idx)
		}
		raw, err := base64.StdEncoding.DecodeString(part)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(part)
		}
		if err != nil {
			return nil, fmt.Errorf("shadowsocks 2022: invalid base64 PSK at index %d: %w", idx, err)
		}
		if len(raw) != keySize {
			return nil, fmt.Errorf("shadowsocks 2022: invalid PSK length %d bytes at index %d, want %d", len(raw), idx, keySize)
		}
		keys = append(keys, raw)
	}
	return keys, nil
}

func deriveSS2022Key(contextStr string, psk, salt []byte, keySize int) []byte {
	mat := make([]byte, len(psk)+len(salt))
	copy(mat, psk)
	copy(mat[len(psk):], salt)
	return BLAKE3DeriveKey(contextStr, mat, keySize)
}

func ss2022RandomInt(maxExclusive int) (int, error) {
	if maxExclusive <= 1 {
		return 0, nil
	}
	var b [2]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return 0, err
	}
	return int(binary.BigEndian.Uint16(b[:])) % maxExclusive, nil
}

func checkSS2022Timestamp(ts uint64) error {
	nowUnix := time.Now().Unix()
	if nowUnix < 0 {
		nowUnix = 0
	}
	now := uint64(nowUnix)
	var delta uint64
	if now >= ts {
		delta = now - ts
	} else {
		delta = ts - now
	}
	if delta > ss2022MaxTimestampSkew {
		return fmt.Errorf("shadowsocks 2022: timestamp delta %ds exceeds %ds window", delta, ss2022MaxTimestampSkew)
	}
	return nil
}

func dialSS2022WithDialer(ctx context.Context, ep protocols.Endpoint, targetAddr string, dialer protocols.DialFunc) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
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
	spec, err := lookupSS2022Cipher(ep.Method)
	if err != nil {
		return nil, err
	}
	keys, err := decodeSS2022PSKs(ep, spec.keySize)
	if err != nil {
		return nil, err
	}
	addrHeader, err := protocols.EncodeSOCKS5Addr(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks 2022: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	rawConn, err := dialer(ctx, "tcp", ep.Address())
	if err != nil {
		return nil, fmt.Errorf("shadowsocks 2022: dial %s: %w", ep.Address(), err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	uPSK := keys[len(keys)-1]
	reqSalt := make([]byte, spec.saltSize)
	if _, err := io.ReadFull(rand.Reader, reqSalt); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("shadowsocks 2022: generate salt: %w", err)
	}

	var eihBytes []byte
	if !spec.isChaCha && len(keys) > 1 {
		eihBytes = make([]byte, 16*(len(keys)-1))
		for i := 0; i < len(keys)-1; i++ {
			idSubkey := deriveSS2022Key(ss2022ContextIdentitySubkey, keys[i], reqSalt, spec.keySize)
			nextHash := BLAKE3Sum256(keys[i+1])
			blk, cErr := aes.NewCipher(idSubkey)
			if cErr != nil {
				_ = rawConn.Close()
				return nil, fmt.Errorf("shadowsocks 2022: init EIH cipher: %w", cErr)
			}
			blk.Encrypt(eihBytes[16*i:16*(i+1)], nextHash[:16])
		}
	}

	reqSubkey := deriveSS2022Key(ss2022ContextSessionSubkey, uPSK, reqSalt, spec.keySize)
	writeAEAD, err := spec.newAEAD(reqSubkey)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("shadowsocks 2022: init write cipher: %w", err)
	}
	writeNonce := make([]byte, writeAEAD.NonceSize())

	padOffset, err := ss2022RandomInt(ss2022MaxPaddingLen)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("shadowsocks 2022: generate padding len: %w", err)
	}
	padLen := 1 + padOffset // Non-empty padding [1..900] when initial payload is empty.

	varHdr := make([]byte, len(addrHeader)+2+padLen)
	copy(varHdr, addrHeader)
	binary.BigEndian.PutUint16(varHdr[len(addrHeader):len(addrHeader)+2], uint16(padLen))
	if _, err := io.ReadFull(rand.Reader, varHdr[len(addrHeader)+2:]); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("shadowsocks 2022: generate padding: %w", err)
	}

	var fixedHdr [11]byte
	fixedHdr[0] = ss2022HeaderTypeClient
	binary.BigEndian.PutUint64(fixedHdr[1:9], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(fixedHdr[9:11], uint16(len(varHdr)))

	overhead := writeAEAD.Overhead()
	pkt := make([]byte, 0, len(reqSalt)+len(eihBytes)+len(fixedHdr)+overhead+len(varHdr)+overhead)
	pkt = append(pkt, reqSalt...)
	pkt = append(pkt, eihBytes...)
	pkt = writeAEAD.Seal(pkt, writeNonce, fixedHdr[:], nil)
	incrementNonce(writeNonce)
	pkt = writeAEAD.Seal(pkt, writeNonce, varHdr, nil)
	incrementNonce(writeNonce)

	if _, err := rawConn.Write(pkt); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("shadowsocks 2022: send request header: %w", err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	return &ss2022Conn{
		Conn:       rawConn,
		spec:       spec,
		uPSK:       append([]byte(nil), uPSK...),
		reqSalt:    reqSalt,
		writeAEAD:  writeAEAD,
		writeNonce: writeNonce,
	}, nil
}

type ss2022Conn struct {
	net.Conn
	spec    ss2022CipherSpec
	uPSK    []byte
	reqSalt []byte

	readMu    sync.Mutex
	readAEAD  cipher.AEAD
	readNonce []byte
	readBuf   bytes.Buffer
	readErr   error

	writeMu    sync.Mutex
	writeAEAD  cipher.AEAD
	writeNonce []byte
}

func (c *ss2022Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *ss2022Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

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

		out := make([]byte, 0, 2+overhead+chunkLen+overhead)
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

func (c *ss2022Conn) initReaderLocked() ([]byte, error) {
	respSalt := make([]byte, c.spec.saltSize)
	if _, err := io.ReadFull(c.Conn, respSalt); err != nil {
		return nil, err
	}
	respSubkey := deriveSS2022Key(ss2022ContextSessionSubkey, c.uPSK, respSalt, c.spec.keySize)
	aead, err := c.spec.newAEAD(respSubkey)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks 2022: init read cipher: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	overhead := aead.Overhead()

	fixedPlainLen := 1 + 8 + c.spec.saltSize + 2
	encFixed := make([]byte, fixedPlainLen+overhead)
	if _, err := io.ReadFull(c.Conn, encFixed); err != nil {
		return nil, err
	}
	fixedPlain, err := aead.Open(nil, nonce, encFixed, nil)
	if err != nil {
		c.readErr = fmt.Errorf("shadowsocks 2022: decrypt response header: %w", err)
		return nil, c.readErr
	}
	incrementNonce(nonce)

	if fixedPlain[0] != ss2022HeaderTypeServer {
		c.readErr = fmt.Errorf("shadowsocks 2022: invalid response header type %d", fixedPlain[0])
		return nil, c.readErr
	}
	ts := binary.BigEndian.Uint64(fixedPlain[1:9])
	if err := checkSS2022Timestamp(ts); err != nil {
		c.readErr = err
		return nil, c.readErr
	}
	echoedSalt := fixedPlain[9 : 9+c.spec.saltSize]
	if subtle.ConstantTimeCompare(echoedSalt, c.reqSalt) != 1 {
		c.readErr = errors.New("shadowsocks 2022: response request-salt mismatch")
		return nil, c.readErr
	}

	firstChunkLen := int(binary.BigEndian.Uint16(fixedPlain[9+c.spec.saltSize : 11+c.spec.saltSize]))
	if firstChunkLen == 0 || firstChunkLen > ss2022MaxReadChunkSize {
		c.readErr = fmt.Errorf("shadowsocks 2022: invalid initial response chunk length %d", firstChunkLen)
		return nil, c.readErr
	}

	encFirst := make([]byte, firstChunkLen+overhead)
	if _, err := io.ReadFull(c.Conn, encFirst); err != nil {
		return nil, err
	}
	firstPlain, err := aead.Open(nil, nonce, encFirst, nil)
	if err != nil {
		c.readErr = fmt.Errorf("shadowsocks 2022: decrypt initial response chunk: %w", err)
		return nil, c.readErr
	}
	incrementNonce(nonce)

	c.readAEAD = aead
	c.readNonce = nonce
	return firstPlain, nil
}

func (c *ss2022Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}
	if c.readErr != nil {
		return 0, c.readErr
	}

	var plain []byte
	if c.readAEAD == nil {
		var err error
		plain, err = c.initReaderLocked()
		if err != nil {
			return 0, err
		}
	} else {
		overhead := c.readAEAD.Overhead()
		encLen := make([]byte, 2+overhead)
		if _, err := io.ReadFull(c.Conn, encLen); err != nil {
			return 0, err
		}
		lenBuf, err := c.readAEAD.Open(nil, c.readNonce, encLen, nil)
		if err != nil {
			c.readErr = fmt.Errorf("shadowsocks 2022: decrypt chunk length: %w", err)
			return 0, c.readErr
		}
		incrementNonce(c.readNonce)

		payloadLen := int(binary.BigEndian.Uint16(lenBuf))
		if payloadLen == 0 || payloadLen > ss2022MaxReadChunkSize {
			c.readErr = fmt.Errorf("shadowsocks 2022: invalid payload chunk length %d", payloadLen)
			return 0, c.readErr
		}

		encPayload := make([]byte, payloadLen+overhead)
		if _, err := io.ReadFull(c.Conn, encPayload); err != nil {
			return 0, err
		}
		plain, err = c.readAEAD.Open(nil, c.readNonce, encPayload, nil)
		if err != nil {
			c.readErr = fmt.Errorf("shadowsocks 2022: decrypt payload: %w", err)
			return 0, c.readErr
		}
		incrementNonce(c.readNonce)
	}

	if len(plain) <= len(p) {
		copy(p, plain)
		return len(plain), nil
	}
	n := copy(p, plain)
	c.readBuf.Write(plain[n:])
	return n, nil
}

func dialSS2022PacketWithDialerAndListener(ctx context.Context, dialer protocols.DialFunc, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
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
	spec, err := lookupSS2022Cipher(ep.Method)
	if err != nil {
		return nil, err
	}
	keys, err := decodeSS2022PSKs(ep, spec.keySize)
	if err != nil {
		return nil, err
	}
	if _, _, err := protocols.ParseTargetAddr(targetAddr); err != nil {
		return nil, fmt.Errorf("shadowsocks 2022: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	remoteAddr, err := protocols.ResolveUDPAddrWithDialer(ctx, dialer, ep.Host, ep.Port)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks 2022: resolve %s: %w", ep.Address(), err)
	}
	udpNet := "udp"
	if remoteAddr.IP != nil && remoteAddr.IP.To4() != nil {
		udpNet = "udp4"
	}
	udpConn, err := listenPacket(ctx, udpNet)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks 2022: listen local UDP: %w", err)
	}

	var sessionID [8]byte
	if _, err := io.ReadFull(rand.Reader, sessionID[:]); err != nil {
		_ = udpConn.Close()
		return nil, fmt.Errorf("shadowsocks 2022: generate UDP session ID: %w", err)
	}

	uPSK := keys[len(keys)-1]
	pc := &ss2022PacketConn{
		udpConn:       udpConn,
		remoteAddr:    remoteAddr,
		spec:          spec,
		uPSK:          append([]byte(nil), uPSK...),
		sessionID:     sessionID,
		defaultTarget: targetAddr,
		serverSessions: make(map[[8]byte]*ss2022UDPRxSession),
	}

	if spec.isChaCha {
		xAEAD, cErr := chacha20poly1305.NewX(uPSK)
		if cErr != nil {
			_ = udpConn.Close()
			return nil, fmt.Errorf("shadowsocks 2022: init XChaCha20-Poly1305: %w", cErr)
		}
		pc.xchacha = xAEAD
	} else {
		hdrEnc, cErr := aes.NewCipher(keys[0])
		if cErr != nil {
			_ = udpConn.Close()
			return nil, fmt.Errorf("shadowsocks 2022: init UDP header cipher: %w", cErr)
		}
		hdrDec, cErr := aes.NewCipher(uPSK)
		if cErr != nil {
			_ = udpConn.Close()
			return nil, fmt.Errorf("shadowsocks 2022: init UDP response header cipher: %w", cErr)
		}
		writeSubkey := deriveSS2022Key(ss2022ContextSessionSubkey, uPSK, sessionID[:], spec.keySize)
		writeAEAD, cErr := spec.newAEAD(writeSubkey)
		if cErr != nil {
			_ = udpConn.Close()
			return nil, fmt.Errorf("shadowsocks 2022: init UDP body cipher: %w", cErr)
		}
		pc.hdrEncCipher = hdrEnc
		pc.hdrDecCipher = hdrDec
		pc.writeAEAD = writeAEAD

		if len(keys) > 1 {
			pc.eihCiphers = make([]cipher.Block, len(keys)-1)
			pc.eihNextHashes = make([][16]byte, len(keys)-1)
			for i := 0; i < len(keys)-1; i++ {
				blk, bErr := aes.NewCipher(keys[i])
				if bErr != nil {
					_ = udpConn.Close()
					return nil, fmt.Errorf("shadowsocks 2022: init UDP EIH cipher: %w", bErr)
				}
				pc.eihCiphers[i] = blk
				sum := BLAKE3Sum256(keys[i+1])
				copy(pc.eihNextHashes[i][:], sum[:16])
			}
		}
	}

	return pc, nil
}

type ss2022UDPRxSession struct {
	aead      cipher.AEAD
	hasSeen   bool
	maxPktID  uint64
	window    uint64
	lastUsed  time.Time
}

func (s *ss2022UDPRxSession) checkAndAccept(pktID uint64) bool {
	if !s.hasSeen {
		return true
	}
	if pktID > s.maxPktID {
		return true
	}
	diff := s.maxPktID - pktID
	if diff >= 64 {
		return false
	}
	return (s.window & (uint64(1) << diff)) == 0
}

func (s *ss2022UDPRxSession) markAccepted(pktID uint64) {
	if !s.hasSeen {
		s.hasSeen = true
		s.maxPktID = pktID
		s.window = 1
		return
	}
	if pktID > s.maxPktID {
		shift := pktID - s.maxPktID
		if shift >= 64 {
			s.window = 1
		} else {
			s.window = (s.window << shift) | 1
		}
		s.maxPktID = pktID
		return
	}
	diff := s.maxPktID - pktID
	if diff < 64 {
		s.window |= uint64(1) << diff
	}
}

type ss2022PacketConn struct {
	udpConn       net.PacketConn
	remoteAddr    *net.UDPAddr
	spec          ss2022CipherSpec
	uPSK          []byte
	sessionID     [8]byte
	nextPacketID  atomic.Uint64
	defaultTarget string

	hdrEncCipher  cipher.Block
	hdrDecCipher  cipher.Block
	writeAEAD     cipher.AEAD
	eihCiphers    []cipher.Block
	eihNextHashes [][16]byte
	xchacha       cipher.AEAD

	rxMu           sync.Mutex
	serverSessions map[[8]byte]*ss2022UDPRxSession
}

func (c *ss2022PacketConn) getOrCreateRxSession(srvSessionID [8]byte) (*ss2022UDPRxSession, error) {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()

	if s, ok := c.serverSessions[srvSessionID]; ok {
		s.lastUsed = time.Now()
		return s, nil
	}
	if len(c.serverSessions) >= 64 {
		var oldestKey [8]byte
		var oldestTime time.Time
		first := true
		for k, v := range c.serverSessions {
			if first || v.lastUsed.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.lastUsed
				first = false
			}
		}
		delete(c.serverSessions, oldestKey)
	}

	var aead cipher.AEAD
	if !c.spec.isChaCha {
		subkey := deriveSS2022Key(ss2022ContextSessionSubkey, c.uPSK, srvSessionID[:], c.spec.keySize)
		var err error
		aead, err = c.spec.newAEAD(subkey)
		if err != nil {
			return nil, err
		}
	}
	s := &ss2022UDPRxSession{
		aead:     aead,
		lastUsed: time.Now(),
	}
	c.serverSessions[srvSessionID] = s
	return s, nil
}

func (c *ss2022PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	dst := c.defaultTarget
	if addr != nil {
		if s := strings.TrimSpace(addr.String()); s != "" {
			dst = s
		}
	}
	addrBytes, err := protocols.EncodeSOCKS5Addr(dst)
	if err != nil {
		return 0, fmt.Errorf("shadowsocks 2022: %w", err)
	}

	padLen := 0
	if len(p) == 0 {
		r, rErr := ss2022RandomInt(16)
		if rErr != nil {
			return 0, rErr
		}
		padLen = 1 + r
	} else if len(p) <= 1200 {
		r, rErr := ss2022RandomInt(17)
		if rErr != nil {
			return 0, rErr
		}
		padLen = r
	}

	pktID := c.nextPacketID.Add(1) - 1
	ts := uint64(time.Now().Unix())

	if c.spec.isChaCha {
		var nonce [chacha20poly1305.NonceSizeX]byte
		if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
			return 0, fmt.Errorf("shadowsocks 2022: generate UDP nonce: %w", err)
		}

		plain := make([]byte, 8+8+1+8+2+padLen+len(addrBytes)+len(p))
		copy(plain[0:8], c.sessionID[:])
		binary.BigEndian.PutUint64(plain[8:16], pktID)
		plain[16] = ss2022HeaderTypeClient
		binary.BigEndian.PutUint64(plain[17:25], ts)
		binary.BigEndian.PutUint16(plain[25:27], uint16(padLen))
		if padLen > 0 {
			if _, err := io.ReadFull(rand.Reader, plain[27:27+padLen]); err != nil {
				return 0, err
			}
		}
		copy(plain[27+padLen:], addrBytes)
		copy(plain[27+padLen+len(addrBytes):], p)

		out := make([]byte, len(nonce), len(nonce)+len(plain)+c.xchacha.Overhead())
		copy(out, nonce[:])
		out = c.xchacha.Seal(out, nonce[:], plain, nil)

		if _, err := c.udpConn.WriteTo(out, c.remoteAddr); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	var plainHdr [16]byte
	copy(plainHdr[0:8], c.sessionID[:])
	binary.BigEndian.PutUint64(plainHdr[8:16], pktID)

	var nonce [12]byte
	copy(nonce[:], plainHdr[4:16])

	bodyPlain := make([]byte, 1+8+2+padLen+len(addrBytes)+len(p))
	bodyPlain[0] = ss2022HeaderTypeClient
	binary.BigEndian.PutUint64(bodyPlain[1:9], ts)
	binary.BigEndian.PutUint16(bodyPlain[9:11], uint16(padLen))
	if padLen > 0 {
		if _, err := io.ReadFull(rand.Reader, bodyPlain[11:11+padLen]); err != nil {
			return 0, err
		}
	}
	copy(bodyPlain[11+padLen:], addrBytes)
	copy(bodyPlain[11+padLen+len(addrBytes):], p)

	eihLen := 16 * len(c.eihCiphers)
	out := make([]byte, 16+eihLen, 16+eihLen+len(bodyPlain)+c.writeAEAD.Overhead())
	c.hdrEncCipher.Encrypt(out[0:16], plainHdr[:])
	for i, blk := range c.eihCiphers {
		var eihPlain [16]byte
		for j := 0; j < 16; j++ {
			eihPlain[j] = c.eihNextHashes[i][j] ^ plainHdr[j]
		}
		blk.Encrypt(out[16+16*i:16+16*(i+1)], eihPlain[:])
	}
	out = c.writeAEAD.Seal(out, nonce[:], bodyPlain, nil)

	if _, err := c.udpConn.WriteTo(out, c.remoteAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *ss2022PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := ssUDPPool.Get().(*[]byte)
	raw := *bufPtr
	defer ssUDPPool.Put(bufPtr)

	for {
		n, _, err := c.udpConn.ReadFrom(raw)
		if err != nil {
			return 0, nil, err
		}

		if c.spec.isChaCha {
			if n < chacha20poly1305.NonceSizeX+c.xchacha.Overhead()+8+8+1+8+8+2+7 {
				continue
			}
			nonce := raw[:chacha20poly1305.NonceSizeX]
			plain, oErr := c.xchacha.Open(nil, nonce, raw[chacha20poly1305.NonceSizeX:n], nil)
			if oErr != nil || len(plain) < 8+8+1+8+8+2+7 {
				continue
			}

			var srvSessionID [8]byte
			copy(srvSessionID[:], plain[0:8])
			srvPktID := binary.BigEndian.Uint64(plain[8:16])

			if plain[16] != ss2022HeaderTypeServer {
				continue
			}
			ts := binary.BigEndian.Uint64(plain[17:25])
			if checkSS2022Timestamp(ts) != nil {
				continue
			}
			if subtle.ConstantTimeCompare(plain[25:33], c.sessionID[:]) != 1 {
				continue
			}

			padLen := int(binary.BigEndian.Uint16(plain[33:35]))
			addrStart := 35 + padLen
			if addrStart >= len(plain) {
				continue
			}
			srcAddr, consumed, aErr := protocols.DecodeSOCKS5Addr(plain[addrStart:])
			if aErr != nil {
				continue
			}

			sess, sErr := c.getOrCreateRxSession(srvSessionID)
			if sErr != nil {
				continue
			}
			c.rxMu.Lock()
			if !sess.checkAndAccept(srvPktID) {
				c.rxMu.Unlock()
				continue
			}
			sess.markAccepted(srvPktID)
			c.rxMu.Unlock()

			payload := plain[addrStart+consumed:]
			copied := copy(p, payload)
			if len(payload) > len(p) {
				return copied, protocols.TargetAddr(srcAddr), io.ErrShortBuffer
			}
			return copied, protocols.TargetAddr(srcAddr), nil
		}

		// AES-128-GCM / AES-256-GCM UDP response packet
		if n < 16+16+1+8+8+2+7 {
			continue
		}
		var plainHdr [16]byte
		c.hdrDecCipher.Decrypt(plainHdr[:], raw[0:16])

		var srvSessionID [8]byte
		copy(srvSessionID[:], plainHdr[0:8])
		srvPktID := binary.BigEndian.Uint64(plainHdr[8:16])
		nonce := plainHdr[4:16]

		sess, sErr := c.getOrCreateRxSession(srvSessionID)
		if sErr != nil || sess.aead == nil {
			continue
		}
		if n < 16+sess.aead.Overhead()+1+8+8+2+7 {
			continue
		}
		body, oErr := sess.aead.Open(nil, nonce, raw[16:n], nil)
		if oErr != nil || len(body) < 1+8+8+2+7 {
			continue
		}
		if body[0] != ss2022HeaderTypeServer {
			continue
		}
		ts := binary.BigEndian.Uint64(body[1:9])
		if checkSS2022Timestamp(ts) != nil {
			continue
		}
		if subtle.ConstantTimeCompare(body[9:17], c.sessionID[:]) != 1 {
			continue
		}

		padLen := int(binary.BigEndian.Uint16(body[17:19]))
		addrStart := 19 + padLen
		if addrStart >= len(body) {
			continue
		}
		srcAddr, consumed, aErr := protocols.DecodeSOCKS5Addr(body[addrStart:])
		if aErr != nil {
			continue
		}

		c.rxMu.Lock()
		if !sess.checkAndAccept(srvPktID) {
			c.rxMu.Unlock()
			continue
		}
		sess.markAccepted(srvPktID)
		c.rxMu.Unlock()

		payload := body[addrStart+consumed:]
		copied := copy(p, payload)
		if len(payload) > len(p) {
			return copied, protocols.TargetAddr(srcAddr), io.ErrShortBuffer
		}
		return copied, protocols.TargetAddr(srcAddr), nil
	}
}

func (c *ss2022PacketConn) Close() error                       { return c.udpConn.Close() }
func (c *ss2022PacketConn) LocalAddr() net.Addr                { return c.udpConn.LocalAddr() }
func (c *ss2022PacketConn) SetDeadline(t time.Time) error      { return c.udpConn.SetDeadline(t) }
func (c *ss2022PacketConn) SetReadDeadline(t time.Time) error  { return c.udpConn.SetReadDeadline(t) }
func (c *ss2022PacketConn) SetWriteDeadline(t time.Time) error { return c.udpConn.SetWriteDeadline(t) }
