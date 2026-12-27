package vless

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"

	"ewwonet/internal/protocols"
)

const (
	CmdTCP byte = 0x01
	CmdUDP byte = 0x02
)

// ParseUUID parses a standard 36-char or 32-hex-char UUID into 16 bytes.
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("vless: invalid UUID length (%q)", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("vless: invalid UUID hex (%q): %w", s, err)
	}
	copy(out[:], b)
	return out, nil
}

// ParsePublicKey validates and parses a 32-byte X25519 Reality public key (base64url).
func ParsePublicKey(s string) (*ecdh.PublicKey, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(s), "=")
	if trimmed == "" {
		return nil, errors.New("vless: empty Reality public key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("vless: invalid Reality public key encoding: %w", err)
		}
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("vless: Reality public key must be 32 bytes, got %d", len(raw))
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("vless: invalid X25519 public key: %w", err)
	}
	return pub, nil
}

// ParseShortID validates and decodes a Reality hex shortId (0..8 bytes).
func ParseShortID(s string) ([8]byte, error) {
	var out [8]byte
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return out, nil
	}
	if len(trimmed)%2 != 0 || len(trimmed) > 16 {
		return out, fmt.Errorf("vless: invalid Reality shortId %q", s)
	}
	b, err := hex.DecodeString(trimmed)
	if err != nil {
		return out, fmt.Errorf("vless: invalid Reality shortId hex: %w", err)
	}
	copy(out[:], b)
	return out, nil
}

// EncodeHeader builds a VLESS v0 request header without Addons:
// [0x00][UUID(16)][AddonsLen(1)=0][CMD(1)][Port(2)][ATYP(1)][Addr].
// Note VLESS ATYP: 0x01=IPv4, 0x02=Domain, 0x03=IPv6.
func EncodeHeader(uuid [16]byte, cmd byte, targetAddr string) ([]byte, error) {
	return EncodeHeaderWithFlow(uuid, "", cmd, targetAddr)
}

// EncodeHeaderWithFlow builds a VLESS v0 request header with optional protobuf Addons.Flow
// (field 1 string: [0x0A][len(flow)][flow...]) required by xtls-rprx-vision servers.
func EncodeHeaderWithFlow(uuid [16]byte, flow string, cmd byte, targetAddr string) ([]byte, error) {
	host, port, err := protocols.ParseTargetAddr(targetAddr)
	if err != nil {
		return nil, err
	}

	flow = strings.TrimSpace(flow)
	var addons []byte
	if flow != "" {
		if len(flow) > 120 {
			return nil, fmt.Errorf("vless: flow name too long (%d bytes)", len(flow))
		}
		addons = make([]byte, 0, 2+len(flow))
		addons = append(addons, 0x0A, byte(len(flow)))
		addons = append(addons, flow...)
	}

	hdr := make([]byte, 0, 1+16+1+len(addons)+1+2+1+len(host))
	hdr = append(hdr, 0x00) // Version 0
	hdr = append(hdr, uuid[:]...)
	hdr = append(hdr, byte(len(addons)))
	if len(addons) > 0 {
		hdr = append(hdr, addons...)
	}
	hdr = append(hdr, cmd)

	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	hdr = append(hdr, portBuf[:]...)

	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			hdr = append(hdr, 0x01)
			hdr = append(hdr, ip4...)
		} else if ip16 := ip.To16(); ip16 != nil {
			hdr = append(hdr, 0x03)
			hdr = append(hdr, ip16...)
		} else {
			return nil, fmt.Errorf("vless: invalid IP %q", host)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("vless: invalid domain length for %q", host)
		}
		hdr = append(hdr, 0x02, byte(len(host)))
		hdr = append(hdr, host...)
	}
	return hdr, nil
}

// ClientHelloID maps a fingerprint name to a uTLS ClientHelloID.
func ClientHelloID(fp string) utls.ClientHelloID {
	return protocols.ResolveClientHelloID(fp)
}

// Dial connects to targetAddr through a VLESS v0 endpoint.
func Dial(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	return DialWithDialer(ctx, ep, targetAddr, protocols.DefaultDialer)
}

// DialWithDialer connects to targetAddr through a VLESS v0 endpoint using dialer.
func DialWithDialer(ctx context.Context, ep protocols.Endpoint, targetAddr string, dialer protocols.DialFunc) (net.Conn, error) {
	conn, err := dialWithCmd(ctx, dialer, ep, CmdTCP, targetAddr)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// DialPacket opens a VLESS v0 UDP-over-stream PacketConn to targetAddr.
func DialPacket(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	return DialPacketWithDialer(ctx, protocols.DefaultDialer, ep, targetAddr)
}

// DialPacketWithDialer opens a VLESS v0 UDP-over-stream PacketConn to targetAddr using dialer.
func DialPacketWithDialer(ctx context.Context, dialer protocols.DialFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	vc, err := dialWithCmd(ctx, dialer, ep, CmdUDP, targetAddr)
	if err != nil {
		return nil, err
	}
	return &vlessPacketConn{
		conn:       vc,
		targetAddr: targetAddr,
	}, nil
}

func dialWithCmd(ctx context.Context, dialer protocols.DialFunc, ep protocols.Endpoint, cmd byte, targetAddr string) (*vlessConn, error) {
	if dialer == nil {
		dialer = protocols.DefaultDialer
	}
	if ep.Host == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, fmt.Errorf("vless: invalid endpoint %s:%d", ep.Host, ep.Port)
	}
	uuid, err := ParseUUID(ep.Secret)
	if err != nil {
		return nil, err
	}

	// Validate transport and security before dialing.
	sec := strings.ToLower(strings.TrimSpace(ep.Security))
	switch sec {
	case "", "none", "tls", "reality":
	default:
		return nil, fmt.Errorf("vless: unsupported security %q", ep.Security)
	}
	isReality := sec == "reality" || (sec == "" && strings.TrimSpace(ep.PublicKey) != "")
	transport := strings.ToLower(strings.TrimSpace(ep.Transport))
	switch transport {
	case "", "tcp", "raw", "ws", "httpupgrade", "grpc", "xhttp", "splithttp":
	default:
		return nil, fmt.Errorf("vless: unsupported transport %q", ep.Transport)
	}
	isTCPTransport := transport == "" || transport == "tcp" || transport == "raw"
	flowLower := strings.ToLower(strings.TrimSpace(ep.Flow))
	useVision := cmd == CmdTCP && isTCPTransport && (sec == "tls" || isReality) && strings.HasPrefix(flowLower, "xtls-rprx-vision")
	wireFlow := ""
	if useVision {
		wireFlow = "xtls-rprx-vision"
	}

	reqHeader, err := EncodeHeaderWithFlow(uuid, wireFlow, cmd, targetAddr)
	if err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}

	var serverPubKey *ecdh.PublicKey
	var shortID [8]byte
	if isReality {
		serverPubKey, err = ParsePublicKey(ep.PublicKey)
		if err != nil {
			return nil, err
		}
		shortID, err = ParseShortID(ep.ShortID)
		if err != nil {
			return nil, err
		}
	}

	var conn net.Conn
	switch transport {
	case "grpc":
		conn, err = dialGRPC(ctx, dialer, ep, sec, isReality, serverPubKey, shortID)
		if err != nil {
			return nil, err
		}
	case "xhttp", "splithttp":
		conn, err = dialXHTTP(ctx, dialer, ep, sec, isReality, serverPubKey, shortID)
		if err != nil {
			return nil, err
		}
	default:
		rawConn, dialErr := dialer(ctx, "tcp", ep.Address())
		if dialErr != nil {
			return nil, fmt.Errorf("vless: dial %s: %w", ep.Address(), dialErr)
		}

		conn = rawConn
		if isReality {
			var realityALPN []string
			if transport == "httpupgrade" {
				realityALPN = []string{"http/1.1"}
			}
			uConn, rErr := dialRealityWithALPN(ctx, rawConn, ep, serverPubKey, shortID, realityALPN)
			if rErr != nil {
				_ = rawConn.Close()
				return nil, rErr
			}
			conn = uConn
		} else if sec == "tls" {
			alpn := ep.ALPN
			if transport == "ws" || transport == "httpupgrade" {
				alpn = []string{"http/1.1"}
			}
			uConn, tlsErr := protocols.DialUTLS(ctx, rawConn, ep.EffectiveSNI(), ep.Insecure, alpn, ClientHelloID(ep.Fingerprint))
			if tlsErr != nil {
				_ = rawConn.Close()
				return nil, fmt.Errorf("vless: tls handshake: %w", tlsErr)
			}
			conn = uConn
		}

		if transport == "ws" {
			wsConn, wsErr := protocols.WSUpgrade(ctx, conn, ep.EffectiveHostHeader(), ep.Path)
			if wsErr != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("vless: %w", wsErr)
			}
			conn = wsConn
		} else if transport == "httpupgrade" {
			huConn, huErr := dialHTTPUpgrade(ctx, conn, ep)
			if huErr != nil {
				_ = conn.Close()
				return nil, huErr
			}
			conn = huConn
		}
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(reqHeader); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("vless: write header: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})

	return &vlessConn{
		Conn:                 conn,
		uuid:                 uuid,
		visionWriteActive:    useVision,
		visionReadActive:     useVision,
		writeNeedsUUID:       useVision,
		readNeedsUUID:        useVision,
		writeTLSFilterRemain: 6,
	}, nil
}

// ExtractRealityX25519Key extracts the TLS 1.3 X25519 private key from uConn's
// built handshake state. In utls v1.8+, browser presets populate
// State13.KeyShareKeys.Ecdhe / MlkemEcdhe while leaving deprecated State13.EcdheKey nil.
func ExtractRealityX25519Key(uConn *utls.UConn) (*ecdh.PrivateKey, error) {
	if uConn == nil {
		return nil, errors.New("vless reality: handshake state is nil")
	}
	s13 := uConn.HandshakeState.State13
	if s13.KeyShareKeys != nil {
		if k := s13.KeyShareKeys.Ecdhe; k != nil && k.Curve() == ecdh.X25519() {
			return k, nil
		}
		if k := s13.KeyShareKeys.MlkemEcdhe; k != nil && k.Curve() == ecdh.X25519() {
			return k, nil
		}
	}
	if k := s13.EcdheKey; k != nil && k.Curve() == ecdh.X25519() {
		return k, nil
	}
	return nil, errors.New("vless reality: fingerprint lacks TLS 1.3 X25519 key share")
}

func dialReality(ctx context.Context, rawConn net.Conn, ep protocols.Endpoint, serverPubKey *ecdh.PublicKey, shortID [8]byte) (net.Conn, error) {
	return dialRealityWithALPN(ctx, rawConn, ep, serverPubKey, shortID, nil)
}

func applyRealityALPN(uConn *utls.UConn, alpn []string) error {
	wantH2 := false
	for _, p := range alpn {
		if p == "h2" {
			wantH2 = true
			break
		}
	}
	hasALPN := false
	filtered := make([]utls.TLSExtension, 0, len(uConn.Extensions))
	for _, ext := range uConn.Extensions {
		switch e := ext.(type) {
		case *utls.ALPNExtension:
			e.AlpnProtocols = append([]string(nil), alpn...)
			hasALPN = true
			filtered = append(filtered, e)
		case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
			if wantH2 {
				filtered = append(filtered, ext)
			}
		default:
			filtered = append(filtered, ext)
		}
	}
	if !hasALPN {
		return errors.New("vless reality: utls preset missing ALPN extension")
	}
	uConn.Extensions = filtered
	return uConn.ApplyConfig()
}

func dialRealityWithALPN(ctx context.Context, rawConn net.Conn, ep protocols.Endpoint, serverPubKey *ecdh.PublicKey, shortID [8]byte, alpn []string) (*utls.UConn, error) {
	var authKey []byte
	tlsCfg := &utls.Config{
		ServerName:             ep.EffectiveSNI(),
		NextProtos:             append([]string(nil), alpn...),
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("vless reality: server sent no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("vless reality: parse certificate: %w", err)
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return errors.New("vless reality: server certificate is not Ed25519 (possible fallback)")
			}
			mac := hmac.New(sha512.New, authKey)
			mac.Write(pub)
			if !hmac.Equal(mac.Sum(nil), cert.Signature) {
				return errors.New("vless reality: server HMAC verification failed")
			}
			return nil
		},
	}

	fpID := ClientHelloID(ep.Fingerprint)
	if fpID == utls.HelloGolang {
		// Reality seals auth payload into a uTLS-marshaled ClientHello with populated Extensions;
		// HelloGolang skips uTLS extension marshaling, so map it safely to HelloChrome_Auto.
		fpID = utls.HelloChrome_Auto
	}
	uConn := utls.UClient(rawConn, tlsCfg, fpID)
	if err := uConn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("vless reality: build handshake state: %w", err)
	}

	ecdheKey, err := ExtractRealityX25519Key(uConn)
	if err != nil {
		uConn = utls.UClient(rawConn, tlsCfg, utls.HelloChrome_Auto)
		if buildErr := uConn.BuildHandshakeState(); buildErr != nil {
			return nil, fmt.Errorf("vless reality: build handshake state: %w", buildErr)
		}
		ecdheKey, err = ExtractRealityX25519Key(uConn)
		if err != nil {
			return nil, err
		}
	}

	if len(alpn) > 0 {
		if alpnErr := applyRealityALPN(uConn, alpn); alpnErr != nil {
			uConn = utls.UClient(rawConn, tlsCfg, utls.HelloChrome_Auto)
			if buildErr := uConn.BuildHandshakeState(); buildErr != nil {
				return nil, fmt.Errorf("vless reality: build handshake state: %w", buildErr)
			}
			ecdheKey, err = ExtractRealityX25519Key(uConn)
			if err != nil {
				return nil, err
			}
			if alpnErr = applyRealityALPN(uConn, alpn); alpnErr != nil {
				return nil, alpnErr
			}
		}
	}

	hello := uConn.HandshakeState.Hello
	if hello == nil || len(hello.Random) < 32 {
		return nil, errors.New("vless reality: invalid ClientHello random length")
	}

	sharedSecret, err := ecdheKey.ECDH(serverPubKey)
	if err != nil {
		return nil, fmt.Errorf("vless reality: ECDH key agreement failed: %w", err)
	}

	authKey = make([]byte, 32)
	kdfReader := hkdf.New(sha256.New, sharedSecret, hello.Random[:20], []byte("REALITY"))
	if _, err := io.ReadFull(kdfReader, authKey); err != nil {
		return nil, fmt.Errorf("vless reality: HKDF failed: %w", err)
	}

	hello.SessionId = make([]byte, 32)
	if err := uConn.MarshalClientHelloNoECH(); err != nil {
		return nil, fmt.Errorf("vless reality: marshal ClientHello: %w", err)
	}
	if len(hello.Raw) < 39+32 {
		return nil, fmt.Errorf("vless reality: unexpected ClientHello raw length %d", len(hello.Raw))
	}

	var plain [16]byte
	plain[0] = 1
	plain[1] = 8
	plain[2] = 0
	plain[3] = 0
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], shortID[:])

	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, fmt.Errorf("vless reality: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vless reality: aes-gcm: %w", err)
	}

	sealed := gcm.Seal(hello.SessionId[:0], hello.Random[20:32], plain[:], hello.Raw)
	if len(sealed) != 32 {
		return nil, fmt.Errorf("vless reality: unexpected sealed SessionId length %d", len(sealed))
	}
	copy(hello.Raw[39:], hello.SessionId)

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("vless reality: tls handshake: %w", err)
	}
	return uConn, nil
}

const (
	visionCmdContinue byte = 0x00
	visionCmdEnd      byte = 0x01
	visionCmdDirect   byte = 0x02
	visionMaxChunk         = 4096
)

type vlessConn struct {
	net.Conn
	uuid [16]byte

	readMu           sync.Mutex
	respConsumed     bool
	visionReadActive bool
	readNeedsUUID    bool
	readBuf          []byte

	writeMu              sync.Mutex
	visionWriteActive    bool
	writeNeedsUUID       bool
	writeSawTLS          bool
	writeTLSFilterRemain int
	writeTLSRecordRemain int
	writeTLSRecordType   byte
}

func (c *vlessConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *vlessConn) consumeResponseHeaderLocked() error {
	if c.respConsumed {
		return nil
	}
	var respHdr [2]byte
	if _, err := io.ReadFull(c.Conn, respHdr[:]); err != nil {
		return err
	}
	if respHdr[0] != 0x00 {
		return fmt.Errorf("vless: unexpected response version 0x%02x", respHdr[0])
	}
	if respHdr[1] > 0 {
		if _, err := io.CopyN(io.Discard, c.Conn, int64(respHdr[1])); err != nil {
			return err
		}
	}
	c.respConsumed = true
	return nil
}

func (c *vlessConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	if err := c.consumeResponseHeaderLocked(); err != nil {
		c.readMu.Unlock()
		return 0, err
	}
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		if len(c.readBuf) == 0 {
			c.readBuf = nil
		}
		c.readMu.Unlock()
		return n, nil
	}
	if !c.visionReadActive {
		c.readMu.Unlock()
		return c.Conn.Read(p)
	}

	for {
		if c.readNeedsUUID {
			var peerUUID [16]byte
			readSoFar := 0
			for readSoFar < 16 {
				rn, rErr := c.Conn.Read(peerUUID[readSoFar:])
				if rn > 0 {
					readSoFar += rn
					if !bytes.Equal(peerUUID[:readSoFar], c.uuid[:readSoFar]) {
						// Immediate fallback on first mismatching byte so short non-Vision replies never hang.
						c.readNeedsUUID = false
						c.visionReadActive = false
						n := copy(p, peerUUID[:readSoFar])
						if n < readSoFar {
							c.readBuf = append([]byte(nil), peerUUID[n:readSoFar]...)
						}
						c.readMu.Unlock()
						return n, nil
					}
				}
				if rErr != nil {
					c.readNeedsUUID = false
					c.visionReadActive = false
					if readSoFar > 0 {
						n := copy(p, peerUUID[:readSoFar])
						if n < readSoFar {
							c.readBuf = append([]byte(nil), peerUUID[n:readSoFar]...)
						}
						c.readMu.Unlock()
						return n, nil
					}
					c.readMu.Unlock()
					return 0, rErr
				}
			}
			c.readNeedsUUID = false
		}

		var blockHdr [5]byte
		if _, err := io.ReadFull(c.Conn, blockHdr[:]); err != nil {
			c.readMu.Unlock()
			return 0, err
		}
		cmd := blockHdr[0]
		contentLen := int(binary.BigEndian.Uint16(blockHdr[1:3]))
		padLen := int(binary.BigEndian.Uint16(blockHdr[3:5]))

		var content []byte
		if contentLen > 0 {
			content = make([]byte, contentLen)
			if _, err := io.ReadFull(c.Conn, content); err != nil {
				c.readMu.Unlock()
				return 0, err
			}
		}
		if padLen > 0 {
			if _, err := io.CopyN(io.Discard, c.Conn, int64(padLen)); err != nil {
				c.readMu.Unlock()
				return 0, err
			}
		}

		switch cmd {
		case visionCmdContinue:
			// Stay in Vision unpadding mode.
		case visionCmdEnd, visionCmdDirect:
			c.visionReadActive = false
		default:
			c.readMu.Unlock()
			return 0, fmt.Errorf("vless vision: unknown block command 0x%02x", cmd)
		}

		if len(content) > 0 {
			n := copy(p, content)
			if n < len(content) {
				c.readBuf = append([]byte(nil), content[n:]...)
			}
			c.readMu.Unlock()
			return n, nil
		}
		if !c.visionReadActive {
			c.readMu.Unlock()
			return c.Conn.Read(p)
		}
	}
}

func (c *vlessConn) inspectVisionTLSRecordsLocked(p []byte) (sawHandshake bool, sawAppData bool) {
	pos := 0
	if c.writeTLSRecordRemain > 0 {
		if len(p) < c.writeTLSRecordRemain {
			c.writeTLSRecordRemain -= len(p)
			if c.writeTLSRecordType == 0x16 {
				sawHandshake = true
			}
			return sawHandshake, false
		}
		pos = c.writeTLSRecordRemain
		c.writeTLSRecordRemain = 0
		if c.writeTLSRecordType == 0x16 {
			sawHandshake = true
		} else if c.writeTLSRecordType == 0x17 {
			sawAppData = true
		}
		c.writeTLSRecordType = 0
	}

	for pos+5 <= len(p) {
		recType := p[pos]
		if recType < 0x14 || recType > 0x17 || p[pos+1] != 0x03 || p[pos+2] > 0x04 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(p[pos+3 : pos+5]))
		if recLen > 18432 {
			break
		}
		if pos+5+recLen > len(p) {
			if recType == 0x16 {
				sawHandshake = true
			}
			c.writeTLSRecordType = recType
			c.writeTLSRecordRemain = (pos + 5 + recLen) - len(p)
			break
		}
		if recType == 0x16 {
			sawHandshake = true
		} else if recType == 0x17 {
			sawAppData = true
		}
		pos += 5 + recLen
	}
	return sawHandshake, sawAppData
}

func visionPadLen(contentLen int, cmd byte) int {
	var b [1]byte
	_, _ = rand.Read(b[:])
	r := int(b[0])
	if cmd == visionCmdContinue && contentLen < 900 {
		return (900 - contentLen) + (r % 64)
	}
	return 32 + (r % 64)
}

func (c *vlessConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	if !c.visionWriteActive {
		c.writeMu.Unlock()
		return c.Conn.Write(p)
	}
	defer c.writeMu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}

	sawHandshake, sawAppData := c.inspectVisionTLSRecordsLocked(p)
	if sawHandshake {
		c.writeSawTLS = true
	}
	if c.writeTLSFilterRemain > 0 {
		c.writeTLSFilterRemain--
	}

	finalCmd := visionCmdContinue
	if c.writeSawTLS && sawAppData {
		finalCmd = visionCmdDirect
	} else if !c.writeSawTLS && !sawHandshake && !sawAppData && c.writeTLSFilterRemain <= 0 {
		finalCmd = visionCmdEnd
	} else if !c.writeSawTLS && len(p) >= 4 && (strings.HasPrefix(string(p), "GET ") || strings.HasPrefix(string(p), "HEAD") || strings.HasPrefix(string(p), "POST")) {
		finalCmd = visionCmdEnd
	}

	totalWritten := 0
	for offset := 0; offset < len(p); offset += visionMaxChunk {
		end := offset + visionMaxChunk
		if end > len(p) {
			end = len(p)
		}
		chunk := p[offset:end]
		cmd := visionCmdContinue
		if end == len(p) {
			cmd = finalCmd
		}
		padLen := visionPadLen(len(chunk), cmd)
		prefixLen := 5
		wroteUUID := c.writeNeedsUUID
		if wroteUUID {
			prefixLen += 16
		}
		frame := make([]byte, prefixLen+len(chunk)+padLen)
		pos := 0
		if wroteUUID {
			copy(frame[pos:pos+16], c.uuid[:])
			pos += 16
		}
		frame[pos] = cmd
		binary.BigEndian.PutUint16(frame[pos+1:pos+3], uint16(len(chunk)))
		binary.BigEndian.PutUint16(frame[pos+3:pos+5], uint16(padLen))
		pos += 5
		copy(frame[pos:pos+len(chunk)], chunk)
		if padLen > 0 {
			_, _ = rand.Read(frame[pos+len(chunk):])
		}
		if _, err := c.Conn.Write(frame); err != nil {
			return totalWritten, err
		}
		if wroteUUID {
			c.writeNeedsUUID = false
		}
		totalWritten += len(chunk)
	}

	if finalCmd == visionCmdEnd || finalCmd == visionCmdDirect {
		c.visionWriteActive = false
	}
	return totalWritten, nil
}

type vlessPacketConn struct {
	conn       *vlessConn
	targetAddr string
	writeMu    sync.Mutex
}

func (c *vlessPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.conn.readMu.Lock()
	defer c.conn.readMu.Unlock()

	if err := c.conn.consumeResponseHeaderLocked(); err != nil {
		return 0, nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(c.conn.Conn, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if pktLen == 0 {
		return 0, protocols.TargetAddr(c.targetAddr), nil
	}
	if pktLen > len(p) {
		n, err := io.ReadFull(c.conn.Conn, p)
		if err != nil {
			return n, nil, err
		}
		if _, err := io.CopyN(io.Discard, c.conn.Conn, int64(pktLen-len(p))); err != nil {
			return n, nil, err
		}
		return n, protocols.TargetAddr(c.targetAddr), io.ErrShortBuffer
	}
	if _, err := io.ReadFull(c.conn.Conn, p[:pktLen]); err != nil {
		return 0, nil, err
	}
	return pktLen, protocols.TargetAddr(c.targetAddr), nil
}

func (c *vlessPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr != nil {
		if s := strings.TrimSpace(addr.String()); s != "" && !strings.EqualFold(s, c.targetAddr) {
			return 0, fmt.Errorf("vless: connected UDP socket cannot write to %q (bound to %q)", s, c.targetAddr)
		}
	}
	if len(p) > 65535 {
		return 0, errors.New("vless: UDP payload exceeds 65535 bytes")
	}
	frame := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(p)))
	copy(frame[2:], p)

	c.writeMu.Lock()
	_, err := c.conn.Conn.Write(frame)
	c.writeMu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *vlessPacketConn) Close() error                       { return c.conn.Close() }
func (c *vlessPacketConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *vlessPacketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *vlessPacketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *vlessPacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
