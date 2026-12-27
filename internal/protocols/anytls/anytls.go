package anytls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"ewwonet/internal/protocols"
)

const (
	cmdWaste          byte = 0
	cmdSYN            byte = 1
	cmdPSH            byte = 2
	cmdFIN            byte = 3
	cmdSettings       byte = 4
	cmdAlert          byte = 5
	cmdUpdatePadding  byte = 6
	cmdSYNACK         byte = 7
	cmdHeartRequest   byte = 8
	cmdHeartResponse  byte = 9
	cmdServerSettings byte = 10

	anytlsFrameHeaderLen = 7
	anytlsMaxFrameData   = 32768
	anytlsMaxInitialPad  = 64
	anytlsMinInitialPad  = 16
	anytlsStreamID       = uint32(1)
	anytlsUoTMagicHost   = "sp.v2.udp-over-tcp.arpa"
)

// Dial connects to targetAddr through an AnyTLS endpoint over TLS/uTLS.
func Dial(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	return DialWithDialer(ctx, ep, targetAddr, protocols.DefaultDialer)
}

// DialWithDialer connects to targetAddr through an AnyTLS endpoint using dialer.
func DialWithDialer(ctx context.Context, ep protocols.Endpoint, targetAddr string, dialer protocols.DialFunc) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	addrBytes, err := protocols.EncodeSOCKS5Addr(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("anytls: %w", err)
	}
	return dialStream(ctx, dialer, ep, addrBytes)
}

// DialPacket opens an AnyTLS UDP-over-TCP (UoT v2) PacketConn to targetAddr.
func DialPacket(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	return DialPacketWithDialer(ctx, protocols.DefaultDialer, ep, targetAddr)
}

// DialPacketWithDialer opens an AnyTLS UDP-over-TCP (UoT v2) PacketConn using dialer.
func DialPacketWithDialer(ctx context.Context, dialer protocols.DialFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	uotReq, err := encodeUoTConnectRequest(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("anytls: %w", err)
	}
	magicAddr := encodeSOCKS5DomainPort0(anytlsUoTMagicHost)
	conn, err := dialStream(ctx, dialer, ep, magicAddr)
	if err != nil {
		return nil, err
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(dl)
	}
	if _, err := conn.Write(uotReq); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("anytls: write UoT header: %w", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})

	return &anytlsPacketConn{
		conn:          conn,
		defaultTarget: targetAddr,
	}, nil
}

func encodeSOCKS5DomainPort0(host string) []byte {
	out := make([]byte, 0, 1+1+len(host)+2)
	out = append(out, 0x03, byte(len(host)))
	out = append(out, host...)
	out = append(out, 0x00, 0x00)
	return out
}

// encodeUoTConnectRequest builds a UoT v2 connect request header:
// [isConnect=1 (1B)][ATYP (0x00=IPv4, 0x01=IPv6, 0x02=Domain)][ADDR][PORT (2B BE)].
func encodeUoTConnectRequest(targetAddr string) ([]byte, error) {
	host, port, err := protocols.ParseTargetAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+1+len(host)+2)
	out = append(out, 0x01) // isConnect = 1
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, 0x00)
			out = append(out, ip4...)
		} else if ip16 := ip.To16(); ip16 != nil {
			out = append(out, 0x01)
			out = append(out, ip16...)
		} else {
			return nil, fmt.Errorf("invalid IP address %q", host)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid domain length for %q", host)
		}
		out = append(out, 0x02, byte(len(host)))
		out = append(out, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	out = append(out, portBuf[:]...)
	return out, nil
}

func dialStream(ctx context.Context, dialer protocols.DialFunc, ep protocols.Endpoint, socksTarget []byte) (net.Conn, error) {
	if dialer == nil {
		dialer = protocols.DefaultDialer
	}
	if strings.TrimSpace(ep.Host) == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, fmt.Errorf("anytls: invalid endpoint %s:%d", ep.Host, ep.Port)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	rawConn, err := dialer(ctx, "tcp", ep.Address())
	if err != nil {
		return nil, fmt.Errorf("anytls: dial %s: %w", ep.Address(), err)
	}

	uConn, err := protocols.DialUTLS(ctx, rawConn, ep.EffectiveSNI(), ep.Insecure, ep.ALPN, protocols.ResolveClientHelloID(ep.Fingerprint))
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("anytls: tls handshake: %w", err)
	}

	secret := ep.Secret
	if secret == "" {
		secret = ep.Password
	}
	authHash := sha256.Sum256([]byte(secret))

	var rndByte [1]byte
	if _, err := io.ReadFull(rand.Reader, rndByte[:]); err != nil {
		_ = uConn.Close()
		return nil, fmt.Errorf("anytls: random padding length: %w", err)
	}
	padLen := anytlsMinInitialPad + int(rndByte[0])%(anytlsMaxInitialPad-anytlsMinInitialPad+1)
	padding := make([]byte, padLen)
	if _, err := io.ReadFull(rand.Reader, padding); err != nil {
		_ = uConn.Close()
		return nil, fmt.Errorf("anytls: random padding: %w", err)
	}

	settingsPayload := []byte("v=2\nclient=ewwonet/2.10\n")

	initBuf := make([]byte, 0, 32+2+padLen+anytlsFrameHeaderLen+len(settingsPayload)+anytlsFrameHeaderLen+anytlsFrameHeaderLen+len(socksTarget))
	initBuf = append(initBuf, authHash[:]...)
	var padLenBuf [2]byte
	binary.BigEndian.PutUint16(padLenBuf[:], uint16(padLen))
	initBuf = append(initBuf, padLenBuf[:]...)
	initBuf = append(initBuf, padding...)
	initBuf = appendAnyTLSFrame(initBuf, cmdSettings, 0, settingsPayload)
	initBuf = appendAnyTLSFrame(initBuf, cmdSYN, anytlsStreamID, nil)
	initBuf = appendAnyTLSFrame(initBuf, cmdPSH, anytlsStreamID, socksTarget)

	if dl, ok := ctx.Deadline(); ok {
		_ = uConn.SetWriteDeadline(dl)
	}
	if _, err := uConn.Write(initBuf); err != nil {
		_ = uConn.Close()
		return nil, fmt.Errorf("anytls: write handshake: %w", err)
	}
	_ = uConn.SetWriteDeadline(time.Time{})

	sess := &anytlsSession{
		conn:     uConn,
		streamID: anytlsStreamID,
		synAckCh: make(chan error, 1),
		notifyCh: make(chan struct{}),
	}
	go sess.readLoop()

	select {
	case err := <-sess.synAckCh:
		if err != nil {
			_ = sess.Close()
			return nil, err
		}
		return sess, nil
	case <-ctx.Done():
		_ = sess.Close()
		return nil, ctx.Err()
	}
}

func appendAnyTLSFrame(dst []byte, cmd byte, streamID uint32, data []byte) []byte {
	var hdr [anytlsFrameHeaderLen]byte
	hdr[0] = cmd
	binary.BigEndian.PutUint32(hdr[1:5], streamID)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
	dst = append(dst, hdr[:]...)
	dst = append(dst, data...)
	return dst
}

type anytlsSession struct {
	conn     net.Conn
	streamID uint32

	synAckOnce sync.Once
	synAckCh   chan error

	writeMu        sync.Mutex
	writeClosed    bool
	closeWriteOnce sync.Once
	closeOnce      sync.Once

	mu           sync.Mutex
	buf          bytes.Buffer
	eof          bool
	readErr      error
	closed       bool
	readDeadline time.Time
	notifyCh     chan struct{}
}

func (s *anytlsSession) resolveSynAck(err error) {
	s.synAckOnce.Do(func() {
		s.synAckCh <- err
		close(s.synAckCh)
	})
}

func (s *anytlsSession) wakeReadersLocked() {
	close(s.notifyCh)
	s.notifyCh = make(chan struct{})
}

func (s *anytlsSession) writeFrame(cmd byte, streamID uint32, data []byte) error {
	if len(data) > 65535 {
		return fmt.Errorf("anytls: frame payload too large (%d bytes)", len(data))
	}
	frame := make([]byte, 0, anytlsFrameHeaderLen+len(data))
	frame = appendAnyTLSFrame(frame, cmd, streamID, data)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeClosed && cmd != cmdFIN && cmd != cmdHeartResponse {
		return net.ErrClosed
	}
	_, err := s.conn.Write(frame)
	return err
}

func (s *anytlsSession) readLoop() {
	var hdr [anytlsFrameHeaderLen]byte
	for {
		if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
			s.handleFatalReadErr(err)
			return
		}

		cmd := hdr[0]
		streamID := binary.BigEndian.Uint32(hdr[1:5])
		dataLen := int(binary.BigEndian.Uint16(hdr[5:7]))

		var data []byte
		if dataLen > 0 {
			data = make([]byte, dataLen)
			if _, err := io.ReadFull(s.conn, data); err != nil {
				s.handleFatalReadErr(err)
				return
			}
		}

		switch cmd {
		case cmdWaste, cmdSettings, cmdUpdatePadding, cmdServerSettings, cmdHeartResponse:
			// Padding, settings negotiation, or heartbeat responses are handled silently.
		case cmdHeartRequest:
			_ = s.writeFrame(cmdHeartResponse, streamID, data)
		case cmdAlert:
			msg := strings.TrimSpace(string(data))
			if msg == "" {
				msg = "session alert"
			}
			alertErr := fmt.Errorf("anytls: server alert: %s", msg)
			s.resolveSynAck(alertErr)
			s.mu.Lock()
			if s.readErr == nil {
				s.readErr = alertErr
			}
			s.wakeReadersLocked()
			s.mu.Unlock()
			_ = s.conn.Close()
			return
		case cmdSYNACK:
			if streamID != s.streamID {
				continue
			}
			if err := parseSYNACKError(data); err != nil {
				s.resolveSynAck(err)
				s.mu.Lock()
				if s.readErr == nil {
					s.readErr = err
				}
				s.wakeReadersLocked()
				s.mu.Unlock()
				_ = s.conn.Close()
				return
			}
			s.resolveSynAck(nil)
		case cmdPSH:
			if streamID != s.streamID {
				continue
			}
			// Allow AnyTLS v1 servers that immediately push stream data without cmdSYNACK.
			s.resolveSynAck(nil)
			if len(data) > 0 {
				s.mu.Lock()
				s.buf.Write(data)
				s.wakeReadersLocked()
				s.mu.Unlock()
			}
		case cmdFIN:
			if streamID != s.streamID {
				continue
			}
			s.resolveSynAck(errors.New("anytls: stream closed before SYNACK"))
			s.mu.Lock()
			s.eof = true
			s.wakeReadersLocked()
			s.mu.Unlock()
		}
	}
}

func parseSYNACKError(data []byte) error {
	if len(data) == 0 || data[0] == 0x00 {
		return nil
	}
	if len(data) == 1 {
		return fmt.Errorf("anytls: remote dial rejected (status %d)", data[0])
	}
	if data[0] < 0x20 {
		msg := strings.TrimSpace(string(data[1:]))
		if msg == "" {
			return fmt.Errorf("anytls: remote dial rejected (status %d)", data[0])
		}
		return fmt.Errorf("anytls: %s", msg)
	}
	return fmt.Errorf("anytls: %s", strings.TrimSpace(string(data)))
}

func (s *anytlsSession) handleFatalReadErr(err error) {
	synErr := err
	if errors.Is(err, io.EOF) {
		synErr = io.ErrUnexpectedEOF
	}
	s.resolveSynAck(synErr)

	s.mu.Lock()
	if errors.Is(err, io.EOF) {
		s.eof = true
	} else if s.readErr == nil {
		s.readErr = err
	}
	s.wakeReadersLocked()
	s.mu.Unlock()
}

func (s *anytlsSession) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		if s.buf.Len() > 0 {
			n, _ := s.buf.Read(p)
			s.mu.Unlock()
			return n, nil
		}
		if s.readErr != nil {
			err := s.readErr
			s.mu.Unlock()
			return 0, err
		}
		if s.eof {
			s.mu.Unlock()
			return 0, io.EOF
		}
		dl := s.readDeadline
		notify := s.notifyCh
		s.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case <-notify:
			if timer != nil {
				timer.Stop()
			}
		case <-timerCh:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (s *anytlsSession) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}

	written := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > anytlsMaxFrameData {
			chunkLen = anytlsMaxFrameData
		}
		if err := s.writeFrame(cmdPSH, s.streamID, p[:chunkLen]); err != nil {
			return written, err
		}
		written += chunkLen
		p = p[chunkLen:]
	}
	return written, nil
}

func (s *anytlsSession) CloseWrite() error {
	var err error
	s.closeWriteOnce.Do(func() {
		s.writeMu.Lock()
		s.writeClosed = true
		fin := appendAnyTLSFrame(nil, cmdFIN, s.streamID, nil)
		_, err = s.conn.Write(fin)
		s.writeMu.Unlock()
	})
	return err
}

func (s *anytlsSession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.wakeReadersLocked()
		s.mu.Unlock()

		s.closeWriteOnce.Do(func() {
			if s.writeMu.TryLock() {
				s.writeClosed = true
				_ = s.conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
				fin := appendAnyTLSFrame(nil, cmdFIN, s.streamID, nil)
				_, _ = s.conn.Write(fin)
				_ = s.conn.SetWriteDeadline(time.Time{})
				s.writeMu.Unlock()
			}
		})
		err = s.conn.Close()
	})
	return err
}

func (s *anytlsSession) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *anytlsSession) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

func (s *anytlsSession) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	return s.SetWriteDeadline(t)
}

func (s *anytlsSession) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.wakeReadersLocked()
	s.mu.Unlock()
	return nil
}

func (s *anytlsSession) SetWriteDeadline(t time.Time) error {
	return s.conn.SetWriteDeadline(t)
}

type anytlsPacketConn struct {
	conn          net.Conn
	defaultTarget string
	readMu        sync.Mutex
	writeMu       sync.Mutex
}

func (c *anytlsPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > 65535 {
		return 0, errors.New("anytls: UDP payload exceeds 65535 bytes")
	}
	frame := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(p)))
	copy(frame[2:], p)

	c.writeMu.Lock()
	_, err := c.conn.Write(frame)
	c.writeMu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *anytlsPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var lenBuf [2]byte
	if _, err := io.ReadFull(c.conn, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if pktLen == 0 {
		return 0, protocols.TargetAddr(c.defaultTarget), nil
	}
	if pktLen > len(buf) {
		n, err := io.ReadFull(c.conn, buf)
		if err != nil {
			return n, nil, err
		}
		if _, err := io.CopyN(io.Discard, c.conn, int64(pktLen-len(buf))); err != nil {
			return n, nil, err
		}
		return n, protocols.TargetAddr(c.defaultTarget), io.ErrShortBuffer
	}
	if _, err := io.ReadFull(c.conn, buf[:pktLen]); err != nil {
		return 0, nil, err
	}
	return pktLen, protocols.TargetAddr(c.defaultTarget), nil
}

func (c *anytlsPacketConn) Close() error                       { return c.conn.Close() }
func (c *anytlsPacketConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *anytlsPacketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *anytlsPacketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *anytlsPacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
