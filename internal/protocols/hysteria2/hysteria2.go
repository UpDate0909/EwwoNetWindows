package hysteria2

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"golang.org/x/crypto/blake2b"

	"ewwonet/internal/protocols"
)

const (
	hy2FrameTypeTCPRequest = 0x401
	hy2StatusAuthOK        = 233
	hy2MaxMessageLength    = 2048
	hy2MaxPaddingLength    = 4096
	hy2CloseErrOK          = 0x100
	hy2CloseErrProto       = 0x101
	hy2PaddingCharset      = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	hy2FragTTL             = 10 * time.Second
	hy2MaxFragGroups       = 64
	hy2RecvQueueSize       = 256
)

// Dial connects to targetAddr through a Hysteria2 endpoint (alias for DialHysteria2).
func Dial(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialHysteria2(ctx, ep, targetAddr)
}

// DialHysteria2 establishes a Hysteria2 QUIC/HTTP3 client session and opens a TCP stream to targetAddr.
// Closing the returned net.Conn closes the stream and the underlying QUIC session.
func DialHysteria2(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialHysteria2WithDialerAndListener(ctx, nil, nil, ep, targetAddr)
}

// DialHysteria2WithListener establishes a Hysteria2 QUIC/HTTP3 TCP stream using listenPacket
// so callers can bind the underlying UDP socket to the physical NIC and avoid TUN routing loops.
func DialHysteria2WithListener(ctx context.Context, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialHysteria2WithDialerAndListener(ctx, nil, listenPacket, ep, targetAddr)
}

// DialHysteria2WithDialerAndListener establishes a Hysteria2 QUIC/HTTP3 TCP stream using dialer
// for host resolution (when host is a domain) and listenPacket for the physical UDP socket.
func DialHysteria2WithDialerAndListener(ctx context.Context, dialer protocols.DialFunc, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, _, err := protocols.ParseTargetAddr(targetAddr); err != nil {
		return nil, fmt.Errorf("hysteria2: %w", err)
	}

	rt, qConn, tr, pktConn, _, err := dialSession(ctx, dialer, listenPacket, ep, false)
	if err != nil {
		return nil, err
	}

	cleanupTransport := func() {
		if qConn != nil {
			_ = qConn.CloseWithError(hy2CloseErrProto, "")
		}
		if rt != nil {
			_ = rt.Close()
		}
		if tr != nil {
			_ = tr.Close()
		}
		if pktConn != nil {
			_ = pktConn.Close()
		}
	}

	stream, err := qConn.OpenStreamSync(ctx)
	if err != nil {
		cleanupTransport()
		return nil, fmt.Errorf("hysteria2: open stream: %w", err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(dl)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = stream.SetDeadline(time.Now())
	})
	if err := writeTCPRequest(stream, targetAddr); err != nil {
		stopCancel()
		_ = stream.Close()
		cleanupTransport()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("hysteria2: write TCP request: %w", ctxErr)
		}
		return nil, fmt.Errorf("hysteria2: write TCP request: %w", err)
	}
	ok, msg, err := readTCPResponse(stream)
	if !stopCancel() || ctx.Err() != nil {
		_ = stream.Close()
		cleanupTransport()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("hysteria2: read TCP response: %w", ctxErr)
		}
		return nil, fmt.Errorf("hysteria2: read TCP response: %w", context.Canceled)
	}
	if err != nil {
		_ = stream.Close()
		cleanupTransport()
		return nil, fmt.Errorf("hysteria2: read TCP response: %w", err)
	}
	if !ok {
		_ = stream.Close()
		cleanupTransport()
		return nil, fmt.Errorf("hysteria2: remote dial error: %s", msg)
	}
	_ = stream.SetDeadline(time.Time{})

	return &hy2Conn{
		stream:      stream,
		rt:          rt,
		qConn:       qConn,
		tr:          tr,
		pktConn:     pktConn,
		local:       qConn.LocalAddr(),
		remote:      qConn.RemoteAddr(),
		established: true,
	}, nil
}

// DialPacket opens a Hysteria2 QUIC datagram UDP PacketConn to targetAddr.
func DialPacket(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialPacketWithDialerAndListener(ctx, nil, nil, ep, targetAddr)
}

// DialPacketWithDialer opens a Hysteria2 QUIC datagram UDP PacketConn to targetAddr.
func DialPacketWithDialer(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialPacketWithDialerAndListener(ctx, nil, nil, ep, targetAddr)
}

// DialPacketWithListener opens a Hysteria2 QUIC datagram UDP PacketConn using listenPacket
// so callers can bind the underlying UDP socket to a physical interface to prevent TUN routing loops.
func DialPacketWithListener(ctx context.Context, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialPacketWithDialerAndListener(ctx, nil, listenPacket, ep, targetAddr)
}

// DialPacketWithDialerAndListener opens a Hysteria2 QUIC datagram UDP PacketConn using dialer
// for host resolution and listenPacket for the physical UDP socket.
func DialPacketWithDialerAndListener(ctx context.Context, dialer protocols.DialFunc, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, _, err := protocols.ParseTargetAddr(targetAddr); err != nil {
		return nil, fmt.Errorf("hysteria2: %w", err)
	}

	rt, qConn, tr, pktConn, respHeader, err := dialSession(ctx, dialer, listenPacket, ep, true)
	if err != nil {
		return nil, err
	}

	if !strings.EqualFold(strings.TrimSpace(respHeader.Get("Hysteria-UDP")), "true") {
		_ = qConn.CloseWithError(hy2CloseErrOK, "")
		if rt != nil {
			_ = rt.Close()
		}
		if tr != nil {
			_ = tr.Close()
		}
		if pktConn != nil {
			_ = pktConn.Close()
		}
		return nil, protocols.ErrUDPNotSupported
	}

	rxCtx, rxCancel := context.WithCancel(context.Background())
	pc := &hy2PacketConn{
		rt:             rt,
		qConn:          qConn,
		tr:             tr,
		pktConn:        pktConn,
		local:          qConn.LocalAddr(),
		remote:         qConn.RemoteAddr(),
		sessionID:      1,
		defaultTarget:  targetAddr,
		recvCh:         make(chan hy2ReceivedPacket, hy2RecvQueueSize),
		done:           make(chan struct{}),
		deadlineNotify: make(chan struct{}),
		rxCancel:       rxCancel,
	}
	go pc.receiveLoop(rxCtx)
	return pc, nil
}

func parsePinSHA256(raw string) ([32]byte, bool, error) {
	var pin [32]byte
	s := strings.TrimSpace(raw)
	if s == "" {
		return pin, false, nil
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "sha256/") {
		s = s[len("sha256/"):]
	} else if strings.HasPrefix(lower, "sha256:") {
		s = s[len("sha256:"):]
	}
	hexClean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(s), ":", ""), "-", "")
	if len(hexClean) == 64 {
		b, err := hex.DecodeString(hexClean)
		if err == nil && len(b) == 32 {
			copy(pin[:], b)
			return pin, true, nil
		}
	}
	b64 := strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(b64); err == nil && len(b) == 32 {
			copy(pin[:], b)
			return pin, true, nil
		}
	}
	return pin, false, fmt.Errorf("hysteria2: invalid pinSHA256 value %q", raw)
}

func dialSession(ctx context.Context, dialer protocols.DialFunc, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, enableDatagrams bool) (*http3.Transport, *quic.Conn, *quic.Transport, net.PacketConn, http.Header, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ep.Host == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, nil, nil, nil, nil, fmt.Errorf("hysteria2: invalid endpoint %s:%d", ep.Host, ep.Port)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, nil, nil, err
	}

	obfsMethod := strings.ToLower(strings.TrimSpace(ep.Method))
	if obfsMethod != "" && obfsMethod != "salamander" {
		return nil, nil, nil, nil, nil, fmt.Errorf("hysteria2: unsupported obfs method %q", ep.Method)
	}
	if obfsMethod == "salamander" && ep.PublicKey == "" {
		return nil, nil, nil, nil, nil, errors.New("hysteria2: salamander obfs requires obfs-password")
	}

	pinHash, hasPin, err := parsePinSHA256(ep.HostHeader)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}

	udpAddr, err := protocols.ResolveUDPAddrWithDialer(ctx, dialer, ep.Host, ep.Port)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("hysteria2: resolve %s: %w", ep.Address(), err)
	}

	var pktConn net.PacketConn
	if listenPacket != nil {
		network := "udp"
		if udpAddr.IP != nil && udpAddr.IP.To4() != nil {
			network = "udp4"
		}
		pktConn, err = listenPacket(ctx, network)
	} else {
		pktConn, err = net.ListenUDP("udp", nil)
	}
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("hysteria2: listen udp: %w", err)
	}

	if obfsMethod == "salamander" {
		pktConn = newSalamanderPacketConn(pktConn, []byte(ep.PublicKey))
	}

	tr := &quic.Transport{Conn: pktConn}
	serverName := strings.TrimSpace(ep.SNI)
	if serverName == "" {
		serverName = strings.TrimSpace(ep.Host)
	}
	tlsCfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: ep.Insecure || hasPin,
	}
	if hasPin {
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			for _, raw := range rawCerts {
				sum := sha256.Sum256(raw)
				if subtle.ConstantTimeCompare(sum[:], pinHash[:]) == 1 {
					return nil
				}
			}
			return errors.New("hysteria2: server certificate failed pinSHA256 verification")
		}
	}
	quicCfg := &quic.Config{
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         8 * 1024 * 1024,
		InitialConnectionReceiveWindow: 20 * 1024 * 1024,
		MaxConnectionReceiveWindow:     20 * 1024 * 1024,
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		DisablePathMTUDiscovery:        true,
		EnableDatagrams:                enableDatagrams,
	}

	var qConnMu sync.Mutex
	var dialedConns []*quic.Conn
	rt := &http3.Transport{
		TLSClientConfig: tlsCfg,
		QUICConfig:      quicCfg,
		Dial: func(dialCtx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			c, err := tr.DialEarly(dialCtx, udpAddr, tc, qc)
			if err != nil {
				return nil, err
			}
			qConnMu.Lock()
			dialedConns = append(dialedConns, c)
			qConnMu.Unlock()
			return c, nil
		},
	}

	cleanupTransport := func() {
		qConnMu.Lock()
		for _, c := range dialedConns {
			_ = c.CloseWithError(hy2CloseErrProto, "")
		}
		qConnMu.Unlock()
		_ = rt.Close()
		qConnMu.Lock()
		for _, c := range dialedConns {
			_ = c.CloseWithError(hy2CloseErrProto, "")
		}
		qConnMu.Unlock()
		_ = tr.Close()
		_ = pktConn.Close()
	}

	req := (&http.Request{
		Method: http.MethodPost,
		URL: &url.URL{
			Scheme: "https",
			Host:   "hysteria",
			Path:   "/auth",
		},
		Header: make(http.Header),
	}).WithContext(ctx)
	req.Header.Set("Hysteria-Auth", ep.Secret)
	req.Header.Set("Hysteria-CC-RX", "0")
	req.Header.Set("Hysteria-Padding", randomPadding(64, 512))

	resp, err := rt.RoundTrip(req)
	if err != nil {
		cleanupTransport()
		return nil, nil, nil, nil, nil, fmt.Errorf("hysteria2: connect %s: %w", ep.Address(), err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != hy2StatusAuthOK {
		cleanupTransport()
		return nil, nil, nil, nil, nil, fmt.Errorf("hysteria2: auth failed with status %d", resp.StatusCode)
	}
	qConnMu.Lock()
	var qConn *quic.Conn
	if n := len(dialedConns); n > 0 {
		qConn = dialedConns[n-1]
		for i := 0; i < n-1; i++ {
			_ = dialedConns[i].CloseWithError(hy2CloseErrProto, "")
		}
	}
	qConnMu.Unlock()
	if qConn == nil {
		cleanupTransport()
		return nil, nil, nil, nil, nil, errors.New("hysteria2: internal missing QUIC connection")
	}

	return rt, qConn, tr, pktConn, resp.Header, nil
}

func writeTCPRequest(w io.Writer, targetAddr string) error {
	pad := randomPadding(64, 256)
	sz := quicvarint.Len(hy2FrameTypeTCPRequest) +
		quicvarint.Len(uint64(len(targetAddr))) + len(targetAddr) +
		quicvarint.Len(uint64(len(pad))) + len(pad)
	buf := make([]byte, 0, sz)
	buf = quicvarint.Append(buf, hy2FrameTypeTCPRequest)
	buf = quicvarint.Append(buf, uint64(len(targetAddr)))
	buf = append(buf, targetAddr...)
	buf = quicvarint.Append(buf, uint64(len(pad)))
	buf = append(buf, pad...)
	_, err := w.Write(buf)
	return err
}

func readTCPResponse(r io.Reader) (bool, string, error) {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return false, "", err
	}
	vr := quicvarint.NewReader(r)
	msgLen, err := quicvarint.Read(vr)
	if err != nil {
		return false, "", err
	}
	if msgLen > hy2MaxMessageLength {
		return false, "", errors.New("hysteria2: invalid response message length")
	}
	var msgBuf []byte
	if msgLen > 0 {
		msgBuf = make([]byte, msgLen)
		if _, err := io.ReadFull(r, msgBuf); err != nil {
			return false, "", err
		}
	}
	padLen, err := quicvarint.Read(vr)
	if err != nil {
		return false, "", err
	}
	if padLen > hy2MaxPaddingLength {
		return false, "", errors.New("hysteria2: invalid response padding length")
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padLen)); err != nil {
			return false, "", err
		}
	}
	return status[0] == 0, string(msgBuf), nil
}

func randomPadding(minLen, maxLen int) string {
	n := minLen
	if maxLen > minLen {
		if r, err := rand.Int(rand.Reader, big.NewInt(int64(maxLen-minLen+1))); err == nil {
			n += int(r.Int64())
		}
	}
	b := make([]byte, n)
	for i := range b {
		idx := i % len(hy2PaddingCharset)
		if r, err := rand.Int(rand.Reader, big.NewInt(int64(len(hy2PaddingCharset)))); err == nil {
			idx = int(r.Int64())
		}
		b[i] = hy2PaddingCharset[idx]
	}
	return string(b)
}

type salamanderPacketConn struct {
	net.PacketConn
	psk []byte
}

func newSalamanderPacketConn(pc net.PacketConn, psk []byte) net.PacketConn {
	cp := make([]byte, len(psk))
	copy(cp, psk)
	return &salamanderPacketConn{PacketConn: pc, psk: cp}
}

func salamanderKey(psk, salt []byte) [32]byte {
	h, _ := blake2b.New256(nil)
	_, _ = h.Write(psk)
	_, _ = h.Write(salt)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *salamanderPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	raw := make([]byte, 8+len(p))
	for {
		n, addr, err := s.PacketConn.ReadFrom(raw)
		if err != nil {
			return 0, addr, err
		}
		if n <= 8 {
			continue
		}
		key := salamanderKey(s.psk, raw[:8])
		payloadLen := n - 8
		if payloadLen > len(p) {
			payloadLen = len(p)
		}
		for i := 0; i < payloadLen; i++ {
			p[i] = raw[8+i] ^ key[i%len(key)]
		}
		return payloadLen, addr, nil
	}
}

func (s *salamanderPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	buf := make([]byte, 8+len(p))
	if _, err := io.ReadFull(rand.Reader, buf[:8]); err != nil {
		return 0, err
	}
	key := salamanderKey(s.psk, buf[:8])
	for i, b := range p {
		buf[8+i] = b ^ key[i%len(key)]
	}
	n, err := s.PacketConn.WriteTo(buf, addr)
	if err != nil {
		return 0, err
	}
	if n < len(buf) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

type hy2Conn struct {
	stream  *quic.Stream
	rt      *http3.Transport
	qConn   *quic.Conn
	tr      *quic.Transport
	pktConn net.PacketConn
	local   net.Addr
	remote  net.Addr

	readOnce     sync.Once
	established  bool
	establishErr error
	closeOnce    sync.Once
}

func (c *hy2Conn) Read(p []byte) (int, error) {
	c.readOnce.Do(func() {
		if c.established || c.establishErr != nil {
			return
		}
		ok, msg, err := readTCPResponse(c.stream)
		if err != nil {
			c.establishErr = err
			return
		}
		if !ok {
			c.establishErr = fmt.Errorf("hysteria2: remote dial error: %s", msg)
			return
		}
		c.established = true
	})
	if c.establishErr != nil {
		return 0, c.establishErr
	}
	if !c.established {
		return 0, io.EOF
	}
	return c.stream.Read(p)
}

func (c *hy2Conn) Write(p []byte) (int, error) {
	return c.stream.Write(p)
}

func (c *hy2Conn) CloseWrite() error {
	if c.stream != nil {
		return c.stream.Close()
	}
	return nil
}

func (c *hy2Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.stream != nil {
			c.stream.CancelRead(0)
			err = c.stream.Close()
		}
		if c.qConn != nil {
			_ = c.qConn.CloseWithError(hy2CloseErrOK, "")
		}
		if c.rt != nil {
			_ = c.rt.Close()
		}
		if c.tr != nil {
			_ = c.tr.Close()
		}
		if c.pktConn != nil {
			_ = c.pktConn.Close()
		}
	})
	return err
}

func (c *hy2Conn) LocalAddr() net.Addr                { return c.local }
func (c *hy2Conn) RemoteAddr() net.Addr               { return c.remote }
func (c *hy2Conn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *hy2Conn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *hy2Conn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

type hy2ReceivedPacket struct {
	addr string
	data []byte
}

type hy2FragGroup struct {
	addr      string
	fragCount uint8
	frags     [][]byte
	received  uint8
	totalLen  int
	createdAt time.Time
}

type hy2PacketConn struct {
	rt            *http3.Transport
	qConn         *quic.Conn
	tr            *quic.Transport
	pktConn       net.PacketConn
	local         net.Addr
	remote        net.Addr
	sessionID     uint32
	defaultTarget string

	writeMu      sync.Mutex
	nextPacketID uint16

	recvCh   chan hy2ReceivedPacket
	done     chan struct{}
	rxCancel context.CancelFunc

	errMu   sync.Mutex
	recvErr error
	closed  bool

	deadlineMu     sync.Mutex
	readDeadline   time.Time
	writeDeadline  time.Time
	deadlineNotify chan struct{}

	closeOnce sync.Once
}

func serializeUDPMessage(sessionID uint32, packetID uint16, fragID, fragCount uint8, addr string, data []byte) []byte {
	sz := 4 + 2 + 1 + 1 + quicvarint.Len(uint64(len(addr))) + len(addr) + len(data)
	buf := make([]byte, 0, sz)
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], sessionID)
	binary.BigEndian.PutUint16(hdr[4:6], packetID)
	hdr[6] = fragID
	hdr[7] = fragCount
	buf = append(buf, hdr[:]...)
	buf = quicvarint.Append(buf, uint64(len(addr)))
	buf = append(buf, addr...)
	buf = append(buf, data...)
	return buf
}

func parseUDPMessage(raw []byte) (sessionID uint32, packetID uint16, fragID, fragCount uint8, addr string, data []byte, ok bool) {
	if len(raw) < 9 {
		return 0, 0, 0, 0, "", nil, false
	}
	sessionID = binary.BigEndian.Uint32(raw[0:4])
	packetID = binary.BigEndian.Uint16(raw[4:6])
	fragID = raw[6]
	fragCount = raw[7]
	addrLen, n, err := quicvarint.Parse(raw[8:])
	if err != nil || addrLen == 0 || addrLen > hy2MaxMessageLength {
		return 0, 0, 0, 0, "", nil, false
	}
	rest := raw[8+n:]
	if len(rest) < int(addrLen) {
		return 0, 0, 0, 0, "", nil, false
	}
	addr = string(rest[:addrLen])
	data = make([]byte, len(rest[addrLen:]))
	copy(data, rest[addrLen:])
	return sessionID, packetID, fragID, fragCount, addr, data, true
}

func (c *hy2PacketConn) receiveLoop(ctx context.Context) {
	defer close(c.done)
	frags := make(map[uint16]*hy2FragGroup)

	for {
		raw, err := c.qConn.ReceiveDatagram(ctx)
		if err != nil {
			c.errMu.Lock()
			if !c.closed {
				c.recvErr = err
			}
			c.errMu.Unlock()
			return
		}

		sid, pktID, fragID, fragCount, addr, data, ok := parseUDPMessage(raw)
		if !ok || sid != c.sessionID {
			continue
		}

		if fragCount == 0 {
			continue
		}
		if fragCount == 1 {
			if fragID != 0 {
				continue
			}
			c.enqueuePacket(hy2ReceivedPacket{addr: addr, data: data})
			continue
		}
		if fragID >= fragCount {
			continue
		}

		now := time.Now()
		for id, g := range frags {
			if now.Sub(g.createdAt) > hy2FragTTL {
				delete(frags, id)
			}
		}

		g, exists := frags[pktID]
		if !exists || g.fragCount != fragCount || g.addr != addr {
			if !exists && len(frags) >= hy2MaxFragGroups {
				var oldestID uint16
				var oldestTime time.Time
				first := true
				for id, existing := range frags {
					if first || existing.createdAt.Before(oldestTime) {
						oldestID = id
						oldestTime = existing.createdAt
						first = false
					}
				}
				if !first {
					delete(frags, oldestID)
				}
			}
			g = &hy2FragGroup{
				addr:      addr,
				fragCount: fragCount,
				frags:     make([][]byte, fragCount),
				createdAt: now,
			}
			frags[pktID] = g
		}
		if g.frags[fragID] == nil {
			g.frags[fragID] = data
			g.received++
			g.totalLen += len(data)
		}
		if g.received == g.fragCount {
			assembled := make([]byte, 0, g.totalLen)
			for _, part := range g.frags {
				assembled = append(assembled, part...)
			}
			pktAddr := g.addr
			delete(frags, pktID)
			c.enqueuePacket(hy2ReceivedPacket{addr: pktAddr, data: assembled})
		}
	}
}

func (c *hy2PacketConn) enqueuePacket(pkt hy2ReceivedPacket) {
	select {
	case c.recvCh <- pkt:
	default:
		// Drop oldest/excess datagram when queue is saturated to keep ReceiveDatagram loop unblocked.
	}
}

func (c *hy2PacketConn) closedErr() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if c.recvErr != nil {
		return c.recvErr
	}
	return io.EOF
}

func (c *hy2PacketConn) isClosed() bool {
	c.errMu.Lock()
	closed := c.closed
	c.errMu.Unlock()
	return closed
}

func (c *hy2PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		if c.isClosed() {
			return 0, nil, net.ErrClosed
		}
		c.deadlineMu.Lock()
		dl := c.readDeadline
		notify := c.deadlineNotify
		c.deadlineMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case pkt := <-c.recvCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			if len(pkt.data) > len(p) {
				return n, protocols.TargetAddr(pkt.addr), io.ErrShortBuffer
			}
			return n, protocols.TargetAddr(pkt.addr), nil
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			// Drain any buffered packet before returning close error.
			select {
			case pkt := <-c.recvCh:
				n := copy(p, pkt.data)
				if len(pkt.data) > len(p) {
					return n, protocols.TargetAddr(pkt.addr), io.ErrShortBuffer
				}
				return n, protocols.TargetAddr(pkt.addr), nil
			default:
				return 0, nil, c.closedErr()
			}
		case <-notify:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (c *hy2PacketConn) nextFragPacketIDLocked() uint16 {
	c.nextPacketID++
	if c.nextPacketID == 0 {
		c.nextPacketID = 1
	}
	return c.nextPacketID
}

func (c *hy2PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.errMu.Lock()
	closed := c.closed
	c.errMu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}

	c.deadlineMu.Lock()
	wd := c.writeDeadline
	c.deadlineMu.Unlock()
	if !wd.IsZero() && !time.Now().Before(wd) {
		return 0, os.ErrDeadlineExceeded
	}

	dst := c.defaultTarget
	if addr != nil {
		if s := strings.TrimSpace(addr.String()); s != "" {
			dst = s
		}
	}
	if _, _, err := protocols.ParseTargetAddr(dst); err != nil {
		return 0, fmt.Errorf("hysteria2: %w", err)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	msg := serializeUDPMessage(c.sessionID, 0, 0, 1, dst, p)
	err := c.qConn.SendDatagram(msg)
	if err == nil {
		return len(p), nil
	}

	var errTooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &errTooLarge) {
		return 0, err
	}

	hdrLen := 8 + quicvarint.Len(uint64(len(dst))) + len(dst)
	maxPayload := int(errTooLarge.MaxDatagramPayloadSize) - hdrLen
	if maxPayload <= 0 {
		return 0, errors.New("hysteria2: UDP datagram header exceeds QUIC max datagram size")
	}
	fragCount := (len(p) + maxPayload - 1) / maxPayload
	if fragCount > 255 {
		return 0, errors.New("hysteria2: UDP payload exceeds max fragment count")
	}

	pktID := c.nextFragPacketIDLocked()
	off := 0
	for fragID := 0; fragID < fragCount; fragID++ {
		end := off + maxPayload
		if end > len(p) {
			end = len(p)
		}
		fMsg := serializeUDPMessage(c.sessionID, pktID, uint8(fragID), uint8(fragCount), dst, p[off:end])
		if fErr := c.qConn.SendDatagram(fMsg); fErr != nil {
			return 0, fErr
		}
		off = end
	}
	return len(p), nil
}

func (c *hy2PacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.errMu.Lock()
		c.closed = true
		c.errMu.Unlock()

		if c.rxCancel != nil {
			c.rxCancel()
		}
		if c.qConn != nil {
			_ = c.qConn.CloseWithError(hy2CloseErrOK, "")
		}
		if c.rt != nil {
			_ = c.rt.Close()
		}
		if c.tr != nil {
			_ = c.tr.Close()
		}
		if c.pktConn != nil {
			_ = c.pktConn.Close()
		}
		if c.done != nil {
			<-c.done
		}
	})
	return nil
}

func (c *hy2PacketConn) LocalAddr() net.Addr  { return c.local }
func (c *hy2PacketConn) RemoteAddr() net.Addr { return c.remote }

func (c *hy2PacketConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *hy2PacketConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.deadlineNotify)
	c.deadlineNotify = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *hy2PacketConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return nil
}
