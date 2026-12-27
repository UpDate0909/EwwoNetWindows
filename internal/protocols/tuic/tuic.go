package tuic

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"

	"ewwonet/internal/protocols"
)

const (
	tuicVersion byte = 0x05

	cmdAuthenticate byte = 0x00
	cmdConnect      byte = 0x01
	cmdPacket       byte = 0x02
	cmdDissociate   byte = 0x03

	atypNone   byte = 0xff
	atypDomain byte = 0x00
	atypIPv4   byte = 0x01
	atypIPv6   byte = 0x02

	tuicAuthLen           = 1 + 1 + 16 + 32
	tuicPacketHeaderLen   = 1 + 1 + 2 + 2 + 1 + 1 + 2
	tuicMaxFragmentGroups = 64
	tuicMaxAssembledSize  = 65535
	tuicFragTTL           = 10 * time.Second
	tuicRecvQueueSize     = 256
	tuicNativeWorkers     = 64
)

// Dial connects to targetAddr through a TUIC v5 endpoint.
func Dial(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	return DialWithDialerAndListener(ctx, nil, nil, ep, targetAddr)
}

// DialWithListener connects to targetAddr through a TUIC v5 endpoint using listenPacket
// so callers can bind the UDP socket to the physical interface and avoid TUN routing loops.
func DialWithListener(ctx context.Context, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	return DialWithDialerAndListener(ctx, nil, listenPacket, ep, targetAddr)
}

// DialWithDialerAndListener establishes a TUIC v5 QUIC session and opens a CmdConnect stream to targetAddr.
// Closing the returned net.Conn closes the stream and tears down the underlying QUIC transport cleanly.
func DialWithDialerAndListener(ctx context.Context, dialer protocols.DialFunc, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	encodedAddr, err := EncodeTUICAddr(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("tuic: %w", err)
	}

	qConn, tr, pktConn, err := dialAuthenticatedSession(ctx, dialer, listenPacket, ep)
	if err != nil {
		return nil, err
	}

	cleanup := func() {
		closeTransport(qConn, tr, pktConn)
	}

	stream, err := qConn.OpenStreamSync(ctx)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("tuic: open connect stream: %w", err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(dl)
	}
	req := make([]byte, 2+len(encodedAddr))
	req[0] = tuicVersion
	req[1] = cmdConnect
	copy(req[2:], encodedAddr)

	if err := writeFull(stream, req); err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		cleanup()
		return nil, fmt.Errorf("tuic: write connect header: %w", err)
	}
	_ = stream.SetDeadline(time.Time{})

	return &tuicConn{
		stream:  stream,
		qConn:   qConn,
		tr:      tr,
		pktConn: pktConn,
		local:   qConn.LocalAddr(),
		remote:  qConn.RemoteAddr(),
	}, nil
}

// DialPacket opens a TUIC v5 UDP relay PacketConn to targetAddr.
func DialPacket(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	return DialPacketWithDialerAndListener(ctx, nil, nil, ep, targetAddr)
}

// DialPacketWithListener opens a TUIC v5 UDP relay PacketConn using listenPacket
// to bind the UDP socket to a physical NIC and avoid TUN routing loops.
func DialPacketWithListener(ctx context.Context, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	return DialPacketWithDialerAndListener(ctx, nil, listenPacket, ep, targetAddr)
}

// DialPacketWithDialerAndListener opens a TUIC v5 UDP relay PacketConn using dialer
// for host resolution and listenPacket for the physical UDP socket.
// Supports both "quic" (default QUIC datagrams) and "native" (unidirectional streams).
func DialPacketWithDialerAndListener(ctx context.Context, dialer protocols.DialFunc, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, _, err := protocols.ParseTargetAddr(targetAddr); err != nil {
		return nil, fmt.Errorf("tuic: %w", err)
	}

	mode := strings.ToLower(strings.TrimSpace(ep.Mode))
	switch mode {
	case "", "quic", "native":
	default:
		return nil, fmt.Errorf("tuic: unsupported UDP relay mode %q", ep.Mode)
	}
	nativeMode := mode == "native"

	qConn, tr, pktConn, err := dialAuthenticatedSession(ctx, dialer, listenPacket, ep)
	if err != nil {
		return nil, err
	}

	if !nativeMode && !qConn.ConnectionState().SupportsDatagrams.Remote {
		closeTransport(qConn, tr, pktConn)
		return nil, fmt.Errorf("tuic: peer does not support QUIC datagrams: %w", protocols.ErrUDPNotSupported)
	}

	rxCtx, rxCancel := context.WithCancel(context.Background())
	pc := &tuicPacketConn{
		qConn:          qConn,
		tr:             tr,
		pktConn:        pktConn,
		local:          qConn.LocalAddr(),
		remote:         qConn.RemoteAddr(),
		assocID:        1,
		nativeMode:     nativeMode,
		defaultTarget:  targetAddr,
		frags:          make(map[uint16]*tuicFragGroup),
		recvCh:         make(chan tuicReceivedPacket, tuicRecvQueueSize),
		done:           make(chan struct{}),
		deadlineNotify: make(chan struct{}),
		rxCancel:       rxCancel,
	}

	if nativeMode {
		go pc.receiveLoopNative(rxCtx)
	} else {
		go pc.receiveLoopDatagram(rxCtx)
	}
	return pc, nil
}

func dialAuthenticatedSession(ctx context.Context, dialer protocols.DialFunc, listenPacket protocols.ListenPacketFunc, ep protocols.Endpoint) (*quic.Conn, *quic.Transport, net.PacketConn, error) {
	if strings.TrimSpace(ep.Host) == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, nil, nil, fmt.Errorf("tuic: invalid endpoint %s:%d", ep.Host, ep.Port)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}

	uuidBytes, canonicalUUID, err := resolveEndpointUUID(ep)
	if err != nil {
		return nil, nil, nil, err
	}

	udpAddr, err := protocols.ResolveUDPAddrWithDialer(ctx, dialer, ep.Host, ep.Port)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("tuic: resolve %s: %w", ep.Address(), err)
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
		return nil, nil, nil, fmt.Errorf("tuic: listen udp: %w", err)
	}

	tr := &quic.Transport{Conn: pktConn}
	alpn := normalizeALPN(ep.ALPN)
	tlsCfg := &tls.Config{
		ServerName:         ep.EffectiveSNI(),
		NextProtos:         alpn,
		InsecureSkipVerify: ep.Insecure,
	}
	quicCfg := &quic.Config{
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         8 * 1024 * 1024,
		InitialConnectionReceiveWindow: 20 * 1024 * 1024,
		MaxConnectionReceiveWindow:     20 * 1024 * 1024,
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		DisablePathMTUDiscovery:        true,
		EnableDatagrams:                true,
	}

	qConn, err := tr.Dial(ctx, udpAddr, tlsCfg, quicCfg)
	if err != nil {
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, nil, nil, fmt.Errorf("tuic: quic dial %s: %w", ep.Address(), err)
	}

	cs := qConn.ConnectionState()
	token, err := cs.TLS.ExportKeyingMaterial(canonicalUUID, []byte(ep.Password), 32)
	if err != nil || len(token) != 32 {
		closeTransport(qConn, tr, pktConn)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("tuic: export keying material: %w", err)
		}
		return nil, nil, nil, fmt.Errorf("tuic: unexpected keying material length %d", len(token))
	}

	authStream, err := qConn.OpenUniStreamSync(ctx)
	if err != nil {
		closeTransport(qConn, tr, pktConn)
		return nil, nil, nil, fmt.Errorf("tuic: open auth stream: %w", err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = authStream.SetWriteDeadline(dl)
	}
	var authBuf [tuicAuthLen]byte
	authBuf[0] = tuicVersion
	authBuf[1] = cmdAuthenticate
	copy(authBuf[2:18], uuidBytes[:])
	copy(authBuf[18:50], token)

	if err := writeFull(authStream, authBuf[:]); err != nil {
		authStream.CancelWrite(0)
		closeTransport(qConn, tr, pktConn)
		return nil, nil, nil, fmt.Errorf("tuic: write authenticate frame: %w", err)
	}
	if err := authStream.Close(); err != nil {
		closeTransport(qConn, tr, pktConn)
		return nil, nil, nil, fmt.Errorf("tuic: close auth stream: %w", err)
	}

	return qConn, tr, pktConn, nil
}

func closeTransport(qConn *quic.Conn, tr *quic.Transport, pktConn net.PacketConn) {
	if qConn != nil {
		_ = qConn.CloseWithError(0, "")
	}
	if tr != nil {
		_ = tr.Close()
	}
	if pktConn != nil {
		_ = pktConn.Close()
	}
}

func normalizeALPN(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return []string{"h3"}
	}
	return out
}

func resolveEndpointUUID(ep protocols.Endpoint) ([16]byte, string, error) {
	candidate := strings.TrimSpace(ep.Secret)
	if candidate == "" || (candidate == ep.Password && strings.TrimSpace(ep.Username) != "") {
		if u := strings.TrimSpace(ep.Username); u != "" {
			candidate = u
		}
	}
	return ParseUUID(candidate)
}

// ParseUUID parses a standard 36-char or 32-hex-char UUID string into 16 bytes
// and returns its canonical lowercase hyphenated representation.
func ParseUUID(s string) ([16]byte, string, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, "", fmt.Errorf("tuic: invalid UUID length (%q)", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, "", fmt.Errorf("tuic: invalid UUID hex (%q): %w", s, err)
	}
	copy(out[:], b)
	canonical := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		out[0:4], out[4:6], out[6:8], out[8:10], out[10:16])
	return out, canonical, nil
}

// EncodeTUICAddr encodes host:port in TUIC v5 address format:
// [ATYP(1)][ADDR][PORT(2 big-endian)], where ATYP 0x00=Domain, 0x01=IPv4, 0x02=IPv6.
func EncodeTUICAddr(targetAddr string) ([]byte, error) {
	host, port, err := protocols.ParseTargetAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	var out []byte
	if ip := net.ParseIP(cleanHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = make([]byte, 0, 1+4+2)
			out = append(out, atypIPv4)
			out = append(out, ip4...)
		} else if ip16 := ip.To16(); ip16 != nil {
			out = make([]byte, 0, 1+16+2)
			out = append(out, atypIPv6)
			out = append(out, ip16...)
		} else {
			return nil, fmt.Errorf("tuic: invalid IP address %q", host)
		}
	} else {
		if len(cleanHost) == 0 || len(cleanHost) > 255 {
			return nil, fmt.Errorf("tuic: invalid domain length for %q", host)
		}
		out = make([]byte, 0, 1+1+len(cleanHost)+2)
		out = append(out, atypDomain, byte(len(cleanHost)))
		out = append(out, cleanHost...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	out = append(out, portBuf[:]...)
	return out, nil
}

// DecodeTUICAddr decodes a TUIC v5 address from b.
// Returns host:port (empty string when ATYP is 0xff/None), bytes consumed, and any bounds error.
func DecodeTUICAddr(b []byte) (addr string, consumed int, err error) {
	if len(b) < 1 {
		return "", 0, errors.New("tuic addr: empty buffer")
	}
	var host string
	var addrEnd int

	switch b[0] {
	case atypNone:
		return "", 1, nil
	case atypDomain:
		if len(b) < 2 {
			return "", 0, errors.New("tuic addr: truncated domain length")
		}
		domLen := int(b[1])
		if domLen == 0 {
			return "", 0, errors.New("tuic addr: empty domain name")
		}
		if len(b) < 2+domLen+2 {
			return "", 0, fmt.Errorf("tuic addr: truncated domain address (%d < %d)", len(b), 2+domLen+2)
		}
		host = string(b[2 : 2+domLen])
		addrEnd = 2 + domLen
	case atypIPv4:
		if len(b) < 7 {
			return "", 0, fmt.Errorf("tuic addr: truncated IPv4 address (%d bytes)", len(b))
		}
		host = net.IP(b[1:5]).String()
		addrEnd = 5
	case atypIPv6:
		if len(b) < 19 {
			return "", 0, fmt.Errorf("tuic addr: truncated IPv6 address (%d bytes)", len(b))
		}
		host = net.IP(b[1:17]).String()
		addrEnd = 17
	default:
		return "", 0, fmt.Errorf("tuic addr: unsupported ATYP 0x%02x", b[0])
	}

	port := binary.BigEndian.Uint16(b[addrEnd : addrEnd+2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), addrEnd + 2, nil
}

// ReadTUICAddr reads a single TUIC v5 address from a stream.
func ReadTUICAddr(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	switch atyp[0] {
	case atypNone:
		return "", nil
	case atypDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(r, dlen[:]); err != nil {
			return "", err
		}
		if dlen[0] == 0 {
			return "", errors.New("tuic addr: empty domain name")
		}
		buf := make([]byte, int(dlen[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		port := binary.BigEndian.Uint16(buf[dlen[0]:])
		return net.JoinHostPort(string(buf[:dlen[0]]), strconv.Itoa(int(port))), nil
	case atypIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		port := binary.BigEndian.Uint16(buf[4:6])
		return net.JoinHostPort(net.IP(buf[:4]).String(), strconv.Itoa(int(port))), nil
	case atypIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		port := binary.BigEndian.Uint16(buf[16:18])
		return net.JoinHostPort(net.IP(buf[:16]).String(), strconv.Itoa(int(port))), nil
	default:
		return "", fmt.Errorf("tuic addr: unsupported ATYP 0x%02x", atyp[0])
	}
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// ConstantTimeTokenEqual compares two 32-byte TUIC auth tokens in constant time.
func ConstantTimeTokenEqual(a, b []byte) bool {
	return len(a) == 32 && len(b) == 32 && subtle.ConstantTimeCompare(a, b) == 1
}

type tuicConn struct {
	stream    *quic.Stream
	qConn     *quic.Conn
	tr        *quic.Transport
	pktConn   net.PacketConn
	local     net.Addr
	remote    net.Addr
	closeOnce sync.Once
}

func (c *tuicConn) Read(p []byte) (int, error) {
	return c.stream.Read(p)
}

func (c *tuicConn) Write(p []byte) (int, error) {
	return c.stream.Write(p)
}

func (c *tuicConn) CloseWrite() error {
	if c.stream != nil {
		return c.stream.Close()
	}
	return nil
}

func (c *tuicConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.stream != nil {
			c.stream.CancelRead(0)
			err = c.stream.Close()
		}
		closeTransport(c.qConn, c.tr, c.pktConn)
	})
	return err
}

func (c *tuicConn) LocalAddr() net.Addr                { return c.local }
func (c *tuicConn) RemoteAddr() net.Addr               { return c.remote }
func (c *tuicConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *tuicConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *tuicConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

type tuicReceivedPacket struct {
	addr string
	data []byte
}

type tuicFragGroup struct {
	addr      string
	fragTotal uint8
	frags     [][]byte
	received  uint8
	totalLen  int
	createdAt time.Time
}

type tuicPacketConn struct {
	qConn         *quic.Conn
	tr            *quic.Transport
	pktConn       net.PacketConn
	local         net.Addr
	remote        net.Addr
	assocID       uint16
	nativeMode    bool
	defaultTarget string

	writeMu      sync.Mutex
	nextPacketID uint16

	fragMu sync.Mutex
	frags  map[uint16]*tuicFragGroup

	recvCh   chan tuicReceivedPacket
	done     chan struct{}
	wg       sync.WaitGroup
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

func serializePacket(assocID, pktID uint16, fragTotal, fragID uint8, addrBytes, payload []byte) []byte {
	buf := make([]byte, tuicPacketHeaderLen+len(addrBytes)+len(payload))
	buf[0] = tuicVersion
	buf[1] = cmdPacket
	binary.BigEndian.PutUint16(buf[2:4], assocID)
	binary.BigEndian.PutUint16(buf[4:6], pktID)
	buf[6] = fragTotal
	buf[7] = fragID
	binary.BigEndian.PutUint16(buf[8:10], uint16(len(payload)))
	copy(buf[10:], addrBytes)
	copy(buf[10+len(addrBytes):], payload)
	return buf
}

func parseDatagramPacket(raw []byte) (assocID, pktID uint16, fragTotal, fragID uint8, addr string, payload []byte, ok bool) {
	if len(raw) < tuicPacketHeaderLen+1 {
		return 0, 0, 0, 0, "", nil, false
	}
	if raw[0] != tuicVersion || raw[1] != cmdPacket {
		return 0, 0, 0, 0, "", nil, false
	}
	assocID = binary.BigEndian.Uint16(raw[2:4])
	pktID = binary.BigEndian.Uint16(raw[4:6])
	fragTotal = raw[6]
	fragID = raw[7]
	size := int(binary.BigEndian.Uint16(raw[8:10]))

	addr, consumed, err := DecodeTUICAddr(raw[tuicPacketHeaderLen:])
	if err != nil {
		return 0, 0, 0, 0, "", nil, false
	}
	rest := raw[tuicPacketHeaderLen+consumed:]
	if len(rest) < size {
		return 0, 0, 0, 0, "", nil, false
	}
	payload = append([]byte(nil), rest[:size]...)
	return assocID, pktID, fragTotal, fragID, addr, payload, true
}

func (c *tuicPacketConn) receiveLoopDatagram(ctx context.Context) {
	defer close(c.done)

	for {
		raw, err := c.qConn.ReceiveDatagram(ctx)
		if err != nil {
			c.recordRecvErr(err)
			return
		}
		assocID, pktID, fragTotal, fragID, addr, payload, ok := parseDatagramPacket(raw)
		if !ok || assocID != c.assocID {
			continue
		}
		c.handleIncomingFragment(pktID, fragTotal, fragID, addr, payload)
	}
}

func (c *tuicPacketConn) receiveLoopNative(ctx context.Context) {
	defer func() {
		c.wg.Wait()
		close(c.done)
	}()

	sem := make(chan struct{}, tuicNativeWorkers)
	for {
		rs, err := c.qConn.AcceptUniStream(ctx)
		if err != nil {
			c.recordRecvErr(err)
			return
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			rs.CancelRead(0)
			return
		}
		c.wg.Add(1)
		go func(stream *quic.ReceiveStream) {
			defer c.wg.Done()
			defer func() { <-sem }()
			c.readNativeStreamPacket(ctx, stream)
		}(rs)
	}
}

func (c *tuicPacketConn) readNativeStreamPacket(ctx context.Context, rs *quic.ReceiveStream) {
	stopWatch := context.AfterFunc(ctx, func() {
		rs.CancelRead(0)
	})
	defer stopWatch()
	defer rs.CancelRead(0)

	var hdr [tuicPacketHeaderLen]byte
	if _, err := io.ReadFull(rs, hdr[:]); err != nil {
		return
	}
	if hdr[0] != tuicVersion || hdr[1] != cmdPacket {
		return
	}
	assocID := binary.BigEndian.Uint16(hdr[2:4])
	if assocID != c.assocID {
		return
	}
	pktID := binary.BigEndian.Uint16(hdr[4:6])
	fragTotal := hdr[6]
	fragID := hdr[7]
	size := int(binary.BigEndian.Uint16(hdr[8:10]))

	addr, err := ReadTUICAddr(rs)
	if err != nil {
		return
	}
	payload := make([]byte, size)
	if size > 0 {
		if _, err := io.ReadFull(rs, payload); err != nil {
			return
		}
	}
	c.handleIncomingFragment(pktID, fragTotal, fragID, addr, payload)
}

func (c *tuicPacketConn) handleIncomingFragment(pktID uint16, fragTotal, fragID uint8, addr string, payload []byte) {
	if fragTotal == 0 || fragID >= fragTotal {
		return
	}
	if fragTotal == 1 {
		if addr == "" {
			addr = c.defaultTarget
		}
		c.enqueuePacket(tuicReceivedPacket{addr: addr, data: payload})
		return
	}

	now := time.Now()
	c.fragMu.Lock()
	for id, g := range c.frags {
		if now.Sub(g.createdAt) > tuicFragTTL {
			delete(c.frags, id)
		}
	}

	g, exists := c.frags[pktID]
	if !exists || g.fragTotal != fragTotal {
		if !exists && len(c.frags) >= tuicMaxFragmentGroups {
			var oldestID uint16
			var oldestTime time.Time
			first := true
			for id, existing := range c.frags {
				if first || existing.createdAt.Before(oldestTime) {
					oldestID = id
					oldestTime = existing.createdAt
					first = false
				}
			}
			if !first {
				delete(c.frags, oldestID)
			}
		}
		g = &tuicFragGroup{
			addr:      addr,
			fragTotal: fragTotal,
			frags:     make([][]byte, fragTotal),
			createdAt: now,
		}
		c.frags[pktID] = g
	}

	if g.addr == "" && addr != "" {
		g.addr = addr
	}
	if g.frags[fragID] == nil {
		if g.totalLen+len(payload) > tuicMaxAssembledSize {
			delete(c.frags, pktID)
			c.fragMu.Unlock()
			return
		}
		g.frags[fragID] = payload
		g.received++
		g.totalLen += len(payload)
	}

	var completed *tuicReceivedPacket
	if g.received == g.fragTotal {
		assembled := make([]byte, 0, g.totalLen)
		for _, part := range g.frags {
			assembled = append(assembled, part...)
		}
		pktAddr := g.addr
		if pktAddr == "" {
			pktAddr = c.defaultTarget
		}
		delete(c.frags, pktID)
		completed = &tuicReceivedPacket{addr: pktAddr, data: assembled}
	}
	c.fragMu.Unlock()

	if completed != nil {
		c.enqueuePacket(*completed)
	}
}

func (c *tuicPacketConn) enqueuePacket(pkt tuicReceivedPacket) {
	select {
	case c.recvCh <- pkt:
	default:
		// Drop excess packet when queue is saturated so QUIC receiver never stalls.
	}
}

func (c *tuicPacketConn) recordRecvErr(err error) {
	c.errMu.Lock()
	if !c.closed && c.recvErr == nil {
		c.recvErr = err
	}
	c.errMu.Unlock()
}

func (c *tuicPacketConn) closedErr() error {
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

func (c *tuicPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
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

func (c *tuicPacketConn) nextPktIDLocked() uint16 {
	c.nextPacketID++
	if c.nextPacketID == 0 {
		c.nextPacketID = 1
	}
	return c.nextPacketID
}

func (c *tuicPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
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
	addrBytes, err := EncodeTUICAddr(dst)
	if err != nil {
		return 0, fmt.Errorf("tuic: %w", err)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.nativeMode {
		return c.writeNativeLocked(p, addrBytes, wd)
	}
	return c.writeDatagramLocked(p, addrBytes)
}

func (c *tuicPacketConn) writeNativeLocked(p []byte, addrBytes []byte, wd time.Time) (int, error) {
	const maxChunk = 65535
	fragCount := 1
	if len(p) > maxChunk {
		fragCount = (len(p) + maxChunk - 1) / maxChunk
	}
	if fragCount > 255 {
		return 0, errors.New("tuic: UDP payload exceeds max fragment count")
	}

	pktID := c.nextPktIDLocked()

	ctx := context.Background()
	var cancel context.CancelFunc
	if !wd.IsZero() {
		ctx, cancel = context.WithDeadline(ctx, wd)
		defer cancel()
	}

	off := 0
	for fragID := 0; fragID < fragCount; fragID++ {
		end := off + maxChunk
		if end > len(p) {
			end = len(p)
		}
		stream, err := c.qConn.OpenUniStreamSync(ctx)
		if err != nil {
			return 0, err
		}
		if !wd.IsZero() {
			_ = stream.SetWriteDeadline(wd)
		}
		pkt := serializePacket(c.assocID, pktID, uint8(fragCount), uint8(fragID), addrBytes, p[off:end])
		if err := writeFull(stream, pkt); err != nil {
			stream.CancelWrite(0)
			return 0, err
		}
		if err := stream.Close(); err != nil {
			return 0, err
		}
		off = end
	}
	return len(p), nil
}

func (c *tuicPacketConn) writeDatagramLocked(p []byte, addrBytes []byte) (int, error) {
	if len(p) <= 65535 {
		pktID := c.nextPktIDLocked()
		pkt := serializePacket(c.assocID, pktID, 1, 0, addrBytes, p)
		err := c.qConn.SendDatagram(pkt)
		if err == nil {
			return len(p), nil
		}
		var errTooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &errTooLarge) {
			return 0, err
		}
		return c.sendFragmentedDatagramsLocked(p, addrBytes, int(errTooLarge.MaxDatagramPayloadSize))
	}

	// Oversized payload > 64KB: probe effective QUIC datagram size via dummy error or conservative MTU.
	probe := serializePacket(c.assocID, 0, 1, 0, addrBytes, make([]byte, 65535))
	err := c.qConn.SendDatagram(probe)
	var errTooLarge *quic.DatagramTooLargeError
	if errors.As(err, &errTooLarge) {
		return c.sendFragmentedDatagramsLocked(p, addrBytes, int(errTooLarge.MaxDatagramPayloadSize))
	}
	if err != nil {
		return 0, err
	}
	return 0, errors.New("tuic: UDP payload exceeds 65535-byte TUIC frame limit")
}

func (c *tuicPacketConn) sendFragmentedDatagramsLocked(p []byte, addrBytes []byte, maxDatagramSize int) (int, error) {
	hdrLen := tuicPacketHeaderLen + len(addrBytes)
	maxPayload := maxDatagramSize - hdrLen
	if maxPayload <= 0 {
		return 0, errors.New("tuic: UDP packet header exceeds QUIC max datagram size")
	}
	if maxPayload > 65535 {
		maxPayload = 65535
	}
	fragCount := (len(p) + maxPayload - 1) / maxPayload
	if fragCount > 255 {
		return 0, errors.New("tuic: UDP payload exceeds max fragment count")
	}

	pktID := c.nextPktIDLocked()
	off := 0
	for fragID := 0; fragID < fragCount; fragID++ {
		end := off + maxPayload
		if end > len(p) {
			end = len(p)
		}
		pkt := serializePacket(c.assocID, pktID, uint8(fragCount), uint8(fragID), addrBytes, p[off:end])
		if err := c.qConn.SendDatagram(pkt); err != nil {
			return 0, err
		}
		off = end
	}
	return len(p), nil
}

func (c *tuicPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.errMu.Lock()
		c.closed = true
		c.errMu.Unlock()

		if c.qConn != nil {
			if s, err := c.qConn.OpenUniStream(); err == nil {
				_ = s.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
				var dis [4]byte
				dis[0] = tuicVersion
				dis[1] = cmdDissociate
				binary.BigEndian.PutUint16(dis[2:4], c.assocID)
				_ = writeFull(s, dis[:])
				_ = s.Close()
			}
		}

		if c.rxCancel != nil {
			c.rxCancel()
		}
		closeTransport(c.qConn, c.tr, c.pktConn)
		<-c.done
	})
	return nil
}

func (c *tuicPacketConn) LocalAddr() net.Addr  { return c.local }
func (c *tuicPacketConn) RemoteAddr() net.Addr { return c.remote }

func (c *tuicPacketConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *tuicPacketConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.deadlineNotify)
	c.deadlineNotify = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *tuicPacketConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return nil
}
