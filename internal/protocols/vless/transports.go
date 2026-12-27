package vless

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"ewwonet/internal/protocols"
)

const (
	defaultHTTPUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	defaultGRPCUserAgent = "grpc-go/1.64.0"

	maxPipeBufferBytes  = 256 * 1024
	maxGRPCMessageBytes = 16 << 20
	grpcMaxWriteChunk   = 256 * 1024
	xhttpMaxUploadChunk = 512 * 1024
	xPaddingAlphabet    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

func formatHTTPHostHeader(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil && ip.To4() == nil {
		return "[" + ip.String() + "]"
	}
	return h
}

func normalizeHTTPPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if strings.ContainsAny(p, "\r\n") {
		return "", errors.New("vless: invalid CRLF in path")
	}
	if p == "" {
		return "/", nil
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p, nil
}

func normalizeGRPCServicePath(ep protocols.Endpoint) (string, error) {
	svc := strings.Trim(strings.TrimSpace(ep.ServiceName), "/")
	if svc == "" {
		svc = strings.Trim(strings.TrimSpace(ep.Path), "/")
	}
	if strings.ContainsAny(svc, "\r\n") {
		return "", errors.New("vless grpc: invalid CRLF in service name")
	}
	if svc == "" {
		svc = "TunService"
	}
	return "/" + svc + "/Tun", nil
}

func buildXHTTPPacketPaths(normPath, sessionID string) (string, func(seq uint64) string) {
	rawPath, rawQuery, hasQuery := strings.Cut(normPath, "?")
	base := strings.TrimRight(rawPath, "/")
	sessionPath := base + "/" + sessionID
	getPath := sessionPath
	if hasQuery {
		getPath += "?" + rawQuery
	}
	postFn := func(seq uint64) string {
		p := sessionPath + "/" + strconv.FormatUint(seq, 10)
		if hasQuery {
			p += "?" + rawQuery
		}
		return p
	}
	return getPath, postFn
}

func generateXHTTPSessionID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", fmt.Errorf("vless xhttp: generate session id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[:]), nil
}

func generateXPadding() (string, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(rand.Reader, lenBuf[:]); err != nil {
		return "", fmt.Errorf("vless xhttp: generate padding: %w", err)
	}
	n := 100 + int(binary.BigEndian.Uint16(lenBuf[:])%201)
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("vless xhttp: generate padding: %w", err)
	}
	for i, v := range buf {
		buf[i] = xPaddingAlphabet[int(v)%len(xPaddingAlphabet)]
	}
	return string(buf), nil
}

func dialSecureTransportConn(
	ctx context.Context,
	dialer protocols.DialFunc,
	ep protocols.Endpoint,
	sec string,
	isReality bool,
	serverPubKey *ecdh.PublicKey,
	shortID [8]byte,
	alpn []string,
) (net.Conn, string, error) {
	rawConn, err := dialer(ctx, "tcp", ep.Address())
	if err != nil {
		return nil, "", fmt.Errorf("vless: dial %s: %w", ep.Address(), err)
	}

	if isReality {
		uConn, rErr := dialRealityWithALPN(ctx, rawConn, ep, serverPubKey, shortID, alpn)
		if rErr != nil {
			_ = rawConn.Close()
			return nil, "", rErr
		}
		return uConn, uConn.ConnectionState().NegotiatedProtocol, nil
	}

	if sec == "tls" {
		uConn, tlsErr := protocols.DialUTLS(ctx, rawConn, ep.EffectiveSNI(), ep.Insecure, alpn, ClientHelloID(ep.Fingerprint))
		if tlsErr != nil {
			_ = rawConn.Close()
			return nil, "", fmt.Errorf("vless: tls handshake: %w", tlsErr)
		}
		return uConn, uConn.ConnectionState().NegotiatedProtocol, nil
	}

	return rawConn, "", nil
}

// bufferedConn drains any bytes pre-read by bufio.Reader during HTTP handshake
// before reading directly from the underlying net.Conn.
type bufferedConn struct {
	net.Conn
	mu sync.Mutex
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	br := c.br
	if br != nil {
		if br.Buffered() > 0 {
			n, err := br.Read(p)
			if br.Buffered() == 0 {
				c.br = nil
			}
			c.mu.Unlock()
			return n, err
		}
		c.br = nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func dialHTTPUpgrade(ctx context.Context, conn net.Conn, ep protocols.Endpoint) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("vless httpupgrade: nil connection")
	}
	host := ep.EffectiveHostHeader()
	if strings.ContainsAny(host, "\r\n") {
		return nil, errors.New("vless httpupgrade: invalid CRLF in host")
	}
	normPath, err := normalizeHTTPPath(ep.Path)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}()

	formattedHost := formatHTTPHostHeader(host)
	var reqBuf strings.Builder
	reqBuf.WriteString("GET ")
	reqBuf.WriteString(normPath)
	reqBuf.WriteString(" HTTP/1.1\r\n")
	if formattedHost != "" {
		reqBuf.WriteString("Host: ")
		reqBuf.WriteString(formattedHost)
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("User-Agent: ")
	reqBuf.WriteString(defaultHTTPUserAgent)
	reqBuf.WriteString("\r\n\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		if !stopCancel() && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("vless httpupgrade: write request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		if !stopCancel() && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("vless httpupgrade: read response: %w", err)
	}
	if !stopCancel() && ctx.Err() != nil {
		if resp.StatusCode != http.StatusSwitchingProtocols {
			_ = resp.Body.Close()
		}
		return nil, ctx.Err()
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("vless httpupgrade: unexpected HTTP status %d %s", resp.StatusCode, resp.Status)
	}

	return &bufferedConn{
		Conn: conn,
		br:   br,
	}, nil
}

type connTracker struct {
	mu     sync.Mutex
	closed bool
	conns  []net.Conn
}

func (t *connTracker) add(c net.Conn) bool {
	if c == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.conns = append(t.conns, c)
	return true
}

func (t *connTracker) closeAll() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	conns := t.conns
	t.conns = nil
	t.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

func signalWake(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// streamPipe provides a bounded, deadline-aware full-duplex pipe bridging net.Conn.Write
// into an HTTP request body io.ReadCloser.
type streamPipe struct {
	mu          sync.Mutex
	buf         []byte
	writeClosed bool
	closed      bool
	closeErr    error
	readWake    chan struct{}
	writeWake   chan struct{}
}

func newStreamPipe() *streamPipe {
	return &streamPipe{
		readWake:  make(chan struct{}, 1),
		writeWake: make(chan struct{}, 1),
	}
}

func (p *streamPipe) WriteWithDeadline(data []byte, getDL func() time.Time, dlWake <-chan struct{}) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	written := 0
	for len(data) > 0 {
		p.mu.Lock()
		if p.closed {
			err := p.closeErr
			if err == nil {
				err = net.ErrClosed
			}
			p.mu.Unlock()
			return written, err
		}
		if p.writeClosed {
			p.mu.Unlock()
			return written, io.ErrClosedPipe
		}
		if len(p.buf) < maxPipeBufferBytes {
			avail := maxPipeBufferBytes - len(p.buf)
			take := len(data)
			if take > avail {
				take = avail
			}
			p.buf = append(p.buf, data[:take]...)
			data = data[take:]
			written += take
			signalWake(p.readWake)
			p.mu.Unlock()
			continue
		}
		p.mu.Unlock()

		dl := getDL()
		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return written, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerC = timer.C
		}

		select {
		case <-p.writeWake:
			if timer != nil {
				timer.Stop()
			}
		case <-dlWake:
			if timer != nil {
				timer.Stop()
			}
		case <-timerC:
			return written, os.ErrDeadlineExceeded
		}
	}
	return written, nil
}

func (p *streamPipe) Read(out []byte) (int, error) {
	if len(out) == 0 {
		return 0, nil
	}
	for {
		p.mu.Lock()
		if p.closed {
			err := p.closeErr
			if err == nil {
				err = net.ErrClosed
			}
			p.mu.Unlock()
			return 0, err
		}
		if len(p.buf) > 0 {
			n := copy(out, p.buf)
			if n < len(p.buf) {
				copy(p.buf, p.buf[n:])
				p.buf = p.buf[:len(p.buf)-n]
			} else if cap(p.buf) > 64*1024 {
				p.buf = nil
			} else {
				p.buf = p.buf[:0]
			}
			signalWake(p.writeWake)
			p.mu.Unlock()
			return n, nil
		}
		if p.writeClosed {
			p.mu.Unlock()
			return 0, io.EOF
		}
		p.mu.Unlock()

		<-p.readWake
	}
}

func (p *streamPipe) CloseWrite() error {
	p.mu.Lock()
	if !p.writeClosed {
		p.writeClosed = true
		signalWake(p.readWake)
		signalWake(p.writeWake)
	}
	p.mu.Unlock()
	return nil
}

func (p *streamPipe) Close() error {
	p.CloseWithError(net.ErrClosed)
	return nil
}

func (p *streamPipe) CloseWithError(err error) {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		if err != nil {
			p.closeErr = err
		} else {
			p.closeErr = net.ErrClosed
		}
		p.buf = nil
		signalWake(p.readWake)
		signalWake(p.writeWake)
	}
	p.mu.Unlock()
}

type bodyChunk struct {
	data []byte
	err  error
}

type bodyStreamReader struct {
	readMu      sync.Mutex
	remainder   []byte
	terminalErr error

	readCh    chan bodyChunk
	doneCh    chan struct{}
	closeOnce sync.Once

	dlMu       sync.Mutex
	readDL     time.Time
	readDLWake chan struct{}
}

func newBodyStreamReader() *bodyStreamReader {
	return &bodyStreamReader{
		readCh:     make(chan bodyChunk, 8),
		doneCh:     make(chan struct{}),
		readDLWake: make(chan struct{}, 1),
	}
}

func (r *bodyStreamReader) push(data []byte, err error) bool {
	select {
	case r.readCh <- bodyChunk{data: data, err: err}:
		return true
	case <-r.doneCh:
		return false
	}
}

func (r *bodyStreamReader) isClosed() bool {
	select {
	case <-r.doneCh:
		return true
	default:
		return false
	}
}

func (r *bodyStreamReader) SetReadDeadline(t time.Time) {
	r.dlMu.Lock()
	r.readDL = t
	r.dlMu.Unlock()
	signalWake(r.readDLWake)
}

func (r *bodyStreamReader) getReadDeadline() time.Time {
	r.dlMu.Lock()
	dl := r.readDL
	r.dlMu.Unlock()
	return dl
}

func (r *bodyStreamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r.readMu.Lock()
	defer r.readMu.Unlock()

	if len(r.remainder) > 0 {
		n := copy(p, r.remainder)
		if n < len(r.remainder) {
			r.remainder = r.remainder[n:]
		} else {
			r.remainder = nil
		}
		return n, nil
	}
	if r.terminalErr != nil {
		return 0, r.terminalErr
	}

	for {
		if r.isClosed() {
			return 0, net.ErrClosed
		}
		dl := r.getReadDeadline()
		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerC = timer.C
		}

		select {
		case msg := <-r.readCh:
			if timer != nil {
				timer.Stop()
			}
			if len(msg.data) > 0 {
				n := copy(p, msg.data)
				if n < len(msg.data) {
					r.remainder = msg.data[n:]
				}
				if msg.err != nil {
					r.terminalErr = msg.err
				}
				return n, nil
			}
			if msg.err != nil {
				r.terminalErr = msg.err
				return 0, msg.err
			}
		case <-r.readDLWake:
			if timer != nil {
				timer.Stop()
			}
		case <-r.doneCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (r *bodyStreamReader) Close() {
	r.closeOnce.Do(func() {
		close(r.doneCh)
	})
}

func encodeGRPCFrame(payload []byte) []byte {
	var lenVarint [binary.MaxVarintLen64]byte
	vn := binary.PutUvarint(lenVarint[:], uint64(len(payload)))
	protoLen := 1 + vn + len(payload)

	frame := make([]byte, 5+protoLen)
	frame[0] = 0x00
	binary.BigEndian.PutUint32(frame[1:5], uint32(protoLen))
	frame[5] = 0x0A
	copy(frame[6:6+vn], lenVarint[:vn])
	copy(frame[6+vn:], payload)
	return frame
}

func readGRPCDataFrame(r io.Reader) ([]byte, error) {
	var prefix [5]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	if prefix[0] != 0x00 {
		return nil, fmt.Errorf("vless grpc: unsupported compression flag 0x%02x", prefix[0])
	}
	msgLen := binary.BigEndian.Uint32(prefix[1:5])
	if msgLen > maxGRPCMessageBytes {
		return nil, fmt.Errorf("vless grpc: message size %d exceeds limit %d", msgLen, maxGRPCMessageBytes)
	}
	if msgLen == 0 {
		return nil, nil
	}

	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(r, msg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}

	var out []byte
	pos := 0
	for pos < len(msg) {
		key, kn := binary.Uvarint(msg[pos:])
		if kn <= 0 {
			return nil, errors.New("vless grpc: malformed protobuf field key")
		}
		pos += kn
		fieldNum := key >> 3
		wireType := key & 0x07

		switch wireType {
		case 0: // varint
			_, vn := binary.Uvarint(msg[pos:])
			if vn <= 0 {
				return nil, errors.New("vless grpc: malformed protobuf varint")
			}
			pos += vn
		case 1: // 64-bit
			if pos+8 > len(msg) {
				return nil, errors.New("vless grpc: truncated protobuf fixed64")
			}
			pos += 8
		case 2: // length-delimited
			dLen, ln := binary.Uvarint(msg[pos:])
			if ln <= 0 || dLen > uint64(len(msg)-pos-ln) {
				return nil, errors.New("vless grpc: truncated protobuf length-delimited field")
			}
			pos += ln
			chunk := msg[pos : pos+int(dLen)]
			pos += int(dLen)
			if fieldNum == 1 && len(chunk) > 0 {
				if out == nil {
					out = chunk
				} else {
					out = append(out, chunk...)
				}
			}
		case 5: // 32-bit
			if pos+4 > len(msg) {
				return nil, errors.New("vless grpc: truncated protobuf fixed32")
			}
			pos += 4
		default:
			return nil, fmt.Errorf("vless grpc: unsupported protobuf wire type %d", wireType)
		}
	}
	return out, nil
}

type h2StreamConn struct {
	pipe         *streamPipe
	reader       *bodyStreamReader
	streamCancel context.CancelFunc
	localAddr    net.Addr
	remoteAddr   net.Addr
	rtCloser     func()
	frameEncode  func(payload []byte) []byte
	maxChunk     int

	dlMu        sync.Mutex
	writeDL     time.Time
	writeDLWake chan struct{}

	errMu     sync.Mutex
	streamErr error

	bodyMu   sync.Mutex
	respBody io.ReadCloser
	closed   bool

	closeOnce sync.Once
}

func (c *h2StreamConn) setStreamErr(err error) {
	if err == nil {
		return
	}
	c.errMu.Lock()
	if c.streamErr == nil {
		c.streamErr = err
	}
	c.errMu.Unlock()
}

func (c *h2StreamConn) getStreamErr() error {
	c.errMu.Lock()
	err := c.streamErr
	c.errMu.Unlock()
	return err
}

func (c *h2StreamConn) setRespBody(b io.ReadCloser) bool {
	c.bodyMu.Lock()
	defer c.bodyMu.Unlock()
	if c.closed {
		return false
	}
	c.respBody = b
	return true
}

func (c *h2StreamConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *h2StreamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.getStreamErr(); err != nil {
		return 0, err
	}

	chunkLimit := c.maxChunk
	if chunkLimit <= 0 {
		chunkLimit = len(p)
	}

	written := 0
	for off := 0; off < len(p); off += chunkLimit {
		end := off + chunkLimit
		if end > len(p) {
			end = len(p)
		}
		chunk := p[off:end]
		wire := chunk
		if c.frameEncode != nil {
			wire = c.frameEncode(chunk)
		}
		if _, err := c.pipe.WriteWithDeadline(wire, c.getWriteDeadline, c.writeDLWake); err != nil {
			if sErr := c.getStreamErr(); sErr != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				return written, sErr
			}
			return written, err
		}
		written += len(chunk)
	}
	return written, nil
}

func (c *h2StreamConn) CloseWrite() error {
	return c.pipe.CloseWrite()
}

func (c *h2StreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.bodyMu.Lock()
		c.closed = true
		rb := c.respBody
		c.respBody = nil
		c.bodyMu.Unlock()

		c.pipe.CloseWithError(net.ErrClosed)
		c.reader.Close()
		if rb != nil {
			_ = rb.Close()
		}
		if c.streamCancel != nil {
			c.streamCancel()
		}
		if c.rtCloser != nil {
			c.rtCloser()
		}
	})
	return nil
}

func (c *h2StreamConn) LocalAddr() net.Addr {
	if c.localAddr != nil {
		return c.localAddr
	}
	return &net.TCPAddr{}
}

func (c *h2StreamConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return &net.TCPAddr{}
}

func (c *h2StreamConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *h2StreamConn) SetReadDeadline(t time.Time) error {
	c.reader.SetReadDeadline(t)
	return nil
}

func (c *h2StreamConn) SetWriteDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.writeDL = t
	c.dlMu.Unlock()
	signalWake(c.writeDLWake)
	return nil
}

func (c *h2StreamConn) getWriteDeadline() time.Time {
	c.dlMu.Lock()
	dl := c.writeDL
	c.dlMu.Unlock()
	return dl
}

func makeTrackedDialTLS(
	firstConn net.Conn,
	tracker *connTracker,
	dialer protocols.DialFunc,
	ep protocols.Endpoint,
	sec string,
	isReality bool,
	serverPubKey *ecdh.PublicKey,
	shortID [8]byte,
	alpn []string,
) func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
	var firstMu sync.Mutex
	return func(dCtx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
		firstMu.Lock()
		fc := firstConn
		firstConn = nil
		firstMu.Unlock()
		if fc != nil {
			return fc, nil
		}
		nc, _, err := dialSecureTransportConn(dCtx, dialer, ep, sec, isReality, serverPubKey, shortID, alpn)
		if err != nil {
			return nil, err
		}
		if !tracker.add(nc) {
			_ = nc.Close()
			return nil, net.ErrClosed
		}
		return nc, nil
	}
}

func dialGRPC(
	ctx context.Context,
	dialer protocols.DialFunc,
	ep protocols.Endpoint,
	sec string,
	isReality bool,
	serverPubKey *ecdh.PublicKey,
	shortID [8]byte,
) (net.Conn, error) {
	svcPath, err := normalizeGRPCServicePath(ep)
	if err != nil {
		return nil, err
	}
	host := ep.EffectiveHostHeader()
	if strings.ContainsAny(host, "\r\n") {
		return nil, errors.New("vless grpc: invalid CRLF in host")
	}

	var alpn []string
	scheme := "http"
	if isReality || sec == "tls" {
		alpn = []string{"h2"}
		scheme = "https"
	}

	firstConn, negProto, err := dialSecureTransportConn(ctx, dialer, ep, sec, isReality, serverPubKey, shortID, alpn)
	if err != nil {
		return nil, err
	}
	if sec == "tls" && negProto != "" && negProto != "h2" {
		_ = firstConn.Close()
		return nil, fmt.Errorf("vless grpc: server negotiated ALPN %q instead of h2", negProto)
	}

	tracker := &connTracker{}
	tracker.add(firstConn)

	h2tr := &http2.Transport{
		AllowHTTP:          scheme == "http",
		DisableCompression: true,
		DialTLSContext: makeTrackedDialTLS(
			firstConn, tracker, dialer, ep, sec, isReality, serverPubKey, shortID, alpn,
		),
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	pipe := newStreamPipe()
	reader := newBodyStreamReader()

	u := &url.URL{
		Scheme: scheme,
		Host:   ep.Address(),
		Path:   svcPath,
	}
	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, u.String(), pipe)
	if err != nil {
		streamCancel()
		tracker.closeAll()
		return nil, fmt.Errorf("vless grpc: build request: %w", err)
	}
	if strings.TrimSpace(ep.HostHeader) != "" || strings.TrimSpace(ep.SNI) != "" {
		req.Host = formatHTTPHostHeader(host)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("User-Agent", defaultGRPCUserAgent)

	conn := &h2StreamConn{
		pipe:         pipe,
		reader:       reader,
		streamCancel: streamCancel,
		localAddr:    firstConn.LocalAddr(),
		remoteAddr:   firstConn.RemoteAddr(),
		rtCloser: func() {
			h2tr.CloseIdleConnections()
			tracker.closeAll()
		},
		frameEncode: encodeGRPCFrame,
		maxChunk:    grpcMaxWriteChunk,
		writeDLWake: make(chan struct{}, 1),
	}

	go func() {
		resp, rtErr := h2tr.RoundTrip(req)
		if rtErr != nil {
			conn.setStreamErr(rtErr)
			pipe.CloseWithError(rtErr)
			reader.push(nil, rtErr)
			return
		}
		if !conn.setRespBody(resp.Body) {
			_ = resp.Body.Close()
			return
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			statusErr := fmt.Errorf("vless grpc: unexpected HTTP status %d %s", resp.StatusCode, resp.Status)
			conn.setStreamErr(statusErr)
			pipe.CloseWithError(statusErr)
			reader.push(nil, statusErr)
			return
		}
		if gs := strings.TrimSpace(resp.Header.Get("Grpc-Status")); gs != "" && gs != "0" {
			_ = resp.Body.Close()
			grpcErr := fmt.Errorf("vless grpc: status %s (%s)", gs, resp.Header.Get("Grpc-Message"))
			conn.setStreamErr(grpcErr)
			pipe.CloseWithError(grpcErr)
			reader.push(nil, grpcErr)
			return
		}

		for {
			payload, fErr := readGRPCDataFrame(resp.Body)
			if len(payload) > 0 {
				if !reader.push(payload, nil) {
					_ = resp.Body.Close()
					return
				}
			}
			if fErr != nil {
				if errors.Is(fErr, io.EOF) {
					if gs := strings.TrimSpace(resp.Trailer.Get("Grpc-Status")); gs != "" && gs != "0" {
						fErr = fmt.Errorf("vless grpc: status %s (%s)", gs, resp.Trailer.Get("Grpc-Message"))
					}
				}
				reader.push(nil, fErr)
				_ = resp.Body.Close()
				return
			}
		}
	}()

	return conn, nil
}

func dialXHTTP(
	ctx context.Context,
	dialer protocols.DialFunc,
	ep protocols.Endpoint,
	sec string,
	isReality bool,
	serverPubKey *ecdh.PublicKey,
	shortID [8]byte,
) (net.Conn, error) {
	mode := strings.ToLower(strings.TrimSpace(ep.Mode))
	switch mode {
	case "", "auto", "stream-one", "packet-up", "stream-up":
	default:
		return nil, fmt.Errorf("vless xhttp: unsupported mode %q", ep.Mode)
	}

	normPath, err := normalizeHTTPPath(ep.Path)
	if err != nil {
		return nil, err
	}
	host := ep.EffectiveHostHeader()
	if strings.ContainsAny(host, "\r\n") {
		return nil, errors.New("vless xhttp: invalid CRLF in host")
	}

	alpn := ep.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}

	firstConn, negProto, err := dialSecureTransportConn(ctx, dialer, ep, sec, isReality, serverPubKey, shortID, alpn)
	if err != nil {
		return nil, err
	}

	useH2 := true
	scheme := "http"
	if isReality {
		scheme = "https"
		useH2 = negProto != "http/1.1"
	} else if sec == "tls" {
		scheme = "https"
		if negProto == "h2" {
			useH2 = true
		} else if negProto == "http/1.1" {
			useH2 = false
		} else {
			useH2 = len(ep.ALPN) == 1 && ep.ALPN[0] == "h2"
		}
	} else {
		if len(ep.ALPN) > 0 && !slices.Contains(ep.ALPN, "h2") && slices.Contains(ep.ALPN, "http/1.1") {
			useH2 = false
		}
	}

	tracker := &connTracker{}
	tracker.add(firstConn)

	subALPN := []string{"http/1.1"}
	if useH2 {
		subALPN = []string{"h2"}
	}
	dialTLSFunc := makeTrackedDialTLS(
		firstConn, tracker, dialer, ep, sec, isReality, serverPubKey, shortID, subALPN,
	)

	var rt http.RoundTripper
	var rtCloser func()
	if useH2 {
		h2tr := &http2.Transport{
			AllowHTTP:          scheme == "http",
			DisableCompression: true,
			DialTLSContext:     dialTLSFunc,
		}
		rt = h2tr
		rtCloser = func() {
			h2tr.CloseIdleConnections()
			tracker.closeAll()
		}
	} else {
		var protos http.Protocols
		protos.SetHTTP1(true)
		h1tr := &http.Transport{
			DisableCompression:  true,
			MaxIdleConnsPerHost: 4,
			Protocols:           &protos,
		}
		if scheme == "https" {
			h1tr.DialTLSContext = func(dCtx context.Context, network, addr string) (net.Conn, error) {
				return dialTLSFunc(dCtx, network, addr, nil)
			}
		} else {
			h1tr.DialContext = func(dCtx context.Context, network, addr string) (net.Conn, error) {
				return dialTLSFunc(dCtx, network, addr, nil)
			}
		}
		rt = h1tr
		rtCloser = func() {
			h1tr.CloseIdleConnections()
			tracker.closeAll()
		}
	}

	switch mode {
	case "packet-up", "stream-up":
		return dialXHTTPPacketUp(rt, rtCloser, ep, scheme, normPath, host, firstConn.LocalAddr(), firstConn.RemoteAddr())
	default:
		return dialXHTTPStreamOne(rt, rtCloser, ep, scheme, normPath, host, firstConn.LocalAddr(), firstConn.RemoteAddr())
	}
}

func dialXHTTPStreamOne(
	rt http.RoundTripper,
	rtCloser func(),
	ep protocols.Endpoint,
	scheme string,
	normPath string,
	host string,
	localAddr net.Addr,
	remoteAddr net.Addr,
) (net.Conn, error) {
	padding, err := generateXPadding()
	if err != nil {
		rtCloser()
		return nil, err
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	pipe := newStreamPipe()
	reader := newBodyStreamReader()

	u := &url.URL{
		Scheme: scheme,
		Host:   ep.Address(),
	}
	reqURL := u.String() + normPath
	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, reqURL, pipe)
	if err != nil {
		streamCancel()
		rtCloser()
		return nil, fmt.Errorf("vless xhttp: build request: %w", err)
	}
	if strings.TrimSpace(ep.HostHeader) != "" || strings.TrimSpace(ep.SNI) != "" {
		req.Host = formatHTTPHostHeader(host)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("X-Padding", padding)
	req.Header.Set("User-Agent", defaultHTTPUserAgent)

	conn := &h2StreamConn{
		pipe:         pipe,
		reader:       reader,
		streamCancel: streamCancel,
		localAddr:    localAddr,
		remoteAddr:   remoteAddr,
		rtCloser:     rtCloser,
		writeDLWake:  make(chan struct{}, 1),
	}

	go func() {
		resp, rtErr := rt.RoundTrip(req)
		if rtErr != nil {
			conn.setStreamErr(rtErr)
			pipe.CloseWithError(rtErr)
			reader.push(nil, rtErr)
			return
		}
		if !conn.setRespBody(resp.Body) {
			_ = resp.Body.Close()
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			statusErr := fmt.Errorf("vless xhttp: POST %s returned HTTP %d %s", normPath, resp.StatusCode, resp.Status)
			conn.setStreamErr(statusErr)
			pipe.CloseWithError(statusErr)
			reader.push(nil, statusErr)
			return
		}

		for {
			buf := make([]byte, 32*1024)
			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				if !reader.push(buf[:n], nil) {
					_ = resp.Body.Close()
					return
				}
			}
			if rErr != nil {
				reader.push(nil, rErr)
				_ = resp.Body.Close()
				return
			}
		}
	}()

	return conn, nil
}

type xhttpPacketUpConn struct {
	rt           http.RoundTripper
	rtCloser     func()
	streamCtx    context.Context
	streamCancel context.CancelFunc
	baseURL      string
	hostHeader   string
	postPathFn   func(seq uint64) string
	reader       *bodyStreamReader
	localAddr    net.Addr
	remoteAddr   net.Addr

	writeMu     sync.Mutex
	seq         uint64
	writeClosed bool

	dlMu    sync.Mutex
	writeDL time.Time

	bodyMu   sync.Mutex
	respBody io.ReadCloser
	closed   bool

	closeOnce sync.Once
}

func dialXHTTPPacketUp(
	rt http.RoundTripper,
	rtCloser func(),
	ep protocols.Endpoint,
	scheme string,
	normPath string,
	host string,
	localAddr net.Addr,
	remoteAddr net.Addr,
) (net.Conn, error) {
	sessionID, err := generateXHTTPSessionID()
	if err != nil {
		rtCloser()
		return nil, err
	}
	padding, err := generateXPadding()
	if err != nil {
		rtCloser()
		return nil, err
	}

	getPath, postPathFn := buildXHTTPPacketPaths(normPath, sessionID)
	baseURL := (&url.URL{
		Scheme: scheme,
		Host:   ep.Address(),
	}).String()

	var overrideHost string
	if strings.TrimSpace(ep.HostHeader) != "" || strings.TrimSpace(ep.SNI) != "" {
		overrideHost = formatHTTPHostHeader(host)
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	reader := newBodyStreamReader()

	getReq, err := http.NewRequestWithContext(streamCtx, http.MethodGet, baseURL+getPath, nil)
	if err != nil {
		streamCancel()
		rtCloser()
		return nil, fmt.Errorf("vless xhttp: build GET request: %w", err)
	}
	if overrideHost != "" {
		getReq.Host = overrideHost
	}
	getReq.Header.Set("Cache-Control", "no-store")
	getReq.Header.Set("X-Padding", padding)
	getReq.Header.Set("User-Agent", defaultHTTPUserAgent)

	conn := &xhttpPacketUpConn{
		rt:           rt,
		rtCloser:     rtCloser,
		streamCtx:    streamCtx,
		streamCancel: streamCancel,
		baseURL:      baseURL,
		hostHeader:   overrideHost,
		postPathFn:   postPathFn,
		reader:       reader,
		localAddr:    localAddr,
		remoteAddr:   remoteAddr,
	}

	go func() {
		resp, rtErr := rt.RoundTrip(getReq)
		if rtErr != nil {
			reader.push(nil, rtErr)
			return
		}
		conn.bodyMu.Lock()
		if conn.closed {
			conn.bodyMu.Unlock()
			_ = resp.Body.Close()
			return
		}
		conn.respBody = resp.Body
		conn.bodyMu.Unlock()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			reader.push(nil, fmt.Errorf("vless xhttp: GET %s returned HTTP %d %s", getPath, resp.StatusCode, resp.Status))
			return
		}

		for {
			buf := make([]byte, 32*1024)
			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				if !reader.push(buf[:n], nil) {
					_ = resp.Body.Close()
					return
				}
			}
			if rErr != nil {
				reader.push(nil, rErr)
				_ = resp.Body.Close()
				return
			}
		}
	}()

	return conn, nil
}

func (c *xhttpPacketUpConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *xhttpPacketUpConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.bodyMu.Lock()
	isClosed := c.closed
	c.bodyMu.Unlock()
	if isClosed {
		return 0, net.ErrClosed
	}
	if c.writeClosed {
		return 0, io.ErrClosedPipe
	}

	written := 0
	for off := 0; off < len(p); off += xhttpMaxUploadChunk {
		end := off + xhttpMaxUploadChunk
		if end > len(p) {
			end = len(p)
		}
		chunk := p[off:end]

		padding, err := generateXPadding()
		if err != nil {
			return written, err
		}

		reqCtx := c.streamCtx
		var cancel context.CancelFunc
		dl := c.getWriteDeadline()
		if !dl.IsZero() {
			if !time.Now().Before(dl) {
				return written, os.ErrDeadlineExceeded
			}
			reqCtx, cancel = context.WithDeadline(c.streamCtx, dl)
		}

		postPath := c.postPathFn(c.seq)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+postPath, bytes.NewReader(chunk))
		if err != nil {
			if cancel != nil {
				cancel()
			}
			return written, fmt.Errorf("vless xhttp: build POST request: %w", err)
		}
		req.ContentLength = int64(len(chunk))
		if c.hostHeader != "" {
			req.Host = c.hostHeader
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("X-Padding", padding)
		req.Header.Set("User-Agent", defaultHTTPUserAgent)

		resp, err := c.rt.RoundTrip(req)
		if cancel != nil {
			dlExpired := errors.Is(reqCtx.Err(), context.DeadlineExceeded) && c.streamCtx.Err() == nil
			cancel()
			if err != nil && dlExpired {
				return written, os.ErrDeadlineExceeded
			}
		}
		if err != nil {
			return written, fmt.Errorf("vless xhttp: POST %s: %w", postPath, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return written, fmt.Errorf("vless xhttp: POST %s returned HTTP %d %s", postPath, resp.StatusCode, resp.Status)
		}

		c.seq++
		written += len(chunk)
	}
	return written, nil
}

func (c *xhttpPacketUpConn) CloseWrite() error {
	c.writeMu.Lock()
	c.writeClosed = true
	c.writeMu.Unlock()
	return nil
}

func (c *xhttpPacketUpConn) Close() error {
	c.closeOnce.Do(func() {
		c.bodyMu.Lock()
		c.closed = true
		rb := c.respBody
		c.respBody = nil
		c.bodyMu.Unlock()

		c.reader.Close()
		if rb != nil {
			_ = rb.Close()
		}
		c.streamCancel()
		if c.rtCloser != nil {
			c.rtCloser()
		}
	})
	return nil
}

func (c *xhttpPacketUpConn) LocalAddr() net.Addr {
	if c.localAddr != nil {
		return c.localAddr
	}
	return &net.TCPAddr{}
}

func (c *xhttpPacketUpConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return &net.TCPAddr{}
}

func (c *xhttpPacketUpConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *xhttpPacketUpConn) SetReadDeadline(t time.Time) error {
	c.reader.SetReadDeadline(t)
	return nil
}

func (c *xhttpPacketUpConn) SetWriteDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.writeDL = t
	c.dlMu.Unlock()
	return nil
}

func (c *xhttpPacketUpConn) getWriteDeadline() time.Time {
	c.dlMu.Lock()
	dl := c.writeDL
	c.dlMu.Unlock()
	return dl
}
