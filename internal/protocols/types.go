package protocols

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Endpoint describes a remote proxy node and its transport/security parameters.
type Endpoint struct {
	Protocol    string
	Host        string
	Port        int
	Secret      string
	Username    string
	Password    string
	Plugin      string
	Flow        string
	Transport   string
	Path        string
	HostHeader  string
	SNI         string
	Security    string
	PublicKey   string
	PrivateKey  string
	ShortID     string
	Fingerprint string
	Method      string
	Mode        string
	ServiceName string
	ALPN        []string
	Insecure    bool
	AWGJc       int
	AWGJmin     int
	AWGJmax     int
	AWGH1       int
	AWGH2       int
	AWGH3       int
	AWGH4       int
	AWGS1       int
	AWGS2       int
	AWGS3       int
	AWGS4       int
	AWGI1       string
	AWGI2       string
	AWGI3       string
	AWGI4       string
	AWGI5       string
}

// Address returns host:port for dialing the endpoint.
func (e Endpoint) Address() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
}

// EffectiveSNI returns SNI, falling back to HostHeader and then Host.
func (e Endpoint) EffectiveSNI() string {
	if s := strings.TrimSpace(e.SNI); s != "" {
		return s
	}
	if h := strings.TrimSpace(e.HostHeader); h != "" {
		return h
	}
	return strings.TrimSpace(e.Host)
}

// EffectiveHostHeader returns HostHeader, falling back to SNI and then Host.
func (e Endpoint) EffectiveHostHeader() string {
	if h := strings.TrimSpace(e.HostHeader); h != "" {
		return h
	}
	if s := strings.TrimSpace(e.SNI); s != "" {
		return s
	}
	return strings.TrimSpace(e.Host)
}

// ErrUDPNotSupported is returned when a proxy protocol does not support UDP relay.
var ErrUDPNotSupported = errors.New("protocol does not support UDP relay")

// DialFunc dials a network connection to addr.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// DefaultDialer dials TCP/UDP using net.Dialer.
func DefaultDialer(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// ListenPacketFunc opens a local UDP PacketConn (e.g. bound to a physical NIC to avoid TUN loops).
type ListenPacketFunc func(ctx context.Context, network string) (net.PacketConn, error)

// DefaultPacketListener listens on an ephemeral local UDP port using net.ListenConfig.
func DefaultPacketListener(ctx context.Context, network string) (net.PacketConn, error) {
	if network == "" {
		network = "udp"
	}
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, ":0")
}

// ResolveUDPAddrWithDialer resolves host:port to a *net.UDPAddr without invoking the blocking
// OS net.ResolveUDPAddr path when host is already an IP or when dialer can resolve via physical NIC.
func ResolveUDPAddrWithDialer(ctx context.Context, dialer DialFunc, host string, port int) (*net.UDPAddr, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid UDP port %d", port)
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if cleanHost == "" {
		return nil, errors.New("empty UDP host")
	}
	if ip := net.ParseIP(cleanHost); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	target := net.JoinHostPort(cleanHost, strconv.Itoa(port))
	if dialer != nil {
		probeConn, err := dialer(ctx, "udp", target)
		if err == nil && probeConn != nil {
			rAddr := probeConn.RemoteAddr()
			_ = probeConn.Close()
			if ua, ok := rAddr.(*net.UDPAddr); ok && ua.IP != nil {
				return &net.UDPAddr{IP: ua.IP, Port: port, Zone: ua.Zone}, nil
			}
			if rAddr != nil {
				if rh, _, sErr := net.SplitHostPort(rAddr.String()); sErr == nil {
					if ip := net.ParseIP(strings.Trim(rh, "[]")); ip != nil {
						return &net.UDPAddr{IP: ip, Port: port}, nil
					}
				}
			}
		}
	}

	addrs, err := (&net.Resolver{}).LookupIPAddr(ctx, cleanHost)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if v4 := a.IP.To4(); v4 != nil {
			return &net.UDPAddr{IP: v4, Port: port, Zone: a.Zone}, nil
		}
	}
	for _, a := range addrs {
		if a.IP != nil {
			return &net.UDPAddr{IP: a.IP, Port: port, Zone: a.Zone}, nil
		}
	}
	return nil, fmt.Errorf("no IP addresses found for %q", host)
}

// TargetAddr implements net.Addr for UDP targets relayed through stream or packet proxies.
type TargetAddr string

// Network returns "udp".
func (a TargetAddr) Network() string { return "udp" }

// String returns the target host:port address string.
func (a TargetAddr) String() string { return string(a) }

// ParseTargetAddr splits host:port and validates the TCP port.
func ParseTargetAddr(targetAddr string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return "", 0, fmt.Errorf("invalid target port in %q", targetAddr)
	}
	return host, uint16(portNum), nil
}

// EncodeSOCKS5Addr encodes an address in SOCKS5 format:
// [ATYP(1)][ADDR][PORT(2 big-endian)], where ATYP 0x01=IPv4, 0x03=Domain, 0x04=IPv6.
func EncodeSOCKS5Addr(targetAddr string) ([]byte, error) {
	host, port, err := ParseTargetAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = make([]byte, 0, 1+4+2)
			out = append(out, 0x01)
			out = append(out, ip4...)
		} else if ip16 := ip.To16(); ip16 != nil {
			out = make([]byte, 0, 1+16+2)
			out = append(out, 0x04)
			out = append(out, ip16...)
		} else {
			return nil, fmt.Errorf("invalid IP address %q", host)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid domain length for %q", host)
		}
		out = make([]byte, 0, 1+1+len(host)+2)
		out = append(out, 0x03, byte(len(host)))
		out = append(out, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	out = append(out, portBuf[:]...)
	return out, nil
}

// DecodeSOCKS5Addr decodes a SOCKS5 address [ATYP(1)][ADDR][PORT(2 big-endian)] from b.
// Returns host:port, number of bytes consumed, and any bounds or format error.
func DecodeSOCKS5Addr(b []byte) (addr string, consumed int, err error) {
	if len(b) < 1 {
		return "", 0, errors.New("socks5 addr: empty buffer")
	}
	var host string
	var addrEnd int

	switch b[0] {
	case 0x01: // IPv4 (1 + 4 + 2 = 7 bytes)
		if len(b) < 7 {
			return "", 0, fmt.Errorf("socks5 addr: truncated IPv4 address (%d bytes)", len(b))
		}
		host = net.IP(b[1:5]).String()
		addrEnd = 5
	case 0x03: // Domain (1 + 1 + domLen + 2)
		if len(b) < 2 {
			return "", 0, errors.New("socks5 addr: truncated domain length")
		}
		domLen := int(b[1])
		if domLen == 0 {
			return "", 0, errors.New("socks5 addr: empty domain name")
		}
		if len(b) < 2+domLen+2 {
			return "", 0, fmt.Errorf("socks5 addr: truncated domain address (%d < %d)", len(b), 2+domLen+2)
		}
		host = string(b[2 : 2+domLen])
		addrEnd = 2 + domLen
	case 0x04: // IPv6 (1 + 16 + 2 = 19 bytes)
		if len(b) < 19 {
			return "", 0, fmt.Errorf("socks5 addr: truncated IPv6 address (%d bytes)", len(b))
		}
		host = net.IP(b[1:17]).String()
		addrEnd = 17
	default:
		return "", 0, fmt.Errorf("socks5 addr: unsupported ATYP 0x%02x", b[0])
	}

	port := binary.BigEndian.Uint16(b[addrEnd : addrEnd+2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), addrEnd + 2, nil
}

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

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

// WSUpgrade performs an RFC 6455 HTTP/1.1 WebSocket client upgrade over conn
// and returns a net.Conn that frames reads and writes as WebSocket binary frames.
func WSUpgrade(ctx context.Context, conn net.Conn, host, path string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("ws: nil connection")
	}
	if strings.ContainsAny(host, "\r\n") || strings.ContainsAny(path, "\r\n") {
		return nil, errors.New("ws: invalid CRLF in host or path")
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		defer conn.SetDeadline(time.Time{})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	var nonce [16]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("ws: key generation failed: %w", err)
	}
	secKey := base64.StdEncoding.EncodeToString(nonce[:])

	formattedHost := formatHTTPHostHeader(host)
	var reqBuilder strings.Builder
	reqBuilder.WriteString("GET ")
	reqBuilder.WriteString(path)
	reqBuilder.WriteString(" HTTP/1.1\r\n")
	if formattedHost != "" {
		reqBuilder.WriteString("Host: ")
		reqBuilder.WriteString(formattedHost)
		reqBuilder.WriteString("\r\n")
	}
	reqBuilder.WriteString("Upgrade: websocket\r\n")
	reqBuilder.WriteString("Connection: Upgrade\r\n")
	reqBuilder.WriteString("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n")
	reqBuilder.WriteString("Sec-WebSocket-Key: ")
	reqBuilder.WriteString(secKey)
	reqBuilder.WriteString("\r\n")
	reqBuilder.WriteString("Sec-WebSocket-Version: 13\r\n\r\n")

	if _, err := io.WriteString(conn, reqBuilder.String()); err != nil {
		return nil, fmt.Errorf("ws: write upgrade request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, fmt.Errorf("ws: read upgrade response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("ws: unexpected HTTP status %d", resp.StatusCode)
	}

	sum := sha1.Sum([]byte(secKey + wsGUID))
	expectedAccept := base64.StdEncoding.EncodeToString(sum[:])
	if got := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")); got != expectedAccept {
		return nil, fmt.Errorf("ws: invalid Sec-WebSocket-Accept: got %q, want %q", got, expectedAccept)
	}

	return &wsConn{
		Conn: conn,
		br:   br,
	}, nil
}

type wsConn struct {
	net.Conn
	br        *bufio.Reader
	readMu    sync.Mutex
	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    atomic.Bool

	frameRemaining int64
	frameMasked    bool
	frameMaskKey   [4]byte
	frameMaskPos   int
}

func (w *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.readMu.Lock()
	readLocked := true
	defer func() {
		if readLocked {
			w.readMu.Unlock()
		}
	}()

	for w.frameRemaining == 0 {
		if w.closed.Load() {
			return 0, net.ErrClosed
		}
		var hdr [2]byte
		if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
			return 0, err
		}
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		payloadLen := int64(hdr[1] & 0x7F)

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			payloadLen = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			uLen := binary.BigEndian.Uint64(ext[:])
			if uLen > (1 << 30) {
				return 0, errors.New("ws: frame payload too large")
			}
			payloadLen = int64(uLen)
		}

		if opcode >= 0x08 && payloadLen > 125 {
			return 0, fmt.Errorf("ws: control frame opcode 0x%02x exceeds 125-byte RFC 6455 limit (%d)", opcode, payloadLen)
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, maskKey[:]); err != nil {
				return 0, err
			}
		}

		switch opcode {
		case 0x08: // Close
			if payloadLen > 0 {
				_, _ = io.CopyN(io.Discard, w.br, payloadLen)
			}
			return 0, io.EOF
		case 0x09: // Ping -> drain, release readMu, and reply Pong without lock inversion
			pingData := make([]byte, payloadLen)
			if payloadLen > 0 {
				if _, err := io.ReadFull(w.br, pingData); err != nil {
					return 0, err
				}
				if masked {
					for i := range pingData {
						pingData[i] ^= maskKey[i%4]
					}
				}
			}
			w.readMu.Unlock()
			readLocked = false
			if !w.closed.Load() {
				_ = w.writeFrame(0x0A, pingData)
			}
			w.readMu.Lock()
			readLocked = true
			continue
		case 0x0A: // Pong -> ignore
			if payloadLen > 0 {
				if _, err := io.CopyN(io.Discard, w.br, payloadLen); err != nil {
					return 0, err
				}
			}
			continue
		case 0x00, 0x01, 0x02:
			w.frameRemaining = payloadLen
			w.frameMasked = masked
			w.frameMaskKey = maskKey
			w.frameMaskPos = 0
		default:
			return 0, fmt.Errorf("ws: unsupported opcode 0x%02x", opcode)
		}
	}

	toRead := len(p)
	if int64(toRead) > w.frameRemaining {
		toRead = int(w.frameRemaining)
	}
	n, err := w.br.Read(p[:toRead])
	if n > 0 {
		if w.frameMasked {
			for i := 0; i < n; i++ {
				p[i] ^= w.frameMaskKey[(w.frameMaskPos+i)%4]
			}
			w.frameMaskPos = (w.frameMaskPos + n) % 4
		}
		w.frameRemaining -= int64(n)
	}
	return n, err
}

func (w *wsConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w.closed.Load() {
		return 0, net.ErrClosed
	}
	if err := w.writeFrame(0x02, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	if opcode >= 0x08 && len(payload) > 125 {
		return fmt.Errorf("ws: control frame payload exceeds 125 bytes (%d)", len(payload))
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closed.Load() && opcode != 0x08 {
		return net.ErrClosed
	}
	return w.writeFrameLocked(opcode, payload)
}

func (w *wsConn) writeFrameLocked(opcode byte, payload []byte) error {
	var maskKey [4]byte
	if _, err := io.ReadFull(rand.Reader, maskKey[:]); err != nil {
		return err
	}

	header := make([]byte, 0, 14)
	header = append(header, 0x80|opcode) // FIN=1

	n := len(payload)
	switch {
	case n < 126:
		header = append(header, 0x80|byte(n))
	case n <= 65535:
		header = append(header, 0x80|126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		header = append(header, ext[:]...)
	default:
		header = append(header, 0x80|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, ext[:]...)
	}
	header = append(header, maskKey[:]...)

	frame := make([]byte, len(header)+n)
	copy(frame, header)
	for i := 0; i < n; i++ {
		frame[len(header)+i] = payload[i] ^ maskKey[i%4]
	}

	_, err := w.Conn.Write(frame)
	return err
}

func (w *wsConn) CloseWrite() error {
	if cw, ok := w.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (w *wsConn) Close() error {
	var err error
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		if w.writeMu.TryLock() {
			_ = w.Conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_ = w.writeFrameLocked(0x08, nil)
			_ = w.Conn.SetWriteDeadline(time.Time{})
			w.writeMu.Unlock()
		}
		err = w.Conn.Close()
	})
	return err
}

// ResolveClientHelloID maps a fingerprint name to a uTLS ClientHelloID.
func ResolveClientHelloID(fp string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "edge":
		return utls.HelloEdge_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "android":
		return utls.HelloAndroid_11_OkHttp
	case "random", "randomized":
		return utls.HelloRandomized
	case "golang", "go":
		return utls.HelloGolang
	case "chrome", "":
		return utls.HelloChrome_120
	default:
		return utls.HelloChrome_120
	}
}

// DialUTLS wraps rawConn in uTLS and performs the handshake while explicitly applying alpn
// to the ClientHello ALPN extension (and dropping h2-only ALPS extensions if h2 is not requested).
func DialUTLS(ctx context.Context, rawConn net.Conn, sni string, insecure bool, alpn []string, id utls.ClientHelloID) (*utls.UConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	cfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: insecure,
		NextProtos:         alpn,
	}
	uConn := utls.UClient(rawConn, cfg, id)
	if len(alpn) > 0 && id != utls.HelloGolang {
		if err := uConn.BuildHandshakeState(); err != nil {
			return nil, err
		}
		if err := applyUTLSALPN(uConn, alpn); err != nil {
			// Fall back to Chrome preset when a randomized fingerprint omits ALPN extension.
			uConn = utls.UClient(rawConn, cfg, utls.HelloChrome_Auto)
			if err := uConn.BuildHandshakeState(); err != nil {
				return nil, err
			}
			if err := applyUTLSALPN(uConn, alpn); err != nil {
				return nil, err
			}
		}
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uConn, nil
}

func applyUTLSALPN(uConn *utls.UConn, alpn []string) error {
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
		return errors.New("utls preset missing ALPN extension")
	}
	uConn.Extensions = filtered
	if err := uConn.ApplyConfig(); err != nil {
		return err
	}
	return uConn.MarshalClientHello()
}
