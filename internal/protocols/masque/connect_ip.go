package masque

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ewwonet/internal/protocols/amneziawg"

	awgtun "github.com/amnezia-vpn/amneziawg-go/tun"
	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"golang.org/x/net/http2"
)

const (
	capsuleAddressAssign      uint64 = 0x01
	capsuleAddressRequest     uint64 = 0x02
	capsuleRouteAdvertisement uint64 = 0x03

	connectIPMTU          = 1242
	connectIPPacketOffset = 16

	cloudflareConnectIPURI   = "https://cloudflareaccess.com"
	cloudflareConnectIPProto = "cf-connect-ip"
)

var (
	// ErrConnectIPUnsupported indicates the remote HTTP/3 endpoint rejected CONNECT-IP
	// explicitly (e.g. HTTP 400/404/405/501) rather than failing at transport layer.
	ErrConnectIPUnsupported = errors.New("masque: endpoint does not support CONNECT-IP")
)

// ConnectIPSession owns a live CONNECT-IP tunnel (HTTP/3 or HTTP/2) backed by an
// in-process gVisor TCP/IP stack (zero OS TUN interface, zero goroutine leaks).
type ConnectIPSession struct {
	str     *http3.RequestStream
	qConn   *quic.Conn
	qTr     *quic.Transport
	pktConn net.PacketConn
	ownsUDP bool

	h2PipeW    io.Closer
	h2PipeR    io.Closer
	h2RespBody io.Closer
	h2Tr       *http2.Transport

	tunDev  awgtun.Device
	tnet    *amneziawg.Net
	localIP netip.Addr
	resolve func(ctx context.Context, host string) ([]net.IP, error)

	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closed    atomic.Bool
}

// UDPBinder opens a local UDP socket (such as tun.ListenPacketPhysical) so QUIC
// binds cleanly to the active physical NIC instead of looping back through ewwo-tun.
type UDPBinder func(ctx context.Context, network string) (net.PacketConn, error)

// BuildAddressAssignCapsule encodes an RFC 9484 ADDRESS_ASSIGN capsule containing
// one assigned IPv4 or IPv6 prefix (used cleanly for both protocol tests and negotiation).
func BuildAddressAssignCapsule(requestID uint64, prefix netip.Prefix) []byte {
	addr := prefix.Addr().Unmap()
	var body []byte
	body = quicvarint.Append(body, requestID)
	if addr.Is4() {
		body = append(body, 4)
		b4 := addr.As4()
		body = append(body, b4[:]...)
	} else {
		body = append(body, 6)
		b16 := addr.As16()
		body = append(body, b16[:]...)
	}
	body = append(body, byte(prefix.Bits()))

	var capBytes []byte
	capBytes = quicvarint.Append(capBytes, capsuleAddressAssign)
	capBytes = quicvarint.Append(capBytes, uint64(len(body)))
	capBytes = append(capBytes, body...)
	return capBytes
}

func readHTTPCapsule(r io.Reader) (cType uint64, payload []byte, err error) {
	br := quicvarint.NewReader(r)
	cType, err = quicvarint.Read(br)
	if err != nil {
		return 0, nil, err
	}
	cLen, err := quicvarint.Read(br)
	if err != nil {
		return 0, nil, err
	}
	if cLen > 65536 {
		return 0, nil, fmt.Errorf("masque: RFC 9484 capsule length %d exceeds limit", cLen)
	}
	payload = make([]byte, cLen)
	if cLen > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return cType, payload, nil
}

func parseAddressAssignIP(payload []byte) (netip.Addr, bool) {
	offset := 0
	for offset < len(payload) {
		val, n, err := quicvarint.Parse(payload[offset:])
		if err != nil || n <= 0 {
			return netip.Addr{}, false
		}
		_ = val
		offset += n
		if offset >= len(payload) {
			return netip.Addr{}, false
		}
		ipVer := payload[offset]
		offset++
		switch ipVer {
		case 4:
			if offset+5 > len(payload) {
				return netip.Addr{}, false
			}
			var a4 [4]byte
			copy(a4[:], payload[offset:offset+4])
			offset += 5 // 4 bytes IPv4 + 1 byte prefix len
			ip := netip.AddrFrom4(a4)
			if ip.IsValid() && !ip.IsUnspecified() {
				return ip, true
			}
		case 6:
			if offset+17 > len(payload) {
				return netip.Addr{}, false
			}
			var a16 [16]byte
			copy(a16[:], payload[offset:offset+16])
			offset += 17 // 16 bytes IPv6 + 1 byte prefix len
			ip := netip.AddrFrom16(a16)
			if ip.IsValid() && !ip.IsUnspecified() {
				return ip, true
			}
		default:
			return netip.Addr{}, false
		}
	}
	return netip.Addr{}, false
}

func calculateIPv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func normalizeOutgoingIPPacket(pkt []byte) ([]byte, bool) {
	if len(pkt) == 0 {
		return nil, false
	}
	out := append([]byte(nil), pkt...)
	switch out[0] >> 4 {
	case 4:
		if len(out) < 20 || out[8] <= 1 {
			return nil, false
		}
		out[8]--
		ihl := int(out[0]&0x0f) * 4
		if ihl < 20 || ihl > len(out) {
			ihl = 20
		}
		binary.BigEndian.PutUint16(out[10:12], calculateIPv4HeaderChecksum(out[:ihl]))
		return out, true
	case 6:
		if len(out) < 40 || out[7] <= 1 {
			return nil, false
		}
		out[7]--
		return out, true
	default:
		return nil, false
	}
}

func isValidReceivedIPPacket(pkt []byte) bool {
	if len(pkt) < 20 || len(pkt) > 65535 {
		return false
	}
	ver := pkt[0] >> 4
	return ver == 4 || ver == 6
}

func parseAssignedLocalAddr(assignedIPv4 string) netip.Addr {
	localAddr := netip.MustParseAddr("172.16.0.2")
	if trimmedIP := strings.TrimSpace(assignedIPv4); trimmedIP != "" {
		if parsed, pErr := netip.ParseAddr(trimmedIP); pErr == nil && parsed.IsValid() && !parsed.IsUnspecified() {
			localAddr = parsed.Unmap()
		}
	}
	return localAddr
}

// DialMASQUEConnectIP opens an HTTP/3 Extended CONNECT (connect-ip / cf-connect-ip)
// session over physical-NIC-bound UDP (when udpBinder != nil and target is non-loopback),
// attaches a userspace gVisor stack, and returns the live session + RTT in ms.
func DialMASQUEConnectIP(
	ctx context.Context,
	endpointAddr, serverName, assignedIPv4 string,
	tlsCfg *tls.Config,
	localUDP net.PacketConn,
	udpBinder UDPBinder,
	dnsResolve func(ctx context.Context, host string) ([]net.IP, error),
) (*ConnectIPSession, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	epAddr := strings.TrimSpace(endpointAddr)
	if epAddr == "" {
		epAddr = DefaultMASQUEEndpoint1
	}
	udpAddr, err := net.ResolveUDPAddr("udp", epAddr)
	if err != nil {
		return nil, 0, fmt.Errorf("masque: resolve CONNECT-IP endpoint %q: %w", epAddr, err)
	}

	var baseTLS *tls.Config
	if tlsCfg != nil {
		baseTLS = tlsCfg.Clone()
	} else {
		baseTLS = &tls.Config{}
	}
	sni := strings.TrimSpace(serverName)
	if sni != "" {
		baseTLS.ServerName = sni
	} else if strings.TrimSpace(baseTLS.ServerName) == "" {
		baseTLS.ServerName = DefaultMASQUESNI
	}
	h3TLS := http3.ConfigureTLSConfig(baseTLS)

	qCfg := &quic.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: defaultHandshakeTimeout,
		MaxIdleTimeout:       defaultIdleTimeout,
		KeepAlivePeriod:      10 * time.Second,
	}

	pktConn := localUDP
	ownsUDP := false
	if pktConn == nil {
		network := "udp"
		if udpAddr.IP != nil && udpAddr.IP.To4() != nil {
			network = "udp4"
		}
		if udpBinder != nil && (udpAddr.IP == nil || !udpAddr.IP.IsLoopback()) {
			sock, bErr := udpBinder(ctx, network)
			if bErr != nil {
				return nil, 0, fmt.Errorf("masque: bind physical udp for CONNECT-IP: %w", bErr)
			}
			pktConn = sock
			ownsUDP = true
		} else {
			sock, lErr := net.ListenUDP(network, nil)
			if lErr != nil {
				return nil, 0, fmt.Errorf("masque: listen local udp for CONNECT-IP: %w", lErr)
			}
			pktConn = sock
			ownsUDP = true
		}
	}

	qTr := &quic.Transport{Conn: pktConn, ConnectionIDLength: 20}
	start := time.Now()
	qConn, err := qTr.Dial(ctx, udpAddr, h3TLS, qCfg)
	if err != nil {
		cleanupDialResources(nil, nil, qTr, pktConn, ownsUDP)
		return nil, 0, fmt.Errorf("masque: quic dial %s: %w", epAddr, err)
	}

	h3Tr := &http3.Transport{
		TLSClientConfig:    h3TLS,
		QUICConfig:         qCfg,
		EnableDatagrams:    true,
		DisableCompression: true,
		AdditionalSettings: map[uint64]uint64{
			// Cloudflare quiche SETTINGS_H3_DATAGRAM_00 alongside RFC 9297 H3_DATAGRAM.
			0x276: 1,
		},
	}
	h3Conn := h3Tr.NewClientConn(qConn)

	select {
	case <-h3Conn.ReceivedSettings():
	case <-h3Conn.Context().Done():
		cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, fmt.Errorf("masque: connection closed awaiting HTTP/3 SETTINGS: %w", context.Cause(h3Conn.Context()))
	case <-ctx.Done():
		cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, ctx.Err()
	}

	peerSettings := h3Conn.Settings()
	if peerSettings == nil || !peerSettings.EnableDatagrams {
		cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, errors.New("masque: server did not advertise HTTP/3 datagram support")
	}

	type connectIPReqSpec struct {
		url   string
		host  string
		proto string
		ua    string
	}
	authority := baseTLS.ServerName
	rfcSpec := connectIPReqSpec{
		url:   fmt.Sprintf("https://%s/.well-known/masque/ip/*/*/", authority),
		host:  authority,
		proto: "connect-ip",
	}
	cfSpec := connectIPReqSpec{
		url:   cloudflareConnectIPURI,
		host:  "cloudflareaccess.com",
		proto: cloudflareConnectIPProto,
		ua:    "",
	}
	var attempts []connectIPReqSpec
	isCloudflareEdge := baseTLS.RootCAs == nil && strings.HasSuffix(strings.ToLower(authority), ".cloudflareclient.com") &&
		(udpAddr.IP == nil || !udpAddr.IP.IsLoopback())
	if isCloudflareEdge {
		attempts = []connectIPReqSpec{cfSpec, rfcSpec}
	} else {
		attempts = []connectIPReqSpec{rfcSpec, cfSpec}
	}

	var (
		str      *http3.RequestStream
		resp     *http.Response
		lastCode int
	)
	for idx, spec := range attempts {
		curStr, sErr := h3Conn.OpenRequestStream(ctx)
		if sErr != nil {
			cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
			return nil, 0, fmt.Errorf("masque: open CONNECT-IP stream: %w", sErr)
		}
		req, rErr := http.NewRequestWithContext(ctx, http.MethodConnect, spec.url, nil)
		if rErr != nil {
			_ = curStr.Close()
			cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
			return nil, 0, fmt.Errorf("masque: build CONNECT-IP request: %w", rErr)
		}
		req.Proto = spec.proto
		req.Host = spec.host
		req.Header.Set("Capsule-Protocol", "?1")
		if spec.proto == cloudflareConnectIPProto {
			req.Header.Set("User-Agent", spec.ua)
		}
		if sendErr := curStr.SendRequestHeader(req); sendErr != nil {
			_ = curStr.Close()
			cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
			return nil, 0, fmt.Errorf("masque: send CONNECT-IP header: %w", sendErr)
		}
		curResp, readErr := readHTTP3ResponseWithContext(ctx, curStr, qConn)
		if readErr != nil {
			_ = curStr.Close()
			cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
			return nil, 0, fmt.Errorf("masque: read CONNECT-IP response: %w", readErr)
		}
		if curResp.StatusCode == http.StatusOK {
			str = curStr
			resp = curResp
			break
		}
		lastCode = curResp.StatusCode
		_ = curStr.Close()
		if idx == len(attempts)-1 {
			cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
			if lastCode == http.StatusBadRequest ||
				lastCode == http.StatusForbidden ||
				lastCode == http.StatusNotFound ||
				lastCode == http.StatusMethodNotAllowed ||
				lastCode == http.StatusNotImplemented {
				return nil, 0, fmt.Errorf("%w (HTTP %d)", ErrConnectIPUnsupported, lastCode)
			}
			return nil, 0, fmt.Errorf("masque: CONNECT-IP rejected with HTTP %d", lastCode)
		}
	}
	_ = resp

	rttMs := int(time.Since(start).Milliseconds())
	if rttMs < 1 {
		rttMs = 1
	}

	localAddr := parseAssignedLocalAddr(assignedIPv4)

	// Read brief initial ADDRESS_ASSIGN capsule if immediately streamed by server.
	type capsuleReadResult struct {
		cType   uint64
		payload []byte
		err     error
	}
	capCh := make(chan capsuleReadResult, 1)
	go func() {
		cType, p, rErr := readHTTPCapsule(str)
		capCh <- capsuleReadResult{cType: cType, payload: p, err: rErr}
	}()
	select {
	case res := <-capCh:
		if res.err == nil && res.cType == capsuleAddressAssign {
			if ip, ok := parseAddressAssignIP(res.payload); ok {
				localAddr = ip
			}
		}
	case <-time.After(60 * time.Millisecond):
		// Server didn't emit immediate ADDRESS_ASSIGN capsule; drain lazily once loop starts.
	}

	dnsAddr := netip.MustParseAddr("1.1.1.1")
	tunDev, tnet, err := amneziawg.CreateNetTUN([]netip.Addr{localAddr}, []netip.Addr{dnsAddr}, connectIPMTU)
	if err != nil {
		cleanupDialResources(str, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, fmt.Errorf("masque: create gVisor stack for CONNECT-IP: %w", err)
	}

	sessCtx, cancel := context.WithCancel(context.Background())
	sess := &ConnectIPSession{
		str:     str,
		qConn:   qConn,
		qTr:     qTr,
		pktConn: pktConn,
		ownsUDP: ownsUDP,
		tunDev:  tunDev,
		tnet:    tnet,
		localIP: localAddr,
		resolve: dnsResolve,
		cancel:  cancel,
	}

	// TX pump: read IPv4/IPv6 packets emitted by gVisor and send as HTTP/3 Context ID 0x00 datagrams.
	sess.wg.Add(1)
	go func() {
		defer sess.wg.Done()
		pktBuf := make([]byte, connectIPPacketOffset+connectIPMTU+256)
		sizes := make([]int, 1)
		bufs := [][]byte{pktBuf}
		for {
			if sess.closed.Load() {
				return
			}
			n, rErr := tunDev.Read(bufs, sizes, connectIPPacketOffset)
			if rErr != nil {
				return
			}
			if n < 1 || sizes[0] <= 0 {
				continue
			}
			ipPkt, ok := normalizeOutgoingIPPacket(pktBuf[connectIPPacketOffset : connectIPPacketOffset+sizes[0]])
			if !ok {
				continue
			}
			dg := make([]byte, 1+len(ipPkt))
			dg[0] = 0x00 // RFC 9484 IP datagram Context ID 0
			copy(dg[1:], ipPkt)
			if sErr := str.SendDatagram(dg); sErr != nil {
				return
			}
		}
	}()

	// RX pump: receive HTTP/3 QUIC datagrams and inject Context ID 0x00 IP packets into gVisor.
	sess.wg.Add(1)
	go func() {
		defer sess.wg.Done()
		writeBuf := make([]byte, connectIPPacketOffset+65536)
		for {
			dg, rErr := str.ReceiveDatagram(sessCtx)
			if rErr != nil {
				return
			}
			ctxID, n, parseErr := quicvarint.Parse(dg)
			if parseErr != nil || ctxID != 0 {
				continue
			}
			ipPkt := dg[n:]
			if !isValidReceivedIPPacket(ipPkt) {
				continue
			}
			copy(writeBuf[connectIPPacketOffset:], ipPkt)
			_, _ = tunDev.Write([][]byte{writeBuf[:connectIPPacketOffset+len(ipPkt)]}, connectIPPacketOffset)
		}
	}()

	// Consume remaining background capsules until stream close so flow control never stalls.
	sess.wg.Add(1)
	go func() {
		defer sess.wg.Done()
		select {
		case _, ok := <-capCh:
			if !ok {
				return
			}
		default:
			select {
			case <-capCh:
			case <-sessCtx.Done():
				return
			}
		}
		for {
			if _, _, err := readHTTPCapsule(str); err != nil {
				return
			}
		}
	}()

	return sess, rttMs, nil
}

// DialMASQUEConnectIPH2 opens an HTTP/2 Extended CONNECT (cf-connect-ip over TLS/TCP)
// session via physical NIC TCP dialer when UDP/QUIC is blocked or throttled (e.g. by TSPU).
func DialMASQUEConnectIPH2(
	ctx context.Context,
	endpointAddr, serverName, assignedIPv4 string,
	tlsCfg *tls.Config,
	tcpDial func(ctx context.Context, network, addr string) (net.Conn, error),
	dnsResolve func(ctx context.Context, host string) ([]net.IP, error),
) (*ConnectIPSession, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	epAddr := strings.TrimSpace(endpointAddr)
	if epAddr == "" {
		epAddr = DefaultMASQUEEndpoint2
	}
	if _, _, err := net.SplitHostPort(epAddr); err != nil {
		return nil, 0, fmt.Errorf("masque: invalid H2 CONNECT-IP endpoint %q: %w", epAddr, err)
	}
	if tcpDial == nil {
		d := &net.Dialer{Timeout: defaultHandshakeTimeout}
		tcpDial = d.DialContext
	}

	var h2TLS *tls.Config
	if tlsCfg != nil {
		h2TLS = tlsCfg.Clone()
	} else {
		h2TLS = &tls.Config{}
	}
	if strings.TrimSpace(serverName) != "" {
		h2TLS.ServerName = strings.TrimSpace(serverName)
	} else if strings.TrimSpace(h2TLS.ServerName) == "" {
		h2TLS.ServerName = DefaultMASQUESNI
	}
	h2TLS.NextProtos = []string{"h2"}
	if len(h2TLS.CurvePreferences) == 0 {
		h2TLS.CurvePreferences = []tls.CurveID{tls.CurveP256, tls.X25519}
	}

	start := time.Now()
	h2Tr := &http2.Transport{
		TLSClientConfig: h2TLS,
		DialTLSContext: func(dctx context.Context, _ string, _ string, cfg *tls.Config) (net.Conn, error) {
			hsCtx, hsCancel := context.WithCancel(dctx)
			stopAfter := context.AfterFunc(ctx, hsCancel)
			defer stopAfter()
			defer hsCancel()

			rawTCP, dErr := tcpDial(hsCtx, "tcp", epAddr)
			if dErr != nil {
				return nil, fmt.Errorf("masque: dial H2 TCP %s: %w", epAddr, dErr)
			}
			tlsConn := tls.Client(rawTCP, cfg)
			if hsErr := tlsConn.HandshakeContext(hsCtx); hsErr != nil {
				_ = tlsConn.Close()
				return nil, fmt.Errorf("masque: H2 TLS handshake %s: %w", epAddr, hsErr)
			}
			return tlsConn, nil
		},
	}

	pr, pw := io.Pipe()
	u, _ := url.Parse(cloudflareConnectIPURI)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodConnect, u.String(), pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		h2Tr.CloseIdleConnections()
		return nil, 0, fmt.Errorf("masque: build H2 CONNECT-IP request: %w", err)
	}
	req.Host = "cloudflareaccess.com:443"
	req.ContentLength = -1
	req.Header = http.Header{
		"User-Agent":       []string{""},
		"cf-connect-proto": []string{cloudflareConnectIPProto},
		"pq-enabled":       []string{"false"},
	}

	type h2Resp struct {
		rsp *http.Response
		err error
	}
	respCh := make(chan h2Resp, 1)
	go func() {
		rsp, doErr := (&http.Client{Transport: h2Tr}).Do(req)
		respCh <- h2Resp{rsp: rsp, err: doErr}
	}()

	var rsp *http.Response
	select {
	case res := <-respCh:
		if res.err != nil {
			_ = pr.Close()
			_ = pw.Close()
			h2Tr.CloseIdleConnections()
			return nil, 0, fmt.Errorf("masque: H2 CONNECT-IP roundtrip: %w", res.err)
		}
		rsp = res.rsp
	case <-ctx.Done():
		_ = pr.Close()
		_ = pw.Close()
		h2Tr.CloseIdleConnections()
		return nil, 0, ctx.Err()
	}

	if rsp.StatusCode != http.StatusOK {
		_ = rsp.Body.Close()
		_ = pr.Close()
		_ = pw.Close()
		h2Tr.CloseIdleConnections()
		return nil, 0, fmt.Errorf("%w (H2 HTTP %d)", ErrConnectIPUnsupported, rsp.StatusCode)
	}

	rttMs := int(time.Since(start).Milliseconds())
	if rttMs < 1 {
		rttMs = 1
	}

	localAddr := parseAssignedLocalAddr(assignedIPv4)
	dnsAddr := netip.MustParseAddr("1.1.1.1")
	tunDev, tnet, err := amneziawg.CreateNetTUN([]netip.Addr{localAddr}, []netip.Addr{dnsAddr}, connectIPMTU)
	if err != nil {
		_ = rsp.Body.Close()
		_ = pr.Close()
		_ = pw.Close()
		h2Tr.CloseIdleConnections()
		return nil, 0, fmt.Errorf("masque: create gVisor stack for H2 CONNECT-IP: %w", err)
	}

	sessCtx, cancel := context.WithCancel(context.Background())
	sess := &ConnectIPSession{
		h2PipeW:    pw,
		h2PipeR:    pr,
		h2RespBody: rsp.Body,
		h2Tr:       h2Tr,
		tunDev:     tunDev,
		tnet:       tnet,
		localIP:    localAddr,
		resolve:    dnsResolve,
		cancel:     cancel,
	}

	// TX pump: encapsulate IP packets in HTTP capsule type 0x00 datagram frames.
	sess.wg.Add(1)
	go func() {
		defer sess.wg.Done()
		pktBuf := make([]byte, connectIPPacketOffset+connectIPMTU+256)
		sizes := make([]int, 1)
		bufs := [][]byte{pktBuf}
		for {
			if sess.closed.Load() || sessCtx.Err() != nil {
				return
			}
			n, rErr := tunDev.Read(bufs, sizes, connectIPPacketOffset)
			if rErr != nil {
				return
			}
			if n < 1 || sizes[0] <= 0 {
				continue
			}
			ipPkt, ok := normalizeOutgoingIPPacket(pktBuf[connectIPPacketOffset : connectIPPacketOffset+sizes[0]])
			if !ok {
				continue
			}
			frame := make([]byte, 0, 2*quicvarint.Len(uint64(len(ipPkt)))+len(ipPkt))
			frame = quicvarint.Append(frame, 0)
			frame = quicvarint.Append(frame, uint64(len(ipPkt)))
			frame = append(frame, ipPkt...)
			if _, wErr := pw.Write(frame); wErr != nil {
				return
			}
		}
	}()

	// RX pump: decode HTTP capsule type 0x00 datagram frames from rsp.Body into gVisor.
	sess.wg.Add(1)
	go func() {
		defer sess.wg.Done()
		writeBuf := make([]byte, connectIPPacketOffset+65536)
		for {
			if sessCtx.Err() != nil {
				return
			}
			cType, payload, cErr := readHTTPCapsule(rsp.Body)
			if cErr != nil {
				return
			}
			if cType == capsuleAddressAssign {
				if ip, ok := parseAddressAssignIP(payload); ok {
					localAddr = ip
				}
				continue
			}
			if cType != 0 || !isValidReceivedIPPacket(payload) {
				continue
			}
			copy(writeBuf[connectIPPacketOffset:], payload)
			_, _ = tunDev.Write([][]byte{writeBuf[:connectIPPacketOffset+len(payload)]}, connectIPPacketOffset)
		}
	}()

	return sess, rttMs, nil
}

func readHTTP3ResponseWithContext(ctx context.Context, str *http3.RequestStream, qConn *quic.Conn) (*http.Response, error) {
	if ctx == nil {
		return str.ReadResponse()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() {
		if str != nil {
			str.CancelRead(quic.StreamErrorCode(0))
			_ = str.Close()
		}
		if qConn != nil {
			_ = qConn.CloseWithError(0, "http3 response timeout")
		}
	})
	resp, err := str.ReadResponse()
	canceledByCtx := !stop()
	if err != nil && canceledByCtx && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return resp, err
}

// LocalIP returns the local IP address configured on the CONNECT-IP userspace tunnel.
func (s *ConnectIPSession) LocalIP() netip.Addr {
	if s == nil {
		return netip.Addr{}
	}
	return s.localIP
}

// DialContext opens a TCP or UDP connection through the RFC 9484 CONNECT-IP gVisor stack.
func (s *ConnectIPSession) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if s == nil || s.closed.Load() || s.tnet == nil {
		return nil, net.ErrClosed
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return nil, fmt.Errorf("masque: invalid CONNECT-IP target %q: %w", address, err)
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("masque: invalid CONNECT-IP port %q", portStr)
	}

	resolvedAddr := address
	if _, pErr := netip.ParseAddr(host); pErr != nil {
		var ip netip.Addr
		// Resolve through Cloudflare 1.1.1.1 inside the WARP tunnel first so targets like
		// www.youtube.com receive WARP-exit CDN edges instead of geo-local RU GGC IPs.
		if !strings.EqualFold(host, "localhost") && !isLoopbackEndpoint(address) {
			inTunnelDNS := &net.Resolver{
				PreferGo: true,
				Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
					return s.tnet.DialContext(dctx, network, "1.1.1.1:53")
				},
			}
			dnsCtx, dnsCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			tunIPs, tunErr := inTunnelDNS.LookupIP(dnsCtx, "ip4", host)
			dnsCancel()
			if tunErr == nil {
				for _, cand := range tunIPs {
					if cand != nil {
						if ip4 := cand.To4(); ip4 != nil {
							ip = netip.AddrFrom4([4]byte(ip4))
							break
						}
					}
				}
			}
		}
		if !ip.IsValid() && s.resolve != nil {
			ips, rErr := s.resolve(ctx, host)
			if rErr == nil {
				for _, cand := range ips {
					if cand != nil {
						if ip4 := cand.To4(); ip4 != nil {
							ip = netip.AddrFrom4([4]byte(ip4))
							break
						}
					}
				}
			}
		}
		if !ip.IsValid() && runtime.GOOS != "android" {
			addrs, lErr := net.DefaultResolver.LookupIPAddr(ctx, host)
			if lErr != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("masque: resolve target %q: %v", host, lErr)
			}
			for _, a := range addrs {
				if ip4 := a.IP.To4(); ip4 != nil {
					ip = netip.AddrFrom4([4]byte(ip4))
					break
				}
			}
		}
		if !ip.IsValid() {
			return nil, fmt.Errorf("masque: no IPv4 address for %q", host)
		}
		resolvedAddr = net.JoinHostPort(ip.String(), strconv.Itoa(port))
	}

	return s.tnet.DialContext(ctx, network, resolvedAddr)
}

// Close closes the CONNECT-IP stream (HTTP/3 or HTTP/2), gVisor stack, QUIC/TCP
// connection, and bound sockets cleanly with zero leaked goroutines.
func (s *ConnectIPSession) Close() error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.cancel != nil {
			s.cancel()
		}
		if s.tunDev != nil {
			if err := s.tunDev.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if s.h2PipeW != nil {
			_ = s.h2PipeW.Close()
		}
		if s.h2PipeR != nil {
			_ = s.h2PipeR.Close()
		}
		if s.h2RespBody != nil {
			_ = s.h2RespBody.Close()
		}
		if s.h2Tr != nil {
			s.h2Tr.CloseIdleConnections()
		}
		cleanupDialResources(s.str, s.qConn, s.qTr, s.pktConn, s.ownsUDP)
		s.wg.Wait()
	})
	return closeErr
}
