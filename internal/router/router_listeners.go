package router

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/procmon"
	"ewwonet/internal/tun"
)

func (r *Router) acceptLoop(ctx context.Context, ln net.Listener) {
	defer r.wg.Done()
	defer recoverAndLogRouter("acceptLoop")
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		r.wg.Add(1)
		go func(c net.Conn) {
			defer r.wg.Done()
			defer c.Close()
			defer recoverAndLogRouter("handleClientConn")
			r.handleClientConn(ctx, c)
		}(conn)
	}
}

func (r *Router) handleClientConn(ctx context.Context, rawConn net.Conn) {
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	appName, appPath := r.resolveClientAppDetails(rawConn)
	if appPath != "" {
		ctx = tun.WithClientAppPath(ctx, appPath)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(clientHandshakeTimeout))

	br := bufio.NewReaderSize(rawConn, 16*1024)
	first, err := br.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}

	if first[0] == 0x05 {
		r.handleSOCKS5(ctx, rawConn, br, appName)
		return
	}
	r.handleHTTP(ctx, rawConn, br, appName)
}

func (r *Router) resolveClientApp(conn net.Conn) string {
	exe, _ := r.resolveClientAppDetails(conn)
	return exe
}

func (r *Router) resolveClientAppDetails(conn net.Conn) (exe, fullPath string) {
	tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 {
		return "", ""
	}
	_, exe, fullPath = procmon.GetProcessDetailsByPort("tcp", uint16(tcpAddr.Port))
	return exe, fullPath
}

func (r *Router) handleSOCKS5(ctx context.Context, rawConn net.Conn, br *bufio.Reader, appName string) {
	// Greeting: VER(1) NMETHODS(1) METHODS(N)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	if nMethods > 0 {
		methods := make([]byte, nMethods)
		if _, err := io.ReadFull(br, methods); err != nil {
			return
		}
	}
	// Reply: NO AUTHENTICATION REQUIRED (0x00)
	if _, err := rawConn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER(1) CMD(1) RSV(1) ATYP(1)
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]

	var host string
	switch atyp {
	case 0x01: // IPv4
		addr := make([]byte, 4)
		if _, err := io.ReadFull(br, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	case 0x03: // Domain
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(br, lenBuf); err != nil {
			return
		}
		dom := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		addr := make([]byte, 16)
		if _, err := io.ReadFull(br, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	default:
		_, _ = rawConn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	if cmd != 0x01 || host == "" || port <= 0 {
		_, _ = rawConn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	_ = rawConn.SetReadDeadline(time.Time{})
	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	if r.isSelfListenTarget(targetAddr) {
		_, _ = rawConn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	client := &bufferedConn{Conn: rawConn, r: br}

	r.routeStream(ctx, client, targetAddr, host, appName, nil,
		func() error {
			_, err := rawConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return err
		},
		func() {
			_, _ = rawConn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		},
	)
}

func (r *Router) handleHTTP(ctx context.Context, rawConn net.Conn, br *bufio.Reader, appName string) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = rawConn.SetReadDeadline(time.Time{})

	if strings.EqualFold(req.Method, http.MethodConnect) {
		targetAddr := strings.TrimSpace(req.Host)
		if targetAddr == "" && req.URL != nil {
			targetAddr = req.URL.Host
		}
		host, portStr, splitErr := net.SplitHostPort(targetAddr)
		if splitErr != nil {
			host = strings.Trim(targetAddr, "[]")
			portStr = "443"
			targetAddr = net.JoinHostPort(host, portStr)
		}
		if r.isSelfListenTarget(targetAddr) {
			_, _ = io.WriteString(rawConn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			return
		}
		client := &bufferedConn{Conn: rawConn, r: br}
		r.routeStream(ctx, client, targetAddr, host, appName, nil,
			func() error {
				_, err := io.WriteString(rawConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				return err
			},
			func() {
				_, _ = io.WriteString(rawConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			},
		)
		return
	}

	// Plain HTTP proxy request (GET, POST, etc.)
	defer req.Body.Close()
	targetAddr := strings.TrimSpace(req.Host)
	if targetAddr == "" && req.URL != nil {
		targetAddr = req.URL.Host
	}
	if targetAddr == "" {
		_, _ = io.WriteString(rawConn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	host, portStr, splitErr := net.SplitHostPort(targetAddr)
	if splitErr != nil {
		host = strings.Trim(targetAddr, "[]")
		portStr = "80"
		if req.URL != nil && strings.EqualFold(req.URL.Scheme, "https") {
			portStr = "443"
		}
		targetAddr = net.JoinHostPort(host, portStr)
	}
	if r.isSelfListenTarget(targetAddr) {
		_, _ = io.WriteString(rawConn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}

	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Host")
	req.Close = true
	req.Header.Set("Connection", "close")
	if req.URL != nil {
		req.URL.Scheme = ""
		req.URL.Host = ""
	}
	req.RequestURI = ""

	var reqHdr writeCollectBuffer
	reqURI := "/"
	if req.URL != nil {
		reqURI = req.URL.RequestURI()
	}
	_, _ = fmt.Fprintf(&reqHdr, "%s %s HTTP/1.1\r\nHost: %s\r\n", req.Method, reqURI, req.Host)
	if err := req.Header.Write(&reqHdr); err != nil {
		_, _ = io.WriteString(rawConn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	_, _ = reqHdr.Write([]byte("\r\n"))

	var client net.Conn
	if req.Body != nil && req.Body != http.NoBody {
		client = &httpPlainClientConn{Conn: rawConn, r: io.MultiReader(req.Body, br)}
	} else {
		client = &bufferedConn{Conn: rawConn, r: br}
	}
	r.routeStream(ctx, client, targetAddr, host, appName, reqHdr.Bytes(),
		func() error { return nil },
		func() {
			_, _ = io.WriteString(rawConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		},
	)
}

func isExternalThirdPartyAIHost(host string) bool {
	h := normalizeRouterHost(host)
	if h == "" {
		return false
	}
	for _, root := range []string{
		"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "sora.com",
		"claude.ai", "claude.com", "anthropic.com", "claude.usercontent.com",
		"perplexity.ai", "pplx.ai",
		"grok.com", "x.ai",
		"deepseek.com", "qwen.ai", "qwenlm.ai",
		"midjourney.com", "runwayml.com", "leonardo.ai", "suno.ai",
	} {
		if h == root || strings.HasSuffix(h, "."+root) {
			return true
		}
	}
	return false
}

// DialForAntigravityEngine dials host:port over the 1+10 Antigravity/overseas pipeline for the
// embedded Antigravity SNI dispatcher and compatibility proxy. When initialHello is non-empty,
// it runs Anti-EOF + hedged dial validation and wraps the returned net.Conn with the server's
// initial response bytes so transparent TLS proxying never stalls or drops the ServerHello.
func (r *Router) DialForAntigravityEngine(ctx context.Context, host string, port int, initialHello []byte, isGoogleAI bool) (net.Conn, string, error) {
	if r == nil || r.pm == nil {
		return nil, "", errors.New("router protocol manager unavailable")
	}
	if !config.Get().MasterEnabled {
		diag.Log("ROUTER", "ROUTER: fail-closed blocked strict AI leak (%s -> %s) while MasterEnabled=false", "antigravity", host)
		return nil, "", errors.New("router: dial rejected while MasterEnabled=false")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dstAddr := net.JoinHostPort(strings.Trim(strings.TrimSpace(host), "[]"), strconv.Itoa(port))
	appName := "antigravity"
	if isExternalThirdPartyAIHost(host) {
		appName = "external-ai"
	} else {
		r.ensureAntigravityReadyOnColdStart(ctx)
		if isGoogleAI {
			appName = "antigravity-ai"
		}
	}

	conn, node, respBuf, err := dialOverseasAndReplayForApp(ctx, r, dstAddr, host, appName, initialHello, nil)
	if err != nil || conn == nil {
		r.recordLaneFailure(ctx, host, appName, err)
		return nil, "", err
	}
	egressLabel := "Overseas"
	if node != nil {
		egressLabel = fmt.Sprintf("%s %s:%d", strings.ToUpper(strings.TrimSpace(node.CountryCode)), node.Host, node.Port)
	}
	if len(respBuf) > 0 {
		r.recordLaneSuccess(host, appName)
		if node != nil {
			r.ensureCurator().RecordRuntimeSuccess(*node)
		}
		return &prefixedNetConn{Conn: conn, prefix: respBuf}, egressLabel, nil
	}
	if len(initialHello) == 0 {
		oc := newOverseasFirstWriteConn(conn, r, dstAddr, host, node, false)
		oc.appName = appName
		onClose := func(ok bool, up, down int64) {
			n := oc.currentNode()
			if down > 0 {
				r.recordLaneSuccess(host, appName)
				if n != nil {
					r.ensureCurator().RecordRuntimeSuccess(*n)
				}
			} else if oc.wroteFirst() && down == 0 {
				r.recordLaneFailure(nil, host, appName, oc.getLastErr())
			}
		}
		return wrapTrackedConn(oc, appName, host, string(laneOverseas), time.Now(), onClose), egressLabel, nil
	}
	return conn, egressLabel, nil
}
