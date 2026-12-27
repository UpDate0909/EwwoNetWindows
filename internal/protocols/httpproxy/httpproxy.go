package httpproxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"ewwonet/internal/protocols"
)

// Dial connects to targetAddr through an HTTP CONNECT proxy endpoint.
func Dial(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return DialWithDialer(ctx, ep, targetAddr, protocols.DefaultDialer)
}

// DialPacket returns protocols.ErrUDPNotSupported because HTTP CONNECT proxies do not support UDP relay.
func DialPacket(ctx context.Context, ep protocols.Endpoint, targetAddr string) (net.PacketConn, error) {
	return nil, protocols.ErrUDPNotSupported
}

// DialWithDialer connects to targetAddr through an HTTP CONNECT proxy using dialer.
func DialWithDialer(ctx context.Context, ep protocols.Endpoint, targetAddr string, dialer protocols.DialFunc) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dialer == nil {
		dialer = protocols.DefaultDialer
	}
	if ep.Host == "" || ep.Port <= 0 || ep.Port > 65535 {
		return nil, fmt.Errorf("httpproxy: invalid endpoint %s:%d", ep.Host, ep.Port)
	}
	if strings.ContainsAny(targetAddr, "\r\n\x00 \t") {
		return nil, errors.New("httpproxy: invalid control or whitespace character in target address")
	}
	targetHost, _, err := protocols.ParseTargetAddr(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("httpproxy: %w", err)
	}
	if strings.TrimSpace(targetHost) == "" {
		return nil, fmt.Errorf("httpproxy: empty host in target address %q", targetAddr)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	conn, err := dialer(ctx, "tcp", ep.Address())
	if err != nil {
		return nil, fmt.Errorf("httpproxy: dial %s: %w", ep.Address(), err)
	}

	rawConn := conn
	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})

	if strings.EqualFold(ep.Security, "tls") || strings.EqualFold(ep.Protocol, "https") {
		uConn, err := protocols.DialUTLS(
			ctx,
			conn,
			ep.EffectiveSNI(),
			ep.Insecure,
			[]string{"http/1.1"},
			protocols.ResolveClientHelloID(ep.Fingerprint),
		)
		if err != nil {
			stopCancel()
			_ = conn.Close()
			if cErr := ctx.Err(); cErr != nil {
				return nil, fmt.Errorf("httpproxy: tls handshake: %w (%w)", cErr, err)
			}
			return nil, fmt.Errorf("httpproxy: tls handshake: %w", err)
		}
		conn = uConn
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	var reqBuf strings.Builder
	reqBuf.WriteString("CONNECT ")
	reqBuf.WriteString(targetAddr)
	reqBuf.WriteString(" HTTP/1.1\r\n")
	reqBuf.WriteString("Host: ")
	reqBuf.WriteString(targetAddr)
	reqBuf.WriteString("\r\n")
	reqBuf.WriteString("Proxy-Connection: Keep-Alive\r\n")
	credSecret := ep.Secret
	if ep.Username != "" || ep.Password != "" {
		credSecret = ep.Username + ":" + ep.Password
	}
	if credSecret != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(credSecret))
		reqBuf.WriteString("Proxy-Authorization: Basic ")
		reqBuf.WriteString(cred)
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		stopCancel()
		_ = conn.Close()
		if cErr := ctx.Err(); cErr != nil {
			return nil, fmt.Errorf("httpproxy: write CONNECT request: %w (%w)", cErr, err)
		}
		return nil, fmt.Errorf("httpproxy: write CONNECT request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		stopCancel()
		_ = conn.Close()
		if cErr := ctx.Err(); cErr != nil {
			return nil, fmt.Errorf("httpproxy: read CONNECT response: %w (%w)", cErr, err)
		}
		return nil, fmt.Errorf("httpproxy: read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("httpproxy: CONNECT rejected with status %d %s", resp.StatusCode, resp.Status)
	}

	if !stopCancel() {
		_ = conn.Close()
		return nil, fmt.Errorf("httpproxy: %w", ctx.Err())
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{
		Conn: conn,
		br:   br,
	}, nil
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if b.br != nil {
		if b.br.Buffered() > 0 {
			return b.br.Read(p)
		}
		b.br = nil
	}
	return b.Conn.Read(p)
}
