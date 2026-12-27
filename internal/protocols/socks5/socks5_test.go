package socks5_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/protocols"
	"ewwonet/internal/protocols/socks5"
)

type trackedConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.Conn.Close()
}

func newTrackedDialer(opened, closed *atomic.Int64) protocols.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := protocols.DefaultDialer(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		opened.Add(1)
		return &trackedConn{
			Conn: conn,
			onClose: func() {
				closed.Add(1)
			},
		}, nil
	}
}

func readSOCKS5Target(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	var host string
	switch atyp[0] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		buf := make([]byte, l[0])
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = string(buf)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", errors.New("unsupported atyp")
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:])))), nil
}

func TestDialWithDialerTCPEchoAndAddressing(t *testing.T) {
	cases := []struct {
		name     string
		ep       protocols.Endpoint
		wantUser string
		wantPass string
		needAuth bool
		target   string
		bndReply []byte
	}{
		{
			name:     "no-auth-ipv4",
			ep:       protocols.Endpoint{Protocol: "socks5"},
			target:   "93.184.216.34:80",
			bndReply: []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38},
		},
		{
			name:     "secret-auth-domain",
			ep:       protocols.Endpoint{Protocol: "socks5", Secret: "alice:pw123"},
			wantUser: "alice",
			wantPass: "pw123",
			needAuth: true,
			target:   "example.com:443",
			bndReply: []byte{0x05, 0x00, 0x00, 0x03, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x04, 0x38},
		},
		{
			name:     "userpass-ipv6",
			ep:       protocols.Endpoint{Protocol: "socks5", Username: "bob", Password: "secret"},
			wantUser: "bob",
			wantPass: "secret",
			needAuth: true,
			target:   "[2001:db8::1]:8443",
			bndReply: []byte{0x05, 0x00, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x04, 0x38},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			srvErr := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					srvErr <- err
					return
				}
				defer c.Close()

				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					srvErr <- err
					return
				}
				if hdr[0] != 0x05 {
					srvErr <- errors.New("bad socks version")
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(c, methods); err != nil {
					srvErr <- err
					return
				}

				if tc.needAuth {
					_, _ = c.Write([]byte{0x05, 0x02})
					var uHdr [2]byte
					if _, err := io.ReadFull(c, uHdr[:]); err != nil {
						srvErr <- err
						return
					}
					u := make([]byte, uHdr[1])
					if _, err := io.ReadFull(c, u); err != nil {
						srvErr <- err
						return
					}
					var pLen [1]byte
					if _, err := io.ReadFull(c, pLen[:]); err != nil {
						srvErr <- err
						return
					}
					p := make([]byte, pLen[0])
					if _, err := io.ReadFull(c, p); err != nil {
						srvErr <- err
						return
					}
					if string(u) != tc.wantUser || string(p) != tc.wantPass {
						_, _ = c.Write([]byte{0x01, 0x01})
						srvErr <- errors.New("auth mismatch")
						return
					}
					_, _ = c.Write([]byte{0x01, 0x00})
				} else {
					_, _ = c.Write([]byte{0x05, 0x00})
				}

				var req [3]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					srvErr <- err
					return
				}
				if req[0] != 0x05 || req[1] != 0x01 {
					srvErr <- errors.New("expected CONNECT command")
					return
				}
				gotTarget, err := readSOCKS5Target(c)
				if err != nil {
					srvErr <- err
					return
				}
				if gotTarget != tc.target {
					srvErr <- errors.New("target mismatch: " + gotTarget)
					return
				}

				if _, err := c.Write(tc.bndReply); err != nil {
					srvErr <- err
					return
				}
				srvErr <- nil
				_, _ = io.Copy(c, c)
			}()

			var opened, closed atomic.Int64
			ep := tc.ep
			ep.Host = "127.0.0.1"
			ep.Port = ln.Addr().(*net.TCPAddr).Port

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := socks5.DialWithDialer(ctx, ep, tc.target, newTrackedDialer(&opened, &closed))
			if err != nil {
				t.Fatalf("DialWithDialer failed: %v", err)
			}
			if err := <-srvErr; err != nil {
				_ = conn.Close()
				t.Fatalf("server error: %v", err)
			}

			msg := []byte("socks5-echo-" + tc.name)
			if _, err := conn.Write(msg); err != nil {
				_ = conn.Close()
				t.Fatalf("Write: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				_ = conn.Close()
				t.Fatalf("ReadFull: %v", err)
			}
			if !bytes.Equal(got, msg) {
				_ = conn.Close()
				t.Fatalf("echo = %q, want %q", got, msg)
			}
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				if err := cw.CloseWrite(); err != nil {
					_ = conn.Close()
					t.Fatalf("CloseWrite: %v", err)
				}
			} else {
				_ = conn.Close()
				t.Fatal("expected CloseWrite implementation")
			}
			_ = conn.Close()
			if opened.Load() != 1 || closed.Load() != 1 {
				t.Fatalf("socket tracking mismatch: opened=%d closed=%d", opened.Load(), closed.Load())
			}
		})
	}
}

func TestDialWithDialerRejectionAndErrors(t *testing.T) {
	replyCodes := []struct {
		code byte
		text string
	}{
		{0x01, "general SOCKS server failure"},
		{0x02, "connection not allowed by ruleset"},
		{0x03, "network unreachable"},
		{0x04, "host unreachable"},
		{0x05, "connection refused"},
		{0x06, "TTL expired"},
		{0x07, "command not supported"},
		{0x08, "address type not supported"},
		{0x7F, "unknown error"},
	}

	for _, rc := range replyCodes {
		t.Run("reply-"+strconv.Itoa(int(rc.code)), func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				_, _ = io.ReadFull(c, methods)
				_, _ = c.Write([]byte{0x05, 0x00})
				var req [3]byte
				_, _ = io.ReadFull(c, req[:])
				_, _ = readSOCKS5Target(c)
				_, _ = c.Write([]byte{0x05, rc.code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}()

			var opened, closed atomic.Int64
			ep := protocols.Endpoint{
				Protocol: "socks5",
				Host:     "127.0.0.1",
				Port:     ln.Addr().(*net.TCPAddr).Port,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := socks5.DialWithDialer(ctx, ep, "1.1.1.1:443", newTrackedDialer(&opened, &closed))
			if err == nil {
				_ = conn.Close()
				t.Fatalf("expected error for reply code 0x%02x", rc.code)
			}
			if !strings.Contains(err.Error(), rc.text) {
				t.Fatalf("error %q missing %q", err.Error(), rc.text)
			}
			<-done
			if opened.Load() != 1 || closed.Load() != 1 {
				t.Fatalf("socket leak on reply 0x%02x: opened=%d closed=%d", rc.code, opened.Load(), closed.Load())
			}
		})
	}

	// Auth rejections and malformed protocol responses.
	badServerCases := []struct {
		name     string
		ep       protocols.Endpoint
		handler  func(c net.Conn)
		wantText string
	}{
		{
			name: "no-acceptable-methods",
			ep:   protocols.Endpoint{Protocol: "socks5"},
			handler: func(c net.Conn) {
				var hdr [2]byte
				_, _ = io.ReadFull(c, hdr[:])
				_, _ = io.ReadFull(c, make([]byte, hdr[1]))
				_, _ = c.Write([]byte{0x05, 0xFF})
			},
			wantText: "no acceptable authentication methods",
		},
		{
			name: "server-demands-auth-without-secret",
			ep:   protocols.Endpoint{Protocol: "socks5"},
			handler: func(c net.Conn) {
				var hdr [2]byte
				_, _ = io.ReadFull(c, hdr[:])
				_, _ = io.ReadFull(c, make([]byte, hdr[1]))
				_, _ = c.Write([]byte{0x05, 0x02})
			},
			wantText: "secret is empty",
		},
		{
			name: "bad-userpass-auth",
			ep:   protocols.Endpoint{Protocol: "socks5", Secret: "u:wrong"},
			handler: func(c net.Conn) {
				var hdr [2]byte
				_, _ = io.ReadFull(c, hdr[:])
				_, _ = io.ReadFull(c, make([]byte, hdr[1]))
				_, _ = c.Write([]byte{0x05, 0x02})
				var uHdr [2]byte
				_, _ = io.ReadFull(c, uHdr[:])
				_, _ = io.ReadFull(c, make([]byte, uHdr[1]))
				var pLen [1]byte
				_, _ = io.ReadFull(c, pLen[:])
				_, _ = io.ReadFull(c, make([]byte, pLen[0]))
				_, _ = c.Write([]byte{0x01, 0x01})
			},
			wantText: "authentication failed",
		},
		{
			name: "userpass-too-long",
			ep:   protocols.Endpoint{Protocol: "socks5", Username: strings.Repeat("a", 256), Password: "p"},
			handler: func(c net.Conn) {
				var hdr [2]byte
				_, _ = io.ReadFull(c, hdr[:])
				_, _ = io.ReadFull(c, make([]byte, hdr[1]))
				_, _ = c.Write([]byte{0x05, 0x02})
			},
			wantText: "exceeds 255 bytes",
		},
		{
			name: "invalid-reply-atyp",
			ep:   protocols.Endpoint{Protocol: "socks5"},
			handler: func(c net.Conn) {
				var hdr [2]byte
				_, _ = io.ReadFull(c, hdr[:])
				_, _ = io.ReadFull(c, make([]byte, hdr[1]))
				_, _ = c.Write([]byte{0x05, 0x00})
				var req [3]byte
				_, _ = io.ReadFull(c, req[:])
				_, _ = readSOCKS5Target(c)
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x09})
			},
			wantText: "invalid bound address type",
		},
	}

	for _, tc := range badServerCases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				tc.handler(c)
			}()

			var opened, closed atomic.Int64
			ep := tc.ep
			ep.Host = "127.0.0.1"
			ep.Port = ln.Addr().(*net.TCPAddr).Port
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			if _, err := socks5.DialWithDialer(ctx, ep, "1.1.1.1:443", newTrackedDialer(&opened, &closed)); err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("expected error containing %q, got %v", tc.wantText, err)
			}
			<-done
			if opened.Load() != 1 || closed.Load() != 1 {
				t.Fatalf("socket leak on %s: opened=%d closed=%d", tc.name, opened.Load(), closed.Load())
			}
		})
	}
}

func TestNilContextAndTimeouts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	ep := protocols.Endpoint{
		Protocol: "socks5",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
	}

	// 1) Dial(nil, ...) and DialWithDialer(nil, ...) succeed against real loopback server.
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [2]byte
		_, _ = io.ReadFull(c, hdr[:])
		_, _ = io.ReadFull(c, make([]byte, hdr[1]))
		_, _ = c.Write([]byte{0x05, 0x00})
		var req [3]byte
		_, _ = io.ReadFull(c, req[:])
		_, _ = readSOCKS5Target(c)
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38})
		_, _ = io.Copy(c, c)
	}()

	conn, err := socks5.Dial(nil, ep, "example.com:80")
	if err != nil {
		t.Fatalf("Dial(nil) failed: %v", err)
	}
	if _, err := conn.Write([]byte("ok")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var got [2]byte
	if _, err := io.ReadFull(conn, got[:]); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = conn.Close()
	<-done

	// 2) DialPacket(nil, ...) with real UDP relay succeeds without panic.
	udpRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udpRelay.Close()
	relayPort := udpRelay.LocalAddr().(*net.UDPAddr).Port

	ctrlDone := make(chan struct{})
	go func() {
		defer close(ctrlDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [2]byte
		_, _ = io.ReadFull(c, hdr[:])
		_, _ = io.ReadFull(c, make([]byte, hdr[1]))
		_, _ = c.Write([]byte{0x05, 0x00})
		var req [3]byte
		_, _ = io.ReadFull(c, req[:])
		_, _ = readSOCKS5Target(c)
		var portBuf [2]byte
		binary.BigEndian.PutUint16(portBuf[:], uint16(relayPort))
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, portBuf[0], portBuf[1]})
		var sink [8]byte
		_, _ = c.Read(sink[:])
	}()

	pc, err := socks5.DialPacket(nil, ep, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacket(nil) failed: %v", err)
	}
	_ = pc.Close()
	<-ctrlDone

	// 3) Pre-cancelled context and invalid endpoint/target checks.
	cancelledCtx, cancelPre := context.WithCancel(context.Background())
	cancelPre()
	var preOpened, preClosed atomic.Int64
	if _, err := socks5.DialWithDialer(cancelledCtx, ep, "1.1.1.1:443", newTrackedDialer(&preOpened, &preClosed)); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-cancelled Dial, got %v", err)
	}
	if _, err := socks5.DialPacketWithDialer(cancelledCtx, newTrackedDialer(&preOpened, &preClosed), nil, ep, "1.1.1.1:53"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-cancelled DialPacket, got %v", err)
	}
	if preOpened.Load() != 0 {
		t.Fatalf("dialer invoked on pre-cancelled context: %d", preOpened.Load())
	}
	if _, err := socks5.DialPacket(context.Background(), ep, ":53"); err == nil {
		t.Fatal("expected error for empty host target :53 in DialPacket")
	}

	// 4) Context timeout while handshake stalls.
	stallAccept := make(chan struct{})
	stallDone := make(chan struct{})
	go func() {
		defer close(stallDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		close(stallAccept)
		var sink [32]byte
		for {
			if _, err := c.Read(sink[:]); err != nil {
				return
			}
		}
	}()

	var opened, closed atomic.Int64
	ctxTimeout, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = socks5.DialWithDialer(ctxTimeout, ep, "1.1.1.1:443", newTrackedDialer(&opened, &closed))
	if err == nil {
		t.Fatal("expected timeout error on stalled SOCKS5 handshake")
	}
	<-stallAccept
	<-stallDone
	if opened.Load() != 1 || closed.Load() != 1 {
		t.Fatalf("socket leak on timeout: opened=%d closed=%d", opened.Load(), closed.Load())
	}
}

func TestDialPacketUDPAssociateRelayAndControlWatch(t *testing.T) {
	t.Run("relay-frag-drop-domain-bnd-and-close", func(t *testing.T) {
		udpRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer udpRelay.Close()
		relayPort := udpRelay.LocalAddr().(*net.UDPAddr).Port

		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer tcpLn.Close()

		ctrlClosed := make(chan struct{})
		go func() {
			defer close(ctrlClosed)
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var hdr [2]byte
			_, _ = io.ReadFull(c, hdr[:])
			_, _ = io.ReadFull(c, make([]byte, hdr[1]))
			_, _ = c.Write([]byte{0x05, 0x00})
			var req [3]byte
			_, _ = io.ReadFull(c, req[:])
			_, _ = readSOCKS5Target(c)

			// Return ATYP=0x03 domain "relay.socks5.test" to verify domain BND.ADDR is preserved and resolved via dialer.
			dom := "relay.socks5.test"
			reply := make([]byte, 0, 4+1+len(dom)+2)
			reply = append(reply, 0x05, 0x00, 0x00, 0x03, byte(len(dom)))
			reply = append(reply, dom...)
			var portBuf [2]byte
			binary.BigEndian.PutUint16(portBuf[:], uint16(relayPort))
			reply = append(reply, portBuf[:]...)
			_, _ = c.Write(reply)

			var sink [16]byte
			_, _ = c.Read(sink[:])
		}()

		var dialedRelayHost atomic.Value
		customDialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" {
				h, p, _ := net.SplitHostPort(addr)
				dialedRelayHost.Store(h)
				addr = net.JoinHostPort("127.0.0.1", p)
			}
			return protocols.DefaultDialer(ctx, network, addr)
		}

		relayErr := make(chan error, 1)
		go func() {
			buf := make([]byte, 2048)
			for i := 0; i < 2; i++ {
				n, clientAddr, err := udpRelay.ReadFromUDP(buf)
				if err != nil {
					relayErr <- err
					return
				}
				if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
					relayErr <- errors.New("bad SOCKS5 UDP header")
					return
				}
				dst, consumed, err := protocols.DecodeSOCKS5Addr(buf[3:n])
				if err != nil {
					relayErr <- err
					return
				}
				payload := append([]byte(nil), buf[3+consumed:n]...)

				srcBytes, _ := protocols.EncodeSOCKS5Addr(dst)
				if i == 0 {
					// Send malformed short packet and fragmented packets (FRAG=0x01, FRAG=0x7F) that MUST be ignored.
					_, _ = udpRelay.WriteToUDP([]byte{0x00, 0x00}, clientAddr)
					frag1 := append([]byte{0x00, 0x00, 0x01}, srcBytes...)
					frag1 = append(frag1, []byte("drop-frag-1")...)
					_, _ = udpRelay.WriteToUDP(frag1, clientAddr)
					frag2 := append([]byte{0x00, 0x00, 0x7F}, srcBytes...)
					frag2 = append(frag2, []byte("drop-frag-2")...)
					_, _ = udpRelay.WriteToUDP(frag2, clientAddr)
				}
				okPkt := append([]byte{0x00, 0x00, 0x00}, srcBytes...)
				okPkt = append(okPkt, payload...)
				_, _ = udpRelay.WriteToUDP(okPkt, clientAddr)
			}
			relayErr <- nil
		}()

		ep := protocols.Endpoint{
			Protocol: "socks5",
			Host:     "127.0.0.1",
			Port:     tcpLn.Addr().(*net.TCPAddr).Port,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		pc, err := socks5.DialPacketWithDialer(ctx, customDialer, protocols.DefaultPacketListener, ep, "1.1.1.1:53")
		if err != nil {
			t.Fatalf("DialPacketWithDialer failed: %v", err)
		}
		if gotHost, _ := dialedRelayHost.Load().(string); gotHost != "relay.socks5.test" {
			_ = pc.Close()
			t.Fatalf("expected domain BND.ADDR relay.socks5.test to be resolved via dialer, got %q", gotHost)
		}

		// 1st WriteTo with nil addr uses defaultTarget ("1.1.1.1:53").
		p1 := []byte("query-default-target")
		if n, err := pc.WriteTo(p1, nil); err != nil || n != len(p1) {
			_ = pc.Close()
			t.Fatalf("WriteTo(nil): (%d, %v)", n, err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		out := make([]byte, 256)
		n, addr, err := pc.ReadFrom(out)
		if err != nil || n != len(p1) || !bytes.Equal(out[:n], p1) || addr.String() != "1.1.1.1:53" {
			_ = pc.Close()
			t.Fatalf("ReadFrom #1 = (%d, %v, %v) data=%q", n, addr, err, out[:n])
		}

		// 2nd WriteTo with explicit domain target, read into short buffer -> io.ErrShortBuffer.
		p2 := []byte("query-domain-short-buffer")
		if n, err := pc.WriteTo(p2, protocols.TargetAddr("dns.quad9.net:53")); err != nil || n != len(p2) {
			_ = pc.Close()
			t.Fatalf("WriteTo(domain): (%d, %v)", n, err)
		}
		shortBuf := make([]byte, 5)
		n, addr, err = pc.ReadFrom(shortBuf)
		if !errors.Is(err, io.ErrShortBuffer) || n != 5 || addr.String() != "dns.quad9.net:53" {
			_ = pc.Close()
			t.Fatalf("ReadFrom short = (%d, %v, %v)", n, addr, err)
		}

		if err := <-relayErr; err != nil {
			_ = pc.Close()
			t.Fatalf("relay error: %v", err)
		}
		if pc.LocalAddr() == nil {
			t.Fatal("expected non-nil LocalAddr")
		}
		_ = pc.SetWriteDeadline(time.Now().Add(time.Second))
		_ = pc.SetDeadline(time.Time{})

		if err := pc.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		// Second Close must be idempotent.
		if err := pc.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		select {
		case <-ctrlClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("TCP control connection did not close after PacketConn.Close")
		}
	})

	t.Run("fragmented-only-packet-dropped-until-deadline", func(t *testing.T) {
		udpRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer udpRelay.Close()
		relayPort := udpRelay.LocalAddr().(*net.UDPAddr).Port

		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer tcpLn.Close()

		go func() {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var hdr [2]byte
			_, _ = io.ReadFull(c, hdr[:])
			_, _ = io.ReadFull(c, make([]byte, hdr[1]))
			_, _ = c.Write([]byte{0x05, 0x00})
			var req [3]byte
			_, _ = io.ReadFull(c, req[:])
			_, _ = readSOCKS5Target(c)
			var portBuf [2]byte
			binary.BigEndian.PutUint16(portBuf[:], uint16(relayPort))
			_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, portBuf[0], portBuf[1]})
			var sink [8]byte
			_, _ = c.Read(sink[:])
		}()

		go func() {
			buf := make([]byte, 512)
			_, clientAddr, err := udpRelay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			srcBytes, _ := protocols.EncodeSOCKS5Addr("8.8.8.8:53")
			frag := append([]byte{0x00, 0x00, 0x02}, srcBytes...)
			frag = append(frag, []byte("fragmented-only")...)
			_, _ = udpRelay.WriteToUDP(frag, clientAddr)
		}()

		ep := protocols.Endpoint{
			Protocol: "socks5",
			Host:     "127.0.0.1",
			Port:     tcpLn.Addr().(*net.TCPAddr).Port,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		pc, err := socks5.DialPacket(ctx, ep, "8.8.8.8:53")
		if err != nil {
			t.Fatalf("DialPacket: %v", err)
		}
		defer pc.Close()

		if _, err := pc.WriteTo([]byte("ping"), nil); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
		buf := make([]byte, 128)
		_, _, err = pc.ReadFrom(buf)
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected timeout error when only fragmented packet arrived, got %v", err)
		}
	})

	t.Run("server-control-close-cleans-up-udp", func(t *testing.T) {
		baseGoroutines := runtime.NumGoroutine()
		udpRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer udpRelay.Close()
		relayPort := udpRelay.LocalAddr().(*net.UDPAddr).Port

		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer tcpLn.Close()

		dropCtrl := make(chan struct{})
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			var hdr [2]byte
			_, _ = io.ReadFull(c, hdr[:])
			_, _ = io.ReadFull(c, make([]byte, hdr[1]))
			_, _ = c.Write([]byte{0x05, 0x00})
			var req [3]byte
			_, _ = io.ReadFull(c, req[:])
			_, _ = readSOCKS5Target(c)
			var portBuf [2]byte
			binary.BigEndian.PutUint16(portBuf[:], uint16(relayPort))
			_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, portBuf[0], portBuf[1]})
			<-dropCtrl
			_ = c.Close()
		}()

		ep := protocols.Endpoint{
			Protocol: "socks5",
			Host:     "127.0.0.1",
			Port:     tcpLn.Addr().(*net.TCPAddr).Port,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		pc, err := socks5.DialPacket(ctx, ep, "1.1.1.1:53")
		if err != nil {
			t.Fatalf("DialPacket: %v", err)
		}

		readErrCh := make(chan error, 1)
		go func() {
			buf := make([]byte, 128)
			_, _, err := pc.ReadFrom(buf)
			readErrCh <- err
		}()

		time.Sleep(25 * time.Millisecond)
		close(dropCtrl)

		select {
		case err := <-readErrCh:
			if err == nil {
				t.Fatal("expected ReadFrom error when control connection closed")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ReadFrom did not unblock after server closed SOCKS5 control connection")
		}
		_ = pc.Close()
		<-srvDone

		// Verify watchControlConn and test goroutines do not leak.
		deadline := time.Now().Add(500 * time.Millisecond)
		for runtime.NumGoroutine() > baseGoroutines && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := runtime.NumGoroutine(); got > baseGoroutines {
			t.Fatalf("goroutine leak detected: before=%d after=%d", baseGoroutines, got)
		}
	})
}

func TestSOCKS5ConcurrentStress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var srvWG sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(conn net.Conn) {
				defer srvWG.Done()
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, hdr[1])); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var req [3]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				if _, err := readSOCKS5Target(conn); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38})
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ep := protocols.Endpoint{
		Protocol: "socks5",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
	}

	const clients = 16
	var wg sync.WaitGroup
	wg.Add(clients)
	for i := 0; i < clients; i++ {
		go func(id int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := socks5.Dial(ctx, ep, "echo.local:443")
			if err != nil {
				t.Errorf("client %d Dial: %v", id, err)
				return
			}
			defer c.Close()

			msg := []byte("socks5-stress-payload")
			if _, err := c.Write(msg); err != nil {
				t.Errorf("client %d Write: %v", id, err)
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Errorf("client %d ReadFull: %v", id, err)
				return
			}
			if !bytes.Equal(got, msg) {
				t.Errorf("client %d echo mismatch", id)
			}
		}(i)
	}
	wg.Wait()
	_ = ln.Close()
	srvWG.Wait()
}
