package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// Server is a dual UDP+TCP local DNS forwarder backed by DoHClient.
type Server struct {
	addr     string
	addrV6   string
	udpConn  *net.UDPConn
	tcpLn    net.Listener
	udp6Conn *net.UDPConn
	tcp6Ln   net.Listener
	client   *DoHClient
	ctx      context.Context
	cancel   context.CancelFunc
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// StartServer binds both UDP and TCP DNS listeners on addr and forwards queries via DoH.
// If addr uses port 0 (e.g. "127.0.0.1:0"), both UDP and TCP bind to the same assigned port.
// When addr targets IPv4 loopback "127.0.0.1" with an explicit non-zero port (e.g. "127.0.0.1:53"),
// StartServer also attempts a best-effort dual-stack UDP+TCP listener on "[::1]:<port>".
func StartServer(addr string, forwardDialer func(ctx context.Context, network, addr string) (net.Conn, error)) (*Server, error) {
	if addr == "" {
		addr = "127.0.0.1:53"
	}

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve udp addr %s: %w", addr, err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen udp %s: %w", addr, err)
	}

	boundAddr := udpConn.LocalAddr().String()
	tcpLn, err := net.Listen("tcp", boundAddr)
	if err != nil {
		_ = udpConn.Close()
		return nil, fmt.Errorf("listen tcp %s: %w", boundAddr, err)
	}

	var (
		addrV6   string
		udp6Conn *net.UDPConn
		tcp6Ln   net.Listener
	)
	if reqHost, reqPortStr, sErr := net.SplitHostPort(addr); sErr == nil && reqHost == "127.0.0.1" {
		if reqPort, pErr := strconv.Atoi(reqPortStr); pErr == nil && reqPort > 0 {
			v6Candidate := net.JoinHostPort("::1", strconv.Itoa(reqPort))
			if udp6Addr, u6Err := net.ResolveUDPAddr("udp6", v6Candidate); u6Err == nil {
				if u6Conn, l6Err := net.ListenUDP("udp6", udp6Addr); l6Err == nil {
					if t6Ln, t6Err := net.Listen("tcp6", v6Candidate); t6Err == nil {
						udp6Conn = u6Conn
						tcp6Ln = t6Ln
						addrV6 = u6Conn.LocalAddr().String()
					} else {
						_ = u6Conn.Close()
					}
				}
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := &Server{
		addr:     boundAddr,
		addrV6:   addrV6,
		udpConn:  udpConn,
		tcpLn:    tcpLn,
		udp6Conn: udp6Conn,
		tcp6Ln:   tcp6Ln,
		client:   NewDoHClient(forwardDialer),
		ctx:      ctx,
		cancel:   cancel,
	}

	srv.wg.Add(2)
	go srv.serveUDP(udpConn)
	go srv.serveTCP(tcpLn)
	if udp6Conn != nil && tcp6Ln != nil {
		srv.wg.Add(2)
		go srv.serveUDP(udp6Conn)
		go srv.serveTCP(tcp6Ln)
	}

	return srv, nil
}

// Addr returns the bound host:port address for both UDP and TCP listeners.
func (s *Server) Addr() string {
	return s.addr
}

// AddrV6 returns the bound IPv6 loopback host:port address if dual-stack binding succeeded, or "".
func (s *Server) AddrV6() string {
	return s.addrV6
}

// Client returns the underlying DoHClient for cache, endpoint, or AAAA filtering configuration.
func (s *Server) Client() *DoHClient {
	return s.client
}

// SetFilterAAAA toggles IPv6 AAAA record suppression (recommended when TUN is active).
func (s *Server) SetFilterAAAA(enabled bool) {
	s.client.SetFilterAAAA(enabled)
}

// SetLocalLANResolver configures LAN name resolution callbacks (router DNS, LLMNR, mDNS, NBNS).
func (s *Server) SetLocalLANResolver(listen PacketListenFunc, upstreams LocalUpstreamFunc) {
	s.client.SetLocalLANResolver(listen, upstreams)
}

// SetOnResolveHook registers a callback invoked with resolved domain + IPs on positive answers.
func (s *Server) SetOnResolveHook(fn func(domain string, ips []net.IP)) {
	if s != nil && s.client != nil {
		s.client.SetOnResolveHook(fn)
	}
}

// Stop shuts down the UDP and TCP listeners and waits for active handlers to finish.
func (s *Server) Stop() error {
	var err error
	s.stopOnce.Do(func() {
		s.cancel()
		if s.udpConn != nil {
			if e := s.udpConn.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
				err = e
			}
		}
		if s.tcpLn != nil {
			if e := s.tcpLn.Close(); e != nil && !errors.Is(e, net.ErrClosed) && err == nil {
				err = e
			}
		}
		if s.udp6Conn != nil {
			if e := s.udp6Conn.Close(); e != nil && !errors.Is(e, net.ErrClosed) && err == nil {
				err = e
			}
		}
		if s.tcp6Ln != nil {
			if e := s.tcp6Ln.Close(); e != nil && !errors.Is(e, net.ErrClosed) && err == nil {
				err = e
			}
		}
		s.wg.Wait()
	})
	return err
}

func (s *Server) handlePacket(pkt []byte) []byte {
	qCtx, cancel := context.WithTimeout(s.ctx, defaultDoHTimeout)
	defer cancel()

	resp, err := s.client.Exchange(qCtx, pkt)
	if err == nil && len(resp) >= 12 {
		return resp
	}
	if sf, sfErr := BuildServFailResponse(pkt); sfErr == nil {
		return sf
	}
	return nil
}

func (s *Server) serveUDP(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	backoff := 10 * time.Millisecond
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 200*time.Millisecond {
				backoff *= 2
				if backoff > 200*time.Millisecond {
					backoff = 200 * time.Millisecond
				}
			}
			continue
		}
		backoff = 10 * time.Millisecond
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		s.wg.Add(1)
		go func(query []byte, dst *net.UDPAddr) {
			defer s.wg.Done()
			if resp := s.handlePacket(query); len(resp) > 0 {
				maxUDP := ExtractEDNS0MaxUDPSize(query)
				if len(resp) > maxUDP {
					resp = BuildTruncatedResponse(query, resp, maxUDP)
				}
				_, _ = conn.WriteToUDP(resp, dst)
			}
		}(pkt, remote)
	}
}

func (s *Server) serveTCP(ln net.Listener) {
	defer s.wg.Done()
	backoff := 10 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 200*time.Millisecond {
				backoff *= 2
				if backoff > 200*time.Millisecond {
					backoff = 200 * time.Millisecond
				}
			}
			continue
		}
		backoff = 10 * time.Millisecond

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			s.handleTCPConn(c)
		}(conn)
	}
}

func (s *Server) handleTCPConn(c net.Conn) {
	stopWatch := context.AfterFunc(s.ctx, func() { _ = c.Close() })
	defer stopWatch()

	var (
		writeMu sync.Mutex
		connWG  sync.WaitGroup
	)
	sem := make(chan struct{}, 16)
	defer connWG.Wait()

	for {
		if s.ctx.Err() != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		var lenBuf [2]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 || msgLen > maxDNSResponseBytes {
			return
		}
		pkt := make([]byte, msgLen)
		if _, err := io.ReadFull(c, pkt); err != nil {
			return
		}

		select {
		case sem <- struct{}{}:
		case <-s.ctx.Done():
			return
		}

		connWG.Add(1)
		go func(query []byte) {
			defer connWG.Done()
			defer func() { <-sem }()

			resp := s.handlePacket(query)
			if len(resp) == 0 || len(resp) > maxDNSResponseBytes {
				return
			}
			frame := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
			copy(frame[2:], resp)

			writeMu.Lock()
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, wErr := c.Write(frame)
			writeMu.Unlock()
			if wErr != nil {
				_ = c.Close()
			}
		}(pkt)
	}
}
