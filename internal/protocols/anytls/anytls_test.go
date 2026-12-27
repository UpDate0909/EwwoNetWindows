package anytls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"ewwonet/internal/protocols"
)

func generateTestCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func readAnyTLSFrame(r io.Reader) (cmd byte, streamID uint32, data []byte, err error) {
	var hdr [anytlsFrameHeaderLen]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	cmd = hdr[0]
	streamID = binary.BigEndian.Uint32(hdr[1:5])
	n := int(binary.BigEndian.Uint16(hdr[5:7]))
	if n > 0 {
		data = make([]byte, n)
		if _, err = io.ReadFull(r, data); err != nil {
			return 0, 0, nil, err
		}
	}
	return cmd, streamID, data, nil
}

func writeAnyTLSFrame(w io.Writer, mu *sync.Mutex, cmd byte, streamID uint32, data []byte) error {
	frame := appendAnyTLSFrame(nil, cmd, streamID, data)
	mu.Lock()
	_, err := w.Write(frame)
	mu.Unlock()
	return err
}

func readAnyTLSAuth(c net.Conn, wantSecret string) error {
	var auth [32]byte
	if _, err := io.ReadFull(c, auth[:]); err != nil {
		return err
	}
	wantHash := sha256.Sum256([]byte(wantSecret))
	if subtle.ConstantTimeCompare(auth[:], wantHash[:]) != 1 {
		return errors.New("auth hash mismatch")
	}
	var padLenBuf [2]byte
	if _, err := io.ReadFull(c, padLenBuf[:]); err != nil {
		return err
	}
	padLen := binary.BigEndian.Uint16(padLenBuf[:])
	if padLen > 1024 {
		return errors.New("excessive initial padding")
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, c, int64(padLen)); err != nil {
			return err
		}
	}
	return nil
}

func TestAnyTLSValidationAndUntrustedCertRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Invalid endpoint / target validations
	if _, err := Dial(ctx, protocols.Endpoint{Host: "", Port: 443, Secret: "pw"}, "1.1.1.1:443"); err == nil {
		t.Fatal("expected invalid endpoint error")
	}
	if _, err := Dial(ctx, protocols.Endpoint{Host: "127.0.0.1", Port: 443, Secret: "pw"}, "bad-target"); err == nil {
		t.Fatal("expected invalid target error")
	}
	if _, err := DialPacket(ctx, protocols.Endpoint{Host: "127.0.0.1", Port: 443, Secret: "pw"}, "bad-target"); err == nil {
		t.Fatal("expected invalid packet target error")
	}

	// Untrusted self-signed cert MUST be rejected when ep.Insecure == false!
	cert := generateTestCert(t, "anytls.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			// Trigger handshake on server side then close.
			_ = c.SetDeadline(time.Now().Add(time.Second))
			var b [1]byte
			_, _ = c.Read(b[:])
			_ = c.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	_, err = Dial(ctx, protocols.Endpoint{
		Protocol: "anytls",
		Host:     "127.0.0.1",
		Port:     port,
		Secret:   "secret-pass",
		SNI:      "anytls.local",
		Insecure: false,
	}, "example.com:443")
	if err == nil {
		t.Fatal("expected TLS verification error when Insecure=false on self-signed cert")
	}
}

func TestAnyTLSWrongPasswordRejected(t *testing.T) {
	cert := generateTestCert(t, "anytls.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	authResultCh := make(chan error, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			authResultCh <- aErr
			return
		}
		defer c.Close()
		err := readAnyTLSAuth(c, "correct-password")
		authResultCh <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = Dial(ctx, protocols.Endpoint{
		Protocol: "anytls",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		Secret:   "wrong-password",
		SNI:      "anytls.local",
		Insecure: true,
	}, "example.com:443")
	if err == nil {
		t.Fatal("expected dial failure on wrong password")
	}
	if authErr := <-authResultCh; authErr == nil || !strings.Contains(authErr.Error(), "auth hash mismatch") {
		t.Fatalf("expected server auth hash mismatch, got %v", authErr)
	}
}

func TestAnyTLSSYNACKErrorPropagation(t *testing.T) {
	cases := []struct {
		name        string
		ackPayload  []byte
		wantErrText string
	}{
		{
			name:        "status-byte-with-utf8",
			ackPayload:  append([]byte{0x01}, []byte("dial tcp 10.0.0.1:443: connection refused")...),
			wantErrText: "connection refused",
		},
		{
			name:        "direct-utf8-error",
			ackPayload:  []byte("upstream unreachable"),
			wantErrText: "upstream unreachable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := generateTestCert(t, "anytls.local")
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{cert},
			})
			if err != nil {
				t.Fatalf("tls.Listen: %v", err)
			}
			defer ln.Close()

			const secret = "synack-secret"
			go func() {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				defer c.Close()
				if err := readAnyTLSAuth(c, secret); err != nil {
					return
				}
				var wMu sync.Mutex
				for {
					cmd, sid, _, rErr := readAnyTLSFrame(c)
					if rErr != nil {
						return
					}
					if cmd == cmdPSH && sid == 1 {
						_ = writeAnyTLSFrame(c, &wMu, cmdSYNACK, 1, tc.ackPayload)
						return
					}
				}
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, err = Dial(ctx, protocols.Endpoint{
				Protocol: "anytls",
				Host:     "127.0.0.1",
				Port:     ln.Addr().(*net.TCPAddr).Port,
				Secret:   secret,
				SNI:      "anytls.local",
				Insecure: true,
			}, "10.0.0.1:443")
			if err == nil || !strings.Contains(err.Error(), tc.wantErrText) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErrText, err)
			}
		})
	}
}

func TestAnyTLSTCPHeartbeatWasteAndFIN(t *testing.T) {
	cert := generateTestCert(t, "anytls.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	const secret = "anytls-super-secret"
	const wantTarget = "api.github.com:443"

	gotTargetCh := make(chan string, 1)
	sawSettingsCh := make(chan bool, 1)
	sawHeartRespCh := make(chan []byte, 1)
	sawFINCh := make(chan bool, 1)
	srvErrCh := make(chan error, 1)

	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			srvErrCh <- aErr
			return
		}
		defer c.Close()

		if err := readAnyTLSAuth(c, secret); err != nil {
			srvErrCh <- err
			return
		}

		var wMu sync.Mutex
		var targetBuf bytes.Buffer
		sawSYN := false
		sentAck := false

		for {
			cmd, sid, data, rErr := readAnyTLSFrame(c)
			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					srvErrCh <- nil
					return
				}
				srvErrCh <- rErr
				return
			}

			switch cmd {
			case cmdSettings:
				sawSettingsCh <- strings.Contains(string(data), "v=2")
				_ = writeAnyTLSFrame(c, &wMu, cmdServerSettings, 0, []byte("v=2\n"))
			case cmdSYN:
				if sid != 1 {
					srvErrCh <- errors.New("unexpected stream id")
					return
				}
				sawSYN = true
			case cmdPSH:
				if !sentAck {
					if !sawSYN {
						srvErrCh <- errors.New("PSH before SYN")
						return
					}
					targetBuf.Write(data)
					target, _, decErr := protocols.DecodeSOCKS5Addr(targetBuf.Bytes())
					if decErr == nil {
						gotTargetCh <- target
						sentAck = true
						// Send cmdWaste + cmdHeartRequest + cmdSYNACK(status=0)
						_ = writeAnyTLSFrame(c, &wMu, cmdWaste, 0, []byte("padding-noise"))
						_ = writeAnyTLSFrame(c, &wMu, cmdHeartRequest, 0, []byte("ping-1"))
						_ = writeAnyTLSFrame(c, &wMu, cmdSYNACK, 1, []byte{0x00})
					}
				} else {
					// Send a mid-stream cmdWaste + echo back cmdPSH
					_ = writeAnyTLSFrame(c, &wMu, cmdWaste, 0, []byte{1, 2, 3, 4})
					if err := writeAnyTLSFrame(c, &wMu, cmdPSH, sid, data); err != nil {
						srvErrCh <- err
						return
					}
				}
			case cmdHeartResponse:
				sawHeartRespCh <- append([]byte(nil), data...)
			case cmdFIN:
				if sid == 1 {
					sawFINCh <- true
					_ = writeAnyTLSFrame(c, &wMu, cmdFIN, 1, nil)
					srvErrCh <- nil
					return
				}
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialWithDialer(ctx, protocols.Endpoint{
		Protocol:    "anytls",
		Host:        "127.0.0.1",
		Port:        ln.Addr().(*net.TCPAddr).Port,
		Secret:      secret,
		SNI:         "anytls.local",
		ALPN:        []string{"http/1.1"},
		Fingerprint: "chrome",
		Insecure:    true,
	}, wantTarget, protocols.DefaultDialer)
	if err != nil {
		t.Fatalf("DialWithDialer: %v", err)
	}
	defer conn.Close()

	if !<-sawSettingsCh {
		t.Fatal("expected cmdSettings with v=2")
	}
	if gotTarget := <-gotTargetCh; gotTarget != wantTarget {
		t.Fatalf("target mismatch: got %q, want %q", gotTarget, wantTarget)
	}
	if hr := <-sawHeartRespCh; string(hr) != "ping-1" {
		t.Fatalf("cmdHeartResponse payload mismatch: got %q", hr)
	}

	// Verify SetReadDeadline times out cleanly without breaking the session.
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	var tmp [16]byte
	if _, err := conn.Read(tmp[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	// Multi-frame bidirectional echo (> 32KB)
	payload := bytes.Repeat([]byte("anytls-bidirectional-stream-"), 2000)
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("TCP echo payload mismatch")
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !<-sawFINCh {
		t.Fatal("expected cmdFIN on Close")
	}
	if err := <-srvErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

func TestAnyTLSUDPOverTCPLoopback(t *testing.T) {
	cert := generateTestCert(t, "anytls.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	const secret = "anytls-uot-secret"
	const wantTarget = "8.8.4.4:53"

	uotAddrCh := make(chan string, 1)
	srvErrCh := make(chan error, 1)

	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			srvErrCh <- aErr
			return
		}
		defer c.Close()

		if err := readAnyTLSAuth(c, secret); err != nil {
			srvErrCh <- err
			return
		}

		var wMu sync.Mutex
		var streamBuf bytes.Buffer
		var uotParsed bool
		var acked bool

		for {
			cmd, sid, data, rErr := readAnyTLSFrame(c)
			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					srvErrCh <- nil
					return
				}
				srvErrCh <- rErr
				return
			}
			switch cmd {
			case cmdSettings:
			case cmdSYN:
			case cmdPSH:
				if !acked {
					magicTarget, _, mErr := protocols.DecodeSOCKS5Addr(data)
					if mErr != nil || magicTarget != "sp.v2.udp-over-tcp.arpa:0" {
						srvErrCh <- errors.New("unexpected UoT magic target: " + magicTarget)
						return
					}
					acked = true
					_ = writeAnyTLSFrame(c, &wMu, cmdSYNACK, sid, nil) // Empty SYNACK also means OK
					continue
				}
				streamBuf.Write(data)
				if !uotParsed {
					raw := streamBuf.Bytes()
					if len(raw) >= 1+1+4+2 {
						if raw[0] != 0x01 || raw[1] != 0x00 {
							srvErrCh <- errors.New("expected UoT v2 isConnect=1 IPv4")
							return
						}
						ip := net.IP(raw[2:6]).String()
						port := binary.BigEndian.Uint16(raw[6:8])
						uotAddrCh <- net.JoinHostPort(ip, "53")
						if port != 53 {
							srvErrCh <- errors.New("unexpected UoT port")
							return
						}
						streamBuf.Next(8)
						uotParsed = true
					}
				}
				for uotParsed && streamBuf.Len() >= 2 {
					raw := streamBuf.Bytes()
					pktLen := int(binary.BigEndian.Uint16(raw[:2]))
					if len(raw) < 2+pktLen {
						break
					}
					pkt := append([]byte(nil), raw[:2+pktLen]...)
					streamBuf.Next(2 + pktLen)
					if err := writeAnyTLSFrame(c, &wMu, cmdPSH, sid, pkt); err != nil {
						srvErrCh <- err
						return
					}
				}
			case cmdFIN:
				srvErrCh <- nil
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pc, err := DialPacketWithDialer(ctx, protocols.DefaultDialer, protocols.Endpoint{
		Protocol: "anytls",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		Secret:   secret,
		SNI:      "anytls.local",
		Insecure: true,
	}, wantTarget)
	if err != nil {
		t.Fatalf("DialPacketWithDialer: %v", err)
	}
	defer pc.Close()

	if gotUoT := <-uotAddrCh; gotUoT != wantTarget {
		t.Fatalf("UoT target mismatch: got %q, want %q", gotUoT, wantTarget)
	}

	p1 := []byte("anytls-uot-dns-packet-1")
	if n, err := pc.WriteTo(p1, protocols.TargetAddr(wantTarget)); err != nil || n != len(p1) {
		t.Fatalf("WriteTo(1): (%d, %v)", n, err)
	}
	rx := make([]byte, 128)
	n, addr, err := pc.ReadFrom(rx)
	if err != nil || !bytes.Equal(rx[:n], p1) || addr.String() != wantTarget {
		t.Fatalf("ReadFrom(1) mismatch: (%d, %v, %v) data=%q", n, addr, err, rx[:n])
	}

	// Verify io.ErrShortBuffer leaves stream aligned for subsequent packet.
	p2 := []byte("0123456789abcdef")
	if _, err := pc.WriteTo(p2, nil); err != nil {
		t.Fatalf("WriteTo(2): %v", err)
	}
	small := make([]byte, 4)
	n, _, err = pc.ReadFrom(small)
	if !errors.Is(err, io.ErrShortBuffer) || n != 4 || string(small) != "0123" {
		t.Fatalf("expected io.ErrShortBuffer on small buf, got (%d, %v, %q)", n, err, small)
	}

	p3 := []byte("aligned-after-short-buffer")
	if _, err := pc.WriteTo(p3, nil); err != nil {
		t.Fatalf("WriteTo(3): %v", err)
	}
	n, _, err = pc.ReadFrom(rx)
	if err != nil || !bytes.Equal(rx[:n], p3) {
		t.Fatalf("ReadFrom(3) mismatch: (%d, %v) data=%q", n, err, rx[:n])
	}

	_ = pc.Close()
	if err := <-srvErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

func TestAnyTLSUoTAddressEncodingAndContextCancel(t *testing.T) {
	// Verify IPv4, IPv6, and Domain UoT v2 header encodings.
	v4, err := encodeUoTConnectRequest("1.1.1.1:53")
	if err != nil || !bytes.Equal(v4, []byte{0x01, 0x00, 1, 1, 1, 1, 0x00, 0x35}) {
		t.Fatalf("unexpected IPv4 UoT encoding: %x, err=%v", v4, err)
	}
	v6, err := encodeUoTConnectRequest("[2001:4860:4860::8888]:53")
	if err != nil || len(v6) != 1+1+16+2 || v6[0] != 0x01 || v6[1] != 0x01 {
		t.Fatalf("unexpected IPv6 UoT encoding: %x, err=%v", v6, err)
	}
	dom, err := encodeUoTConnectRequest("dns.google:53")
	if err != nil || dom[0] != 0x01 || dom[1] != 0x02 || dom[2] != 10 || string(dom[3:13]) != "dns.google" {
		t.Fatalf("unexpected Domain UoT encoding: %x, err=%v", dom, err)
	}

	// Verify Dial aborts cleanly on context timeout/cancellation while awaiting cmdSYNACK.
	cert := generateTestCert(t, "anytls.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	doneSrv := make(chan struct{})
	go func() {
		defer close(doneSrv)
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_ = readAnyTLSAuth(c, "hang-secret")
		_, _ = io.Copy(io.Discard, c)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	_, err = Dial(ctx, protocols.Endpoint{
		Protocol: "anytls",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		Secret:   "hang-secret",
		SNI:      "anytls.local",
		Insecure: true,
	}, "example.com:443")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	<-doneSrv
}
