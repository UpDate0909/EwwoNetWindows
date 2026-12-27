package protocols_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"hash/fnv"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"

	"ewwonet/internal/protocols"
	"ewwonet/internal/protocols/httpproxy"
	"ewwonet/internal/protocols/hysteria2"
	"ewwonet/internal/protocols/shadowsocks"
	"ewwonet/internal/protocols/socks5"
	"ewwonet/internal/protocols/trojan"
	"ewwonet/internal/protocols/vless"
	"ewwonet/internal/protocols/vmess"
)

func generateSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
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
		return "", io.ErrUnexpectedEOF
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconvItoa(int(port))), nil
}

func strconvItoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func TestSOCKS5LoopbackEcho(t *testing.T) {
	cases := []struct {
		name       string
		secret     string
		targetAddr string
	}{
		{name: "no-auth-domain", secret: "", targetAddr: "example.com:443"},
		{name: "userpass-ipv4", secret: "alice:s3cr3t", targetAddr: "93.184.216.34:80"},
		{name: "userpass-ipv6", secret: "bob:pw", targetAddr: "[2001:db8::1]:8443"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			errCh := make(chan error, 1)
			targetCh := make(chan string, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					errCh <- err
					return
				}
				defer c.Close()

				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					errCh <- err
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(c, methods); err != nil {
					errCh <- err
					return
				}

				if tc.secret != "" {
					_, _ = c.Write([]byte{0x05, 0x02})
					var uHdr [2]byte
					if _, err := io.ReadFull(c, uHdr[:]); err != nil {
						errCh <- err
						return
					}
					u := make([]byte, uHdr[1])
					_, _ = io.ReadFull(c, u)
					var pLen [1]byte
					_, _ = io.ReadFull(c, pLen[:])
					p := make([]byte, pLen[0])
					_, _ = io.ReadFull(c, p)
					if string(u)+":"+string(p) != tc.secret {
						_, _ = c.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = c.Write([]byte{0x01, 0x00})
				} else {
					_, _ = c.Write([]byte{0x05, 0x00})
				}

				var req [3]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					errCh <- err
					return
				}
				gotTarget, err := readSOCKS5Target(c)
				if err != nil {
					errCh <- err
					return
				}
				targetCh <- gotTarget

				// Reply success with bound 127.0.0.1:1080
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38})
				_, _ = io.Copy(c, c)
				errCh <- nil
			}()

			tcpAddr := ln.Addr().(*net.TCPAddr)
			ep := protocols.Endpoint{
				Protocol: "socks5",
				Host:     "127.0.0.1",
				Port:     tcpAddr.Port,
				Secret:   tc.secret,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := socks5.Dial(ctx, ep, tc.targetAddr)
			if err != nil {
				t.Fatalf("socks5.Dial failed: %v", err)
			}
			defer conn.Close()

			payload := []byte("hello-socks5-echo-" + tc.name)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("read: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo mismatch: got %q, want %q", got, payload)
			}
			if gotTarget := <-targetCh; gotTarget != tc.targetAddr {
				t.Fatalf("target mismatch: got %q, want %q", gotTarget, tc.targetAddr)
			}
		})
	}
}

func TestHTTPProxyLoopbackEcho(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	const wantSecret = "user1:pass2"
	const preBuffered = "PREBUFFERED:"

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Method != http.MethodConnect {
			_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
			return
		}
		expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantSecret))
		if req.Header.Get("Proxy-Authorization") != expectedAuth {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
			return
		}
		// Write response + pre-buffered bytes in the same write to verify bufferedConn preserves them.
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"+preBuffered)
		_, _ = io.Copy(c, c)
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ep := protocols.Endpoint{
		Protocol: "http",
		Host:     "127.0.0.1",
		Port:     tcpAddr.Port,
		Secret:   wantSecret,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := httpproxy.Dial(ctx, ep, "example.org:443")
	if err != nil {
		t.Fatalf("httpproxy.Dial failed: %v", err)
	}
	defer conn.Close()

	pre := make([]byte, len(preBuffered))
	if _, err := io.ReadFull(conn, pre); err != nil {
		t.Fatalf("read prebuffered: %v", err)
	}
	if string(pre) != preBuffered {
		t.Fatalf("prebuffered mismatch: got %q, want %q", pre, preBuffered)
	}

	msg := []byte("http-connect-echo-test")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	echo := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(echo, msg) {
		t.Fatalf("echo mismatch: got %q, want %q", echo, msg)
	}
}

func TestShadowsocksLoopbackEcho(t *testing.T) {
	// Invalid cipher check
	_, err := shadowsocks.Dial(context.Background(), protocols.Endpoint{
		Host:   "127.0.0.1",
		Port:   8388,
		Secret: "pw",
		Method: "rc4-md5",
	}, "example.com:80")
	if err == nil {
		t.Fatal("expected error for unsupported cipher rc4-md5")
	}

	ciphers := []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}
	for _, method := range ciphers {
		t.Run(method, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			const password = "ss-super-secret-password"
			const wantTarget = "api.example.com:443"
			gotTargetCh := make(chan string, 1)

			go func() {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				defer raw.Close()

				srvConn, err := shadowsocks.NewAEADConn(raw, method, password)
				if err != nil {
					return
				}
				target, err := readSOCKS5Target(srvConn)
				if err != nil {
					return
				}
				gotTargetCh <- target
				_, _ = io.Copy(srvConn, srvConn)
			}()

			tcpAddr := ln.Addr().(*net.TCPAddr)
			ep := protocols.Endpoint{
				Protocol: "ss",
				Host:     "127.0.0.1",
				Port:     tcpAddr.Port,
				Secret:   password,
				Method:   method,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := shadowsocks.Dial(ctx, ep, wantTarget)
			if err != nil {
				t.Fatalf("shadowsocks.Dial(%s) failed: %v", method, err)
			}
			defer conn.Close()

			payload := bytes.Repeat([]byte("shadowsocks-aead-echo-"), 100)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("read: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo mismatch for %s", method)
			}
			if gotTarget := <-gotTargetCh; gotTarget != wantTarget {
				t.Fatalf("target mismatch: got %q, want %q", gotTarget, wantTarget)
			}
		})
	}
}

func TestTrojanLoopbackEcho(t *testing.T) {
	cert := generateSelfSignedCert(t, "trojan.local")
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	const password = "trojan-password-123"
	const wantTarget = "example.net:443"
	wantHash := trojan.HashPassword(password)
	errCh := make(chan error, 1)

	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()

		hashBuf := make([]byte, 56+2)
		if _, err := io.ReadFull(c, hashBuf); err != nil {
			errCh <- err
			return
		}
		if string(hashBuf[:56]) != wantHash || hashBuf[56] != '\r' || hashBuf[57] != '\n' {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		var cmd [1]byte
		if _, err := io.ReadFull(c, cmd[:]); err != nil || cmd[0] != 0x01 {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		gotTarget, err := readSOCKS5Target(c)
		if err != nil || gotTarget != wantTarget {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		var crlf [2]byte
		if _, err := io.ReadFull(c, crlf[:]); err != nil || crlf[0] != '\r' || crlf[1] != '\n' {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		errCh <- nil
		_, _ = io.Copy(c, c)
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ep := protocols.Endpoint{
		Protocol: "trojan",
		Host:     "127.0.0.1",
		Port:     tcpAddr.Port,
		Secret:   password,
		SNI:      "trojan.local",
		Security: "tls",
		Insecure: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := trojan.Dial(ctx, ep, wantTarget)
	if err != nil {
		t.Fatalf("trojan.Dial failed: %v", err)
	}
	defer conn.Close()

	if err := <-errCh; err != nil {
		t.Fatalf("server header check failed: %v", err)
	}

	payload := []byte("trojan-tls-echo-payload")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", got, payload)
	}
}

func TestVLESSHeaderEncodingAndLoopbackWS(t *testing.T) {
	// Invalid UUID & PublicKey checks
	if _, err := vless.ParseUUID("not-a-uuid"); err == nil {
		t.Fatal("expected error for invalid UUID")
	}
	if _, err := vless.ParsePublicKey("short"); err == nil {
		t.Fatal("expected error for invalid Reality PublicKey")
	}
	validPub := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if _, err := vless.ParsePublicKey(validPub); err != nil {
		t.Fatalf("expected valid 32-byte PublicKey, got %v", err)
	}

	uuidStr := "11223344-5566-7788-99aa-bbccddeeff00"
	uuid, err := vless.ParseUUID(uuidStr)
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}

	// Domain header encoding check
	hdr, err := vless.EncodeHeader(uuid, vless.CmdTCP, "example.com:443")
	if err != nil {
		t.Fatalf("EncodeHeader: %v", err)
	}
	// [0]=0x00, [1..16]=uuid, [17]=0x00, [18]=0x01, [19..20]=443, [21]=0x02(domain), [22]=11, [23..33]="example.com"
	if hdr[0] != 0x00 || !bytes.Equal(hdr[1:17], uuid[:]) || hdr[17] != 0x00 || hdr[18] != 0x01 {
		t.Fatalf("unexpected VLESS header prefix: %x", hdr[:19])
	}
	if binary.BigEndian.Uint16(hdr[19:21]) != 443 || hdr[21] != 0x02 || hdr[22] != 11 || string(hdr[23:]) != "example.com" {
		t.Fatalf("unexpected VLESS address encoding: %x", hdr[19:])
	}

	// IPv4 & IPv6 ATYP checks (0x01 and 0x03 in VLESS)
	hdr4, err := vless.EncodeHeader(uuid, vless.CmdTCP, "1.2.3.4:80")
	if err != nil || hdr4[21] != 0x01 || !bytes.Equal(hdr4[22:26], []byte{1, 2, 3, 4}) {
		t.Fatalf("unexpected VLESS IPv4 header: %x, err=%v", hdr4, err)
	}
	hdr6, err := vless.EncodeHeader(uuid, vless.CmdTCP, "[2001:db8::1]:80")
	if err != nil || hdr6[21] != 0x03 || len(hdr6[22:]) != 16 {
		t.Fatalf("unexpected VLESS IPv6 header: %x, err=%v", hdr6, err)
	}

	// Loopback VLESS over WebSocket echo test
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		secKey := req.Header.Get("Sec-WebSocket-Key")
		h := sha1.Sum([]byte(secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(h[:])
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")

		// Read one masked binary WS frame containing VLESS header
		payload, err := readServerWSFrame(br)
		if err != nil || !bytes.Equal(payload, hdr) {
			return
		}
		// Send VLESS response header [0x00, 0x00] + echo next frame
		_ = writeServerWSFrame(c, []byte{0x00, 0x00})
		data, err := readServerWSFrame(br)
		if err != nil {
			return
		}
		_ = writeServerWSFrame(c, data)
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ep := protocols.Endpoint{
		Protocol:  "vless",
		Host:      "127.0.0.1",
		Port:      tcpAddr.Port,
		Secret:    uuidStr,
		Transport: "ws",
		Path:      "/vless",
		Security:  "none",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := vless.Dial(ctx, ep, "example.com:443")
	if err != nil {
		t.Fatalf("vless.Dial(ws) failed: %v", err)
	}
	defer conn.Close()

	msg := []byte("vless-ws-roundtrip")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("vless ws echo mismatch: got %q, want %q", got, msg)
	}
}

func readServerWSFrame(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	masked := (h[1] & 0x80) != 0
	l := int(h[1] & 0x7F)
	if l == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return nil, err
		}
		l = int(binary.BigEndian.Uint16(ext[:]))
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return nil, err
		}
	}
	payload := make([]byte, l)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return payload, nil
}

func writeServerWSFrame(w io.Writer, payload []byte) error {
	var hdr []byte
	hdr = append(hdr, 0x82)
	if len(payload) < 126 {
		hdr = append(hdr, byte(len(payload)))
	} else {
		hdr = append(hdr, 126, byte(len(payload)>>8), byte(len(payload)))
	}
	_, err := w.Write(append(hdr, payload...))
	return err
}

func TestVMessAEADHeaderAndLoopback(t *testing.T) {
	uuidStr := "a3482e88-686a-4a58-8126-99c9df64b7bf"
	uuid, err := vmess.ParseUUID(uuidStr)
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	cmdKey := vmess.CmdKey(uuid)

	// Verify KDF works safely without Go hmac panic and produces 32-byte SHA-256 outputs.
	k1 := vmess.KDF(cmdKey[:], "AES Auth ID Encryption")
	k2 := vmess.KDF(cmdKey[:], "VMess Header AEAD Key", "salt1", "salt2")
	if len(k1) != 32 || len(k2) != 32 || bytes.Equal(k1, k2) {
		t.Fatalf("unexpected KDF output lengths/equality")
	}

	// Verify AuthID round-trip decryption & CRC32 check.
	authID, err := vmess.BuildAuthID(cmdKey, time.Now())
	if err != nil {
		t.Fatalf("BuildAuthID: %v", err)
	}
	block, _ := aes.NewCipher(k1[:16])
	var plainAuth [16]byte
	block.Decrypt(plainAuth[:], authID[:])
	wantCRC := crc32.ChecksumIEEE(plainAuth[:12])
	if gotCRC := binary.BigEndian.Uint32(plainAuth[12:16]); gotCRC != wantCRC {
		t.Fatalf("AuthID CRC mismatch: got 0x%08x, want 0x%08x", gotCRC, wantCRC)
	}

	for _, method := range []string{"aes-128-gcm", "chacha20-poly1305", "none"} {
		t.Run(method, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			errCh := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					errCh <- err
					return
				}
				defer c.Close()

				// 1. Read AuthID(16) + EncLen(18) + Nonce(8)
				var srvAuth [16]byte
				var encLen [18]byte
				var connNonce [8]byte
				if _, err := io.ReadFull(c, srvAuth[:]); err != nil {
					errCh <- err
					return
				}
				if _, err := io.ReadFull(c, encLen[:]); err != nil {
					errCh <- err
					return
				}
				if _, err := io.ReadFull(c, connNonce[:]); err != nil {
					errCh <- err
					return
				}

				lenKey := vmess.KDF(cmdKey[:], "VMess Header AEAD Key_Length", string(srvAuth[:]), string(connNonce[:]))[:16]
				lenNonce := vmess.KDF(cmdKey[:], "VMess Header AEAD Nonce_Length", string(srvAuth[:]), string(connNonce[:]))[:12]
				lb, _ := aes.NewCipher(lenKey)
				lgcm, _ := cipher.NewGCM(lb)
				hdrLenBytes, err := lgcm.Open(nil, lenNonce, encLen[:], srvAuth[:])
				if err != nil {
					errCh <- err
					return
				}
				hdrLen := int(binary.BigEndian.Uint16(hdrLenBytes))

				encHdr := make([]byte, hdrLen+16)
				if _, err := io.ReadFull(c, encHdr); err != nil {
					errCh <- err
					return
				}
				hdrKey := vmess.KDF(cmdKey[:], "VMess Header AEAD Key", string(srvAuth[:]), string(connNonce[:]))[:16]
				hdrNonce := vmess.KDF(cmdKey[:], "VMess Header AEAD Nonce", string(srvAuth[:]), string(connNonce[:]))[:12]
				hb, _ := aes.NewCipher(hdrKey)
				hgcm, _ := cipher.NewGCM(hb)
				hdrPlain, err := hgcm.Open(nil, hdrNonce, encHdr, srvAuth[:])
				if err != nil {
					errCh <- err
					return
				}

				// Verify FNV1a-32 checksum at last 4 bytes
				fnvH := fnv.New32a()
				_, _ = fnvH.Write(hdrPlain[:len(hdrPlain)-4])
				if binary.BigEndian.Uint32(hdrPlain[len(hdrPlain)-4:]) != fnvH.Sum32() {
					errCh <- io.ErrUnexpectedEOF
					return
				}

				var reqBodyIV, reqBodyKey [16]byte
				copy(reqBodyIV[:], hdrPlain[1:17])
				copy(reqBodyKey[:], hdrPlain[17:33])
				respV := hdrPlain[33]
				sec := hdrPlain[35] & 0x0F

				respKeySum := sha256.Sum256(reqBodyKey[:])
				respIVSum := sha256.Sum256(reqBodyIV[:])
				respKey := respKeySum[:16]
				respIV := respIVSum[:16]

				// Write encrypted AEAD response header
				rLenKey := vmess.KDF(respKey, "AEAD Resp Header Len Key")[:16]
				rLenIV := vmess.KDF(respIV, "AEAD Resp Header Len IV")[:12]
				rlb, _ := aes.NewCipher(rLenKey)
				rlg, _ := cipher.NewGCM(rlb)
				rHdrPlain := []byte{respV, 0x00, 0x00, 0x00}
				var rLenBuf [2]byte
				binary.BigEndian.PutUint16(rLenBuf[:], uint16(len(rHdrPlain)))
				_, _ = c.Write(rlg.Seal(nil, rLenIV, rLenBuf[:], nil))

				rHdrKey := vmess.KDF(respKey, "AEAD Resp Header Key")[:16]
				rHdrIV := vmess.KDF(respIV, "AEAD Resp Header IV")[:12]
				rhb, _ := aes.NewCipher(rHdrKey)
				rhg, _ := cipher.NewGCM(rhb)
				_, _ = c.Write(rhg.Seal(nil, rHdrIV, rHdrPlain, nil))

				errCh <- nil

				// Read one client data chunk and echo back using server response keys
				var cLenBuf [2]byte
				if _, err := io.ReadFull(c, cLenBuf[:]); err != nil {
					return
				}
				cLen := int(binary.BigEndian.Uint16(cLenBuf[:]))
				chunkData := make([]byte, cLen)
				if _, err := io.ReadFull(c, chunkData); err != nil {
					return
				}

				if sec == 0x05 {
					var outLen [2]byte
					binary.BigEndian.PutUint16(outLen[:], uint16(len(chunkData)))
					_, _ = c.Write(outLen[:])
					_, _ = c.Write(chunkData)
					return
				}

				var reqAEAD, respAEAD cipher.AEAD
				if sec == 0x03 {
					b1, _ := aes.NewCipher(reqBodyKey[:])
					reqAEAD, _ = cipher.NewGCM(b1)
					b2, _ := aes.NewCipher(respKey)
					respAEAD, _ = cipher.NewGCM(b2)
				} else {
					h1 := md5.Sum(reqBodyKey[:])
					h2 := md5.Sum(h1[:])
					var k32 [32]byte
					copy(k32[:16], h1[:])
					copy(k32[16:], h2[:])
					reqAEAD, _ = chacha20poly1305.New(k32[:])

					rh1 := md5.Sum(respKey)
					rh2 := md5.Sum(rh1[:])
					var rk32 [32]byte
					copy(rk32[:16], rh1[:])
					copy(rk32[16:], rh2[:])
					respAEAD, _ = chacha20poly1305.New(rk32[:])
				}

				var rNonce [12]byte
				copy(rNonce[2:], reqBodyIV[2:12])
				plain, err := reqAEAD.Open(nil, rNonce[:], chunkData, nil)
				if err != nil {
					return
				}
				var wNonce [12]byte
				copy(wNonce[2:], respIV[2:12])
				sealed := respAEAD.Seal(nil, wNonce[:], plain, nil)
				var outLen [2]byte
				binary.BigEndian.PutUint16(outLen[:], uint16(len(sealed)))
				_, _ = c.Write(outLen[:])
				_, _ = c.Write(sealed)
			}()

			tcpAddr := ln.Addr().(*net.TCPAddr)
			ep := protocols.Endpoint{
				Protocol: "vmess",
				Host:     "127.0.0.1",
				Port:     tcpAddr.Port,
				Secret:   uuidStr,
				Method:   method,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := vmess.Dial(ctx, ep, "example.com:443")
			if err != nil {
				t.Fatalf("vmess.Dial(%s) failed: %v", method, err)
			}
			defer conn.Close()

			if err := <-errCh; err != nil {
				t.Fatalf("server header verify failed: %v", err)
			}

			msg := []byte("vmess-aead-echo-" + method)
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("read: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("echo mismatch for %s: got %q, want %q", method, got, msg)
			}
		})
	}
}

func TestHysteria2Validation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	// Invalid endpoint validation
	_, err := hysteria2.DialHysteria2(ctx, protocols.Endpoint{Host: "", Port: 0}, "example.com:443")
	if err == nil || !strings.Contains(err.Error(), "invalid endpoint") {
		t.Fatalf("expected invalid endpoint error, got %v", err)
	}

	// Context timeout on unreachable UDP port
	_, err = hysteria2.DialHysteria2(ctx, protocols.Endpoint{
		Protocol: "hysteria2",
		Host:     "127.0.0.1",
		Port:     1,
		Secret:   "pass",
		Insecure: true,
	}, "example.com:443")
	if err == nil {
		t.Fatal("expected error dialing unreachable hysteria2 port")
	}
}

func TestDecodeSOCKS5AddrAndTargetAddr(t *testing.T) {
	// Round-trip IPv4, Domain, IPv6
	for _, want := range []string{"1.1.1.1:53", "dns.google:443", "[2001:db8::1]:8443"} {
		enc, err := protocols.EncodeSOCKS5Addr(want)
		if err != nil {
			t.Fatalf("EncodeSOCKS5Addr(%q): %v", want, err)
		}
		got, consumed, err := protocols.DecodeSOCKS5Addr(append(enc, 0xAA, 0xBB))
		if err != nil {
			t.Fatalf("DecodeSOCKS5Addr(%q): %v", want, err)
		}
		if got != want || consumed != len(enc) {
			t.Fatalf("DecodeSOCKS5Addr(%q) = (%q, %d), want (%q, %d)", want, got, consumed, want, len(enc))
		}
	}

	// Bounds checks
	badInputs := [][]byte{
		{},
		{0x01, 1, 2, 3, 4, 0},                               // truncated IPv4 (6 bytes < 7)
		{0x03},                                              // truncated domain len
		{0x03, 0x00, 0x00, 0x35},                            // empty domain
		{0x03, 0x05, 'a', 'b', 'c', 'd', 'e', 0x00},         // truncated domain port
		append([]byte{0x04}, make([]byte, 17)...),           // truncated IPv6 (18 bytes < 19)
		{0x05, 1, 2, 3, 4, 0, 53},                           // unsupported ATYP
	}
	for i, raw := range badInputs {
		if _, _, err := protocols.DecodeSOCKS5Addr(raw); err == nil {
			t.Fatalf("case %d: expected DecodeSOCKS5Addr bounds error for %x", i, raw)
		}
	}

	ta := protocols.TargetAddr("1.1.1.1:53")
	if ta.Network() != "udp" || ta.String() != "1.1.1.1:53" {
		t.Fatalf("unexpected TargetAddr: network=%q string=%q", ta.Network(), ta.String())
	}

	pc, err := protocols.DefaultPacketListener(context.Background(), "udp4")
	if err != nil {
		t.Fatalf("DefaultPacketListener failed: %v", err)
	}
	_ = pc.Close()
}

func TestHTTPProxyUDPNotSupported(t *testing.T) {
	_, err := httpproxy.DialPacket(context.Background(), protocols.Endpoint{
		Protocol: "http",
		Host:     "127.0.0.1",
		Port:     8080,
	}, "1.1.1.1:53")
	if !errors.Is(err, protocols.ErrUDPNotSupported) {
		t.Fatalf("expected ErrUDPNotSupported, got %v", err)
	}
}

func TestVLESSUDPLoopback(t *testing.T) {
	uuidStr := "11223344-5566-7788-99aa-bbccddeeff00"
	uuid, err := vless.ParseUUID(uuidStr)
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	wantHdr, err := vless.EncodeHeader(uuid, vless.CmdUDP, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("EncodeHeader(CmdUDP): %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()

		gotHdr := make([]byte, len(wantHdr))
		if _, err := io.ReadFull(c, gotHdr); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(gotHdr, wantHdr) {
			errCh <- errors.New("vless UDP header mismatch")
			return
		}
		errCh <- nil

		// Send VLESS response header with 2-byte addon payload to test stripping.
		if _, err := c.Write([]byte{0x00, 0x02, 0xDE, 0xAD}); err != nil {
			return
		}

		// Echo length-prefixed UDP packets.
		for {
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			l := int(binary.BigEndian.Uint16(lenBuf[:]))
			pkt := make([]byte, l)
			if _, err := io.ReadFull(c, pkt); err != nil {
				return
			}
			frame := append(lenBuf[:], pkt...)
			if _, err := c.Write(frame); err != nil {
				return
			}
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ep := protocols.Endpoint{
		Protocol: "vless",
		Host:     "127.0.0.1",
		Port:     tcpAddr.Port,
		Secret:   uuidStr,
		Security: "none",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pc, err := vless.DialPacketWithDialer(ctx, protocols.DefaultDialer, ep, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("vless.DialPacketWithDialer failed: %v", err)
	}
	defer pc.Close()

	if err := <-errCh; err != nil {
		t.Fatalf("server verify failed: %v", err)
	}

	// First packet tests short buffer handling + stream resync.
	p1 := []byte("vless-udp-packet-one")
	if n, err := pc.WriteTo(p1, protocols.TargetAddr("1.1.1.1:53")); err != nil || n != len(p1) {
		t.Fatalf("WriteTo(p1) = (%d, %v)", n, err)
	}
	small := make([]byte, 5)
	n, addr, err := pc.ReadFrom(small)
	if !errors.Is(err, io.ErrShortBuffer) || n != 5 || addr.String() != "1.1.1.1:53" {
		t.Fatalf("expected ErrShortBuffer(5, 1.1.1.1:53), got (%d, %v, %v)", n, addr, err)
	}

	// Second packet must arrive cleanly with intact framing.
	p2 := []byte("vless-udp-packet-two")
	if n, err := pc.WriteTo(p2, nil); err != nil || n != len(p2) {
		t.Fatalf("WriteTo(p2) = (%d, %v)", n, err)
	}
	buf := make([]byte, 128)
	n, addr, err = pc.ReadFrom(buf)
	if err != nil || n != len(p2) || !bytes.Equal(buf[:n], p2) || addr.String() != "1.1.1.1:53" {
		t.Fatalf("ReadFrom(p2) = (%d, %v, %v) data=%q", n, addr, err, buf[:n])
	}
}

func TestVMessUDPLoopback(t *testing.T) {
	uuidStr := "a3482e88-686a-4a58-8126-99c9df64b7bf"
	uuid, err := vmess.ParseUUID(uuidStr)
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	cmdKey := vmess.CmdKey(uuid)

	for _, method := range []string{"aes-128-gcm", "chacha20-poly1305"} {
		t.Run(method, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			errCh := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					errCh <- err
					return
				}
				defer c.Close()

				var srvAuth [16]byte
				var encLen [18]byte
				var connNonce [8]byte
				if _, err := io.ReadFull(c, srvAuth[:]); err != nil {
					errCh <- err
					return
				}
				if _, err := io.ReadFull(c, encLen[:]); err != nil {
					errCh <- err
					return
				}
				if _, err := io.ReadFull(c, connNonce[:]); err != nil {
					errCh <- err
					return
				}

				lenKey := vmess.KDF(cmdKey[:], "VMess Header AEAD Key_Length", string(srvAuth[:]), string(connNonce[:]))[:16]
				lenNonce := vmess.KDF(cmdKey[:], "VMess Header AEAD Nonce_Length", string(srvAuth[:]), string(connNonce[:]))[:12]
				lb, _ := aes.NewCipher(lenKey)
				lgcm, _ := cipher.NewGCM(lb)
				hdrLenBytes, err := lgcm.Open(nil, lenNonce, encLen[:], srvAuth[:])
				if err != nil {
					errCh <- err
					return
				}
				hdrLen := int(binary.BigEndian.Uint16(hdrLenBytes))

				encHdr := make([]byte, hdrLen+16)
				if _, err := io.ReadFull(c, encHdr); err != nil {
					errCh <- err
					return
				}
				hdrKey := vmess.KDF(cmdKey[:], "VMess Header AEAD Key", string(srvAuth[:]), string(connNonce[:]))[:16]
				hdrNonce := vmess.KDF(cmdKey[:], "VMess Header AEAD Nonce", string(srvAuth[:]), string(connNonce[:]))[:12]
				hb, _ := aes.NewCipher(hdrKey)
				hgcm, _ := cipher.NewGCM(hb)
				hdrPlain, err := hgcm.Open(nil, hdrNonce, encHdr, srvAuth[:])
				if err != nil {
					errCh <- err
					return
				}
				if hdrPlain[37] != vmess.CmdUDP {
					errCh <- errors.New("vmess header cmd is not CmdUDP")
					return
				}

				var reqBodyIV, reqBodyKey [16]byte
				copy(reqBodyIV[:], hdrPlain[1:17])
				copy(reqBodyKey[:], hdrPlain[17:33])
				respV := hdrPlain[33]
				sec := hdrPlain[35] & 0x0F

				respKeySum := sha256.Sum256(reqBodyKey[:])
				respIVSum := sha256.Sum256(reqBodyIV[:])
				respKey := respKeySum[:16]
				respIV := respIVSum[:16]

				rLenKey := vmess.KDF(respKey, "AEAD Resp Header Len Key")[:16]
				rLenIV := vmess.KDF(respIV, "AEAD Resp Header Len IV")[:12]
				rlb, _ := aes.NewCipher(rLenKey)
				rlg, _ := cipher.NewGCM(rlb)
				rHdrPlain := []byte{respV, 0x00, 0x00, 0x00}
				var rLenBuf [2]byte
				binary.BigEndian.PutUint16(rLenBuf[:], uint16(len(rHdrPlain)))
				_, _ = c.Write(rlg.Seal(nil, rLenIV, rLenBuf[:], nil))

				rHdrKey := vmess.KDF(respKey, "AEAD Resp Header Key")[:16]
				rHdrIV := vmess.KDF(respIV, "AEAD Resp Header IV")[:12]
				rhb, _ := aes.NewCipher(rHdrKey)
				rhg, _ := cipher.NewGCM(rhb)
				_, _ = c.Write(rhg.Seal(nil, rHdrIV, rHdrPlain, nil))

				errCh <- nil

				var reqAEAD, respAEAD cipher.AEAD
				if sec == 0x03 {
					b1, _ := aes.NewCipher(reqBodyKey[:])
					reqAEAD, _ = cipher.NewGCM(b1)
					b2, _ := aes.NewCipher(respKey)
					respAEAD, _ = cipher.NewGCM(b2)
				} else {
					h1 := md5.Sum(reqBodyKey[:])
					h2 := md5.Sum(h1[:])
					var k32 [32]byte
					copy(k32[:16], h1[:])
					copy(k32[16:], h2[:])
					reqAEAD, _ = chacha20poly1305.New(k32[:])

					rh1 := md5.Sum(respKey)
					rh2 := md5.Sum(rh1[:])
					var rk32 [32]byte
					copy(rk32[:16], rh1[:])
					copy(rk32[16:], rh2[:])
					respAEAD, _ = chacha20poly1305.New(rk32[:])
				}

				for count := uint16(0); count < 2; count++ {
					var cLenBuf [2]byte
					if _, err := io.ReadFull(c, cLenBuf[:]); err != nil {
						return
					}
					cLen := int(binary.BigEndian.Uint16(cLenBuf[:]))
					chunkData := make([]byte, cLen)
					if _, err := io.ReadFull(c, chunkData); err != nil {
						return
					}
					var rNonce [12]byte
					binary.BigEndian.PutUint16(rNonce[0:2], count)
					copy(rNonce[2:], reqBodyIV[2:12])
					plain, err := reqAEAD.Open(nil, rNonce[:], chunkData, nil)
					if err != nil {
						return
					}
					var wNonce [12]byte
					binary.BigEndian.PutUint16(wNonce[0:2], count)
					copy(wNonce[2:], respIV[2:12])
					sealed := respAEAD.Seal(nil, wNonce[:], plain, nil)
					var outLen [2]byte
					binary.BigEndian.PutUint16(outLen[:], uint16(len(sealed)))
					_, _ = c.Write(outLen[:])
					_, _ = c.Write(sealed)
				}
			}()

			tcpAddr := ln.Addr().(*net.TCPAddr)
			ep := protocols.Endpoint{
				Protocol: "vmess",
				Host:     "127.0.0.1",
				Port:     tcpAddr.Port,
				Secret:   uuidStr,
				Method:   method,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			pc, err := vmess.DialPacketWithDialer(ctx, protocols.DefaultDialer, ep, "1.1.1.1:53")
			if err != nil {
				t.Fatalf("vmess.DialPacketWithDialer(%s) failed: %v", method, err)
			}
			defer pc.Close()

			if err := <-errCh; err != nil {
				t.Fatalf("server header verify failed: %v", err)
			}

			for _, pkt := range [][]byte{[]byte("vmess-udp-1"), []byte("vmess-udp-2-longer")} {
				if n, err := pc.WriteTo(pkt, protocols.TargetAddr("1.1.1.1:53")); err != nil || n != len(pkt) {
					t.Fatalf("WriteTo failed: (%d, %v)", n, err)
				}
			}

			buf := make([]byte, 256)
			for _, want := range [][]byte{[]byte("vmess-udp-1"), []byte("vmess-udp-2-longer")} {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil || n != len(want) || !bytes.Equal(buf[:n], want) || addr.String() != "1.1.1.1:53" {
					t.Fatalf("ReadFrom mismatch: got (%d, %v, %v, %q), want %q", n, addr, err, buf[:n], want)
				}
			}
		})
	}
}

func TestTrojanUDPLoopback(t *testing.T) {
	cert := generateSelfSignedCert(t, "trojan.local")
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	const password = "trojan-udp-password"
	wantHash := trojan.HashPassword(password)
	errCh := make(chan error, 1)

	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()

		hashBuf := make([]byte, 56+2)
		if _, err := io.ReadFull(c, hashBuf); err != nil {
			errCh <- err
			return
		}
		if string(hashBuf[:56]) != wantHash || hashBuf[56] != '\r' || hashBuf[57] != '\n' {
			errCh <- errors.New("trojan hash mismatch")
			return
		}
		var cmd [1]byte
		if _, err := io.ReadFull(c, cmd[:]); err != nil || cmd[0] != trojan.CmdUDP {
			errCh <- errors.New("trojan cmd is not CmdUDP (0x03)")
			return
		}
		initTarget, err := readSOCKS5Target(c)
		if err != nil || initTarget != "1.1.1.1:53" {
			errCh <- errors.New("trojan initial target mismatch")
			return
		}
		var crlf [2]byte
		if _, err := io.ReadFull(c, crlf[:]); err != nil || crlf[0] != '\r' || crlf[1] != '\n' {
			errCh <- errors.New("trojan missing CRLF")
			return
		}
		errCh <- nil

		// Read two Trojan UDP frames and echo back with source 8.8.8.8:53.
		replyAddr, _ := protocols.EncodeSOCKS5Addr("8.8.8.8:53")
		for i := 0; i < 2; i++ {
			_, err := readSOCKS5Target(c)
			if err != nil {
				return
			}
			var meta [4]byte
			if _, err := io.ReadFull(c, meta[:]); err != nil || meta[2] != '\r' || meta[3] != '\n' {
				return
			}
			pktLen := int(binary.BigEndian.Uint16(meta[:2]))
			payload := make([]byte, pktLen)
			if _, err := io.ReadFull(c, payload); err != nil {
				return
			}

			out := make([]byte, 0, len(replyAddr)+4+len(payload))
			out = append(out, replyAddr...)
			out = append(out, meta[0], meta[1], '\r', '\n')
			out = append(out, payload...)
			if _, err := c.Write(out); err != nil {
				return
			}
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ep := protocols.Endpoint{
		Protocol: "trojan",
		Host:     "127.0.0.1",
		Port:     tcpAddr.Port,
		Secret:   password,
		SNI:      "trojan.local",
		Security: "tls",
		Insecure: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pc, err := trojan.DialPacketWithDialer(ctx, protocols.DefaultDialer, ep, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("trojan.DialPacketWithDialer failed: %v", err)
	}
	defer pc.Close()

	if err := <-errCh; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}

	p1 := []byte("trojan-udp-long-payload-for-short-buf")
	if n, err := pc.WriteTo(p1, protocols.TargetAddr("1.1.1.1:53")); err != nil || n != len(p1) {
		t.Fatalf("WriteTo(p1): (%d, %v)", n, err)
	}
	small := make([]byte, 6)
	n, addr, err := pc.ReadFrom(small)
	if !errors.Is(err, io.ErrShortBuffer) || n != 6 || addr.String() != "8.8.8.8:53" {
		t.Fatalf("expected ErrShortBuffer(6, 8.8.8.8:53), got (%d, %v, %v)", n, addr, err)
	}

	p2 := []byte("trojan-udp-second")
	if n, err := pc.WriteTo(p2, protocols.TargetAddr("9.9.9.9:53")); err != nil || n != len(p2) {
		t.Fatalf("WriteTo(p2): (%d, %v)", n, err)
	}
	buf := make([]byte, 128)
	n, addr, err = pc.ReadFrom(buf)
	if err != nil || n != len(p2) || !bytes.Equal(buf[:n], p2) || addr.String() != "8.8.8.8:53" {
		t.Fatalf("ReadFrom(p2) = (%d, %v, %v) data=%q", n, addr, err, buf[:n])
	}
}

func TestSOCKS5UDPAssociateLoopback(t *testing.T) {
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

	const secret = "u1:p1"
	ctrlClosedCh := make(chan struct{})
	ctrlErrCh := make(chan error, 1)

	go func() {
		c, err := tcpLn.Accept()
		if err != nil {
			ctrlErrCh <- err
			return
		}
		defer c.Close()

		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			ctrlErrCh <- err
			return
		}
		methods := make([]byte, hdr[1])
		if _, err := io.ReadFull(c, methods); err != nil {
			ctrlErrCh <- err
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})

		var uHdr [2]byte
		_, _ = io.ReadFull(c, uHdr[:])
		u := make([]byte, uHdr[1])
		_, _ = io.ReadFull(c, u)
		var pLen [1]byte
		_, _ = io.ReadFull(c, pLen[:])
		p := make([]byte, pLen[0])
		_, _ = io.ReadFull(c, p)
		if string(u)+":"+string(p) != secret {
			_, _ = c.Write([]byte{0x01, 0x01})
			ctrlErrCh <- errors.New("auth mismatch")
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})

		var req [3]byte
		if _, err := io.ReadFull(c, req[:]); err != nil {
			ctrlErrCh <- err
			return
		}
		if req[1] != 0x03 {
			ctrlErrCh <- errors.New("expected CMD=0x03 UDP ASSOCIATE")
			return
		}
		if _, err := readSOCKS5Target(c); err != nil {
			ctrlErrCh <- err
			return
		}

		// Reply with 0.0.0.0:relayPort to verify client replaces unspecified IP with proxy IP.
		var portBuf [2]byte
		binary.BigEndian.PutUint16(portBuf[:], uint16(relayPort))
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, portBuf[0], portBuf[1]})
		ctrlErrCh <- nil

		// Wait until client closes control connection.
		var sink [16]byte
		_, _ = c.Read(sink[:])
		close(ctrlClosedCh)
	}()

	relayDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		n, clientAddr, err := udpRelay.ReadFromUDP(buf)
		if err != nil {
			relayDone <- err
			return
		}
		if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			relayDone <- errors.New("invalid SOCKS5 UDP header")
			return
		}
		target, consumed, err := protocols.DecodeSOCKS5Addr(buf[3:n])
		if err != nil || target != "1.1.1.1:53" {
			relayDone <- errors.New("unexpected target in SOCKS5 UDP packet")
			return
		}
		payload := buf[3+consumed : n]

		srcBytes, _ := protocols.EncodeSOCKS5Addr("8.8.4.4:53")
		// First send a fragmented datagram (FRAG=1) that client MUST drop.
		fragPkt := append([]byte{0x00, 0x00, 0x01}, srcBytes...)
		fragPkt = append(fragPkt, []byte("drop-me")...)
		_, _ = udpRelay.WriteToUDP(fragPkt, clientAddr)

		// Then send valid unfragmented datagram (FRAG=0).
		okPkt := append([]byte{0x00, 0x00, 0x00}, srcBytes...)
		okPkt = append(okPkt, payload...)
		_, _ = udpRelay.WriteToUDP(okPkt, clientAddr)
		relayDone <- nil
	}()

	tcpAddr := tcpLn.Addr().(*net.TCPAddr)
	ep := protocols.Endpoint{
		Protocol: "socks5",
		Host:     "127.0.0.1",
		Port:     tcpAddr.Port,
		Secret:   secret,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pc, err := socks5.DialPacketWithDialer(ctx, protocols.DefaultDialer, protocols.DefaultPacketListener, ep, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("socks5.DialPacketWithDialer failed: %v", err)
	}
	if err := <-ctrlErrCh; err != nil {
		t.Fatalf("socks5 control failed: %v", err)
	}

	msg := []byte("socks5-udp-dns-query")
	if n, err := pc.WriteTo(msg, protocols.TargetAddr("1.1.1.1:53")); err != nil || n != len(msg) {
		t.Fatalf("WriteTo failed: (%d, %v)", n, err)
	}
	if err := <-relayDone; err != nil {
		t.Fatalf("udp relay failed: %v", err)
	}

	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil || n != len(msg) || !bytes.Equal(buf[:n], msg) || addr.String() != "8.8.4.4:53" {
		t.Fatalf("ReadFrom mismatch: (%d, %v, %v) data=%q", n, addr, err, buf[:n])
	}

	if err := pc.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	select {
	case <-ctrlClosedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected closing socks5 PacketConn to close TCP control connection")
	}
}

func TestShadowsocksUDPLoopback(t *testing.T) {
	ciphers := []struct {
		method   string
		keySize  int
		saltSize int
		newAEAD  func([]byte) (cipher.AEAD, error)
	}{
		{
			method:   "aes-128-gcm",
			keySize:  16,
			saltSize: 16,
			newAEAD: func(k []byte) (cipher.AEAD, error) {
				b, err := aes.NewCipher(k)
				if err != nil {
					return nil, err
				}
				return cipher.NewGCM(b)
			},
		},
		{
			method:   "aes-256-gcm",
			keySize:  32,
			saltSize: 32,
			newAEAD: func(k []byte) (cipher.AEAD, error) {
				b, err := aes.NewCipher(k)
				if err != nil {
					return nil, err
				}
				return cipher.NewGCM(b)
			},
		},
		{
			method:   "chacha20-ietf-poly1305",
			keySize:  32,
			saltSize: 32,
			newAEAD:  chacha20poly1305.New,
		},
	}

	const password = "ss-udp-secret-password"

	for _, tc := range ciphers {
		t.Run(tc.method, func(t *testing.T) {
			srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
			if err != nil {
				t.Fatalf("ListenUDP: %v", err)
			}
			defer srvConn.Close()

			masterKey := shadowsocks.EVPBytesToKey(password, tc.keySize)
			srvErr := make(chan error, 1)

			go func() {
				buf := make([]byte, 4096)
				n, cliAddr, err := srvConn.ReadFromUDP(buf)
				if err != nil {
					srvErr <- err
					return
				}
				if n <= tc.saltSize {
					srvErr <- errors.New("short ss udp packet")
					return
				}
				salt := buf[:tc.saltSize]
				subkey, err := shadowsocks.DeriveSubkey(masterKey, salt, tc.keySize)
				if err != nil {
					srvErr <- err
					return
				}
				aead, err := tc.newAEAD(subkey)
				if err != nil {
					srvErr <- err
					return
				}
				nonce := make([]byte, aead.NonceSize())
				plain, err := aead.Open(nil, nonce, buf[tc.saltSize:n], nil)
				if err != nil {
					srvErr <- err
					return
				}
				target, consumed, err := protocols.DecodeSOCKS5Addr(plain)
				if err != nil || target != "1.1.1.1:53" {
					srvErr <- errors.New("ss udp target mismatch")
					return
				}
				reqData := plain[consumed:]

				// Send encrypted reply with source 9.9.9.9:53.
				respSalt := make([]byte, tc.saltSize)
				_, _ = io.ReadFull(rand.Reader, respSalt)
				respSubkey, _ := shadowsocks.DeriveSubkey(masterKey, respSalt, tc.keySize)
				respAEAD, _ := tc.newAEAD(respSubkey)
				srcHdr, _ := protocols.EncodeSOCKS5Addr("9.9.9.9:53")
				respPlain := append(srcHdr, reqData...)
				respNonce := make([]byte, respAEAD.NonceSize())
				out := append([]byte{}, respSalt...)
				out = respAEAD.Seal(out, respNonce, respPlain, nil)
				_, _ = srvConn.WriteToUDP(out, cliAddr)
				srvErr <- nil
			}()

			srvAddr := srvConn.LocalAddr().(*net.UDPAddr)
			ep := protocols.Endpoint{
				Protocol: "ss",
				Host:     "127.0.0.1",
				Port:     srvAddr.Port,
				Secret:   password,
				Method:   tc.method,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			pc, err := shadowsocks.DialPacketWithListener(ctx, protocols.DefaultPacketListener, ep, "1.1.1.1:53")
			if err != nil {
				t.Fatalf("shadowsocks.DialPacketWithListener failed: %v", err)
			}
			defer pc.Close()

			msg := []byte("ss-udp-payload-" + tc.method)
			if n, err := pc.WriteTo(msg, protocols.TargetAddr("1.1.1.1:53")); err != nil || n != len(msg) {
				t.Fatalf("WriteTo failed: (%d, %v)", n, err)
			}
			if err := <-srvErr; err != nil {
				t.Fatalf("server error: %v", err)
			}

			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 256)
			n, addr, err := pc.ReadFrom(buf)
			if err != nil || n != len(msg) || !bytes.Equal(buf[:n], msg) || addr.String() != "9.9.9.9:53" {
				t.Fatalf("ReadFrom mismatch: (%d, %v, %v) data=%q", n, addr, err, buf[:n])
			}
		})
	}
}

func TestHysteria2UDPLoopback(t *testing.T) {
	cert := generateSelfSignedCert(t, "hysteria.local")
	h3TLS := http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})

	t.Run("ErrUDPNotSupportedWhenHeaderMissing", func(t *testing.T) {
		udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer udpSock.Close()

		tr := &quic.Transport{Conn: udpSock}
		defer tr.Close()

		ln, err := tr.ListenEarly(h3TLS, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatalf("ListenEarly: %v", err)
		}
		defer ln.Close()

		h3Srv := &http3.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(233) // Deliberately omit Hysteria-UDP: true
			}),
		}
		defer h3Srv.Close()

		go func() {
			qc, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			_ = h3Srv.ServeQUICConn(qc)
		}()

		port := udpSock.LocalAddr().(*net.UDPAddr).Port
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		_, err = hysteria2.DialPacketWithListener(ctx, nil, protocols.Endpoint{
			Protocol: "hysteria2",
			Host:     "127.0.0.1",
			Port:     port,
			Secret:   "hy2-secret",
			SNI:      "hysteria.local",
			Insecure: true,
		}, "1.1.1.1:53")
		if !errors.Is(err, protocols.ErrUDPNotSupported) {
			t.Fatalf("expected ErrUDPNotSupported, got %v", err)
		}
	})

	t.Run("DatagramRelayAndFragmentReassembly", func(t *testing.T) {
		udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer udpSock.Close()

		tr := &quic.Transport{Conn: udpSock}
		defer tr.Close()

		ln, err := tr.ListenEarly(h3TLS, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatalf("ListenEarly: %v", err)
		}
		defer ln.Close()

		h3Srv := &http3.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Hysteria-Auth") != "hy2-secret" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Hysteria-UDP", "true")
				w.WriteHeader(233)
			}),
		}
		defer h3Srv.Close()

		srvErr := make(chan error, 1)
		go func() {
			qc, err := ln.Accept(context.Background())
			if err != nil {
				srvErr <- err
				return
			}
			go func() { _ = h3Srv.ServeQUICConn(qc) }()

			raw, err := qc.ReceiveDatagram(context.Background())
			if err != nil {
				srvErr <- err
				return
			}
			if len(raw) < 9 {
				srvErr <- errors.New("short hy2 datagram")
				return
			}
			sid := binary.BigEndian.Uint32(raw[0:4])
			addrLen, n, err := quicvarint.Parse(raw[8:])
			if err != nil {
				srvErr <- err
				return
			}
			addr := string(raw[8+n : 8+n+int(addrLen)])
			data := raw[8+n+int(addrLen):]
			if addr != "1.1.1.1:53" {
				srvErr <- errors.New("hy2 target mismatch: " + addr)
				return
			}

			// 1. Send single-fragment echo datagram
			buildHy2Pkt := func(pktID uint16, fragID, fragCount uint8, d []byte) []byte {
				b := make([]byte, 8)
				binary.BigEndian.PutUint32(b[0:4], sid)
				binary.BigEndian.PutUint16(b[4:6], pktID)
				b[6] = fragID
				b[7] = fragCount
				b = quicvarint.Append(b, uint64(len(addr)))
				b = append(b, addr...)
				b = append(b, d...)
				return b
			}
			if err := qc.SendDatagram(buildHy2Pkt(0, 0, 1, data)); err != nil {
				srvErr <- err
				return
			}

			// 2. Send 2-fragment packet out-of-order (FragID 1 then FragID 0)
			if err := qc.SendDatagram(buildHy2Pkt(77, 1, 2, []byte("-world"))); err != nil {
				srvErr <- err
				return
			}
			if err := qc.SendDatagram(buildHy2Pkt(77, 0, 2, []byte("hello"))); err != nil {
				srvErr <- err
				return
			}
			srvErr <- nil
		}()

		var customListenerCalled atomic.Bool
		customListener := func(ctx context.Context, network string) (net.PacketConn, error) {
			customListenerCalled.Store(true)
			return protocols.DefaultPacketListener(ctx, network)
		}

		port := udpSock.LocalAddr().(*net.UDPAddr).Port
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		pc, err := hysteria2.DialPacketWithListener(ctx, customListener, protocols.Endpoint{
			Protocol: "hysteria2",
			Host:     "127.0.0.1",
			Port:     port,
			Secret:   "hy2-secret",
			SNI:      "hysteria.local",
			Insecure: true,
		}, "1.1.1.1:53")
		if err != nil {
			t.Fatalf("hysteria2.DialPacketWithListener failed: %v", err)
		}
		defer pc.Close()

		if !customListenerCalled.Load() {
			t.Fatal("expected custom ListenPacketFunc to be called")
		}

		payload := []byte("hy2-udp-ping")
		if n, err := pc.WriteTo(payload, protocols.TargetAddr("1.1.1.1:53")); err != nil || n != len(payload) {
			t.Fatalf("WriteTo failed: (%d, %v)", n, err)
		}
		if err := <-srvErr; err != nil {
			t.Fatalf("hy2 server error: %v", err)
		}

		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 256)

		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n != len(payload) || !bytes.Equal(buf[:n], payload) || addr.String() != "1.1.1.1:53" {
			t.Fatalf("ReadFrom(1) mismatch: (%d, %v, %v) data=%q", n, addr, err, buf[:n])
		}

		n, addr, err = pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "hello-world" || addr.String() != "1.1.1.1:53" {
			t.Fatalf("ReadFrom(2 reassembled) mismatch: (%d, %v, %v) data=%q", n, addr, err, buf[:n])
		}
	})
}

func TestDialUTLSForceHTTP11ALPN(t *testing.T) {
	cert := generateSelfSignedCert(t, "ws.local")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	negotiatedCh := make(chan string, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		srv := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
		})
		if err := srv.Handshake(); err == nil {
			negotiatedCh <- srv.ConnectionState().NegotiatedProtocol
		} else {
			negotiatedCh <- "ERR:" + err.Error()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rawConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer rawConn.Close()

	uConn, err := protocols.DialUTLS(ctx, rawConn, "ws.local", true, []string{"http/1.1"}, protocols.ResolveClientHelloID("chrome"))
	if err != nil {
		t.Fatalf("DialUTLS: %v", err)
	}
	defer uConn.Close()

	if got := <-negotiatedCh; got != "http/1.1" {
		t.Fatalf("expected server NegotiatedProtocol=http/1.1, got %q", got)
	}
}

type testSalamanderPacketConn struct {
	net.PacketConn
	psk []byte
}

func (s *testSalamanderPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	raw := make([]byte, 8+len(p))
	for {
		n, addr, err := s.PacketConn.ReadFrom(raw)
		if err != nil {
			return 0, addr, err
		}
		if n <= 8 {
			continue
		}
		h, _ := blake2b.New256(nil)
		_, _ = h.Write(s.psk)
		_, _ = h.Write(raw[:8])
		key := h.Sum(nil)
		outLen := n - 8
		if outLen > len(p) {
			outLen = len(p)
		}
		for i := 0; i < outLen; i++ {
			p[i] = raw[8+i] ^ key[i%len(key)]
		}
		return outLen, addr, nil
	}
}

func (s *testSalamanderPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	buf := make([]byte, 8+len(p))
	_, _ = io.ReadFull(rand.Reader, buf[:8])
	h, _ := blake2b.New256(nil)
	_, _ = h.Write(s.psk)
	_, _ = h.Write(buf[:8])
	key := h.Sum(nil)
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

func TestHysteria2SalamanderPinAndWriteDeadline(t *testing.T) {
	cert := generateSelfSignedCert(t, "hy2-sal.local")
	pinSum := sha256.Sum256(cert.Certificate[0])
	pinEncoded := base64.StdEncoding.EncodeToString(pinSum[:])

	rawUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer rawUDP.Close()

	salPSK := []byte("salamander-test-psk")
	salUDP := &testSalamanderPacketConn{PacketConn: rawUDP, psk: salPSK}
	qTr := &quic.Transport{Conn: salUDP}
	defer qTr.Close()

	qLn, err := qTr.ListenEarly(&tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
	}, &quic.Config{
		EnableDatagrams: true,
		MaxIdleTimeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("quic listen: %v", err)
	}
	defer qLn.Close()

	srvErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for {
			qc, err := qLn.Accept(ctx)
			if err != nil {
				srvErr <- err
				return
			}
			h3Srv := &http3.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Hysteria-Auth") != "sal-secret" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					w.Header().Set("Hysteria-UDP", "true")
					w.WriteHeader(233)
				}),
			}
			go func(conn *quic.Conn) { _ = h3Srv.ServeQUICConn(conn) }(qc)

			dg, err := qc.ReceiveDatagram(ctx)
			if err != nil {
				// First dial attempt (bad pinSHA256) closes immediately; accept next valid attempt.
				_ = h3Srv.Close()
				continue
			}
			if len(dg) < 9 {
				_ = h3Srv.Close()
				srvErr <- errors.New("short hy2 datagram")
				return
			}
			if err := qc.SendDatagram(append([]byte(nil), dg...)); err != nil {
				_ = h3Srv.Close()
				srvErr <- err
				return
			}
			srvErr <- nil
			return
		}
	}()

	port := rawUDP.LocalAddr().(*net.UDPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Wrong pinSHA256 must fail even when host/auth match.
	badPin := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := hysteria2.DialPacket(ctx, protocols.Endpoint{
		Protocol:   "hysteria2",
		Host:       "127.0.0.1",
		Port:       port,
		Secret:     "sal-secret",
		SNI:        "hy2-sal.local",
		Method:     "salamander",
		PublicKey:  string(salPSK),
		HostHeader: "sha256/" + badPin,
	}, "1.1.1.1:53"); err == nil {
		t.Fatal("expected pinSHA256 mismatch to fail")
	}

	pc, err := hysteria2.DialPacket(ctx, protocols.Endpoint{
		Protocol:   "hysteria2",
		Host:       "127.0.0.1",
		Port:       port,
		Secret:     "sal-secret",
		SNI:        "hy2-sal.local",
		Method:     "salamander",
		PublicKey:  string(salPSK),
		HostHeader: "sha256/" + pinEncoded,
	}, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("DialPacket salamander+pin failed: %v", err)
	}
	defer pc.Close()

	if n, err := pc.WriteTo([]byte("sal-ping"), protocols.TargetAddr("1.1.1.1:53")); err != nil || n != 8 {
		t.Fatalf("WriteTo failed: (%d, %v)", n, err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("hy2 salamander server error: %v", err)
	}

	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "sal-ping" || addr.String() != "1.1.1.1:53" {
		t.Fatalf("ReadFrom mismatch: (%d, %v, %v) data=%q", n, addr, err, buf[:n])
	}

	_ = pc.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := pc.WriteTo([]byte("late"), protocols.TargetAddr("1.1.1.1:53")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded after past SetWriteDeadline, got %v", err)
	}
}

func TestProtocolValidationAndCloseWriteGuards(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Trojan rejects unknown security and unsupported transport.
	if _, err := trojan.Dial(ctx, protocols.Endpoint{
		Protocol: "trojan", Host: "127.0.0.1", Port: 443, Secret: "pw", Security: "reality",
	}, "1.1.1.1:443"); err == nil || !strings.Contains(err.Error(), "unsupported security") {
		t.Fatalf("expected trojan unsupported security error, got %v", err)
	}
	if _, err := trojan.Dial(ctx, protocols.Endpoint{
		Protocol: "trojan", Host: "127.0.0.1", Port: 443, Secret: "pw", Transport: "grpc",
	}, "1.1.1.1:443"); err == nil || !strings.Contains(err.Error(), "unsupported transport") {
		t.Fatalf("expected trojan unsupported transport error, got %v", err)
	}

	// VMess rejects unsupported transport and unknown security.
	if _, err := vmess.Dial(ctx, protocols.Endpoint{
		Protocol: "vmess", Host: "127.0.0.1", Port: 443, Secret: "11111111-1111-1111-1111-111111111111", Transport: "grpc",
	}, "1.1.1.1:443"); err == nil || !strings.Contains(err.Error(), "unsupported transport") {
		t.Fatalf("expected vmess unsupported transport error, got %v", err)
	}

	// Shadowsocks rejects SIP022 2022-* ciphers and SIP003 plugins.
	if _, err := shadowsocks.Dial(ctx, protocols.Endpoint{
		Protocol: "shadowsocks", Host: "127.0.0.1", Port: 8388, Method: "2022-blake3-aes-128-gcm", Secret: "pw",
	}, "1.1.1.1:443"); err == nil || !strings.Contains(err.Error(), "2022") {
		t.Fatalf("expected SS 2022 error, got %v", err)
	}
	if _, err := shadowsocks.Dial(ctx, protocols.Endpoint{
		Protocol: "shadowsocks", Host: "127.0.0.1", Port: 8388, Method: "aes-128-gcm", Secret: "pw", Plugin: "obfs-local",
	}, "1.1.1.1:443"); err == nil || !strings.Contains(err.Error(), "plugin") {
		t.Fatalf("expected SS plugin error, got %v", err)
	}

	// HTTP proxy rejects CRLF injection in targetAddr and accepts 201 Created.
	if _, err := httpproxy.Dial(ctx, protocols.Endpoint{
		Protocol: "http", Host: "127.0.0.1", Port: 8080,
	}, "evil.com:443\r\nX-Injected: yes"); err == nil {
		t.Fatal("expected HTTP proxy CRLF injection error")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 201 Created\r\n\r\n"))
		_, _ = io.Copy(c, c)
	}()
	hPort := ln.Addr().(*net.TCPAddr).Port
	hc, err := httpproxy.Dial(ctx, protocols.Endpoint{
		Protocol: "http", Host: "127.0.0.1", Port: hPort, Username: "alice:bob", Password: "pw",
	}, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("HTTP proxy 201 Dial failed: %v", err)
	}
	defer hc.Close()
	if _, ok := hc.(interface{ CloseWrite() error }); !ok {
		t.Fatal("expected HTTP proxy conn to implement CloseWrite")
	}
	_ = hc.(interface{ CloseWrite() error }).CloseWrite()

	// SOCKS5 rejects BND.PORT == 0 on UDP ASSOCIATE.
	sLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks5 listen: %v", err)
	}
	defer sLn.Close()
	go func() {
		c, err := sLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [2]byte
		_, _ = io.ReadFull(c, hdr[:])
		methods := make([]byte, hdr[1])
		_, _ = io.ReadFull(c, methods)
		_, _ = c.Write([]byte{0x05, 0x00})
		var req [10]byte
		_, _ = io.ReadFull(c, req[:])
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00})
	}()
	sPort := sLn.Addr().(*net.TCPAddr).Port
	if _, err := socks5.DialPacketWithDialer(ctx, nil, nil, protocols.Endpoint{
		Protocol: "socks5", Host: "127.0.0.1", Port: sPort,
	}, "1.1.1.1:53"); err == nil || !strings.Contains(err.Error(), "invalid bound UDP port") {
		t.Fatalf("expected invalid bound UDP port error, got %v", err)
	}
}
