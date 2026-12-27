package vmess

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"hash/crc32"
	"io"
	"math/big"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ewwonet/internal/protocols"
)

func TestParseUUID(t *testing.T) {
	want := [16]byte{0xa3, 0x48, 0x2e, 0x88, 0x68, 0x6a, 0x4a, 0x58, 0x81, 0x26, 0x99, 0xc9, 0xdf, 0x64, 0xb7, 0xbf}

	valid := []string{
		"a3482e88-686a-4a58-8126-99c9df64b7bf",
		"a3482e88686a4a58812699c9df64b7bf",
		"  A3482E88-686A-4A58-8126-99C9DF64B7BF  ",
	}
	for _, in := range valid {
		got, err := ParseUUID(in)
		if err != nil {
			t.Fatalf("ParseUUID(%q) unexpected error: %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseUUID(%q) = %x, want %x", in, got, want)
		}
	}

	invalid := []string{
		"",
		"short",
		"a3482e88-686a-4a58-8126-99c9df64b7b",
		"a3482e88-686a-4a58-8126-99c9df64b7bff",
		"g3482e88-686a-4a58-8126-99c9df64b7bf",
	}
	for _, in := range invalid {
		if _, err := ParseUUID(in); err == nil {
			t.Fatalf("ParseUUID(%q) expected error, got nil", in)
		}
	}
}

func TestCmdKeyAndKDF(t *testing.T) {
	uuid, err := ParseUUID("a3482e88-686a-4a58-8126-99c9df64b7bf")
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	gotKey := CmdKey(uuid)

	h := md5.New()
	h.Write(uuid[:])
	h.Write([]byte("c48619fe-8f02-49e0-b9e9-edf763e17e21"))
	var wantKey [16]byte
	copy(wantKey[:], h.Sum(nil))
	if gotKey != wantKey {
		t.Fatalf("CmdKey mismatch: got %x, want %x", gotKey, wantKey)
	}

	// Verify KDF base + nested paths.
	k0 := KDF(gotKey[:])
	baseMac := hmac.New(sha256.New, []byte("VMess AEAD KDF"))
	baseMac.Write(gotKey[:])
	if !bytes.Equal(k0, baseMac.Sum(nil)) {
		t.Fatalf("KDF(key) mismatch")
	}

	k1 := KDF(gotKey[:], "AES Auth ID Encryption")
	k2 := KDF(gotKey[:], "VMess Header AEAD Key", "saltA", "saltB")
	k3 := KDF(gotKey[:], "VMess Header AEAD Key", "saltA", "saltC")
	if len(k1) != 32 || len(k2) != 32 || len(k3) != 32 {
		t.Fatalf("unexpected KDF lengths: %d %d %d", len(k1), len(k2), len(k3))
	}
	if bytes.Equal(k0, k1) || bytes.Equal(k1, k2) || bytes.Equal(k2, k3) {
		t.Fatalf("distinct KDF paths produced colliding keys")
	}
}

func TestBuildAuthID(t *testing.T) {
	uuid, _ := ParseUUID("a3482e88-686a-4a58-8126-99c9df64b7bf")
	cmdKey := CmdKey(uuid)
	ts := time.Unix(1700000123, 0)

	authID1, err := BuildAuthID(cmdKey, ts)
	if err != nil {
		t.Fatalf("BuildAuthID(1): %v", err)
	}
	authID2, err := BuildAuthID(cmdKey, ts)
	if err != nil {
		t.Fatalf("BuildAuthID(2): %v", err)
	}
	if authID1 == authID2 {
		t.Fatalf("BuildAuthID produced identical outputs; expected random nonce")
	}

	key := KDF(cmdKey[:], "AES Auth ID Encryption")[:16]
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	var plain [16]byte
	blk.Decrypt(plain[:], authID1[:])

	gotTS := int64(binary.BigEndian.Uint64(plain[0:8]))
	if gotTS != ts.Unix() {
		t.Fatalf("timestamp mismatch: got %d, want %d", gotTS, ts.Unix())
	}
	gotCRC := binary.BigEndian.Uint32(plain[12:16])
	wantCRC := crc32.ChecksumIEEE(plain[:12])
	if gotCRC != wantCRC {
		t.Fatalf("CRC32 mismatch: got 0x%08x, want 0x%08x", gotCRC, wantCRC)
	}
}

func TestEncodeRequestHeaderAndSealAEADRequest(t *testing.T) {
	uuid, _ := ParseUUID("a3482e88-686a-4a58-8126-99c9df64b7bf")
	cmdKey := CmdKey(uuid)

	cases := []struct {
		name     string
		target   string
		cmd      byte
		wantType byte
	}{
		{name: "ipv4", target: "1.1.1.1:443", cmd: CmdTCP, wantType: 0x01},
		{name: "domain", target: "proxy.example.org:8443", cmd: CmdTCP, wantType: 0x02},
		{name: "ipv6", target: "[2001:db8::1]:53", cmd: CmdUDP, wantType: 0x03},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var bodyIV, bodyKey [16]byte
			_, _ = io.ReadFull(rand.Reader, bodyIV[:])
			_, _ = io.ReadFull(rand.Reader, bodyKey[:])

			rawHdr, err := EncodeRequestHeader(HeaderParams{
				BodyIV:     bodyIV,
				BodyKey:    bodyKey,
				RespV:      0x42,
				Security:   secAES128GCM,
				Cmd:        tc.cmd,
				TargetAddr: tc.target,
			})
			if err != nil {
				t.Fatalf("EncodeRequestHeader: %v", err)
			}
			if len(rawHdr) < 46 {
				t.Fatalf("header too short: %d", len(rawHdr))
			}
			if rawHdr[0] != 0x01 || rawHdr[33] != 0x42 || rawHdr[34] != optChunkStream || rawHdr[37] != tc.cmd {
				t.Fatalf("unexpected fixed header fields")
			}
			if rawHdr[40] != tc.wantType {
				t.Fatalf("addrType = 0x%02x, want 0x%02x", rawHdr[40], tc.wantType)
			}

			fnvH := fnv.New32a()
			_, _ = fnvH.Write(rawHdr[:len(rawHdr)-4])
			if got, want := binary.BigEndian.Uint32(rawHdr[len(rawHdr)-4:]), fnvH.Sum32(); got != want {
				t.Fatalf("FNV1a mismatch: got 0x%08x, want 0x%08x", got, want)
			}

			authID, err := BuildAuthID(cmdKey, time.Now())
			if err != nil {
				t.Fatalf("BuildAuthID: %v", err)
			}
			var connNonce [8]byte
			_, _ = io.ReadFull(rand.Reader, connNonce[:])
			sealed, err := SealAEADRequest(cmdKey, authID, connNonce, rawHdr)
			if err != nil {
				t.Fatalf("SealAEADRequest: %v", err)
			}
			if !bytes.Equal(sealed[:16], authID[:]) || !bytes.Equal(sealed[34:42], connNonce[:]) {
				t.Fatalf("sealed header envelope mismatch")
			}

			dec, err := openVMessAEADRequestHeader(cmdKey, bytes.NewReader(sealed))
			if err != nil {
				t.Fatalf("openVMessAEADRequestHeader: %v", err)
			}
			if dec.targetAddr != tc.target || dec.cmd != tc.cmd || dec.respV != 0x42 {
				t.Fatalf("decoded header mismatch: %+v", dec)
			}
		})
	}

	if _, err := EncodeRequestHeader(HeaderParams{TargetAddr: "no-port"}); err == nil {
		t.Fatal("expected error for invalid target addr")
	}
	longHost := strings.Repeat("a", 256) + ":443"
	if _, err := EncodeRequestHeader(HeaderParams{TargetAddr: longHost}); err == nil {
		t.Fatal("expected error for oversized domain")
	}
}

type decodedVMessReq struct {
	bodyIV     [16]byte
	bodyKey    [16]byte
	respV      byte
	security   byte
	cmd        byte
	targetAddr string
}

func openVMessAEADRequestHeader(cmdKey [16]byte, r io.Reader) (*decodedVMessReq, error) {
	var authID [16]byte
	var encLen [18]byte
	var connNonce [8]byte
	if _, err := io.ReadFull(r, authID[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, encLen[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, connNonce[:]); err != nil {
		return nil, err
	}

	// Verify AuthID decrypts with valid IEEE CRC32 and recent timestamp.
	authKey := KDF(cmdKey[:], "AES Auth ID Encryption")[:16]
	authBlk, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	var plainAuth [16]byte
	authBlk.Decrypt(plainAuth[:], authID[:])
	if binary.BigEndian.Uint32(plainAuth[12:16]) != crc32.ChecksumIEEE(plainAuth[:12]) {
		return nil, errors.New("server: authID CRC mismatch")
	}
	ts := int64(binary.BigEndian.Uint64(plainAuth[0:8]))
	if d := time.Since(time.Unix(ts, 0)); d < -30*time.Second || d > 30*time.Second {
		return nil, errors.New("server: authID timestamp out of range")
	}

	lenKey := KDF(cmdKey[:], "VMess Header AEAD Key_Length", string(authID[:]), string(connNonce[:]))[:16]
	lenNonce := KDF(cmdKey[:], "VMess Header AEAD Nonce_Length", string(authID[:]), string(connNonce[:]))[:12]
	lb, err := aes.NewCipher(lenKey)
	if err != nil {
		return nil, err
	}
	lgcm, err := cipher.NewGCM(lb)
	if err != nil {
		return nil, err
	}
	hdrLenBytes, err := lgcm.Open(nil, lenNonce, encLen[:], authID[:])
	if err != nil {
		return nil, err
	}
	hdrLen := int(binary.BigEndian.Uint16(hdrLenBytes))

	encHdr := make([]byte, hdrLen+16)
	if _, err := io.ReadFull(r, encHdr); err != nil {
		return nil, err
	}
	hdrKey := KDF(cmdKey[:], "VMess Header AEAD Key", string(authID[:]), string(connNonce[:]))[:16]
	hdrNonce := KDF(cmdKey[:], "VMess Header AEAD Nonce", string(authID[:]), string(connNonce[:]))[:12]
	hb, err := aes.NewCipher(hdrKey)
	if err != nil {
		return nil, err
	}
	hgcm, err := cipher.NewGCM(hb)
	if err != nil {
		return nil, err
	}
	hdrPlain, err := hgcm.Open(nil, hdrNonce, encHdr, authID[:])
	if err != nil {
		return nil, err
	}
	if len(hdrPlain) < 46 {
		return nil, errors.New("server: truncated request header")
	}
	fnvH := fnv.New32a()
	_, _ = fnvH.Write(hdrPlain[:len(hdrPlain)-4])
	if binary.BigEndian.Uint32(hdrPlain[len(hdrPlain)-4:]) != fnvH.Sum32() {
		return nil, errors.New("server: FNV1a checksum mismatch")
	}

	var req decodedVMessReq
	copy(req.bodyIV[:], hdrPlain[1:17])
	copy(req.bodyKey[:], hdrPlain[17:33])
	req.respV = hdrPlain[33]
	padLen := int(hdrPlain[35] >> 4)
	req.security = hdrPlain[35] & 0x0F
	req.cmd = hdrPlain[37]
	port := binary.BigEndian.Uint16(hdrPlain[38:40])
	addrType := hdrPlain[40]
	pos := 41

	var host string
	switch addrType {
	case 0x01:
		if len(hdrPlain) < pos+4+padLen+4 {
			return nil, errors.New("server: truncated ipv4")
		}
		host = net.IP(hdrPlain[pos : pos+4]).String()
		pos += 4
	case 0x02:
		dlen := int(hdrPlain[pos])
		pos++
		if len(hdrPlain) < pos+dlen+padLen+4 {
			return nil, errors.New("server: truncated domain")
		}
		host = string(hdrPlain[pos : pos+dlen])
		pos += dlen
	case 0x03:
		if len(hdrPlain) < pos+16+padLen+4 {
			return nil, errors.New("server: truncated ipv6")
		}
		host = net.IP(hdrPlain[pos : pos+16]).String()
		pos += 16
	default:
		return nil, errors.New("server: unknown address type")
	}
	if pos+padLen+4 != len(hdrPlain) {
		return nil, errors.New("server: invalid padding length")
	}
	req.targetAddr = net.JoinHostPort(host, strconv.Itoa(int(port)))
	return &req, nil
}

func writeVMessAEADResponseHeader(w io.Writer, req *decodedVMessReq) ([16]byte, [16]byte, error) {
	respKeySum := sha256.Sum256(req.bodyKey[:])
	respIVSum := sha256.Sum256(req.bodyIV[:])
	var respKey, respIV [16]byte
	copy(respKey[:], respKeySum[:16])
	copy(respIV[:], respIVSum[:16])

	rLenKey := KDF(respKey[:], "AEAD Resp Header Len Key")[:16]
	rLenIV := KDF(respIV[:], "AEAD Resp Header Len IV")[:12]
	rlb, _ := aes.NewCipher(rLenKey)
	rlg, _ := cipher.NewGCM(rlb)
	rHdrPlain := []byte{req.respV, 0x00, 0x00, 0x00}
	var rLenBuf [2]byte
	binary.BigEndian.PutUint16(rLenBuf[:], uint16(len(rHdrPlain)))
	if _, err := w.Write(rlg.Seal(nil, rLenIV, rLenBuf[:], nil)); err != nil {
		return respKey, respIV, err
	}

	rHdrKey := KDF(respKey[:], "AEAD Resp Header Key")[:16]
	rHdrIV := KDF(respIV[:], "AEAD Resp Header IV")[:12]
	rhb, _ := aes.NewCipher(rHdrKey)
	rhg, _ := cipher.NewGCM(rhb)
	_, err := w.Write(rhg.Seal(nil, rHdrIV, rHdrPlain, nil))
	return respKey, respIV, err
}

func serveVMessEchoConn(c net.Conn, cmdKey [16]byte, sendEOFChunk bool, keepOpenAfterEOF time.Duration) error {
	req, err := openVMessAEADRequestHeader(cmdKey, c)
	if err != nil {
		return err
	}
	respKey, respIV, err := writeVMessAEADResponseHeader(c, req)
	if err != nil {
		return err
	}

	reqAEAD, err := makeChunkAEAD(req.security, req.bodyKey)
	if err != nil {
		return err
	}
	respAEAD, err := makeChunkAEAD(req.security, respKey)
	if err != nil {
		return err
	}

	var rCount, wCount uint16
	makeNonce := func(iv [16]byte, cnt uint16) []byte {
		var n [12]byte
		binary.BigEndian.PutUint16(n[0:2], cnt)
		copy(n[2:12], iv[2:12])
		return n[:]
	}

	for {
		var lenBuf [2]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		cLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if req.security == secNone {
			if cLen == 0 {
				break
			}
			plain := make([]byte, cLen)
			if _, err := io.ReadFull(c, plain); err != nil {
				return err
			}
			var outLen [2]byte
			binary.BigEndian.PutUint16(outLen[:], uint16(len(plain)))
			if _, err := c.Write(append(outLen[:], plain...)); err != nil {
				return err
			}
			continue
		}

		enc := make([]byte, cLen)
		if _, err := io.ReadFull(c, enc); err != nil {
			return err
		}
		plain, err := reqAEAD.Open(nil, makeNonce(req.bodyIV, rCount), enc, nil)
		if err != nil {
			return err
		}
		rCount++
		if len(plain) == 0 {
			break
		}

		sealed := respAEAD.Seal(nil, makeNonce(respIV, wCount), plain, nil)
		wCount++
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(sealed)))
		if _, err := c.Write(append(outLen[:], sealed...)); err != nil {
			return err
		}
	}

	if sendEOFChunk {
		if req.security == secNone {
			_, _ = c.Write([]byte{0, 0})
		} else {
			eofSealed := respAEAD.Seal(nil, makeNonce(respIV, wCount), nil, nil)
			var outLen [2]byte
			binary.BigEndian.PutUint16(outLen[:], uint16(len(eofSealed)))
			_, _ = c.Write(append(outLen[:], eofSealed...))
		}
		if keepOpenAfterEOF > 0 {
			time.Sleep(keepOpenAfterEOF)
		}
	}
	return nil
}

func TestVMessLoopbackSecurityVariantsAndMultiChunk(t *testing.T) {
	uuidStr := "a3482e88-686a-4a58-8126-99c9df64b7bf"
	uuid, err := ParseUUID(uuidStr)
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	cmdKey := CmdKey(uuid)

	for _, method := range []string{"aes-128-gcm", "chacha20-poly1305", "auto", "", "none"} {
		t.Run("method="+method, func(t *testing.T) {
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
				srvErr <- serveVMessEchoConn(c, cmdKey, false, 0)
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := Dial(ctx, protocols.Endpoint{
				Protocol: "vmess",
				Host:     "127.0.0.1",
				Port:     ln.Addr().(*net.TCPAddr).Port,
				Secret:   uuidStr,
				Method:   method,
			}, "echo.example.com:443")
			if err != nil {
				t.Fatalf("Dial(%q): %v", method, err)
			}
			defer conn.Close()

			// Send > 25KB so multiple VMess chunks (> maxChunkPlain 0x3FFF) are exercised.
			payload := bytes.Repeat([]byte("vmess-aead-multichunk-stream-"), 950)
			if n, err := conn.Write(payload); err != nil || n != len(payload) {
				t.Fatalf("Write: (%d, %v)", n, err)
			}
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}

			got := make([]byte, 0, len(payload))
			buf := make([]byte, 731)
			for {
				n, rErr := conn.Read(buf)
				if n > 0 {
					got = append(got, buf[:n]...)
				}
				if errors.Is(rErr, io.EOF) {
					break
				}
				if rErr != nil {
					t.Fatalf("Read failed at %d/%d: %v", len(got), len(payload), rErr)
				}
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo mismatch: got %d bytes, want %d bytes", len(got), len(payload))
			}
			if err := <-srvErr; err != nil {
				t.Fatalf("server error: %v", err)
			}
		})
	}
}

func TestVMessAEADEmptyEOFChunkSticky(t *testing.T) {
	uuidStr := "a3482e88-686a-4a58-8126-99c9df64b7bf"
	uuid, _ := ParseUUID(uuidStr)
	cmdKey := CmdKey(uuid)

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
		// Keep TCP open 300ms AFTER sending AEAD EOF chunk so a non-sticky Read would block or desync.
		_ = serveVMessEchoConn(c, cmdKey, true, 300*time.Millisecond)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Dial(ctx, protocols.Endpoint{
		Protocol: "vmess",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		Secret:   uuidStr,
		Method:   "aes-128-gcm",
	}, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("one-chunk")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}

	got := make([]byte, 9)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != "one-chunk" {
		t.Fatalf("got %q", got)
	}

	// First EOF from empty AEAD chunk.
	var probe [8]byte
	if n, err := conn.Read(probe[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected (0, io.EOF) on EOF chunk, got (%d, %v)", n, err)
	}
	// Second Read must immediately return io.EOF while socket is still open (not block!).
	start := time.Now()
	if n, err := conn.Read(probe[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected sticky (0, io.EOF), got (%d, %v)", n, err)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("second Read blocked instead of returning sticky io.EOF")
	}
	<-done
}

func TestVMessInvalidAuthRejection(t *testing.T) {
	serverUUID, _ := ParseUUID("11111111-1111-1111-1111-111111111111")
	serverCmdKey := CmdKey(serverUUID)
	clientUUIDStr := "22222222-2222-2222-2222-222222222222"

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
		_, err = openVMessAEADRequestHeader(serverCmdKey, c)
		srvErr <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := Dial(ctx, protocols.Endpoint{
		Protocol: "vmess",
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		Secret:   clientUUIDStr,
		Method:   "aes-128-gcm",
	}, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	if err := <-srvErr; err == nil {
		t.Fatal("expected server to reject mismatched UUID")
	}
	buf := make([]byte, 32)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected client Read to fail after server rejected auth")
	}
}

func TestVMessUDPAndErrorsAndNilCtxAndCancel(t *testing.T) {
	uuidStr := "a3482e88-686a-4a58-8126-99c9df64b7bf"
	uuid, _ := ParseUUID(uuidStr)
	cmdKey := CmdKey(uuid)

	t.Run("ValidationErrors", func(t *testing.T) {
		ctx := context.Background()
		bad := []protocols.Endpoint{
			{Host: "", Port: 443, Secret: uuidStr},
			{Host: "127.0.0.1", Port: 0, Secret: uuidStr},
			{Host: "127.0.0.1", Port: 443, Secret: "bad-uuid"},
			{Host: "127.0.0.1", Port: 443, Secret: uuidStr, Method: "rc4-md5"},
			{Host: "127.0.0.1", Port: 443, Secret: uuidStr, Transport: "grpc"},
			{Host: "127.0.0.1", Port: 443, Secret: uuidStr, Security: "reality"},
		}
		for _, ep := range bad {
			if _, err := Dial(ctx, ep, "1.1.1.1:443"); err == nil {
				t.Fatalf("expected error for endpoint %+v", ep)
			}
		}
		if _, err := Dial(ctx, protocols.Endpoint{Host: "127.0.0.1", Port: 443, Secret: uuidStr}, "bad-target"); err == nil {
			t.Fatal("expected target parse error")
		}
	})

	t.Run("NilCtxAndDialer", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		var wg sync.WaitGroup
		wg.Add(4)
		for i := 0; i < 4; i++ {
			go func() {
				defer wg.Done()
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_ = serveVMessEchoConn(c, cmdKey, false, 0)
			}()
		}

		ep := protocols.Endpoint{
			Protocol: "vmess",
			Host:     "127.0.0.1",
			Port:     ln.Addr().(*net.TCPAddr).Port,
			Secret:   uuidStr,
			Method:   "aes-128-gcm",
		}

		// 1. Dial(nil, ...)
		c1, err := Dial(nil, ep, "1.1.1.1:443")
		if err != nil {
			t.Fatalf("Dial(nil): %v", err)
		}
		if _, err := c1.Write([]byte("nil-dial")); err != nil {
			t.Fatalf("Write c1: %v", err)
		}
		b1 := make([]byte, 8)
		if _, err := io.ReadFull(c1, b1); err != nil || string(b1) != "nil-dial" {
			t.Fatalf("ReadFull c1: (%q, %v)", b1, err)
		}
		_ = c1.Close()

		// 2. DialWithDialer(nil, ...)
		dialerCalled := false
		c2, err := DialWithDialer(nil, ep, "1.1.1.1:443", func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialerCalled = true
			if ctx == nil {
				return nil, errors.New("received nil ctx")
			}
			return protocols.DefaultDialer(ctx, network, addr)
		})
		if err != nil || !dialerCalled {
			t.Fatalf("DialWithDialer(nil): err=%v called=%v", err, dialerCalled)
		}
		_ = c2.Close()

		// 3. DialPacket(nil, ...)
		pc1, err := DialPacket(nil, ep, "8.8.8.8:53")
		if err != nil {
			t.Fatalf("DialPacket(nil): %v", err)
		}
		if _, err := pc1.WriteTo([]byte("udp-echo"), protocols.TargetAddr("8.8.8.8:53")); err != nil {
			t.Fatalf("WriteTo pc1: %v", err)
		}
		rx := make([]byte, 64)
		n, addr, err := pc1.ReadFrom(rx)
		if err != nil || string(rx[:n]) != "udp-echo" || addr.String() != "8.8.8.8:53" {
			t.Fatalf("ReadFrom pc1: (%d, %v, %v) %q", n, addr, err, rx[:n])
		}
		// Wrong target addr & oversized UDP & short buffer checks.
		if _, err := pc1.WriteTo([]byte("x"), protocols.TargetAddr("1.1.1.1:53")); err == nil {
			t.Fatal("expected error writing to unbound UDP target")
		}
		if _, err := pc1.WriteTo(make([]byte, maxChunkPlain+1), nil); err == nil {
			t.Fatal("expected error for oversized UDP payload")
		}
		_ = pc1.Close()

		// 4. DialPacketWithDialer(nil, ...) + short buffer check
		pc2, err := DialPacketWithDialer(nil, protocols.DefaultDialer, ep, "9.9.9.9:53")
		if err != nil {
			t.Fatalf("DialPacketWithDialer(nil): %v", err)
		}
		if _, err := pc2.WriteTo([]byte("shortbuf-test"), nil); err != nil {
			t.Fatalf("WriteTo pc2: %v", err)
		}
		small := make([]byte, 5)
		n, _, err = pc2.ReadFrom(small)
		if !errors.Is(err, io.ErrShortBuffer) || n != 5 {
			t.Fatalf("expected io.ErrShortBuffer, got (%d, %v)", n, err)
		}
		_ = pc2.Close()

		wg.Wait()
	})

	t.Run("CancelledContextAbort", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()

		ep := protocols.Endpoint{
			Protocol: "vmess",
			Host:     "127.0.0.1",
			Port:     ln.Addr().(*net.TCPAddr).Port,
			Secret:   uuidStr,
			Method:   "aes-128-gcm",
		}
		if _, err := Dial(cancelledCtx, ep, "1.1.1.1:443"); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from Dial, got %v", err)
		}
		if _, err := DialPacket(cancelledCtx, ep, "1.1.1.1:53"); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from DialPacket, got %v", err)
		}
	})
}

func TestVMessTLSWebSocketAndConcurrencyStress(t *testing.T) {
	uuidStr := "a3482e88-686a-4a58-8126-99c9df64b7bf"
	uuid, _ := ParseUUID(uuidStr)
	cmdKey := CmdKey(uuid)

	cert := generateVMessTestCert(t, "ws.vmess.local")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()

		tlsConn := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
		})
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		br := bufio.NewReader(tlsConn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.URL.Path != "/vmess-ws" || req.Host != "ws.vmess.local" {
			return
		}
		key := req.Header.Get("Sec-WebSocket-Key")
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = io.WriteString(tlsConn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")

		wsSrv := &testServerWSConn{Conn: tlsConn, br: br}
		_ = serveVMessEchoConn(wsSrv, cmdKey, false, 0)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Also verifies whitespace trimming on Security and Transport (" tls ", " ws ").
	conn, err := Dial(ctx, protocols.Endpoint{
		Protocol:   "vmess",
		Host:       "127.0.0.1",
		Port:       ln.Addr().(*net.TCPAddr).Port,
		Secret:     uuidStr,
		Method:     "aes-128-gcm",
		Security:   " tls ",
		Transport:  " ws ",
		HostHeader: "ws.vmess.local",
		Path:       "/vmess-ws",
		Insecure:   true,
	}, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("Dial TLS+WS: %v", err)
	}
	msg := []byte("vmess-tls-ws-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write TLS+WS: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull TLS+WS: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("TLS+WS echo mismatch: got %q", got)
	}
	_ = conn.Close()
	srvWG.Wait()

	// Concurrency stress: 8 parallel echo streams + concurrent writes/reads.
	baseGoroutines := runtime.NumGoroutine()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen2: %v", err)
	}
	defer ln2.Close()

	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			go func(sc net.Conn) {
				defer sc.Close()
				_ = serveVMessEchoConn(sc, cmdKey, false, 0)
			}(c)
		}
	}()

	ep := protocols.Endpoint{
		Protocol: "vmess",
		Host:     "127.0.0.1",
		Port:     ln2.Addr().(*net.TCPAddr).Port,
		Secret:   uuidStr,
		Method:   "chacha20-poly1305",
	}

	var clientsWG sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		clientsWG.Add(1)
		go func(id int) {
			defer clientsWG.Done()
			c, err := Dial(ctx, ep, "1.1.1.1:443")
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()

			const rounds = 20
			var total int
			for r := 0; r < rounds; r++ {
				chunk := bytes.Repeat([]byte{byte('A' + (id+r)%26)}, 512)
				total += len(chunk)
				if _, err := c.Write(chunk); err != nil {
					errs <- err
					return
				}
			}
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			buf := make([]byte, total)
			if _, err := io.ReadFull(c, buf); err != nil {
				errs <- err
			}
		}(i)
	}
	clientsWG.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent VMess error: %v", err)
		}
	}
	_ = ln2.Close()

	// Wait briefly for server goroutines to wind down and check no goroutine leak.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+4 {
		t.Fatalf("goroutine leak detected: before=%d after=%d", baseGoroutines, after)
	}
}

func generateVMessTestCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

// testServerWSConn implements RFC 6455 server-side binary framing for loopback WS tests.
type testServerWSConn struct {
	net.Conn
	br        *bufio.Reader
	remaining int64
	masked    bool
	maskKey   [4]byte
	maskPos   int
}

func (w *testServerWSConn) Read(p []byte) (int, error) {
	for w.remaining == 0 {
		var hdr [2]byte
		if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
			return 0, err
		}
		opcode := hdr[0] & 0x0F
		w.masked = (hdr[1] & 0x80) != 0
		plen := int64(hdr[1] & 0x7F)
		switch plen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			plen = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			plen = int64(binary.BigEndian.Uint64(ext[:]))
		}
		if w.masked {
			if _, err := io.ReadFull(w.br, w.maskKey[:]); err != nil {
				return 0, err
			}
		}
		if opcode == 0x08 {
			return 0, io.EOF
		}
		w.remaining = plen
		w.maskPos = 0
	}
	toRead := len(p)
	if int64(toRead) > w.remaining {
		toRead = int(w.remaining)
	}
	n, err := w.br.Read(p[:toRead])
	if n > 0 {
		if w.masked {
			for i := 0; i < n; i++ {
				p[i] ^= w.maskKey[(w.maskPos+i)%4]
			}
			w.maskPos = (w.maskPos + n) % 4
		}
		w.remaining -= int64(n)
	}
	return n, err
}

func (w *testServerWSConn) Write(p []byte) (int, error) {
	hdr := []byte{0x82}
	if len(p) < 126 {
		hdr = append(hdr, byte(len(p)))
	} else {
		hdr = append(hdr, 126, byte(len(p)>>8), byte(len(p)))
	}
	if _, err := w.Conn.Write(append(hdr, p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}
