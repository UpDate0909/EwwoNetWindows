package vless

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"

	"ewwonet/internal/protocols"
)

func TestExtractRealityX25519Key_BrowserAutoPresets(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate server X25519 key: %v", err)
	}
	serverPub := serverPriv.PublicKey()

	presets := []struct {
		name string
		id   utls.ClientHelloID
	}{
		{name: "HelloChrome_Auto", id: utls.HelloChrome_Auto},
		{name: "HelloEdge_Auto", id: utls.HelloEdge_Auto},
		{name: "HelloFirefox_Auto", id: utls.HelloFirefox_Auto},
		{name: "HelloIOS_Auto", id: utls.HelloIOS_Auto},
		{name: "ClientHelloID_chrome", id: ClientHelloID("chrome")},
		{name: "ClientHelloID_edge", id: ClientHelloID("edge")},
		{name: "ClientHelloID_firefox", id: ClientHelloID("firefox")},
		{name: "ClientHelloID_ios", id: ClientHelloID("ios")},
		{name: "ClientHelloID_empty", id: ClientHelloID("")},
	}

	for _, tc := range presets {
		t.Run(tc.name, func(t *testing.T) {
			clientSide, serverSide := net.Pipe()
			defer clientSide.Close()
			defer serverSide.Close()

			uConn := utls.UClient(clientSide, &utls.Config{
				ServerName:             "www.microsoft.com",
				InsecureSkipVerify:     true,
				SessionTicketsDisabled: true,
			}, tc.id)

			if err := uConn.BuildHandshakeState(); err != nil {
				t.Fatalf("BuildHandshakeState(%s) failed: %v", tc.name, err)
			}

			key, err := ExtractRealityX25519Key(uConn)
			if err != nil {
				t.Fatalf("ExtractRealityX25519Key(%s) failed: %v (KeyShareKeys=%+v EcdheKey=%v)",
					tc.name, err, uConn.HandshakeState.State13.KeyShareKeys, uConn.HandshakeState.State13.EcdheKey)
			}
			if key == nil || key.Curve() != ecdh.X25519() {
				t.Fatalf("expected X25519 private key for %s, got %v", tc.name, key)
			}

			// Verify real Reality key agreement & ClientHello SessionId sealing work end-to-end.
			hello := uConn.HandshakeState.Hello
			if hello == nil || len(hello.Random) < 32 {
				t.Fatalf("invalid ClientHello random for %s", tc.name)
			}
			sharedSecret, err := key.ECDH(serverPub)
			if err != nil {
				t.Fatalf("ECDH failed for %s: %v", tc.name, err)
			}
			authKey := make([]byte, 32)
			if _, err := io.ReadFull(hkdf.New(sha256.New, sharedSecret, hello.Random[:20], []byte("REALITY")), authKey); err != nil {
				t.Fatalf("HKDF failed for %s: %v", tc.name, err)
			}

			hello.SessionId = make([]byte, 32)
			if err := uConn.MarshalClientHelloNoECH(); err != nil {
				t.Fatalf("MarshalClientHelloNoECH(%s) failed: %v", tc.name, err)
			}
			if len(hello.Raw) < 39+32 {
				t.Fatalf("unexpected ClientHello raw length %d for %s", len(hello.Raw), tc.name)
			}

			var plain [16]byte
			plain[0] = 1
			plain[1] = 8
			binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
			copy(plain[8:16], []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04})

			block, err := aes.NewCipher(authKey)
			if err != nil {
				t.Fatalf("aes.NewCipher: %v", err)
			}
			gcm, err := cipher.NewGCM(block)
			if err != nil {
				t.Fatalf("cipher.NewGCM: %v", err)
			}
			sealed := gcm.Seal(hello.SessionId[:0], hello.Random[20:32], plain[:], hello.Raw)
			if len(sealed) != 32 {
				t.Fatalf("expected 32-byte sealed SessionId, got %d", len(sealed))
			}
		})
	}
}

func TestExtractRealityX25519Key_FallbackOrderAndErrors(t *testing.T) {
	if _, err := ExtractRealityX25519Key(nil); err == nil {
		t.Fatal("expected error for nil UConn")
	}
	if _, err := ExtractRealityX25519Key(&utls.UConn{}); err == nil {
		t.Fatal("expected error for empty HandshakeState")
	}

	xKey1, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate xKey1: %v", err)
	}
	xKey2, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate xKey2: %v", err)
	}
	xKey3, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate xKey3: %v", err)
	}
	p256Key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate p256Key: %v", err)
	}

	// 1. KeyShareKeys.Ecdhe takes priority over MlkemEcdhe and EcdheKey.
	uc1 := &utls.UConn{
		HandshakeState: utls.PubClientHandshakeState{
			State13: utls.TLS13OnlyState{
				EcdheKey: xKey3,
				KeyShareKeys: &utls.KeySharePrivateKeys{
					Ecdhe:      xKey1,
					MlkemEcdhe: xKey2,
				},
			},
		},
	}
	got1, err := ExtractRealityX25519Key(uc1)
	if err != nil || got1 != xKey1 {
		t.Fatalf("expected KeyShareKeys.Ecdhe, got %v err=%v", got1, err)
	}

	// 2. If KeyShareKeys.Ecdhe is non-X25519 (e.g. P256), fall back to MlkemEcdhe.
	uc2 := &utls.UConn{
		HandshakeState: utls.PubClientHandshakeState{
			State13: utls.TLS13OnlyState{
				EcdheKey: xKey3,
				KeyShareKeys: &utls.KeySharePrivateKeys{
					Ecdhe:      p256Key,
					MlkemEcdhe: xKey2,
				},
			},
		},
	}
	got2, err := ExtractRealityX25519Key(uc2)
	if err != nil || got2 != xKey2 {
		t.Fatalf("expected KeyShareKeys.MlkemEcdhe when Ecdhe is P256, got %v err=%v", got2, err)
	}

	// 3. If KeyShareKeys lacks X25519, fall back to deprecated State13.EcdheKey.
	uc3 := &utls.UConn{
		HandshakeState: utls.PubClientHandshakeState{
			State13: utls.TLS13OnlyState{
				EcdheKey: xKey3,
				KeyShareKeys: &utls.KeySharePrivateKeys{
					Ecdhe:      p256Key,
					MlkemEcdhe: p256Key,
				},
			},
		},
	}
	got3, err := ExtractRealityX25519Key(uc3)
	if err != nil || got3 != xKey3 {
		t.Fatalf("expected deprecated EcdheKey fallback, got %v err=%v", got3, err)
	}

	// 4. Reject when none is X25519.
	uc4 := &utls.UConn{
		HandshakeState: utls.PubClientHandshakeState{
			State13: utls.TLS13OnlyState{
				EcdheKey: p256Key,
				KeyShareKeys: &utls.KeySharePrivateKeys{
					Ecdhe: p256Key,
				},
			},
		},
	}
	if _, err := ExtractRealityX25519Key(uc4); err == nil {
		t.Fatal("expected error when only P256 keys are present")
	}
}

func TestDialRealityWireClientHelloVerification(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(serverPriv.PublicKey().Bytes())
	shortIDHex := "a1b2c3d4e5f60708"
	wantShortID, _ := hex.DecodeString(shortIDHex)

	for _, fp := range []string{"chrome", "edge", "firefox", "ios", "random"} {
		t.Run(fp, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			serverErrCh := make(chan error, 1)
			decryptedShortIDCh := make(chan []byte, 1)

			go func() {
				c, err := ln.Accept()
				if err != nil {
					serverErrCh <- err
					return
				}
				defer c.Close()

				// Read TLS ClientHello record header (5 bytes).
				var recHdr [5]byte
				if _, err := io.ReadFull(c, recHdr[:]); err != nil {
					serverErrCh <- err
					return
				}
				recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
				helloRaw := make([]byte, recLen)
				if _, err := io.ReadFull(c, helloRaw); err != nil {
					serverErrCh <- err
					return
				}

				if len(helloRaw) < 39+32 {
					serverErrCh <- io.ErrUnexpectedEOF
					return
				}
				clientRandom := append([]byte(nil), helloRaw[6:38]...)
				sealedSID := append([]byte(nil), helloRaw[39:71]...)

				// Zero SessionId to reconstruct exact Reality AAD.
				aad := append([]byte(nil), helloRaw...)
				clear(aad[39:71])

				clientX25519PubBytes, err := extractX25519KeyShareFromClientHello(helloRaw)
				if err != nil {
					serverErrCh <- err
					return
				}
				clientPub, err := ecdh.X25519().NewPublicKey(clientX25519PubBytes)
				if err != nil {
					serverErrCh <- err
					return
				}
				sharedSecret, err := serverPriv.ECDH(clientPub)
				if err != nil {
					serverErrCh <- err
					return
				}
				authKey := make([]byte, 32)
				if _, err := io.ReadFull(hkdf.New(sha256.New, sharedSecret, clientRandom[:20], []byte("REALITY")), authKey); err != nil {
					serverErrCh <- err
					return
				}
				block, err := aes.NewCipher(authKey)
				if err != nil {
					serverErrCh <- err
					return
				}
				gcm, err := cipher.NewGCM(block)
				if err != nil {
					serverErrCh <- err
					return
				}
				plain, err := gcm.Open(nil, clientRandom[20:32], sealedSID, aad)
				if err != nil {
					serverErrCh <- err
					return
				}
				serverErrCh <- nil
				decryptedShortIDCh <- plain[8:16]
			}()

			tcpAddr := ln.Addr().(*net.TCPAddr)
			ep := protocols.Endpoint{
				Protocol:    "vless",
				Host:        "127.0.0.1",
				Port:        tcpAddr.Port,
				Secret:      "11223344-5566-7788-99aa-bbccddeeff00",
				Security:    "reality",
				SNI:         "www.microsoft.com",
				PublicKey:   pubB64,
				ShortID:     shortIDHex,
				Fingerprint: fp,
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			// DialWithDialer sends the sealed ClientHello; server closes after verifying Reality SessionId,
			// so DialWithDialer returns a handshake EOF/close error AFTER Reality ClientHello succeeded.
			_, dialErr := DialWithDialer(ctx, ep, "example.com:443", protocols.DefaultDialer)
			if dialErr == nil {
				t.Fatal("expected handshake EOF after test server closed connection")
			}
			if sErr := <-serverErrCh; sErr != nil {
				t.Fatalf("server failed to decrypt Reality ClientHello (%s): %v", fp, sErr)
			}
			gotSID := <-decryptedShortIDCh
			if string(gotSID) != string(wantShortID) {
				t.Fatalf("decrypted shortID mismatch (%s): got %x, want %x", fp, gotSID, wantShortID)
			}
		})
	}
}

func extractX25519KeyShareFromClientHello(helloRaw []byte) ([]byte, error) {
	// Skip handshake header(4) + vers(2) + random(32) = 38
	pos := 38
	if pos >= len(helloRaw) {
		return nil, io.ErrUnexpectedEOF
	}
	sidLen := int(helloRaw[pos])
	pos += 1 + sidLen
	if pos+2 > len(helloRaw) {
		return nil, io.ErrUnexpectedEOF
	}
	csLen := int(binary.BigEndian.Uint16(helloRaw[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(helloRaw) {
		return nil, io.ErrUnexpectedEOF
	}
	compLen := int(helloRaw[pos])
	pos += 1 + compLen
	if pos+2 > len(helloRaw) {
		return nil, io.ErrUnexpectedEOF
	}
	extsLen := int(binary.BigEndian.Uint16(helloRaw[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd > len(helloRaw) {
		return nil, io.ErrUnexpectedEOF
	}
	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(helloRaw[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(helloRaw[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extsEnd {
			return nil, io.ErrUnexpectedEOF
		}
		if extType == 0x0033 { // key_share
			if extLen < 2 {
				return nil, io.ErrUnexpectedEOF
			}
			ksLen := int(binary.BigEndian.Uint16(helloRaw[pos : pos+2]))
			ksPos := pos + 2
			ksEnd := ksPos + ksLen
			for ksPos+4 <= ksEnd {
				group := binary.BigEndian.Uint16(helloRaw[ksPos : ksPos+2])
				kLen := int(binary.BigEndian.Uint16(helloRaw[ksPos+2 : ksPos+4]))
				ksPos += 4
				if ksPos+kLen > ksEnd {
					return nil, io.ErrUnexpectedEOF
				}
				if group == 0x001d && kLen == 32 { // X25519
					return helloRaw[ksPos : ksPos+kLen], nil
				}
				ksPos += kLen
			}
		}
		pos += extLen
	}
	return nil, io.ErrUnexpectedEOF
}

func TestVisionFramingAndAddonsProtobuf(t *testing.T) {
	uuid, err := ParseUUID("11223344-5566-7788-99aa-bbccddeeff00")
	if err != nil {
		t.Fatalf("ParseUUID failed: %v", err)
	}
	hdr, err := EncodeHeaderWithFlow(uuid, "xtls-rprx-vision", CmdTCP, "example.com:443")
	if err != nil {
		t.Fatalf("EncodeHeaderWithFlow failed: %v", err)
	}
	// Version(1) + UUID(16) + AddonsLen(1)=18 + [0x0A, 16, "xtls-rprx-vision"...]
	if hdr[17] != 18 || hdr[18] != 0x0A || hdr[19] != 16 || string(hdr[20:36]) != "xtls-rprx-vision" {
		t.Fatalf("unexpected VLESS addons protobuf header bytes: %x", hdr[17:36])
	}

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	vc := &vlessConn{
		Conn:                 clientSide,
		uuid:                 uuid,
		visionWriteActive:    true,
		visionReadActive:     true,
		writeNeedsUUID:       true,
		readNeedsUUID:        true,
		writeTLSFilterRemain: 6,
	}

	serverErr := make(chan error, 1)
	go func() {
		// Read ClientHello Vision chunk: UUID(16) + cmd(0x00) + len + padLen + content + pad.
		var u [16]byte
		if _, err := io.ReadFull(serverSide, u[:]); err != nil {
			serverErr <- err
			return
		}
		if u != uuid {
			serverErr <- errors.New("unexpected UUID prefix")
			return
		}
		var bh [5]byte
		if _, err := io.ReadFull(serverSide, bh[:]); err != nil {
			serverErr <- err
			return
		}
		if bh[0] != visionCmdContinue {
			serverErr <- errors.New("expected visionCmdContinue on ClientHello")
			return
		}
		cLen := int(binary.BigEndian.Uint16(bh[1:3]))
		pLen := int(binary.BigEndian.Uint16(bh[3:5]))
		if _, err := io.CopyN(io.Discard, serverSide, int64(cLen+pLen)); err != nil {
			serverErr <- err
			return
		}

		// Read second write (TLS AppData 0x17 0x03 0x03) -> expects cmd=visionCmdDirect without repeating UUID.
		if _, err := io.ReadFull(serverSide, bh[:]); err != nil {
			serverErr <- err
			return
		}
		if bh[0] != visionCmdDirect {
			serverErr <- errors.New("expected visionCmdDirect on TLS AppData")
			return
		}
		cLen = int(binary.BigEndian.Uint16(bh[1:3]))
		pLen = int(binary.BigEndian.Uint16(bh[3:5]))
		if _, err := io.CopyN(io.Discard, serverSide, int64(cLen+pLen)); err != nil {
			serverErr <- err
			return
		}

		// Read third write -> direct unframed payload!
		rawTail := make([]byte, 4)
		if _, err := io.ReadFull(serverSide, rawTail); err != nil {
			serverErr <- err
			return
		}
		if string(rawTail) != "RAW!" {
			serverErr <- errors.New("unexpected direct payload")
			return
		}

		// Write VLESS resp header + Vision padded server response -> Direct.
		_, _ = serverSide.Write([]byte{0x00, 0x00})
		_, _ = serverSide.Write(uuid[:])
		respPayload := []byte("PONG")
		var sbh [5]byte
		sbh[0] = visionCmdDirect
		binary.BigEndian.PutUint16(sbh[1:3], uint16(len(respPayload)))
		binary.BigEndian.PutUint16(sbh[3:5], 3)
		_, _ = serverSide.Write(sbh[:])
		_, _ = serverSide.Write(respPayload)
		_, _ = serverSide.Write([]byte{0xAA, 0xBB, 0xCC})
		_, _ = serverSide.Write([]byte("DIRECT"))
		serverErr <- nil
	}()

	// Write simulated TLS ClientHello then TLS 1.3 AppData then raw direct tail.
	if _, err := vc.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00}); err != nil {
		t.Fatalf("client hello Write failed: %v", err)
	}
	if _, err := vc.Write([]byte{0x17, 0x03, 0x03, 0x00, 0x03, 0x01, 0x02, 0x03}); err != nil {
		t.Fatalf("app data Write failed: %v", err)
	}
	if _, err := vc.Write([]byte("RAW!")); err != nil {
		t.Fatalf("direct tail Write failed: %v", err)
	}

	buf := make([]byte, 32)
	n1, err := vc.Read(buf)
	if err != nil || string(buf[:n1]) != "PONG" {
		t.Fatalf("expected Vision unpadded PONG, got n=%d %q err=%v", n1, buf[:n1], err)
	}
	n2, err := vc.Read(buf)
	if err != nil || string(buf[:n2]) != "DIRECT" {
		t.Fatalf("expected direct tail DIRECT, got n=%d %q err=%v", n2, buf[:n2], err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("mock Vision server failed: %v", err)
	}
}

func TestVisionShortNonVisionFallbackAndCloseWrite(t *testing.T) {
	uuid := [16]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01}
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	vc := &vlessConn{
		Conn:              clientSide,
		uuid:              uuid,
		visionWriteActive: true,
		visionReadActive:  true,
		writeNeedsUUID:    true,
		readNeedsUUID:     true,
	}

	serverErr := make(chan error, 1)
	go func() {
		// Consume entire first Vision-padded packet before replying on synchronous net.Pipe.
		buf := make([]byte, 512)
		n, err := serverSide.Read(buf)
		if err != nil {
			serverErr <- err
			return
		}
		if n < 21 {
			serverErr <- errors.New("expected initial write")
			return
		}
		if _, err := serverSide.Write([]byte{0x00, 0x00, 'O', 'K'}); err != nil {
			serverErr <- err
			return
		}
		time.Sleep(15 * time.Millisecond)
		if _, err := serverSide.Write([]byte("!DONE")); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	if _, err := vc.Write([]byte("HELLO")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	_ = vc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n1, err := vc.Read(buf)
	if err != nil || string(buf[:n1]) != "OK" {
		t.Fatalf("expected short non-Vision OK without hanging, got n=%d %q err=%v", n1, buf[:n1], err)
	}
	n2, err := vc.Read(buf)
	if err != nil || string(buf[:n2]) != "!DONE" {
		t.Fatalf("expected trailing !DONE, got n=%d %q err=%v", n2, buf[:n2], err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server failed: %v", err)
	}

	// Verify CloseWrite works through net.TCPConn-like CloseWriter interface.
	var cw interface{ CloseWrite() error } = vc
	_ = cw.CloseWrite()
}

func TestVLESSRejectsUnsupportedTransportAndSecurity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := Dial(ctx, protocols.Endpoint{
		Protocol:  "vless",
		Host:      "127.0.0.1",
		Port:      443,
		Secret:    "11111111-1111-1111-1111-111111111111",
		Transport: "kcp",
	}, "1.1.1.1:443"); err == nil || !strings.Contains(err.Error(), "unsupported transport") {
		t.Fatalf("expected unsupported transport error, got %v", err)
	}

	if _, err := Dial(ctx, protocols.Endpoint{
		Protocol: "vless",
		Host:     "127.0.0.1",
		Port:     443,
		Secret:   "11111111-1111-1111-1111-111111111111",
		Security: "xtls",
	}, "1.1.1.1:443"); err == nil || !strings.Contains(err.Error(), "unsupported security") {
		t.Fatalf("expected unsupported security error, got %v", err)
	}
}

func TestDialWithDialer_ErrorReturnsUntypedNilConn(t *testing.T) {
	conn, err := DialWithDialer(context.Background(), protocols.Endpoint{
		Protocol: "vless",
		Host:     "127.0.0.1",
		Port:     443,
		Secret:   "not-a-valid-uuid",
	}, "example.com:443", nil)
	if err == nil {
		t.Fatal("expected error for invalid UUID")
	}
	if conn != nil {
		t.Fatalf("expected untyped nil net.Conn interface on error, got non-nil %T", conn)
	}
}
