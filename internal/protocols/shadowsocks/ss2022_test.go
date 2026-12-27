package shadowsocks

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"ewwonet/internal/protocols"
)

func blake3PatternInput(n int) []byte {
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		b[i] = byte(i % 251)
	}
	return b
}

func TestBLAKE3OfficialVectors(t *testing.T) {
	// 1. Standard BLAKE3-256 empty & "abc" vectors
	emptySum := BLAKE3Sum256(nil)
	if got := hex.EncodeToString(emptySum[:]); got != "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" {
		t.Fatalf("BLAKE3(\"\") mismatch:\n got: %s", got)
	}

	abcSum := BLAKE3Sum256([]byte("abc"))
	if got := hex.EncodeToString(abcSum[:]); got != "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85" {
		t.Fatalf("BLAKE3(\"abc\") mismatch:\n got: %s", got)
	}

	// 2. Official test_vectors.json input_len=1025 (multi-chunk Merkle tree + 131-byte XOF)
	const wantHash1025 = "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444" +
		"f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bf" +
		"e332b0ef84b409108cda080e6269ed4b3e2c3f7d722aa4cdc98d16deb554e562" +
		"7be8f955c98e1d5f9565a9194cad0c4285f93700062d9595adb992ae68ff1280" +
		"0ab67a"

	in1025 := blake3PatternInput(1025)
	h := newBlake3Hasher(blake3IV, 0)
	// Write in irregular slices to stress chunk boundary buffering
	for off := 0; off < len(in1025); {
		step := 37
		if off+step > len(in1025) {
			step = len(in1025) - off
		}
		_, _ = h.Write(in1025[off : off+step])
		off += step
	}
	if got := hex.EncodeToString(h.finalizeXOF(131)); got != wantHash1025 {
		t.Fatalf("BLAKE3(1025) XOF mismatch:\n got: %s\nwant: %s", got, wantHash1025)
	}
	sumViaHash := NewBLAKE3()
	_, _ = sumViaHash.Write(in1025)
	if got := hex.EncodeToString(sumViaHash.Sum(nil)); got != wantHash1025[:64] {
		t.Fatalf("hash.Hash Sum mismatch:\n got: %s\nwant: %s", got, wantHash1025[:64])
	}
	sumViaHash.Reset()
	if got := hex.EncodeToString(sumViaHash.Sum(nil)); got != hex.EncodeToString(emptySum[:]) {
		t.Fatalf("hash.Hash Reset mismatch: got %s", got)
	}

	// 3. Official test_vectors.json keyed_hash for input_len=1025
	var testKey [32]byte
	copy(testKey[:], "whats the Elvish word for friend")
	const wantKeyed1025 = "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69" +
		"362396b77fdc0d2634a552970843722066c3c15902ae5097e00ff53f1e116f1c" +
		"d5352720113a837ab2452cafbde4d54085d9cf5d21ca613071551b25d52e69d6" +
		"c81123872b6f19cd3bc1333edf0c52b94de23ba772cf82636cff4542540a7738" +
		"d5b930"
	if got := hex.EncodeToString(BLAKE3KeyedHash(testKey, in1025, 131)); got != wantKeyed1025 {
		t.Fatalf("BLAKE3KeyedHash(1025) mismatch:\n got: %s\nwant: %s", got, wantKeyed1025)
	}

	// 4. Official test_vectors.json derive_key vectors (len 0, 3, 1025)
	const testContext = "BLAKE3 2019-12-27 16:29:52 test vectors context"
	deriveCases := []struct {
		name string
		in   []byte
		want string
	}{
		{
			name: "empty",
			in:   nil,
			want: "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d" +
				"905630c8be290dfcf3e6842f13bddd573c098c3f17361f1f206b8cad9d088aa4" +
				"a3f746752c6b0ce6a83b0da81d59649257cdf8eb3e9f7d4998e41021fac119de" +
				"efb896224ac99f860011f73609e6e0e4540f93b273e56547dfd3aa1a035ba668" +
				"9d89a0",
		},
		{
			name: "len3",
			in:   blake3PatternInput(3),
			want: "440aba35cb006b61fc17c0529255de438efc06a8c9ebf3f2ddac3b5a86705797" +
				"f27e2e914574f4d87ec04c379e12789eccbfbc15892626042707802dbe4e97c3" +
				"ff59dca80c1e54246b6d055154f7348a39b7d098b2b4824ebe90e104e763b2a4" +
				"47512132cede16243484a55a4e40a85790038bb0dcf762e8c053cabae41bbe22" +
				"a5bff7",
		},
		{
			name: "len1025",
			in:   in1025,
			want: "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb" +
				"5d31013a167509e9066273ab6e2123bc835b408b067d88f96addb550d96b6852" +
				"dad38e320b9d940f86db74d398c770f462118b35d2724efa13da97194491d96d" +
				"d37c3c09cbef665953f2ee85ec83d88b88d11547a6f911c8217cca46defa2751" +
				"e7f3ad",
		},
	}

	for _, tc := range deriveCases {
		t.Run("derive_key/"+tc.name, func(t *testing.T) {
			got := hex.EncodeToString(BLAKE3DeriveKey(testContext, tc.in, 131))
			if got != tc.want {
				t.Fatalf("BLAKE3DeriveKey(%s) mismatch:\n got: %s\nwant: %s", tc.name, got, tc.want)
			}
		})
	}
}

func genB64Key(t *testing.T, n int) (string, []byte) {
	t.Helper()
	raw := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw), raw
}

type ss2022ServerBehavior struct {
	overrideRespTimestamp *uint64
	tamperEchoedSalt      bool
	overrideRespType      *byte
	expectEIH             bool
}

func runSS2022TCPServer(t *testing.T, raw net.Conn, spec ss2022CipherSpec, keys [][]byte, beh ss2022ServerBehavior) (string, error) {
	t.Helper()
	reqSalt := make([]byte, spec.saltSize)
	if _, err := io.ReadFull(raw, reqSalt); err != nil {
		return "", err
	}

	uPSK := keys[len(keys)-1]
	if beh.expectEIH && !spec.isChaCha && len(keys) > 1 {
		for i := 0; i < len(keys)-1; i++ {
			var eih [16]byte
			if _, err := io.ReadFull(raw, eih[:]); err != nil {
				return "", err
			}
			idSubkey := deriveSS2022Key(ss2022ContextIdentitySubkey, keys[i], reqSalt, spec.keySize)
			blk, err := aes.NewCipher(idSubkey)
			if err != nil {
				return "", err
			}
			var dec [16]byte
			blk.Decrypt(dec[:], eih[:])
			wantHash := BLAKE3Sum256(keys[i+1])
			if subtle.ConstantTimeCompare(dec[:], wantHash[:16]) != 1 {
				return "", errors.New("server: EIH verification failed")
			}
		}
	}

	reqSubkey := deriveSS2022Key(ss2022ContextSessionSubkey, uPSK, reqSalt, spec.keySize)
	rAEAD, err := spec.newAEAD(reqSubkey)
	if err != nil {
		return "", err
	}
	rNonce := make([]byte, rAEAD.NonceSize())
	overhead := rAEAD.Overhead()

	encFixed := make([]byte, 11+overhead)
	if _, err := io.ReadFull(raw, encFixed); err != nil {
		return "", err
	}
	fixedPlain, err := rAEAD.Open(nil, rNonce, encFixed, nil)
	if err != nil {
		return "", err
	}
	incrementNonce(rNonce)
	if fixedPlain[0] != ss2022HeaderTypeClient {
		return "", errors.New("server: unexpected request header type")
	}
	ts := binary.BigEndian.Uint64(fixedPlain[1:9])
	if err := checkSS2022Timestamp(ts); err != nil {
		return "", err
	}
	varLen := int(binary.BigEndian.Uint16(fixedPlain[9:11]))

	encVar := make([]byte, varLen+overhead)
	if _, err := io.ReadFull(raw, encVar); err != nil {
		return "", err
	}
	varPlain, err := rAEAD.Open(nil, rNonce, encVar, nil)
	if err != nil {
		return "", err
	}
	incrementNonce(rNonce)

	targetAddr, consumed, err := protocols.DecodeSOCKS5Addr(varPlain)
	if err != nil {
		return "", err
	}
	if len(varPlain) < consumed+2 {
		return "", errors.New("server: missing padLen")
	}
	padLen := int(binary.BigEndian.Uint16(varPlain[consumed : consumed+2]))
	if len(varPlain) < consumed+2+padLen {
		return "", errors.New("server: truncated padding")
	}
	initPayload := varPlain[consumed+2+padLen:]

	// Read subsequent AEAD chunks and echo them back via SIP022 server response framing.
	respSalt := make([]byte, spec.saltSize)
	if _, err := io.ReadFull(rand.Reader, respSalt); err != nil {
		return "", err
	}
	respSubkey := deriveSS2022Key(ss2022ContextSessionSubkey, uPSK, respSalt, spec.keySize)
	wAEAD, err := spec.newAEAD(respSubkey)
	if err != nil {
		return "", err
	}
	wNonce := make([]byte, wAEAD.NonceSize())
	sentHeader := false

	sendChunk := func(data []byte) error {
		for len(data) > 0 {
			n := len(data)
			if n > maxPayloadSize {
				n = maxPayloadSize
			}
			part := data[:n]
			data = data[n:]

			if !sentHeader {
				sentHeader = true
				hdr := make([]byte, 1+8+spec.saltSize+2)
				hdrType := ss2022HeaderTypeServer
				if beh.overrideRespType != nil {
					hdrType = *beh.overrideRespType
				}
				hdr[0] = hdrType
				respTS := uint64(time.Now().Unix())
				if beh.overrideRespTimestamp != nil {
					respTS = *beh.overrideRespTimestamp
				}
				binary.BigEndian.PutUint64(hdr[1:9], respTS)
				copy(hdr[9:9+spec.saltSize], reqSalt)
				if beh.tamperEchoedSalt {
					hdr[9] ^= 0xFF
				}
				binary.BigEndian.PutUint16(hdr[9+spec.saltSize:11+spec.saltSize], uint16(len(part)))

				out := make([]byte, 0, len(respSalt)+len(hdr)+overhead+len(part)+overhead)
				out = append(out, respSalt...)
				out = wAEAD.Seal(out, wNonce, hdr, nil)
				incrementNonce(wNonce)
				out = wAEAD.Seal(out, wNonce, part, nil)
				incrementNonce(wNonce)
				if _, err := raw.Write(out); err != nil {
					return err
				}
				continue
			}

			var lenBuf [2]byte
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(part)))
			out := make([]byte, 0, 2+overhead+len(part)+overhead)
			out = wAEAD.Seal(out, wNonce, lenBuf[:], nil)
			incrementNonce(wNonce)
			out = wAEAD.Seal(out, wNonce, part, nil)
			incrementNonce(wNonce)
			if _, err := raw.Write(out); err != nil {
				return err
			}
		}
		return nil
	}

	if len(initPayload) > 0 {
		if err := sendChunk(initPayload); err != nil {
			return targetAddr, err
		}
	}

	for {
		encLen := make([]byte, 2+overhead)
		if _, err := io.ReadFull(raw, encLen); err != nil {
			if errors.Is(err, io.EOF) {
				return targetAddr, nil
			}
			return targetAddr, err
		}
		lenBuf, err := rAEAD.Open(nil, rNonce, encLen, nil)
		if err != nil {
			return targetAddr, err
		}
		incrementNonce(rNonce)
		chunkLen := int(binary.BigEndian.Uint16(lenBuf))
		encChunk := make([]byte, chunkLen+overhead)
		if _, err := io.ReadFull(raw, encChunk); err != nil {
			return targetAddr, err
		}
		plain, err := rAEAD.Open(nil, rNonce, encChunk, nil)
		if err != nil {
			return targetAddr, err
		}
		incrementNonce(rNonce)
		if err := sendChunk(plain); err != nil {
			return targetAddr, err
		}
	}
}

func TestSS2022ValidationAndPSK(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Invalid PSKs & unsupported 2022 cipher must fail with error containing "2022".
	badCases := []struct {
		name   string
		method string
		secret string
	}{
		{name: "empty-secret", method: "2022-blake3-aes-128-gcm", secret: ""},
		{name: "short-secret", method: "2022-blake3-aes-128-gcm", secret: "pw"},
		{name: "wrong-size-16-for-256", method: "2022-blake3-aes-256-gcm", secret: base64.StdEncoding.EncodeToString(make([]byte, 16))},
		{name: "wrong-size-32-for-128", method: "2022-blake3-aes-128-gcm", secret: base64.StdEncoding.EncodeToString(make([]byte, 32))},
		{name: "unknown-2022-cipher", method: "2022-blake3-aes-192-gcm", secret: base64.StdEncoding.EncodeToString(make([]byte, 24))},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Dial(ctx, protocols.Endpoint{
				Protocol: "ss", Host: "127.0.0.1", Port: 8388, Method: tc.method, Secret: tc.secret,
			}, "example.com:443"); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if _, err := DialPacket(ctx, protocols.Endpoint{
				Protocol: "ss", Host: "127.0.0.1", Port: 8388, Method: tc.method, Secret: tc.secret,
			}, "1.1.1.1:53"); err == nil {
				t.Fatalf("expected packet error for %s", tc.name)
			}
		})
	}
}

func TestSS2022TCPLoopbackAndMultiPSK(t *testing.T) {
	methods := []struct {
		name    string
		keySize int
	}{
		{name: "2022-blake3-aes-128-gcm", keySize: 16},
		{name: "2022-blake3-aes-256-gcm", keySize: 32},
		{name: "2022-blake3-chacha20-poly1305", keySize: 32},
	}

	for _, m := range methods {
		t.Run(m.name+"/single-psk", func(t *testing.T) {
			spec, err := lookupSS2022Cipher(m.name)
			if err != nil {
				t.Fatalf("lookupSS2022Cipher: %v", err)
			}
			pskB64, pskRaw := genB64Key(t, m.keySize)

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			const wantTarget = "api.example.org:443"
			srvErr := make(chan error, 1)
			gotTarget := make(chan string, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					srvErr <- err
					return
				}
				defer c.Close()
				target, sErr := runSS2022TCPServer(t, c, spec, [][]byte{pskRaw}, ss2022ServerBehavior{})
				gotTarget <- target
				srvErr <- sErr
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			ep := protocols.Endpoint{
				Protocol: "ss",
				Host:     "127.0.0.1",
				Port:     ln.Addr().(*net.TCPAddr).Port,
				Method:   m.name,
				Secret:   pskB64,
			}
			conn, err := Dial(ctx, ep, wantTarget)
			if err != nil {
				t.Fatalf("Dial failed: %v", err)
			}
			defer conn.Close()

			// Send payload larger than 16KB to test multi-chunk framing + small buffer reads.
			payload := bytes.Repeat([]byte("ss2022-sip022-tcp-stream-"), 1000)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}

			got := make([]byte, 0, len(payload))
			smallBuf := make([]byte, 777)
			for len(got) < len(payload) {
				n, rErr := conn.Read(smallBuf)
				if n > 0 {
					got = append(got, smallBuf[:n]...)
				}
				if rErr != nil {
					t.Fatalf("Read failed at %d/%d: %v", len(got), len(payload), rErr)
				}
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch")
			}
			if tg := <-gotTarget; tg != wantTarget {
				t.Fatalf("target mismatch: got %q, want %q", tg, wantTarget)
			}
			if err := <-srvErr; err != nil {
				t.Fatalf("server error: %v", err)
			}
		})

		if m.name != "2022-blake3-chacha20-poly1305" {
			t.Run(m.name+"/multi-psk-eih", func(t *testing.T) {
				spec, _ := lookupSS2022Cipher(m.name)
				iB64, iRaw := genB64Key(t, m.keySize)
				uB64, uRaw := genB64Key(t, m.keySize)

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
					_, sErr := runSS2022TCPServer(t, c, spec, [][]byte{iRaw, uRaw}, ss2022ServerBehavior{expectEIH: true})
					srvErr <- sErr
				}()

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				conn, err := Dial(ctx, protocols.Endpoint{
					Protocol: "ss",
					Host:     "127.0.0.1",
					Port:     ln.Addr().(*net.TCPAddr).Port,
					Method:   m.name,
					Secret:   iB64 + ":" + uB64,
				}, "1.1.1.1:443")
				if err != nil {
					t.Fatalf("Dial multi-PSK failed: %v", err)
				}
				defer conn.Close()

				msg := []byte("eih-multi-user-hello")
				if _, err := conn.Write(msg); err != nil {
					t.Fatalf("Write: %v", err)
				}
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				out := make([]byte, len(msg))
				if _, err := io.ReadFull(conn, out); err != nil {
					t.Fatalf("ReadFull: %v", err)
				}
				if !bytes.Equal(out, msg) {
					t.Fatalf("echo mismatch: got %q", out)
				}
				if err := <-srvErr; err != nil {
					t.Fatalf("server EIH error: %v", err)
				}
			})
		}
	}
}

func TestSS2022TCPRejectsBadResponses(t *testing.T) {
	spec, _ := lookupSS2022Cipher("2022-blake3-aes-128-gcm")
	pskB64, pskRaw := genB64Key(t, 16)
	_, wrongRaw := genB64Key(t, 16)

	staleTS := uint64(time.Now().Add(-60 * time.Second).Unix())
	futureTS := uint64(time.Now().Add(60 * time.Second).Unix())
	badType := byte(0)

	cases := []struct {
		name string
		sKey []byte
		beh  ss2022ServerBehavior
	}{
		{name: "wrong-server-psk", sKey: wrongRaw},
		{name: "tampered-req-salt", sKey: pskRaw, beh: ss2022ServerBehavior{tamperEchoedSalt: true}},
		{name: "stale-timestamp", sKey: pskRaw, beh: ss2022ServerBehavior{overrideRespTimestamp: &staleTS}},
		{name: "future-timestamp", sKey: pskRaw, beh: ss2022ServerBehavior{overrideRespTimestamp: &futureTS}},
		{name: "wrong-header-type", sKey: pskRaw, beh: ss2022ServerBehavior{overrideRespType: &badType}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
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
				if bytes.Equal(tc.sKey, wrongRaw) {
					// Drain full initial client handshake (up to ~1KB with padding) and subsequent client writes
					// cleanly until client closes so Windows loopback never triggers TCP RST on close.
					buf := make([]byte, 2048)
					_, _ = c.Read(buf)
					_, _ = c.Write(make([]byte, 128))
					_, _ = io.Copy(io.Discard, c)
					return
				}
				_, _ = runSS2022TCPServer(t, c, spec, [][]byte{tc.sKey}, tc.beh)
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			conn, err := Dial(ctx, protocols.Endpoint{
				Protocol: "ss",
				Host:     "127.0.0.1",
				Port:     ln.Addr().(*net.TCPAddr).Port,
				Method:   "2022-blake3-aes-128-gcm",
				Secret:   pskB64,
			}, "example.com:443")
			if err != nil {
				t.Fatalf("Dial failed: %v", err)
			}
			defer conn.Close()

			if _, err := conn.Write([]byte("probe")); err != nil {
				t.Fatalf("Write failed: %v", err)
			}
			buf := make([]byte, 64)
			if _, err := conn.Read(buf); err == nil {
				t.Fatalf("expected Read rejection for %s, got nil", tc.name)
			}
		})
	}
}

func TestSS2022UDPLoopback(t *testing.T) {
	methods := []struct {
		name    string
		keySize int
	}{
		{name: "2022-blake3-aes-128-gcm", keySize: 16},
		{name: "2022-blake3-aes-256-gcm", keySize: 32},
		{name: "2022-blake3-chacha20-poly1305", keySize: 32},
	}

	for _, m := range methods {
		t.Run(m.name, func(t *testing.T) {
			spec, _ := lookupSS2022Cipher(m.name)
			pskB64, pskRaw := genB64Key(t, m.keySize)

			srvUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("ListenPacket: %v", err)
			}
			defer srvUDP.Close()

			var srvSessionID [8]byte
			_, _ = io.ReadFull(rand.Reader, srvSessionID[:])

			var pktCounter uint64
			var mu sync.Mutex
			srvErr := make(chan error, 1)

			go func() {
				buf := make([]byte, 65535)
				for {
					n, cliAddr, err := srvUDP.ReadFrom(buf)
					if err != nil {
						return
					}
					var cliSessionID [8]byte
					var dstAddr string
					var payload []byte

					if spec.isChaCha {
						xAEAD, _ := chacha20poly1305.NewX(pskRaw)
						if n < chacha20poly1305.NonceSizeX+xAEAD.Overhead() {
							continue
						}
						plain, err := xAEAD.Open(nil, buf[:chacha20poly1305.NonceSizeX], buf[chacha20poly1305.NonceSizeX:n], nil)
						if err != nil {
							srvErr <- err
							return
						}
						copy(cliSessionID[:], plain[0:8])
						if plain[16] != ss2022HeaderTypeClient {
							srvErr <- errors.New("bad udp type")
							return
						}
						if err := checkSS2022Timestamp(binary.BigEndian.Uint64(plain[17:25])); err != nil {
							srvErr <- err
							return
						}
						padLen := int(binary.BigEndian.Uint16(plain[25:27]))
						addr, consumed, err := protocols.DecodeSOCKS5Addr(plain[27+padLen:])
						if err != nil {
							srvErr <- err
							return
						}
						dstAddr = addr
						payload = append([]byte(nil), plain[27+padLen+consumed:]...)
					} else {
						if n < 16 {
							continue
						}
						hdrBlk, _ := aes.NewCipher(pskRaw)
						var plainHdr [16]byte
						hdrBlk.Decrypt(plainHdr[:], buf[:16])
						copy(cliSessionID[:], plainHdr[0:8])
						nonce := plainHdr[4:16]
						subkey := deriveSS2022Key(ss2022ContextSessionSubkey, pskRaw, cliSessionID[:], spec.keySize)
						rAEAD, _ := spec.newAEAD(subkey)
						body, err := rAEAD.Open(nil, nonce, buf[16:n], nil)
						if err != nil {
							srvErr <- err
							return
						}
						if body[0] != ss2022HeaderTypeClient {
							srvErr <- errors.New("bad udp type")
							return
						}
						if err := checkSS2022Timestamp(binary.BigEndian.Uint64(body[1:9])); err != nil {
							srvErr <- err
							return
						}
						padLen := int(binary.BigEndian.Uint16(body[9:11]))
						addr, consumed, err := protocols.DecodeSOCKS5Addr(body[11+padLen:])
						if err != nil {
							srvErr <- err
							return
						}
						dstAddr = addr
						payload = append([]byte(nil), body[11+padLen+consumed:]...)
					}

					addrBytes, err := protocols.EncodeSOCKS5Addr(dstAddr)
					if err != nil {
						srvErr <- err
						return
					}

					mu.Lock()
					pid := pktCounter
					pktCounter++
					mu.Unlock()
					ts := uint64(time.Now().Unix())

					// Send normal packet, plus a forged/stale packet AND duplicate replay before second packet to prove client drops them!
					buildResp := func(packetID uint64, respTS uint64, clientSID [8]byte) []byte {
						if spec.isChaCha {
							xAEAD, _ := chacha20poly1305.NewX(pskRaw)
							var nonce [chacha20poly1305.NonceSizeX]byte
							_, _ = io.ReadFull(rand.Reader, nonce[:])
							plain := make([]byte, 8+8+1+8+8+2+len(addrBytes)+len(payload))
							copy(plain[0:8], srvSessionID[:])
							binary.BigEndian.PutUint64(plain[8:16], packetID)
							plain[16] = ss2022HeaderTypeServer
							binary.BigEndian.PutUint64(plain[17:25], respTS)
							copy(plain[25:33], clientSID[:])
							binary.BigEndian.PutUint16(plain[33:35], 0)
							copy(plain[35:], addrBytes)
							copy(plain[35+len(addrBytes):], payload)
							out := make([]byte, len(nonce), len(nonce)+len(plain)+xAEAD.Overhead())
							copy(out, nonce[:])
							return xAEAD.Seal(out, nonce[:], plain, nil)
						}

						var respHdr [16]byte
						copy(respHdr[0:8], srvSessionID[:])
						binary.BigEndian.PutUint64(respHdr[8:16], packetID)
						var nonce [12]byte
						copy(nonce[:], respHdr[4:16])

						body := make([]byte, 1+8+8+2+len(addrBytes)+len(payload))
						body[0] = ss2022HeaderTypeServer
						binary.BigEndian.PutUint64(body[1:9], respTS)
						copy(body[9:17], clientSID[:])
						binary.BigEndian.PutUint16(body[17:19], 0)
						copy(body[19:], addrBytes)
						copy(body[19+len(addrBytes):], payload)

						subkey := deriveSS2022Key(ss2022ContextSessionSubkey, pskRaw, srvSessionID[:], spec.keySize)
						wAEAD, _ := spec.newAEAD(subkey)
						hdrBlk, _ := aes.NewCipher(pskRaw)
						out := make([]byte, 16, 16+len(body)+wAEAD.Overhead())
						hdrBlk.Encrypt(out[0:16], respHdr[:])
						return wAEAD.Seal(out, nonce[:], body, nil)
					}

					if pid == 0 {
						// Inject wrong clientSessionID packet first (must be dropped)
						badSID := cliSessionID
						badSID[0] ^= 0xFF
						_, _ = srvUDP.WriteTo(buildResp(99, ts, badSID), cliAddr)
						// Inject stale timestamp packet (must be dropped)
						_, _ = srvUDP.WriteTo(buildResp(98, uint64(time.Now().Add(-90*time.Second).Unix()), cliSessionID), cliAddr)
					}

					validPkt := buildResp(pid, ts, cliSessionID)
					_, _ = srvUDP.WriteTo(validPkt, cliAddr)
					if pid == 0 {
						// Replay exact packet 0 (must be dropped by replay filter)
						_, _ = srvUDP.WriteTo(validPkt, cliAddr)
					}
				}
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			ep := protocols.Endpoint{
				Protocol: "ss",
				Host:     "127.0.0.1",
				Port:     srvUDP.LocalAddr().(*net.UDPAddr).Port,
				Method:   m.name,
				Secret:   pskB64,
			}
			pc, err := DialPacketWithDialerAndListener(ctx, nil, protocols.DefaultPacketListener, ep, "8.8.8.8:53")
			if err != nil {
				t.Fatalf("DialPacketWithDialerAndListener: %v", err)
			}
			defer pc.Close()

			msg1 := []byte("ss2022-udp-query-1")
			if _, err := pc.WriteTo(msg1, protocols.TargetAddr("8.8.8.8:53")); err != nil {
				t.Fatalf("WriteTo(1): %v", err)
			}

			_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
			rxBuf := make([]byte, 256)
			n, addr, err := pc.ReadFrom(rxBuf)
			if err != nil {
				t.Fatalf("ReadFrom(1): %v", err)
			}
			if !bytes.Equal(rxBuf[:n], msg1) || addr.String() != "8.8.8.8:53" {
				t.Fatalf("packet 1 mismatch: data=%q addr=%v", rxBuf[:n], addr)
			}

			// Send second packet and ensure replayed packet 0 was dropped so next ReadFrom returns msg2.
			msg2 := []byte("ss2022-udp-query-2")
			if _, err := pc.WriteTo(msg2, protocols.TargetAddr("1.1.1.1:53")); err != nil {
				t.Fatalf("WriteTo(2): %v", err)
			}
			n, addr, err = pc.ReadFrom(rxBuf)
			if err != nil {
				t.Fatalf("ReadFrom(2): %v", err)
			}
			if !bytes.Equal(rxBuf[:n], msg2) || addr.String() != "1.1.1.1:53" {
				t.Fatalf("packet 2 mismatch: data=%q addr=%v", rxBuf[:n], addr)
			}

			select {
			case err := <-srvErr:
				t.Fatalf("server error: %v", err)
			default:
			}
		})
	}
}

func TestSS2022UDPMultiPSKEIH(t *testing.T) {
	spec, _ := lookupSS2022Cipher("2022-blake3-aes-128-gcm")
	iB64, iRaw := genB64Key(t, 16)
	uB64, uRaw := genB64Key(t, 16)

	srvUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer srvUDP.Close()

	srvErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 65535)
		n, cliAddr, err := srvUDP.ReadFrom(buf)
		if err != nil {
			srvErr <- err
			return
		}
		if n < 32 {
			srvErr <- errors.New("short EIH UDP packet")
			return
		}
		// 1. Decrypt separate header with iPSK_0
		iBlk, _ := aes.NewCipher(iRaw)
		var plainHdr [16]byte
		iBlk.Decrypt(plainHdr[:], buf[0:16])
		// 2. Decrypt EIH block [16:32] with iPSK_0 and XOR with plainHdr to verify BLAKE3(uPSK)[:16]
		var eihPlain [16]byte
		iBlk.Decrypt(eihPlain[:], buf[16:32])
		for j := 0; j < 16; j++ {
			eihPlain[j] ^= plainHdr[j]
		}
		wantHash := BLAKE3Sum256(uRaw)
		if subtle.ConstantTimeCompare(eihPlain[:], wantHash[:16]) != 1 {
			srvErr <- errors.New("UDP EIH hash mismatch")
			return
		}
		// 3. Decrypt AEAD body [32:n] with uPSK subkey and nonce plainHdr[4:16]
		cliSID := plainHdr[0:8]
		subkey := deriveSS2022Key(ss2022ContextSessionSubkey, uRaw, cliSID, spec.keySize)
		rAEAD, _ := spec.newAEAD(subkey)
		body, err := rAEAD.Open(nil, plainHdr[4:16], buf[32:n], nil)
		if err != nil {
			srvErr <- err
			return
		}
		padLen := int(binary.BigEndian.Uint16(body[9:11]))
		dstAddr, consumed, err := protocols.DecodeSOCKS5Addr(body[11+padLen:])
		if err != nil {
			srvErr <- err
			return
		}
		payload := body[11+padLen+consumed:]
		addrBytes, _ := protocols.EncodeSOCKS5Addr(dstAddr)

		var srvSID [8]byte
		_, _ = io.ReadFull(rand.Reader, srvSID[:])
		var respHdr [16]byte
		copy(respHdr[0:8], srvSID[:])
		binary.BigEndian.PutUint64(respHdr[8:16], 1)

		respBody := make([]byte, 1+8+8+2+len(addrBytes)+len(payload))
		respBody[0] = ss2022HeaderTypeServer
		binary.BigEndian.PutUint64(respBody[1:9], uint64(time.Now().Unix()))
		copy(respBody[9:17], cliSID)
		binary.BigEndian.PutUint16(respBody[17:19], 0)
		copy(respBody[19:], addrBytes)
		copy(respBody[19+len(addrBytes):], payload)

		uBlk, _ := aes.NewCipher(uRaw)
		respSubkey := deriveSS2022Key(ss2022ContextSessionSubkey, uRaw, srvSID[:], spec.keySize)
		wAEAD, _ := spec.newAEAD(respSubkey)
		out := make([]byte, 16, 16+len(respBody)+wAEAD.Overhead())
		uBlk.Encrypt(out[0:16], respHdr[:])
		out = wAEAD.Seal(out, respHdr[4:16], respBody, nil)
		_, _ = srvUDP.WriteTo(out, cliAddr)
		srvErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pc, err := DialPacket(ctx, protocols.Endpoint{
		Protocol: "ss",
		Host:     "127.0.0.1",
		Port:     srvUDP.LocalAddr().(*net.UDPAddr).Port,
		Method:   "2022-blake3-aes-128-gcm",
		Secret:   iB64 + ":" + uB64,
	}, "9.9.9.9:53")
	if err != nil {
		t.Fatalf("DialPacket EIH: %v", err)
	}
	defer pc.Close()

	want := []byte("udp-eih-payload")
	if _, err := pc.WriteTo(want, nil); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
	buf := make([]byte, 128)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], want) || addr.String() != "9.9.9.9:53" {
		t.Fatalf("ReadFrom mismatch: (%d, %v, %v) data=%q", n, addr, err, buf[:n])
	}
}

func TestLegacyShadowsocksIntact(t *testing.T) {
	ciphers := []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}
	for _, method := range ciphers {
		t.Run("tcp/"+method, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			const password = "legacy-ss-password"
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				defer raw.Close()
				srv, err := NewAEADConn(raw, method, password)
				if err != nil {
					return
				}
				var hdr [1]byte
				if _, err := io.ReadFull(srv, hdr[:]); err != nil {
					return
				}
				// Drain IPv4 addr (4B IP + 2B port)
				var rest [6]byte
				if _, err := io.ReadFull(srv, rest[:]); err != nil {
					return
				}
				_, _ = io.Copy(srv, srv)
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			conn, err := Dial(ctx, protocols.Endpoint{
				Protocol: "ss",
				Host:     "127.0.0.1",
				Port:     ln.Addr().(*net.TCPAddr).Port,
				Method:   method,
				Secret:   password,
			}, "1.1.1.1:80")
			if err != nil {
				t.Fatalf("Dial(%s): %v", method, err)
			}
			defer conn.Close()

			msg := []byte("legacy-ss-ok")
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("Write: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("legacy echo mismatch: got %q", got)
			}
		})
	}
}

func TestShadowsocksAndSS2022NilCtxAndEdgeCases(t *testing.T) {
	t.Run("NilCtxLegacyAndSS2022Dialers", func(t *testing.T) {
		// 1. Legacy Shadowsocks TCP loopback with nil ctx on Dial & DialWithDialer.
		lnLegacy, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen legacy: %v", err)
		}
		defer lnLegacy.Close()

		const legacyPass = "nil-ctx-legacy-pw"
		var srvWG sync.WaitGroup
		srvWG.Add(2)
		for i := 0; i < 2; i++ {
			go func() {
				defer srvWG.Done()
				raw, err := lnLegacy.Accept()
				if err != nil {
					return
				}
				defer raw.Close()
				srv, err := NewAEADConn(raw, "aes-128-gcm", legacyPass)
				if err != nil {
					return
				}
				var hdr [7]byte
				if _, err := io.ReadFull(srv, hdr[:]); err != nil {
					return
				}
				_, _ = io.Copy(srv, srv)
			}()
		}

		legacyEp := protocols.Endpoint{
			Protocol: "ss",
			Host:     "127.0.0.1",
			Port:     lnLegacy.Addr().(*net.TCPAddr).Port,
			Method:   "aes-128-gcm",
			Secret:   legacyPass,
		}
		c1, err := Dial(nil, legacyEp, "1.1.1.1:80")
		if err != nil {
			t.Fatalf("Dial(nil) legacy: %v", err)
		}
		if _, err := c1.Write([]byte("ok1")); err != nil {
			t.Fatalf("Write c1: %v", err)
		}
		b1 := make([]byte, 3)
		if _, err := io.ReadFull(c1, b1); err != nil || string(b1) != "ok1" {
			t.Fatalf("ReadFull c1: (%q, %v)", b1, err)
		}
		_ = c1.Close()

		customDialerNonNil := func(ctx context.Context, network, addr string) (net.Conn, error) {
			if ctx == nil {
				return nil, errors.New("dialer received nil ctx")
			}
			return protocols.DefaultDialer(ctx, network, addr)
		}
		c2, err := DialWithDialer(nil, legacyEp, "1.1.1.1:80", customDialerNonNil)
		if err != nil {
			t.Fatalf("DialWithDialer(nil) legacy: %v", err)
		}
		if _, err := c2.Write([]byte("ok2")); err != nil {
			t.Fatalf("Write c2: %v", err)
		}
		b2 := make([]byte, 3)
		if _, err := io.ReadFull(c2, b2); err != nil || string(b2) != "ok2" {
			t.Fatalf("ReadFull c2: (%q, %v)", b2, err)
		}
		_ = c2.Close()
		srvWG.Wait()

		// 2. Legacy Shadowsocks UDP PacketConn with nil ctx on DialPacket, DialPacketWithListener, DialPacketWithDialerAndListener.
		customListenNonNil := func(ctx context.Context, network string) (net.PacketConn, error) {
			if ctx == nil {
				return nil, errors.New("listener received nil ctx")
			}
			return protocols.DefaultPacketListener(ctx, network)
		}
		for _, fn := range []func() (net.PacketConn, error){
			func() (net.PacketConn, error) { return DialPacket(nil, legacyEp, "1.1.1.1:53") },
			func() (net.PacketConn, error) {
				return DialPacketWithListener(nil, customListenNonNil, legacyEp, "1.1.1.1:53")
			},
			func() (net.PacketConn, error) {
				return DialPacketWithDialerAndListener(nil, customDialerNonNil, customListenNonNil, legacyEp, "1.1.1.1:53")
			},
		} {
			pc, err := fn()
			if err != nil {
				t.Fatalf("legacy packet nil ctx: %v", err)
			}
			_ = pc.Close()
		}

		// 3. SS2022 TCP & UDP loopback with nil ctx on DialWithDialer, dialSS2022WithDialer,
		// DialPacketWithDialerAndListener, and dialSS2022PacketWithDialerAndListener.
		spec, _ := lookupSS2022Cipher("2022-blake3-aes-128-gcm")
		pskB64, pskRaw := genB64Key(t, 16)

		ln2022, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen 2022: %v", err)
		}
		defer ln2022.Close()

		srvWG.Add(2)
		for i := 0; i < 2; i++ {
			go func() {
				defer srvWG.Done()
				c, err := ln2022.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = runSS2022TCPServer(t, c, spec, [][]byte{pskRaw}, ss2022ServerBehavior{})
			}()
		}

		ep2022 := protocols.Endpoint{
			Protocol: "ss",
			Host:     "127.0.0.1",
			Port:     ln2022.Addr().(*net.TCPAddr).Port,
			Method:   "2022-blake3-aes-128-gcm",
			Secret:   pskB64,
		}
		s1, err := DialWithDialer(nil, ep2022, "1.1.1.1:443", customDialerNonNil)
		if err != nil {
			t.Fatalf("DialWithDialer(nil) ss2022: %v", err)
		}
		if _, err := s1.Write([]byte("ss2022-nil-1")); err != nil {
			t.Fatalf("Write s1: %v", err)
		}
		if cw, ok := s1.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		got1 := make([]byte, 12)
		if _, err := io.ReadFull(s1, got1); err != nil || string(got1) != "ss2022-nil-1" {
			t.Fatalf("ReadFull s1: (%q, %v)", got1, err)
		}
		_ = s1.Close()

		s2, err := dialSS2022WithDialer(nil, ep2022, "1.1.1.1:443", customDialerNonNil)
		if err != nil {
			t.Fatalf("dialSS2022WithDialer(nil): %v", err)
		}
		if _, err := s2.Write([]byte("ss2022-nil-2")); err != nil {
			t.Fatalf("Write s2: %v", err)
		}
		if cw, ok := s2.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		got2 := make([]byte, 12)
		if _, err := io.ReadFull(s2, got2); err != nil || string(got2) != "ss2022-nil-2" {
			t.Fatalf("ReadFull s2: (%q, %v)", got2, err)
		}
		_ = s2.Close()
		srvWG.Wait()

		pc2022a, err := DialPacketWithDialerAndListener(nil, customDialerNonNil, customListenNonNil, ep2022, "8.8.8.8:53")
		if err != nil {
			t.Fatalf("DialPacketWithDialerAndListener(nil) ss2022: %v", err)
		}
		_ = pc2022a.Close()

		pc2022b, err := dialSS2022PacketWithDialerAndListener(nil, customDialerNonNil, customListenNonNil, ep2022, "8.8.8.8:53")
		if err != nil {
			t.Fatalf("dialSS2022PacketWithDialerAndListener(nil): %v", err)
		}
		_ = pc2022b.Close()
	})

	t.Run("InvalidPSKMethodPluginAndCancelledCtx", func(t *testing.T) {
		valid16B64, _ := genB64Key(t, 16)
		valid16RawB64 := strings.TrimRight(valid16B64, "=")

		// Unpadded RawStdEncoding PSK & Password fallback must work.
		if keys, err := decodeSS2022PSKs(protocols.Endpoint{Password: valid16RawB64}, 16); err != nil || len(keys) != 1 || len(keys[0]) != 16 {
			t.Fatalf("expected RawStdEncoding + Password fallback to decode 16B key, got err=%v", err)
		}

		badPSKs := []struct {
			name   string
			ep     protocols.Endpoint
			substr string
		}{
			{
				name:   "trailing-colon-empty-segment",
				ep:     protocols.Endpoint{Host: "127.0.0.1", Port: 8388, Method: "2022-blake3-aes-128-gcm", Secret: valid16B64 + ":"},
				substr: "empty PSK segment",
			},
			{
				name:   "leading-colon-empty-segment",
				ep:     protocols.Endpoint{Host: "127.0.0.1", Port: 8388, Method: "2022-blake3-aes-128-gcm", Secret: ":" + valid16B64},
				substr: "empty PSK segment",
			},
			{
				name:   "invalid-base64",
				ep:     protocols.Endpoint{Host: "127.0.0.1", Port: 8388, Method: "2022-blake3-aes-128-gcm", Secret: "!!!not-base64!!!"},
				substr: "invalid base64 PSK",
			},
			{
				name:   "chacha20-wrong-key-size-16",
				ep:     protocols.Endpoint{Host: "127.0.0.1", Port: 8388, Method: "2022-blake3-chacha20-poly1305", Secret: valid16B64},
				substr: "invalid PSK length",
			},
			{
				name:   "ss2022-with-plugin",
				ep:     protocols.Endpoint{Host: "127.0.0.1", Port: 8388, Method: "2022-blake3-aes-128-gcm", Secret: valid16B64, Plugin: "v2ray-plugin"},
				substr: "plugin",
			},
			{
				name:   "invalid-port-zero",
				ep:     protocols.Endpoint{Host: "127.0.0.1", Port: 0, Method: "2022-blake3-aes-128-gcm", Secret: valid16B64},
				substr: "invalid endpoint",
			},
			{
				name:   "empty-host",
				ep:     protocols.Endpoint{Host: "", Port: 8388, Method: "aes-128-gcm", Secret: "pw"},
				substr: "invalid endpoint",
			},
			{
				name:   "unsupported-legacy-cipher",
				ep:     protocols.Endpoint{Host: "127.0.0.1", Port: 8388, Method: "rc4-md5", Secret: "pw"},
				substr: "unsupported",
			},
		}

		ctx := context.Background()
		for _, tc := range badPSKs {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := DialWithDialer(ctx, tc.ep, "example.com:443", nil); err == nil || !strings.Contains(err.Error(), tc.substr) {
					t.Fatalf("DialWithDialer expected error containing %q, got %v", tc.substr, err)
				}
				if _, err := DialPacketWithDialerAndListener(ctx, nil, nil, tc.ep, "1.1.1.1:53"); err == nil || !strings.Contains(err.Error(), tc.substr) {
					t.Fatalf("DialPacketWithDialerAndListener expected error containing %q, got %v", tc.substr, err)
				}
			})
		}

		// NewAEADConn must reject 2022-* ciphers cleanly.
		if _, err := NewAEADConn(nil, "2022-blake3-aes-128-gcm", valid16B64); err == nil {
			t.Fatal("expected NewAEADConn to reject 2022-* cipher")
		}

		// Cancelled context must abort immediately for both legacy and 2022 TCP/UDP dials.
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		for _, ep := range []protocols.Endpoint{
			{Host: "127.0.0.1", Port: 8388, Method: "aes-128-gcm", Secret: "pw"},
			{Host: "127.0.0.1", Port: 8388, Method: "2022-blake3-aes-128-gcm", Secret: valid16B64},
		} {
			if _, err := DialWithDialer(cancelled, ep, "1.1.1.1:443", nil); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled on DialWithDialer(%s), got %v", ep.Method, err)
			}
			if _, err := DialPacketWithDialerAndListener(cancelled, nil, nil, ep, "1.1.1.1:53"); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled on DialPacketWithDialerAndListener(%s), got %v", ep.Method, err)
			}
		}
	})
}
