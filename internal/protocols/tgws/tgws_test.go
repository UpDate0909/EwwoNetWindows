package tgws_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/protocols/tgws"
)

const testWSGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// rawWSFrame represents a wire-level RFC 6455 frame observed by the test server.
type rawWSFrame struct {
	fin     bool
	opcode  byte
	masked  bool
	lenCode byte
	payload []byte
}

func readClientWSFrame(r *bufio.Reader) (rawWSFrame, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return rawWSFrame{}, err
	}
	f := rawWSFrame{
		fin:     (hdr[0] & 0x80) != 0,
		opcode:  hdr[0] & 0x0F,
		masked:  (hdr[1] & 0x80) != 0,
		lenCode: hdr[1] & 0x7F,
	}
	payloadLen := int64(f.lenCode)
	switch f.lenCode {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return rawWSFrame{}, err
		}
		payloadLen = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return rawWSFrame{}, err
		}
		payloadLen = int64(binary.BigEndian.Uint64(ext[:]))
	}

	var maskKey [4]byte
	if f.masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return rawWSFrame{}, err
		}
	}

	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return rawWSFrame{}, err
		}
		if f.masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	f.payload = payload
	return f, nil
}

func writeServerWSFrame(w io.Writer, fin bool, opcode byte, payload []byte) error {
	var b0 byte = opcode & 0x0F
	if fin {
		b0 |= 0x80
	}
	hdr := make([]byte, 0, 10)
	hdr = append(hdr, b0)
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 65535:
		hdr = append(hdr, 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		hdr = append(hdr, ext[:]...)
	default:
		hdr = append(hdr, 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, ext[:]...)
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func acceptTestWebSocket(w http.ResponseWriter, r *http.Request) (net.Conn, *bufio.ReadWriter, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "missing Upgrade", http.StatusBadRequest)
		return nil, nil, errors.New("missing Upgrade header")
	}
	secKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if secKey == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, nil, errors.New("missing Sec-WebSocket-Key")
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		http.Error(w, "bad version", http.StatusBadRequest)
		return nil, nil, errors.New("bad Sec-WebSocket-Version")
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-WebSocket-Protocol")), "binary") {
		http.Error(w, "missing binary subprotocol", http.StatusBadRequest)
		return nil, nil, errors.New("missing Sec-WebSocket-Protocol: binary")
	}

	sum := sha1.Sum([]byte(secKey + testWSGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("ResponseWriter does not implement http.Hijacker")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n" +
		"Sec-WebSocket-Protocol: binary\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, rw, nil
}

func newLoopbackTLSRelay(t *testing.T, srv *httptest.Server, dial tgws.DialFunc) *tgws.Relay {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	relay := tgws.NewRelay(dial)
	relay.SetRootCAsForTest(pool)
	return relay
}

func TestExtractDCFromInitPacket(t *testing.T) {
	tags := []uint32{
		tgws.TagAbridged,
		tgws.TagIntermediate,
		tgws.TagPaddedIntermediate,
	}

	for _, tag := range tags {
		for dc := int16(1); dc <= 5; dc++ {
			pkt := tgws.BuildTestObfuscated2Init(dc, tag)
			if len(pkt) != 64 {
				t.Fatalf("expected 64-byte init packet, got %d", len(pkt))
			}
			gotDC, isMedia, rewritten, ok := tgws.ExtractDCFromInitPacket(pkt)
			if !ok {
				t.Fatalf("ExtractDCFromInitPacket failed for dc=%d tag=0x%x", dc, tag)
			}
			if gotDC != int(dc) || isMedia {
				t.Fatalf("dc=%d tag=0x%x: got (%d, %v), want (%d, false)", dc, tag, gotDC, isMedia, dc)
			}
			if !bytes.Equal(rewritten, pkt) {
				t.Fatalf("rewritten packet mutated unexpectedly")
			}
		}

		for dc := int16(-5); dc <= -1; dc++ {
			pkt := tgws.BuildTestObfuscated2Init(dc, tag)
			// Append extra MTProto bytes beyond the 64-byte header to verify preservation.
			extended := append(append([]byte(nil), pkt...), []byte{0x11, 0x22, 0x33, 0x44}...)
			gotDC, isMedia, rewritten, ok := tgws.ExtractDCFromInitPacket(extended)
			if !ok {
				t.Fatalf("ExtractDCFromInitPacket failed for media dc=%d tag=0x%x", dc, tag)
			}
			if gotDC != int(-dc) || !isMedia {
				t.Fatalf("media dc=%d tag=0x%x: got (%d, %v), want (%d, true)", dc, tag, gotDC, isMedia, -dc)
			}
			if !bytes.Equal(rewritten, extended) {
				t.Fatalf("expected extended packet to be preserved verbatim")
			}
		}
	}

	// Negative / edge cases.
	if _, _, _, ok := tgws.ExtractDCFromInitPacket(make([]byte, 63)); ok {
		t.Fatal("expected <64 byte packet to fail")
	}
	if _, _, _, ok := tgws.ExtractDCFromInitPacket(tgws.BuildTestObfuscated2Init(0, tgws.TagAbridged)); ok {
		t.Fatal("expected dc=0 to return ok=false")
	}
	if _, _, _, ok := tgws.ExtractDCFromInitPacket(tgws.BuildTestObfuscated2Init(6, tgws.TagAbridged)); ok {
		t.Fatal("expected dc=6 to return ok=false")
	}
	if _, _, _, ok := tgws.ExtractDCFromInitPacket(tgws.BuildTestObfuscated2Init(-6, tgws.TagIntermediate)); ok {
		t.Fatal("expected dc=-6 to return ok=false")
	}
	if _, _, _, ok := tgws.ExtractDCFromInitPacket(tgws.BuildTestObfuscated2Init(2, 0x12345678)); ok {
		t.Fatal("expected unknown protocol tag to return ok=false")
	}
}

func TestMapTelegramHostToDC(t *testing.T) {
	cases := []struct {
		input string
		want  []int
	}{
		{"pluto", []int{1}},
		{"pluto.web.telegram.org", []int{1}},
		{"kws1.web.telegram.org:443", []int{1}},
		{"kws1-1.web.telegram.org", []int{1}},
		{"VENUS.WEB.TELEGRAM.ORG", []int{2}},
		{"kws2", []int{2}},
		{"aurora.web.telegram.org", []int{3}},
		{"kws3-1.web.telegram.org", []int{3}},
		{"vesta.web.telegram.org", []int{4}},
		{"kws4.web.telegram.org", []int{4}},
		{"flora.web.telegram.org", []int{5}},
		{"kws5-1.web.telegram.org", []int{5}},
		{"149.154.175.50", []int{1}},
		{"149.154.175.55:443", []int{1}},
		{"149.154.175.60", []int{1}},
		{"149.154.175.100:443", []int{3}},
		{"149.154.167.40", []int{2, 4}},
		{"149.154.167.51:443", []int{2, 4}},
		{"149.154.167.91:443", []int{2, 4}},
		{"149.154.167.99", []int{2, 4}},
		{"149.154.164.12", []int{2}},
		{"91.108.56.10:443", []int{5}},
		{"91.108.4.5", []int{2, 4}},
		{"91.108.8.10", []int{2, 4}},
		{"91.108.12.20", []int{2, 4}},
		{"91.108.16.30", []int{2, 4}},
		{"91.108.20.40", []int{2, 4}},
		{"[2001:b28:f23d:f001::a]:443", []int{1}},
		{"2001:b28:f23f:f005::a", []int{5}},
		{"example.com:443", []int{0}},
		{"8.8.8.8:443", []int{0}},
		{"", []int{0}},
	}

	for _, tc := range cases {
		got := tgws.MapTelegramHostToDC(tc.input)
		matched := false
		for _, w := range tc.want {
			if got == w {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("MapTelegramHostToDC(%q) = %d, want one of %v", tc.input, got, tc.want)
		}
	}
}

func TestWSEndpointsForDC(t *testing.T) {
	if got := tgws.WSEndpointsForDC(0, false); len(got) != 0 {
		t.Fatalf("expected empty endpoints for DC 0, got %v", got)
	}
	if got := tgws.WSEndpointsForDC(6, true); len(got) != 0 {
		t.Fatalf("expected empty endpoints for DC 6, got %v", got)
	}

	std := tgws.WSEndpointsForDC(2, false)
	if len(std) != 2 || std[0] != "wss://kws2.web.telegram.org/apiws" || std[1] != "wss://kws2-1.web.telegram.org/apiws" {
		t.Fatalf("unexpected non-media DC2 endpoints: %v", std)
	}

	media := tgws.WSEndpointsForDC(4, true)
	if len(media) != 2 || media[0] != "wss://kws4-1.web.telegram.org/apiws" || media[1] != "wss://kws4.web.telegram.org/apiws" {
		t.Fatalf("unexpected media DC4 endpoints: %v", media)
	}
}

func TestRelayProbeSuccessAndFailure(t *testing.T) {
	var seenPath atomic.Value
	var seenUA atomic.Value
	var keysMu sync.Mutex
	seenKeys := make(map[string]struct{})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath.Store(r.URL.RequestURI())
		seenUA.Store(r.Header.Get("User-Agent"))
		keysMu.Lock()
		seenKeys[r.Header.Get("Sec-WebSocket-Key")] = struct{}{}
		keysMu.Unlock()

		conn, rw, err := acceptTestWebSocket(w, r)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = readClientWSFrame(rw.Reader)
	}))
	defer srv.Close()

	var dialHits atomic.Int64
	relay := newLoopbackTLSRelay(t, srv, func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialHits.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	})
	wsURL := "wss://" + srv.Listener.Addr().String() + "/apiws"
	relay.SetCustomProbeURLForTest(wsURL)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ms, err := relay.Probe(ctx)
	if err != nil {
		t.Fatalf("Probe failed: %v", err)
	}
	if ms < 1 {
		t.Fatalf("expected Probe latency >= 1ms, got %d", ms)
	}
	if dialHits.Load() != 1 {
		t.Fatalf("expected custom DialFunc called once, got %d", dialHits.Load())
	}
	if got := seenPath.Load().(string); got != "/apiws" {
		t.Fatalf("expected /apiws request URI, got %q", got)
	}
	ua := seenUA.Load().(string)
	if !strings.Contains(ua, "Chrome/") {
		t.Fatalf("expected Chrome User-Agent, got %q", ua)
	}

	st := relay.Status()
	if !st.Ready || st.LastPingMs != ms || st.LastError != "" || st.ActiveConns != 0 {
		t.Fatalf("unexpected Status after Probe: %+v", st)
	}

	// Second probe should generate a fresh random Sec-WebSocket-Key.
	if _, err := relay.Probe(ctx); err != nil {
		t.Fatalf("second Probe failed: %v", err)
	}
	keysMu.Lock()
	keyCount := len(seenKeys)
	keysMu.Unlock()
	if keyCount != 2 {
		t.Fatalf("expected 2 distinct Sec-WebSocket-Key values, got %d", keyCount)
	}

	// Failure probe against rejecting HTTP endpoint sets Ready=false and LastError.
	badSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer badSrv.Close()

	badPool := x509.NewCertPool()
	badPool.AddCert(badSrv.Certificate())
	relay.SetRootCAsForTest(badPool)
	relay.SetCustomProbeURLForTest("wss://" + badSrv.Listener.Addr().String() + "/apiws")

	failMs, failErr := relay.Probe(ctx)
	if failErr == nil || failMs != 0 {
		t.Fatalf("expected Probe failure, got ms=%d err=%v", failMs, failErr)
	}
	st = relay.Status()
	if st.Ready || st.LastPingMs != 0 || st.LastError == "" {
		t.Fatalf("expected Ready=false and LastError after failed Probe, got %+v", st)
	}
}

func TestRelayDialAndRFC6455Framing(t *testing.T) {
	type observedFrame struct {
		opcode  byte
		masked  bool
		lenCode byte
		payload []byte
	}

	var mu sync.Mutex
	var dc4Frames []observedFrame
	var dc1Hits atomic.Int64
	var pongReceived atomic.Bool
	var closeReceived atomic.Bool
	closeDone := make(chan struct{})

	// DC4 test server validates initialHello, ping/pong, <126 / 126 / 127 framing, and close.
	dc4Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := acceptTestWebSocket(w, r)
		if err != nil {
			return
		}
		defer conn.Close()

		// 1. Read initialHello frame forwarded by Relay.Dial.
		initFrame, err := readClientWSFrame(rw.Reader)
		if err != nil {
			return
		}
		mu.Lock()
		dc4Frames = append(dc4Frames, observedFrame{
			opcode:  initFrame.opcode,
			masked:  initFrame.masked,
			lenCode: initFrame.lenCode,
			payload: initFrame.payload,
		})
		mu.Unlock()

		// 2. Send a server Ping (0x9) followed by a fragmented binary response (0x2 + 0x0).
		if err := writeServerWSFrame(rw.Writer, true, 0x09, []byte("ping-check")); err != nil {
			return
		}
		if err := rw.Writer.Flush(); err != nil {
			return
		}

		// Read until we see the Pong (0xA) and subsequent client data frames.
		for {
			f, err := readClientWSFrame(rw.Reader)
			if err != nil {
				return
			}
			switch f.opcode {
			case 0x0A:
				if string(f.payload) == "ping-check" {
					pongReceived.Store(true)
					// Send fragmented binary payload back so client tests continuation & partial read.
					_ = writeServerWSFrame(rw.Writer, false, 0x02, []byte("hello-"))
					_ = writeServerWSFrame(rw.Writer, true, 0x00, []byte("telegram-ws"))
					_ = rw.Writer.Flush()
				}
			case 0x02:
				mu.Lock()
				dc4Frames = append(dc4Frames, observedFrame{
					opcode:  f.opcode,
					masked:  f.masked,
					lenCode: f.lenCode,
					payload: f.payload,
				})
				mu.Unlock()
				// Echo payload back in a single server frame (tests 126 and 127 length parsing).
				if err := writeServerWSFrame(rw.Writer, true, 0x02, f.payload); err != nil {
					return
				}
				if err := rw.Writer.Flush(); err != nil {
					return
				}
			case 0x08:
				if f.masked {
					closeReceived.Store(true)
				}
				select {
				case <-closeDone:
				default:
					close(closeDone)
				}
				return
			}
		}
	}))
	defer dc4Srv.Close()

	// DC1 test server validates host-based fallback routing when initialHello is nil.
	dc1Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dc1Hits.Add(1)
		conn, rw, err := acceptTestWebSocket(w, r)
		if err != nil {
			return
		}
		defer conn.Close()
		f, err := readClientWSFrame(rw.Reader)
		if err != nil {
			return
		}
		_ = writeServerWSFrame(rw.Writer, true, 0x02, f.payload)
		_ = rw.Writer.Flush()
		_, _ = readClientWSFrame(rw.Reader)
	}))
	defer dc1Srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(dc4Srv.Certificate())
	pool.AddCert(dc1Srv.Certificate())

	relay := tgws.NewRelay(nil)
	relay.SetRootCAsForTest(pool)
	relay.SetEndpointMapForTest(map[int][]string{
		1: {"wss://" + dc1Srv.Listener.Addr().String() + "/apiws"},
		4: {"wss://" + dc4Srv.Listener.Addr().String() + "/apiws"},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Dial with obfuscated2 media DC -4 init packet -> must route to DC 4 and send init packet.
	initPkt := tgws.BuildTestObfuscated2Init(-4, tgws.TagIntermediate)
	wsConn, err := relay.Dial(ctx, "127.0.0.1:443", initPkt)
	if err != nil {
		t.Fatalf("Dial DC-4 failed: %v", err)
	}
	if wsConn.LocalAddr() == nil || wsConn.RemoteAddr() == nil {
		t.Fatalf("expected valid LocalAddr/RemoteAddr on wsConn")
	}
	if st := relay.Status(); st.ActiveConns != 1 || st.BytesUp != int64(len(initPkt)) {
		t.Fatalf("unexpected Status right after Dial: %+v", st)
	}

	// Reading triggers automatic Pong reply to server Ping and reads fragmented binary frames in 5-byte chunks.
	var received []byte
	smallBuf := make([]byte, 5)
	for len(received) < len("hello-telegram-ws") {
		n, rErr := wsConn.Read(smallBuf)
		if n > 0 {
			received = append(received, smallBuf[:n]...)
		}
		if rErr != nil {
			t.Fatalf("Read fragmented response failed: %v", rErr)
		}
	}
	if string(received) != "hello-telegram-ws" {
		t.Fatalf("got fragmented payload %q, want %q", string(received), "hello-telegram-ws")
	}
	if !pongReceived.Load() {
		t.Fatal("expected server to receive masked Pong reply to Ping")
	}

	// Test <126, 126 (16-bit), and 127 (64-bit) payload framing and round-trip.
	payloadSizes := []int{25, 1024, 70000}
	var expectedUp int64 = int64(len(initPkt))
	var expectedDown int64 = int64(len("hello-telegram-ws"))

	for _, sz := range payloadSizes {
		msg := make([]byte, sz)
		if _, err := io.ReadFull(rand.Reader, msg); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		orig := append([]byte(nil), msg...)

		n, wErr := wsConn.Write(msg)
		if wErr != nil || n != sz {
			t.Fatalf("Write(%d) failed: n=%d err=%v", sz, n, wErr)
		}
		if !bytes.Equal(msg, orig) {
			t.Fatalf("Write(%d) mutated caller slice in-place", sz)
		}

		echo := make([]byte, sz)
		if _, rErr := io.ReadFull(wsConn, echo); rErr != nil {
			t.Fatalf("ReadFull(%d) failed: %v", sz, rErr)
		}
		if sha256.Sum256(echo) != sha256.Sum256(orig) {
			t.Fatalf("echo mismatch for size %d", sz)
		}
		expectedUp += int64(sz)
		expectedDown += int64(sz)
	}

	// Verify wire frame headers on server side.
	mu.Lock()
	framesCopy := append([]observedFrame(nil), dc4Frames...)
	mu.Unlock()
	if len(framesCopy) != 4 {
		t.Fatalf("expected 4 binary frames on DC4 server, got %d", len(framesCopy))
	}
	wantLenCodes := []byte{64, 25, 126, 127}
	for i, f := range framesCopy {
		if f.opcode != 0x02 || !f.masked {
			t.Fatalf("frame %d: expected masked binary frame, got opcode=0x%x masked=%v", i, f.opcode, f.masked)
		}
		if f.lenCode != wantLenCodes[i] {
			t.Fatalf("frame %d: got lenCode=%d, want %d", i, f.lenCode, wantLenCodes[i])
		}
	}
	if !bytes.Equal(framesCopy[0].payload, initPkt) {
		t.Fatal("server did not receive exact initialHello bytes")
	}

	// Verify idempotent Close() decrements ActiveConns exactly once and sends masked Close frame.
	if err := wsConn.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := wsConn.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server to receive Close frame")
	}
	if !closeReceived.Load() {
		t.Fatal("expected server to receive masked Close frame")
	}

	st := relay.Status()
	if st.ActiveConns != 0 || st.BytesUp != expectedUp || st.BytesDown != expectedDown {
		t.Fatalf("unexpected Status after Close: %+v (want up=%d down=%d)", st, expectedUp, expectedDown)
	}

	// Verify fallback to MapTelegramHostToDC when initialHello is nil.
	dc1Conn, err := relay.Dial(ctx, "149.154.175.50:443", nil)
	if err != nil {
		t.Fatalf("Dial DC1 fallback failed: %v", err)
	}
	if _, err := dc1Conn.Write([]byte("dc1-fallback")); err != nil {
		t.Fatalf("dc1 Write failed: %v", err)
	}
	var dc1Buf [12]byte
	if _, err := io.ReadFull(dc1Conn, dc1Buf[:]); err != nil {
		t.Fatalf("dc1 ReadFull failed: %v", err)
	}
	if string(dc1Buf[:]) != "dc1-fallback" || dc1Hits.Load() != 1 {
		t.Fatalf("unexpected DC1 fallback result: buf=%q hits=%d", string(dc1Buf[:]), dc1Hits.Load())
	}
	_ = dc1Conn.Close()
}

func TestRelayHandleRelayConnBidirectionalAndZeroLeak(t *testing.T) {
	echoSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := acceptTestWebSocket(w, r)
		if err != nil {
			return
		}
		defer conn.Close()

		for {
			f, err := readClientWSFrame(rw.Reader)
			if err != nil {
				return
			}
			switch f.opcode {
			case 0x02:
				if err := writeServerWSFrame(rw.Writer, true, 0x02, f.payload); err != nil {
					return
				}
				if err := rw.Writer.Flush(); err != nil {
					return
				}
			case 0x08:
				_ = writeServerWSFrame(rw.Writer, true, 0x08, []byte{0x03, 0xe8})
				_ = rw.Writer.Flush()
				return
			}
		}
	}))
	defer echoSrv.Close()

	relay := newLoopbackTLSRelay(t, echoSrv, nil)
	relay.SetEndpointsForTest(map[int][]string{
		3: {"wss://" + echoSrv.Listener.Addr().String() + "/apiws"},
	})

	// Settle runtime goroutines before measuring baseline.
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	// 1. Normal bidirectional transfer followed by client close.
	c1, s1 := net.Pipe()
	initPkt := tgws.BuildTestObfuscated2Init(3, tgws.TagPaddedIntermediate)

	errCh := make(chan error, 1)
	go func() {
		errCh <- relay.HandleRelayConn(context.Background(), s1, "aurora.web.telegram.org:443", initPkt)
	}()

	// Server echoes initialHello back over the pipe.
	echoInit := make([]byte, len(initPkt))
	if _, err := io.ReadFull(c1, echoInit); err != nil {
		t.Fatalf("read echoed init failed: %v", err)
	}
	if !bytes.Equal(echoInit, initPkt) {
		t.Fatal("initial packet echo mismatch")
	}

	msg := []byte("bidirectional-mtproto-payload-test")
	if _, err := c1.Write(msg); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	echoMsg := make([]byte, len(msg))
	if _, err := io.ReadFull(c1, echoMsg); err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	if !bytes.Equal(echoMsg, msg) {
		t.Fatalf("got %q, want %q", echoMsg, msg)
	}

	_ = c1.Close()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("HandleRelayConn returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("HandleRelayConn hung after client close")
	}

	// 2. Sniff initial 64-byte obfuscated2 packet from clientConn when initial == nil and targetAddr is raw IP.
	cSniff, sSniff := net.Pipe()
	errChSniff := make(chan error, 1)
	go func() {
		errChSniff <- relay.HandleRelayConn(context.Background(), sSniff, "127.0.0.1:443", nil)
	}()
	if _, err := cSniff.Write(initPkt); err != nil {
		t.Fatalf("sniff write init failed: %v", err)
	}
	sniffEcho := make([]byte, len(initPkt))
	if _, err := io.ReadFull(cSniff, sniffEcho); err != nil {
		t.Fatalf("sniff read echoed init failed: %v", err)
	}
	if !bytes.Equal(sniffEcho, initPkt) {
		t.Fatal("sniffed initial packet echo mismatch")
	}
	_ = cSniff.Close()
	select {
	case err := <-errChSniff:
		if err != nil {
			t.Fatalf("HandleRelayConn sniff returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("HandleRelayConn sniff hung after client close")
	}

	// 3. Context cancellation mid-stream when client is idle.
	c2, s2 := net.Pipe()
	defer c2.Close()
	ctxCancel, cancel := context.WithCancel(context.Background())
	errCh2 := make(chan error, 1)
	go func() {
		errCh2 <- relay.HandleRelayConn(ctxCancel, s2, "aurora.web.telegram.org:443", initPkt)
	}()

	// Drain initialHello so tunnel is fully active, then cancel context.
	if _, err := io.ReadFull(c2, echoInit); err != nil {
		t.Fatalf("read second init failed: %v", err)
	}
	cancel()

	select {
	case err := <-errCh2:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("HandleRelayConn hung after context cancellation")
	}

	// Verify zero active connections and no goroutine leak.
	if st := relay.Status(); st.ActiveConns != 0 {
		t.Fatalf("expected ActiveConns=0, got %d", st.ActiveConns)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+2 {
		t.Fatalf("goroutine leak detected: before=%d after=%d", baseGoroutines, after)
	}
}

func TestRelayUTLSClientHelloFingerprint(t *testing.T) {
	// Capture the raw ClientHello emitted when rootCAs is nil (uTLS HelloChrome_Auto path).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	helloCh := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		helloCh <- append([]byte(nil), buf[:n]...)
	}()

	relay := tgws.NewRelay(func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	})
	relay.SetCustomProbeURLForTest("wss://kws2.web.telegram.org/apiws")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, probeErr := relay.Probe(ctx)
	if probeErr == nil {
		t.Fatal("expected probe against raw ClientHello capture socket to fail")
	}

	rawHello := <-helloCh
	if len(rawHello) < 64 || rawHello[0] != 0x16 || rawHello[5] != 0x01 {
		t.Fatalf("expected TLS ClientHello record, got prefix %x (len=%d)", rawHello[:min(16, len(rawHello))], len(rawHello))
	}
	if !bytes.Contains(rawHello, []byte("kws2.web.telegram.org")) {
		t.Fatal("expected SNI kws2.web.telegram.org in uTLS ClientHello")
	}
	if !bytes.Contains(rawHello, []byte("http/1.1")) {
		t.Fatal("expected ALPN http/1.1 in uTLS ClientHello")
	}
	if bytes.Contains(rawHello, []byte("\x02h2")) {
		t.Fatal("expected h2 ALPN to be omitted for HTTP/1.1 WebSocket upgrade")
	}
}

func TestRelayEndpointFallbackAndDeadlines(t *testing.T) {
	// First endpoint rejects upgrade; second endpoint accepts and echoes.
	badSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()

	goodSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := acceptTestWebSocket(w, r)
		if err != nil {
			return
		}
		defer conn.Close()
		f, err := readClientWSFrame(rw.Reader)
		if err != nil {
			return
		}
		_ = writeServerWSFrame(rw.Writer, true, 0x02, f.payload)
		_ = rw.Writer.Flush()
		// Keep connection open until client closes so SetReadDeadline timeout can be verified.
		_, _ = readClientWSFrame(rw.Reader)
	}))
	defer goodSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(badSrv.Certificate())
	pool.AddCert(goodSrv.Certificate())

	relay := tgws.NewRelay(nil)
	relay.SetRootCAsForTest(pool)
	relay.SetEndpointsForTest(map[int][]string{
		5: {
			"wss://" + badSrv.Listener.Addr().String() + "/apiws",
			"wss://" + goodSrv.Listener.Addr().String() + "/apiws",
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	initPkt := tgws.BuildTestObfuscated2Init(5, tgws.TagAbridged)
	conn, err := relay.Dial(ctx, "flora.web.telegram.org:443", initPkt)
	if err != nil {
		t.Fatalf("expected fallback to second DC5 endpoint to succeed, got %v", err)
	}
	defer conn.Close()

	got := make([]byte, len(initPkt))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echoed init failed: %v", err)
	}
	if !bytes.Equal(got, initPkt) {
		t.Fatal("fallback echoed init mismatch")
	}

	if err := conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline failed: %v", err)
	}
	var tmp [16]byte
	if _, err := conn.Read(tmp[:]); err == nil {
		t.Fatal("expected Read to time out after SetReadDeadline")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected timeout net.Error, got %v", err)
	}
}

func TestWebSocketUpgradeSecurityValidations(t *testing.T) {
	// Server returns 101 Switching Protocols with invalid Sec-WebSocket-Accept.
	badAcceptSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: invalid-digest\r\n\r\n")
		_ = rw.Flush()
	}))
	defer badAcceptSrv.Close()

	relay := newLoopbackTLSRelay(t, badAcceptSrv, nil)
	relay.SetCustomProbeURLForTest("wss://" + badAcceptSrv.Listener.Addr().String() + "/apiws")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := relay.Probe(ctx); err == nil || !strings.Contains(err.Error(), "Sec-WebSocket-Accept") {
		t.Fatalf("expected Sec-WebSocket-Accept validation error, got %v", err)
	}
}

func TestDialCandidateOrder_DirectEdgeIPBeforeDoHAndDNS(t *testing.T) {
	var dialedAddrs []string
	var mu sync.Mutex
	relay := tgws.NewRelay(func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialedAddrs = append(dialedAddrs, addr)
		mu.Unlock()
		return nil, errors.New("stop-after-capture")
	})
	relay.SetDNSResolver(func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("198.51.100.77")}, nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = relay.Probe(ctx)

	want := []string{
		"149.154.167.220:443",
		"198.51.100.77:443",
		"kws2.web.telegram.org:443",
		"149.154.167.220:443",
		"198.51.100.77:443",
		"kws2-1.web.telegram.org:443",
	}
	if len(dialedAddrs) != len(want) {
		t.Fatalf("dialedAddrs = %v, want %v", dialedAddrs, want)
	}
	for i := range want {
		if dialedAddrs[i] != want[i] {
			t.Fatalf("dialedAddrs[%d] = %q, want %q (all=%v)", i, dialedAddrs[i], want[i], dialedAddrs)
		}
	}
}
