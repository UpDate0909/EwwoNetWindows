package shadowsocks

import (
	"encoding/binary"
	"hash"
	"math/bits"
)

const (
	blake3BlockLen = 64
	blake3ChunkLen = 1024
	blake3OutLen   = 32

	blake3FlagChunkStart        uint32 = 1 << 0
	blake3FlagChunkEnd          uint32 = 1 << 1
	blake3FlagParent            uint32 = 1 << 2
	blake3FlagRoot              uint32 = 1 << 3
	blake3FlagKeyedHash         uint32 = 1 << 4
	blake3FlagDeriveKeyContext  uint32 = 1 << 5
	blake3FlagDeriveKeyMaterial uint32 = 1 << 6
)

var blake3IV = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var blake3MsgPermutation = [16]uint8{
	2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
}

func blake3G(state *[16]uint32, a, b, c, d int, mx, my uint32) {
	state[a] = state[a] + state[b] + mx
	state[d] = bits.RotateLeft32(state[d]^state[a], -16)
	state[c] = state[c] + state[d]
	state[b] = bits.RotateLeft32(state[b]^state[c], -12)
	state[a] = state[a] + state[b] + my
	state[d] = bits.RotateLeft32(state[d]^state[a], -8)
	state[c] = state[c] + state[d]
	state[b] = bits.RotateLeft32(state[b]^state[c], -7)
}

func blake3Round(state *[16]uint32, m *[16]uint32) {
	// Columns
	blake3G(state, 0, 4, 8, 12, m[0], m[1])
	blake3G(state, 1, 5, 9, 13, m[2], m[3])
	blake3G(state, 2, 6, 10, 14, m[4], m[5])
	blake3G(state, 3, 7, 11, 15, m[6], m[7])
	// Diagonals
	blake3G(state, 0, 5, 10, 15, m[8], m[9])
	blake3G(state, 1, 6, 11, 12, m[10], m[11])
	blake3G(state, 2, 7, 8, 13, m[12], m[13])
	blake3G(state, 3, 4, 9, 14, m[14], m[15])
}

func blake3Permute(m *[16]uint32) {
	var next [16]uint32
	for i := 0; i < 16; i++ {
		next[i] = m[blake3MsgPermutation[i]]
	}
	*m = next
}

func blake3Compress(cv [8]uint32, blockWords [16]uint32, counter uint64, blockLen, flags uint32) [16]uint32 {
	m := blockWords
	state := [16]uint32{
		cv[0], cv[1], cv[2], cv[3],
		cv[4], cv[5], cv[6], cv[7],
		blake3IV[0], blake3IV[1], blake3IV[2], blake3IV[3],
		uint32(counter), uint32(counter >> 32), blockLen, flags,
	}
	for round := 0; round < 7; round++ {
		blake3Round(&state, &m)
		if round < 6 {
			blake3Permute(&m)
		}
	}
	for i := 0; i < 8; i++ {
		state[i] ^= state[i+8]
		state[i+8] ^= cv[i]
	}
	return state
}

func blake3WordsFromBytes8(b []byte) [8]uint32 {
	var words [8]uint32
	for i := 0; i < 8; i++ {
		words[i] = binary.LittleEndian.Uint32(b[4*i : 4*i+4])
	}
	return words
}

func blake3WordsFromBlock(block *[blake3BlockLen]byte) [16]uint32 {
	var words [16]uint32
	for i := 0; i < 16; i++ {
		words[i] = binary.LittleEndian.Uint32(block[4*i : 4*i+4])
	}
	return words
}

type blake3Output struct {
	inputCV    [8]uint32
	blockWords [16]uint32
	counter    uint64
	blockLen   uint32
	flags      uint32
}

func (o blake3Output) chainingValue() [8]uint32 {
	out := blake3Compress(o.inputCV, o.blockWords, o.counter, o.blockLen, o.flags)
	var cv [8]uint32
	copy(cv[:], out[:8])
	return cv
}

func (o blake3Output) rootBytes(out []byte) {
	var blockBuf [blake3BlockLen]byte
	for outCounter := uint64(0); len(out) > 0; outCounter++ {
		words := blake3Compress(o.inputCV, o.blockWords, outCounter, o.blockLen, o.flags|blake3FlagRoot)
		for i := 0; i < 16; i++ {
			binary.LittleEndian.PutUint32(blockBuf[4*i:4*i+4], words[i])
		}
		n := copy(out, blockBuf[:])
		out = out[n:]
	}
}

func blake3ParentOutput(leftCV, rightCV, keyWords [8]uint32, flags uint32) blake3Output {
	var blockWords [16]uint32
	copy(blockWords[:8], leftCV[:])
	copy(blockWords[8:], rightCV[:])
	return blake3Output{
		inputCV:    keyWords,
		blockWords: blockWords,
		counter:    0,
		blockLen:   blake3BlockLen,
		flags:      flags | blake3FlagParent,
	}
}

type blake3ChunkState struct {
	cv               [8]uint32
	chunkCounter     uint64
	buf              [blake3BlockLen]byte
	bufLen           uint8
	blocksCompressed uint8
	flags            uint32
}

func newBlake3ChunkState(keyWords [8]uint32, chunkCounter uint64, flags uint32) blake3ChunkState {
	return blake3ChunkState{
		cv:           keyWords,
		chunkCounter: chunkCounter,
		flags:        flags,
	}
}

func (c *blake3ChunkState) len() int {
	return int(c.blocksCompressed)*blake3BlockLen + int(c.bufLen)
}

func (c *blake3ChunkState) startFlag() uint32 {
	if c.blocksCompressed == 0 {
		return blake3FlagChunkStart
	}
	return 0
}

func (c *blake3ChunkState) update(input []byte) {
	for len(input) > 0 {
		if c.bufLen == blake3BlockLen {
			words := blake3WordsFromBlock(&c.buf)
			out := blake3Compress(c.cv, words, c.chunkCounter, blake3BlockLen, c.flags|c.startFlag())
			copy(c.cv[:], out[:8])
			c.blocksCompressed++
			c.buf = [blake3BlockLen]byte{}
			c.bufLen = 0
		}
		take := blake3BlockLen - int(c.bufLen)
		if take > len(input) {
			take = len(input)
		}
		copy(c.buf[c.bufLen:], input[:take])
		c.bufLen += uint8(take)
		input = input[take:]
	}
}

func (c *blake3ChunkState) output() blake3Output {
	return blake3Output{
		inputCV:    c.cv,
		blockWords: blake3WordsFromBlock(&c.buf),
		counter:    c.chunkCounter,
		blockLen:   uint32(c.bufLen),
		flags:      c.flags | c.startFlag() | blake3FlagChunkEnd,
	}
}

type blake3Hasher struct {
	chunk    blake3ChunkState
	keyWords [8]uint32
	cvStack  [][8]uint32
	flags    uint32
}

func newBlake3Hasher(keyWords [8]uint32, flags uint32) *blake3Hasher {
	return &blake3Hasher{
		chunk:    newBlake3ChunkState(keyWords, 0, flags),
		keyWords: keyWords,
		cvStack:  make([][8]uint32, 0, 54),
		flags:    flags,
	}
}

// NewBLAKE3 returns a new hash.Hash computing standard BLAKE3-256 digests.
func NewBLAKE3() hash.Hash {
	return newBlake3Hasher(blake3IV, 0)
}

func (h *blake3Hasher) Size() int      { return blake3OutLen }
func (h *blake3Hasher) BlockSize() int { return blake3BlockLen }

func (h *blake3Hasher) Reset() {
	h.chunk = newBlake3ChunkState(h.keyWords, 0, h.flags)
	h.cvStack = h.cvStack[:0]
}

func (h *blake3Hasher) addChunkChainingValue(newCV [8]uint32, totalChunks uint64) {
	for totalChunks&1 == 0 {
		leftCV := h.cvStack[len(h.cvStack)-1]
		h.cvStack = h.cvStack[:len(h.cvStack)-1]
		newCV = blake3ParentOutput(leftCV, newCV, h.keyWords, h.flags).chainingValue()
		totalChunks >>= 1
	}
	h.cvStack = append(h.cvStack, newCV)
}

func (h *blake3Hasher) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if h.chunk.len() == blake3ChunkLen {
			chunkCV := h.chunk.output().chainingValue()
			totalChunks := h.chunk.chunkCounter + 1
			h.addChunkChainingValue(chunkCV, totalChunks)
			h.chunk = newBlake3ChunkState(h.keyWords, totalChunks, h.flags)
		}
		want := blake3ChunkLen - h.chunk.len()
		if want > len(p) {
			want = len(p)
		}
		h.chunk.update(p[:want])
		p = p[want:]
	}
	return n, nil
}

func (h *blake3Hasher) rootOutput() blake3Output {
	out := h.chunk.output()
	for i := len(h.cvStack) - 1; i >= 0; i-- {
		out = blake3ParentOutput(h.cvStack[i], out.chainingValue(), h.keyWords, h.flags)
	}
	return out
}

func (h *blake3Hasher) Sum(b []byte) []byte {
	var digest [blake3OutLen]byte
	h.rootOutput().rootBytes(digest[:])
	return append(b, digest[:]...)
}

func (h *blake3Hasher) finalizeXOF(outLen int) []byte {
	if outLen <= 0 {
		return []byte{}
	}
	out := make([]byte, outLen)
	h.rootOutput().rootBytes(out)
	return out
}

// BLAKE3Sum256 computes the 32-byte BLAKE3 hash of data.
func BLAKE3Sum256(data []byte) [32]byte {
	h := newBlake3Hasher(blake3IV, 0)
	_, _ = h.Write(data)
	var out [32]byte
	h.rootOutput().rootBytes(out[:])
	return out
}

// BLAKE3KeyedHash computes a keyed BLAKE3 MAC of length outLen using a 32-byte key.
func BLAKE3KeyedHash(key [32]byte, data []byte, outLen int) []byte {
	h := newBlake3Hasher(blake3WordsFromBytes8(key[:]), blake3FlagKeyedHash)
	_, _ = h.Write(data)
	return h.finalizeXOF(outLen)
}

// BLAKE3DeriveKey derives outLen bytes using BLAKE3 key derivation mode with contextStr and keyMaterial.
func BLAKE3DeriveKey(contextStr string, keyMaterial []byte, outLen int) []byte {
	if outLen <= 0 {
		return []byte{}
	}
	ctxHasher := newBlake3Hasher(blake3IV, blake3FlagDeriveKeyContext)
	_, _ = ctxHasher.Write([]byte(contextStr))
	var ctxKey [32]byte
	ctxHasher.rootOutput().rootBytes(ctxKey[:])

	matHasher := newBlake3Hasher(blake3WordsFromBytes8(ctxKey[:]), blake3FlagDeriveKeyMaterial)
	_, _ = matHasher.Write(keyMaterial)
	return matHasher.finalizeXOF(outLen)
}
