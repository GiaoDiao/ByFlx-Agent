package protocol

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/zeebo/blake3"
)

const ChunkSize = 64 * 1024 // 64KB deterministic chunks for O(1) server sample verification

// ChunkCount returns the total number of 64KB chunks (including any partial final chunk) for totalBytes.
func ChunkCount(totalBytes uint64) uint32 {
	if totalBytes == 0 {
		return 0
	}
	return uint32((totalBytes + ChunkSize - 1) / ChunkSize)
}

// ChunkLength returns the exact byte length of chunk idx for totalBytes.
func ChunkLength(totalBytes uint64, idx uint32) int {
	start := uint64(idx) * ChunkSize
	if start >= totalBytes {
		return 0
	}
	rem := totalBytes - start
	if rem >= ChunkSize {
		return ChunkSize
	}
	return int(rem)
}

// FillDeterministicChunk fills dst with BLAKE3-XOF("FLUXNET_STREAM_V1" || Seed || TaskID || uint32_BE(chunkIdx)).
// Allows both Sender A (streaming sequentially) and Backend Verifier (O(1) jumping to SampleChunks)
// to derive identical deterministic random bytes with zero disk I/O.
func FillDeterministicChunk(dst []byte, seed []byte, taskID string, chunkIdx uint32) {
	h := blake3.New()
	_, _ = h.Write([]byte("FLUXNET_STREAM_V1"))
	_, _ = h.Write(seed)
	hexID := taskID
	if len(taskID) == 36 && taskID[8] == '-' && taskID[13] == '-' && taskID[18] == '-' && taskID[23] == '-' {
		hexID = strings.ReplaceAll(taskID, "-", "")
	}
	var rawID [16]byte
	if len(hexID) == 32 {
		if _, err := hex.Decode(rawID[:], []byte(hexID)); err == nil {
			taskID = string(rawID[:])
		}
	}
	_, _ = h.Write([]byte(taskID))
	var idxBuf [4]byte
	binary.BigEndian.PutUint32(idxBuf[:], chunkIdx)
	_, _ = h.Write(idxBuf[:])
	xof := h.Digest()
	_, _ = io.ReadFull(xof, dst)
}

// ComputeExpectedSampleHash computes the exact expected BLAKE3 sample hash for the selected chunk indices
// in O(len(sampleChunks)) time (~0.2ms for 4 chunks = 256KB) without ever touching the full stream!
func ComputeExpectedSampleHash(seed []byte, taskID string, totalBytes uint64, sampleChunks []uint32) [32]byte {
	sorted := make([]uint32, len(sampleChunks))
	copy(sorted, sampleChunks)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	h := blake3.New()
	buf := make([]byte, ChunkSize)
	for _, idx := range sorted {
		n := ChunkLength(totalBytes, idx)
		if n <= 0 {
			continue
		}
		FillDeterministicChunk(buf[:n], seed, taskID, idx)
		_, _ = h.Write(buf[:n])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// PickSampleChunks chooses up to 4 sorted distinct chunk indices (always including first & last chunk).
func PickSampleChunks(totalBytes uint64, rng func(n int) int) []uint32 {
	cnt := ChunkCount(totalBytes)
	if cnt == 0 {
		return nil
	}
	if cnt <= 4 {
		res := make([]uint32, cnt)
		for i := uint32(0); i < cnt; i++ {
			res[i] = i
		}
		return res
	}
	seen := map[uint32]bool{0: true, cnt - 1: true}
	for len(seen) < 4 {
		pick := uint32(1 + rng(int(cnt-2)))
		seen[pick] = true
	}
	res := make([]uint32, 0, len(seen))
	for k := range seen {
		res = append(res, k)
	}
	sort.Slice(res, func(i, j int) bool { return res[i] < res[j] })
	return res
}

// StreamHasher incrementally computes both FullHash and SampleHash as bytes arrive or are sent.
type StreamHasher struct {
	totalBytes   uint64
	sampleSet    map[uint32]bool
	fullHasher   *blake3.Hasher
	sampleHasher *blake3.Hasher
	bytesSeen    uint64
	curChunkIdx  uint32
	curChunkOff  int
}

// NewStreamHasher initializes a streaming full + sampled chunk hasher.
func NewStreamHasher(totalBytes uint64, sampleChunks []uint32) *StreamHasher {
	set := make(map[uint32]bool, len(sampleChunks))
	for _, c := range sampleChunks {
		set[c] = true
	}
	return &StreamHasher{
		totalBytes:   totalBytes,
		sampleSet:    set,
		fullHasher:   blake3.New(),
		sampleHasher: blake3.New(),
	}
}

// Write processes incoming/outgoing stream bytes cleanly across arbitrary TCP read boundaries.
func (s *StreamHasher) Write(p []byte) (int, error) {
	if s.bytesSeen+uint64(len(p)) > s.totalBytes {
		return 0, fmt.Errorf("stream exceeded totalBytes (%d)", s.totalBytes)
	}
	_, _ = s.fullHasher.Write(p)

	rem := p
	for len(rem) > 0 {
		chunkCap := ChunkLength(s.totalBytes, s.curChunkIdx)
		space := chunkCap - s.curChunkOff
		take := len(rem)
		if take > space {
			take = space
		}
		if s.sampleSet[s.curChunkIdx] {
			_, _ = s.sampleHasher.Write(rem[:take])
		}
		rem = rem[take:]
		s.curChunkOff += take
		s.bytesSeen += uint64(take)
		if s.curChunkOff == chunkCap {
			s.curChunkIdx++
			s.curChunkOff = 0
		}
	}
	return len(p), nil
}

// Finalize returns (sampleHash, fullHash) once all totalBytes have been processed.
func (s *StreamHasher) Finalize() ([32]byte, [32]byte, error) {
	var sh, fh [32]byte
	if s.bytesSeen != s.totalBytes {
		return sh, fh, fmt.Errorf("incomplete stream: got %d / %d bytes", s.bytesSeen, s.totalBytes)
	}
	copy(sh[:], s.sampleHasher.Sum(nil))
	copy(fh[:], s.fullHasher.Sum(nil))
	return sh, fh, nil
}

// DecodeHash32 decodes a 64-char hex string into a [32]byte array.
func DecodeHash32(h string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("invalid 32-byte hex hash")
	}
	copy(out[:], b)
	return out, nil
}
