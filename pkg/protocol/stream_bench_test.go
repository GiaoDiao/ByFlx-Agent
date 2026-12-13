package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/zeebo/blake3"
)

func legacyChunk(dst, seed []byte, id string, index uint32) {
	h := blake3.New()
	_, _ = h.WriteString("FLUXNET_STREAM_V1")
	_, _ = h.Write(seed)
	var rawID [16]byte
	_, _ = hex.Decode(rawID[:], []byte(id))
	_, _ = h.Write(rawID[:])
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], index)
	_, _ = h.Write(n[:])
	_, _ = h.Digest().Read(dst)
}

const benchTaskID = "0123456789abcdef0123456789abcdef"

func TestChunkGeneratorPreservesPayload(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	for _, id := range []string{benchTaskID, "01234567-89ab-cdef-0123-456789abcdef"} {
		fill := prepareChunkBenchmark(seed, id)
		for _, index := range []uint32{0, 1, 1234} {
			for _, length := range []int{1, 129, ChunkSize} {
				got, want := make([]byte, length), make([]byte, length)
				fill(got, index)
				legacyChunk(want, seed, benchTaskID, index)
				if !bytes.Equal(got, want) {
					t.Fatalf("chunk %d of length %d changed for ID %s", index, length, id)
				}
			}
		}
	}
}

func BenchmarkChunkGeneration(b *testing.B) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	buf := make([]byte, ChunkSize)
	b.Run("per_chunk", func(b *testing.B) {
		b.SetBytes(ChunkSize)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			FillDeterministicChunk(buf, seed, benchTaskID, uint32(i))
		}
	})
	b.Run("task_prefix", func(b *testing.B) {
		fill := prepareChunkBenchmark(seed, benchTaskID)
		b.SetBytes(ChunkSize)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			fill(buf, uint32(i))
		}
	})
}

// Candidate only. Keep the wire algorithm and production path until a reproducible gain is measured.
func prepareChunkBenchmark(seed []byte, id string) func([]byte, uint32) {
	prefix := append([]byte("FLUXNET_STREAM_V1"), seed...)
	rawID, _ := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	prefix = append(prefix, rawID...)
	return func(dst []byte, index uint32) {
		h := blake3.New()
		_, _ = h.Write(prefix)
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], index)
		_, _ = h.Write(n[:])
		_, _ = h.Digest().Read(dst)
	}
}
