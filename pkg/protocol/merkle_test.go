package protocol

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/zeebo/blake3"
)

func TestMerkleProof(t *testing.T) {
	var hashes [5][32]byte
	for i := range hashes {
		hashes[i][0] = byte(i + 1)
	}
	if root := ComputeMerkleRootFromHashes(nil); root != blake3.Sum256([]byte{0x02}) {
		t.Fatal("wrong empty root")
	}
	for size := range hashes {
		leaves := hashes[:size+1]
		root := ComputeMerkleRootFromHashes(leaves)
		for i, hash := range leaves {
			proof, err := ComputeMerkleProof(leaves, i)
			if err != nil || proof == nil || !VerifyMerkleProof(hash, i, proof, root) {
				t.Fatalf("size %d leaf %d invalid proof %v (%v)", len(leaves), i, proof, err)
			}
			tampered := hash
			tampered[0] ^= 0xff
			badRoot := root
			badRoot[0] ^= 0xff
			if VerifyMerkleProof(tampered, i, proof, root) ||
				VerifyMerkleProof(hash, i, proof, badRoot) ||
				VerifyMerkleProof(hash, i+(1<<len(proof)), proof, root) ||
				VerifyMerkleProof(hash, -1, proof, root) {
				t.Fatal("accepted a tampered hash, root or index")
			}
			if len(proof) > 0 {
				badProof := append([]string(nil), proof...)
				badProof[0] = strings.Repeat("00", 32)
				if VerifyMerkleProof(hash, i, badProof, root) ||
					VerifyMerkleProof(hash, i, proof[:len(proof)-1], root) {
					t.Fatal("accepted a tampered or truncated path")
				}
				for _, malformed := range []string{"abc", strings.Repeat("gg", 32), strings.Repeat("00", 33)} {
					badProof[0] = malformed
					if VerifyMerkleProof(hash, i, badProof, root) {
						t.Fatal("accepted a malformed sibling")
					}
				}
			}
		}
	}
	leaf := blake3.Sum256(append([]byte{0}, hashes[2][:]...))
	proof, err := ComputeMerkleProof(hashes[:3], 2)
	if err != nil || len(proof) != 2 || proof[0] != hex.EncodeToString(leaf[:]) {
		t.Fatalf("odd tail was not duplicated: %v (%v)", proof, err)
	}
	left := blake3.Sum256(append([]byte{0}, hashes[0][:]...))
	right := blake3.Sum256(append([]byte{0}, hashes[1][:]...))
	first := blake3.Sum256(append(append([]byte{1}, left[:]...), right[:]...))
	second := blake3.Sum256(append(append([]byte{1}, leaf[:]...), leaf[:]...))
	expected := blake3.Sum256(append(append([]byte{1}, first[:]...), second[:]...))
	if expected != ComputeMerkleRootFromHashes(hashes[:3]) || VerifyMerkleProof(hashes[0], 1, mustProof(t, hashes[:3], 0), expected) {
		t.Fatal("domain separation or index order is incorrect")
	}
	for _, i := range []int{-1, len(hashes)} {
		if _, err := ComputeMerkleProof(hashes[:], i); err == nil {
			t.Fatalf("accepted invalid index %d", i)
		}
	}
	if _, err := ComputeMerkleProof(nil, 0); err == nil {
		t.Fatal("accepted an empty tree")
	}
}

func mustProof(t *testing.T, hashes [][32]byte, i int) []string {
	t.Helper()
	proof, err := ComputeMerkleProof(hashes, i)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}
