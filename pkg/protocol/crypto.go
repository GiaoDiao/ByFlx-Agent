package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/zeebo/blake3"
	"golang.org/x/text/unicode/norm"
)

const (
	SignDomainTX       = "FLUXNET_TX_V1"
	SignDomainToken    = "FLUXNET_TOKEN_V1"
	SignDomainReceipt  = "FLUXNET_RECEIPT_V1"
	SignDomainBlock    = "FLUXNET_BLOCK_V1"
	SignDomainGraffiti = "FLUXNET_GRAFFITI_V1"
)

// DeriveNodeID computes the deterministic 32-char hex anonymous NodeID from an Ed25519 public key.
func DeriveNodeID(pub ed25519.PublicKey) string {
	sum := blake3.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// GenerateKeyPair creates a fresh Ed25519 keypair and derives its NodeID.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	return pub, priv, DeriveNodeID(pub), nil
}

// NewUUIDv7 generates an RFC 9562 UUIDv7 as a 32-char lowercase hex string (16 raw bytes).
// The first 48 bits carry the UTC Unix millisecond timestamp for sequential B-tree writes and partition pruning.
func NewUUIDv7() string {
	return NewUUIDv7At(time.Now().UTC())
}

// NewUUIDv7At generates a UUIDv7 for a specific UTC timestamp.
func NewUUIDv7At(t time.Time) string {
	var b [16]byte
	ms := uint64(t.UTC().UnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	_, _ = rand.Read(b[6:])
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return hex.EncodeToString(b[:])
}

// UUIDv7Timestamp extracts the UTC creation timestamp from a 32-char hex UUIDv7.
func UUIDv7Timestamp(idHex string) (time.Time, error) {
	b, err := hex.DecodeString(idHex)
	if err != nil || len(b) != 16 {
		return time.Time{}, errors.New("invalid uuidv7 hex")
	}
	ms := (uint64(b[0]) << 40) |
		(uint64(b[1]) << 32) |
		(uint64(b[2]) << 24) |
		(uint64(b[3]) << 16) |
		(uint64(b[4]) << 8) |
		uint64(b[5])
	return time.UnixMilli(int64(ms)).UTC(), nil
}

// U128BE encodes a non-negative big.Int into a fixed 16-byte unsigned big-endian array.
func U128BE(v *big.Int) ([16]byte, error) {
	var out [16]byte
	if v == nil || v.Sign() == 0 {
		return out, nil
	}
	if v.Sign() < 0 {
		return out, errors.New("u128 cannot be negative")
	}
	b := v.Bytes()
	if len(b) > 16 {
		return out, errors.New("u128 overflow")
	}
	copy(out[16-len(b):], b)
	return out, nil
}

// VarUIntBE encodes a non-negative arbitrary-precision big.Int as U16BE(byte_len) || big_endian_bytes.
// Canonical without leading zeros: 0 encodes as 0x0000 (2 bytes). Supports integers up to 2^524280 - 1.
func VarUIntBE(v *big.Int) ([]byte, error) {
	if v == nil || v.Sign() == 0 {
		return []byte{0x00, 0x00}, nil
	}
	if v.Sign() < 0 {
		return nil, errors.New("varuint cannot be negative")
	}
	b := v.Bytes()
	if len(b) > 0xFFFF {
		return nil, errors.New("varuint byte length exceeds uint16")
	}
	out := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(out[:2], uint16(len(b)))
	copy(out[2:], b)
	return out, nil
}

// CanonicalTxPayloadA constructs the exact binary signing payload for Sender A:
// "FLUXNET_TX_V1" || TaskID(16B) || SenderNodeID(16B) || ReceiverNodeID(16B) || uint64_BE(TotalBytes) || SampleHash(32B) || FullHash(32B)
func CanonicalTxPayloadA(taskID, senderNodeID, receiverNodeID string, totalBytes uint64, sampleHash, fullHash [32]byte) ([]byte, error) {
	tBytes, err := hex.DecodeString(taskID)
	if err != nil || len(tBytes) != 16 {
		return nil, fmt.Errorf("invalid taskID hex (need 32 chars): %w", err)
	}
	sBytes, err := hex.DecodeString(senderNodeID)
	if err != nil || len(sBytes) != 16 {
		return nil, fmt.Errorf("invalid senderNodeID hex (need 32 chars): %w", err)
	}
	rBytes, err := hex.DecodeString(receiverNodeID)
	if err != nil || len(rBytes) != 16 {
		return nil, fmt.Errorf("invalid receiverNodeID hex (need 32 chars): %w", err)
	}

	buf := make([]byte, 0, len(SignDomainTX)+16+16+16+8+32+32)
	buf = append(buf, []byte(SignDomainTX)...)
	buf = append(buf, tBytes...)
	buf = append(buf, sBytes...)
	buf = append(buf, rBytes...)
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], totalBytes)
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, sampleHash[:]...)
	buf = append(buf, fullHash[:]...)
	return buf, nil
}

// SignReceiptA signs the canonical transaction payload using Sender A's private key.
func SignReceiptA(privA ed25519.PrivateKey, taskID, senderNodeID, receiverNodeID string, totalBytes uint64, sampleHash, fullHash [32]byte) ([]byte, error) {
	payload, err := CanonicalTxPayloadA(taskID, senderNodeID, receiverNodeID, totalBytes, sampleHash, fullHash)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(privA, payload), nil
}

// VerifyReceiptA verifies Sender A's signature against PubKey A.
func VerifyReceiptA(pubA ed25519.PublicKey, sigA []byte, taskID, senderNodeID, receiverNodeID string, totalBytes uint64, sampleHash, fullHash [32]byte) bool {
	if len(pubA) != ed25519.PublicKeySize || len(sigA) != ed25519.SignatureSize {
		return false
	}
	payload, err := CanonicalTxPayloadA(taskID, senderNodeID, receiverNodeID, totalBytes, sampleHash, fullHash)
	if err != nil {
		return false
	}
	return ed25519.Verify(pubA, payload, sigA)
}

// SignReceiptB signs (CanonicalTxPayloadA || SigA) using Receiver B's private key.
func SignReceiptB(privB ed25519.PrivateKey, sigA []byte, taskID, senderNodeID, receiverNodeID string, totalBytes uint64, sampleHash, fullHash [32]byte) ([]byte, error) {
	if len(sigA) != ed25519.SignatureSize {
		return nil, errors.New("invalid sigA length")
	}
	payloadA, err := CanonicalTxPayloadA(taskID, senderNodeID, receiverNodeID, totalBytes, sampleHash, fullHash)
	if err != nil {
		return nil, err
	}
	payloadB := append(payloadA, sigA...)
	return ed25519.Sign(privB, payloadB), nil
}

// VerifyDualReceipt verifies both SigA (Sender) and SigB (Receiver).
func VerifyDualReceipt(pubA, pubB ed25519.PublicKey, sigA, sigB []byte, taskID, senderNodeID, receiverNodeID string, totalBytes uint64, sampleHash, fullHash [32]byte) bool {
	if len(pubA) != ed25519.PublicKeySize || len(pubB) != ed25519.PublicKeySize ||
		len(sigA) != ed25519.SignatureSize || len(sigB) != ed25519.SignatureSize {
		return false
	}
	payloadA, err := CanonicalTxPayloadA(taskID, senderNodeID, receiverNodeID, totalBytes, sampleHash, fullHash)
	if err != nil {
		return false
	}
	if !ed25519.Verify(pubA, payloadA, sigA) {
		return false
	}
	payloadB := append(payloadA, sigA...)
	return ed25519.Verify(pubB, payloadB, sigB)
}

// ComputeReceiptHash calculates BLAKE3("FLUXNET_RECEIPT_V1" || Payload || SigA || SigB || VarUIntBE(senderReward) || VarUIntBE(receiverReward)).
func ComputeReceiptHash(taskID, senderNodeID, receiverNodeID string, totalBytes uint64, sampleHash, fullHash [32]byte, sigA, sigB []byte, senderReward, receiverReward *big.Int) ([32]byte, error) {
	var zero [32]byte
	payload, err := CanonicalTxPayloadA(taskID, senderNodeID, receiverNodeID, totalBytes, sampleHash, fullHash)
	if err != nil {
		return zero, err
	}
	sRew, err := VarUIntBE(senderReward)
	if err != nil {
		return zero, err
	}
	rRew, err := VarUIntBE(receiverReward)
	if err != nil {
		return zero, err
	}
	h := blake3.New()
	_, _ = h.Write([]byte(SignDomainReceipt))
	_, _ = h.Write(payload)
	_, _ = h.Write(sigA)
	_, _ = h.Write(sigB)
	_, _ = h.Write(sRew)
	_, _ = h.Write(rRew)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ComputeMerkleRootFromHashes computes domain-separated BLAKE3 Merkle Root per §4.2:
// Leaf = BLAKE3(0x00 || receiptHash), Internal = BLAKE3(0x01 || left || right), Empty = BLAKE3(0x02).
func ComputeMerkleRootFromHashes(hashes [][32]byte) [32]byte {
	if len(hashes) == 0 {
		return blake3.Sum256([]byte{0x02})
	}
	layer := merkleLeaves(hashes)
	for len(layer) > 1 {
		layer = merkleParents(layer)
	}
	return layer[0]
}

// ComputeMerkleProof returns the sibling hashes in order from leaf to root.
func ComputeMerkleProof(hashes [][32]byte, leafIndex int) ([]string, error) {
	if leafIndex < 0 || leafIndex >= len(hashes) {
		return nil, errors.New("merkle leaf index out of range")
	}
	proof := make([]string, 0)
	layer := merkleLeaves(hashes)
	for len(layer) > 1 {
		sibling := leafIndex ^ 1
		if sibling >= len(layer) {
			sibling = leafIndex
		}
		proof = append(proof, hex.EncodeToString(layer[sibling][:]))
		layer = merkleParents(layer)
		leafIndex /= 2
	}
	return proof, nil
}

// VerifyMerkleProof verifies a receipt hash and its position against a block root.
func VerifyMerkleProof(receiptHash [32]byte, leafIndex int, proofHex []string, root [32]byte) bool {
	if leafIndex < 0 {
		return false
	}
	hash := merkleLeaf(receiptHash)
	for _, encoded := range proofHex {
		var sibling [32]byte
		if len(encoded) != 64 {
			return false
		}
		if _, err := hex.Decode(sibling[:], []byte(encoded)); err != nil {
			return false
		}
		if leafIndex%2 == 0 {
			hash = merkleParent(hash, sibling)
		} else {
			hash = merkleParent(sibling, hash)
		}
		leafIndex /= 2
	}
	return leafIndex == 0 && hash == root
}

func merkleLeaf(hash [32]byte) [32]byte {
	var leaf [33]byte
	copy(leaf[1:], hash[:])
	return blake3.Sum256(leaf[:])
}

func merkleLeaves(hashes [][32]byte) [][32]byte {
	layer := make([][32]byte, len(hashes))
	for i, hash := range hashes {
		layer[i] = merkleLeaf(hash)
	}
	return layer
}

func merkleParents(layer [][32]byte) [][32]byte {
	next := make([][32]byte, (len(layer)+1)/2)
	for i := range next {
		next[i] = merkleParent(layer[i*2], layer[min(i*2+1, len(layer)-1)])
	}
	return next
}

func merkleParent(left, right [32]byte) [32]byte {
	var combined [65]byte
	combined[0] = 0x01
	copy(combined[1:33], left[:])
	copy(combined[33:], right[:])
	return blake3.Sum256(combined[:])
}

// ComputeGraffitiCommitment calculates BLAKE3("FLUXNET_GRAFFITI_V1" || nonce[32] || UTF8(message)), or 32 zero bytes if empty.
func ComputeGraffitiCommitment(nonce [32]byte, message string) [32]byte {
	if message == "" {
		return [32]byte{}
	}
	h := blake3.New()
	_, _ = h.Write([]byte(SignDomainGraffiti))
	_, _ = h.Write(nonce[:])
	_, _ = h.Write([]byte(norm.NFC.String(message)))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ComputeBlockHash calculates BLAKE3("FLUXNET_BLOCK_V1" || U64BE(height) || prevHash[32] || merkleRoot[32] || graffitiCommitment[32] || U64BE(periodEndMs) || U64BE(txCount) || U64BE(totalBytes) || VarUIntBE(totalReward)).
func ComputeBlockHash(height uint64, prevHash, merkleRoot, graffitiCommitment [32]byte, periodEndUnixMs, txCount, totalBytes uint64, totalReward *big.Int) ([32]byte, error) {
	var zero [32]byte
	rewVar, err := VarUIntBE(totalReward)
	if err != nil {
		return zero, err
	}
	h := blake3.New()
	_, _ = h.Write([]byte(SignDomainBlock))
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], height)
	_, _ = h.Write(u64[:])
	_, _ = h.Write(prevHash[:])
	_, _ = h.Write(merkleRoot[:])
	_, _ = h.Write(graffitiCommitment[:])
	binary.BigEndian.PutUint64(u64[:], periodEndUnixMs)
	_, _ = h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], txCount)
	_, _ = h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], totalBytes)
	_, _ = h.Write(u64[:])
	_, _ = h.Write(rewVar)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// RandomHex generates n random bytes encoded as 2*n lowercase hex chars.
func RandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
