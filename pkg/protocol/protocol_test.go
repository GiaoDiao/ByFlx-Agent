package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"math/big"
	mrand "math/rand/v2"
	"strings"
	"testing"
	"time"
)

func TestDeterministicStreamProofAndDualSign(t *testing.T) {
	pubCoord, privCoord, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubA, privA, nodeA, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, nodeB, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	taskID := NewUUIDv7()
	ts, err := UUIDv7Timestamp(taskID)
	if err != nil || time.Since(ts) > 5*time.Second {
		t.Fatalf("invalid uuidv7 timestamp: %v err=%v", ts, err)
	}

	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	totalBytes := uint64(320*1024 + 12345) // 5 full 64KB chunks + partial chunk
	samples := PickSampleChunks(totalBytes, mrand.IntN)

	// Sign & verify TaskToken
	tok := TaskToken{
		Version: FrameVersion, KeyID: DeriveNodeID(pubCoord), AddressFamily: 4, DialDirection: "A_DIALS_B", IssuedAt: time.Now().UnixMilli(),
		TaskID:         taskID,
		SenderNodeID:   nodeA,
		ReceiverNodeID: nodeB,
		TotalBytes:     totalBytes,
		SampleChunks:   samples,
		ExpiresUnix:    time.Now().Add(60 * time.Second).Unix(),
	}
	tok.Sign(privCoord)
	if err := tok.Verify(pubCoord, time.Now()); err != nil {
		t.Fatalf("token verify failed: %v", err)
	}

	// Simulate Sender A streaming deterministic chunks into TCP buffer
	var wire bytes.Buffer
	if err := WriteFrameHeader(&wire, &FrameHeader{Kind: "transfer", Token: &tok}); err != nil {
		t.Fatal(err)
	}

	hasherA := NewStreamHasher(totalBytes, samples)
	chunkBuf := make([]byte, ChunkSize)
	chunks := ChunkCount(totalBytes)
	for i := uint32(0); i < chunks; i++ {
		n := ChunkLength(totalBytes, i)
		FillDeterministicChunk(chunkBuf[:n], seed, taskID, i)
		if _, err := hasherA.Write(chunkBuf[:n]); err != nil {
			t.Fatal(err)
		}
		wire.Write(chunkBuf[:n])
	}
	sampleA, fullA, err := hasherA.Finalize()
	if err != nil {
		t.Fatal(err)
	}
	sigA, err := SignReceiptA(privA, taskID, nodeA, nodeB, totalBytes, sampleA, fullA)
	if err != nil {
		t.Fatal(err)
	}
	wire.Write(sigA)

	// Simulate Receiver B reading arbitrary uneven TCP packet sizes (WITHOUT Seed!)
	hdr, err := ReadFrameHeader(&wire)
	if err != nil || hdr.Token == nil {
		t.Fatalf("read header failed: %v", err)
	}
	if err := hdr.Token.Verify(pubCoord, time.Now()); err != nil {
		t.Fatalf("receiver token verify failed: %v", err)
	}

	hasherB := NewStreamHasher(hdr.Token.TotalBytes, hdr.Token.SampleChunks)
	remaining := hdr.Token.TotalBytes
	tmp := make([]byte, 4097) // intentionally odd buffer size across chunk boundaries
	for remaining > 0 {
		want := uint64(len(tmp))
		if want > remaining {
			want = remaining
		}
		n, err := wire.Read(tmp[:want])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hasherB.Write(tmp[:n]); err != nil {
			t.Fatal(err)
		}
		remaining -= uint64(n)
	}
	recvSigA := make([]byte, 64)
	if _, err := wire.Read(recvSigA); err != nil {
		t.Fatal(err)
	}

	sampleB, fullB, err := hasherB.Finalize()
	if err != nil {
		t.Fatal(err)
	}
	if sampleA != sampleB || fullA != fullB {
		t.Fatal("sender and receiver stream hashes diverged")
	}

	sigB, err := SignReceiptB(privB, recvSigA, taskID, nodeA, nodeB, totalBytes, sampleB, fullB)
	if err != nil {
		t.Fatal(err)
	}

	// Backend O(1) verification using Seed + Dual Signatures
	expectedSample := ComputeExpectedSampleHash(seed, taskID, totalBytes, samples)
	if expectedSample != sampleB {
		t.Fatal("backend O(1) expected sample hash mismatch")
	}
	if !VerifyDualReceipt(pubA, pubB, recvSigA, sigB, taskID, nodeA, nodeB, totalBytes, sampleB, fullB) {
		t.Fatal("dual signature verification failed")
	}

	// Test U128BE + ReceiptHash + Merkle + BlockHash with Qa/Qi-scale big.Int values (> int64)
	hugeReward, ok := new(big.Int).SetString("123456789012345678901234567890", 10)
	if !ok {
		t.Fatal("big int parse failed")
	}
	rh, err := ComputeReceiptHash(taskID, nodeA, nodeB, totalBytes, sampleB, fullB, recvSigA, sigB, hugeReward, hugeReward)
	if err != nil {
		t.Fatalf("receipt hash failed: %v", err)
	}
	root := ComputeMerkleRootFromHashes([][32]byte{rh})
	var nonce [32]byte
	_, _ = rand.Read(nonce[:])
	gCommit := ComputeGraffitiCommitment(nonce, "Hello FluxNet v1.5")
	bh, err := ComputeBlockHash(1, [32]byte{}, root, gCommit, uint64(time.Now().UnixMilli()), 1, totalBytes, hugeReward)
	if err != nil || bh == [32]byte{} {
		t.Fatalf("block hash failed: %v", err)
	}

	// Test TLS NodeID pinning
	certA, err := GenerateNodeTLSCert(privA)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPeerCertNodeID(certA.Certificate, nodeA); err != nil {
		t.Fatalf("expected valid nodeA cert: %v", err)
	}
	if err := VerifyPeerCertNodeID(certA.Certificate, nodeB); err == nil {
		t.Fatal("expected mismatch error for nodeB")
	}

	// Tamper check: flipping 1 bit in sample hash must fail dual verify
	tampered := sampleB
	tampered[0] ^= 0x01
	if VerifyDualReceipt(pubA, pubB, recvSigA, sigB, taskID, nodeA, nodeB, totalBytes, tampered, fullB) {
		t.Fatal("tampered receipt should have failed verification")
	}
}

func TestTaskTokenClockSkewTolerance(t *testing.T) {
	pubCoord, privCoord, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tok := TaskToken{
		Version:        FrameVersion,
		KeyID:          DeriveNodeID(pubCoord),
		AddressFamily:  4,
		DialDirection:  "A_DIALS_B",
		IssuedAt:       now.Add(5 * time.Second).UnixMilli(), // +5s NTP skew should pass
		TaskID:         NewUUIDv7(),
		SenderNodeID:   DeriveNodeID(pubCoord),
		ReceiverNodeID: DeriveNodeID(pubCoord),
		TotalBytes:     65536,
		SampleChunks:   []uint32{0},
		ExpiresUnix:    now.Add(time.Minute).Unix(),
	}
	tok.Sign(privCoord)
	if err := tok.Verify(pubCoord, now); err != nil {
		t.Fatalf("expected +5s NTP skew to pass, got: %v", err)
	}

	tok.IssuedAt = now.Add(60 * time.Second).UnixMilli() // +60s future skew must fail
	tok.Sign(privCoord)
	if err := tok.Verify(pubCoord, now); err == nil {
		t.Fatal("expected +60s future IssuedAt to fail")
	}
}

func TestVarUIntBEAndVgctScaleHashing(t *testing.T) {
	// Zero encodes canonically as 0x0000
	z, err := VarUIntBE(big.NewInt(0))
	if err != nil || !bytes.Equal(z, []byte{0x00, 0x00}) {
		t.Fatalf("VarUIntBE(0) got %x err=%v", z, err)
	}
	// Negative rejected
	if _, err := VarUIntBE(big.NewInt(-1)); err == nil {
		t.Fatal("expected negative VarUIntBE to fail")
	}
	// 77 Vgct = 77 * 10^369 uFlux (371 decimal digits)
	var sb bytes.Buffer
	sb.WriteString("77")
	for i := 0; i < 369; i++ {
		sb.WriteByte('0')
	}
	vgct77, ok := new(big.Int).SetString(sb.String(), 10)
	if !ok {
		t.Fatal("failed to parse 77 Vgct")
	}
	enc, err := VarUIntBE(vgct77)
	if err != nil {
		t.Fatalf("VarUIntBE(77 Vgct) failed: %v", err)
	}
	rawBytes := vgct77.Bytes()
	if len(enc) != 2+len(rawBytes) || enc[2] == 0 {
		t.Fatalf("invalid VarUIntBE encoding len=%d raw=%d", len(enc), len(rawBytes))
	}
	// Verify ReceiptHash and BlockHash succeed with 77 Vgct & 999.99 Vgct values
	var maxSb bytes.Buffer
	for i := 0; i < 372; i++ {
		maxSb.WriteByte('9')
	}
	maxCap, _ := new(big.Int).SetString(maxSb.String(), 10)
	_, _, nodeA, _ := GenerateKeyPair()
	_, _, nodeB, _ := GenerateKeyPair()
	sig := make([]byte, 64)
	rh, err := ComputeReceiptHash(NewUUIDv7(), nodeA, nodeB, 1024*1024, [32]byte{1}, [32]byte{2}, sig, sig, vgct77, maxCap)
	if err != nil || rh == [32]byte{} {
		t.Fatalf("ComputeReceiptHash at Vgct scale failed: %v", err)
	}
	bh, err := ComputeBlockHash(42, [32]byte{3}, rh, [32]byte{}, uint64(time.Now().UnixMilli()), 1, 1024*1024, maxCap)
	if err != nil || bh == [32]byte{} {
		t.Fatalf("ComputeBlockHash at Vgct scale failed: %v", err)
	}
}

func TestAuthPayloadSyncAndExplicitLimitFieldsCompat(t *testing.T) {
	// 1. New fields round-trip cleanly and LocalLimits.ExplicitOverride stays hidden from JSON.
	orig := AuthPayload{
		FluxToken:           "byflx0123456789abcdef0123456789a",
		PublicKey:           strings.Repeat("a", 64),
		PaceMode:            "even",
		HasLocalLimits:      true,
		SyncLocalLimits:     true,
		ExplicitLocalLimits: true,
		LocalLimits: LocalLimits{
			QuotaTimezone:          "Asia/Shanghai",
			MinTaskIntervalSec:     5,
			LimitPerTaskBytes:      100 * 1024 * 1024,
			LimitDailyBytes:        0,
			LimitMonthlyBytes:      0,
			MonthlyResetDay:        15,
			BandwidthThresholdMbps: 100,
			ExplicitOverride:       true,
		},
	}
	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal AuthPayload: %v", err)
	}
	if strings.Contains(string(raw), "ExplicitOverride") || strings.Contains(string(raw), "explicit_override") {
		t.Fatalf("LocalLimits.ExplicitOverride must not be serialized to JSON: %s", string(raw))
	}
	var dec AuthPayload
	if err := json.Unmarshal(raw, &dec); err != nil {
		t.Fatalf("unmarshal AuthPayload: %v", err)
	}
	if !dec.HasLocalLimits || !dec.SyncLocalLimits || !dec.ExplicitLocalLimits {
		t.Fatalf("expected sync/explicit/has flags preserved, got %+v", dec)
	}
	if dec.LocalLimits.ExplicitOverride {
		t.Fatal("expected ExplicitOverride=false after JSON round-trip")
	}

	// 2. Legacy AuthPayload JSON without new fields remains backward-compatible.
	legacyJSON := `{"flux_token":"tok","public_key":"pub","pace_mode":"burst","local_limits":{"min_task_interval_sec":10}}`
	var legacy AuthPayload
	if err := json.Unmarshal([]byte(legacyJSON), &legacy); err != nil {
		t.Fatalf("unmarshal legacy AuthPayload: %v", err)
	}
	if legacy.HasLocalLimits || legacy.SyncLocalLimits || legacy.ExplicitLocalLimits {
		t.Fatalf("legacy payload should default new bool fields to false, got %+v", legacy)
	}
	if legacy.LocalLimits.MinTaskIntervalSec != 10 {
		t.Fatalf("expected min_task_interval_sec=10, got %d", legacy.LocalLimits.MinTaskIntervalSec)
	}
}
