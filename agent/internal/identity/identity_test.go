package identity

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"fluxnet/pkg/protocol"
)

func TestCorruptIdentityKeyFailsClosedWithoutOverwriting(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "fluxnet.key")
	corruptBytes := []byte("corrupted-not-valid-hex-key\n")
	if err := os.WriteFile(keyPath, corruptBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("expected corrupt fluxnet.key to fail closed")
	}
	got, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(corruptBytes) {
		t.Fatalf("corrupt fluxnet.key was silently overwritten: got %q", string(got))
	}
}

func TestMultiPubKeyCoordinatorPinAndAtomicRotation(t *testing.T) {
	dir := t.TempDir()
	pub1, priv1, _, _ := protocol.GenerateKeyPair()
	pub2, priv2, _, _ := protocol.GenerateKeyPair()
	pub3, _, _, _ := protocol.GenerateKeyPair()
	pubEvil, privEvil, _, _ := protocol.GenerateKeyPair()

	hex1 := hex.EncodeToString(pub1)
	hex2 := hex.EncodeToString(pub2)
	hex3 := hex.EncodeToString(pub3)
	hexEvil := hex.EncodeToString(pubEvil)

	// 1. Legacy single-key coordinator.pin compatibility
	pinPath := filepath.Join(dir, "coordinator.pin")
	if err := os.WriteFile(pinPath, []byte(hex1+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOrPinCoordinatorPubKey(dir, hex1, ""); err != nil {
		t.Fatalf("legacy single-key pin should pass: %v", err)
	}
	if err := VerifyOrPinCoordinatorPubKey(dir, hex2, ""); err == nil {
		t.Fatal("unpinned pub2 should be rejected before rotation")
	}

	// 2. Comma-separated multi-pubkey env pin works
	if err := VerifyOrPinCoordinatorPubKey(dir, hex2, hex1+","+hex2); err != nil {
		t.Fatalf("multi-pubkey COORD_PUBKEY_PIN should accept hex2: %v", err)
	}
	if err := VerifyOrPinCoordinatorPubKey(dir, hexEvil, hex1+","+hex2); err == nil {
		t.Fatal("multi-pubkey COORD_PUBKEY_PIN must reject unpinned key")
	}

	// 3. Rotation signed by unpinned key must be rejected
	evilSig := protocol.SignCoordKeyRotation(privEvil, pub2)
	if err := RotatePinnedCoordinatorPubKey(dir, hexEvil, hex2, hex.EncodeToString(evilSig)); err == nil {
		t.Fatal("expected rotation signed by unpinned key to be rejected")
	}

	// 4. Valid atomic rotation pub1 -> pub2 preserves rolling 2-key set [pub2, pub1]
	rotSig12 := protocol.SignCoordKeyRotation(priv1, pub2)
	if err := RotatePinnedCoordinatorPubKey(dir, hex1, hex2, hex.EncodeToString(rotSig12)); err != nil {
		t.Fatalf("valid rotation pub1->pub2 failed: %v", err)
	}
	pins, err := LoadPinnedCoordinatorPubKeys(dir)
	if err != nil || len(pins) != 2 || pins[0] != hex2 || pins[1] != hex1 {
		t.Fatalf("expected rolling [pub2, pub1] pins, got %v err=%v", pins, err)
	}
	if err := VerifyOrPinCoordinatorPubKey(dir, hex2, ""); err != nil {
		t.Fatalf("new primary pub2 should verify: %v", err)
	}
	if err := VerifyOrPinCoordinatorPubKey(dir, hex1, ""); err != nil {
		t.Fatalf("grace previous pub1 should verify during rolling window: %v", err)
	}
	if err := VerifyOrPinCoordinatorPubKey(dir, hexEvil, ""); err == nil {
		t.Fatal("third unknown key must still be rejected")
	}

	// 5. Next rotation pub2 -> pub3 evicts pub1, leaving [pub3, pub2]
	rotSig23 := protocol.SignCoordKeyRotation(priv2, pub3)
	if err := RotatePinnedCoordinatorPubKey(dir, hex2, hex3, hex.EncodeToString(rotSig23)); err != nil {
		t.Fatalf("valid rotation pub2->pub3 failed: %v", err)
	}
	if err := VerifyOrPinCoordinatorPubKey(dir, hex1, ""); err == nil {
		t.Fatal("evicted pub1 must be rejected after second rotation")
	}
	if err := VerifyOrPinCoordinatorPubKey(dir, hex3, ""); err != nil {
		t.Fatalf("new primary pub3 must be accepted: %v", err)
	}

	// 6. Corrupt coordinator.pin fails closed
	if err := os.WriteFile(pinPath, []byte("not-a-valid-pin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOrPinCoordinatorPubKey(dir, hex3, ""); err == nil {
		t.Fatal("corrupt coordinator.pin must fail closed")
	}
}
