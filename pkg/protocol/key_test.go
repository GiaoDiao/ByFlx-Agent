package protocol

import (
	"errors"
	"strings"
	"testing"
)

func TestGenerateAccessKey(t *testing.T) {
	seen := make(map[string]bool)
	positions := make(map[byte]map[int]bool)
	lowerSeen := make(map[byte]bool)
	upperSeen := make(map[byte]bool)
	for _, letter := range []byte("byflx") {
		positions[letter] = make(map[int]bool)
	}
	for i := 0; i < 1000; i++ {
		key, err := GenerateAccessKey()
		if err != nil {
			t.Fatal(err)
		}
		if len(key) != 32 || ValidateAccessKey(key) != nil {
			t.Fatalf("generated an invalid Access Key: %q (%v)", key, ValidateAccessKey(key))
		}
		if seen[key] {
			t.Fatal("generated a duplicate Access Key")
		}
		seen[key] = true
		for index, c := range []byte(key) {
			if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
				t.Fatal("generated a non-alphanumeric character")
			}
			lo := c
			if c >= 'A' && c <= 'Z' {
				lo = c - 'A' + 'a'
			}
			if positions[lo] != nil {
				positions[lo][index] = true
				if c >= 'a' && c <= 'z' {
					lowerSeen[lo] = true
				} else {
					upperSeen[lo] = true
				}
			}
		}
	}
	for letter, indexes := range positions {
		if len(indexes) != 32 {
			t.Fatalf("%c appeared in %d of 32 positions", letter, len(indexes))
		}
		if !lowerSeen[letter] || !upperSeen[letter] {
			t.Fatalf("expected random casing for %c (lower=%v upper=%v)", letter, lowerSeen[letter], upperSeen[letter])
		}
	}
}

func TestValidateAccessKey(t *testing.T) {
	const valid = "9kF2m7pQ4vL8x1wR6nU3b5tY0hX2j4cK"
	if err := ValidateAccessKey(valid); err != nil {
		t.Fatal(err)
	}
	// Mixed case variants are all valid
	mixedCaseValid := "9kf2m7pQ4vl8X1wR6nU3B5ty0hX2j4cK"
	if err := ValidateAccessKey(mixedCaseValid); err != nil {
		t.Fatalf("expected mixed-case valid key to pass, got %v", err)
	}

	// Internal signature check must reject missing signature characters with an opaque error
	missingSigWithSymbol := strings.ReplaceAll(strings.ReplaceAll(valid, "Y", "!"), "y", "!")
	if HasByFlxSignature(missingSigWithSymbol) {
		t.Fatal("expected HasByFlxSignature to return false")
	}
	err := ValidateAccessKey(missingSigWithSymbol)
	if !errors.Is(err, ErrInvalidAccessKey) {
		t.Fatalf("expected ErrInvalidAccessKey, got %v", err)
	}
	lowerMsg := strings.ToLower(err.Error())
	for _, forbidden := range []string{"letter", "signature", "contain", "32", "byflx"} {
		if strings.Contains(lowerMsg, forbidden) {
			t.Fatalf("ValidateAccessKey error leaked internal rule (%q): %q", forbidden, err.Error())
		}
	}

	for _, key := range []string{
		"", valid[:31], valid + "a", " " + valid[1:], "-" + valid[1:], "é" + valid[2:],
		strings.NewReplacer("b", "a", "B", "A").Replace(valid),
		strings.NewReplacer("y", "a", "Y", "A").Replace(valid),
		strings.NewReplacer("f", "a", "F", "A").Replace(valid),
		strings.NewReplacer("l", "a", "L", "A").Replace(valid),
		strings.NewReplacer("x", "a", "X", "A").Replace(valid),
	} {
		if err := ValidateAccessKey(key); !errors.Is(err, ErrInvalidAccessKey) {
			t.Errorf("key %q: want ErrInvalidAccessKey, got %v", key, err)
		}
	}
}
