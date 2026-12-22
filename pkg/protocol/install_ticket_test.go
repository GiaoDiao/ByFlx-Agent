package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestInstallCodeFormat(t *testing.T) {
	for range 1000 {
		code, err := NewInstallCode()
		if err != nil || len(code) != 7 || NormalizeInstallTicket(code) != code || ValidateAccessKey(code) == nil {
			t.Fatal("invalid generated installation code", err)
		}
		if !strings.ContainsAny(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") ||
			!strings.ContainsAny(code, "abcdefghijklmnopqrstuvwxyz") ||
			!strings.ContainsAny(code, "0123456789") {
			t.Fatal("new code must include uppercase, lowercase and digits")
		}
	}
	for _, issued := range []string{"AbC1234", "abc1234", "1234567", "ABCDEFG"} {
		if NormalizeInstallTicket(issued) != issued {
			t.Fatal("existing installation code rejected or changed case")
		}
	}
	for _, bad := range []string{"abc123", "abc12345", "abc123!", "abc123 ", "abc12é"} {
		if NormalizeInstallTicket(bad) != "" {
			t.Fatal("accepted malformed pairing code")
		}
	}
}

func TestNormalizeInstallTicket(t *testing.T) {
	mac := bytes.Repeat([]byte{0xfb, 0xff}, 16)
	short := EncodeInstallTicket(mac)
	legacy := "BF" + hex.EncodeToString(mac)
	if len(short) != 45 || !strings.HasPrefix(short, "BF") || !strings.Contains(short, "-") || !strings.Contains(short, "_") {
		t.Fatal("expected a compact base64url ticket")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(short[2:])
	if err != nil || !bytes.Equal(decoded, mac) {
		t.Fatal("ticket must preserve all MAC bytes")
	}
	for _, raw := range []string{short, legacy} {
		if NormalizeInstallTicket(raw) != short {
			t.Fatal("inconsistent encodings")
		}
	}
	for _, bad := range []string{"", "BF" + strings.Repeat("a", 30), short + "=", short[:44],
		short[:44] + "B", short[:44] + "\n", short[:44] + "/", "bf" + short[2:], legacy[:65] + "g"} {
		if NormalizeInstallTicket(bad) != "" {
			t.Fatal("accepted malformed ticket")
		}
	}
}
