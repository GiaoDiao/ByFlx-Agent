package protocol

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"strings"
)

const installTicketPrefix = "BF"
const InstallCodeLength = 7

// NewInstallCode issues a single-node code with uppercase, lowercase and digits.
// Retry the whole draw to keep all valid codes equally likely.
func NewInstallCode() (string, error) {
	var code [InstallCodeLength]byte
	size := big.NewInt(int64(len(accessKeyAlphabet)))
	for {
		var upper, lower, digit bool
		for i := range code {
			n, err := rand.Int(rand.Reader, size)
			if err != nil {
				return "", err
			}
			c := accessKeyAlphabet[n.Int64()]
			code[i] = c
			switch {
			case 'A' <= c && c <= 'Z':
				upper = true
			case 'a' <= c && c <= 'z':
				lower = true
			case '0' <= c && c <= '9':
				digit = true
			}
		}
		if upper && lower && digit {
			return string(code[:]), nil
		}
	}
}

// IsInstallCode also accepts previously issued codes without all three classes.
func IsInstallCode(raw string) bool {
	if len(raw) != InstallCodeLength {
		return false
	}
	for i := range len(raw) {
		if strings.IndexByte(accessKeyAlphabet, raw[i]) < 0 {
			return false
		}
	}
	return true
}

// EncodeInstallTicket keeps all 32 MAC bytes and uses only shell-safe characters.
func EncodeInstallTicket(mac []byte) string {
	if len(mac) != sha256.Size {
		return ""
	}
	return installTicketPrefix + base64.RawURLEncoding.EncodeToString(mac)
}

// NormalizeInstallTicket returns one canonical value for new and legacy
// installers, or "" for malformed input (including 32-character login keys).
func NormalizeInstallTicket(raw string) string {
	if IsInstallCode(raw) {
		return raw
	}
	body, ok := strings.CutPrefix(raw, installTicketPrefix)
	if !ok {
		return ""
	}
	switch len(body) {
	case base64.RawURLEncoding.EncodedLen(sha256.Size):
		mac, err := base64.RawURLEncoding.Strict().DecodeString(body)
		if err == nil && len(mac) == sha256.Size {
			return raw
		}
	case hex.EncodedLen(sha256.Size):
		mac, err := hex.DecodeString(body)
		if err == nil && strings.ToLower(body) == body {
			return EncodeInstallTicket(mac)
		}
	}
	return ""
}
