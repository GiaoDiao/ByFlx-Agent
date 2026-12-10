package protocol

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
)

const (
	accessKeyLength    = 32
	accessKeyAlphabet  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	accessKeySignature = "byflx"
)

// ErrInvalidAccessKey is the opaque validation error returned for any malformed
// or unrecognized access key so internal key-format rules are never disclosed.
var ErrInvalidAccessKey = errors.New("invalid access key")

// HasByFlxSignature performs the fast-path internal signature check on key.
func HasByFlxSignature(key string) bool {
	for i := 0; i < len(accessKeySignature); i++ {
		lo := accessKeySignature[i]
		up := lo - 'a' + 'A'
		if strings.IndexByte(key, lo) < 0 && strings.IndexByte(key, up) < 0 {
			return false
		}
	}
	return true
}

// GenerateAccessKey produces a 32-character cryptographic access key satisfying
// all internal format invariants.
func GenerateAccessKey() (string, error) {
	var key [accessKeyLength]byte
	two := big.NewInt(2)
	for i := 0; i < len(accessKeySignature); i++ {
		bit, err := rand.Int(rand.Reader, two)
		if err != nil {
			return "", err
		}
		ch := accessKeySignature[i]
		if bit.Int64() == 1 {
			ch = ch - 'a' + 'A'
		}
		key[i] = ch
	}
	alphabetSize := big.NewInt(int64(len(accessKeyAlphabet)))
	for i := len(accessKeySignature); i < len(key); i++ {
		index, err := rand.Int(rand.Reader, alphabetSize)
		if err != nil {
			return "", err
		}
		key[i] = accessKeyAlphabet[index.Int64()]
	}
	for i := len(key) - 1; i > 0; i-- {
		index, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := index.Int64()
		key[i], key[j] = key[j], key[i]
	}
	return string(key[:]), nil
}

// ValidateAccessKey checks the server-side access key format invariants.
// All failures return the same opaque ErrInvalidAccessKey error.
func ValidateAccessKey(key string) error {
	if len(key) != accessKeyLength {
		return ErrInvalidAccessKey
	}
	if !HasByFlxSignature(key) {
		return ErrInvalidAccessKey
	}
	for i := 0; i < len(key); i++ {
		if strings.IndexByte(accessKeyAlphabet, key[i]) < 0 {
			return ErrInvalidAccessKey
		}
	}
	return nil
}
