package wsclient

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"fluxnet/pkg/protocol"
)

const (
	accessKeyFilename = "access.key"
	accessKeyLength   = 32
)

// ErrAccessKeyRequired is returned when neither an explicit access key nor a
// persisted local access.key file is available. Keyless auto-registration is
// disabled; operators must register on the website first.
var ErrAccessKeyRequired = errors.New("installation ticket required: copy a new installation command from https://byflx.com/console")

// ValidateAccessKeyFormat performs basic client-side syntax checks (32 ASCII
// alphanumeric characters) without embedding server-side key signature rules in
// the distributed Agent binary.
func ValidateAccessKeyFormat(key string) error {
	if strings.HasPrefix(key, "bt1_") && len(key) == 68 {
		if _, err := hex.DecodeString(key[4:]); err == nil {
			return nil
		}
	}
	if len(key) != accessKeyLength {
		return protocol.ErrInvalidAccessKey
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		isDigit := c >= '0' && c <= '9'
		isUpper := c >= 'A' && c <= 'Z'
		isLower := c >= 'a' && c <= 'z'
		if !isDigit && !isUpper && !isLower {
			return protocol.ErrInvalidAccessKey
		}
	}
	return nil
}

// LoadAccessKey saves an explicit key or loads a previously saved key.
// Missing both an explicit key and a persisted local access.key returns
// ErrAccessKeyRequired because keyless auto-registration is disabled.
func LoadAccessKey(dataDir, suppliedKey string) (string, error) {
	suppliedKey = strings.TrimSpace(suppliedKey)
	if suppliedKey != "" {
		if err := saveAccessKey(dataDir, suppliedKey); err != nil {
			return "", err
		}
		return suppliedKey, nil
	}
	keyPath := filepath.Join(dataDir, accessKeyFilename)
	key, err := ReadSavedAccessKey(dataDir)
	if err != nil {
		return "", err
	}
	// Tighten permissions if an existing access.key has broader bits on Unix.
	if runtime.GOOS != "windows" {
		if fi, statErr := os.Stat(keyPath); statErr == nil && fi.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(keyPath, 0o600)
		}
	}
	return key, nil
}

// ReadSavedAccessKey reads the local enrollment key without changing Agent state.
func ReadSavedAccessKey(dataDir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dataDir, accessKeyFilename))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrAccessKeyRequired
	}
	if err != nil {
		return "", fmt.Errorf("read %s: %w", accessKeyFilename, err)
	}
	key := strings.TrimSpace(string(raw))
	if key == "" {
		return "", ErrAccessKeyRequired
	}
	if err := ValidateAccessKeyFormat(key); err != nil {
		return "", fmt.Errorf("invalid %s: %w", accessKeyFilename, err)
	}
	return key, nil
}

func saveAccessKey(dataDir, key string) error {
	if err := ValidateAccessKeyFormat(key); err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	// CreateTemp opens the file with mode 0600. Rename also replaces older files
	// that may have been created with broader permissions.
	file, err := os.CreateTemp(dataDir, ".access-key-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.WriteString(key + "\n"); err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(dataDir, accessKeyFilename))
}
