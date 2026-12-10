//go:build !windows

package updater

import (
	"os"
	"syscall"
)

// RestartProcess restarts into the newly swapped Agent executable.
// Under systemd (INVOCATION_ID) or Docker (/.dockerenv), cleanly exits 0 so the supervisor restarts the service.
func RestartProcess(exePath string) error {
	if os.Getenv("INVOCATION_ID") != "" {
		os.Exit(0)
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		os.Exit(0)
	}
	return syscall.Exec(exePath, os.Args, os.Environ())
}
