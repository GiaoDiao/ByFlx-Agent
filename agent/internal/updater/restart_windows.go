//go:build windows

package updater

import (
	"os"
	"os/exec"
)

// RestartProcess spawns the newly swapped Windows Agent executable with the same arguments and exits cleanly.
func RestartProcess(exePath string) error {
	cmd := exec.Command(exePath, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
