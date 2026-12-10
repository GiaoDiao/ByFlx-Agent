//go:build !windows

package wsclient

import "os"

func IsRunningAsRoot() bool {
	return os.Geteuid() == 0
}
