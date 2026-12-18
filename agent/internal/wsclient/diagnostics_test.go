package wsclient

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"fluxnet/agent/internal/quota"
)

func TestNetworkDiagnosticsDoNotEchoAddresses(t *testing.T) {
	op := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 49152}, Err: syscall.ECONNREFUSED}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("dial from 192.0.2.1:443: %w", op), "connection_refused"},
		{errors.New("read tcp [2001:db8::1]:443->192.0.2.10:443: i/o timeout"), "timeout"},
		{errors.New("SPKI mismatch: 198.51.100.24"), "certificate_error"},
		{errors.New("non-public peer address 192.0.2.1 blocked"), "peer_address_rejected"},
		{errors.New("GET /private?t=token from 192.0.2.3"), "network_error"},
		{quota.ErrQuotaExceeded, "quota_exceeded"},
	} {
		if got := networkReason(tc.err); got != tc.want {
			t.Fatalf("reason=%q want %q", got, tc.want)
		}
	}
	if receiptReason("unknown task: [2001:db8::1]") != "receipt settlement failed" || receiptReason("unknown task") != "unknown task" {
		t.Fatal("receipt diagnostic must only accept known messages")
	}
}

func TestPrivateStatusSnapshot(t *testing.T) {
	dir := t.TempDir()
	WriteStatusSnapshot(dir, StatusSnapshot{
		Online:       true,
		Reachability: "public 192.0.2.4",
		ProbeError:   "read tcp 192.0.2.1:80->[2001:db8::1]:443 /token: timeout",
		PortError:    "bind 192.0.2.3:49152",
	})
	if err := CheckHealth(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, statusFilename)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"192.0.2.", "2001:db8", "49152", "/token"} {
		if strings.Contains(string(data), private) {
			t.Fatal("raw diagnostic in status file")
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatal("status should be owner-only")
		}
	}
}
