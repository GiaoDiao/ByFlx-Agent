package wsclient

import (
	"errors"
	"testing"
)

func TestDetectIANATimezoneFrom(t *testing.T) {
	noFile := func() (string, error) { return "", errors.New("not found") }

	if got := detectIANATimezoneFrom(":Asia/Shanghai", noFile, noFile, "Local"); got != "Asia/Shanghai" {
		t.Fatalf("TZ env failed: got %q", got)
	}
	if got := detectIANATimezoneFrom("", func() (string, error) { return "Asia/Chongqing\n", nil }, noFile, "Local"); got != "Asia/Chongqing" {
		t.Fatalf("/etc/timezone failed: got %q", got)
	}
	if got := detectIANATimezoneFrom("", noFile, func() (string, error) { return "../usr/share/zoneinfo/Asia/Shanghai", nil }, "Local"); got != "Asia/Shanghai" {
		t.Fatalf("/etc/localtime symlink failed: got %q", got)
	}
	if got := detectIANATimezoneFrom("", noFile, func() (string, error) { return "/usr/share/zoneinfo/posix/America/New_York", nil }, "Local"); got != "America/New_York" {
		t.Fatalf("posix zoneinfo symlink failed: got %q", got)
	}
	if got := detectIANATimezoneFrom("", noFile, noFile, "Local"); got != "UTC" {
		t.Fatalf("Local fallback should resolve to UTC, got %q", got)
	}
}
