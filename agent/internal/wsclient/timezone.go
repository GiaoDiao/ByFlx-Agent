package wsclient

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DetectIANATimezone resolves the host's real IANA timezone name (e.g. "Asia/Shanghai", "UTC")
// instead of Go's default "Local", following standard Unix/Linux/macOS sources:
// 1. TZ environment variable
// 2. /etc/timezone (Debian/Ubuntu)
// 3. /etc/localtime symlink target containing "zoneinfo/" (systemd/RHEL/macOS)
// 4. Fallback to time.Now().Location().String()
func DetectIANATimezone() string {
	return detectIANATimezoneFrom(
		os.Getenv("TZ"),
		func() (string, error) {
			b, err := os.ReadFile("/etc/timezone")
			return string(b), err
		},
		func() (string, error) {
			return os.Readlink("/etc/localtime")
		},
		time.Now().Location().String(),
	)
}

func detectIANATimezoneFrom(
	tzEnv string,
	readEtcTimezone func() (string, error),
	readLocaltimeLink func() (string, error),
	fallbackLoc string,
) string {
	if tz := normalizeTZName(tzEnv); tz != "" {
		return tz
	}
	if readEtcTimezone != nil {
		if raw, err := readEtcTimezone(); err == nil {
			if tz := normalizeTZName(raw); tz != "" {
				return tz
			}
		}
	}
	if readLocaltimeLink != nil {
		if target, err := readLocaltimeLink(); err == nil {
			if tz := extractZoneinfoName(target); tz != "" {
				return tz
			}
		}
	}
	if tz := normalizeTZName(fallbackLoc); tz != "" {
		return tz
	}
	return "UTC"
}

func normalizeTZName(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, ":")
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "local") {
		return ""
	}
	if strings.Contains(s, "zoneinfo/") || strings.Contains(s, "zoneinfo\\") {
		if extracted := extractZoneinfoName(s); extracted != "" {
			return extracted
		}
	}
	return s
}

func extractZoneinfoName(path string) string {
	norm := filepath.ToSlash(strings.TrimSpace(path))
	const marker = "zoneinfo/"
	idx := strings.Index(norm, marker)
	if idx < 0 {
		return ""
	}
	rest := strings.TrimPrefix(norm[idx+len(marker):], "/")
	// Strip optional posix/ or right/ prefix used on some distros
	rest = strings.TrimPrefix(rest, "posix/")
	rest = strings.TrimPrefix(rest, "right/")
	if rest == "" || strings.EqualFold(rest, "local") {
		return ""
	}
	return rest
}
