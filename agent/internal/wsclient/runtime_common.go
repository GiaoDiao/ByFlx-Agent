package wsclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fluxnet/pkg/protocol"
)

const statusFilename = "status.json"

// StatusSnapshot is written atomically to <dataDir>/status.json for install-agent.sh probe reporting
// and Docker `-healthcheck` (§8.3, §9.1, §11). Contains ZERO secrets or access keys.
type StatusSnapshot struct {
	PortManaged   bool      `json:"port_managed,omitempty"`
	NodeID        string    `json:"node_id"`
	Version       string    `json:"version"`
	Online        bool      `json:"online"`
	State         string    `json:"state,omitempty"` // "connected" | "disconnected"
	RejectionCode string    `json:"rejection_code,omitempty"`
	Reachability  string    `json:"reachability"`
	ListenPort    int       `json:"listen_port"`
	AdvertisePort int       `json:"advertise_port"`
	IPStack       string    `json:"ip_stack"`
	InstallMode   string    `json:"install_mode"`
	RunAsRoot     bool      `json:"run_as_root"`
	LastProbeOK   bool      `json:"last_probe_ok"`
	ProbeError    string    `json:"probe_error,omitempty"`
	PortError     string    `json:"port_error,omitempty"`
	ClockSkewSec  int64     `json:"clock_skew_sec"`
	LastSeenAt    time.Time `json:"last_seen_at,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func WriteStatusSnapshot(dataDir string, st StatusSnapshot) {
	if dataDir == "" {
		return
	}
	st.UpdatedAt = time.Now().UTC()
	st.Reachability = reachabilityLabel(st.Reachability)
	st.ProbeError = protocol.ProbeDiagnostic(st.ProbeError)
	if st.PortError != "" && st.PortError != "PORT_NOT_ALLOWED" {
		st.PortError = "PORT_ERROR"
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(dataDir, 0o700)
	tmp, err := os.CreateTemp(dataDir, ".status-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	_, err = tmp.Write(raw)
	if errors.Join(err, tmp.Close()) == nil {
		// Keep CreateTemp's owner-only permissions for local diagnostics.
		_ = os.Rename(tmpName, filepath.Join(dataDir, statusFilename))
	}
}

// CheckHealth reads <dataDir>/status.json for Docker HEALTHCHECK `-healthcheck` (§9.1).
func CheckHealth(dataDir string) error {
	raw, err := os.ReadFile(filepath.Join(dataDir, statusFilename))
	if err != nil {
		return fmt.Errorf("read status.json: %w", err)
	}
	var st StatusSnapshot
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("parse status.json: %w", err)
	}
	if !st.Online {
		if st.State == "rejected" {
			return fmt.Errorf("agent access rejected (%s); check account or reinstall with a new ticket", st.RejectionCode)
		}
		return errors.New("agent status reports offline")
	}
	if time.Since(st.UpdatedAt) > 90*time.Second {
		return fmt.Errorf("agent status stale (%s ago)", time.Since(st.UpdatedAt).Round(time.Second))
	}
	return nil
}

// DetectInstallMode determines whether the agent runs under docker, script (systemd), or manual mode (§5.1).
func DetectInstallMode() string {
	if env := strings.ToLower(strings.TrimSpace(os.Getenv("INSTALL_MODE"))); env == "docker" || env == "script" || env == "manual" {
		return env
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	if _, err := os.Stat("/etc/byflx/agent.env"); err == nil {
		return "script"
	}
	if _, err := os.Stat("/etc/bytetide/agent.env"); err == nil {
		return "script"
	}
	return "manual"
}

// DetectIPStack inspects local non-loopback network interfaces to determine "v4", "v6", or "dual" (§11).
func DetectIPStack() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "v4"
	}
	var hasV4, hasV6 bool
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				continue
			}
			if ip.To4() != nil {
				hasV4 = true
			} else if ip.To16() != nil && ip.IsGlobalUnicast() {
				// ULA may have NAT66 egress; interface presence is only a hint.
				hasV6 = true
			}
		}
	}
	if hasV4 && hasV6 {
		return "dual"
	}
	if hasV6 {
		return "v6"
	}
	return "v4"
}

// ValidateControlServerURL enforces wss:// in production (!devMode) per §4.7.6.
func ValidateControlServerURL(rawURL string, devMode bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return errors.New("invalid SERVER_URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "wss" {
		return nil
	}
	if scheme == "ws" && devMode {
		return nil
	}
	return fmt.Errorf("insecure control URL scheme %q refused in production (use wss:// or pass -dev for local testing)", scheme)
}

// ResolveHostIPs resolves a URL's hostname to IP strings for Coordinator pre-TLS probe whitelisting.
func ResolveHostIPs(rawURL string) []string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}
