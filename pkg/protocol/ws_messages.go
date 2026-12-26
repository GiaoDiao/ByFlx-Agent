package protocol

import "encoding/json"

// Envelope wraps all Agent <-> Server control-plane WebSocket messages.
type Envelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// LocalLimits is a complete server-authorized snapshot enforced on the Agent.
type LocalLimits struct {
	QuotaTimezone          string `json:"quota_timezone,omitempty"`
	MinTaskIntervalSec     int    `json:"min_task_interval_sec"`
	LimitPerTaskBytes      uint64 `json:"limit_per_task_bytes"`
	LimitDailyBytes        uint64 `json:"limit_daily_bytes"`
	LimitMonthlyBytes      uint64 `json:"limit_monthly_bytes"`
	MonthlyResetDay        int    `json:"monthly_reset_day"`
	BandwidthThresholdMbps int    `json:"bandwidth_threshold_mbps"`
}

const (
	CapDuplex          = "duplex"
	CapHashPathV1      = "hash_path_v1"
	CapSignedUpgradeV1 = "signed_upgrade_v1"
	// Advertised only after explicit local consent; legacy builds defaulted to allow.
	CapRemoteUpgradeOptIn = "remote_upgrade_opt_in_v1"
	CapConfigAckV1        = "config_ack_v1"
	CapQuotaSnapshot      = "quota_snapshot_v1"
	CapTaskReady          = "task_ready_v1"
	CapFamilyCheck        = "family_check_v1"
)

// HasCapability reports whether caps contains target.
func HasCapability(caps []string, target string) bool {
	for _, c := range caps {
		if c == target {
			return true
		}
	}
	return false
}

// AgentRuntimeSecurity carries platform-managed inbound hardening limits pushed to Agents (§4.6, §10.2).
type AgentRuntimeSecurity struct {
	StrictPeerIP         bool `json:"strict_peer_ip"`
	MaxInboundHandshakes int  `json:"max_inbound_handshakes"`
	PerIPConnPerMin      int  `json:"per_ip_conn_per_min"`
	HandshakeTimeoutSec  int  `json:"handshake_timeout_sec"`
	SecretRotateHours    int  `json:"secret_rotate_hours"`
	SecretGraceMinutes   int  `json:"secret_grace_minutes"`
}

type FamilyCheckRequest struct {
	Family int    `json:"family"`
	Nonce  string `json:"nonce"`
}

type AuthPayload struct {
	FamilyCheck        string   `json:"family_check,omitempty"` // One-time nonce, never an enrollment.
	KeyChallenge       bool     `json:"key_challenge,omitempty"`
	FluxToken          string   `json:"flux_token,omitempty"` // Account installation ticket, omitted on reconnect.
	PublicKey          string   `json:"public_key"`           // hex 32B Ed25519 pubkey
	ListenPort         int      `json:"listen_port"`
	AdvertisePort      int      `json:"advertise_port,omitempty"` // public port if different from listen_port (Docker/NAT forward)
	ListenHost         string   `json:"listen_host,omitempty"`    // optional local override for dev testing
	AdvertiseHost      string   `json:"advertise_host,omitempty"` // optional public host override
	IPStack            string   `json:"ip_stack"`                 // "v4" | "v6" | "dual"
	Version            string   `json:"version"`
	OS                 string   `json:"os,omitempty"`
	Arch               string   `json:"arch,omitempty"`
	InstallMode        string   `json:"install_mode,omitempty"` // "script" | "docker" | "manual"
	RunAsRoot          bool     `json:"run_as_root,omitempty"`
	Capabilities       []string `json:"capabilities,omitempty"`    // ["duplex", "hash_path_v1", "signed_upgrade_v1"]
	EndpointSecret     string   `json:"endpoint_secret,omitempty"` // hex 32B secret (only on first connect / rotation; NEVER logged or returned)
	SecretVersion      int      `json:"secret_version,omitempty"`
	TLSSPKISHA256      string   `json:"tls_spki_sha256,omitempty"` // hex 32B SPKI SHA-256 of transport TLS cert
	TLSBindingSig      string   `json:"tls_binding_sig,omitempty"` // hex 64B Ed25519 sig binding SPKI+NotAfter
	TLSNotAfter        int64    `json:"tls_not_after,omitempty"`   // Unix seconds
	TLSCertMode        string   `json:"tls_cert_mode,omitempty"`   // "self_signed" | "custom"
	AllowRemoteUpgrade *bool    `json:"allow_remote_upgrade,omitempty"`
	ClientTimeMs       int64    `json:"client_time_ms,omitempty"`
	Timezone           string   `json:"timezone,omitempty"`
	GeoHint            string   `json:"geo_hint,omitempty"` // dev-only hint when GeoLite2 mmdb is absent
}

type AuthAckPayload struct {
	PortManaged            bool                  `json:"port_managed,omitempty"`
	ConfigVersion          int64                 `json:"config_version"`
	NodeID                 string                `json:"node_id"`
	AccountAlias           string                `json:"account_alias"`
	CoordinatorPub         string                `json:"coordinator_pub"` // hex Ed25519 pubkey to verify TaskTokens
	Reachability           string                `json:"reachability"`    // "public" | "nat"
	EffectiveLimits        LocalLimits           `json:"effective_limits"`
	GeoLabel               string                `json:"geo_label"`
	ServerTimeMs           int64                 `json:"server_time_ms,omitempty"`
	EffectiveListenPort    int                   `json:"effective_listen_port,omitempty"`
	EffectiveAdvertisePort int                   `json:"effective_advertise_port,omitempty"`
	PortError              string                `json:"port_error,omitempty"`  // e.g. "PORT_NOT_ALLOWED"
	ProbeError             string                `json:"probe_error,omitempty"` // human-readable probe diagnostic
	CoordinatorProbeIPs    []string              `json:"coordinator_probe_ips,omitempty"`
	SecurityPolicy         *AgentRuntimeSecurity `json:"security_policy,omitempty"`
}

type HeartbeatPayload struct {
	SyncedTimeMs     int64          `json:"synced_time_ms,omitempty"`
	TimeNonce        string         `json:"time_nonce,omitempty"`
	Status           string         `json:"status"` // "idle" | "busy" | "quota_sleep"
	RemDailyBytes    uint64         `json:"rem_daily_bytes"`
	RemMonthlyBytes  uint64         `json:"rem_monthly_bytes"`
	UsedDailyBytes   uint64         `json:"used_daily_bytes"`
	UsedMonthlyBytes uint64         `json:"used_monthly_bytes"`
	HostBusy         bool           `json:"host_busy"`
	Quota            *QuotaSnapshot `json:"quota,omitempty"`
}

type TimeSyncReply struct {
	Nonce        string `json:"nonce"`
	ServerTimeMs int64  `json:"server_time_ms"`
}

// QuotaSnapshot accompanies remaining bytes that already include local reservations.
type QuotaSnapshot struct {
	ReservedBytes    uint64   `json:"reserved_bytes"`
	OverheadBPS      uint64   `json:"overhead_bps"`
	AccountedTaskIDs []string `json:"accounted_task_ids,omitempty"`
}

type TaskAssignPayload struct {
	Role           string    `json:"role"`      // "sender" | "receiver"
	DialMode       string    `json:"dial_mode"` // "A_DIALS_B" | "B_DIALS_A"
	PeerAddr       string    `json:"peer_addr"` // only set for the dialing party!
	PeerPubKey     string    `json:"peer_pub_key"`
	PeerSPKISHA256 string    `json:"peer_spki_sha256,omitempty"` // SPKI SHA-256 pin of peer's transport cert
	HashPath       string    `json:"hash_path,omitempty"`        // ONLY sent to dialer! One-time HMAC path
	ExpectedPeerIP string    `json:"expected_peer_ip,omitempty"` // ONLY sent to listener for pre-TLS IP filter
	SecretVersion  int       `json:"secret_version,omitempty"`
	UseHashPath    bool      `json:"use_hash_path,omitempty"` // true when listener supports hash_path_v1
	ListenerReady  bool      `json:"listener_ready,omitempty"`
	Token          TaskToken `json:"token"`
	SeedHex        string    `json:"seed_hex,omitempty"` // ONLY populated for Sender A! Never sent to B!
}

type TaskSignal struct {
	TaskID string `json:"task_id"`
}

// TransferProgress is cumulative application payload per control connection.
type TransferProgress struct {
	SentBytes     uint64 `json:"sent_bytes"`
	ReceivedBytes uint64 `json:"received_bytes"`
}

// TransferTelemetry contains measurements made by the reporting Agent.
type TransferTelemetry struct {
	BytesObserved uint64 `json:"bytes_observed"`
	DialMs        *int   `json:"dial_ms,omitempty"`
	TTFBMs        *int   `json:"ttfb_ms,omitempty"`
	TransferMs    *int   `json:"transfer_ms,omitempty"`
}

type TaskDiagnosticPayload struct {
	TaskID     string             `json:"task_id"`
	Stage      string             `json:"stage,omitempty"`
	Reason     string             `json:"reason,omitempty"`
	DurationMs int                `json:"duration_ms,omitempty"`
	Telemetry  *TransferTelemetry `json:"telemetry,omitempty"`
}

type ReceiptSubmitPayload struct {
	TaskID     string             `json:"task_id"`
	SampleHash string             `json:"sample_hash"` // hex 32B
	FullHash   string             `json:"full_hash"`   // hex 32B
	DurationMs int                `json:"duration_ms"`
	Telemetry  *TransferTelemetry `json:"telemetry,omitempty"`
	SigA       string             `json:"sig_a"` // hex 64B
	SigB       string             `json:"sig_b"` // hex 64B
}

type ReceiptAckPayload struct {
	TaskID         string `json:"task_id"`
	OK             bool   `json:"ok"`
	Retryable      bool   `json:"retryable,omitempty"`
	Error          string `json:"error,omitempty"`
	ReceiptHash    string `json:"receipt_hash,omitempty"`
	SenderReward   string `json:"sender_reward,omitempty"`
	ReceiverReward string `json:"receiver_reward,omitempty"`
	SpeedBps       uint64 `json:"speed_bps"`
	SpeedTier      string `json:"speed_tier"`
	SpeedMultMilli int    `json:"speed_mult_milli"`
}

type ConfigPushPayload struct {
	ConfigVersion   int64                 `json:"config_version"`
	ConfigID        uint64                `json:"config_id,omitempty"`
	EffectiveLimits LocalLimits           `json:"effective_limits"`
	ListenPort      *int                  `json:"listen_port,omitempty"`
	AdvertisePort   *int                  `json:"advertise_port,omitempty"`
	SecurityPolicy  *AgentRuntimeSecurity `json:"security_policy,omitempty"`
	Action          string                `json:"action,omitempty"` // "" | "rotate_secret" | "reprobe"
}

type ConfigAckPayload struct {
	ConfigVersion   int64       `json:"config_version"`
	EffectiveLimits LocalLimits `json:"effective_limits"`
	ConfigID        uint64      `json:"config_id"`
	Error           string      `json:"error,omitempty"`
}

// SecretRotatePayload is sent by Agent -> Coordinator when rotating endpoint_secret (§4.2).
type SecretRotatePayload struct {
	EndpointSecret string `json:"endpoint_secret"` // hex 32B new secret
	SecretVersion  int    `json:"secret_version"`
}

type SecretRotateAckPayload struct {
	OK            bool   `json:"ok"`
	SecretVersion int    `json:"secret_version"`
	Reachability  string `json:"reachability,omitempty"`
	ProbeError    string `json:"probe_error,omitempty"`
	Error         string `json:"error,omitempty"`
}

// TLSCertUpdatePayload is sent by Agent -> Coordinator when rotating or reloading its TLS cert (§4.7.4/4.7.5).
type TLSCertUpdatePayload struct {
	TLSSPKISHA256 string `json:"tls_spki_sha256"`
	TLSBindingSig string `json:"tls_binding_sig"`
	TLSNotAfter   int64  `json:"tls_not_after"`
	TLSCertMode   string `json:"tls_cert_mode"`
}

// PortChangedPayload is sent by Agent -> Coordinator after hot-switching its listening port (§3.2).
type PortChangedPayload struct {
	ConfigID      uint64 `json:"config_id,omitempty"`
	ListenPort    int    `json:"listen_port"`
	AdvertisePort int    `json:"advertise_port"`
	Error         string `json:"error,omitempty"`
}

type KickBlockedPayload struct {
	Code   string `json:"code"` // "403_REGION_BLOCKED" | "403_BANNED"
	Reason string `json:"reason"`
}

// UpgradePushPayload is pushed by Coordinator to instruct an online Agent to self-upgrade from GitHub Releases.
type UpgradePushPayload struct {
	TargetVersion string `json:"target_version,omitempty"` // e.g. "v1.8.0" or "latest"
	ManifestURL   string `json:"manifest_url,omitempty"`   // GitHub Releases manifest.json URL
	DownloadURL   string `json:"download_url,omitempty"`   // deprecated direct URL (rejected unless test mode)
	SHA256        string `json:"sha256,omitempty"`
	Force         bool   `json:"force,omitempty"` // re-install even if TargetVersion == current
}

// UpgradeStatusPayload is sent by Agent to Coordinator reporting remote self-upgrade progress.
type UpgradeStatusPayload struct {
	TargetVersion  string `json:"target_version"`
	CurrentVersion string `json:"current_version"`
	Stage          string `json:"stage"` // "downloading" | "verifying" | "installing" | "restarting" | "skipped" | "failed"
	Message        string `json:"message,omitempty"`
}

func MarshalEnvelope(msgType string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{Type: msgType, Payload: raw})
}

// InstallNetwork is returned only to the requesting host, before ticket redemption.
type InstallNetwork struct {
	IP      string `json:"ip"`
	Default int    `json:"default_listen_port"`
	Min     int    `json:"port_min"`
	Max     int    `json:"port_max"`
	Blocked []int  `json:"blocked_ports"`
}

type PortProbeResult struct {
	Listen    int    `json:"listen_port"`
	Advertise int    `json:"advertise_port"`
	Public    bool   `json:"public"`
	Error     string `json:"error,omitempty"`
}
