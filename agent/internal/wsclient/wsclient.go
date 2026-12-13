package wsclient

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/agent/internal/transport"
	"fluxnet/agent/internal/updater"
	"fluxnet/pkg/protocol"

	"github.com/coder/websocket"
)

const (
	pendingReceiptsFilename    = "pending_receipts.json"
	localLimitsHashFilename    = ".local_limits.sha256"
	localLimitsPendingFilename = ".local_limits.pending"
	localLimitsHashVersion     = "v2:"

	defaultReconnectBaseDelay = 1 * time.Second
	defaultReconnectMaxDelay  = 30 * time.Second
	defaultReconnectMinFloor  = 500 * time.Millisecond
	stableSessionResetWindow  = 30 * time.Second

	defaultWSPingInterval     = 25 * time.Second
	defaultWSPingTimeout      = 10 * time.Second
	defaultWSReadTimeout      = 60 * time.Second
	defaultWSHandshakeTimeout = 20 * time.Second
)

type Config struct {
	ServerURL             string
	FluxToken             string
	DataDir               string
	ListenPort            int
	AdvertisePort         int
	ListenHost            string
	AdvertiseHost         string
	IPStack               string
	Version               string
	InstallMode           string
	RunAsRoot             bool
	PaceMode              string
	Timezone              string
	GeoHint               string
	GitHubRepo            string
	CoordProbeIPs         []string
	AllowRemoteUpgrade    bool
	DevMode               bool
	LocalLimits           protocol.LocalLimits
	ExplicitLocalLimits   bool
	ExplicitQuotaTimezone bool

	// Optional WS keepalive tuning (zero values use hardened defaults: Ping 25s, Pong timeout 10s, Read timeout 60s).
	PingInterval     time.Duration
	PingTimeout      time.Duration
	ReadTimeout      time.Duration
	HandshakeTimeout time.Duration
}

type Client struct {
	cfg       Config
	id        *identity.Identity
	quota     *quota.Guard
	transport *transport.Engine
	sendBusy  atomic.Bool
	recvBusy  atomic.Bool
	upgrading atomic.Bool

	stateMu          sync.RWMutex
	listenPort       int
	advertisePort    int
	reachability     string
	lastProbeOK      bool
	probeError       string
	portError        string
	clockSkewSec     int64
	secPolicy        protocol.AgentRuntimeSecurity
	localConfigHash  string
	syncedConfigHash string

	receiptMu       sync.Mutex
	pendingReceipts map[string]protocol.ReceiptSubmitPayload
	receiptWake     chan struct{}
	heartbeatMu     sync.Mutex
}

func NewClient(cfg Config, id *identity.Identity, q *quota.Guard, tr *transport.Engine) *Client {
	if cfg.ListenPort <= 0 {
		cfg.ListenPort = 0
		cfg.AdvertisePort = 0
	} else if cfg.AdvertisePort <= 0 {
		cfg.AdvertisePort = cfg.ListenPort
	}
	if cfg.IPStack == "" {
		cfg.IPStack = DetectIPStack()
	}
	if cfg.InstallMode == "" {
		cfg.InstallMode = DetectInstallMode()
	}
	if cfg.Timezone == "" || cfg.Timezone == "Local" {
		cfg.Timezone = DetectIANATimezone()
	}
	switch strings.ToLower(strings.TrimSpace(cfg.PaceMode)) {
	case "even":
		cfg.PaceMode = "even"
	default:
		cfg.PaceMode = "burst"
	}
	c := &Client{
		cfg:             cfg,
		id:              id,
		quota:           q,
		transport:       tr,
		listenPort:      cfg.ListenPort,
		advertisePort:   cfg.AdvertisePort,
		reachability:    "nat",
		localConfigHash: computeLocalConfigHash(cfg),
		secPolicy: protocol.AgentRuntimeSecurity{
			StrictPeerIP:         false,
			MaxInboundHandshakes: 32,
			PerIPConnPerMin:      10,
			HandshakeTimeoutSec:  3,
			SecretRotateHours:    24,
			SecretGraceMinutes:   10,
		},
		pendingReceipts: make(map[string]protocol.ReceiptSubmitPayload),
		receiptWake:     make(chan struct{}, 1),
	}
	if tr != nil {
		tr.SetDevMode(cfg.DevMode)
	}
	c.loadPendingReceipts()
	c.loadSyncedConfigHash()
	if id != nil && id.NewlyCreated && c.shouldSyncLocalLimits() {
		c.preservePendingLimitsSync()
	}
	return c
}

type localConfigFingerprint struct {
	PaceMode               string `json:"pace_mode"`
	QuotaTimezone          string `json:"quota_timezone"`
	MinTaskIntervalSec     int    `json:"min_task_interval_sec"`
	LimitPerTaskBytes      uint64 `json:"limit_per_task_bytes"`
	LimitDailyBytes        uint64 `json:"limit_daily_bytes"`
	LimitMonthlyBytes      uint64 `json:"limit_monthly_bytes"`
	MonthlyResetDay        int    `json:"monthly_reset_day"`
	BandwidthThresholdMbps int    `json:"bandwidth_threshold_mbps"`
}

func computeLocalConfigHash(cfg Config) string {
	fp := localConfigFingerprint{

		PaceMode:               cfg.PaceMode,
		MinTaskIntervalSec:     cfg.LocalLimits.MinTaskIntervalSec,
		LimitPerTaskBytes:      cfg.LocalLimits.LimitPerTaskBytes,
		LimitDailyBytes:        cfg.LocalLimits.LimitDailyBytes,
		LimitMonthlyBytes:      cfg.LocalLimits.LimitMonthlyBytes,
		MonthlyResetDay:        cfg.LocalLimits.MonthlyResetDay,
		BandwidthThresholdMbps: cfg.LocalLimits.BandwidthThresholdMbps,
	}
	if cfg.ExplicitQuotaTimezone {
		fp.QuotaTimezone = strings.TrimSpace(cfg.LocalLimits.QuotaTimezone)
	}
	raw, _ := json.Marshal(fp)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (c *Client) localConfigHashPath() string {
	return filepath.Join(c.cfg.DataDir, localLimitsHashFilename)
}

func (c *Client) loadSyncedConfigHash() {
	if c.cfg.DataDir == "" {
		return
	}
	raw, err := os.ReadFile(c.localConfigHashPath())
	if errors.Is(err, os.ErrNotExist) && !c.cfg.ExplicitLocalLimits &&
		(c.id == nil || !c.id.NewlyCreated) {
		_, identityErr := os.Stat(filepath.Join(c.cfg.DataDir, "fluxnet.key"))
		_, pendingErr := os.Stat(filepath.Join(c.cfg.DataDir, localLimitsPendingFilename))
		if identityErr == nil && errors.Is(pendingErr, os.ErrNotExist) {
			c.markLocalLimitsSynced()
		}
	}
	if err != nil {
		return
	}
	c.stateMu.Lock()
	persisted := strings.TrimSpace(string(raw))
	c.syncedConfigHash = strings.TrimPrefix(persisted, localLimitsHashVersion)
	c.stateMu.Unlock()
	// Older hashes included ports and the detected time zone. Only explicitly
	// configured limits should be sent after migrating that legacy fingerprint.
	if !strings.HasPrefix(persisted, localLimitsHashVersion) && !c.cfg.ExplicitLocalLimits {
		c.markLocalLimitsSynced()
	}
}

func (c *Client) shouldSyncLocalLimits() bool {
	c.stateMu.RLock()
	synced := c.syncedConfigHash
	c.stateMu.RUnlock()
	return synced != c.localConfigHash
}

func (c *Client) markLocalLimitsSynced() {
	c.stateMu.Lock()
	c.syncedConfigHash = c.localConfigHash
	c.stateMu.Unlock()
	if c.cfg.DataDir == "" {
		return
	}
	_ = os.MkdirAll(c.cfg.DataDir, 0o700)
	tmp, err := os.CreateTemp(c.cfg.DataDir, ".local-limits-hash-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	_ = tmp.Chmod(0o600)
	if _, err := tmp.WriteString(localLimitsHashVersion + c.localConfigHash + "\n"); err == nil {
		err = tmp.Sync()
	}
	if errors.Join(err, tmp.Close()) == nil {
		if os.Rename(tmpName, c.localConfigHashPath()) == nil {
			_ = os.Remove(filepath.Join(c.cfg.DataDir, localLimitsPendingFilename))
		}
	}
}

func (c *Client) preservePendingLimitsSync() {
	if c.cfg.DataDir == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(c.cfg.DataDir, localLimitsPendingFilename), nil, 0o600); err != nil {
		log.Printf("[agent] preserve pending limits sync: %v", err)
	}
}

func (c *Client) pendingReceiptsPath() string {
	return filepath.Join(c.cfg.DataDir, pendingReceiptsFilename)
}

func (c *Client) loadPendingReceipts() {
	if c.cfg.DataDir == "" {
		return
	}
	raw, err := os.ReadFile(c.pendingReceiptsPath())
	if err != nil {
		return
	}
	var list []protocol.ReceiptSubmitPayload
	if json.Unmarshal(raw, &list) == nil {
		c.receiptMu.Lock()
		for _, r := range list {
			if r.TaskID != "" {
				c.pendingReceipts[r.TaskID] = r
			}
		}
		c.receiptMu.Unlock()
	}
}

func (c *Client) persistPendingReceiptsLocked() {
	if c.cfg.DataDir == "" {
		return
	}
	list := make([]protocol.ReceiptSubmitPayload, 0, len(c.pendingReceipts))
	for _, r := range c.pendingReceipts {
		list = append(list, r)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return
	}
	_ = os.MkdirAll(c.cfg.DataDir, 0o700)
	tmp, err := os.CreateTemp(c.cfg.DataDir, ".pending-receipts-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	if errors.Join(err, tmp.Close()) == nil {
		_ = os.Rename(tmpName, c.pendingReceiptsPath())
	}
}

func (c *Client) enqueuePendingReceipt(payload protocol.ReceiptSubmitPayload) {
	c.receiptMu.Lock()
	c.pendingReceipts[payload.TaskID] = payload
	c.persistPendingReceiptsLocked()
	c.receiptMu.Unlock()
	select {
	case c.receiptWake <- struct{}{}:
	default:
	}
}

func (c *Client) ackPendingReceipt(taskID string) {
	c.receiptMu.Lock()
	if _, ok := c.pendingReceipts[taskID]; ok {
		delete(c.pendingReceipts, taskID)
		c.persistPendingReceiptsLocked()
	}
	c.receiptMu.Unlock()
}

func (c *Client) retryPendingReceipts(ctx context.Context, sendCh chan<- []byte) {
	type retry struct {
		next  time.Time
		delay time.Duration
	}
	attempts := make(map[string]retry)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		now := time.Now()
		c.receiptMu.Lock()
		for id := range attempts {
			if _, ok := c.pendingReceipts[id]; !ok {
				delete(attempts, id)
			}
		}
		list := make([]protocol.ReceiptSubmitPayload, 0, len(c.pendingReceipts))
		for _, receipt := range c.pendingReceipts {
			if !now.Before(attempts[receipt.TaskID].next) {
				list = append(list, receipt)
			}
		}
		c.receiptMu.Unlock()
		for _, receipt := range list {
			msg, err := protocol.MarshalEnvelope("receipt_submit", receipt)
			if err != nil {
				continue
			}
			select {
			case sendCh <- msg:
				delay := min(15*time.Second, max(time.Second, 2*attempts[receipt.TaskID].delay))
				attempts[receipt.TaskID] = retry{next: time.Now().Add(delay), delay: delay}
			case <-ctx.Done():
				return
			}
		}
		select {
		case <-ticker.C:
		case <-c.receiptWake:
		case <-ctx.Done():
			return
		}
	}
}

func (c *Client) queueHeartbeat(sendCh chan<- []byte) {
	c.heartbeatMu.Lock()
	defer c.heartbeatMu.Unlock()
	select {
	case sendCh <- c.heartbeatMessage():
	default:
	}
}

func (c *Client) writeStatus(online bool) {
	now := time.Now().UTC()
	state := "disconnected"
	var lastSeen time.Time
	if online {
		state = "connected"
		lastSeen = now
	}
	c.stateMu.RLock()
	st := StatusSnapshot{
		NodeID:        c.id.NodeID,
		Version:       c.cfg.Version,
		Online:        online,
		State:         state,
		Reachability:  c.reachability,
		ListenPort:    c.listenPort,
		AdvertisePort: c.advertisePort,
		IPStack:       c.cfg.IPStack,
		InstallMode:   c.cfg.InstallMode,
		RunAsRoot:     c.cfg.RunAsRoot,
		LastProbeOK:   c.lastProbeOK,
		ProbeError:    c.probeError,
		PortError:     c.portError,
		ClockSkewSec:  c.clockSkewSec,
		LastSeenAt:    lastSeen,
	}
	c.stateMu.RUnlock()
	WriteStatusSnapshot(c.cfg.DataDir, st)
}

// calcReconnectBackoff computes Full Jitter exponential backoff: rand[0, min(maxCap, base*2^attempt)] clamped to >= minFloor (HD-P0-17).
func calcReconnectBackoff(attempt int, base, maxCap, minFloor time.Duration, randInt64N func(int64) int64) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	shift := min(attempt, 10)
	expCap := base << shift
	if expCap <= 0 || expCap > maxCap {
		expCap = maxCap
	}
	jittered := time.Duration(randInt64N(int64(expCap) + 1))
	if jittered < minFloor {
		return minFloor
	}
	return jittered
}

// Run maintains the WSS control connection with Full Jitter exponential backoff, halting permanently on 403/401/pin-mismatch.
func (c *Client) Run(ctx context.Context) error {
	if err := ValidateControlServerURL(c.cfg.ServerURL, c.cfg.DevMode); err != nil {
		return err
	}
	token := strings.TrimSpace(c.cfg.FluxToken)
	if token == "" {
		return ErrAccessKeyRequired
	}
	if err := ValidateAccessKeyFormat(token); err != nil {
		return err
	}
	c.cfg.FluxToken = token
	attempt := 0
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fatal, stable, err := c.runOnceWithStability(ctx)
		c.writeStatus(false)
		if fatal {
			return err
		}
		if stable {
			attempt = 0
		}
		wait := calcReconnectBackoff(attempt, defaultReconnectBaseDelay, defaultReconnectMaxDelay, defaultReconnectMinFloor, mrand.Int64N)
		var maintenanceErr *maintenanceRetryError
		if errors.As(err, &maintenanceErr) {
			wait = min(maintenanceErr.delay+time.Duration(mrand.Int64N(int64(time.Second))), 300*time.Second)
		}
		attempt++
		if err != nil {
			log.Printf("[agent %s] disconnected: %v (retrying in %s, attempt=%d)", shortID(c.id.NodeID), err, wait.Round(time.Millisecond), attempt)
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

type maintenanceRetryError struct {
	delay time.Duration
	cause error
}

func (e *maintenanceRetryError) Error() string { return e.cause.Error() }
func (e *maintenanceRetryError) Unwrap() error { return e.cause }

func maintenanceRetryDelay(header string, now time.Time) time.Duration {
	header = strings.TrimSpace(header)
	if sec, err := strconv.ParseInt(header, 10, 64); err == nil {
		return time.Duration(min(max(sec, 5), 300)) * time.Second
	}
	if at, err := http.ParseTime(header); err == nil {
		return min(max(at.Sub(now), 5*time.Second), 300*time.Second)
	}
	return 30 * time.Second
}

func (c *Client) runOnce(ctx context.Context) (fatal bool, err error) {
	fatal, _, err = c.runOnceWithStability(ctx)
	return fatal, err
}

func (c *Client) runOnceWithStability(ctx context.Context) (fatal bool, stable bool, err error) {
	token := strings.TrimSpace(c.cfg.FluxToken)
	if token == "" {
		return true, false, ErrAccessKeyRequired
	}
	if err := ValidateAccessKeyFormat(token); err != nil {
		return true, false, err
	}
	c.cfg.FluxToken = token

	// Resolve Coordinator host IPs + explicit probe IPs before connecting so strict_peer_ip admits reachability probes immediately.
	if ips := ResolveHostIPs(c.cfg.ServerURL); len(ips) > 0 {
		c.transport.SetCoordinatorIPs(ips...)
	}
	if len(c.cfg.CoordProbeIPs) > 0 {
		c.transport.SetCoordinatorIPs(c.cfg.CoordProbeIPs...)
	}

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, resp, err := websocket.Dial(dialCtx, c.cfg.ServerURL, nil)
	cancel()
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusServiceUnavailable {
			return false, false, &maintenanceRetryError{delay: maintenanceRetryDelay(resp.Header.Get("Retry-After"), time.Now()), cause: err}
		}
		return false, false, err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	pingInterval := c.cfg.PingInterval
	if pingInterval <= 0 {
		pingInterval = defaultWSPingInterval
	}
	pingTimeout := c.cfg.PingTimeout
	if pingTimeout <= 0 {
		pingTimeout = defaultWSPingTimeout
	}
	readTimeout := c.cfg.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = defaultWSReadTimeout
	}
	handshakeTimeout := c.cfg.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultWSHandshakeTimeout
	}

	sendCh := make(chan []byte, 64)

	var (
		authenticated atomic.Bool
		authedAtNano  atomic.Int64
		lastPeerSeen  atomic.Int64
		keepaliveErr  atomic.Pointer[error]
	)
	lastPeerSeen.Store(time.Now().UnixNano())

	isStable := func() bool {
		ts := authedAtNano.Load()
		return ts > 0 && time.Since(time.Unix(0, ts)) >= stableSessionResetWindow
	}

	// Gather §5.1 security & endpoint config for first-connect reporting
	secBytes, secVer := c.id.CurrentEndpointSecret()
	spkiHex, bindSigHex, tlsNotAfter, tlsMode := c.id.TLSMeta()
	allowUp := c.cfg.AllowRemoteUpgrade
	c.stateMu.RLock()
	curListen := c.listenPort
	curAdv := c.advertisePort
	c.stateMu.RUnlock()

	syncLimits := c.shouldSyncLocalLimits()
	if syncLimits {
		c.preservePendingLimitsSync()
	}
	authRaw, _ := protocol.MarshalEnvelope("auth", protocol.AuthPayload{
		FluxToken:           c.cfg.FluxToken,
		KeyChallenge:        true,
		PublicKey:           c.id.PubKeyHex,
		ListenPort:          curListen,
		AdvertisePort:       curAdv,
		ListenHost:          c.cfg.ListenHost,
		AdvertiseHost:       c.cfg.AdvertiseHost,
		IPStack:             c.cfg.IPStack,
		Version:             c.cfg.Version,
		OS:                  runtime.GOOS,
		Arch:                runtime.GOARCH,
		InstallMode:         c.cfg.InstallMode,
		RunAsRoot:           c.cfg.RunAsRoot,
		Capabilities:        []string{protocol.CapDuplex, protocol.CapHashPathV1, protocol.CapSignedUpgradeV1, protocol.CapConfigAckV1, protocol.CapQuotaSnapshot, protocol.CapTaskReady},
		EndpointSecret:      hex.EncodeToString(secBytes),
		SecretVersion:       secVer,
		TLSSPKISHA256:       spkiHex,
		TLSBindingSig:       bindSigHex,
		TLSNotAfter:         tlsNotAfter,
		TLSCertMode:         tlsMode,
		PaceMode:            c.cfg.PaceMode,
		AllowRemoteUpgrade:  &allowUp,
		ClientTimeMs:        time.Now().UnixMilli(),
		Timezone:            c.cfg.Timezone,
		LocalLimits:         c.cfg.LocalLimits,
		HasLocalLimits:      true,
		SyncLocalLimits:     syncLimits,
		ExplicitLocalLimits: c.cfg.ExplicitLocalLimits,
		GeoHint:             c.cfg.GeoHint,
	})
	wctx, wcan := context.WithTimeout(sessCtx, 5*time.Second)
	if err := conn.Write(wctx, websocket.MessageText, authRaw); err != nil {
		wcan()
		return false, false, err
	}
	wcan()

	// Writer goroutine
	go func() {
		defer sessCancel()
		for {
			select {
			case <-sessCtx.Done():
				return
			case msg := <-sendCh:
				wc, can := context.WithTimeout(sessCtx, 5*time.Second)
				err := conn.Write(wc, websocket.MessageText, msg)
				can()
				if err != nil {
					return
				}
			}
		}
	}()

	// Native WS Ping/Pong keepalive + read/handshake liveness watchdog (HD-P0-17).
	// Refreshes status.json ONLY after verified Pong replies from a live Coordinator.
	go func() {
		pingTicker := time.NewTicker(pingInterval)
		defer pingTicker.Stop()
		readCheckInterval := max(readTimeout/2, 20*time.Millisecond)
		readTicker := time.NewTicker(readCheckInterval)
		defer readTicker.Stop()
		hsTimer := time.NewTimer(handshakeTimeout)
		defer hsTimer.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-hsTimer.C:
				if !authenticated.Load() {
					e := fmt.Errorf("control-plane auth handshake timeout (%s)", handshakeTimeout)
					keepaliveErr.Store(&e)
					sessCancel()
					_ = conn.CloseNow()
					return
				}
			case <-readTicker.C:
				if time.Since(time.Unix(0, lastPeerSeen.Load())) > readTimeout {
					e := fmt.Errorf("ws peer read timeout (%s)", readTimeout)
					keepaliveErr.Store(&e)
					sessCancel()
					_ = conn.CloseNow()
					return
				}
			case <-pingTicker.C:
				pCtx, pCancel := context.WithTimeout(sessCtx, pingTimeout)
				pingErr := conn.Ping(pCtx)
				pCancel()
				if pingErr != nil {
					e := fmt.Errorf("ws ping/pong timeout: %w", pingErr)
					keepaliveErr.Store(&e)
					sessCancel()
					_ = conn.CloseNow()
					return
				}
				lastPeerSeen.Store(time.Now().UnixNano())
				if authenticated.Load() {
					c.writeStatus(true)
				}
			}
		}
	}()

	// Heartbeat goroutine (every 15s) — intentionally does NOT refresh status.json so zombie half-open
	// connections can never masquerade as healthy online nodes (HD-P0-17).
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				if authenticated.Load() {
					c.queueHeartbeat(sendCh)
				}
			}
		}
	}()

	var sentBytes, receivedBytes atomic.Uint64
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var last protocol.TransferProgress
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				if !authenticated.Load() {
					continue
				}
				current := protocol.TransferProgress{SentBytes: sentBytes.Load(), ReceivedBytes: receivedBytes.Load()}
				if current == last {
					continue
				}
				msg, _ := protocol.MarshalEnvelope("transfer_progress", current)
				select {
				case sendCh <- msg:
					last = current
				default:
				}
			}
		}
	}()

	// Background endpoint_secret rotation + TLS cert rotation/BYOC reload (§4.2, §4.7.4, §4.7.5)
	go c.maintenanceLoop(sessCtx, sendCh)

	// Read loop
	var lastStatusWrite time.Time
	taskCancels := make(map[string]context.CancelFunc)
	var taskMu sync.Mutex
	for {
		_, data, err := conn.Read(sessCtx)
		if err != nil {
			if ke := keepaliveErr.Load(); ke != nil {
				return false, isStable(), *ke
			}
			return false, isStable(), err
		}
		now := time.Now()
		lastPeerSeen.Store(now.UnixNano())
		if authenticated.Load() && now.Sub(lastStatusWrite) >= 15*time.Second {
			lastStatusWrite = now
			c.writeStatus(true)
		}
		var env struct {
			Type                string          `json:"type"`
			Payload             json.RawMessage `json:"payload"`
			CoordinatorProbeIPs []string        `json:"coordinator_probe_ips,omitempty"`
		}
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}

		switch env.Type {
		case "auth_challenge":
			var challenge string
			if err := json.Unmarshal(env.Payload, &challenge); err != nil {
				return false, false, errors.New("invalid node authentication challenge")
			}
			if !strings.HasPrefix(challenge, "FLUXNET_AGENT_AUTH_V1:") ||
				len(challenge) != len("FLUXNET_AGENT_AUTH_V1:")+64 {
				return false, false, errors.New("invalid node authentication challenge")
			}
			// HD-P0-14: apply CoordinatorProbeIPs immediately BEFORE inbound probe runs.
			if len(env.CoordinatorProbeIPs) > 0 {
				c.transport.SetCoordinatorIPs(env.CoordinatorProbeIPs...)
			}
			proof := ed25519.Sign(c.id.PrivateKey, []byte(challenge))
			msg, _ := protocol.MarshalEnvelope("auth_proof", hex.EncodeToString(proof))
			select {
			case sendCh <- msg:
			case <-sessCtx.Done():
				return false, false, sessCtx.Err()
			}

		case "auth_ack":
			var ack protocol.AuthAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err == nil {
				pub, err := hex.DecodeString(ack.CoordinatorPub)
				if err != nil || len(pub) != ed25519.PublicKeySize {
					return false, false, errors.New("invalid Coordinator task signing public key")
				}
				c.transport.SetCoordinatorPubKey(pub)
				c.quota.ApplyRemote(ack.EffectiveLimits)
				if syncLimits && ack.LimitsSynced {
					c.markLocalLimitsSynced()
				}
				if len(ack.CoordinatorProbeIPs) > 0 {
					c.transport.SetCoordinatorIPs(ack.CoordinatorProbeIPs...)
				}
				if ack.SecurityPolicy != nil {
					c.transport.SetSecurityPolicy(*ack.SecurityPolicy)
					c.stateMu.Lock()
					c.secPolicy = *ack.SecurityPolicy
					c.stateMu.Unlock()
				}
				// §11 Clock skew check (>30s warning)
				var skewSec int64
				if ack.ServerTimeMs > 0 {
					skewSec = (time.Now().UnixMilli() - ack.ServerTimeMs) / 1000
					if skewSec > 30 || skewSec < -30 {
						log.Printf("[agent %s] WARNING: system clock skew is %ds vs Coordinator (>30s); enable NTP/chrony!", c.id.NodeID[:8], skewSec)
					}
				}
				c.stateMu.Lock()
				c.reachability = ack.Reachability
				c.lastProbeOK = ack.Reachability == "public"
				c.probeError = ack.ProbeError
				c.portError = ack.PortError
				c.clockSkewSec = skewSec
				c.stateMu.Unlock()
				firstAuth := !authenticated.Swap(true)
				authedAtNano.Store(time.Now().UnixNano())
				lastStatusWrite = time.Now()
				c.writeStatus(true)

				// Confirm any pending self-upgrade once online stably for 30s (HD-P0-16).
				if c.cfg.DataDir != "" {
					go func(dataDir string) {
						t := time.NewTimer(stableSessionResetWindow)
						defer t.Stop()
						select {
						case <-t.C:
							_ = updater.ConfirmUpgradeHealthy(dataDir)
						case <-sessCtx.Done():
						}
					}(c.cfg.DataDir)
				}

				if ack.PortError != "" {
					log.Printf("[agent %s] WARNING: port rejected by platform policy (%s); running in NAT mode", c.id.NodeID[:8], ack.PortError)
				}
				log.Printf("[agent %s] online as %s (%s, reach=%s, stack=%s, mode=%s)",
					shortID(ack.NodeID), ack.AccountAlias, ack.GeoLabel, ack.Reachability, c.cfg.IPStack, c.cfg.InstallMode)
				if firstAuth {
					c.queueHeartbeat(sendCh)
					go c.retryPendingReceipts(sessCtx, sendCh)
				}
			}

		case "config_push":
			var cfgPush protocol.ConfigPushPayload
			if err := json.Unmarshal(env.Payload, &cfgPush); err == nil {
				c.quota.ApplyRemote(cfgPush.EffectiveLimits)
				if cfgPush.SecurityPolicy != nil {
					c.transport.SetSecurityPolicy(*cfgPush.SecurityPolicy)
					c.stateMu.Lock()
					c.secPolicy = *cfgPush.SecurityPolicy
					c.stateMu.Unlock()
				}
				var portError string
				if cfgPush.ListenPort != nil {
					// Apply port changes in WebSocket order and report the actual socket before acknowledging the configuration.
					portError = c.handleHotPortSwitch(sessCtx, sendCh, cfgPush.ConfigID, *cfgPush.ListenPort, cfgPush.AdvertisePort)
				}
				if cfgPush.ConfigID != 0 {
					select {
					case sendCh <- c.heartbeatMessage():
					case <-sessCtx.Done():
					}

					msg, _ := protocol.MarshalEnvelope("config_ack", protocol.ConfigAckPayload{ConfigID: cfgPush.ConfigID, Error: portError})
					select {
					case sendCh <- msg:
					case <-sessCtx.Done():
					}
				}
				if cfgPush.Action == "rotate_secret" {
					go c.performSecretRotation(sessCtx, sendCh)
				}
				log.Printf("[agent %s] applied remote config_push (perTask=%dMB, interval=%ds)",
					c.id.NodeID[:8], cfgPush.EffectiveLimits.LimitPerTaskBytes/(1024*1024), cfgPush.EffectiveLimits.MinTaskIntervalSec)
			}

		case "secret_rotate_ack":
			var ack protocol.SecretRotateAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err == nil {
				if ack.Reachability != "" {
					c.stateMu.Lock()
					c.reachability = ack.Reachability
					c.lastProbeOK = ack.Reachability == "public"
					c.probeError = ack.ProbeError
					c.stateMu.Unlock()
					c.writeStatus(true)
				}
				log.Printf("[agent %s] endpoint secret rotation ack v%d (ok=%v, reach=%s)", c.id.NodeID[:8], ack.SecretVersion, ack.OK, ack.Reachability)
			}

		case "upgrade_push":
			var upReq protocol.UpgradePushPayload
			if err := json.Unmarshal(env.Payload, &upReq); err == nil {
				go c.handleRemoteUpgrade(sessCtx, sendCh, upReq)
			}

		case "kick_blocked":
			var kick protocol.KickBlockedPayload
			_ = json.Unmarshal(env.Payload, &kick)
			if kick.Code == "REGION_BLOCKED" || kick.Code == "403_REGION_BLOCKED" {
				log.Printf("[agent %s] REGION_BLOCKED: 当前网络所在地区暂不支持接入（%s） / Current network region is not supported (%s) — stopping auto-reconnect",
					c.id.NodeID[:8], kick.Reason, kick.Code)
			} else {
				log.Printf("[agent %s] KICKED (%s): %s — stopping auto-reconnect", c.id.NodeID[:8], kick.Code, kick.Reason)
			}
			return true, false, errors.New(kick.Code + ": " + kick.Reason)

		case "error":
			var rejected struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			if json.Unmarshal(env.Payload, &rejected) == nil && strings.HasPrefix(rejected.Code, "401_") {
				log.Printf("[agent %s] authentication rejected (%s): %s — stopping auto-reconnect",
					shortID(c.id.NodeID), rejected.Code, rejected.Message)
				return true, false, errors.New(rejected.Code + ": " + rejected.Message)
			}
			log.Printf("[agent %s] server error: %s", shortID(c.id.NodeID), string(env.Payload))

		case "receipt_ack":
			var ack protocol.ReceiptAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err == nil {
				c.handleReceiptAck(ack)
				if ack.OK {
					log.Printf("[agent %s] receipt verified task=%s… rewards=(A:%s, B:%s uFlux)", c.id.NodeID[:8], shortID(ack.TaskID), ack.SenderReward, ack.ReceiverReward)
				} else if !ack.Retryable {
					log.Printf("[agent %s] receipt rejected task=%s… err=%s", c.id.NodeID[:8], shortID(ack.TaskID), ack.Error)
				}
			}

		case "task_cancel":
			var signal protocol.TaskSignal
			if json.Unmarshal(env.Payload, &signal) == nil {
				taskMu.Lock()
				if cancel := taskCancels[signal.TaskID]; cancel != nil {
					cancel()
				}
				taskMu.Unlock()
			}

		case "task_assign":
			var assign protocol.TaskAssignPayload
			if err := json.Unmarshal(env.Payload, &assign); err != nil {
				continue
			}
			var slot *atomic.Bool
			if assign.Role == "sender" {
				slot = &c.sendBusy
			} else {
				slot = &c.recvBusy
			}
			taskMu.Lock()
			id := assign.Token.TaskID
			if taskCancels[id] != nil {
				taskMu.Unlock()
				continue
			}
			if !slot.CompareAndSwap(false, true) {
				taskMu.Unlock()
				failMsg, _ := protocol.MarshalEnvelope("task_failed", protocol.TaskDiagnosticPayload{
					TaskID: assign.Token.TaskID,
					Stage:  "busy",
				})
				select {
				case sendCh <- failMsg:
				default:
				}
				continue
			}
			taskCtx, cancel := context.WithDeadline(sessCtx, time.Unix(assign.Token.ExpiresUnix, 0))
			taskCancels[id] = cancel
			taskMu.Unlock()
			bytes := &receivedBytes
			if assign.Role == "sender" {
				bytes = &sentBytes
			}
			go func() {
				defer cancel()
				c.handleTask(sessCtx, taskCtx, assign, sendCh, func(n uint64) { bytes.Add(n) }, func() {
					taskMu.Lock()
					delete(taskCancels, id)
					slot.Store(false)
					taskMu.Unlock()
				})
			}()
		}
	}
}

func (c *Client) handleReceiptAck(ack protocol.ReceiptAckPayload) {
	if ack.TaskID != "" && (ack.OK || !ack.Retryable) {
		c.ackPendingReceipt(ack.TaskID)
	}
}

func (c *Client) maintenanceLoop(ctx context.Context, sendCh chan<- []byte) {
	certTicker := time.NewTicker(1 * time.Hour)
	defer certTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-certTicker.C:
			c.stateMu.RLock()
			rotHours := c.secPolicy.SecretRotateHours
			c.stateMu.RUnlock()
			if rotHours <= 0 {
				rotHours = 24
			}
			// §4.2 Auto-rotate endpoint_secret based on persisted rotated_at (survives WS reconnects)
			if time.Since(c.id.SecretRotatedAt()) >= time.Duration(rotHours)*time.Hour {
				c.performSecretRotation(ctx, sendCh)
			}
			// §4.7.5 Check custom cert reload every hour; §4.7.4 rotate 90d self-signed cert every 30 days (<=60d left)
			_, _, notAfterUnix, mode := c.id.TLSMeta()
			var changed bool
			var err error
			if mode == "custom" {
				changed, err = c.id.ReloadCustomCertIfChanged()
			} else if time.Until(time.Unix(notAfterUnix, 0)) <= 60*24*time.Hour {
				changed, err = c.id.RotateTransportCert()
			}
			if err != nil {
				log.Printf("[agent %s] TLS cert check/rotate warning: %v", c.id.NodeID[:8], err)
			} else if changed {
				spkiHex, sigHex, nextExp, nextMode := c.id.TLSMeta()
				msg, _ := protocol.MarshalEnvelope("tls_cert_update", protocol.TLSCertUpdatePayload{
					TLSSPKISHA256: spkiHex,
					TLSBindingSig: sigHex,
					TLSNotAfter:   nextExp,
					TLSCertMode:   nextMode,
				})
				select {
				case sendCh <- msg:
					log.Printf("[agent %s] reported rotated/reloaded TLS cert SPKI=%s…", c.id.NodeID[:8], spkiHex[:12])
				case <-ctx.Done():
					return
				}
			}
		}
	}
}

func (c *Client) performSecretRotation(ctx context.Context, sendCh chan<- []byte) {
	c.stateMu.RLock()
	graceMin := c.secPolicy.SecretGraceMinutes
	c.stateMu.RUnlock()
	if graceMin <= 0 {
		graceMin = 10
	}
	nextSec, nextVer, err := c.id.RotateEndpointSecret(time.Duration(graceMin) * time.Minute)
	if err != nil {
		log.Printf("[agent %s] endpoint secret rotation failed: %v", c.id.NodeID[:8], err)
		return
	}
	msg, _ := protocol.MarshalEnvelope("secret_rotate", protocol.SecretRotatePayload{
		EndpointSecret: hex.EncodeToString(nextSec),
		SecretVersion:  nextVer,
	})
	select {
	case sendCh <- msg:
		log.Printf("[agent %s] rotated endpoint secret -> v%d (grace=%dm)", c.id.NodeID[:8], nextVer, graceMin)
	case <-ctx.Done():
	}
}

func (c *Client) heartbeatMessage() []byte {
	usedD, usedM, remD, remM, exhausted, quota := c.quota.HeartbeatQuota()
	st := "idle"
	if exhausted {
		st = "quota_sleep"
	} else if c.sendBusy.Load() && c.recvBusy.Load() {
		st = "busy"
	}
	hb, _ := protocol.MarshalEnvelope("heartbeat", protocol.HeartbeatPayload{
		Status:           st,
		RemDailyBytes:    remD,
		RemMonthlyBytes:  remM,
		UsedDailyBytes:   usedD,
		UsedMonthlyBytes: usedM,
		Quota:            quota,
	})
	return hb
}

func (c *Client) handleHotPortSwitch(ctx context.Context, sendCh chan<- []byte, configID uint64, targetPort int, targetAdvPort *int) string {
	c.stateMu.RLock()
	curListen := c.listenPort
	c.stateMu.RUnlock()

	desiredAdv := targetPort
	if targetAdvPort != nil && *targetAdvPort >= 0 {
		desiredAdv = *targetAdvPort
	}
	actualPort := curListen
	var bindErrStr string
	if targetPort != curListen {
		p, err := c.transport.RebindListener(targetPort)
		if err != nil {
			bindErrStr = err.Error()
			log.Printf("[agent %s] hot port switch to :%d failed (keeping :%d): %v", c.id.NodeID[:8], targetPort, curListen, err)
		} else {
			actualPort = p
			if targetAdvPort == nil {
				desiredAdv = actualPort
			}
			log.Printf("[agent %s] hot-switched TLS data-plane port :%d -> :%d (advertise=%d)", c.id.NodeID[:8], curListen, actualPort, desiredAdv)
		}
	}

	if bindErrStr == "" {
		c.stateMu.Lock()
		c.listenPort = actualPort
		c.advertisePort = desiredAdv
		c.stateMu.Unlock()
		c.writeStatus(true)
	}
	msg, _ := protocol.MarshalEnvelope("port_changed", protocol.PortChangedPayload{
		ConfigID:      configID,
		ListenPort:    actualPort,
		AdvertisePort: desiredAdv,
		Error:         bindErrStr,
	})
	select {
	case sendCh <- msg:
	case <-ctx.Done():
	}
	return bindErrStr
}

func (c *Client) handleTask(ctx, taskCtx context.Context, assign protocol.TaskAssignPayload, sendCh chan<- []byte, progress func(uint64), release func()) {
	var ready func()
	if assign.ListenerReady {
		ready = func() {
			msg, _ := protocol.MarshalEnvelope("task_ready", protocol.TaskSignal{TaskID: assign.Token.TaskID})
			select {
			case sendCh <- msg:
			case <-taskCtx.Done():
			}
		}
	}
	res := c.transport.ExecuteTaskWithProgress(taskCtx, assign, ready, progress)
	// A terminal report can immediately cause the Coordinator to assign the next task.
	release()
	c.queueHeartbeat(sendCh)
	if res.Err != nil {
		if errors.Is(taskCtx.Err(), context.Canceled) {
			return
		}
		log.Printf("[agent %s] task %s (%s) failed: %v", c.id.NodeID[:8], shortID(assign.Token.TaskID), assign.Role, res.Err)
		failMsg, _ := protocol.MarshalEnvelope("task_failed", protocol.TaskDiagnosticPayload{
			TaskID: res.TaskID, Stage: res.Stage, Telemetry: res.Telemetry,
		})
		select {
		case sendCh <- failMsg:
		case <-ctx.Done():
		}
		return
	}

	if assign.Role == "sender" {
		sentMsg, _ := protocol.MarshalEnvelope("task_sent", protocol.TaskDiagnosticPayload{
			TaskID: res.TaskID, DurationMs: res.DurationMs, Telemetry: res.Telemetry,
		})
		select {
		case sendCh <- sentMsg:
		case <-ctx.Done():
		}
		return
	}

	payload := protocol.ReceiptSubmitPayload{
		TaskID:     res.TaskID,
		SampleHash: res.SampleHash,
		FullHash:   res.FullHash,
		DurationMs: res.DurationMs,
		Telemetry:  res.Telemetry,
		SigA:       res.SigA,
		SigB:       res.SigB,
	}
	c.enqueuePendingReceipt(payload)
}

func (c *Client) handleRemoteUpgrade(ctx context.Context, sendCh chan<- []byte, req protocol.UpgradePushPayload) {
	report := func(stage, msg string) {
		raw, err := protocol.MarshalEnvelope("upgrade_status", protocol.UpgradeStatusPayload{
			TargetVersion:  req.TargetVersion,
			CurrentVersion: c.cfg.Version,
			Stage:          stage,
			Message:        msg,
		})
		if err != nil {
			return
		}
		select {
		case sendCh <- raw:
		case <-ctx.Done():
		default:
		}
	}

	if !c.cfg.AllowRemoteUpgrade {
		log.Printf("[agent %s] ignoring remote upgrade_push (disabled by local configuration)", shortID(c.id.NodeID))
		report("skipped", "remote upgrade disabled by local node configuration")
		return
	}
	if !c.upgrading.CompareAndSwap(false, true) {
		report("skipped", "upgrade already in progress")
		return
	}
	defer c.upgrading.Store(false)

	deadline := time.Now().Add(30 * time.Second)
	for (c.sendBusy.Load() || c.recvBusy.Load()) && time.Now().Before(deadline) {
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
			return
		}
	}

	upCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Remote upgrade_push NEVER permits downgrade even if Force=true (§7)
	res, err := updater.Perform(upCtx, updater.Config{
		CurrentVersion:        c.cfg.Version,
		GitHubRepo:            c.cfg.GitHubRepo,
		DataDir:               c.cfg.DataDir,
		AllowDowngradeOnForce: false,
	}, req, func(stage, msg string) {
		log.Printf("[agent %s] [upgrade:%s] %s", shortID(c.id.NodeID), stage, msg)
		report(stage, msg)
	})
	if err != nil {
		log.Printf("[agent %s] remote upgrade failed: %v", shortID(c.id.NodeID), err)
		report("failed", err.Error())
		return
	}
	if !res.Upgraded {
		return
	}

	time.Sleep(350 * time.Millisecond)
	c.transport.Close()
	if err := updater.RestartProcess(res.ExePath); err != nil {
		log.Printf("[agent %s] restart after upgrade failed (%v); rolling back .bak", shortID(c.id.NodeID), err)
		if rbErr := updater.RollbackBinary(res.ExePath); rbErr != nil {
			log.Printf("[agent %s] rollback failed: %v", shortID(c.id.NodeID), rbErr)
		} else {
			_ = updater.ConfirmUpgradeHealthy(c.cfg.DataDir)
		}
		report("failed", "installed but restart failed (rolled back): "+err.Error())
	}
}

func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
