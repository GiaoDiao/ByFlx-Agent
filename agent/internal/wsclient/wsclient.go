package wsclient

import (
	"context"
	"crypto/ed25519"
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

	"fluxnet/agent/internal/coordclock"
	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/agent/internal/transport"
	"fluxnet/agent/internal/updater"
	"fluxnet/pkg/protocol"

	"github.com/coder/websocket"
)

const (
	pendingReceiptsFilename = "pending_receipts.json"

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
	PreferFamily       int
	ServerURL          string
	FluxToken          string
	DataDir            string
	ListenPort         int
	AdvertisePort      int
	ListenHost         string
	AdvertiseHost      string
	IPStack            string
	Version            string
	InstallMode        string
	RunAsRoot          bool
	Timezone           string
	GeoHint            string
	GitHubRepo         string
	CoordProbeIPs      []string
	AllowRemoteUpgrade bool
	DevMode            bool
	LocalLimits        protocol.LocalLimits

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

	stateMu         sync.RWMutex
	portManaged     bool
	listenPort      int
	advertisePort   int
	reachability    string
	lastProbeOK     bool
	probeError      string
	portError       string
	clockSkewSec    int64
	secPolicy       protocol.AgentRuntimeSecurity
	bound           atomic.Bool
	receiptsBlocked atomic.Bool
	receiptsDamaged bool

	receiptMu       sync.Mutex
	pendingReceipts map[string]protocol.ReceiptSubmitPayload
	receiptWake     chan struct{}
	heartbeatMu     sync.Mutex
	statusMu        sync.Mutex
	rejectionCode   string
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
	c := &Client{
		cfg:           cfg,
		id:            id,
		quota:         q,
		transport:     tr,
		listenPort:    cfg.ListenPort,
		advertisePort: cfg.AdvertisePort,
		reachability:  "nat",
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
	c.bound.Store(id != nil && !id.NewlyCreated)
	return c
}

func (c *Client) pendingReceiptsPath() string {
	return filepath.Join(c.cfg.DataDir, pendingReceiptsFilename)
}

func (c *Client) loadPendingReceipts() {
	if c.cfg.DataDir == "" {
		return
	}
	raw, err := os.ReadFile(c.pendingReceiptsPath())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var list []protocol.ReceiptSubmitPayload
	if err != nil || json.Unmarshal(raw, &list) != nil || list == nil {
		c.receiptsDamaged = true
		c.receiptsBlocked.Store(true)
		log.Print("[agent] pending receipt queue unreadable; refusing new transfers")
		return
	}
	for _, r := range list {
		if r.TaskID == "" || c.pendingReceipts[r.TaskID].TaskID != "" {
			c.receiptsDamaged = true
			c.receiptsBlocked.Store(true)
			return
		}
		c.pendingReceipts[r.TaskID] = r
	}
	c.receiptsBlocked.Store(len(c.pendingReceipts) >= 256)
}

func (c *Client) persistPendingReceiptsLocked() {
	if c.cfg.DataDir == "" || c.receiptsDamaged {
		return
	}
	err := c.saveQueueLocked()
	if err != nil && !c.receiptsBlocked.Load() {
		log.Printf("[agent] cannot persist receipts; suspending transfers: %v", err)
	}
	c.receiptsBlocked.Store(err != nil || len(c.pendingReceipts) >= 256)
}

func (c *Client) saveQueueLocked() error {
	list := make([]protocol.ReceiptSubmitPayload, 0, len(c.pendingReceipts))
	for _, r := range c.pendingReceipts {
		list = append(list, r)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(c.cfg.DataDir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(c.cfg.DataDir, ".pending-receipts-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), c.pendingReceiptsPath())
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
		if c.receiptsBlocked.Load() && len(c.pendingReceipts) < 256 {
			c.persistPendingReceiptsLocked()
		}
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

func (c *Client) queueHeartbeat(sendCh chan<- []byte, nonce string) {
	c.heartbeatMu.Lock()
	defer c.heartbeatMu.Unlock()
	select {
	case sendCh <- c.heartbeatMessage(nonce):
	default:
	}
}

func (c *Client) writeStatus(online bool) {
	c.statusMu.Lock()
	defer c.statusMu.Unlock()
	now := time.Now().UTC()
	state := "disconnected"
	var lastSeen time.Time
	if c.rejectionCode != "" {
		state = "rejected"
		online = false
	} else if online {
		state = "connected"
		lastSeen = now
	}
	c.stateMu.RLock()
	st := StatusSnapshot{
		PortManaged:   c.portManaged,
		NodeID:        c.id.NodeID,
		Version:       c.cfg.Version,
		Online:        online,
		State:         state,
		RejectionCode: c.rejectionCode,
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

// Rejection is terminal for this run. Never persist a server-supplied message or ticket.
type Rejection struct {
	Code    string
	message string
}

func (e *Rejection) Error() string { return e.Code + ": " + e.message }

func (c *Client) reject(code, message string) error {
	switch code {
	case "401_INVALID_KEY", "401_KEY_REQUIRED", "401_INVALID_PROOF", "401_KEY_PROOF_REQUIRED",
		"403_DETACHED", "403_BANNED", "403_REGION_BLOCKED", "REGION_BLOCKED", "HTTP_401", "HTTP_403":
	default:
		code = "ACCESS_REJECTED"
	}
	c.statusMu.Lock()
	c.rejectionCode = code
	c.statusMu.Unlock()
	return &Rejection{Code: code, message: message}
}

// Run retries transient network failures, but not explicit access denials.
func (c *Client) Run(ctx context.Context) error {
	if err := ValidateControlServerURL(c.cfg.ServerURL, c.cfg.DevMode); err != nil {
		return err
	}
	token := strings.TrimSpace(c.cfg.FluxToken)
	if token == "" && !c.bound.Load() {
		return ErrAccessKeyRequired
	}
	if err := ValidateAccessKeyFormat(token); token != "" && err != nil {
		return err
	}
	c.cfg.FluxToken = token
	c.writeStatus(false)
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
			log.Printf("[agent %s] disconnected: %s (retrying in %s, attempt=%d)", shortID(c.id.NodeID), networkReason(err), wait.Round(time.Millisecond), attempt)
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
	if token == "" && !c.bound.Load() {
		return true, false, ErrAccessKeyRequired
	}
	if err := ValidateAccessKeyFormat(token); token != "" && err != nil {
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
	var conn *websocket.Conn
	var resp *http.Response
	if c.cfg.PreferFamily != 0 {
		client := familyClient(c.cfg.PreferFamily)
		defer client.CloseIdleConnections()
		preferred, stop := context.WithTimeout(dialCtx, 5*time.Second)
		conn, resp, err = websocket.Dial(preferred, c.cfg.ServerURL, &websocket.DialOptions{HTTPClient: client})
		stop()
	}
	if conn == nil && resp == nil {
		conn, resp, err = websocket.Dial(dialCtx, c.cfg.ServerURL, nil)
	}
	cancel()
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return true, false, c.reject(fmt.Sprintf("HTTP_%d", resp.StatusCode), "control connection denied")
		}
		if resp != nil && resp.StatusCode == http.StatusServiceUnavailable {
			return false, false, &maintenanceRetryError{delay: maintenanceRetryDelay(resp.Header.Get("Retry-After"), time.Now()), cause: err}
		}
		return false, false, err
	}
	defer conn.CloseNow()
	defer c.transport.Clock.EndProbe()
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
	sessionStart := time.Now()
	elapsed := func() int64 { return time.Since(sessionStart).Nanoseconds() }
	lastPeerSeen.Store(elapsed())

	isStable := func() bool {
		ts := authedAtNano.Load()
		return ts > 0 && time.Duration(elapsed()-ts) >= stableSessionResetWindow
	}

	// Gather §5.1 security & endpoint config for first-connect reporting
	secBytes, secVer := c.id.CurrentEndpointSecret()
	spkiHex, bindSigHex, tlsNotAfter, tlsMode := c.id.TLSMeta()
	allowUp := c.remoteUpgradeAllowed()
	capabilities := []string{protocol.CapDuplex, protocol.CapHashPathV1, protocol.CapSignedUpgradeV1, protocol.CapConfigAckV1, protocol.CapQuotaSnapshot, protocol.CapTaskReady, protocol.CapFamilyCheck}
	if allowUp {
		capabilities = append(capabilities, protocol.CapRemoteUpgradeOptIn)
	}
	c.stateMu.RLock()
	curListen := c.listenPort
	curAdv := c.advertisePort
	c.stateMu.RUnlock()

	var appliedVersion int64
	authRaw, _ := protocol.MarshalEnvelope("auth", protocol.AuthPayload{
		FluxToken:          c.cfg.FluxToken,
		KeyChallenge:       true,
		PublicKey:          c.id.PubKeyHex,
		ListenPort:         curListen,
		AdvertisePort:      curAdv,
		ListenHost:         c.cfg.ListenHost,
		AdvertiseHost:      c.cfg.AdvertiseHost,
		IPStack:            c.cfg.IPStack,
		Version:            c.cfg.Version,
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		InstallMode:        c.cfg.InstallMode,
		RunAsRoot:          c.cfg.RunAsRoot,
		Capabilities:       capabilities,
		EndpointSecret:     hex.EncodeToString(secBytes),
		SecretVersion:      secVer,
		TLSSPKISHA256:      spkiHex,
		TLSBindingSig:      bindSigHex,
		TLSNotAfter:        tlsNotAfter,
		TLSCertMode:        tlsMode,
		AllowRemoteUpgrade: &allowUp,
		ClientTimeMs:       time.Now().UnixMilli(),
		Timezone:           c.cfg.Timezone,
		GeoHint:            c.cfg.GeoHint,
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
				if time.Duration(elapsed()-lastPeerSeen.Load()) > readTimeout {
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
					if sessCtx.Err() != nil {
						return
					}
					e := fmt.Errorf("ws ping/pong timeout: %w", pingErr)
					keepaliveErr.Store(&e)
					sessCancel()
					_ = conn.CloseNow()
					return
				}
				lastPeerSeen.Store(elapsed())
				if authenticated.Load() {
					c.writeStatus(true)
				}
			}
		}
	}()

	var syncState sessionSync
	// Heartbeats never refresh status.json; only a live coordinator can do so.
	heartbeats := func() {
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case tick := <-ticker.C:
				nonce, stale := syncState.probe(tick)
				if stale {
					e := errors.New("coordinator time sync expired")
					keepaliveErr.Store(&e)
					sessCancel()
					_ = conn.CloseNow()
					return
				}
				c.queueHeartbeat(sendCh, nonce)
			}
		}
	}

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

	// Read loop
	var lastStatusWrite, lastFamilyCheck time.Time
	taskCancels := make(map[string]context.CancelFunc)
	var taskMu sync.Mutex
	for {
		_, data, err := conn.Read(sessCtx)
		if err != nil {
			if ctx.Err() != nil {
				return false, isStable(), ctx.Err()
			}
			if ke := keepaliveErr.Load(); ke != nil {
				return false, isStable(), *ke
			}
			return false, isStable(), err
		}
		now := time.Now()
		lastPeerSeen.Store(elapsed())
		if authenticated.Load() && now.Sub(lastStatusWrite) >= 15*time.Second {
			lastStatusWrite = now
			c.writeStatus(true)
		}
		var env struct {
			Type                string          `json:"type"`
			Payload             json.RawMessage `json:"payload"`
			CoordinatorProbeIPs []string        `json:"coordinator_probe_ips,omitempty"`
			ServerTimeMs        int64           `json:"server_time_ms,omitempty"`
		}
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}

		switch env.Type {
		case "auth_challenge":
			if authenticated.Load() {
				continue
			}
			var challenge string
			if err := json.Unmarshal(env.Payload, &challenge); err != nil {
				return false, false, errors.New("invalid node authentication challenge")
			}
			if !strings.HasPrefix(challenge, "FLUXNET_AGENT_AUTH_V1:") ||
				len(challenge) != len("FLUXNET_AGENT_AUTH_V1:")+64 {
				return false, false, errors.New("invalid node authentication challenge")
			}
			// The coordinator probes our listener before auth_ack. No tasks or quota
			// updates are accepted until the definitive timestamp in auth_ack.
			c.transport.Clock.BeginProbe(env.ServerTimeMs, now)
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

		case "family_check":
			var check protocol.FamilyCheckRequest
			if authenticated.Load() && c.cfg.IPStack == "dual" && now.Sub(lastFamilyCheck) >= 20*time.Second && json.Unmarshal(env.Payload, &check) == nil {
				lastFamilyCheck = now
				go c.checkFamily(sessCtx, check)
			}

		case "time_sync":
			var reply protocol.TimeSyncReply
			if !authenticated.Load() || json.Unmarshal(env.Payload, &reply) != nil {
				continue
			}
			if syncState.needsReconnect(&c.transport.Clock, reply, now) {
				return false, isStable(), errors.New("coordinator clock changed; resynchronizing")
			}

		case "auth_ack":
			if authenticated.Load() {
				continue
			}
			var ack protocol.AuthAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err == nil {
				pub, err := hex.DecodeString(ack.CoordinatorPub)
				if err != nil || len(pub) != ed25519.PublicKeySize {
					return false, false, errors.New("invalid Coordinator task signing public key")
				}
				if !c.transport.Clock.Start(ack.ServerTimeMs, now) {
					if coordclock.ValidTime(ack.ServerTimeMs) {
						return false, false, errors.New("coordinator time jump requires confirmation")
					}
					return false, false, errors.New("missing or invalid coordinator time")
				}
				c.transport.SetCoordinatorPubKey(pub)
				c.bound.Store(true)
				if IsInstallTicket(c.cfg.FluxToken) {
					c.cfg.FluxToken = ""
					if c.cfg.DataDir != "" {
						_ = os.Remove(filepath.Join(c.cfg.DataDir, "install.ticket"))
					}
				}
				// A fast host may have generated a not-yet-valid self-signed cert.
				// Reconnect to advertise the new pin before accepting assignments.
				serverNow := c.transport.Clock.Now()
				if tlsMode == "self_signed" && (time.Unix(tlsNotAfter, 0).Sub(serverNow) < 7*24*time.Hour || protocol.VerifyCertValidity(c.id.ClientTLSCert().Leaf, serverNow) != nil) {
					if _, err := c.id.RotateTransportCertAt(serverNow); err != nil {
						return false, false, err
					}
					return false, false, errors.New("transport certificate renewed with coordinator time")
				}
				if err := c.id.InitSecretClock(serverNow); err != nil {
					return false, false, err
				}
				if err := c.quota.ApplyRemote(ack.EffectiveLimits); err != nil {
					return false, false, err
				}
				appliedVersion = ack.ConfigVersion
				if len(ack.CoordinatorProbeIPs) > 0 {
					c.transport.SetCoordinatorIPs(ack.CoordinatorProbeIPs...)
				}
				if ack.SecurityPolicy != nil {
					c.transport.SetSecurityPolicy(*ack.SecurityPolicy)
					c.stateMu.Lock()
					c.secPolicy = *ack.SecurityPolicy
					c.stateMu.Unlock()
				}
				skewSec := (now.UnixMilli() - ack.ServerTimeMs) / 1000
				if skewSec > 30 || skewSec < -30 {
					log.Printf("[agent %s] coordinator time synchronized (host offset=%ds)", shortID(c.id.NodeID), skewSec)
				}
				c.stateMu.Lock()
				c.portManaged = ack.PortManaged
				c.reachability = ack.Reachability
				c.lastProbeOK = ack.Reachability == "public"
				c.probeError = ack.ProbeError
				c.portError = ack.PortError
				c.clockSkewSec = skewSec
				c.stateMu.Unlock()
				authenticated.Store(true)
				authedAtNano.Store(elapsed())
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
					log.Printf("[agent %s] WARNING: port rejected by platform policy; running in NAT mode", c.id.NodeID[:8])
				}
				log.Printf("[agent %s] online (reach=%s, stack=%s, mode=%s)",
					shortID(c.id.NodeID), reachabilityLabel(ack.Reachability), c.cfg.IPStack, c.cfg.InstallMode)
				syncState.lastGood = now
				nonce, _ := syncState.probe(time.Now())
				c.queueHeartbeat(sendCh, nonce)
				go heartbeats()
				go c.maintenanceLoop(sessCtx, sendCh)
				go c.retryPendingReceipts(sessCtx, sendCh)
			}

		case "config_push":
			if !authenticated.Load() {
				continue
			}
			var cfgPush protocol.ConfigPushPayload
			if err := json.Unmarshal(env.Payload, &cfgPush); err == nil {
				if cfgPush.ConfigVersion < appliedVersion && cfgPush.ConfigID != 0 {
					continue
				}
				if cfgPush.ConfigID != 0 {
					if err := c.quota.ApplyRemote(cfgPush.EffectiveLimits); err != nil {
						msg, _ := protocol.MarshalEnvelope("config_ack", protocol.ConfigAckPayload{ConfigID: cfgPush.ConfigID, ConfigVersion: cfgPush.ConfigVersion, Error: "quota_persist_failed"})
						select {
						case sendCh <- msg:
						case <-sessCtx.Done():
						}
						continue
					}
					appliedVersion = cfgPush.ConfigVersion
				}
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
					case sendCh <- c.heartbeatMessage(""):
					case <-sessCtx.Done():
					}

					msg, _ := protocol.MarshalEnvelope("config_ack", protocol.ConfigAckPayload{ConfigID: cfgPush.ConfigID, ConfigVersion: appliedVersion, EffectiveLimits: cfgPush.EffectiveLimits, Error: portError})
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

		case "port_probe_result":
			var result protocol.PortProbeResult
			if authenticated.Load() && json.Unmarshal(env.Payload, &result) == nil {
				c.stateMu.Lock()
				if result.Listen == c.listenPort && result.Advertise == c.advertisePort {
					c.reachability = "nat"
					if result.Public {
						c.reachability = "public"
					}
					c.lastProbeOK = result.Public
					c.probeError = result.Error
				}
				c.stateMu.Unlock()
				c.writeStatus(true)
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
				log.Printf("[agent %s] endpoint secret rotation ack v%d (ok=%v, reach=%s)", c.id.NodeID[:8], ack.SecretVersion, ack.OK, reachabilityLabel(ack.Reachability))
			}

		case "upgrade_push":
			var upReq protocol.UpgradePushPayload
			if err := json.Unmarshal(env.Payload, &upReq); err == nil {
				go c.handleRemoteUpgrade(sessCtx, sendCh, upReq)
			}

		case "kick_blocked":
			var kick protocol.KickBlockedPayload
			_ = json.Unmarshal(env.Payload, &kick)
			return true, false, c.reject(kick.Code, kick.Reason)

		case "error":
			var rejected struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			if json.Unmarshal(env.Payload, &rejected) == nil && (strings.HasPrefix(rejected.Code, "401_") || strings.HasPrefix(rejected.Code, "403_")) {
				return true, false, c.reject(rejected.Code, rejected.Message)
			}
			switch rejected.Code {
			case "400_BAD_AUTH", "400_BAD_KEY", "500_NODE_UPSERT":
			default:
				rejected.Code = "CONTROL_ERROR"
			}
			log.Printf("[agent %s] server error: %s", shortID(c.id.NodeID), rejected.Code)

		case "receipt_ack":
			var ack protocol.ReceiptAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err == nil {
				c.handleReceiptAck(ack)
				if ack.OK {
					log.Printf("[agent %s] receipt verified task=%s… rewards=(A:%s, B:%s uFlux)", c.id.NodeID[:8], shortID(ack.TaskID), ack.SenderReward, ack.ReceiverReward)
				} else if !ack.Retryable {
					log.Printf("[agent %s] receipt rejected task=%s… err=%s", c.id.NodeID[:8], shortID(ack.TaskID), receiptReason(ack.Error))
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
			if !authenticated.Load() || c.receiptsBlocked.Load() || !slot.CompareAndSwap(false, true) {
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
			taskCtx, cancel := context.WithDeadline(sessCtx, c.transport.Clock.Deadline(assign.Token.ExpiresUnix))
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
			if c.transport.Clock.Now().Sub(c.id.SecretRotatedAt()) >= time.Duration(rotHours)*time.Hour {
				c.performSecretRotation(ctx, sendCh)
			}
			// §4.7.5 Check custom cert reload every hour; §4.7.4 rotate 90d self-signed cert every 30 days (<=60d left)
			_, _, notAfterUnix, mode := c.id.TLSMeta()
			var changed bool
			var err error
			if mode == "custom" {
				changed, err = c.id.ReloadCustomCertIfChanged()
			} else if time.Unix(notAfterUnix, 0).Sub(c.transport.Clock.Now()) <= 60*24*time.Hour {
				changed, err = c.id.RotateTransportCertAt(c.transport.Clock.Now())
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
	nextSec, nextVer, err := c.id.RotateEndpointSecret(time.Duration(graceMin)*time.Minute, c.transport.Clock.Now())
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

func (c *Client) heartbeatMessage(nonce string) []byte {
	usedD, usedM, remD, remM, exhausted, quota := c.quota.HeartbeatQuota()
	st := "idle"
	if exhausted {
		st = "quota_sleep"
	} else if c.sendBusy.Load() && c.recvBusy.Load() {
		st = "busy"
	}
	hb, _ := protocol.MarshalEnvelope("heartbeat", protocol.HeartbeatPayload{
		SyncedTimeMs:     c.transport.Clock.Now().UnixMilli(),
		TimeNonce:        nonce,
		Status:           st,
		RemDailyBytes:    remD,
		RemMonthlyBytes:  remM,
		UsedDailyBytes:   usedD,
		UsedMonthlyBytes: usedM,
		HostBusy:         c.receiptsBlocked.Load(),
		Quota:            quota,
	})
	return hb
}

func (c *Client) handleHotPortSwitch(ctx context.Context, sendCh chan<- []byte, configID uint64, targetPort int, targetAdvPort *int) string {
	c.stateMu.RLock()
	curListen := c.listenPort
	c.stateMu.RUnlock()

	desiredAdv := targetPort
	if targetPort != 0 && targetAdvPort != nil && *targetAdvPort > 0 {
		desiredAdv = *targetAdvPort
	}
	actualPort := curListen
	var bindErrStr string
	next := NetworkSettings{Listen: targetPort, Advertise: desiredAdv, Family: c.cfg.PreferFamily}
	commit := func() error {
		if c.cfg.InstallMode == "docker" || c.cfg.DataDir == "" {
			return nil
		}
		return next.save(c.cfg.DataDir)
	}
	if !next.valid() {
		bindErrStr = "invalid_port"
	} else if targetPort != curListen {
		p, err := c.transport.RebindAndCommit(targetPort, commit)
		if err != nil {
			bindErrStr = networkReason(err)
			log.Printf("[agent %s] hot port switch to :%d failed (keeping :%d): %s", c.id.NodeID[:8], targetPort, curListen, bindErrStr)
		} else {
			actualPort = p
			log.Printf("[agent %s] hot-switched TLS data-plane port :%d -> :%d (advertise=%d)", c.id.NodeID[:8], curListen, actualPort, desiredAdv)
		}
	} else if err := commit(); err != nil {
		bindErrStr = "network_save_failed"
	}
	if bindErrStr == "" {
		c.stateMu.Lock()
		c.portManaged = true
		if c.listenPort != actualPort || c.advertisePort != desiredAdv {
			c.reachability = "nat"
			c.lastProbeOK = false
			c.portError = ""
			c.probeError = ""
		}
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
	c.queueHeartbeat(sendCh, "")
	if res.Err != nil {
		if errors.Is(taskCtx.Err(), context.Canceled) {
			return
		}
		log.Printf("[agent %s] task %s (%s) failed: stage=%s reason=%s", shortID(c.id.NodeID), shortID(res.TaskID), assign.Role, res.Stage, networkReason(res.Err))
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

// Local startup policy only: neither config pushes nor Force grant permission.
func (c *Client) remoteUpgradeAllowed() bool {
	return c.cfg.AllowRemoteUpgrade && c.cfg.InstallMode != "docker" && len(updater.EmbeddedReleasePubKeys()) > 0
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

	if !c.remoteUpgradeAllowed() {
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
