package transport

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"fluxnet/agent/internal/coordclock"
	"fluxnet/agent/internal/identity"
	"fluxnet/agent/internal/quota"
	"fluxnet/pkg/protocol"
)

type TaskResult struct {
	TaskID     string
	SampleHash string
	FullHash   string
	SigA       string
	SigB       string
	DurationMs int
	Err        error
	Stage      string
	Telemetry  *protocol.TransferTelemetry
}

type pendingTask struct {
	assign protocol.TaskAssignPayload
	ctx    context.Context
	doneCh chan TaskResult
}

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, protocol.ChunkSize)
		return &b
	},
}

const generic404HTML = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"

// Engine manages the hardened TLS 1.3 + HTTP/1.1 Upgrade data-plane listener & dialer
// with pre-TLS IP filtering, rate/concurrency limiting, one-time HMAC hash paths,
// ECDSA P-256 SPKI pinning, hot port switching, and 64KB chunk streaming (§3.2, §4.1–§4.7).
type Engine struct {
	Clock      coordclock.Clock
	id         *identity.Identity
	quota      *quota.Guard
	coordPub   ed25519.PublicKey
	listenAddr string
	bindHost   string

	lnMu sync.Mutex
	ln   net.Listener

	secMu      sync.RWMutex
	secPolicy  protocol.AgentRuntimeSecurity
	devMode    bool
	coordIPs   map[string]bool
	inFlightHS int // active TLS/HTTP handshake count

	ipRateMu sync.Mutex
	ipConns  map[string][]time.Time

	nonceMu     sync.Mutex
	seenNonces  map[string]time.Time
	replayTasks map[string]time.Time

	failLogMu     sync.Mutex
	failAgg       map[string]int
	lastFailFlush time.Time

	mu      sync.Mutex
	pending map[string]*pendingTask
}

// A configured port of zero means no listener. Preserve a development
// loopback restriction even if the first listener is opened by a later push.
func NewEngineForPort(id *identity.Identity, q *quota.Guard, host string, port int) *Engine {
	if port == 0 {
		e := NewEngine(id, q, "")
		e.bindHost = host
		return e
	}
	return NewEngine(id, q, net.JoinHostPort(host, strconv.Itoa(port)))
}

func NewEngine(id *identity.Identity, q *quota.Guard, listenAddr string) *Engine {
	bindHost, _, _ := net.SplitHostPort(listenAddr)
	e := &Engine{
		id:         id,
		quota:      q,
		listenAddr: listenAddr,
		bindHost:   bindHost,
		secPolicy: protocol.AgentRuntimeSecurity{
			StrictPeerIP:         false,
			MaxInboundHandshakes: 32,
			PerIPConnPerMin:      10,
			HandshakeTimeoutSec:  3,
			SecretRotateHours:    24,
			SecretGraceMinutes:   10,
		},
		coordIPs:      make(map[string]bool),
		ipConns:       make(map[string][]time.Time),
		seenNonces:    make(map[string]time.Time),
		replayTasks:   make(map[string]time.Time),
		failAgg:       make(map[string]int),
		lastFailFlush: time.Now(),
		pending:       make(map[string]*pendingTask),
	}
	if q != nil {
		q.SetClock(e.Clock.Now)
	}
	return e
}

func (e *Engine) SetCoordinatorPubKey(pub ed25519.PublicKey) {
	e.mu.Lock()
	e.coordPub = pub
	e.mu.Unlock()
}

func (e *Engine) getCoordPub() ed25519.PublicKey {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.coordPub
}

// SetDevMode controls whether outbound data-plane dialing permits loopback/private peers (local testing only).
func (e *Engine) SetDevMode(dev bool) {
	e.secMu.Lock()
	e.devMode = dev
	e.secMu.Unlock()
}

func (e *Engine) isDevMode() bool {
	e.secMu.RLock()
	defer e.secMu.RUnlock()
	return e.devMode
}

// SecurityPolicy returns a snapshot of the currently active inbound runtime security policy.
func (e *Engine) SecurityPolicy() protocol.AgentRuntimeSecurity {
	return e.getSecurityPolicy()
}

// IsCoordinatorIP reports whether ip is currently registered in the Coordinator probe whitelist.
func (e *Engine) IsCoordinatorIP(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	clean := addr.Unmap().String()
	e.secMu.RLock()
	defer e.secMu.RUnlock()
	for cip := range e.coordIPs {
		if protocol.IsSameSubnet(clean, cip) {
			return true
		}
	}
	return false
}

var blockedOutboundPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
	netip.MustParsePrefix("127.0.0.0/8"),     // Loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // Link-local / Cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),  // Deprecated 6to4 relay anycast
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),     // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Broadcast
	netip.MustParsePrefix("::/128"),          // Unspecified
	netip.MustParsePrefix("::1/128"),         // Loopback
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use
	netip.MustParsePrefix("100::/64"),        // Discard-only
	netip.MustParsePrefix("2001::/32"),       // Teredo tunneling
	netip.MustParsePrefix("2001:2::/48"),     // Benchmarking
	netip.MustParsePrefix("2001:10::/28"),    // ORCHID
	netip.MustParsePrefix("2001:20::/28"),    // ORCHIDv2
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4 tunneling
	netip.MustParsePrefix("3fff::/20"),       // RFC 9637 Documentation
	netip.MustParsePrefix("fc00::/7"),        // ULA
	netip.MustParsePrefix("fe80::/10"),       // Link-local
	netip.MustParsePrefix("fec0::/10"),       // Deprecated site-local
	netip.MustParsePrefix("ff00::/8"),        // Multicast
}

// IsPublicGlobalUnicast reports whether addr is a routable public unicast IP (blocking loopback, RFC1918,
// CGNAT, link-local/cloud metadata, ULA, multicast, unspecified, documentation, and benchmark ranges).
func IsPublicGlobalUnicast(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	unmapped := addr.Unmap()
	if !unmapped.IsGlobalUnicast() ||
		unmapped.IsPrivate() ||
		unmapped.IsLoopback() ||
		unmapped.IsLinkLocalUnicast() ||
		unmapped.IsLinkLocalMulticast() ||
		unmapped.IsInterfaceLocalMulticast() ||
		unmapped.IsMulticast() ||
		unmapped.IsUnspecified() {
		return false
	}
	for _, pfx := range blockedOutboundPrefixes {
		if pfx.Contains(unmapped) {
			return false
		}
	}
	return true
}

// ValidateOutboundPeerAddr enforces anti-SSRF rules for data-plane dialing (HD-P0-13 / AGENT-01):
// in non-DevMode, rejects hostnames (DNS rebinding), enforces port in [1024, 65535], verifies
// IP address family matches tok.AddressFamily, rejects IPv4-mapped IPv6 literals, and requires
// a public global unicast IP.
func ValidateOutboundPeerAddr(peerAddr string, addressFamily int, devMode bool) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(peerAddr))
	if err != nil {
		return fmt.Errorf("invalid peer address %q: %w", peerAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid peer port %q", portStr)
	}
	if devMode {
		return nil
	}
	if port < 1024 {
		return fmt.Errorf("peer port %d outside allowed range [1024,65535]", port)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("peer host %q must be a pure IP literal (hostnames forbidden)", host)
	}
	if addr.Is4In6() {
		return fmt.Errorf("IPv4-mapped IPv6 peer address %q is forbidden", host)
	}
	if addr.Zone() != "" {
		return fmt.Errorf("zoned IPv6 peer address %q is forbidden", host)
	}
	switch addressFamily {
	case 4:
		if !addr.Is4() {
			return fmt.Errorf("peer address %q does not match token address_family=4", host)
		}
	case 6:
		if !addr.Is6() {
			return fmt.Errorf("peer address %q does not match token address_family=6", host)
		}
	default:
		return fmt.Errorf("unsupported token address_family=%d", addressFamily)
	}
	if !IsPublicGlobalUnicast(addr) {
		return fmt.Errorf("non-public peer address %q blocked by anti-SSRF policy", host)
	}
	return nil
}

func (e *Engine) newOutboundDialer(addressFamily int) *net.Dialer {
	d := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 15 * time.Second,
	}
	if !e.isDevMode() {
		d.Control = func(_ string, address string, _ syscall.RawConn) error {
			return ValidateOutboundPeerAddr(address, addressFamily, false)
		}
	}
	return d
}

func outboundDialNetwork(addressFamily int, devMode bool) string {
	if devMode {
		return "tcp"
	}
	if addressFamily == 6 {
		return "tcp6"
	}
	return "tcp4"
}

// SetSecurityPolicy hot-updates inbound anti-scan & connection limits pushed by Coordinator (§4.6).
func (e *Engine) SetSecurityPolicy(p protocol.AgentRuntimeSecurity) {
	if p.MaxInboundHandshakes <= 0 {
		p.MaxInboundHandshakes = 32
	}
	if p.PerIPConnPerMin <= 0 {
		p.PerIPConnPerMin = 10
	}
	if p.HandshakeTimeoutSec <= 0 {
		p.HandshakeTimeoutSec = 3
	}
	e.secMu.Lock()
	e.secPolicy = p
	e.secMu.Unlock()
}

func (e *Engine) getSecurityPolicy() protocol.AgentRuntimeSecurity {
	e.secMu.RLock()
	defer e.secMu.RUnlock()
	return e.secPolicy
}

// SetCoordinatorIPs registers Coordinator IP addresses so pre-TLS strict_peer_ip filtering always allows probes.
func (e *Engine) SetCoordinatorIPs(ips ...string) {
	e.secMu.Lock()
	defer e.secMu.Unlock()
	for _, raw := range ips {
		if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			e.coordIPs[addr.Unmap().String()] = true
		}
	}
}

// StartListener binds the raw TCP listener (pre-TLS guard wraps accepted conns in TLS 1.3) if listenAddr is non-empty.
func (e *Engine) StartListener() (int, error) {
	if e.listenAddr == "" {
		return 0, nil
	}
	ln, err := net.Listen("tcp", e.listenAddr)
	if err != nil {
		return 0, err
	}
	e.lnMu.Lock()
	e.ln = ln
	e.lnMu.Unlock()
	port := ln.Addr().(*net.TCPAddr).Port
	go e.acceptLoop(ln)
	return port, nil
}

// RebindListener hot-switches the listening port (§3.2): opens the new listener FIRST,
// then closes the old listener so in-flight transfers complete undisturbed. Passing port=0 switches to NAT mode.
func (e *Engine) RebindListener(newPort int) (int, error) {
	return e.RebindAndCommit(newPort, func() error { return nil })
}

// Persist only after bind succeeds; keep the previous listener on any failure.
func (e *Engine) RebindAndCommit(newPort int, commit func() error) (int, error) {
	if newPort == 0 {
		if err := commit(); err != nil {
			return 0, err
		}
		e.lnMu.Lock()
		old := e.ln
		e.ln = nil
		e.listenAddr = ""
		e.lnMu.Unlock()
		if old != nil {
			_ = old.Close()
		}
		return 0, nil
	}
	// NAT mode clears listenAddr but must not widen a loopback-only binding on resume.
	newAddr := net.JoinHostPort(e.bindHost, strconv.Itoa(newPort))
	newLn, err := net.Listen("tcp", newAddr)
	if err != nil {
		return 0, err
	}
	if err := commit(); err != nil {
		_ = newLn.Close()
		return 0, err
	}
	actualPort := newLn.Addr().(*net.TCPAddr).Port
	e.lnMu.Lock()
	old := e.ln
	e.ln = newLn
	e.listenAddr = newAddr
	e.lnMu.Unlock()
	go e.acceptLoop(newLn)
	if old != nil {
		_ = old.Close()
	}
	return actualPort, nil
}

func (e *Engine) Close() {
	e.lnMu.Lock()
	ln := e.ln
	e.ln = nil
	e.lnMu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (e *Engine) acceptLoop(ln net.Listener) {
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			return
		}
		if !e.admitPreTLS(rawConn) {
			_ = rawConn.Close()
			continue
		}
		go e.handleIncoming(rawConn)
	}
}

// admitPreTLS enforces §4.1 ① and §4.6 pre-TLS connection guards (per-IP rate limit, concurrent handshake cap, strict_peer_ip).
func (e *Engine) admitPreTLS(rawConn net.Conn) bool {
	remoteIP := extractRemoteIP(rawConn.RemoteAddr())
	sec := e.getSecurityPolicy()

	// 1. Per-IP sliding 60-second connection rate limit (§4.6)
	if !e.allowIPRate(remoteIP, sec.PerIPConnPerMin) {
		e.recordFailure(remoteIP, "rate_limit")
		return false
	}

	// 2. Strict pre-TLS source IP filtering (§4.1 ①)
	if sec.StrictPeerIP && !e.isAllowedSourceIP(remoteIP) {
		e.recordFailure(remoteIP, "strict_ip")
		return false
	}

	// 3. Concurrent handshake cap (§4.6)
	e.secMu.Lock()
	if e.inFlightHS >= sec.MaxInboundHandshakes {
		e.secMu.Unlock()
		e.recordFailure(remoteIP, "hs_cap")
		return false
	}
	e.inFlightHS++
	e.secMu.Unlock()
	return true
}

func (e *Engine) releaseHandshakeSlot() {
	e.secMu.Lock()
	if e.inFlightHS > 0 {
		e.inFlightHS--
	}
	e.secMu.Unlock()
}

func (e *Engine) allowIPRate(ip string, maxPerMin int) bool {
	if maxPerMin <= 0 {
		return true
	}
	now := time.Now()
	cutoff := now.Add(-1 * time.Minute)

	e.ipRateMu.Lock()
	defer e.ipRateMu.Unlock()
	// Opportunistic sweep to bound memory under distributed scans
	if len(e.ipConns) > 2048 {
		for k, times := range e.ipConns {
			if len(times) == 0 || times[len(times)-1].Before(cutoff) {
				delete(e.ipConns, k)
			}
		}
	}
	list := e.ipConns[ip]
	keep := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			keep = append(keep, ts)
		}
	}
	if len(keep) >= maxPerMin {
		e.ipConns[ip] = keep
		return false
	}
	e.ipConns[ip] = append(keep, now)
	return true
}

func (e *Engine) isAllowedSourceIP(remoteIP string) bool {
	if remoteIP == "" {
		return false
	}
	e.secMu.RLock()
	for cip := range e.coordIPs {
		if protocol.IsSameSubnet(remoteIP, cip) {
			e.secMu.RUnlock()
			return true
		}
	}
	e.secMu.RUnlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	for _, pt := range e.pending {
		exp := strings.TrimSpace(pt.assign.ExpectedPeerIP)
		if exp == "" || protocol.IsSameSubnet(remoteIP, exp) {
			return true
		}
	}
	return false
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	if parsed, err := netip.ParseAddr(host); err == nil {
		return parsed.Unmap().String()
	}
	return host
}

func addressFamilyLabel(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "unknown"
	}
	if addr.Unmap().Is4() {
		return "ipv4"
	}
	return "ipv6"
}

// recordFailure aggregates rejected inbound connections per minute without logging paths or tokens (§4.6, §11).
func (e *Engine) recordFailure(remoteIP, stage string) {
	key := addressFamilyLabel(remoteIP) + "|" + stage
	now := time.Now()
	e.failLogMu.Lock()
	e.failAgg[key]++
	if now.Sub(e.lastFailFlush) >= time.Minute && len(e.failAgg) > 0 {
		parts := make([]string, 0, len(e.failAgg))
		for k, cnt := range e.failAgg {
			parts = append(parts, fmt.Sprintf("%s=%d", k, cnt))
		}
		e.failAgg = make(map[string]int)
		e.lastFailFlush = now
		e.failLogMu.Unlock()
		log.Printf("[transport] inbound rejections (1m summary): %s", strings.Join(parts, ", "))
		return
	}
	e.failLogMu.Unlock()
}

func (e *Engine) registerPending(assign protocol.TaskAssignPayload) chan TaskResult {
	return e.registerPendingWithContext(context.Background(), assign)
}

func (e *Engine) registerPendingWithContext(ctx context.Context, assign protocol.TaskAssignPayload) chan TaskResult {
	ch := make(chan TaskResult, 1)
	e.mu.Lock()
	e.pending[assign.Token.TaskID] = &pendingTask{assign: assign, ctx: ctx, doneCh: ch}
	e.mu.Unlock()
	return ch
}

func (e *Engine) takePending(taskID string) *pendingTask {
	e.mu.Lock()
	defer e.mu.Unlock()
	pt := e.pending[taskID]
	delete(e.pending, taskID)
	return pt
}

func (e *Engine) removePending(taskID string) {
	_ = e.removePendingIfUnclaimed(taskID)
}

func (e *Engine) removePendingIfUnclaimed(taskID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.pending[taskID]; !ok {
		return false
	}
	delete(e.pending, taskID)
	return true
}

func (e *Engine) markTaskReplayed(taskID string) {
	now := time.Now()
	e.nonceMu.Lock()
	e.replayTasks[taskID] = now.Add(15 * time.Minute)
	if len(e.replayTasks) > 4096 {
		for k, exp := range e.replayTasks {
			if now.After(exp) {
				delete(e.replayTasks, k)
			}
		}
	}
	e.nonceMu.Unlock()
}

func (e *Engine) isTaskReplayed(taskID string) bool {
	now := time.Now()
	e.nonceMu.Lock()
	defer e.nonceMu.Unlock()
	exp, ok := e.replayTasks[taskID]
	return ok && now.Before(exp)
}

func (e *Engine) consumeProbeNonce(nonce string) bool {
	now := time.Now()
	e.nonceMu.Lock()
	defer e.nonceMu.Unlock()
	if exp, ok := e.seenNonces[nonce]; ok && now.Before(exp) {
		return false
	}
	e.seenNonces[nonce] = now.Add(5 * time.Minute)
	if len(e.seenNonces) > 2048 {
		for k, exp := range e.seenNonces {
			if now.After(exp) {
				delete(e.seenNonces, k)
			}
		}
	}
	return true
}

// ExecuteTask runs a single Coordinator-assigned transfer task (either dialing or listening).
func (e *Engine) ExecuteTask(ctx context.Context, assign protocol.TaskAssignPayload) (res TaskResult) {
	return e.ExecuteTaskWithProgress(ctx, assign, nil, nil)
}

type progressKey struct{}

// ExecuteTaskWithProgress reports listener readiness and the actual application bytes moved.
func (e *Engine) ExecuteTaskWithProgress(ctx context.Context, assign protocol.TaskAssignPayload, ready func(), progress func(uint64)) (res TaskResult) {
	if progress != nil {
		ctx = context.WithValue(ctx, progressKey{}, progress)
	}
	tok := assign.Token
	coordPub := e.getCoordPub()
	if len(coordPub) != ed25519.PublicKeySize {
		return TaskResult{TaskID: tok.TaskID, Stage: "handshake", Err: errors.New("missing coordinator public key")}
	}
	if err := tok.Verify(coordPub, e.Clock.Now()); err != nil {
		return TaskResult{TaskID: tok.TaskID, Stage: "handshake", Err: fmt.Errorf("invalid task token: %w", err)}
	}
	if err := e.quota.ReserveTask(tok.TaskID, tok.TotalBytes); err != nil {
		return TaskResult{TaskID: tok.TaskID, Stage: "quota", Err: err}
	}
	defer func() {
		var observed uint64
		if res.Telemetry != nil {
			observed = res.Telemetry.BytesObserved
		}
		if observed > 0 {
			if err := e.quota.SettleTask(tok.TaskID, observed); err != nil {
				log.Printf("[transport] quota settle error for task %s: %v", tok.TaskID, err)
			}
		} else {
			if err := e.quota.ReleaseTask(tok.TaskID); err != nil {
				log.Printf("[transport] quota release error for task %s: %v", tok.TaskID, err)
			}
		}
	}()

	// Determine whether WE dial or WE listen
	weDial := (assign.Role == "sender" && assign.DialMode == "A_DIALS_B") ||
		(assign.Role == "receiver" && assign.DialMode == "B_DIALS_A")

	if !weDial {
		taskCtx, taskCancel := context.WithCancel(ctx)
		defer taskCancel()
		ch := e.registerPendingWithContext(taskCtx, assign)
		if ready != nil {
			ready()
		}
		deadline := time.Until(e.Clock.Deadline(tok.ExpiresUnix))
		timer := time.NewTimer(deadline)
		defer timer.Stop()
		select {
		case res := <-ch:
			return res
		case <-timer.C:
			if e.removePendingIfUnclaimed(tok.TaskID) {
				return TaskResult{TaskID: tok.TaskID, Stage: "timeout", Err: errors.New("inbound transfer timeout")}
			}
			// Task was already claimed by handleIncoming: cancel its context so tlsConn closes promptly,
			// then wait for handleIncoming to report exact BytesObserved for accurate quota settlement.
			taskCancel()
			return <-ch
		case <-ctx.Done():
			if e.removePendingIfUnclaimed(tok.TaskID) {
				return TaskResult{TaskID: tok.TaskID, Stage: "timeout", Err: ctx.Err()}
			}
			taskCancel()
			return <-ch
		}
	}

	// Small delay when dialing so the listener registers its pending task cleanly
	if !assign.ListenerReady {
		select {
		case <-time.After(120 * time.Millisecond):
		case <-ctx.Done():
			return TaskResult{TaskID: tok.TaskID, Stage: "timeout", Err: ctx.Err()}
		}
	}

	if assign.UseHashPath || assign.HashPath != "" {
		return e.dialHashPath(ctx, assign)
	}
	return e.dialLegacy(ctx, assign)
}

func (e *Engine) dialHashPath(ctx context.Context, assign protocol.TaskAssignPayload) TaskResult {
	tok := assign.Token
	devMode := e.isDevMode()
	if err := ValidateOutboundPeerAddr(assign.PeerAddr, tok.AddressFamily, devMode); err != nil {
		return TaskResult{TaskID: tok.TaskID, Stage: "dial", Telemetry: &protocol.TransferTelemetry{}, Err: err}
	}
	dialer := e.newOutboundDialer(tok.AddressFamily)
	tlsCfg := protocol.NewPinnedClientTLSConfigWithClock(e.id.ClientTLSCert, e.Clock.Now, assign.PeerSPKISHA256)
	dialStarted := time.Now()
	raw, err := dialer.DialContext(ctx, outboundDialNetwork(tok.AddressFamily, devMode), assign.PeerAddr)
	dialMs := int(time.Since(dialStarted).Milliseconds())
	if err != nil {
		return TaskResult{TaskID: tok.TaskID, Stage: "dial", Telemetry: &protocol.TransferTelemetry{DialMs: &dialMs}, Err: err}
	}
	conn := tls.Client(raw, tlsCfg)
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	_ = conn.SetDeadline(e.Clock.Deadline(tok.ExpiresUnix))
	handshake := TaskResult{TaskID: tok.TaskID, Stage: "handshake", Telemetry: &protocol.TransferTelemetry{DialMs: &dialMs}}
	if err := conn.HandshakeContext(ctx); err != nil {
		handshake.Err = err
		return handshake
	}

	encodedTok, err := protocol.EncodeTaskTokenBase64URL(&tok)
	if err != nil {
		handshake.Err = err
		return handshake
	}
	reqStr := fmt.Sprintf(
		"POST %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\nX-BT-Token: %s\r\nContent-Length: 0\r\n\r\n",
		assign.HashPath, assign.PeerAddr, protocol.UpgradeProtocolName, encodedTok,
	)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		handshake.Err = fmt.Errorf("write upgrade request: %w", err)
		return handshake
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		handshake.Err = fmt.Errorf("read upgrade response: %w", err)
		return handshake
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		handshake.Err = fmt.Errorf("listener rejected upgrade: HTTP %d", resp.StatusCode)
		return handshake
	}

	var ready [5]byte
	if _, err := io.ReadFull(br, ready[:]); err != nil || string(ready[:]) != "READY" {
		handshake.Err = fmt.Errorf("listener not ready: %v", err)
		return handshake
	}

	bc := &bufferedConn{Conn: conn, r: br}
	result := e.transfer(ctx, bc, assign)
	result.Telemetry.DialMs = &dialMs
	return result
}

func (e *Engine) dialLegacy(ctx context.Context, assign protocol.TaskAssignPayload) TaskResult {
	tok := assign.Token
	devMode := e.isDevMode()
	if err := ValidateOutboundPeerAddr(assign.PeerAddr, tok.AddressFamily, devMode); err != nil {
		return TaskResult{TaskID: tok.TaskID, Stage: "dial", Telemetry: &protocol.TransferTelemetry{}, Err: err}
	}
	expectedPeerID := tok.ReceiverNodeID
	if assign.Role == "receiver" {
		expectedPeerID = tok.SenderNodeID
	}
	dialer := e.newOutboundDialer(tok.AddressFamily)
	tlsCfg := protocol.NewNodeClientTLSConfigWithClock(e.id.TLSCert, expectedPeerID, protocol.ALPNData, e.Clock.Now)
	dialStarted := time.Now()
	raw, err := dialer.DialContext(ctx, outboundDialNetwork(tok.AddressFamily, devMode), assign.PeerAddr)
	dialMs := int(time.Since(dialStarted).Milliseconds())
	if err != nil {
		return TaskResult{TaskID: tok.TaskID, Stage: "dial", Telemetry: &protocol.TransferTelemetry{DialMs: &dialMs}, Err: err}
	}
	conn := tls.Client(raw, tlsCfg)
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	_ = conn.SetDeadline(e.Clock.Deadline(tok.ExpiresUnix))
	handshake := TaskResult{TaskID: tok.TaskID, Stage: "handshake", Telemetry: &protocol.TransferTelemetry{DialMs: &dialMs}}
	if err := conn.HandshakeContext(ctx); err != nil {
		handshake.Err = err
		return handshake
	}
	if err := protocol.WriteFrameHeader(conn, &protocol.FrameHeader{Kind: "transfer", Token: &tok}); err != nil {
		handshake.Err = fmt.Errorf("write header: %w", err)
		return handshake
	}
	var ready [5]byte
	if _, err := io.ReadFull(conn, ready[:]); err != nil || string(ready[:]) != "READY" {
		handshake.Err = fmt.Errorf("listener not ready: %v", err)
		return handshake
	}
	result := e.transfer(ctx, conn, assign)
	result.Telemetry.DialMs = &dialMs
	return result
}

// handleIncoming executes the 5-layer §4.1 TLS 1.3 + HTTP/1.1 Upgrade validation pipeline.
func (e *Engine) handleIncoming(rawConn net.Conn) {
	remoteIP := extractRemoteIP(rawConn.RemoteAddr())
	hsReleased := false
	releaseHS := func() {
		if !hsReleased {
			hsReleased = true
			e.releaseHandshakeSlot()
		}
	}
	defer func() {
		releaseHS()
		_ = rawConn.Close()
	}()

	sec := e.getSecurityPolicy()
	hsTimeout := time.Duration(sec.HandshakeTimeoutSec) * time.Second
	if hsTimeout <= 0 {
		hsTimeout = 3 * time.Second
	}

	tlsConn := tls.Server(rawConn, protocol.NewHardenedServerTLSConfig(e.id.ServerTLSCert))
	_ = tlsConn.SetDeadline(time.Now().Add(hsTimeout))
	if err := tlsConn.Handshake(); err != nil {
		e.recordFailure(remoteIP, "tls_hs")
		return
	}

	br := bufio.NewReader(io.LimitReader(tlsConn, 16*1024))
	req, err := http.ReadRequest(br)
	if err != nil {
		// Non-HTTP data: close immediately (§4.4)
		e.recordFailure(remoteIP, "non_http")
		return
	}
	_ = req.Body.Close()

	// Layer 3a: Coordinator Reachability Probe (§4.5)
	if req.Method == http.MethodGet {
		if nonce := strings.TrimSpace(req.Header.Get("X-BT-Nonce")); nonce != "" {
			e.handleHashPathProbe(tlsConn, remoteIP, req, nonce)
			return
		}
	}

	// Layer 3b: Data Transfer HTTP/1.1 Upgrade (§4.1, §4.3, §4.4)
	if req.Method != http.MethodPost || !strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), protocol.UpgradeProtocolName) {
		e.respondGeneric404(tlsConn, remoteIP, "bad_upgrade")
		return
	}

	rawTok := strings.TrimSpace(req.Header.Get("X-BT-Token"))
	if rawTok == "" {
		e.respondGeneric404(tlsConn, remoteIP, "missing_token")
		return
	}
	tok, err := protocol.DecodeTaskTokenBase64URL(rawTok)
	if err != nil {
		e.respondGeneric404(tlsConn, remoteIP, "bad_token_enc")
		return
	}
	coordPub := e.getCoordPub()
	if len(coordPub) != ed25519.PublicKeySize {
		e.respondGeneric404(tlsConn, remoteIP, "no_coord_pub")
		return
	}
	now := e.Clock.Now()
	if err := tok.Verify(coordPub, now); err != nil {
		e.respondGeneric404(tlsConn, remoteIP, "bad_token_sig")
		return
	}
	if e.isTaskReplayed(tok.TaskID) {
		e.respondGeneric404(tlsConn, remoteIP, "replay")
		return
	}

	// Constant-time match req.URL.Path against pending tasks & active endpoint secrets (§4.3)
	matchedTaskID := e.matchPendingHashPath(req.URL.Path)
	if matchedTaskID == "" || matchedTaskID != tok.TaskID {
		e.respondGeneric404(tlsConn, remoteIP, "path_mismatch")
		return
	}

	// Verify peer TLS certificate validity & SPKI pin BEFORE consuming pending task (§4.1 ⑤, AGENT-11)
	connState := tlsConn.ConnectionState()
	if len(connState.PeerCertificates) == 0 {
		e.respondGeneric404(tlsConn, remoteIP, "no_client_cert")
		return
	}
	if err := protocol.VerifyCertValidity(connState.PeerCertificates[0], now); err != nil {
		e.respondGeneric404(tlsConn, remoteIP, "cert_expired")
		return
	}
	peerSPKI, err := protocol.ExtractPeerSPKISHA256(connState)
	if err != nil {
		e.respondGeneric404(tlsConn, remoteIP, "no_client_cert")
		return
	}
	pt := e.takePendingIfAuthorized(matchedTaskID, peerSPKI)
	if pt == nil {
		e.respondGeneric404(tlsConn, remoteIP, "spki_mismatch")
		return
	}

	// All 5 layers passed — release handshake slot and upgrade to data plane!
	releaseHS()
	e.markTaskReplayed(tok.TaskID)

	taskCtx := pt.ctx
	if taskCtx == nil {
		taskCtx = context.Background()
	}
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-taskCtx.Done():
			_ = tlsConn.SetDeadline(time.Now())
			_ = tlsConn.Close()
		case <-watchDone:
		}
	}()
	defer close(watchDone)

	_ = tlsConn.SetDeadline(e.Clock.Deadline(tok.ExpiresUnix))
	upgradeResp := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: %s\r\nConnection: Upgrade\r\n\r\n",
		protocol.UpgradeProtocolName,
	)
	if _, err := io.WriteString(tlsConn, upgradeResp); err != nil {
		pt.doneCh <- TaskResult{TaskID: tok.TaskID, Stage: "handshake", Err: err}
		return
	}
	if _, err := tlsConn.Write([]byte("READY")); err != nil {
		pt.doneCh <- TaskResult{TaskID: tok.TaskID, Stage: "handshake", Err: err}
		return
	}

	// Preserve any buffered bytes read by bufio.Reader before switching to the raw TLS data stream
	var dataConn net.Conn = tlsConn
	if br.Buffered() > 0 {
		dataConn = &bufferedConn{Conn: tlsConn, r: bufio.NewReader(io.MultiReader(br, tlsConn))}
	}
	pt.doneCh <- e.transfer(taskCtx, dataConn, pt.assign)
}

func (e *Engine) handleHashPathProbe(conn *tls.Conn, remoteIP string, req *http.Request, nonce string) {
	tsRaw := strings.TrimSpace(req.Header.Get("X-BT-Ts"))
	tsUnix, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil || len(nonce) < 16 || len(nonce) > 64 {
		e.respondGeneric404(conn, remoteIP, "probe_bad_hdr")
		return
	}
	delta := e.Clock.ProbeNow().Unix() - tsUnix
	if delta < -60 || delta > 60 {
		e.respondGeneric404(conn, remoteIP, "probe_skew")
		return
	}
	secrets := e.id.ActiveEndpointSecrets()
	matched := false
	for _, sec := range secrets {
		want := protocol.ComputeProbePath(sec, nonce, tsUnix)
		if protocol.ConstantTimePathEqual(req.URL.Path, want) {
			matched = true
			break
		}
	}
	if !matched {
		e.respondGeneric404(conn, remoteIP, "probe_path")
		return
	}
	if !e.consumeProbeNonce(nonce) {
		e.respondGeneric404(conn, remoteIP, "probe_replay")
		return
	}
	sig := protocol.SignProbeResponse(e.id.PrivateKey, e.id.NodeID, nonce, tsUnix)
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\nX-BT-Node-ID: %s\r\nX-BT-Probe-Sig: %s\r\n\r\nOK",
		e.id.NodeID, hex.EncodeToString(sig),
	)
	_, _ = io.WriteString(conn, resp)
}

func (e *Engine) matchPendingHashPath(reqPath string) string {
	secrets := e.id.ActiveEndpointSecrets()
	if len(secrets) == 0 {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for taskID, pt := range e.pending {
		dialerID := pt.assign.Token.SenderNodeID
		if pt.assign.DialMode == "B_DIALS_A" {
			dialerID = pt.assign.Token.ReceiverNodeID
		}
		for _, sec := range secrets {
			want := protocol.ComputeDataPath(sec, taskID, dialerID, e.id.NodeID, pt.assign.Token.ExpiresUnix)
			if protocol.ConstantTimePathEqual(reqPath, want) {
				return taskID
			}
		}
	}
	return ""
}

func (e *Engine) takePendingIfAuthorized(taskID, peerSPKIHex string) *pendingTask {
	e.mu.Lock()
	defer e.mu.Unlock()
	pt := e.pending[taskID]
	if pt == nil {
		return nil
	}
	wantSPKI := strings.ToLower(strings.TrimSpace(pt.assign.PeerSPKISHA256))
	if wantSPKI != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(peerSPKIHex)), []byte(wantSPKI)) != 1 {
		return nil
	}
	delete(e.pending, taskID)
	return pt
}

// respondGeneric404 sleeps random 50–300ms and writes an innocuous nginx 404 page with zero ByteTide fingerprints (§4.1 ③, §4.4).
func (e *Engine) respondGeneric404(conn net.Conn, remoteIP, stage string) {
	e.recordFailure(remoteIP, stage)
	var rnd [2]byte
	_, _ = rand.Read(rnd[:])
	delayMs := 50 + int(binary.BigEndian.Uint16(rnd[:])%251) // [50, 300] ms
	time.Sleep(time.Duration(delayMs) * time.Millisecond)
	resp := fmt.Sprintf(
		"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(generic404HTML), generic404HTML,
	)
	_, _ = io.WriteString(conn, resp)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (e *Engine) transfer(ctx context.Context, conn net.Conn, assign protocol.TaskAssignPayload) TaskResult {
	ctx, cancel := context.WithDeadline(ctx, e.Clock.Deadline(assign.Token.ExpiresUnix))
	defer cancel()
	if assign.Role == "sender" {
		return e.sendStream(ctx, conn, assign)
	}
	return e.receiveStream(ctx, conn, assign)
}

func (e *Engine) sendStream(ctx context.Context, conn net.Conn, assign protocol.TaskAssignPayload) (result TaskResult) {
	tok := assign.Token
	seed, err := hex.DecodeString(assign.SeedHex)
	if err != nil || len(seed) != 32 {
		return TaskResult{TaskID: tok.TaskID, Stage: "transfer", Telemetry: &protocol.TransferTelemetry{}, Err: errors.New("missing sender seed")}
	}

	start := time.Now()
	hasher := protocol.NewStreamHasher(tok.TotalBytes, tok.SampleChunks)
	bufPtr := bufPool.Get().(*[]byte)
	buf := *bufPtr
	defer bufPool.Put(bufPtr)

	chunks := protocol.ChunkCount(tok.TotalBytes)
	var sent uint64
	progress, _ := ctx.Value(progressKey{}).(func(uint64))
	var streamEnd time.Time
	defer func() {
		attachMeasurements(&result, start, streamEnd, sent, nil)
	}()
	for i := uint32(0); i < chunks; i++ {
		n := protocol.ChunkLength(tok.TotalBytes, i)
		if err := e.quota.WaitSendBandwidth(ctx, n); err != nil {
			return TaskResult{TaskID: tok.TaskID, Err: err}
		}
		protocol.FillDeterministicChunk(buf[:n], seed, tok.TaskID, i)
		if _, err := hasher.Write(buf[:n]); err != nil {
			return TaskResult{TaskID: tok.TaskID, Err: err}
		}
		written, err := conn.Write(buf[:n])
		if written > 0 {
			sent += uint64(written)
			if progress != nil {
				progress(uint64(written))
			}
		}
		if err != nil {
			return TaskResult{TaskID: tok.TaskID, Err: fmt.Errorf("write chunk %d: %w", i, err)}
		}
	}

	streamEnd = time.Now()
	sampleHash, fullHash, err := hasher.Finalize()
	if err != nil {
		return TaskResult{TaskID: tok.TaskID, Err: err}
	}
	sigA, err := protocol.SignReceiptA(e.id.PrivateKey, tok.TaskID, tok.SenderNodeID, tok.ReceiverNodeID, tok.TotalBytes, sampleHash, fullHash)
	if err != nil {
		return TaskResult{TaskID: tok.TaskID, Err: err}
	}
	if _, err := conn.Write(sigA); err != nil {
		return TaskResult{TaskID: tok.TaskID, Stage: "receipt", Err: fmt.Errorf("write sigA: %w", err)}
	}

	return TaskResult{
		TaskID:     tok.TaskID,
		SampleHash: hex.EncodeToString(sampleHash[:]),
		FullHash:   hex.EncodeToString(fullHash[:]),
		SigA:       hex.EncodeToString(sigA),
	}
}

func (e *Engine) receiveStream(ctx context.Context, conn net.Conn, assign protocol.TaskAssignPayload) (result TaskResult) {
	tok := assign.Token
	peerPub, err := hex.DecodeString(assign.PeerPubKey)
	if err != nil || len(peerPub) != ed25519.PublicKeySize {
		return TaskResult{TaskID: tok.TaskID, Stage: "receipt", Telemetry: &protocol.TransferTelemetry{}, Err: errors.New("invalid sender pubkey")}
	}

	start := time.Now()
	hasher := protocol.NewStreamHasher(tok.TotalBytes, tok.SampleChunks)
	bufPtr := bufPool.Get().(*[]byte)
	buf := *bufPtr
	defer bufPool.Put(bufPtr)

	remaining := tok.TotalBytes
	var recvd uint64
	progress, _ := ctx.Value(progressKey{}).(func(uint64))
	var streamEnd time.Time
	var ttfb *int
	defer func() {
		attachMeasurements(&result, start, streamEnd, recvd, ttfb)
	}()
	for remaining > 0 {
		want := uint64(len(buf))
		if want > remaining {
			want = remaining
		}
		n, err := conn.Read(buf[:want])
		if n > 0 {
			if ttfb == nil {
				ms := int(time.Since(start).Milliseconds())
				ttfb = &ms
			}
			recvd += uint64(n)
			if progress != nil {
				progress(uint64(n))
			}
			if err := e.quota.WaitRecvBandwidth(ctx, n); err != nil {
				return TaskResult{TaskID: tok.TaskID, Err: err}
			}
			if _, herr := hasher.Write(buf[:n]); herr != nil {
				return TaskResult{TaskID: tok.TaskID, Err: herr}
			}
			remaining -= uint64(n)
		}
		if err != nil {
			return TaskResult{TaskID: tok.TaskID, Err: fmt.Errorf("read payload: %w", err)}
		}
	}

	streamEnd = time.Now()
	var sigA [ed25519.SignatureSize]byte
	if _, err := io.ReadFull(conn, sigA[:]); err != nil {
		return TaskResult{TaskID: tok.TaskID, Stage: "receipt", Err: fmt.Errorf("read sigA: %w", err)}
	}

	sampleHash, fullHash, err := hasher.Finalize()
	if err != nil {
		return TaskResult{TaskID: tok.TaskID, Err: err}
	}
	if !protocol.VerifyReceiptA(peerPub, sigA[:], tok.TaskID, tok.SenderNodeID, tok.ReceiverNodeID, tok.TotalBytes, sampleHash, fullHash) {
		return TaskResult{TaskID: tok.TaskID, Stage: "receipt", Err: errors.New("sender SigA verification failed")}
	}

	sigB, err := protocol.SignReceiptB(e.id.PrivateKey, sigA[:], tok.TaskID, tok.SenderNodeID, tok.ReceiverNodeID, tok.TotalBytes, sampleHash, fullHash)
	if err != nil {
		return TaskResult{TaskID: tok.TaskID, Err: err}
	}

	return TaskResult{
		TaskID:     tok.TaskID,
		SampleHash: hex.EncodeToString(sampleHash[:]),
		FullHash:   hex.EncodeToString(fullHash[:]),
		SigA:       hex.EncodeToString(sigA[:]),
		SigB:       hex.EncodeToString(sigB),
	}
}

func attachMeasurements(r *TaskResult, start, end time.Time, bytes uint64, ttfb *int) {
	if end.IsZero() {
		end = time.Now()
	}
	r.DurationMs = int(end.Sub(start).Milliseconds())
	r.Telemetry = &protocol.TransferTelemetry{BytesObserved: bytes, TTFBMs: ttfb, TransferMs: &r.DurationMs}
	if r.Err != nil && r.Stage == "" {
		var netErr net.Error
		r.Stage = "transfer"
		if errors.Is(r.Err, context.DeadlineExceeded) || (errors.As(r.Err, &netErr) && netErr.Timeout()) {
			r.Stage = "timeout"
		}
	}
}
