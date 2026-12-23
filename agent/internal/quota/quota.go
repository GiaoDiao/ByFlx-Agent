package quota

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
	_ "time/tzdata"

	"fluxnet/pkg/protocol"

	"golang.org/x/time/rate"
)

const (
	// DefaultOverheadFactor accounts for L2-L4 headers, TLS record framing, and TCP retransmits (HD-P0-15).
	DefaultOverheadFactor = 1.12
	MinOverheadFactor     = 1.00
	MaxOverheadFactor     = 1.50
)

var (
	ErrQuotaCorrupt  = errors.New("quota state file is corrupt; refusing transfer (fail-safe)")
	ErrQuotaExceeded = errors.New("local quota exceeded")
)

type Options struct {
	// OverheadFactor scales wire-billed bytes relative to application payload bytes (default 1.12, clamped to [1.00, 1.50]).
	OverheadFactor float64
}

type persistedQuota struct {
	Limits        protocol.LocalLimits `json:"limits"`
	BootID        string               `json:"boot_id,omitempty"`
	DayKey        string               `json:"day_key"`
	MonthKey      string               `json:"month_key"`
	UsedDaily     uint64               `json:"used_daily"`
	UsedMonthly   uint64               `json:"used_monthly"`
	Reserved      map[string]uint64    `json:"reserved,omitempty"`
	QuotaTimezone string               `json:"quota_timezone,omitempty"`
	ResetDay      int                  `json:"reset_day,omitempty"`
}

// Guard enforces local hard protection limits (daily/monthly byte caps + durable reservations + token-bucket bandwidth throttling).
type Guard struct {
	mu             sync.Mutex
	now            func() time.Time
	filePath       string
	bootID         string
	overheadFactor float64

	dirty       bool
	effective   protocol.LocalLimits
	state       persistedQuota
	corrupt     bool
	sendLimiter *rate.Limiter
	recvLimiter *rate.Limiter
	location    *time.Location
	// Recent terminal tasks can still occupy a Coordinator slot until it processes their result.
	accounted     [32]string
	accountedNext int
}

func clampOverheadFactor(f float64) float64 {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return DefaultOverheadFactor
	}
	if f < MinOverheadFactor {
		return MinOverheadFactor
	}
	if f > MaxOverheadFactor {
		return MaxOverheadFactor
	}
	return f
}

func satAddU64(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

func applyOverhead(raw uint64, factor float64) uint64 {
	return protocol.BillableBytes(raw, uint64(math.Round(factor*protocol.QuotaBaseBPS)))
}

func NewGuard(dataDir string, local protocol.LocalLimits) *Guard {
	return NewGuardWithOptions(dataDir, local, Options{OverheadFactor: DefaultOverheadFactor})
}

func NewGuardWithOptions(dataDir string, local protocol.LocalLimits, opts Options) *Guard {
	g := &Guard{
		now:            time.Now,
		filePath:       filepath.Join(dataDir, "quota.json"),
		bootID:         protocol.RandomHex(16),
		overheadFactor: clampOverheadFactor(opts.OverheadFactor),
		location:       time.UTC,
		effective:      local,
		state: persistedQuota{
			Reserved: make(map[string]uint64),
		},
	}
	existed := g.load()
	if g.state.Reserved == nil {
		g.state.Reserved = make(map[string]uint64)
	}
	tzName := g.state.QuotaTimezone
	if tzName == "" {
		tzName = local.QuotaTimezone
	}
	if tzName != "" {
		if loc, err := time.LoadLocation(tzName); err == nil {
			g.location = loc
			if g.state.QuotaTimezone == "" {
				g.state.QuotaTimezone = tzName
			}
		} else {
			log.Printf("[quota] invalid timezone %q (%v), falling back to UTC", tzName, err)
		}
	}
	if g.state.ResetDay >= 1 && g.state.ResetDay <= 28 {
		g.effective.MonthlyResetDay = g.state.ResetDay
	}
	if !g.corrupt {
		recovered := false
		if existed && g.state.BootID != g.bootID {
			// Crash recovery: any reservations left over from a previous process boot_id
			// can never settle; conservatively fold them into daily/monthly usage BEFORE bucket rollover
			// so crashed transfers neither deadlock future reservations nor leak monthly quota (HD-P0-15).
			if len(g.state.Reserved) > 0 {
				stale := g.reservedTotalLocked()
				g.state.UsedDaily = satAddU64(g.state.UsedDaily, stale)
				g.state.UsedMonthly = satAddU64(g.state.UsedMonthly, stale)
				clear(g.state.Reserved)
				recovered = true
				log.Printf("[quota] recovered %d stale reserved bytes from previous boot_id=%q", stale, g.state.BootID)
			}
		}
		if g.state.BootID != g.bootID {
			g.state.BootID = g.bootID
			if existed {
				recovered = true
			}
		}
		// Do not rotate at boot: the host may already be in tomorrow's billing period.
		if recovered {
			if err := g.saveLocked(); err != nil {
				log.Printf("[quota] failed to persist boot_id recovery state: %v", err)
			}
		}
	}
	g.rebuildLimiterLocked()
	return g
}

// SetClock selects the billing clock before applying the first remote limits.
func (g *Guard) SetClock(now func() time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.now = now
}

// SetOverheadFactor configures the L2-L4/TLS wire overhead multiplier (clamped to [1.00, 1.50]).
func (g *Guard) SetOverheadFactor(factor float64) {
	g.mu.Lock()
	g.overheadFactor = clampOverheadFactor(factor)
	g.mu.Unlock()
}

// OverheadFactor returns the currently active wire overhead multiplier.
func (g *Guard) OverheadFactor() float64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.overheadFactor
}

func (g *Guard) load() bool {
	raw, err := os.ReadFile(g.filePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("[quota] failed to read %s: %v (entering fail-safe mode)", g.filePath, err)
			g.corrupt = true
		}
		return false
	}
	if err := json.Unmarshal(raw, &g.state); err != nil {
		log.Printf("[quota] corrupt quota state file %s: %v (entering fail-safe mode; refusing transfers until repaired)", g.filePath, err)
		g.corrupt = true
		return true
	}
	return true
}

func (g *Guard) saveLocked() (err error) {
	defer func() { g.dirty = err != nil }()
	if g.corrupt {
		return ErrQuotaCorrupt
	}
	g.state.BootID = g.bootID
	raw, err := json.MarshalIndent(g.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal quota state: %w", err)
	}
	dir := filepath.Dir(g.filePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir quota dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".quota-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp quota file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chmod quota state: %w", err)
		}
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write quota state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync quota state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close quota state: %w", err)
	}
	if err := os.Rename(tmpPath, g.filePath); err != nil {
		return fmt.Errorf("replace quota state: %w", err)
	}
	cleanup = false
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}

func (g *Guard) reservedTotalLocked() uint64 {
	var sum uint64
	for _, n := range g.state.Reserved {
		sum = satAddU64(sum, n)
	}
	return sum
}

func (g *Guard) billingPeriodKeys(now time.Time) (string, string) {
	now = now.In(g.location)
	dayKey := now.Format("2006-01-02")
	resetDay := g.effective.MonthlyResetDay
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	y, m, d := now.Date()
	if d < resetDay {
		prev := now.AddDate(0, -1, 0)
		y, m, _ = prev.Date()
	}
	monthKey := time.Date(y, m, resetDay, 0, 0, 0, 0, time.UTC).Format("2006-01-02")
	return dayKey, monthKey
}

// refreshBucketsLocked rotates daily/monthly buckets without ever clearing active in-flight reservations
// or erasing monthly usage on a day rollover (HD-P0-15).
func (g *Guard) refreshBucketsLocked(now time.Time) bool {
	dk, mk := g.billingPeriodKeys(now)
	if !g.rotateBucketsLocked(dk, mk) {
		return false
	}
	if err := g.saveLocked(); err != nil {
		log.Printf("[quota] failed to persist rotated quota buckets: %v", err)
	}
	return true
}

func (g *Guard) rotateBucketsLocked(dk, mk string) bool {
	changed := false
	if g.state.DayKey == "" {
		g.state.DayKey = dk
		changed = true
	} else if dk > g.state.DayKey {
		g.state.DayKey = dk
		g.state.UsedDaily = 0
		changed = true
	}
	if g.state.MonthKey == "" {
		g.state.MonthKey = mk
		changed = true
	} else if mk > g.state.MonthKey {
		g.state.MonthKey = mk
		g.state.UsedMonthly = 0
		changed = true
	}
	return changed
}

func (g *Guard) rebuildLimiterLocked() {
	mbps := g.effective.BandwidthThresholdMbps
	if mbps <= 0 {
		g.sendLimiter = nil
		g.recvLimiter = nil
		return
	}
	bytesPerSec := float64(mbps) * 1_000_000.0 / 8.0
	burstFloat := bytesPerSec / 4.0
	if burstFloat > float64(1<<28) {
		burstFloat = float64(1 << 28)
	}
	burst := max(int(burstFloat), protocol.ChunkSize*2)
	g.sendLimiter = rate.NewLimiter(rate.Limit(bytesPerSec), burst)
	g.recvLimiter = g.sendLimiter
}

// ApplyRemote replaces the entire managed budget, never the accumulated usage.
func (g *Guard) ApplyRemote(remote protocol.LocalLimits) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.corrupt {
		return ErrQuotaCorrupt
	}
	nextLocation := g.location
	if remote.QuotaTimezone != "" {
		loc, err := time.LoadLocation(remote.QuotaTimezone)
		if err != nil {
			return err
		}
		nextLocation = loc
	}

	// Only elapsed time under the previous policy can reset usage. Re-label the
	// current buckets under the new calendar without spending a second reset.
	// Keep the high-water mark if the coordinator clock has moved backwards.
	now := g.now()
	old, oldLocation, oldState := g.effective, g.location, g.state
	oldDay, oldMonth := g.billingPeriodKeys(now)
	g.rotateBucketsLocked(oldDay, oldMonth)
	g.location = nextLocation
	g.effective = remote
	newDay, newMonth := g.billingPeriodKeys(now)
	if g.state.DayKey == oldDay || newDay > g.state.DayKey {
		g.state.DayKey = newDay
	}
	if g.state.MonthKey == oldMonth || newMonth > g.state.MonthKey {
		g.state.MonthKey = newMonth
	}
	g.state.Limits = remote
	g.state.QuotaTimezone = g.location.String()
	g.state.ResetDay = remote.MonthlyResetDay
	if err := g.saveLocked(); err != nil {
		g.effective, g.location, g.state = old, oldLocation, oldState
		return err
	}
	if old.BandwidthThresholdMbps != remote.BandwidthThresholdMbps {
		g.rebuildLimiterLocked()
	}
	return nil
}

// AllowTask checks whether a task of totalBytes fits inside remaining daily/monthly/per-task hard limits (including active reservations).
func (g *Guard) AllowTask(totalBytes uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.canFitLocked(totalBytes)
}

func fitsWithinCap(limit, used, reserved, want uint64) bool {
	if limit == 0 {
		return true
	}
	if used > limit {
		return false
	}
	remAfterUsed := limit - used
	if reserved > remAfterUsed {
		return false
	}
	return want <= remAfterUsed-reserved
}

func (g *Guard) canFitLocked(totalBytes uint64) bool {
	if g.corrupt || g.dirty {
		return false
	}
	g.refreshBucketsLocked(g.now())
	if g.dirty {
		return false
	}
	if g.effective.LimitPerTaskBytes > 0 && totalBytes > g.effective.LimitPerTaskBytes {
		return false
	}
	billable := applyOverhead(totalBytes, g.overheadFactor)
	reserved := g.reservedTotalLocked()
	if !fitsWithinCap(g.effective.LimitDailyBytes, g.state.UsedDaily, reserved, billable) {
		return false
	}
	if !fitsWithinCap(g.effective.LimitMonthlyBytes, g.state.UsedMonthly, reserved, billable) {
		return false
	}
	return true
}

// ReserveTask durably reserves overhead-adjusted bytes for taskID before any transfer bytes are exchanged.
func (g *Guard) ReserveTask(taskID string, totalBytes uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.corrupt {
		return ErrQuotaCorrupt
	}
	if taskID == "" {
		return errors.New("empty task id")
	}
	if _, exists := g.state.Reserved[taskID]; exists {
		return nil
	}
	if !g.canFitLocked(totalBytes) {
		return ErrQuotaExceeded
	}
	billable := applyOverhead(totalBytes, g.overheadFactor)
	g.state.Reserved[taskID] = billable
	if err := g.saveLocked(); err != nil {
		delete(g.state.Reserved, taskID)
		return err
	}
	return nil
}

// SettleTask releases taskID's reservation and commits the overhead-adjusted actual transferred bytes durably.
func (g *Guard) SettleTask(taskID string, actualBytes uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.corrupt {
		return ErrQuotaCorrupt
	}
	g.refreshBucketsLocked(g.now())
	if _, reserved := g.state.Reserved[taskID]; !reserved {
		return nil
	}
	delete(g.state.Reserved, taskID)
	g.markAccountedLocked(taskID)
	billable := applyOverhead(actualBytes, g.overheadFactor)
	g.state.UsedDaily = satAddU64(g.state.UsedDaily, billable)
	g.state.UsedMonthly = satAddU64(g.state.UsedMonthly, billable)
	return g.saveLocked()
}

// ReleaseTask releases an unused reservation without adding bytes (used when a task fails before moving bytes).
func (g *Guard) ReleaseTask(taskID string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.corrupt {
		return ErrQuotaCorrupt
	}
	if _, ok := g.state.Reserved[taskID]; !ok {
		return nil
	}
	delete(g.state.Reserved, taskID)
	g.markAccountedLocked(taskID)
	return g.saveLocked()
}

func (g *Guard) markAccountedLocked(taskID string) {
	g.accounted[g.accountedNext] = taskID
	g.accountedNext = (g.accountedNext + 1) % len(g.accounted)
}

// RecordBytes commits overhead-adjusted transferred bytes to the persisted quota file directly.
func (g *Guard) RecordBytes(n uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.corrupt {
		return
	}
	g.refreshBucketsLocked(g.now())
	billable := applyOverhead(n, g.overheadFactor)
	g.state.UsedDaily = satAddU64(g.state.UsedDaily, billable)
	g.state.UsedMonthly = satAddU64(g.state.UsedMonthly, billable)
	if err := g.saveLocked(); err != nil {
		log.Printf("[quota] failed to save recorded bytes: %v", err)
	}
}

// WaitBandwidth throttles a chunk of n bytes according to the configured Mbps ceiling (send direction).
func (g *Guard) WaitBandwidth(ctx context.Context, n int) error {
	return g.WaitSendBandwidth(ctx, n)
}

// The send and receive paths draw from the same node-wide bandwidth budget.
func (g *Guard) WaitSendBandwidth(ctx context.Context, n int) error {
	g.mu.Lock()
	lim := g.sendLimiter
	g.mu.Unlock()
	if lim == nil || n <= 0 {
		return nil
	}
	return lim.WaitN(ctx, n)
}

// WaitRecvBandwidth shares the outbound limiter.
func (g *Guard) WaitRecvBandwidth(ctx context.Context, n int) error {
	g.mu.Lock()
	lim := g.recvLimiter
	g.mu.Unlock()
	if lim == nil || n <= 0 {
		return nil
	}
	return lim.WaitN(ctx, n)
}

func (g *Guard) Snapshot() (usedDaily, usedMonthly, remDaily, remMonthly uint64, exhausted bool) {
	usedDaily, usedMonthly, remDaily, remMonthly, exhausted, _ = g.snapshot(false)
	return
}

func (g *Guard) HeartbeatQuota() (usedDaily, usedMonthly, remDaily, remMonthly uint64, exhausted bool, details *protocol.QuotaSnapshot) {
	return g.snapshot(true)
}

func (g *Guard) snapshot(heartbeat bool) (usedDaily, usedMonthly, remDaily, remMonthly uint64, exhausted bool, details *protocol.QuotaSnapshot) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if heartbeat {
		details = &protocol.QuotaSnapshot{OverheadBPS: uint64(math.Round(g.overheadFactor * protocol.QuotaBaseBPS))}
	}
	if g.corrupt || (g.dirty && g.saveLocked() != nil) {
		return g.state.UsedDaily, g.state.UsedMonthly, 0, 0, true, details
	}
	g.refreshBucketsLocked(g.now())
	if g.dirty {
		return g.state.UsedDaily, g.state.UsedMonthly, 0, 0, true, details
	}
	reserved := g.reservedTotalLocked()
	usedDaily = satAddU64(g.state.UsedDaily, reserved)
	usedMonthly = satAddU64(g.state.UsedMonthly, reserved)

	if g.effective.LimitDailyBytes == 0 {
		remDaily = 1 << 50
	} else if g.effective.LimitDailyBytes > usedDaily {
		remDaily = g.effective.LimitDailyBytes - usedDaily
	} else {
		remDaily = 0
		exhausted = true
	}

	if g.effective.LimitMonthlyBytes == 0 {
		remMonthly = 1 << 50
	} else if g.effective.LimitMonthlyBytes > usedMonthly {
		remMonthly = g.effective.LimitMonthlyBytes - usedMonthly
	} else {
		remMonthly = 0
		exhausted = true
	}
	if heartbeat {
		usedDaily, usedMonthly = g.state.UsedDaily, g.state.UsedMonthly
		details.ReservedBytes = reserved
		for id := range g.state.Reserved {
			details.AccountedTaskIDs = append(details.AccountedTaskIDs, id)
		}
		for _, id := range g.accounted {
			if id != "" {
				details.AccountedTaskIDs = append(details.AccountedTaskIDs, id)
			}
		}
	}
	return
}
