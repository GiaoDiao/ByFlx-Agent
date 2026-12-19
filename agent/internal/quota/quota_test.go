package quota

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fluxnet/pkg/protocol"
)

func TestCoordinatorBillingTimeAcrossRestartAndRollover(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2020, 1, 30, 23, 59, 59, 0, time.UTC)
	limits := protocol.LocalLimits{QuotaTimezone: "UTC"}
	start := func() *Guard {
		g := NewGuardWithOptions(dir, limits, Options{OverheadFactor: 1})
		g.SetClock(func() time.Time { return now })
		if err := g.ApplyRemote(limits); err != nil {
			t.Fatal(err)
		}
		return g
	}
	g := start()
	check := func(day, month uint64) {
		t.Helper()
		d, m, _, _, _ := g.Snapshot()
		if d != day || m != month {
			t.Fatalf("at %v got %d/%d, want %d/%d", now, d, m, day, month)
		}
	}
	g.RecordBytes(100)
	g = start()
	check(100, 100)
	now = now.Add(time.Second)
	check(0, 100)
	now = now.Add(24 * time.Hour)
	check(0, 0)
	g.RecordBytes(30)
	now = now.Add(-time.Second)
	check(30, 30)
	now = now.Add(time.Second)
	check(30, 30)
}

func TestQuotaReservationBootIDRecoveryAndCorruptFailSafe(t *testing.T) {
	dir := t.TempDir()
	g := NewGuardWithOptions(dir, protocol.LocalLimits{
		LimitPerTaskBytes: 1000,
		LimitDailyBytes:   1500,
		LimitMonthlyBytes: 3000,
	}, Options{OverheadFactor: 1.0})

	if err := g.ReserveTask("task-1", 1000); err != nil {
		t.Fatalf("first reservation failed: %v", err)
	}
	// Overlapping second task must fail because 1000 reserved + 600 > 1500 daily cap.
	if err := g.ReserveTask("task-2", 600); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded for overlapping reservation, got %v", err)
	}

	// Simulate SIGKILL/crash restart with a new boot_id:
	// stale task-1 reservation (1000) is conservatively folded into UsedDaily/UsedMonthly and removed from Reserved!
	reloaded := NewGuardWithOptions(dir, protocol.LocalLimits{
		LimitPerTaskBytes: 1000,
		LimitDailyBytes:   1500,
		LimitMonthlyBytes: 3000,
	}, Options{OverheadFactor: 1.0})
	// 1000 folded + 600 > 1500 -> still blocks over-commit
	if err := reloaded.ReserveTask("task-2", 600); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected folded crash usage to still prevent over-commit, got %v", err)
	}
	// Remaining 500 bytes are NOT deadlocked by stale Reserved!
	if err := reloaded.ReserveTask("task-3", 500); err != nil {
		t.Fatalf("expected remaining 500 bytes to be usable after boot_id crash recovery, got %v", err)
	}
	if err := reloaded.SettleTask("task-3", 400); err != nil {
		t.Fatalf("settle failed: %v", err)
	}
	usedD, usedM, _, _, exhausted := reloaded.Snapshot()
	if usedD != 1400 || usedM != 1400 || exhausted {
		t.Fatalf("unexpected snapshot after crash recovery + settle: daily=%d monthly=%d exhausted=%v", usedD, usedM, exhausted)
	}

	// Corrupt quota.json must fail closed!
	corruptDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(corruptDir, "quota.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	cg := NewGuard(corruptDir, protocol.LocalLimits{LimitDailyBytes: 10000})
	if cg.AllowTask(100) {
		t.Fatal("corrupt quota file must fail closed on AllowTask")
	}
	if err := cg.ReserveTask("task-corrupt", 100); !errors.Is(err, ErrQuotaCorrupt) {
		t.Fatalf("expected ErrQuotaCorrupt, got %v", err)
	}
}

func TestManagedLimitsReplaceBudgetAndShareBandwidth(t *testing.T) {
	g := NewGuardWithOptions(t.TempDir(), protocol.LocalLimits{LimitDailyBytes: 100}, Options{OverheadFactor: 1})
	if err := g.ReserveTask("first", 90); err != nil {
		t.Fatal(err)
	}
	if err := g.SettleTask("first", 90); err != nil {
		t.Fatal(err)
	}
	if err := g.SettleTask("first", 90); err != nil {
		t.Fatal(err)
	}
	next := protocol.LocalLimits{LimitDailyBytes: 500, LimitMonthlyBytes: 1000, BandwidthThresholdMbps: 50}
	if err := g.ApplyRemote(next); err != nil {
		t.Fatal(err)
	}
	if g.sendLimiter == nil || g.sendLimiter != g.recvLimiter || g.sendLimiter.Limit() != 6250000 {
		t.Fatal("node must share 50 Mbps across both directions")
	}
	used, _, remaining, _, _ := g.Snapshot()
	if used != 90 || remaining != 410 {
		t.Fatalf("used=%d remaining=%d", used, remaining)
	}
	next.LimitMonthlyBytes = 80
	if err := g.ApplyRemote(next); err != nil {
		t.Fatal(err)
	}
	if g.AllowTask(1) {
		t.Fatal("monthly cap ignored")
	}
	next.LimitMonthlyBytes = 1200
	if err := g.ApplyRemote(next); err != nil || !g.AllowTask(400) {
		t.Fatalf("failed to resume after raise: %v", err)
	}
}

func TestQuotaOverheadFactorDefaultAndConfigurable(t *testing.T) {
	dir := t.TempDir()
	g := NewGuard(dir, protocol.LocalLimits{
		LimitPerTaskBytes: 1000,
		LimitDailyBytes:   2000,
		LimitMonthlyBytes: 5000,
	})
	if g.OverheadFactor() != DefaultOverheadFactor {
		t.Fatalf("expected default overhead factor %.2f, got %.2f", DefaultOverheadFactor, g.OverheadFactor())
	}
	// Payload=1000 -> billable=1120 fits in daily=2000 and perTask=1000
	if err := g.ReserveTask("oh-1", 1000); err != nil {
		t.Fatalf("ReserveTask(1000) with default 1.12 overhead failed: %v", err)
	}
	// Second payload=1000 -> billable=1120; 1120+1120=2240 > 2000 must fail!
	if err := g.ReserveTask("oh-2", 1000); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected 1120+1120 > 2000 to fail with ErrQuotaExceeded, got %v", err)
	}
	if err := g.SettleTask("oh-1", 1000); err != nil {
		t.Fatalf("SettleTask failed: %v", err)
	}
	usedD, usedM, _, _, _ := g.Snapshot()
	if usedD != 1120 || usedM != 1120 {
		t.Fatalf("expected overhead-adjusted 1120 bytes, got daily=%d monthly=%d", usedD, usedM)
	}

	// Clamping checks
	g.SetOverheadFactor(0.5)
	if g.OverheadFactor() != MinOverheadFactor {
		t.Fatalf("expected clamped min %.2f, got %.2f", MinOverheadFactor, g.OverheadFactor())
	}
	g.SetOverheadFactor(3.0)
	if g.OverheadFactor() != MaxOverheadFactor {
		t.Fatalf("expected clamped max %.2f, got %.2f", MaxOverheadFactor, g.OverheadFactor())
	}
}

func TestQuotaMidnightRolloverPreservesInFlightReservedAndMonthlyUsage(t *testing.T) {
	dir := t.TempDir()
	g := NewGuardWithOptions(dir, protocol.LocalLimits{
		LimitPerTaskBytes: 5000,
		LimitDailyBytes:   10000,
		LimitMonthlyBytes: 50000,
		QuotaTimezone:     "Asia/Tokyo",
	}, Options{OverheadFactor: 1.0})
	if g.location.String() != "Asia/Tokyo" {
		t.Fatalf("expected initial local timezone Asia/Tokyo, got %s", g.location.String())
	}
	if err := g.ReserveTask("inflight-1", 4000); err != nil {
		t.Fatalf("ReserveTask: %v", err)
	}
	// Simulate an in-flight task crossing midnight in the SAME month:
	// DayKey is yesterday, MonthKey is current month, UsedDaily/UsedMonthly already have 3000.
	nowTokyo := time.Now().In(g.location)
	yesterday := nowTokyo.AddDate(0, 0, -1).Format("2006-01-02")
	_, curMonthKey := g.billingPeriodKeys(time.Now().UTC())
	g.mu.Lock()
	g.state.DayKey = yesterday
	g.state.MonthKey = curMonthKey
	g.state.UsedDaily = 3000
	g.state.UsedMonthly = 3000
	g.refreshBucketsLocked(time.Now().UTC())
	_, stillReserved := g.state.Reserved["inflight-1"]
	dailyAfter := g.state.UsedDaily
	monthlyAfter := g.state.UsedMonthly
	g.mu.Unlock()

	if !stillReserved {
		t.Fatal("midnight rollover MUST NOT clear active in-flight reservations")
	}
	if dailyAfter != 0 {
		t.Fatalf("expected UsedDaily reset to 0 after midnight rollover, got %d", dailyAfter)
	}
	if monthlyAfter != 3000 {
		t.Fatalf("expected UsedMonthly=3000 preserved after day rollover, got %d", monthlyAfter)
	}

	// Now simulate crash recovery across a day boundary in the SAME month:
	// crashed reservation (4000) is folded into yesterday's UsedDaily + current UsedMonthly,
	// then day rollover resets UsedDaily -> 0 while UsedMonthly preserves 3000+4000=7000!
	g.mu.Lock()
	g.state.DayKey = yesterday
	g.state.MonthKey = curMonthKey
	g.state.UsedDaily = 3000
	g.state.UsedMonthly = 3000
	if err := g.saveLocked(); err != nil {
		g.mu.Unlock()
		t.Fatalf("saveLocked: %v", err)
	}
	g.mu.Unlock()

	restarted := NewGuardWithOptions(dir, protocol.LocalLimits{
		LimitPerTaskBytes: 5000,
		LimitDailyBytes:   10000,
		LimitMonthlyBytes: 50000,
		QuotaTimezone:     "Asia/Tokyo",
	}, Options{OverheadFactor: 1.0})
	usedD, usedM, _, _, exhausted := restarted.Snapshot()
	if usedD != 0 || exhausted {
		t.Fatalf("expected daily usage reset after cross-day crash restart, got usedD=%d exhausted=%v", usedD, exhausted)
	}
	if usedM != 7000 {
		t.Fatalf("expected monthly usage to preserve 3000 + 4000 crashed reservation = 7000, got %d", usedM)
	}
}

func TestQuotaUint64OverflowAndUnderflowProtection(t *testing.T) {
	dir := t.TempDir()
	g := NewGuard(dir, protocol.LocalLimits{
		LimitPerTaskBytes: 0, // unlimited per-task to test daily/monthly overflow directly
		LimitDailyBytes:   10_000,
		LimitMonthlyBytes: 20_000,
	})
	if err := g.ReserveTask("small", 1000); err != nil {
		t.Fatalf("small reserve failed: %v", err)
	}
	huge := uint64(math.MaxUint64 - 10)
	if g.AllowTask(huge) {
		t.Fatal("expected AllowTask(MaxUint64-10) to be rejected without uint64 wrap-around")
	}
	if err := g.ReserveTask("overflow-attack", huge); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on huge uint64 input, got %v", err)
	}
	// Saturating add on RecordBytes must never wrap to a small number
	g.RecordBytes(math.MaxUint64 - 50)
	usedD, usedM, remD, remM, exhausted := g.Snapshot()
	if usedD != math.MaxUint64 || usedM != math.MaxUint64 || remD != 0 || remM != 0 || !exhausted {
		t.Fatalf("unexpected saturated snapshot: usedD=%d usedM=%d remD=%d remM=%d exhausted=%v", usedD, usedM, remD, remM, exhausted)
	}
}

func TestQuotaConcurrentDuplexReservationNeverOvercommits(t *testing.T) {
	dir := t.TempDir()
	const dailyCap = uint64(5000)
	g := NewGuardWithOptions(dir, protocol.LocalLimits{
		LimitPerTaskBytes:      1000,
		LimitDailyBytes:        dailyCap,
		LimitMonthlyBytes:      dailyCap * 2,
		BandwidthThresholdMbps: 100,
	}, Options{OverheadFactor: 1.0})

	var wg sync.WaitGroup
	var succeeded atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tid := fmt.Sprintf("duplex-task-%d", idx)
			if err := g.ReserveTask(tid, 1000); err != nil {
				return
			}
			succeeded.Add(1)
			actual := uint64(1000)
			if idx%2 == 0 {
				actual = 800
			}
			if idx%2 == 0 {
				_ = g.WaitSendBandwidth(context.Background(), 1024)
			} else {
				_ = g.WaitRecvBandwidth(context.Background(), 1024)
			}
			if err := g.SettleTask(tid, actual); err != nil {
				t.Errorf("settle %s: %v", tid, err)
			}
		}(i)
	}
	wg.Wait()

	usedD, usedM, _, _, _ := g.Snapshot()
	if usedD > dailyCap {
		t.Fatalf("concurrent reservations overcommitted daily quota: used=%d cap=%d", usedD, dailyCap)
	}
	if usedD != usedM {
		t.Fatalf("daily (%d) and monthly (%d) usage diverged", usedD, usedM)
	}
	if succeeded.Load() < 5 {
		t.Fatalf("expected at least 5 reservations to fit in %d cap, got %d", dailyCap, succeeded.Load())
	}
}
