package coordclock

import (
	"testing"
	"time"
)

func TestCoordinatorTimeAndDeadlines(t *testing.T) {
	for _, offset := range []time.Duration{-206 * time.Second, 206 * time.Second} {
		var c Clock
		local := time.Now()
		server := local.Add(offset).Truncate(time.Second)
		if !c.Start(server.Add(-time.Minute).UnixMilli(), local.Add(-time.Minute)) {
			t.Fatal("valid time rejected")
		}
		if delta := c.Now().Sub(server); delta < 0 || delta > time.Second {
			t.Fatalf("unexpected elapsed time: %v", delta)
		}
		for _, ttl := range []time.Duration{-10 * time.Second, time.Minute} {
			got := c.Deadline(server.Add(ttl).Unix()).Sub(local)
			if (got - ttl).Abs() > time.Second {
				t.Fatalf("offset %v: deadline = %v, want %v", offset, got, ttl)
			}
		}
	}
}

func TestProbeCannotChangeBusinessTime(t *testing.T) {
	var c Clock
	local := time.Now()
	c.Start(local.UnixMilli(), local)
	c.BeginProbe(local.Add(time.Hour).UnixMilli(), local)
	if c.ProbeNow().Sub(c.Now()) < 59*time.Minute {
		t.Fatal("challenge overwrote the business clock or was ignored")
	}
	if !c.Start(local.Add(time.Second).UnixMilli(), local) {
		t.Fatal("normal reconnect rejected")
	}
	if c.ProbeNow().Sub(c.Now()).Abs() > time.Second {
		t.Fatal("challenge time survived authentication")
	}
}

func TestReconnectRequiresIndependentConfirmation(t *testing.T) {
	var c Clock
	local := time.Now()
	server := time.Date(2026, 1, 31, 23, 59, 0, 0, time.UTC)
	start := func(elapsed, offset time.Duration) bool {
		return c.Start(server.Add(elapsed+offset).UnixMilli(), local.Add(elapsed))
	}
	if !start(0, 0) {
		t.Fatal("initial sample rejected")
	}
	first := c.anchor.Load()
	if start(time.Second, 2*time.Minute) || c.anchor.Load() != first {
		t.Fatal("jump changed the active clock")
	}
	if start(2*time.Second, 3*time.Minute) || start(65*time.Second, 3*time.Minute) {
		t.Fatal("mismatched or stale confirmation accepted")
	}
	if !start(66*time.Second, 3*time.Minute) {
		t.Fatal("consistent fresh samples rejected")
	}
	if got := c.anchor.Load().at(local.Add(66 * time.Second)); !got.Equal(server.Add(246 * time.Second)) {
		t.Fatalf("wrong confirmed time: %s", got)
	}
}

func TestReconnectDoesNotRewind(t *testing.T) {
	var c Clock
	local := time.Now()
	server := time.Unix(1769903940, 0)
	c.Start(server.UnixMilli(), local)
	if c.Start(server.Add(-10*time.Second).UnixMilli(), local) || c.Now().Before(server) {
		t.Fatal("transient backward step accepted")
	}
	if c.Start(server.Add(-9*time.Second).UnixMilli(), local.Add(time.Second)) {
		t.Fatal("accepted work before clock caught up")
	}
	floor := server.Add(time.Second)
	if got := c.anchor.Load().at(local.Add(5 * time.Second)); !got.Equal(floor) {
		t.Fatalf("rewound clock: %s", got)
	}
	if !c.Start(server.Add(2*time.Second).UnixMilli(), local.Add(12*time.Second)) {
		t.Fatal("clock did not recover")
	}
}

func TestRefreshValidationAndRoundTrip(t *testing.T) {
	var c Clock
	local := time.Now()
	server := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, ms := range []int64{0, -1, 4102444800000} {
		if c.Start(ms, local) {
			t.Fatal("invalid handshake time accepted")
		}
	}
	if c.Refresh(server.UnixMilli(), local, local) {
		t.Fatal("refresh before handshake")
	}
	c.Start(server.UnixMilli(), local)
	recv := local.Add(2 * time.Second)
	if c.Refresh(0, local, recv) || c.Refresh(server.UnixMilli(), recv, local) ||
		c.Refresh(server.UnixMilli(), local, local.Add(4*time.Second)) ||
		c.Refresh(server.Add(time.Hour).UnixMilli(), local, recv) {
		t.Fatal("invalid, delayed or inconsistent sample accepted")
	}
	ms := server.Add(2 * time.Second).UnixMilli()
	if !c.Refresh(ms, local, recv) || c.Refresh(ms, local, recv) {
		t.Fatal("response must be accepted exactly once")
	}
	if got := c.anchor.Load().at(recv).Sub(server); got != 3*time.Second {
		t.Fatalf("missing half RTT: %v", got)
	}
	if !c.Refresh(ms, recv, recv.Add(time.Second)) {
		t.Fatal("small correction rejected")
	}
	if got := c.anchor.Load().at(recv.Add(time.Second)).Sub(server); got != 4*time.Second {
		t.Fatalf("clock moved backwards: %v", got)
	}
}
