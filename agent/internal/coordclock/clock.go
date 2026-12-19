// Package coordclock keeps the coordinator's wall time on a process-local monotonic timeline.
package coordclock

import (
	"sync"
	"sync/atomic"
	"time"
)

type sample struct {
	server time.Time
	local  time.Time
	floor  time.Time
}

type Clock struct {
	anchor    atomic.Pointer[sample]
	probe     atomic.Pointer[sample]
	mu        sync.Mutex
	candidate *sample
}

const maxCorrection = 5 * time.Second

func ValidTime(ms int64) bool {
	return ms >= 946684800000 && ms < 4102444800000 // [2000, 2100)
}

func (a *sample) at(local time.Time) time.Time {
	t := a.server.Add(local.Sub(a.local))
	if t.Before(a.floor) {
		return a.floor
	}
	return t
}

func (c *Clock) Now() time.Time {
	a := c.anchor.Load()
	if a == nil {
		// Before the initial WS handshake only local setup and probes can run.
		return time.Now().UTC()
	}
	return a.at(time.Now())
}

// A challenge can authorize a reachability probe, never a task or a billing rollover.
func (c *Clock) BeginProbe(ms int64, received time.Time) {
	if ValidTime(ms) {
		c.probe.Store(&sample{server: time.UnixMilli(ms).UTC(), local: received})
	}
}

func (c *Clock) EndProbe() { c.probe.Store(nil) }

func (c *Clock) ProbeNow() time.Time {
	if a := c.probe.Load(); a != nil {
		return a.at(time.Now())
	}
	return c.Now()
}

// Start takes one sample per authenticated connection. A discontinuity must be
// confirmed by a second handshake before it can change any billing period.
func (c *Clock) Start(ms int64, received time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.EndProbe()
	candidate := c.candidate
	c.candidate = nil
	if !ValidTime(ms) {
		return false
	}
	next := &sample{server: time.UnixMilli(ms).UTC(), local: received}
	if prev := c.anchor.Load(); prev != nil {
		if received.Before(prev.local) {
			return false
		}
		predicted := prev.server.Add(received.Sub(prev.local))
		if next.server.Sub(predicted).Abs() > maxCorrection {
			if candidate == nil || !received.After(candidate.local) || received.Sub(candidate.local) > time.Minute ||
				next.server.Sub(candidate.at(received)).Abs() > 2*time.Second {
				c.candidate = next
				return false
			}
		}
		next.floor = prev.at(received)
	}
	c.anchor.Store(next)
	// After a confirmed backward step, freeze at the last trusted instant and
	// stay offline until the coordinator catches up. Never revive expired tasks.
	return next.floor.Sub(next.server) <= maxCorrection
}

// Refresh rejects delayed or inconsistent replies. A large discontinuity needs a new handshake.
func (c *Clock) Refresh(ms int64, sent, received time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.anchor.Load()
	rtt := received.Sub(sent)
	if !ValidTime(ms) || a == nil || c.candidate != nil || rtt < 0 || rtt > 3*time.Second || sent.Before(a.local) {
		return false
	}
	estimate := time.UnixMilli(ms).UTC().Add(rtt / 2)
	previous := a.at(received)
	if estimate.Sub(previous).Abs() > maxCorrection {
		return false
	}
	// A backward correction must not make an already expired token valid again.
	c.anchor.Store(&sample{server: estimate, local: received, floor: previous})
	return true
}

// Deadline maps an absolute server expiry to a local monotonic timer.
func (c *Clock) Deadline(expiresUnix int64) time.Time {
	local := time.Now()
	return local.Add(time.Unix(expiresUnix, 0).Sub(c.Now()))
}
