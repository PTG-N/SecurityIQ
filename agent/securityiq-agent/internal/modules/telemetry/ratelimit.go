package telemetry

import (
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// bucket is a token bucket refilled continuously at rate tokens per second.
type bucket struct {
	rate, burst, tokens float64
	last                time.Time
}

func (b *bucket) take(now time.Time) bool {
	b.refill(now)
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// takeAbove takes a token only if at least reserve tokens stay behind.
func (b *bucket) takeAbove(now time.Time, reserve float64) bool {
	b.refill(now)
	if b.tokens >= reserve+1 {
		b.tokens--
		return true
	}
	return false
}

// refill refills without taking.
func (b *bucket) refill(now time.Time) {
	if b.last.IsZero() {
		b.last = now
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens += el * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
}

// limiter enforces RateLimitConfig: a global bucket plus per-type buckets,
// in the shed order of shed.go.
//
// A per-type cap is checked first so a flood of one type does not spend the
// global tokens other types need. Then, by priority:
//   - essential types (process start/exit, FIM, logon/logoff) take a global
//     token when there is one but are never refused by the global bucket:
//     they are bounded by the OS (process creation) or their own caps;
//   - high types (network) may empty the global bucket;
//   - low types (file, registry, DNS, image load) may only take it down to
//     a reserve of a quarter of the burst, which is kept for the others.
type limiter struct {
	mu      sync.Mutex
	global  bucket
	reserve float64
	perType map[events.Type]*bucket
	now     func() time.Time
}

func newLimiter(c RateLimitConfig, now func() time.Time) *limiter {
	if now == nil {
		now = time.Now
	}
	l := &limiter{
		global:  bucket{rate: float64(c.EventsPerSecond), burst: float64(c.Burst), tokens: float64(c.Burst)},
		reserve: float64(c.Burst / 4),
		perType: map[events.Type]*bucket{},
		now:     now,
	}
	for t, r := range c.PerTypePerSec {
		// Per-type burst: one second of that type's rate.
		l.perType[t] = &bucket{rate: float64(r), burst: float64(r), tokens: float64(r)}
	}
	return l
}

func (l *limiter) allow(t events.Type) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if b, ok := l.perType[t]; ok && !b.take(now) {
		return false
	}
	switch priorityOf(t) {
	case prioEssential:
		l.global.take(now) // count it, never refuse it
		return true
	case prioHigh:
		return l.global.take(now)
	default:
		return l.global.takeAbove(now, l.reserve)
	}
}
