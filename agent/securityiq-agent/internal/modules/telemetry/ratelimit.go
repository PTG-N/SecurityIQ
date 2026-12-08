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
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// limiter enforces RateLimitConfig: a global bucket plus per-type buckets.
// A per-type cap is checked first so a flood of one type does not spend the
// global tokens other types need.
type limiter struct {
	mu      sync.Mutex
	global  bucket
	perType map[events.Type]*bucket
	now     func() time.Time
}

func newLimiter(c RateLimitConfig, now func() time.Time) *limiter {
	if now == nil {
		now = time.Now
	}
	l := &limiter{
		global:  bucket{rate: float64(c.EventsPerSecond), burst: float64(c.Burst), tokens: float64(c.Burst)},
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
	return l.global.take(now)
}
