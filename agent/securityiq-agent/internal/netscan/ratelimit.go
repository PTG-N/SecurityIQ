package netscan

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// bucket is a token bucket refilled at rate per second, holding at most burst.
type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter enforces a global and a per-host probe rate. Wait blocks until
// both allow one more probe, or the context ends.
type Limiter struct {
	mu      sync.Mutex
	global  bucket
	hosts   map[netip.Addr]*bucket
	gRate   float64
	hRate   float64
	now     func() time.Time
	sleeper func(context.Context, time.Duration) error
}

// NewLimiter builds a limiter. Rates must be positive (Verify ensures it).
func NewLimiter(globalPerSecond, perHostPerSecond int) *Limiter {
	now := time.Now()
	return &Limiter{
		global:  bucket{tokens: 1, last: now},
		hosts:   map[netip.Addr]*bucket{},
		gRate:   float64(globalPerSecond),
		hRate:   float64(perHostPerSecond),
		now:     time.Now,
		sleeper: sleepCtx,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func refill(b *bucket, rate float64, now time.Time) {
	b.tokens += now.Sub(b.last).Seconds() * rate
	// Burst of one second's worth at most (and never less than one probe).
	if max := rate; b.tokens > max {
		b.tokens = max
	}
	if b.tokens > 1 && rate < 1 {
		b.tokens = 1
	}
	b.last = now
}

// Wait takes one token from the global bucket and one from host's.
func (l *Limiter) Wait(ctx context.Context, host netip.Addr) error {
	for {
		l.mu.Lock()
		now := l.now()
		refill(&l.global, l.gRate, now)
		hb := l.hosts[host]
		if hb == nil {
			hb = &bucket{tokens: 1, last: now}
			l.hosts[host] = hb
		}
		refill(hb, l.hRate, now)
		if l.global.tokens >= 1 && hb.tokens >= 1 {
			l.global.tokens--
			hb.tokens--
			l.mu.Unlock()
			return nil
		}
		need := 0.0
		if l.global.tokens < 1 {
			need = (1 - l.global.tokens) / l.gRate
		}
		if hb.tokens < 1 {
			if n := (1 - hb.tokens) / l.hRate; n > need {
				need = n
			}
		}
		l.mu.Unlock()
		d := time.Duration(need*float64(time.Second)) + time.Millisecond
		if err := l.sleeper(ctx, d); err != nil {
			return err
		}
	}
}
