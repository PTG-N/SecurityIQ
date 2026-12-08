// Package agentrt is the real implementation of module.Runtime: the event
// pipeline, the resource governor and the durable command replay store.
package agentrt

import (
	"context"
	"math"
	"runtime"
	"runtime/metrics"
	"sync"
	"time"
)

// Governor enforces the agent's resource budget (CLAUDE.md rule 6). CPU is
// the process's user + system time from the OS (getrusage, GetProcessTimes);
// memory is the Go runtime's total mapped memory, which for a cgo-free agent
// is close to its resident footprint.
type Governor struct {
	// CPULimit is the allowed share of the whole machine, e.g. 0.02 for 2%.
	CPULimit float64
	// MemLimit is the allowed Go-managed memory in bytes.
	MemLimit uint64
	// Interval between samples.
	Interval time.Duration

	mu       sync.Mutex
	lastUsed float64
	lastWall time.Time
	cpuEWMA  float64
	memBytes uint64
	samples  int
	force    *bool // tests only
}

// NewGovernor returns a governor with the CLAUDE.md defaults.
func NewGovernor() *Governor {
	return &Governor{CPULimit: 0.02, MemLimit: 150 << 20, Interval: 2 * time.Second}
}

func readMetrics() (usedCPU float64, memBytes uint64) {
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}}
	metrics.Read(s)
	if s[0].Value.Kind() == metrics.KindUint64 {
		memBytes = s[0].Value.Uint64()
	}
	return processCPUSeconds(), memBytes
}

// Sample takes one measurement. Run calls it on a ticker; tests call it directly.
func (g *Governor) Sample(now time.Time) {
	used, mem := readMetrics()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.memBytes = mem
	if !g.lastWall.IsZero() {
		wall := now.Sub(g.lastWall).Seconds()
		if wall > 0 {
			share := (used - g.lastUsed) / (wall * float64(runtime.NumCPU()))
			share = math.Max(0, share)
			if g.samples == 0 {
				g.cpuEWMA = share
			} else {
				g.cpuEWMA = 0.3*share + 0.7*g.cpuEWMA
			}
			g.samples++
		}
	}
	g.lastUsed, g.lastWall = used, now
}

// Run samples until ctx is cancelled.
func (g *Governor) Run(ctx context.Context) {
	iv := g.Interval
	if iv <= 0 {
		iv = 2 * time.Second
	}
	g.Sample(time.Now())
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			g.Sample(now)
		}
	}
}

// Allow reports whether optional work may proceed now. Modules must keep
// mandatory work (command execution) going regardless.
func (g *Governor) Allow() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.force != nil {
		return *g.force
	}
	if g.MemLimit > 0 && g.memBytes > g.MemLimit {
		return false
	}
	if g.CPULimit > 0 && g.samples > 0 && g.cpuEWMA > g.CPULimit {
		return false
	}
	return true
}

// Stats returns the smoothed CPU share of the machine (percent) and memory.
func (g *Governor) Stats() (cpuPercent float64, memBytes uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cpuEWMA * 100, g.memBytes
}
