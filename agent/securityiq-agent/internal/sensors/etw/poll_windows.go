//go:build windows

package etw

import (
	"time"
)

// procKey identifies a process across PID reuse.
type procKey struct {
	pid  uint32
	ppid uint32
	name string
}

// PollEvent is one difference between two snapshots.
type PollEvent struct {
	Started bool // false: exited
	Entry   ProcessEntry
	At      time.Time
}

// Poller diffs successive Toolhelp32 snapshots. It is the fallback process
// source when no ETW session can be created; it misses processes that live
// shorter than the poll interval, which is why it reports degraded.
type Poller struct {
	prev map[procKey]ProcessEntry
}

// Poll takes a snapshot and returns the starts and exits since the last
// call. The first call only records the baseline.
func (p *Poller) Poll() ([]PollEvent, error) {
	snap, err := Snapshot()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	cur := make(map[procKey]ProcessEntry, len(snap))
	for _, e := range snap {
		cur[procKey{e.PID, e.PPID, e.Name}] = e
	}
	if p.prev == nil {
		p.prev = cur
		return nil, nil
	}
	out := diffSnapshots(p.prev, cur, now)
	p.prev = cur
	return out, nil
}

func diffSnapshots(prev, cur map[procKey]ProcessEntry, now time.Time) []PollEvent {
	var out []PollEvent
	for k, e := range cur {
		if _, ok := prev[k]; !ok {
			out = append(out, PollEvent{Started: true, Entry: e, At: now})
		}
	}
	for k, e := range prev {
		if _, ok := cur[k]; !ok {
			out = append(out, PollEvent{Started: false, Entry: e, At: now})
		}
	}
	return out
}
