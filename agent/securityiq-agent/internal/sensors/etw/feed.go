// Package etw holds the Windows event sources used by the telemetry and
// respond modules: an ETW real-time consumer written on raw advapi32/tdh
// syscalls, and a Toolhelp32 process-list poller used when an ETW session
// cannot be created (no administrator rights, session limit reached).
//
// This file is OS-neutral: Feed is the in-process broadcast of process
// starts that lets the respond module enforce its block lists from what the
// telemetry sensor sees, without the two modules importing each other. The
// linux and macos lanes may publish to Processes from their sensors too.
package etw

import (
	"sync"
	"sync/atomic"
	"time"
)

// ProcessStart is one observed process creation.
type ProcessStart struct {
	PID  int64
	PPID int64
	Name string // executable file name, e.g. "notepad.exe"
	Path string // full DOS path when known
	At   time.Time
}

// Feed fans process starts out to subscribers. Publish never blocks: a slow
// subscriber loses events (counted in Dropped) rather than stalling a sensor.
type Feed struct {
	mu         sync.Mutex
	subs       map[int]chan ProcessStart
	next       int
	publishers atomic.Int32
	dropped    atomic.Uint64
}

// Processes is the agent-wide process-start feed.
var Processes = &Feed{}

// Subscribe returns a channel of process starts and a cancel function that
// closes it. buf is the channel capacity (minimum 16).
func (f *Feed) Subscribe(buf int) (<-chan ProcessStart, func()) {
	if buf < 16 {
		buf = 16
	}
	ch := make(chan ProcessStart, buf)
	f.mu.Lock()
	if f.subs == nil {
		f.subs = map[int]chan ProcessStart{}
	}
	id := f.next
	f.next++
	f.subs[id] = ch
	f.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			f.mu.Lock()
			delete(f.subs, id)
			f.mu.Unlock()
			close(ch)
		})
	}
}

// Publish delivers p to every subscriber without blocking.
func (f *Feed) Publish(p ProcessStart) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ch := range f.subs {
		select {
		case ch <- p:
		default:
			f.dropped.Add(1)
		}
	}
}

// AddPublisher records that a sensor is publishing; call the returned
// function when it stops. Subscribers use HasPublisher to decide whether
// they need their own fallback source.
func (f *Feed) AddPublisher() func() {
	f.publishers.Add(1)
	var once sync.Once
	return func() { once.Do(func() { f.publishers.Add(-1) }) }
}

// HasPublisher reports whether any sensor is currently publishing.
func (f *Feed) HasPublisher() bool { return f.publishers.Load() > 0 }

// Dropped counts deliveries lost to full subscriber channels.
func (f *Feed) Dropped() uint64 { return f.dropped.Load() }
