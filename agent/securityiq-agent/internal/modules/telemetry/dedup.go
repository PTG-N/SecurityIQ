package telemetry

// Windowed de-duplication for high-volume, repetitive events (TCP
// connects, DNS lookups, network logons, failed logons). OS-neutral and
// unit-tested everywhere; the Windows sensor uses it.
//
// Per key, the first occurrence in a window is reported. Repeats within
// the window are counted, not reported. The count is never lost
// (security review 2, SR2-06):
//
//   - flush, called periodically, emits a summary for every key whose
//     window has closed with repeats: the last repeat, with
//     raw_event.repeat_count = the repeats in that window and
//     raw_event.dedup_summary = "window_closed";
//   - with a threshold (failed logons), the repeat that reaches it is
//     reported at once as a summary (dedup_summary = "threshold",
//     repeat_count = threshold), once per window, so a brute-force run
//     shows within seconds, not at the end of the window;
//   - if the key recurs after its window before a flush ran, that new
//     occurrence carries the previous window's count instead;
//   - when the table is full, live entries with repeats are turned into
//     summaries for the next flush rather than dropped.
//
// For a burst of N occurrences of one key in one window the reported
// repeat_count values add up to N-1 (the first occurrence is the event
// itself). raw_event is stored by the server as JSON (security_event.
// raw_event), so the console sees repeat_count without a schema change.

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// Summary kinds (raw_event.dedup_summary).
const (
	summaryWindowClosed = "window_closed"
	summaryThreshold    = "threshold"
)

// maxPendingSummaries bounds summaries of evicted entries awaiting flush.
const maxPendingSummaries = 4096

type dedupEntry struct {
	first      time.Time
	suppressed int
	fired      bool          // threshold summary already sent this window
	last       *events.Event // latest suppressed occurrence (summary template)
}

type dedup struct {
	window    time.Duration
	max       int
	threshold int // 0: no threshold summaries

	mu      sync.Mutex
	seen    map[string]*dedupEntry
	pending []events.Event // summaries of evicted entries
	// Suppressed counts every repeat held back, for the status detail.
	Suppressed uint64
	// LostSummaries counts summaries dropped because pending was full.
	LostSummaries uint64
}

func newDedup(window time.Duration, max int) *dedup {
	return &dedup{window: window, max: max, seen: map[string]*dedupEntry{}}
}

// summary builds the event that reports n repeats of e's key.
func summary(e *events.Event, n int, kind string, window time.Duration) events.Event {
	out := *e
	out.ID = ""
	raw := make(map[string]interface{}, len(e.Raw)+3)
	for k, v := range e.Raw {
		raw[k] = v
	}
	raw["repeat_count"] = n
	raw["dedup_summary"] = kind
	raw["dedup_window_s"] = int(window / time.Second)
	out.Raw = raw
	return out
}

// allow reports whether key should be emitted at now, and how many
// repeats of it were held back before (see observe).
func (d *dedup) allow(key string, now time.Time) (bool, int) {
	ev, ok := d.observe(key, now, events.Event{})
	if !ok {
		return false, 0
	}
	n, _ := ev.Raw["repeat_count"].(int)
	return true, n
}

// observe records one occurrence of key (described by ev) and returns the
// event to emit now, if any: ev itself (first in its window, possibly with
// the previous window's repeat_count), or a threshold summary.
func (d *dedup) observe(key string, now time.Time, ev events.Event) (events.Event, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e, ok := d.seen[key]; ok {
		if now.Sub(e.first) < d.window && !now.Before(e.first) {
			e.suppressed++
			d.Suppressed++
			c := ev
			e.last = &c
			if d.threshold > 0 && !e.fired && e.suppressed >= d.threshold {
				e.fired = true
				n := e.suppressed
				e.suppressed = 0
				return summary(e.last, n, summaryThreshold, d.window), true
			}
			return events.Event{}, false
		}
		n := e.suppressed
		e.first, e.suppressed, e.fired, e.last = now, 0, false, nil
		if n > 0 {
			if ev.Raw == nil {
				ev.Raw = map[string]interface{}{}
			}
			ev.Raw["repeat_count"] = n
		}
		return ev, true
	}
	if len(d.seen) >= d.max {
		d.evictLocked(now)
	}
	d.seen[key] = &dedupEntry{first: now}
	return ev, true
}

// evictLocked makes room: closed windows go first (their repeats become
// pending summaries); if the table is still full of live keys it starts
// over, again keeping every count as a pending summary.
func (d *dedup) evictLocked(now time.Time) {
	for k, e := range d.seen {
		if now.Sub(e.first) >= d.window || now.Before(e.first) {
			d.pendLocked(e)
			delete(d.seen, k)
		}
	}
	if len(d.seen) >= d.max {
		for _, e := range d.seen {
			d.pendLocked(e)
		}
		d.seen = map[string]*dedupEntry{}
	}
}

func (d *dedup) pendLocked(e *dedupEntry) {
	if e.suppressed == 0 || e.last == nil {
		return
	}
	if len(d.pending) >= maxPendingSummaries {
		d.LostSummaries++
		return
	}
	d.pending = append(d.pending, summary(e.last, e.suppressed, summaryWindowClosed, d.window))
}

// flush returns a summary for every key whose window closed with repeats
// held back, plus summaries of evicted entries, and forgets closed keys.
// Call it periodically (every few seconds) and emit what it returns.
func (d *dedup) flush(now time.Time) []events.Event {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.pending
	d.pending = nil
	for k, e := range d.seen {
		if now.Sub(e.first) >= d.window || now.Before(e.first) {
			if e.suppressed > 0 && e.last != nil {
				out = append(out, summary(e.last, e.suppressed, summaryWindowClosed, d.window))
			}
			delete(d.seen, k)
		}
	}
	return out
}

func (d *dedup) len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.seen)
}

// netDedupKey identifies a TCP flow by process, direction and peer (the
// local ephemeral port is left out on purpose: each reconnect has a new
// one). Inbound flows key on the local (service) port instead.
func netDedupKey(e events.Event) string {
	n := e.Network
	var pid int64
	if e.Process != nil {
		pid = e.Process.PID
	}
	if n == nil {
		return ""
	}
	if n.Direction == "inbound" {
		return strconv.FormatInt(pid, 10) + "|in|" + n.SrcIP + "|" + strconv.Itoa(n.DstPort)
	}
	return strconv.FormatInt(pid, 10) + "|out|" + n.DstIP + "|" + strconv.Itoa(n.DstPort)
}

// dnsDedupKey identifies a lookup by process, name and query type.
func dnsDedupKey(pid uint32, e events.Event) string {
	name := ""
	if e.Network != nil {
		name = strings.ToLower(strings.TrimSuffix(e.Network.Domain, "."))
	}
	return strconv.FormatUint(uint64(pid), 10) + "|" + name + "|" + fmt.Sprint(e.Raw["query_type"])
}
