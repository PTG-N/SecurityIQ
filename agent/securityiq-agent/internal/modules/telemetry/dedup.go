package telemetry

// Windowed de-duplication for high-volume, repetitive events (TCP
// connects, DNS lookups, network logons, failed logons). OS-neutral and
// unit-tested everywhere; the Windows sensor uses it.
//
// The first occurrence of a key is reported; repeats within the window are
// counted, not reported; the next occurrence after the window is reported
// with raw_event.repeat_count = the number suppressed in between. Counts
// are therefore never lost, only delayed until the key recurs (a
// brute-force run of 4625s shows as one event plus a count per window).

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
)

type dedupEntry struct {
	first      time.Time
	suppressed int
}

type dedup struct {
	window time.Duration
	max    int
	seen   map[string]*dedupEntry
	// Suppressed counts every repeat dropped, for the status detail.
	Suppressed uint64
}

func newDedup(window time.Duration, max int) *dedup {
	return &dedup{window: window, max: max, seen: map[string]*dedupEntry{}}
}

// allow reports whether key should be emitted at now, and how many
// repeats of it were suppressed since it was last emitted.
func (d *dedup) allow(key string, now time.Time) (bool, int) {
	if e, ok := d.seen[key]; ok {
		if now.Sub(e.first) < d.window && !now.Before(e.first) {
			e.suppressed++
			d.Suppressed++
			return false, 0
		}
		n := e.suppressed
		e.first, e.suppressed = now, 0
		return true, n
	}
	if len(d.seen) >= d.max {
		for k, e := range d.seen {
			if now.Sub(e.first) >= d.window {
				delete(d.seen, k)
			}
		}
		if len(d.seen) >= d.max {
			// Still full of live keys: start over rather than grow. Some
			// repeats are then reported again, never lost.
			d.seen = map[string]*dedupEntry{}
		}
	}
	d.seen[key] = &dedupEntry{first: now}
	return true, 0
}

func (d *dedup) len() int { return len(d.seen) }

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
