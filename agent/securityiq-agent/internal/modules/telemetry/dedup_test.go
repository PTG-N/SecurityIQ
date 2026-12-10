package telemetry

import (
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// TestDedupEvictionKeepsCounts: a table full of live keys starts over, but
// every held-back count becomes a summary at the next flush.
func TestDedupEvictionKeepsCounts(t *testing.T) {
	d := newDedup(time.Minute, 3)
	t0 := time.Unix(1_000_000, 0)
	ev := func(k string) events.Event {
		return events.Event{Type: events.NetConnect, Raw: map[string]interface{}{"key": k}}
	}
	for _, k := range []string{"a", "b", "c"} {
		d.observe(k, t0, ev(k))
		d.observe(k, t0.Add(time.Second), ev(k))
		d.observe(k, t0.Add(2*time.Second), ev(k))
	}
	if _, ok := d.observe("d", t0.Add(3*time.Second), ev("d")); !ok {
		t.Fatal("new key after eviction")
	}
	f := d.flush(t0.Add(4 * time.Second))
	total := 0
	for _, e := range f {
		total += e.Raw["repeat_count"].(int)
		if e.Raw["dedup_summary"] != "window_closed" || e.Raw["key"] == nil {
			t.Fatalf("summary %+v", e.Raw)
		}
	}
	if len(f) != 3 || total != 6 {
		t.Fatalf("eviction summaries %d, total %d; want 3 and 6", len(f), total)
	}
	// Summaries do not alias the template's map.
	f[0].Raw["x"] = 1
	if len(d.flush(t0.Add(time.Hour))) != 0 {
		t.Fatal("flushed twice")
	}
}

// TestDedupNetSummary: connects to one peer within a window are reported
// once, and the repeats arrive at the flush with the process attached.
func TestDedupNetSummary(t *testing.T) {
	d := newDedup(time.Minute, 16)
	t0 := time.Unix(1_000_000, 0)
	e := events.Event{Type: events.NetConnect, Process: &events.Process{PID: 42, Name: "beacon.exe"},
		Network: &events.Network{Direction: "outbound", DstIP: "203.0.113.9", DstPort: 443}, Raw: map[string]interface{}{}}
	n := 0
	for i := 0; i < 30; i++ {
		if _, ok := d.observe(netDedupKey(e), t0.Add(time.Duration(i)*time.Second), e); ok {
			n++
		}
	}
	f := d.flush(t0.Add(61 * time.Second))
	if n != 1 || len(f) != 1 || f[0].Raw["repeat_count"] != 29 || f[0].Process.Name != "beacon.exe" {
		t.Fatalf("emitted %d, flush %+v", n, f)
	}
}
