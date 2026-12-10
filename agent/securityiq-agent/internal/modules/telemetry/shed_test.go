package telemetry

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/agentrt"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// The scratch test of docs/agent/proposals/core-telemetry-shed-order.md:
// 10 s of 5,000 file_delete/s with 20 process_start/s interleaved, default
// rate limits. Before the fix 195 of 200 process starts were lost.
func TestFloodDoesNotStarveEssential(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(DefaultConfig().RateLimit, func() time.Time { return now })
	var procOK, delOK int
	for i := 0; i < 50000; i++ { // 10 s of 5,000 file_delete/s
		now = now.Add(200 * time.Microsecond)
		if l.allow(events.FileDelete) {
			delOK++
		}
		if i%250 == 0 && l.allow(events.ProcessStart) {
			procOK++
		}
	}
	if procOK != 200 {
		t.Fatalf("process_start allowed %d of 200 under a file_delete flood", procOK)
	}
	// file_delete is held to its default 50/s cap (plus one second of burst).
	if delOK > 50*11 {
		t.Fatalf("file_delete allowed %d in 10 s, want at most %d", delOK, 50*11)
	}
}

// Without per-type caps (a policy may replace them), a flood of a low type
// still cannot starve a high type: low types leave a reserve in the global
// bucket.
func TestLowFloodLeavesReserveForHigh(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(RateLimitConfig{EventsPerSecond: 200, Burst: 1000}, func() time.Time { return now })
	var netOK, procOK int
	for i := 0; i < 50000; i++ {
		now = now.Add(200 * time.Microsecond)
		l.allow(events.FileDelete)
		l.allow(events.DNSQuery)
		if i%250 == 0 {
			if l.allow(events.NetConnect) {
				netOK++
			}
			if l.allow(events.ProcessStart) {
				procOK++
			}
		}
	}
	if netOK != 200 || procOK != 200 {
		t.Fatalf("under a low-priority flood: network_connect %d/200, process_start %d/200", netOK, procOK)
	}
}

// The same flood through the module's emit path: every process start is
// emitted, the shed file deletes are counted by type, reported in health,
// and summarised in one agent_health event.
func TestModuleFloodShedCountsHealthAndSummary(t *testing.T) {
	var evs []events.Event
	for i := 0; i < 5000; i++ {
		evs = append(evs, events.Event{Type: events.FileDelete, File: &events.File{Path: `C:\t\x.tmp`}})
		if i%25 == 0 {
			evs = append(evs, procStart("p.exe"))
		}
	}
	s := &fakeSensor{evs: evs}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := newWith(factoryFor(s))
	fixed := time.Now()
	m.now = func() time.Time { return fixed } // no refill: a worst case
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	waitFor(t, func() bool { st := m.Stats(); return st.Emitted+st.DroppedRate == 5200 })

	var procs, dels int
	for _, e := range rt.Events() {
		if err := e.Validate(); err != nil {
			t.Fatal(err)
		}
		switch e.Type {
		case events.ProcessStart:
			procs++
		case events.FileDelete:
			dels++
		}
	}
	if procs != 200 {
		t.Fatalf("process_start emitted %d of 200", procs)
	}
	if dels != 50 { // one second of the 50/s per-type burst
		t.Fatalf("file_delete emitted %d, want 50", dels)
	}
	shed := m.Shed()
	if c := shed[events.FileDelete]; c.Rate != 4950 || c.Budget != 0 || c.Decode != 0 {
		t.Fatalf("file_delete shed = %+v", c)
	}
	if c := shed[events.ProcessStart]; c.Total() != 0 {
		t.Fatalf("process_start shed = %+v", c)
	}
	h := m.Health()
	if !strings.Contains(h.Detail, "shed since start") || !strings.Contains(h.Detail, "file_delete 4950") {
		t.Fatalf("health detail = %q", h.Detail)
	}

	before := len(rt.Events())
	m.emitShedSummary()
	all := rt.Events()
	if len(all) != before+1 {
		t.Fatalf("want one summary event, got %d", len(all)-before)
	}
	sum := all[len(all)-1]
	if sum.Type != events.AgentHealth || sum.Module != Name || sum.Severity != events.SevInfo {
		t.Fatalf("summary = %+v", sum)
	}
	if err := sum.Validate(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(sum.Raw)
	for _, want := range []string{`"summary":"telemetry_shed"`, `"shed_total":4950`, `"file_delete":{`, `"rate":4950`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("summary raw_event %s lacks %s", b, want)
		}
	}
	// Nothing new shed: no second summary.
	m.emitShedSummary()
	if len(rt.Events()) != before+1 {
		t.Fatal("summary emitted for an empty window")
	}
}

// Budget pressure in emit: optional types are shed and counted as budget,
// essential ones (including logons) are kept.
func TestBudgetShedCountsAndLogonsKept(t *testing.T) {
	s := &fakeSensor{evs: []events.Event{
		procStart("a.exe"),
		{Type: events.Logon, User: "u"},
		{Type: events.DNSQuery, Network: &events.Network{Domain: "example.com"}},
		{Type: events.NetConnect, Network: &events.Network{DstIP: "10.0.0.1"}},
	}}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Deny: true}
	m := newWith(factoryFor(s))
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	waitFor(t, func() bool { st := m.Stats(); return st.Emitted+st.DroppedBudget == 4 })
	if st := m.Stats(); st.Emitted != 2 || st.DroppedBudget != 2 {
		t.Fatalf("stats = %+v", st)
	}
	shed := m.Shed()
	if shed[events.DNSQuery].Budget != 1 || shed[events.NetConnect].Budget != 1 {
		t.Fatalf("shed = %+v", shed)
	}
}

// The module's essential set is exactly the telemetry types the core
// runtime does not shed (agentrt.Optional), so both layers use one order.
func TestShedOrderMatchesRuntime(t *testing.T) {
	for typ := range selectable {
		if essential(typ) == agentrt.Optional(typ) {
			t.Errorf("%s: telemetry essential=%v, runtime optional=%v", typ, essential(typ), agentrt.Optional(typ))
		}
		if agentrt.Optional(typ) && priorityOf(typ) == prioEssential {
			t.Errorf("%s: optional to the runtime but essential here", typ)
		}
	}
	// Every high-volume optional type has a default per-type cap.
	caps := DefaultConfig().RateLimit.PerTypePerSec
	for _, typ := range []events.Type{events.ImageLoad, events.FileCreate, events.FileModify, events.FileDelete,
		events.FileRename, events.NetConnect, events.DNSQuery, events.RegistrySet, events.RegistryDelete} {
		if caps[typ] == 0 {
			t.Errorf("%s has no default per-type cap", typ)
		}
	}
}

// A decode gate allows at most a tenth of its cap while the runtime's
// budget is denied, the full cap otherwise, and counts what it sheds.
func TestDecodeGateTightensUnderBudget(t *testing.T) {
	rt := &moduletest.Runtime{Dir: t.TempDir(), Deny: true}
	shed := newShedCounter()
	g := newDecodeGate(2000, func() bool { return rt.Budget().Allow() }, shed)
	now := time.Unix(1000, 0)
	g.rate.now = func() time.Time { return now }
	n := 0
	for i := 0; i < 5000; i++ {
		if g.allow(events.FileDelete) {
			n++
		}
	}
	if n != 200 {
		t.Fatalf("over budget: allowed %d, want 200 (cap/10)", n)
	}
	if c := shed.snapshot()[events.FileDelete]; c.Decode != 4800 || c.Rate != 0 || c.Budget != 0 {
		t.Fatalf("shed = %+v", c)
	}
	rt.Deny = false
	now = now.Add(time.Second)
	n = 0
	for i := 0; i < 5000; i++ {
		if g.allow(events.FileDelete) {
			n++
		}
	}
	if n != 2000 {
		t.Fatalf("within budget: allowed %d, want 2000", n)
	}
	// A tiny cap still lets one event a second through under pressure.
	small := newDecodeGate(5, func() bool { return false }, nil)
	small.rate.now = func() time.Time { return now }
	if !small.allow(events.DNSQuery) || small.allow(events.DNSQuery) {
		t.Fatal("cap below the divisor must allow exactly one per second")
	}
}
