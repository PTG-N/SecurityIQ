package collect

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

type mutableRows struct {
	mu   sync.Mutex
	rows []Row
	err  error
}

func (m *mutableRows) set(rows []Row, err error) {
	m.mu.Lock()
	m.rows, m.err = rows, err
	m.mu.Unlock()
}

func (m *mutableRows) fn(context.Context, *env) ([]Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Row, len(m.rows))
	for i, r := range m.rows {
		c := Row{}
		for k, v := range r {
			c[k] = v
		}
		out[i] = c
	}
	return out, m.err
}

func TestScheduledQueryEmitsDifferences(t *testing.T) {
	admins := &mutableRows{}
	admins.set([]Row{{"username": "root", "group": "sudo"}, {"username": "alice", "group": "sudo"}}, nil)
	m, rt := newTestModule(t, map[string]collectorFunc{"local_admins": admins.fn})
	m.FirstDelay = 0
	clock := time.Now()
	m.Now = func() time.Time { return clock }
	installCatalogue(t, m.CatalogueDir, `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"local_admins":{"interval":"1h"}}}`)
	m.reloadCatalogue()

	// First run (forced due by moving the clock past interval + jitter) is a
	// silent baseline.
	clock = clock.Add(2 * time.Hour)
	m.RunDue(context.Background())
	if n := len(rt.Events()); n != 0 {
		t.Fatalf("baseline emitted %d events", n)
	}
	if m.lastRun("local_admins").IsZero() {
		t.Fatal("no baseline stored")
	}

	// Not due again yet.
	admins.set([]Row{{"username": "root", "group": "sudo"}, {"username": "mallory", "group": "sudo"}}, nil)
	m.RunDue(context.Background())
	if n := len(rt.Events()); n != 0 {
		t.Fatalf("ran before interval: %d events", n)
	}

	clock = clock.Add(2 * time.Hour)
	m.RunDue(context.Background())
	evs := rt.Events()
	if len(evs) != 2 {
		t.Fatalf("%d events: %+v", len(evs), evs)
	}
	kinds := map[string]events.Event{}
	for _, e := range evs {
		if e.Type != events.InventoryChange || e.Module != Name {
			t.Fatalf("event %+v", e)
		}
		kinds[e.Raw["change"].(string)] = e
	}
	add, ok := kinds["added"]
	if !ok || add.User != "mallory" || add.Severity != events.SevMedium || add.Raw["query_id"] != "local_admins" {
		t.Fatalf("added: %+v", add)
	}
	if rem, ok := kinds["removed"]; !ok || rem.User != "alice" || rem.Severity != events.SevInfo {
		t.Fatalf("removed: %+v", rem)
	}
	if len(rt.Invalid()) != 0 {
		t.Fatalf("invalid events: %v", rt.Invalid())
	}

	// A failing run keeps the baseline and emits nothing.
	admins.set(nil, context.DeadlineExceeded)
	clock = clock.Add(2 * time.Hour)
	m.RunDue(context.Background())
	if len(rt.Events()) != 2 {
		t.Fatal("failed run emitted events")
	}
}

func TestScheduledChangedAndVolatile(t *testing.T) {
	svc := &mutableRows{}
	svc.set([]Row{{"name": "sshd", "state": "running", "path": "/usr/sbin/sshd"}}, nil)
	m, rt := newTestModule(t, map[string]collectorFunc{"services": svc.fn})
	m.FirstDelay = 0
	clock := time.Now()
	m.Now = func() time.Time { return clock }
	installCatalogue(t, m.CatalogueDir, `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"services":{"interval":"15m"}}}`)
	m.reloadCatalogue()
	step := func() { clock = clock.Add(time.Hour); m.RunDue(context.Background()) }
	step()
	// Only a volatile field changes: no event.
	svc.set([]Row{{"name": "sshd", "state": "stopped", "path": "/usr/sbin/sshd"}}, nil)
	step()
	if len(rt.Events()) != 0 {
		t.Fatalf("volatile change emitted: %+v", rt.Events())
	}
	svc.set([]Row{{"name": "sshd", "state": "stopped", "path": "/tmp/sshd"}}, nil)
	step()
	evs := rt.Events()
	if len(evs) != 1 || evs[0].Raw["change"] != "changed" {
		t.Fatalf("%+v", evs)
	}
	fields := evs[0].Raw["changed_fields"].([]interface{})
	if len(fields) != 1 || fields[0] != "path" {
		t.Fatalf("changed fields %v", fields)
	}
}

func TestScheduledEventCapAndPolicySwitch(t *testing.T) {
	rows := &mutableRows{}
	m, rt := newTestModule(t, map[string]collectorFunc{"startup_items": rows.fn})
	m.FirstDelay = 0
	clock := time.Now()
	m.Now = func() time.Time { return clock }
	if err := m.ApplyPolicy(json.RawMessage(`{"max_events_per_run": 3}`)); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(7 * time.Hour) // default interval for startup_items is 6h
	m.RunDue(context.Background())
	var many []Row
	for i := 0; i < 10; i++ {
		many = append(many, Row{"source": "x", "name": string(rune('a' + i))})
	}
	rows.set(many, nil)
	clock = clock.Add(7 * time.Hour)
	m.RunDue(context.Background())
	evs := rt.Events()
	if len(evs) != 4 || evs[3].Raw["change"] != "truncated" || evs[3].Raw["total_changes"] != 10 {
		t.Fatalf("%d events, last %+v", len(evs), evs[len(evs)-1].Raw)
	}
	if err := m.ApplyPolicy(json.RawMessage(`{"scheduled": false}`)); err != nil {
		t.Fatal(err)
	}
	rows.set(nil, nil)
	clock = clock.Add(7 * time.Hour)
	m.RunDue(context.Background())
	if len(rt.Events()) != 4 {
		t.Fatal("scheduled run despite policy")
	}
}

func TestScheduledRespectsBudget(t *testing.T) {
	rows := &mutableRows{}
	ran := 0
	m, rt := newTestModule(t, map[string]collectorFunc{"startup_items": func(ctx context.Context, e *env) ([]Row, error) {
		ran++
		return rows.fn(ctx, e)
	}})
	m.FirstDelay = 0
	clock := time.Now().Add(7 * time.Hour)
	m.Now = func() time.Time { return clock }
	rt.Deny = true
	m.RunDue(context.Background())
	if ran != 0 {
		t.Fatal("ran over budget")
	}
	rt.Deny = false
	m.RunDue(context.Background())
	if ran != 1 {
		t.Fatalf("ran %d", ran)
	}
}
