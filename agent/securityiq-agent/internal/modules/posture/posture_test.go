package posture

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/rules"
)

// A bundle with one actionable rule on a fake table whose value we control.
func bundle() (*rules.Bundle, error) {
	var b rules.Bundle
	err := json.Unmarshal([]byte(`{
	  "bundle_id": "test", "version": "1",
	  "rules": [{
	    "rule_id": "FW-1", "version": "1", "name": "Firewall on", "severity": "high",
	    "domain": "network", "status": "active",
	    "assert": [{"table": "firewall", "require": "all",
	                "conditions": [{"field": "enabled", "op": "eq", "value": "on"}]}]
	  }]}`), &b)
	return &b, err
}

func sweepWith(value string) func(string) *collect.Snapshot {
	return func(id string) *collect.Snapshot {
		return &collect.Snapshot{DeviceID: id, CollectedAt: time.Now(), Tables: map[string]*collect.Table{
			"firewall": {Name: "firewall", Supported: true, Rows: []collect.Row{{"enabled": value}}},
		}}
	}
}

func TestDriftEventsOnStateChange(t *testing.T) {
	delivered := 0
	m := &Module{Bundle: bundle, Deliver: func(*collect.Snapshot, []rules.Result) error { delivered++; return nil }}
	rt := &moduletest.Runtime{}

	m.Sweep = sweepWith("on")
	m.RunOnce(rt)
	m.Sweep = sweepWith("off")
	m.RunOnce(rt)
	m.RunOnce(rt) // still off: no new event
	m.Sweep = sweepWith("on")
	m.RunOnce(rt)

	if delivered != 4 {
		t.Fatalf("delivered %d reports, want 4", delivered)
	}
	if len(rt.Invalid()) != 0 {
		t.Fatalf("invalid events: %v", rt.Invalid())
	}
	evs := rt.Events()
	if len(evs) != 2 {
		t.Fatalf("got %d drift events, want 2 (fail, then recovery): %+v", len(evs), evs)
	}
	if evs[0].Type != events.PolicyDrift || evs[0].Severity != events.SevHigh || evs[1].Severity != events.SevInfo {
		t.Fatalf("unexpected events: %+v", evs)
	}
}

func TestFirstSweepReportsExistingFailure(t *testing.T) {
	m := &Module{Bundle: bundle, Deliver: func(*collect.Snapshot, []rules.Result) error { return nil }, Sweep: sweepWith("off")}
	rt := &moduletest.Runtime{}
	m.RunOnce(rt)
	if len(rt.Events()) != 1 {
		t.Fatalf("existing failure not reported on first sweep: %d events", len(rt.Events()))
	}
}

func TestPolicyIntervalFloor(t *testing.T) {
	m := &Module{}
	if err := m.ApplyPolicy(json.RawMessage(`{"interval_minutes":1}`)); err != nil {
		t.Fatal(err)
	}
	if m.currentInterval() != 5*time.Minute {
		t.Fatalf("interval = %s", m.currentInterval())
	}
}
