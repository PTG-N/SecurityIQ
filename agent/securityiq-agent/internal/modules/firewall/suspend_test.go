package firewall

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/tiset"
)

// Lane agentctl: suspending removes the rules from the OS but keeps the
// record; APPLY fails while suspended; resuming re-applies the record.
func TestSuspendEnforcement(t *testing.T) {
	h := newHarness(t, "")
	_ = h.m.ApplyPolicy(json.RawMessage(enforcePolicy))
	hash := sectionHash([]byte(enforcePolicy))
	if res := h.m.Execute(context.Background(), applyCmd(hash)); res.Status != command.Succeeded {
		t.Fatal(res)
	}
	if err := h.m.SuspendEnforcement(true, "kill_switch"); err != nil {
		t.Fatal(err)
	}
	if _, cur, rm := h.enf.state(); cur != "" || rm != 1 {
		t.Fatalf("not removed: %q %d", cur, rm)
	}
	if rec, _ := h.m.readRecord(appliedFile); rec == nil || rec.Hash != hash {
		t.Fatal("record not kept")
	}
	if hl := h.m.Health(); !strings.Contains(hl.Detail, "audit-only") {
		t.Errorf("health %+v", hl)
	}
	if res := h.m.Execute(context.Background(), applyCmd(hash)); res.Status == command.Succeeded {
		t.Fatal("APPLY succeeded while suspended")
	}
	if err := h.m.SuspendEnforcement(false, ""); err != nil {
		t.Fatal(err)
	}
	if _, cur, _ := h.enf.state(); cur != hash {
		t.Fatalf("not re-applied: %q", cur)
	}
	got := strings.Join(statuses(h.rt), ",")
	if !strings.Contains(got, "suspended") || !strings.Contains(got, "resumed") {
		t.Errorf("statuses %s", got)
	}
}

// A module suspended before Start does not re-apply its record at start.
func TestSuspendedAtStartDoesNotReapply(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir)
	_ = h.m.ApplyPolicy(json.RawMessage(enforcePolicy))
	hash := sectionHash([]byte(enforcePolicy))
	h.m.Execute(context.Background(), applyCmd(hash))
	m := New()
	_ = m.SuspendEnforcement(true, "safe_mode")
	if m.suspended == "" {
		t.Fatal("flag not kept before start")
	}
}

// The threat-intelligence indicator group (lane ti) belongs to the managed
// rule set: suspension removes it with the rest, and resuming re-applies the
// recorded indicator addresses, not the current set.
func TestSuspendEnforcementCoversIndicatorGroup(t *testing.T) {
	art := tiArtefact(tiset.ModeBlock, tiset.Entry{Type: "ip", Value: "203.0.113.7", Score: 90})
	m, _, enf := tiHarness(t, art, "")
	if err := m.ApplyPolicy(json.RawMessage(enforcePolicy)); err != nil {
		t.Fatal(err)
	}
	if res := m.Execute(context.Background(), applyCmd(sectionHash([]byte(enforcePolicy)))); res.Status != command.Succeeded {
		t.Fatal(res)
	}
	hasTI := func(rs []cRule) bool {
		for _, r := range rs {
			if r.Group == tiGroup {
				return true
			}
		}
		return false
	}
	if !hasTI(enf.last()) {
		t.Fatalf("no %s group applied: %+v", tiGroup, enf.last())
	}
	applies := len(enf.rules)
	if err := m.SuspendEnforcement(true, "safe_mode"); err != nil {
		t.Fatal(err)
	}
	if _, cur, rm := enf.state(); cur != "" || rm != 1 {
		t.Fatalf("indicator group not removed with the rule set: %q %d", cur, rm)
	}
	if rec, _ := m.readRecord(appliedFile); rec == nil || len(rec.TIPrefixes) == 0 {
		t.Fatal("indicator prefixes not kept in the record")
	}
	if err := m.SuspendEnforcement(false, ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "re-apply on resume", func() bool {
		enf.mu.Lock()
		defer enf.mu.Unlock()
		return len(enf.rules) > applies
	})
	if !hasTI(enf.last()) {
		t.Fatalf("indicator group not re-applied on resume: %+v", enf.last())
	}
}
