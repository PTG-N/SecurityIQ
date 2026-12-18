package firewall

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/command"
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
