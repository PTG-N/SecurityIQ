package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

type fakeEnforcer struct {
	mu       sync.Mutex
	applied  []string // policy hashes, in order
	removes  int
	failNext error
	drift    string
	current  string // hash in force, "" = none
	lastCP   []netip.AddrPort
	block    func(fn func(blockEvent))
}

func (f *fakeEnforcer) Method() string { return "fake" }

func (f *fakeEnforcer) Apply(_ context.Context, in applyInput) ([]skipped, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext != nil {
		err := f.failNext
		f.failNext = nil
		return nil, err
	}
	f.applied = append(f.applied, in.P.Hash)
	f.current, f.lastCP = in.P.Hash, in.CP
	return nil, nil
}

func (f *fakeEnforcer) Remove(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removes++
	f.current = ""
	return nil
}

func (f *fakeEnforcer) Drift(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.drift, nil
}

func (f *fakeEnforcer) state() (int, string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.applied), f.current, f.removes
}

// clock is a fake time source the guard's probe advances.
type clock struct{ ns atomic.Int64 }

func (c *clock) now() time.Time      { return time.Unix(0, c.ns.Load()) }
func (c *clock) add(d time.Duration) { c.ns.Add(int64(d)) }
func newClock() *clock {
	c := &clock{}
	c.ns.Store(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC).UnixNano())
	return c
}
func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

type harness struct {
	m     *Module
	rt    *moduletest.Runtime
	enf   *fakeEnforcer
	clk   *clock
	reach atomic.Bool
}

func newHarness(t *testing.T, dir string, goos ...string) *harness {
	h := &harness{enf: &fakeEnforcer{}, clk: newClock()}
	h.reach.Store(true)
	h.m = New()
	h.m.goos = "linux"
	if len(goos) > 0 {
		h.m.goos = goos[0]
	}
	h.m.agentPath = "/opt/securityiq/securityiq-agent"
	h.m.now = h.clk.now
	h.m.newEnf = func(string) (enforcer, error) { return h.enf, nil }
	h.m.guardTick = time.Millisecond
	h.m.driftEvery = 10 * time.Millisecond
	h.m.probe = func(context.Context, []netip.AddrPort) bool {
		h.clk.add(10 * time.Second)
		return h.reach.Load()
	}
	if dir == "" {
		dir = t.TempDir()
	}
	h.rt = &moduletest.Runtime{Dir: dir, Module: Name, ControlPlane: cp}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := h.m.Start(ctx, h.rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if errs := h.rt.Invalid(); len(errs) > 0 {
			t.Errorf("invalid events: %v", errs)
		}
	})
	return h
}

func cmd(typ command.Type, params map[string]string) command.Command {
	return command.Command{ID: "cmd-" + strings.ToLower(string(typ)), Type: typ, Params: params}
}

func applyCmd(hash string) command.Command {
	return cmd(command.ApplyFirewallPolicy, map[string]string{"policySha256": hash})
}

func statuses(rt *moduletest.Runtime) []string {
	var out []string
	for _, e := range rt.Events() {
		if e.Type == events.FirewallStatus {
			out = append(out, e.Raw["state"].(string))
		}
	}
	return out
}

const enforcePolicy = `{"enabled": true, "mode": "enforce", "default_inbound": "block", "rollback_window": "2m", "unreachable_grace": "40s",
 "rules": [{"id": "no-telnet", "direction": "outbound", "action": "block", "protocol": "tcp", "remote_ports": ["23"]}]}`

func TestPolicyAloneChangesNothing(t *testing.T) {
	h := newHarness(t, "")
	if err := h.m.ApplyPolicy(json.RawMessage(enforcePolicy)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if n, _, _ := h.enf.state(); n != 0 {
		t.Fatal("a policy without a command changed the device")
	}
	if hl := h.m.Health(); !strings.Contains(hl.Detail, "waits for APPLY_FIREWALL_POLICY") {
		t.Errorf("health %+v", hl)
	}
}

func TestApplyConfirmAndRemove(t *testing.T) {
	h := newHarness(t, "")
	_ = h.m.ApplyPolicy(json.RawMessage(enforcePolicy))
	hash := sectionHash([]byte(enforcePolicy))
	res := h.m.Execute(context.Background(), applyCmd(hash))
	if res.Status != command.Succeeded || !strings.Contains(res.Detail, "automatic rollback") {
		t.Fatalf("%+v", res)
	}
	if _, cur, _ := h.enf.state(); cur != hash {
		t.Fatal("not applied")
	}
	h.enf.mu.Lock()
	lastCP := h.enf.lastCP
	h.enf.mu.Unlock()
	if len(lastCP) != 1 || lastCP[0] != cp[0] {
		t.Errorf("control plane not passed to the enforcer: %v", lastCP)
	}
	// The control plane stays reachable: the guard confirms after the window.
	waitFor(t, "confirmation", func() bool {
		for _, e := range h.rt.Events() {
			if e.Type == events.FirewallStatus && e.Raw["trigger"] == "confirmed" {
				return true
			}
		}
		return false
	})
	hl := h.m.Health()
	if hl.State != module.Healthy || !strings.Contains(hl.Detail, "enforce sha256:"+hash[:12]+" rules 1") || strings.Contains(hl.Detail, "guard") {
		t.Errorf("health %+v", hl)
	}
	rec, _ := h.m.readRecord(appliedFile)
	if rec == nil || rec.Hash != hash || rec.CommandID != "cmd-apply_firewall_policy" || !rec.GuardUntil.IsZero() {
		t.Fatalf("record %+v", rec)
	}
	res = h.m.Execute(context.Background(), cmd(command.RemoveFirewallPolicy, nil))
	if _, cur, rm := h.enf.state(); res.Status != command.Succeeded || cur != "" || rm != 1 {
		t.Fatalf("remove: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(h.rt.Dir, appliedFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("applied record kept after remove")
	}
	got := strings.Join(statuses(h.rt), ",")
	if got != "applied,applied,removed" {
		t.Errorf("statuses %s", got)
	}
}

func TestApplyRefusals(t *testing.T) {
	h := newHarness(t, "")
	// Hash of a document the agent never received: waits, then fails.
	res := h.m.Execute(context.Background(), applyCmd(strings.Repeat("ab", 32)))
	if res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	// A policy that blocks the control plane is refused at delivery, and the
	// APPLY for its hash fails at once with the reason.
	bad := `{"enabled": true, "mode": "enforce", "rules": [{"id": "block-mgmt", "direction": "outbound", "action": "block", "remote_addresses": ["10.200.1.0/24"]}]}`
	err := h.m.ApplyPolicy(json.RawMessage(bad))
	if err == nil || !strings.Contains(err.Error(), `rule "block-mgmt" would block the control-plane connection to 10.200.1.1:8443`) {
		t.Fatalf("ApplyPolicy: %v", err)
	}
	res = h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(bad))))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "would block the control-plane connection") {
		t.Fatalf("%+v", res)
	}
	// No endpoints: refused (fail closed).
	h.rt.ControlPlane = nil
	ok := `{"enabled": true, "mode": "enforce"}`
	_ = h.m.ApplyPolicy(json.RawMessage(ok))
	res = h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(ok))))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "control-plane endpoints unavailable") {
		t.Fatalf("%+v", res)
	}
	// disabled policy is not applied
	h.rt.ControlPlane = cp
	off := `{"enabled": false}`
	_ = h.m.ApplyPolicy(json.RawMessage(off))
	if res = h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(off)))); res.Status != command.Failed {
		t.Fatalf("%+v", res)
	}
	// An enforcer failure keeps the previous state and reports it.
	_ = h.m.ApplyPolicy(json.RawMessage(enforcePolicy))
	h.enf.failNext = errors.New("nft: syntax error")
	res = h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(enforcePolicy))))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "previous rule set stays in force") {
		t.Fatalf("%+v", res)
	}
	if n, _, _ := h.enf.state(); n != 0 {
		t.Error("something was applied")
	}
	if !strings.Contains(strings.Join(statuses(h.rt), ","), "refused") || !strings.Contains(strings.Join(statuses(h.rt), ","), "failed") {
		t.Errorf("statuses %v", statuses(h.rt))
	}
}

func TestApplyWaitsForPolicy(t *testing.T) {
	h := newHarness(t, "")
	hash := sectionHash([]byte(enforcePolicy))
	c := applyCmd(hash)
	if res := h.m.Execute(context.Background(), c); res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	_ = h.m.ApplyPolicy(json.RawMessage(enforcePolicy))
	waitFor(t, "late completion", func() bool { return len(h.rt.Completed()) == 1 })
	if r := h.rt.Completed()[0]; r.Status != command.Succeeded || r.CommandID != c.ID {
		t.Fatalf("%+v", r)
	}
}

func TestRollbackOnLostControlPlane(t *testing.T) {
	h := newHarness(t, "")
	first := strings.Replace(enforcePolicy, `"23"`, `"24"`, 1)
	_ = h.m.ApplyPolicy(json.RawMessage(first))
	if res := h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(first)))); res.Status != command.Succeeded {
		t.Fatal(res.Detail)
	}
	waitFor(t, "first confirmed", func() bool {
		return h.m.Health().State == module.Healthy && !strings.Contains(h.m.Health().Detail, "guard")
	})

	// Second policy; the control plane becomes unreachable: roll back to the first.
	h.reach.Store(false)
	_ = h.m.ApplyPolicy(json.RawMessage(enforcePolicy))
	if res := h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(enforcePolicy)))); res.Status != command.Succeeded {
		t.Fatal(res.Detail)
	}
	waitFor(t, "rollback", func() bool { return strings.Contains(strings.Join(statuses(h.rt), ","), "rolled_back") })
	if _, cur, _ := h.enf.state(); cur != sectionHash([]byte(first)) {
		t.Fatal("the previous rule set was not restored")
	}
	var rb *events.Event
	for _, e := range h.rt.Events() {
		if e.Type == events.FirewallStatus && e.Raw["state"] == "rolled_back" {
			e := e
			rb = &e
		}
	}
	if rb == nil || rb.Severity != events.SevHigh || rb.Raw["reverted_sha256"] != sectionHash([]byte(enforcePolicy)) ||
		!strings.Contains(rb.Raw["reason"].(string), "control plane unreachable") {
		t.Fatalf("rollback event %+v", rb)
	}
	hl := h.m.Health()
	if hl.State != module.Degraded || !strings.Contains(hl.Detail, "rolled back") {
		t.Errorf("health %+v", hl)
	}
	if rec, _ := h.m.readRecord(appliedFile); rec == nil || rec.Hash != sectionHash([]byte(first)) {
		t.Errorf("applied record after rollback: %+v", rec)
	}
}

func TestRollbackWithoutPreviousRemoves(t *testing.T) {
	h := newHarness(t, "")
	h.reach.Store(false)
	_ = h.m.ApplyPolicy(json.RawMessage(enforcePolicy))
	h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(enforcePolicy))))
	waitFor(t, "removal", func() bool { return strings.Contains(strings.Join(statuses(h.rt), ","), "rolled_back") })
	if _, cur, rm := h.enf.state(); cur != "" || rm != 1 {
		t.Fatal("not removed")
	}
	waitFor(t, "health", func() bool { return strings.Contains(h.m.Health().Detail, "rolled back, no rule set in force") })
}

func TestReapplyAtStartAndDrift(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir)
	_ = h.m.ApplyPolicy(json.RawMessage(enforcePolicy))
	h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(enforcePolicy))))
	waitFor(t, "confirmed", func() bool { return !strings.Contains(h.m.Health().Detail, "guard") })
	h.m.Stop(context.Background())

	// A new agent process: the commanded record is re-applied, the new
	// policy candidate is not.
	h2 := newHarness(t, dir)
	waitFor(t, "re-apply", func() bool { n, cur, _ := h2.enf.state(); return n == 1 && cur == sectionHash([]byte(enforcePolicy)) })
	var reapplied bool
	for _, e := range h2.rt.Events() {
		reapplied = reapplied || (e.Type == events.FirewallStatus && e.Raw["trigger"] == "reapply")
	}
	if !reapplied {
		t.Error("no reapply status")
	}
	h2.enf.mu.Lock()
	h2.enf.drift = "table inet securityiq_firewall removed"
	h2.enf.mu.Unlock()
	waitFor(t, "drift", func() bool { return h2.m.Health().State == module.Degraded })
	n := 0
	for _, e := range h2.rt.Events() {
		if e.Type == events.FirewallStatus && e.Raw["state"] == "drift" {
			n++
			if e.Severity != events.SevHigh || e.Raw["drift"] != "table inet securityiq_firewall removed" {
				t.Errorf("%+v", e)
			}
		}
	}
	time.Sleep(50 * time.Millisecond)
	if n != 1 {
		t.Errorf("%d drift events (want one per distinct drift)", n)
	}
	if _, cur, _ := h2.enf.state(); cur == "" {
		t.Error("drift was repaired without a command")
	}
}

func TestBlockEvents(t *testing.T) {
	h := newHarness(t, "")
	_ = h.m.ApplyPolicy(json.RawMessage(enforcePolicy))
	h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(enforcePolicy))))
	ev := blockEvent{Prefix: "siqfw:e:default_inbound", Inbound: true, Proto: "tcp",
		Src: netip.MustParseAddr("10.200.2.1"), SrcPort: 40000, Dst: netip.MustParseAddr("10.200.1.2"), DstPort: 9999}
	h.m.onBlock(ev)
	h.m.onBlock(ev) // deduplicated
	h.m.onBlock(blockEvent{Prefix: "siqfw:e:bad id!", Inbound: true, Proto: "tcp"})
	h.m.onBlock(blockEvent{Prefix: "siqfw:a:no-telnet", Proto: "tcp", Src: netip.MustParseAddr("10.200.1.2"), SrcPort: 5000,
		Dst: netip.MustParseAddr("10.200.2.1"), DstPort: 23})
	var blocks []events.Event
	for _, e := range h.rt.Events() {
		if e.Type == events.FirewallBlock {
			blocks = append(blocks, e)
		}
	}
	if len(blocks) != 2 {
		t.Fatalf("%d block events", len(blocks))
	}
	b := blocks[0]
	if b.ResponseStatus != events.RespBlocked || b.Rule.ID != "default_inbound" || b.Network.Direction != "inbound" ||
		b.Network.SrcIP != "10.200.2.1" || b.Network.DstPort != 9999 || b.Raw["source"] != "nflog" {
		t.Errorf("%+v %+v", b, b.Network)
	}
	if a := blocks[1]; a.ResponseStatus != events.RespDetected || a.Raw["mode"] != "audit" || a.Network.DstIP != "10.200.2.1" {
		t.Errorf("%+v", a)
	}
}

func TestSimulatedAuditOnWindows(t *testing.T) {
	h := newHarness(t, "", "windows")
	audit := `{"enabled": true, "mode": "audit", "default_inbound": "block", "rules": [
	  {"id": "tool-out", "direction": "outbound", "action": "block", "application": {"path": "C:\\Tools\\x.exe"}},
	  {"id": "no-telnet", "direction": "outbound", "action": "block", "protocol": "tcp", "remote_ports": ["23"]}]}`
	if err := h.m.ApplyPolicy(json.RawMessage(audit)); err != nil {
		t.Fatal(err)
	}
	if res := h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(audit)))); res.Status != command.Succeeded {
		t.Fatal(res.Detail)
	}
	conn := func(path string, port int) events.Event {
		return events.Event{Type: events.NetConnect, Process: &events.Process{Path: path},
			Network: &events.Network{Protocol: "tcp", Direction: "outbound", SrcIP: "10.0.0.5", SrcPort: 50000, DstIP: "10.9.9.9", DstPort: port}}
	}
	h.m.Observe(conn(`C:\tools\X.EXE`, 443)) // application rule (case-insensitive path)
	h.m.Observe(conn(`C:\Other\y.exe`, 23))  // port rule
	h.m.Observe(conn(`C:\Other\y.exe`, 443)) // allowed
	waitFor(t, "simulated events", func() bool {
		n := 0
		for _, e := range h.rt.Events() {
			if e.Type == events.FirewallBlock {
				n++
			}
		}
		return n == 2
	})
	for _, e := range h.rt.Events() {
		if e.Type == events.FirewallBlock && (e.Raw["source"] != "simulated" || e.ResponseStatus != events.RespDetected) {
			t.Errorf("%+v", e)
		}
	}
}

// An APPLY that arrived before its policy fails at once when that policy
// is then refused (it does not wait out the 5 minutes).
func TestWaitingApplyFailsWhenPolicyRefused(t *testing.T) {
	h := newHarness(t, "")
	bad := `{"enabled": true, "mode": "enforce", "rules": [{"id": "block-mgmt", "direction": "outbound", "action": "block", "remote_addresses": ["10.200.1.0/24"]}]}`
	if res := h.m.Execute(context.Background(), applyCmd(sectionHash([]byte(bad)))); res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	if err := h.m.ApplyPolicy(json.RawMessage(bad)); err == nil {
		t.Fatal("accepted")
	}
	waitFor(t, "late failure", func() bool { return len(h.rt.Completed()) == 1 })
	if r := h.rt.Completed()[0]; r.Status != command.Failed || !strings.Contains(r.Detail, "would block the control-plane connection") {
		t.Fatalf("%+v", r)
	}
}
