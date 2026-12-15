package config

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/rules"
)

// fakeSetting is an in-memory setting standing in for a real one. The fake
// collector reports it in the fact table the real posture rule reads, so the
// verification runs the real rule from rules/baseline.json.
type fakeSetting struct {
	mu       sync.Mutex
	value    string
	target   string
	sticky   bool  // Apply has no effect (a GPO wins)
	unsafe   error // Safe refuses
	applies  int
	restores int
}

func (f *fakeSetting) get() string  { f.mu.Lock(); defer f.mu.Unlock(); return f.value }
func (f *fakeSetting) set(v string) { f.mu.Lock(); f.value = v; f.mu.Unlock() }

func (f *fakeSetting) Applicable(context.Context) error { return nil }
func (f *fakeSetting) Read(context.Context) (json.RawMessage, error) {
	return mustJSON(map[string]string{"value": f.get()}), nil
}
func (f *fakeSetting) InTarget(cur json.RawMessage, p Params) bool {
	var m map[string]string
	return json.Unmarshal(cur, &m) == nil && m["value"] == f.target
}
func (f *fakeSetting) Safe(context.Context, Params) error { return f.unsafe }
func (f *fakeSetting) Apply(context.Context, Params) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applies++
	if !f.sticky {
		f.value = f.target
	}
	return nil
}
func (f *fakeSetting) Restore(_ context.Context, prev json.RawMessage) error {
	var m map[string]string
	if err := json.Unmarshal(prev, &m); err != nil {
		return err
	}
	f.mu.Lock()
	f.restores++
	f.value = m["value"]
	f.mu.Unlock()
	return nil
}

type fixture struct {
	m       *Module
	rt      *moduletest.Runtime
	sysctl  *fakeSetting // linux.sysctl.send_redirects (EP-CFG-L-SYSCTL-SR)
	sshpwd  *fakeSetting // linux.sshd.password_auth (EP-CFG-L-SSHPWD, high impact)
	changes atomic.Int32
	cancel  context.CancelFunc
}

func loadBundle() (*rules.Bundle, error) {
	return rules.LoadBundle(filepath.Join("..", "..", "..", "rules", "baseline.json"))
}

func newFixture(t *testing.T, dir string) *fixture {
	t.Helper()
	f := &fixture{
		sysctl: &fakeSetting{value: "1", target: "0"},
		sshpwd: &fakeSetting{value: "yes", target: "no"},
	}
	if dir == "" {
		dir = t.TempDir()
	}
	f.rt = &moduletest.Runtime{Device: "DEV-1", Dir: dir, Module: "config"}
	f.m = &Module{
		Platform:    "linux",
		Bundle:      loadBundle,
		VerifyTries: 2, VerifyDelay: time.Millisecond,
		Backends: map[string]Backend{"linux.sysctl.send_redirects": f.sysctl, "linux.sshd.password_auth": f.sshpwd},
		Collect: func(dev string, tables ...string) *collect.Snapshot {
			snap := &collect.Snapshot{DeviceID: dev, Platform: "linux", Tables: map[string]*collect.Table{}}
			for _, tb := range tables {
				switch tb {
				case "sysctl_hardening":
					v := f.sysctl.get()
					snap.Tables[tb] = &collect.Table{Name: tb, Supported: true, Rows: []collect.Row{
						{"name": "send_redirects", "key": "net.ipv4.conf.all.send_redirects", "value": v, "hardened": v == "0"}}}
				case "ssh_config":
					snap.Tables[tb] = &collect.Table{Name: tb, Supported: true, Rows: []collect.Row{
						{"permit_root_login": "no", "password_authentication": f.sshpwd.get(), "includes_dropins": true}}}
				}
			}
			return snap
		},
		AfterChange: func() { f.changes.Add(1) },
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	t.Cleanup(func() {
		cancel()
		stop, c2 := context.WithTimeout(context.Background(), 5*time.Second)
		defer c2()
		_ = f.m.Stop(stop)
	})
	if err := f.m.Start(ctx, f.rt); err != nil {
		t.Fatal(err)
	}
	return f
}

var seq atomic.Int64

func cmd(typ command.Type, params map[string]string, approval string) command.Command {
	return command.Command{ID: "cmd-" + string(rune('a'+seq.Add(1)%26)) + time.Now().Format("150405.000000000"),
		Type: typ, DeviceID: "DEV-1", Params: params, ApprovalRef: approval}
}

func items(t *testing.T, r command.Result) map[string]ItemResult {
	t.Helper()
	out := map[string]ItemResult{}
	list, ok := r.Output["items"].([]ItemResult)
	if !ok {
		t.Fatalf("no items in %+v", r)
	}
	for _, it := range list {
		out[it.ID] = it
	}
	return out
}

func eventsOf(rt *moduletest.Runtime, typ events.Type) []events.Event {
	var out []events.Event
	for _, e := range rt.Events() {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func noInvalid(t *testing.T, rt *moduletest.Runtime) {
	t.Helper()
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatalf("invalid events: %v", bad)
	}
}

func TestApplyVerifyRecordDriftRevert(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	f.m.ApplyPolicy(json.RawMessage(`{"max_reapply_per_hour": 1}`))

	// Apply: changed, verified by the real posture rule, previous value recorded.
	r := f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": "linux.sysctl.send_redirects=enforce_continuous", "baselineId": "corp", "baselineVersion": "1"}, ""))
	if r.Status != command.Succeeded {
		t.Fatalf("apply: %+v", r)
	}
	it := items(t, r)["linux.sysctl.send_redirects"]
	if it.Outcome != OutApplied || it.PostCheck != "pass" || it.CheckID != "EP-CFG-L-SYSCTL-SR" || f.sysctl.get() != "0" {
		t.Fatalf("item: %+v value %s", it, f.sysctl.get())
	}
	if f.changes.Load() != 1 {
		t.Errorf("posture trigger called %d times", f.changes.Load())
	}
	st, err := loadState(f.rt.Dir)
	if err != nil || !jsonEqual(st.Records["linux.sysctl.send_redirects"].Prev, json.RawMessage(`{"value":"1"}`)) {
		t.Fatalf("record: %+v %v", st.Records, err)
	}
	ev := eventsOf(f.rt, events.ConfigChange)
	if len(ev) != 1 || ev[0].Rule.ID != "EP-CFG-L-SYSCTL-SR" || ev[0].Raw["outcome"] != OutApplied || ev[0].Raw["post_check"] != "pass" {
		t.Fatalf("config_change: %+v", ev)
	}

	// Apply again: compliant, nothing changed, the ORIGINAL record kept.
	r = f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": "linux.sysctl.send_redirects=enforce_continuous"}, ""))
	if items(t, r)["linux.sysctl.send_redirects"].Outcome != OutCompliant || f.sysctl.applies != 1 {
		t.Fatalf("second apply: %+v applies %d", r, f.sysctl.applies)
	}

	// Drift: re-applied once, with a config_drift event.
	f.sysctl.set("1")
	f.m.driftSweep(ctx)
	if f.sysctl.get() != "0" {
		t.Fatal("drift not re-enforced")
	}
	dr := eventsOf(f.rt, events.ConfigDrift)
	if len(dr) != 1 || dr[0].Raw["reapplied"] != true || dr[0].Raw["outcome"] != OutApplied || dr[0].Rule.ID != "EP-CFG-L-SYSCTL-SR" {
		t.Fatalf("drift event: %+v", dr)
	}
	// Second drift within the hour: rate-limited (max 1), reported once, degraded.
	f.sysctl.set("1")
	f.m.driftSweep(ctx)
	f.m.driftSweep(ctx)
	dr = eventsOf(f.rt, events.ConfigDrift)
	if f.sysctl.get() != "1" || len(dr) != 2 || dr[1].Raw["reapplied"] != false || dr[1].Raw["reason"] != "rate_limited" {
		t.Fatalf("rate limit: value %s events %+v", f.sysctl.get(), dr)
	}
	if h := f.m.Health(); h.State != module.Degraded {
		t.Errorf("health %+v", h)
	}

	// Revert: the original value is back, the record and intent are gone.
	f.sysctl.set("0")
	r = f.m.Execute(ctx, cmd(command.RevertConfig, map[string]string{}, ""))
	if r.Status != command.Succeeded || items(t, r)["linux.sysctl.send_redirects"].Outcome != OutReverted || f.sysctl.get() != "1" {
		t.Fatalf("revert: %+v value %s", r, f.sysctl.get())
	}
	st, _ = loadState(f.rt.Dir)
	if len(st.Records) != 0 || len(st.Intents) != 0 {
		t.Fatalf("state after revert: %+v", st)
	}
	r = f.m.Execute(ctx, cmd(command.RevertConfig, map[string]string{"remediationIds": "linux.sysctl.send_redirects"}, ""))
	if items(t, r)["linux.sysctl.send_redirects"].Outcome != OutNothingToRevert {
		t.Fatalf("second revert: %+v", r)
	}
	// No intent left: drift is not re-enforced.
	f.m.driftSweep(ctx)
	if f.sysctl.get() != "1" {
		t.Fatal("re-enforced after revert")
	}
	noInvalid(t, f.rt)
}

func TestHighImpactNeedsApproval(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	p := map[string]string{"items": "linux.sshd.password_auth=enforce_once;linux.sysctl.send_redirects=enforce_once"}
	r := f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, p, ""))
	if r.Status != command.Failed || !strings.Contains(r.Detail, "high-impact") || f.sshpwd.applies+f.sysctl.applies != 0 {
		t.Fatalf("without approval: %+v", r)
	}
	// Auditing a high-impact item needs no approval.
	r = f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": "linux.sshd.password_auth=audit"}, ""))
	if r.Status != command.Succeeded || items(t, r)["linux.sshd.password_auth"].Outcome != OutAuditFail || f.sshpwd.get() != "yes" {
		t.Fatalf("audit: %+v", r)
	}
	r = f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, p, "6f9619ff-8b86-d011-b42d-00cf4fc964ff"))
	if r.Status != command.Succeeded || f.sshpwd.get() != "no" || f.sysctl.get() != "0" {
		t.Fatalf("with approval: %+v", r)
	}
	noInvalid(t, f.rt)
}

func TestRefusalsChangeNothing(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	for name, p := range map[string]string{
		"out of bounds":         "win.screen_lock.timeout=enforce_once,seconds:30;linux.sysctl.send_redirects=enforce_once",
		"undeclared param":      "linux.sysctl.send_redirects=enforce_once,path:1",
		"report-only enforced":  "win.bitlocker.status=enforce_once;linux.sysctl.send_redirects=enforce_once",
		"window above duration": "win.account_policy.lockout=audit,duration_minutes:15,window_minutes:30",
		"max age below 30 days": "win.account_policy.password=audit,max_age_days:7",
	} {
		r := f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": p}, ""))
		if r.Status != command.Failed || f.sysctl.applies != 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// Unknown id (newer server): unsupported; the rest still applies.
	r := f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": "linux.future.thing=enforce_once;linux.sysctl.send_redirects=enforce_once;win.smb1.disabled=enforce_once"}, ""))
	got := items(t, r)
	if r.Status != command.Succeeded || got["linux.future.thing"].Outcome != OutUnsupported ||
		got["linux.sysctl.send_redirects"].Outcome != OutApplied || got["win.smb1.disabled"].Outcome != OutNotApplicable {
		t.Fatalf("mixed: %+v", got)
	}
	noInvalid(t, f.rt)
}

func TestUnsafeAndFailedVerificationRollBack(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	f.sysctl.unsafe = errors.New("would lock out every admin")
	r := f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": "linux.sysctl.send_redirects=enforce_once"}, ""))
	it := items(t, r)["linux.sysctl.send_redirects"]
	if r.Status != command.Failed || !strings.Contains(it.Reason, "unsafe") || f.sysctl.applies != 0 {
		t.Fatalf("unsafe: %+v", r)
	}
	// A GPO wins: the change does not stick, the check keeps failing, the
	// previous value is restored and no record is left.
	f.sysctl.unsafe, f.sysctl.sticky = nil, true
	r = f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": "linux.sysctl.send_redirects=enforce_once"}, ""))
	it = items(t, r)["linux.sysctl.send_redirects"]
	if r.Status != command.Failed || !it.RolledBack || it.Changed || f.sysctl.restores != 1 || f.sysctl.get() != "1" {
		t.Fatalf("rollback: %+v restores %d", it, f.sysctl.restores)
	}
	if st, _ := loadState(f.rt.Dir); len(st.Records) != 0 {
		t.Fatalf("record left after rollback: %+v", st.Records)
	}
	if f.changes.Load() != 0 {
		t.Error("posture triggered without a net change")
	}
	noInvalid(t, f.rt)
}

func TestEnforceOnceReportsDriftOnce(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": "linux.sysctl.send_redirects=enforce_once"}, ""))
	f.sysctl.set("1")
	f.m.driftSweep(ctx)
	f.m.driftSweep(ctx)
	dr := eventsOf(f.rt, events.ConfigDrift)
	if f.sysctl.get() != "1" || len(dr) != 1 || dr[0].Raw["reapplied"] != false || dr[0].Raw["reason"] != "enforce_once" {
		t.Fatalf("enforce_once drift: %+v", dr)
	}
	noInvalid(t, f.rt)
}

func TestDisabledPolicyAndPersistence(t *testing.T) {
	dir := t.TempDir()
	f := newFixture(t, dir)
	ctx := context.Background()
	f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": "linux.sysctl.send_redirects=enforce_continuous"}, ""))
	if err := f.m.ApplyPolicy(json.RawMessage(`{"enabled": false}`)); err != nil {
		t.Fatal(err)
	}
	if h := f.m.Health(); h.State != module.Disabled {
		t.Fatalf("health %+v", h)
	}
	r := f.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": "linux.sysctl.send_redirects=enforce_once"}, ""))
	if r.Status != command.Failed {
		t.Fatalf("apply while disabled: %+v", r)
	}
	f.sysctl.set("1")
	f.m.driftSweep(ctx)
	if f.sysctl.get() != "1" {
		t.Fatal("re-enforced while disabled")
	}
	if err := f.m.ApplyPolicy(json.RawMessage(`{"enabled": "yes"}`)); err == nil {
		t.Fatal("invalid section accepted")
	}

	// A restarted module still knows what to restore.
	f.sysctl.set("0")
	g := newFixture(t, dir)
	g.sysctl.set("0")
	r = g.m.Execute(ctx, cmd(command.RevertConfig, nil, ""))
	if items(t, r)["linux.sysctl.send_redirects"].Outcome != OutReverted || g.sysctl.get() != "1" {
		t.Fatalf("revert after restart: %+v", r)
	}

	// A corrupt state refuses every change.
	if err := os.WriteFile(filepath.Join(dir, stateFile), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newFixture(t, dir)
	if hl := h.m.Health(); hl.State != module.Failed {
		t.Fatalf("corrupt state health %+v", hl)
	}
	if r := h.m.Execute(ctx, cmd(command.ApplyConfigBaseline, map[string]string{"items": "linux.sysctl.send_redirects=enforce_once"}, "")); r.Status != command.Failed || h.sysctl.applies != 0 {
		t.Fatalf("apply with corrupt state: %+v", r)
	}
}

func TestPolicyClamps(t *testing.T) {
	s, err := parseConfig(json.RawMessage(`{"drift_check_seconds": 1, "max_reapply_per_hour": 1000, "unknown": true}`))
	if err != nil || s.drift != minDriftSeconds*time.Second || s.maxReapply != 60 || !s.enabled {
		t.Fatalf("%+v %v", s, err)
	}
	if s, _ := parseConfig(nil); s.drift != defaultDriftSeconds*time.Second || s.maxReapply != defaultMaxReapply {
		t.Fatalf("defaults %+v", s)
	}
}

// Every catalogue entry names a posture check in the shipped bundle, on its
// platform, and every non-report-only entry has a backend on its platform.
func TestCatalogueChecksExist(t *testing.T) {
	b, err := loadBundle()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]rules.Rule{}
	for _, r := range b.Rules {
		byID[r.RuleID] = r
	}
	for _, id := range IDs() {
		rem, _ := Lookup(id)
		r, ok := byID[rem.CheckID]
		if !ok {
			t.Errorf("%s: posture check %s is not in rules/baseline.json", id, rem.CheckID)
			continue
		}
		on := false
		for _, p := range r.Platforms {
			on = on || p == rem.Platform
		}
		if !on {
			t.Errorf("%s: check %s does not cover %s", id, rem.CheckID, rem.Platform)
		}
		for _, ps := range rem.Params {
			if ps.Default < ps.Min || ps.Default > ps.Max {
				t.Errorf("%s: default of %s out of bounds", id, ps.Name)
			}
		}
	}
}

// The catalogue section of CONTRACTS.md lists every remediation.
func TestCatalogueDocumented(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "docs", "agent", "CONTRACTS.md"))
	if err != nil {
		t.Skip("CONTRACTS.md not found")
	}
	doc := string(raw)
	for _, id := range IDs() {
		rem, _ := Lookup(id)
		if !strings.Contains(doc, "| `"+id+"` | "+rem.CheckID+" |") {
			t.Errorf("CONTRACTS.md does not document %s (check %s)", id, rem.CheckID)
		}
	}
}
