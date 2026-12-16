package patch

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// fakeProvider is a scripted Provider: Assess returns `missing`, and a real
// (non-dry) install removes installed ids from it.
type fakeProvider struct {
	mu          sync.Mutex
	missing     []Update
	assessErr   error
	installs    [][]string
	dryRuns     int
	failIDs     map[string]bool
	unknown     bool // return "unknown" outcomes (apt/dnf style)
	reboots     int
	pending     bool
	block       chan struct{}
	assessCalls int
}

func (f *fakeProvider) Name() string     { return "fake" }
func (f *fakeProvider) Available() error { return nil }

func (f *fakeProvider) Assess(context.Context) ([]Update, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assessCalls++
	if f.assessErr != nil {
		return nil, f.assessErr
	}
	return append([]Update(nil), f.missing...), nil
}

func (f *fakeProvider) Install(ctx context.Context, ups []Update, dry bool) ([]Outcome, error) {
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []string
	var out []Outcome
	for _, u := range ups {
		ids = append(ids, u.ID)
	}
	if dry {
		f.dryRuns++
		for _, u := range ups {
			out = append(out, Outcome{ID: u.ID, Status: OutSimulated})
		}
		return out, nil
	}
	f.installs = append(f.installs, ids)
	for _, u := range ups {
		if f.failIDs[u.ID] {
			if f.unknown {
				out = append(out, Outcome{ID: u.ID, Status: outUnknown, Detail: "dpkg error"})
			} else {
				out = append(out, Outcome{ID: u.ID, Status: OutFailed, Detail: "0x80240017"})
			}
			continue
		}
		st := OutInstalled
		if f.unknown {
			st = outUnknown
		}
		out = append(out, Outcome{ID: u.ID, Status: st, RebootRequired: u.RebootRequired})
		for i, m := range f.missing {
			if m.ID == u.ID {
				f.missing = append(f.missing[:i], f.missing[i+1:]...)
				break
			}
		}
	}
	return out, nil
}

func (f *fakeProvider) RebootPending(context.Context) (bool, error) { return f.pending, nil }
func (f *fakeProvider) Reboot(context.Context) error {
	f.mu.Lock()
	f.reboots++
	f.mu.Unlock()
	return nil
}

func sampleUpdates() []Update {
	return []Update{
		{ID: "kb5032190", Source: "fake", Name: "KB5032190", Classification: ClassSecurity, Severity: events.SevCritical, RebootRequired: true, Ref: "6e4c3a0b-27d5-4d1f-9c1b-7e9a0f6c2b11"},
		{ID: "kb5032007", Source: "fake", Name: "KB5032007", Classification: ClassSecurity, Severity: events.SevHigh, Ref: "a1b2c3d4-1111-4222-8333-444455556666"},
		{ID: "wu-b7c8d9e0-2222-4333-8444-555566667777", Source: "fake", Classification: ClassDriver, Severity: events.SevLow, Ref: "b7c8d9e0-2222-4333-8444-555566667777"},
	}
}

// Saturday 2026-12-05 23:00 UTC.
var inWindowTime = time.Date(2026, 12, 5, 23, 0, 0, 0, time.UTC)

const windowPolicy = `{"timezone": "UTC", "maintenance_windows": [{"days": ["sat"], "start": "22:00", "end": "04:00"}]`

func newModule(t *testing.T, fp *fakeProvider, pol string, now time.Time) (*Module, *moduletest.Runtime) {
	t.Helper()
	m := &Module{Providers: []Provider{fp}, Now: func() time.Time { return now }, FirstDelay: time.Hour}
	if err := m.ApplyPolicy(json.RawMessage(pol)); err != nil {
		t.Fatal(err)
	}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: "patch"}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = m.Stop(context.Background())
	})
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	return m, rt
}

func installCmd(ids string) command.Command {
	return command.Command{ID: "cmd-1", Type: command.InstallPatches, Params: map[string]string{"patchIds": ids}, ApprovalRef: "gate-1"}
}

// run executes c and, when it is accepted, waits for its final result
// through the runtime's CompleteCommand (decision 3).
func run(t *testing.T, m *Module, c command.Command) command.Result {
	t.Helper()
	rt := m.rt.(*moduletest.Runtime)
	before := len(rt.Completed())
	res := m.Execute(context.Background(), c)
	if res.Status != command.Accepted {
		return res
	}
	if res.CommandID != c.ID || res.Output["state"] != "running" {
		t.Fatalf("accepted result %+v", res)
	}
	return waitCompleted(t, rt, before)
}

func waitCompleted(t *testing.T, rt *moduletest.Runtime, before int) command.Result {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if done := rt.Completed(); len(done) > before {
			r := done[len(done)-1]
			if r.Module != "patch" || r.Type != command.InstallPatches || r.FinishedAt.IsZero() {
				t.Fatalf("completion %+v", r)
			}
			return r
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no final result reported through CompleteCommand")
	return command.Result{}
}

func noInvalid(t *testing.T, rt *moduletest.Runtime) {
	t.Helper()
	if inv := rt.Invalid(); len(inv) != 0 {
		t.Fatalf("invalid events: %v", inv)
	}
}

func eventsOfKind(rt *moduletest.Runtime, kind string) []events.Event {
	var out []events.Event
	for _, e := range rt.Events() {
		if e.Raw["kind"] == kind {
			out = append(out, e)
		}
	}
	return out
}

func TestModuleContract(t *testing.T) {
	m := New()
	if m.Name() != "patch" || len(m.Handles()) != 2 || m.Handles()[0] != command.InstallPatches || m.Handles()[1] != command.AssessPatches {
		t.Fatal("name/handles")
	}
	r := module.NewRegistry(nil)
	if err := r.Register(&Module{Providers: []Provider{&fakeProvider{}}}); err != nil {
		t.Fatal(err)
	}
}

func TestAssessmentEmitsPatchStatus(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates(), pending: true}
	m, rt := newModule(t, fp, windowPolicy+`}`, inWindowTime)
	if _, err := m.Assess(context.Background(), "scheduled"); err != nil {
		t.Fatal(err)
	}
	noInvalid(t, rt)
	evs := eventsOfKind(rt, "assessment")
	if len(evs) != 1 {
		t.Fatalf("%d assessment events", len(evs))
	}
	e := evs[0]
	if e.Type != events.PatchStatus || e.Severity != events.SevCritical || e.Module != "patch" {
		t.Fatalf("%+v", e)
	}
	if e.Raw["missing_total"] != 3 || e.Raw["eligible_total"] != 2 || e.Raw["reboot_pending"] != true {
		t.Fatalf("raw %+v", e.Raw)
	}
	if bs := e.Raw["by_severity"].(map[string]interface{}); bs["critical"] != 1 || bs["low"] != 1 {
		t.Fatalf("by_severity %+v", bs)
	}
	if list := e.Raw["updates"].([]interface{}); len(list) != 3 || list[2].(map[string]interface{})["eligible"] != false {
		t.Fatalf("updates %+v", list)
	}
	// The raw payload survives JSON (it goes over the wire that way).
	if _, err := json.Marshal(e); err != nil {
		t.Fatal(err)
	}
}

func TestAssessmentCapsList(t *testing.T) {
	var many []Update
	for i := 0; i < maxListed+50; i++ {
		many = append(many, Update{ID: CatalogID("apt", "p", strings.Repeat("1", i%5+1), string(rune('a'+i%26))), Classification: ClassUpdate, Severity: events.SevLow})
	}
	fp := &fakeProvider{missing: many}
	m, rt := newModule(t, fp, `{}`, inWindowTime)
	_, _ = m.Assess(context.Background(), "scheduled")
	e := eventsOfKind(rt, "assessment")[0]
	if len(e.Raw["updates"].([]interface{})) != maxListed || e.Raw["truncated"] != true || e.Raw["missing_total"] != maxListed+50 {
		t.Fatal("list not capped")
	}
}

func TestNoUpdatesIsInfo(t *testing.T) {
	m, rt := newModule(t, &fakeProvider{}, `{}`, inWindowTime)
	_, _ = m.Assess(context.Background(), "scheduled")
	if e := eventsOfKind(rt, "assessment")[0]; e.Severity != events.SevInfo || e.Raw["missing_total"] != 0 {
		t.Fatalf("%+v", e)
	}
}

func TestAssessmentFailureDegrades(t *testing.T) {
	fp := &fakeProvider{assessErr: errors.New("0x8024402C")}
	m, rt := newModule(t, fp, `{}`, inWindowTime)
	if _, err := m.Assess(context.Background(), "scheduled"); err == nil {
		t.Fatal("no error")
	}
	if m.Health().State != module.Degraded || len(eventsOfKind(rt, "assessment_failed")) != 1 {
		t.Fatalf("health %+v", m.Health())
	}
	noInvalid(t, rt)
}

func TestInstallOutsideWindowRefused(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	monday := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	m, _ := newModule(t, fp, windowPolicy+`}`, monday)
	res := run(t, m, installCmd("kb5032190"))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "outside maintenance window") ||
		res.Output["next_window"] != "2026-12-12T22:00:00Z" {
		t.Fatalf("%+v", res)
	}
	if len(fp.installs) != 0 || fp.dryRuns != 0 {
		t.Fatal("installed outside the window")
	}
}

func TestInstallWithNoWindowConfigured(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	m, _ := newModule(t, fp, `{}`, inWindowTime)
	res := run(t, m, installCmd("kb5032190"))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "no window is configured") {
		t.Fatalf("%+v", res)
	}
}

func TestInstallHappyPath(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	m, rt := newModule(t, fp, windowPolicy+`}`, inWindowTime)
	_, _ = m.Assess(context.Background(), "scheduled")
	res := run(t, m, installCmd("kb5032190,kb5032007,kb5032190"))
	if res.Status != command.Succeeded {
		t.Fatalf("%+v", res)
	}
	if len(fp.installs) != 1 || strings.Join(fp.installs[0], ",") != "kb5032190,kb5032007" {
		t.Fatalf("installs %v", fp.installs)
	}
	if fp.reboots != 0 || res.Output["reboot_required"] != true || res.Output["reboot_scheduled"] != false {
		t.Fatalf("reboot without policy: %+v", res.Output)
	}
	if !strings.Contains(res.Detail, "policy does not allow") {
		t.Fatalf("detail %q", res.Detail)
	}
	noInvalid(t, rt)
	inst := eventsOfKind(rt, "install")
	if len(inst) != 1 || inst[0].CommandID != "cmd-1" || inst[0].Severity != events.SevInfo {
		t.Fatalf("install events %+v", inst)
	}
	// Re-assessed afterwards: the post-install assessment no longer lists them.
	var post []events.Event
	for _, e := range eventsOfKind(rt, "assessment") {
		if e.Raw["reason"] == "post_install" {
			post = append(post, e)
		}
	}
	if len(post) != 1 || post[0].Raw["missing_total"] != 1 {
		t.Fatalf("post-install assessment %+v", post)
	}
	outs := res.Output["outcomes"].([]interface{})
	if len(outs) != 2 || outs[0].(map[string]interface{})["status"] != OutInstalled {
		t.Fatalf("outcomes %+v", outs)
	}
}

func TestInstallRebootOnlyWhenPolicyAllows(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	m, _ := newModule(t, fp, windowPolicy+`, "reboot": "if_required_in_window"}`, inWindowTime)
	res := run(t, m, installCmd("kb5032190"))
	if res.Status != command.Succeeded || fp.reboots != 1 || res.Output["reboot_scheduled"] != true {
		t.Fatalf("%+v reboots=%d", res, fp.reboots)
	}
	// No reboot needed → none scheduled.
	fp2 := &fakeProvider{missing: sampleUpdates()}
	m2, _ := newModule(t, fp2, windowPolicy+`, "reboot": "if_required_in_window"}`, inWindowTime)
	if res := run(t, m2, installCmd("kb5032007")); res.Status != command.Succeeded || fp2.reboots != 0 {
		t.Fatalf("%+v reboots=%d", res, fp2.reboots)
	}
}

func TestInstallRefusesUnapprovedOrExcluded(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	m, _ := newModule(t, fp, windowPolicy+`, "excluded_ids": ["kb5032007"]}`, inWindowTime)
	for _, ids := range []string{"kb5032190,kb5032007", "wu-b7c8d9e0-2222-4333-8444-555566667777"} {
		res := run(t, m, installCmd(ids))
		if res.Status != command.Failed || !strings.Contains(res.Detail, "refused") {
			t.Fatalf("%s: %+v", ids, res)
		}
	}
	if len(fp.installs) != 0 {
		t.Fatalf("installed despite refusal: %v", fp.installs)
	}
}

func TestInstallUnknownIDIsNotMissing(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	m, _ := newModule(t, fp, windowPolicy+`}`, inWindowTime)
	res := run(t, m, installCmd("kb1111111"))
	if res.Status != command.Succeeded || !strings.Contains(res.Detail, "nothing to install") || len(fp.installs) != 0 {
		t.Fatalf("%+v", res)
	}
	outs := res.Output["outcomes"].([]interface{})
	if outs[0].(map[string]interface{})["status"] != OutNotMissing {
		t.Fatalf("%+v", outs)
	}
}

func TestInstallRejectsBadIDs(t *testing.T) {
	m, _ := newModule(t, &fakeProvider{missing: sampleUpdates()}, windowPolicy+`}`, inWindowTime)
	for _, ids := range []string{"", "KB5032190", "kb1;reboot", "kb1,,kb2"} {
		if res := run(t, m, installCmd(ids)); res.Status != command.Failed {
			t.Errorf("%q: %+v", ids, res)
		}
	}
	if res := run(t, m, command.Command{ID: "x", Type: command.ScanPath}); res.Status != command.Unsupported {
		t.Fatalf("%+v", res)
	}
}

func TestDryRunSimulatesOnly(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	m, rt := newModule(t, fp, windowPolicy+`, "dry_run": true, "reboot": "if_required_in_window"}`, inWindowTime)
	res := run(t, m, installCmd("kb5032190"))
	if res.Status != command.Succeeded || fp.dryRuns != 1 || len(fp.installs) != 0 || fp.reboots != 0 {
		t.Fatalf("%+v installs=%v reboots=%d", res, fp.installs, fp.reboots)
	}
	if res.Output["dry_run"] != true || !strings.Contains(res.Detail, "dry run") {
		t.Fatalf("%+v", res)
	}
	if e := eventsOfKind(rt, "install"); len(e) != 1 {
		t.Fatal("no install event for dry run")
	}
}

func TestPerIDFailuresReported(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates(), failIDs: map[string]bool{"kb5032007": true}}
	m, rt := newModule(t, fp, windowPolicy+`}`, inWindowTime)
	res := run(t, m, installCmd("kb5032190,kb5032007"))
	if res.Status != command.Failed || res.Detail[:20] != "1 of 2 updates faile" {
		t.Fatalf("%+v", res)
	}
	e := eventsOfKind(rt, "install")[0]
	if e.Severity != events.SevHigh || e.Raw["failed"] != 1 {
		t.Fatalf("%+v", e)
	}
}

func TestUnknownOutcomesVerifiedByReassessment(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates(), unknown: true, failIDs: map[string]bool{"kb5032007": true}}
	m, _ := newModule(t, fp, windowPolicy+`}`, inWindowTime)
	res := run(t, m, installCmd("kb5032190,kb5032007"))
	got := map[string]string{}
	for _, o := range res.Output["outcomes"].([]interface{}) {
		om := o.(map[string]interface{})
		got[om["id"].(string)] = om["status"].(string)
	}
	if got["kb5032190"] != OutInstalled || got["kb5032007"] != OutFailed {
		t.Fatalf("%v", got)
	}
}

func TestStaleAssessmentRefreshedBeforeInstall(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	m, _ := newModule(t, fp, windowPolicy+`}`, inWindowTime)
	m.mu.Lock()
	m.last = &Assessment{AssessedAt: inWindowTime.Add(-48 * time.Hour), Provider: "fake"}
	m.mu.Unlock()
	if res := run(t, m, installCmd("kb5032190")); res.Status != command.Succeeded {
		t.Fatalf("%+v", res)
	}
	if fp.assessCalls < 2 { // pre-install + post-install
		t.Fatalf("assess calls %d", fp.assessCalls)
	}
}

func TestConcurrentInstallRefusedFast(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates(), block: make(chan struct{})}
	m, rt := newModule(t, fp, windowPolicy+`}`, inWindowTime)
	_, _ = m.Assess(context.Background(), "scheduled")

	first := m.Execute(context.Background(), installCmd("kb5032190"))
	if first.Status != command.Accepted || first.CommandID != "cmd-1" {
		t.Fatalf("first install: %+v", first)
	}
	second := installCmd("kb5032007")
	second.ID = "cmd-2"
	start := time.Now()
	res := m.Execute(context.Background(), second)
	if res.Status != command.Failed || res.Output["reason"] != "busy" || !strings.Contains(res.Detail, "cmd-1") ||
		!strings.Contains(res.Detail, "only one install") || time.Since(start) > time.Second {
		t.Fatalf("second install: %+v", res)
	}
	if len(rt.Completed()) != 0 {
		t.Fatal("completed before the install finished")
	}
	close(fp.block) // the install finishes in the background
	r := waitCompleted(t, rt, 0)
	if r.CommandID != "cmd-1" || r.Status != command.Succeeded {
		t.Fatalf("final %+v", r)
	}
	if e := eventsOfKind(rt, "install"); len(e) != 1 || e[0].CommandID != "cmd-1" {
		t.Fatalf("install events %+v", e)
	}
	deadline := time.Now().Add(5 * time.Second)
	for m.installing.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if m.installing.Load() {
		t.Fatal("install flag not released")
	}
	// A new install is accepted once the first is done.
	third := installCmd("kb5032007")
	third.ID = "cmd-3"
	if r := run(t, m, third); r.Status != command.Succeeded || r.CommandID != "cmd-3" {
		t.Fatalf("third %+v", r)
	}
}

func TestStopCancelsInstall(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates(), block: make(chan struct{})}
	m, rt := newModule(t, fp, windowPolicy+`}`, inWindowTime)
	_, _ = m.Assess(context.Background(), "scheduled")
	if res := m.Execute(context.Background(), installCmd("kb5032190")); res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	time.Sleep(20 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	done := rt.Completed()
	if len(done) != 1 || done[0].CommandID != "cmd-1" || done[0].Status != command.Failed || done[0].Detail != "agent stopping" {
		t.Fatalf("completions %+v", done)
	}
	if len(fp.installs) != 0 {
		t.Fatalf("install recorded after cancel: %v", fp.installs)
	}
	_ = m.Stop(context.Background())
	if n := len(rt.Completed()); n != 1 {
		t.Fatalf("completed %d times", n)
	}
}

func TestInstallWaitsForBudget(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	m := &Module{Providers: []Provider{fp}, Now: func() time.Time { return inWindowTime }, FirstDelay: time.Hour, BudgetPoll: 5 * time.Millisecond}
	if err := m.ApplyPolicy(json.RawMessage(windowPolicy + `}`)); err != nil {
		t.Fatal(err)
	}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: "patch", Deny: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	if res := m.Execute(context.Background(), installCmd("kb5032190")); res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	time.Sleep(50 * time.Millisecond)
	if len(fp.installs) != 0 || fp.assessCalls != 0 || len(rt.Completed()) != 0 {
		t.Fatal("install ran while over budget")
	}
	_ = m.Stop(context.Background())
	if done := rt.Completed(); len(done) != 1 || done[0].Detail != "agent stopping" {
		t.Fatalf("%+v", done)
	}
}

func TestBudgetWaitEndsWithWindow(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	var mu sync.Mutex
	now := inWindowTime
	m := &Module{Providers: []Provider{fp}, FirstDelay: time.Hour, BudgetPoll: 5 * time.Millisecond,
		Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now }}
	if err := m.ApplyPolicy(json.RawMessage(windowPolicy + `}`)); err != nil {
		t.Fatal(err)
	}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: "patch", Deny: true}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = m.Stop(context.Background()) })
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	if res := m.Execute(context.Background(), installCmd("kb5032190")); res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	mu.Lock()
	now = inWindowTime.Add(6 * time.Hour) // window closed
	mu.Unlock()
	r := waitCompleted(t, rt, 0)
	if r.Status != command.Failed || r.Output["reason"] != "budget" || len(fp.installs) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestStatePersistedAcrossRestart(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	m, rt := newModule(t, fp, `{}`, inWindowTime)
	_, _ = m.Assess(context.Background(), "scheduled")

	m2 := &Module{Providers: []Provider{fp}, FirstDelay: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m2.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	if a := m2.Latest(); a == nil || len(a.Updates) != 3 || a.Updates[0].ID != "kb5032190" {
		t.Fatalf("not restored: %+v", a)
	}
}

func TestInvalidPolicyKeepsPrevious(t *testing.T) {
	m := &Module{}
	if err := m.ApplyPolicy(json.RawMessage(windowPolicy + `, "dry_run": true}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyPolicy(json.RawMessage(`{"reboot": "whenever"}`)); err == nil {
		t.Fatal("invalid policy accepted")
	}
	if !m.policy().cfg.DryRun || len(m.policy().windows) != 1 {
		t.Fatal("previous policy lost")
	}
}

func TestBudgetDenialSkipsScheduledAssessment(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates()}
	m := &Module{Providers: []Provider{fp}, FirstDelay: time.Millisecond}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Deny: true}
	ctx, cancel := context.WithCancel(context.Background())
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	_ = m.Stop(context.Background())
	if fp.assessCalls != 0 {
		t.Fatalf("assessed %d times while over budget", fp.assessCalls)
	}

	fp2 := &fakeProvider{}
	m2 := &Module{Providers: []Provider{fp2}, FirstDelay: time.Millisecond}
	rt2 := &moduletest.Runtime{Dir: t.TempDir()}
	ctx2, cancel2 := context.WithCancel(context.Background())
	if err := m2.Start(ctx2, rt2); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(rt2.Events()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel2()
	_ = m2.Stop(context.Background())
	if len(rt2.Events()) == 0 {
		t.Fatal("scheduled assessment did not run")
	}
}

func TestUnsupportedWithoutProvider(t *testing.T) {
	m := &Module{Providers: []Provider{}}
	if m.Supported() == nil {
		t.Fatal("supported with no provider")
	}
}

// Decision 15: ASSESS_PATCHES runs one assessment now, reports it as
// patch_status reason on_demand, completes with the counts, and installs
// nothing.
func TestAssessPatchesOnDemand(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates(), pending: true}
	m, rt := newModule(t, fp, windowPolicy+`}`, inWindowTime)
	c := command.Command{ID: "assess-1", Type: command.AssessPatches}
	res := m.Execute(context.Background(), c)
	if res.Status != command.Accepted || res.Output["state"] != "running" {
		t.Fatalf("%+v", res)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(rt.Completed()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	done := rt.Completed()
	if len(done) != 1 {
		t.Fatal("no completion")
	}
	r := done[0]
	if r.CommandID != "assess-1" || r.Type != command.AssessPatches || r.Status != command.Succeeded ||
		r.Output["missing_total"] != 3 || r.Output["eligible_total"] != 2 || r.Output["reboot_pending"] != true {
		t.Fatalf("completion %+v", r)
	}
	var onDemand []events.Event
	for _, e := range eventsOfKind(rt, "assessment") {
		if e.Raw["reason"] == "on_demand" {
			onDemand = append(onDemand, e)
		}
	}
	if len(onDemand) != 1 || len(fp.installs) != 0 || fp.dryRuns != 0 || fp.reboots != 0 {
		t.Fatalf("on-demand events %d, installs %v", len(onDemand), fp.installs)
	}
	noInvalid(t, rt)
	// A parameter is refused (the Verifier refuses it first; the module too).
	bad := m.Execute(context.Background(), command.Command{ID: "assess-2", Type: command.AssessPatches, Params: map[string]string{"patchIds": "kb1"}})
	if bad.Status != command.Failed {
		t.Fatalf("%+v", bad)
	}
}

func TestAssessPatchesRefusedWhileInstalling(t *testing.T) {
	fp := &fakeProvider{missing: sampleUpdates(), block: make(chan struct{})}
	m, rt := newModule(t, fp, windowPolicy+`}`, inWindowTime)
	_, _ = m.Assess(context.Background(), "scheduled")
	if res := m.Execute(context.Background(), installCmd("kb5032190")); res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	res := m.Execute(context.Background(), command.Command{ID: "assess-1", Type: command.AssessPatches})
	if res.Status != command.Failed || res.Output["reason"] != "busy" {
		t.Fatalf("%+v", res)
	}
	close(fp.block)
	waitCompleted(t, rt, 0)
}

func TestAssessPatchesFailureCompletesFailed(t *testing.T) {
	fp := &fakeProvider{assessErr: errors.New("0x8024402C")}
	m, rt := newModule(t, fp, `{}`, inWindowTime)
	if res := m.Execute(context.Background(), command.Command{ID: "assess-1", Type: command.AssessPatches}); res.Status != command.Accepted {
		t.Fatalf("%+v", res)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(rt.Completed()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if done := rt.Completed(); len(done) != 1 || done[0].Status != command.Failed || !strings.Contains(done[0].Detail, "0x8024402C") {
		t.Fatalf("%+v", done)
	}
	if len(eventsOfKind(rt, "assessment_failed")) != 1 {
		t.Fatal("no assessment_failed event")
	}
}
