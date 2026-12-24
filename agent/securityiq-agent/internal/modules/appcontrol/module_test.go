package appcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

type harness struct {
	m   *Module
	rt  *moduletest.Runtime
	fx  *fixture
	dir string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	fx := newFixture(filepath.Join(dir, "fixture"))
	m := New()
	m.goos = "windows"
	m.agentPath = `C:\Program Files\SecurityIQ\securityiq-agent.exe`
	m.newBE = func(string) (backend, eventSource) { return fx, fx }
	m.pollTick, m.verifyTk = time.Hour, time.Hour
	state := filepath.Join(dir, "state")
	_ = os.MkdirAll(state, 0o700)
	rt := &moduletest.Runtime{Dir: state, Module: Name}
	return &harness{m: m, rt: rt, fx: fx, dir: dir}
}

func (h *harness) start(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := h.m.Start(ctx, h.rt); err != nil {
		t.Fatal(err)
	}
}

// section returns the golden section in the asked mode (the audit section
// carries the server's audit compile).
func section(t *testing.T, mode string) json.RawMessage {
	t.Helper()
	var sec map[string]interface{}
	if err := json.Unmarshal(golden(t, "golden-section-enforce.json"), &sec); err != nil {
		t.Fatal(err)
	}
	if mode == ModeAudit {
		sec["mode"] = ModeAudit
		sec["base_xml"] = string(golden(t, "golden-audit-base.xml"))
	}
	b, _ := json.Marshal(sec)
	return b
}

func cmd(typ command.Type, params map[string]string) command.Command {
	return command.Command{ID: "cmd-" + string(typ) + "-" + params["mode"], Type: typ, Params: params}
}

func (h *harness) apply(t *testing.T, sec json.RawMessage, mode string) command.Result {
	t.Helper()
	if err := h.m.ApplyPolicy(sec); err != nil {
		t.Fatal(err)
	}
	return h.m.Execute(context.Background(), cmd(command.ApplyAppControlPolicy, map[string]string{"policySha256": sectionHash(sec), "mode": mode}))
}

func (h *harness) statuses() []string {
	var out []string
	for _, e := range h.rt.Events() {
		if e.Type == events.AppControlStatus {
			out = append(out, e.Raw["state"].(string))
		}
	}
	return out
}

func (h *harness) active(t *testing.T) map[string]fixturePolicy {
	t.Helper()
	return h.fx.load().Active
}

func noInvalid(t *testing.T, rt *moduletest.Runtime) {
	t.Helper()
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatalf("invalid events: %v", bad)
	}
}

func TestApplyAuditThenEnforceThenRemove(t *testing.T) {
	h := newHarness(t)
	h.start(t)
	if st := h.m.Health(); st.State != module.Disabled {
		t.Fatalf("health before apply: %+v", st)
	}
	audit := section(t, ModeAudit)
	if r := h.apply(t, audit, ModeAudit); r.Status != command.Succeeded {
		t.Fatalf("audit apply: %+v", r)
	}
	act := h.active(t)
	if len(act) != 2 || !act[BasePolicyID].Audit || act[SupplementalPolicyID].Type != TypeSupplemental {
		t.Fatalf("active after audit: %+v", act)
	}
	if _, err := os.Stat(filepath.Join(h.rt.Dir, previousFile)); err != nil {
		t.Fatal("previous state not recorded before the first apply")
	}
	enf := section(t, ModeEnforce)
	if r := h.apply(t, enf, ModeEnforce); r.Status != command.Succeeded {
		t.Fatalf("enforce apply: %+v", r)
	}
	if h.active(t)[BasePolicyID].Audit {
		t.Fatal("base still in audit after enforce")
	}
	if hl := h.m.Health(); hl.State != module.Healthy || !strings.Contains(hl.Detail, "mode enforce") || !strings.Contains(hl.Detail, short(sectionHash(enf))) {
		t.Fatalf("health: %+v", hl)
	}
	r := h.m.Execute(context.Background(), cmd(command.RemoveAppControlPolicy, nil))
	if r.Status != command.Succeeded || !strings.Contains(r.Detail, "switched to audit first") {
		t.Fatalf("remove: %+v", r)
	}
	if len(h.active(t)) != 0 {
		t.Fatalf("policies left after remove: %+v", h.active(t))
	}
	for _, f := range []string{appliedFile, previousFile} {
		if _, err := os.Stat(filepath.Join(h.rt.Dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s left after remove", f)
		}
	}
	if got := strings.Join(h.statuses(), ","); got != "applied,applied,removed" {
		t.Fatalf("statuses: %s", got)
	}
	noInvalid(t, h.rt)
}

func TestApplyRefusals(t *testing.T) {
	h := newHarness(t)
	h.start(t)
	enf := section(t, ModeEnforce)
	if r := h.apply(t, enf, ModeAudit); r.Status != command.Failed || !strings.Contains(r.Detail, "differs") {
		t.Fatalf("mode mismatch: %+v", r)
	}
	if r := h.m.Execute(context.Background(), cmd(command.ApplyAppControlPolicy, map[string]string{"policySha256": sectionHash(enf), "mode": "block"})); r.Status != command.Failed {
		t.Fatalf("bad mode: %+v", r)
	}
	h.m.agentPath = `C:\Users\x\Downloads\securityiq-agent.exe`
	if r := h.apply(t, enf, ModeEnforce); r.Status != command.Failed || !strings.Contains(r.Detail, "would block it") {
		t.Fatalf("agent outside the protected folders: %+v", r)
	}
	// Audit still applies from there (nothing is blocked).
	if r := h.apply(t, section(t, ModeAudit), ModeAudit); r.Status != command.Succeeded {
		t.Fatalf("audit from an unprotected path: %+v", r)
	}
	// A broken section is refused and an APPLY naming it fails at once.
	bad := json.RawMessage(`{"enabled":true,"mode":"enforce","policy_version":"10.0.0.1","base_xml":"<SiPolicy/>"}`)
	if err := h.m.ApplyPolicy(bad); err == nil {
		t.Fatal("broken section accepted")
	}
	r := h.m.Execute(context.Background(), cmd(command.ApplyAppControlPolicy, map[string]string{"policySha256": sectionHash(bad), "mode": "enforce"}))
	if r.Status != command.Failed || !strings.Contains(r.Detail, "refused") {
		t.Fatalf("refused hash: %+v", r)
	}
	noInvalid(t, h.rt)
}

func TestRefusesToTakeOverForeignSecurityIQID(t *testing.T) {
	h := newHarness(t)
	_ = h.fx.Deploy(context.Background(), []PolicyFile{{ID: BasePolicyID, XML: golden(t, "golden-audit-base.xml")}})
	h.start(t)
	if r := h.apply(t, section(t, ModeAudit), ModeAudit); r.Status != command.Failed || !strings.Contains(r.Detail, "take it over") {
		t.Fatalf("foreign policy: %+v", r)
	}
}

func TestWaitsForSectionThenApplies(t *testing.T) {
	h := newHarness(t)
	h.start(t)
	sec := section(t, ModeAudit)
	r := h.m.Execute(context.Background(), cmd(command.ApplyAppControlPolicy, map[string]string{"policySha256": sectionHash(sec), "mode": ModeAudit}))
	if r.Status != command.Accepted {
		t.Fatalf("before the section: %+v", r)
	}
	if err := h.m.ApplyPolicy(sec); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(h.rt.Completed()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	done := h.rt.Completed()
	if len(done) != 1 || done[0].Status != command.Succeeded {
		t.Fatalf("completed: %+v", done)
	}
}

func TestDeployFailureRollsBack(t *testing.T) {
	h := newHarness(t)
	h.start(t)
	if r := h.apply(t, section(t, ModeAudit), ModeAudit); r.Status != command.Succeeded {
		t.Fatal(r.Detail)
	}
	h.fx.FailDeploy = errors.New("ConvertFrom-CIPolicy: schema validation failed")
	r := h.apply(t, section(t, ModeEnforce), ModeEnforce)
	if r.Status != command.Failed || !strings.Contains(r.Detail, "previous policy") {
		t.Fatalf("failed deploy: %+v", r)
	}
	if !h.active(t)[BasePolicyID].Audit {
		t.Fatal("rollback did not restore the audit policy")
	}
	if h.statuses()[len(h.statuses())-1] != "rolled_back" {
		t.Fatalf("statuses: %v", h.statuses())
	}
	// First apply failing removes the partial deployment.
	h2 := newHarness(t)
	h2.start(t)
	h2.fx.FailDeploy = errors.New("boom")
	if r := h2.apply(t, section(t, ModeAudit), ModeAudit); r.Status != command.Failed || !strings.Contains(r.Detail, "partial deployment was removed") {
		t.Fatalf("first failed deploy: %+v", r)
	}
}

// Decision 16a: the guard switches an enforcing policy to its audit
// variant and back; enforce applies are refused while suspended.
func TestSuspendIsAuditMode(t *testing.T) {
	h := newHarness(t)
	h.start(t)
	if r := h.apply(t, section(t, ModeEnforce), ModeEnforce); r.Status != command.Succeeded {
		t.Fatal(r.Detail)
	}
	if err := h.m.SuspendEnforcement(true, "circuit_breaker:appcontrol"); err != nil {
		t.Fatal(err)
	}
	if !h.active(t)[BasePolicyID].Audit {
		t.Fatal("suspension did not switch to audit")
	}
	if hl := h.m.Health(); hl.State != module.Degraded || !strings.Contains(hl.Detail, "audit (suspended: circuit_breaker:appcontrol)") {
		t.Fatalf("health while suspended: %+v", hl)
	}
	if r := h.apply(t, section(t, ModeEnforce), ModeEnforce); r.Status != command.Failed || !strings.Contains(r.Detail, "suspended") {
		t.Fatalf("enforce while suspended: %+v", r)
	}
	// Restart while suspended keeps audit (the record says so).
	m2 := New()
	m2.goos, m2.agentPath = "windows", h.m.agentPath
	m2.newBE = func(string) (backend, eventSource) { return h.fx, h.fx }
	m2.pollTick, m2.verifyTk = time.Hour, time.Hour
	_ = m2.SuspendEnforcement(true, "safe_mode")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m2.Start(ctx, h.rt); err != nil {
		t.Fatal(err)
	}
	if !h.active(t)[BasePolicyID].Audit {
		t.Fatal("restart while suspended enforced again")
	}
	if err := h.m.SuspendEnforcement(false, ""); err != nil {
		t.Fatal(err)
	}
	if h.active(t)[BasePolicyID].Audit {
		t.Fatal("resume did not enforce again")
	}
	got := strings.Join(h.statuses(), ",")
	if !strings.Contains(got, "suspended") || !strings.HasSuffix(got, "resumed") {
		t.Fatalf("statuses: %s", got)
	}
	noInvalid(t, h.rt)
}

func TestLostPolicyIsReportedNotReapplied(t *testing.T) {
	h := newHarness(t)
	h.start(t)
	if r := h.apply(t, section(t, ModeEnforce), ModeEnforce); r.Status != command.Succeeded {
		t.Fatal(r.Detail)
	}
	_, _ = h.fx.Remove(context.Background(), []string{BasePolicyID, SupplementalPolicyID}) // break-glass
	h.m.verify(context.Background())
	if len(h.active(t)) != 0 {
		t.Fatal("lost policy re-applied without a command")
	}
	if hl := h.m.Health(); hl.State != module.Degraded || !strings.Contains(hl.Detail, "lost") {
		t.Fatalf("health: %+v", hl)
	}
	if s := h.statuses(); s[len(s)-1] != "lost" {
		t.Fatalf("statuses: %v", s)
	}
}

func TestRemoveRestartPendingAndIdempotent(t *testing.T) {
	h := newHarness(t)
	h.fx.RestartOnRemove = true
	h.start(t)
	if r := h.apply(t, section(t, ModeAudit), ModeAudit); r.Status != command.Succeeded {
		t.Fatal(r.Detail)
	}
	r := h.m.Execute(context.Background(), cmd(command.RemoveAppControlPolicy, nil))
	if r.Status != command.Succeeded || !strings.Contains(r.Detail, "next restart") || strings.Contains(r.Detail, "switched to audit") {
		t.Fatalf("remove: %+v", r)
	}
	if hl := h.m.Health(); !strings.Contains(hl.Detail, "next restart") {
		t.Fatalf("health: %+v", hl)
	}
	if r := h.m.Execute(context.Background(), cmd(command.RemoveAppControlPolicy, nil)); r.Status != command.Succeeded {
		t.Fatalf("second remove: %+v", r)
	}
}

func writeCI(t *testing.T, fx *fixture, record int, name string) {
	t.Helper()
	raw := strings.Replace(string(golden(t, name)), "<EventRecordID>"+map[string]string{"ci-3076.xml": "1001", "ci-3077.xml": "1002", "ci-3089.xml": "1003"}[name]+"</EventRecordID>",
		"<EventRecordID>"+itoa(record)+"</EventRecordID>", 1)
	_ = os.MkdirAll(fx.evDir(), 0o755)
	if err := os.WriteFile(filepath.Join(fx.evDir(), itoa(record)+".xml"), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestCodeIntegrityEvents(t *testing.T) {
	h := newHarness(t)
	writeCI(t, h.fx, 5, "ci-3076.xml") // history before the first start: not replayed
	h.start(t)
	cur := h.m.initCursor(context.Background())
	if cur != 5 {
		t.Fatalf("cursor %d, want the newest record 5", cur)
	}
	writeCI(t, h.fx, 6, "ci-3076.xml")
	writeCI(t, h.fx, 7, "ci-3077.xml")
	writeCI(t, h.fx, 8, "ci-3089.xml")
	cur = h.m.pollEvents(context.Background(), cur)
	if cur != 8 {
		t.Fatalf("cursor after poll %d", cur)
	}
	var got []events.Event
	for _, e := range h.rt.Events() {
		if e.Type == events.AppControlEvent {
			got = append(got, e)
		}
	}
	if len(got) != 2 {
		t.Fatalf("app_control_event count %d", len(got))
	}
	a, b := got[0], got[1]
	if a.ResponseStatus != events.RespDetected || a.Raw["mode"] != ModeAudit || b.ResponseStatus != events.RespBlocked || b.Severity != events.SevMedium {
		t.Fatalf("statuses: %+v / %+v", a, b)
	}
	if b.File.Path != `C:\Users\pilot\Downloads\contoso-tool.exe` || b.Process.Name != "explorer.exe" {
		t.Fatalf("paths: %+v %+v", b.File, b.Process)
	}
	if b.Raw["sha256_authenticode"] != strings.Repeat("ab", 32) || b.Raw["original_file_name"] != "contoso-tool.exe" {
		t.Fatalf("raw: %+v", b.Raw)
	}
	signers, _ := b.Raw["signers"].([]signerInfo)
	if len(signers) != 1 || signers[0].IssuerTBSSHA256 != strings.Repeat("cd", 32) {
		t.Fatalf("signers merged into the event with the same ActivityID: %+v", b.Raw["signers"])
	}
	// Cursor persisted: a restart does not re-read.
	if c := h.m.initCursor(context.Background()); c != 8 {
		t.Fatalf("persisted cursor %d", c)
	}
	// Another policy's events are not ours.
	other := strings.Replace(string(golden(t, "ci-3077.xml")), "{b7e4c2a1-5d3f-4e8b-9a61-3c5d2e7f0a11}", "{a244370e-44c9-4c06-b551-f6016e563076}", 1)
	other = strings.Replace(other, "<EventRecordID>1002</EventRecordID>", "<EventRecordID>9</EventRecordID>", 1)
	_ = os.WriteFile(filepath.Join(h.fx.evDir(), "9.xml"), []byte(other), 0o644)
	n := len(h.rt.Events())
	h.m.pollEvents(context.Background(), 8)
	if len(h.rt.Events()) != n {
		t.Fatal("another policy's block was reported")
	}
	noInvalid(t, h.rt)
}

func TestEventRateLimit(t *testing.T) {
	h := newHarness(t)
	h.start(t)
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	h.m.now = func() time.Time { return now }
	h.m.rate.limit = 10
	for i := 0; i < 15; i++ {
		writeCI(t, h.fx, 100+i, "ci-3077.xml")
	}
	h.m.pollEvents(context.Background(), 99)
	count := func(typ events.Type) int {
		n := 0
		for _, e := range h.rt.Events() {
			if e.Type == typ {
				n++
			}
		}
		return n
	}
	if count(events.AppControlEvent) != 10 {
		t.Fatalf("events in the minute: %d", count(events.AppControlEvent))
	}
	now = now.Add(time.Minute)
	h.m.flushSummary()
	last := h.rt.Events()[len(h.rt.Events())-1]
	if last.Type != events.AppControlStatus || last.Raw["state"] != "rate_limited" || last.Raw["suppressed"] != 5 {
		t.Fatalf("summary: %+v", last)
	}
}

func TestUnsupportedWithoutBackend(t *testing.T) {
	m := New()
	m.newBE = func(string) (backend, eventSource) { return nil, nil }
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	if hl := m.Health(); hl.State != module.Unsupported {
		t.Fatalf("health: %+v", hl)
	}
	r := m.Execute(context.Background(), cmd(command.RemoveAppControlPolicy, nil))
	if r.Status != command.Failed {
		t.Fatalf("remove without backend: %+v", r)
	}
}
