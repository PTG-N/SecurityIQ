package ransomguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

type fakeResp struct {
	mu        sync.Mutex
	roots     []module.ProcessRef
	refuse    error
	quarantin []string
	isolated  int
}

func (f *fakeResp) Name() string                                { return "respond" }
func (f *fakeResp) Supported() error                            { return nil }
func (f *fakeResp) Start(context.Context, module.Runtime) error { return nil }
func (f *fakeResp) Stop(context.Context) error                  { return nil }
func (f *fakeResp) Health() module.Health                       { return module.Health{State: module.Healthy} }
func (f *fakeResp) IsolateDetected(context.Context, module.Detection) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.isolated++
	return nil
}
func (f *fakeResp) TerminateTreeDetected(_ context.Context, root module.ProcessRef, d module.Detection) ([]module.TreeKill, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse != nil {
		return nil, f.refuse
	}
	f.roots = append(f.roots, root)
	return []module.TreeKill{{PID: root.PID, Name: root.Name, Outcome: module.KillTerminated}}, nil
}
func (f *fakeResp) QuarantineDetected(_ context.Context, path, sha string, d module.Detection) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.quarantin = append(f.quarantin, path)
	return "q000000000000000000000001", nil
}

type rig struct {
	m    *Module
	rt   *moduletest.Runtime
	resp *fakeResp
	dir  string
	clk  time.Time
}

var baseProcs = []proc{
	{PID: 1, PPID: 0, Name: "init", Path: "/sbin/init"},
	{PID: 100, PPID: 1, Name: "launcher", Path: "/opt/test/launcher"},
}

func newRig(t *testing.T, policy string, extra ...proc) *rig {
	t.Helper()
	r := &rig{resp: &fakeResp{}, dir: t.TempDir(), clk: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)}
	r.rt = &moduletest.Runtime{Dir: t.TempDir(), Module: Name, Terminator: r.resp, Quarantine: r.resp, Isolator: r.resp}
	r.m = New()
	r.m.now = func() time.Time { return r.clk }
	r.m.startSensor = nil
	procs := append(append([]proc{}, baseProcs...), extra...)
	r.m.snapshot = func() []proc { return procs }
	r.m.lookup = func(int64) (proc, bool) { return proc{}, false }
	if err := r.m.ApplyPolicy(json.RawMessage(policy)); err != nil {
		t.Fatal(err)
	}
	if err := r.m.Start(context.Background(), r.rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.m.Stop(context.Background()) })
	return r
}

func (r *rig) feed(e events.Event) {
	if e.OccurredAt.IsZero() {
		e.OccurredAt = r.clk
	}
	r.m.handle(context.Background(), activity{kind: actEvent, ev: e, at: e.OccurredAt})
}

func (r *rig) detections() []events.Event {
	var out []events.Event
	for _, e := range r.rt.Events() {
		if e.Type == events.Detection && e.Module == Name {
			out = append(out, e)
		}
	}
	return out
}

func writeFile(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

var sim = proc{PID: 500, PPID: 100, Name: "ransomsim", Path: "/tmp/sim/ransomsim"}

// encryptAndRename simulates one file: in place, then renamed (.siqsim).
func (r *rig) encryptAndRename(t *testing.T, i int, p proc) {
	old := filepath.Join(r.dir, fmt.Sprintf("doc%03d.txt", i))
	nw := old + ".siqsim"
	writeFile(t, nw, encrypted(4096))
	r.feed(events.Event{Type: events.FileModify, File: &events.File{Path: old}, Process: &events.Process{PID: p.PID, Name: p.Name, Path: p.Path}})
	r.feed(events.Event{Type: events.FileRename, File: &events.File{Path: nw, OldPath: old}, Process: &events.Process{PID: p.PID, Name: p.Name, Path: p.Path}})
	r.clk = r.clk.Add(20 * time.Millisecond)
}

func TestProtectStopsTheTreeAfterMinFiles(t *testing.T) {
	r := newRig(t, `{"enabled":true,"mode":"protect","min_files":10,"isolate":"recommend"}`, sim)
	for i := 0; i < 30; i++ {
		r.encryptAndRename(t, i, sim)
	}
	d := r.detections()
	if len(d) != 1 {
		t.Fatalf("%d detections", len(d))
	}
	e := d[0]
	raw := e.Raw
	if e.Severity != events.SevCritical || e.ResponseStatus != events.RespBlocked || e.Rule.ID != RuleMassEncryption || e.Rule.MitreTechnique != "T1486" {
		t.Fatalf("detection %+v", e)
	}
	if raw["action"] != "stopped" || raw["files_changed_before_stop"].(int) != 10 || raw["isolation"] != "recommended" || raw["recommended_action"] == nil {
		t.Fatalf("raw %v", raw)
	}
	if len(r.resp.roots) != 1 || r.resp.roots[0].PID != 500 || r.resp.roots[0].Path != sim.Path {
		t.Fatalf("terminate roots %+v", r.resp.roots)
	}
	if q := raw["quarantine"].(map[string]interface{}); q["status"] != "failed" && q["status"] != "quarantined" {
		t.Fatalf("quarantine %v", q) // the fake binary does not exist: hash fails
	}
	if raw["detect_ms"].(int64) != 9*20 || raw["stop_ms"].(int64) != 9*20 {
		t.Fatalf("timings detect %v stop %v", raw["detect_ms"], raw["stop_ms"])
	}
	if exts := raw["extensions"].([]interface{}); len(exts) != 1 || exts[0] != "siqsim" {
		t.Fatalf("extensions %v", exts)
	}
}

func TestDetectModeAndGuardRefusal(t *testing.T) {
	r := newRig(t, `{"enabled":true,"mode":"detect","min_files":5}`, sim)
	for i := 0; i < 8; i++ {
		r.encryptAndRename(t, i, sim)
	}
	d := r.detections()
	if len(d) != 1 || d[0].Raw["action"] != "detect_only" || d[0].ResponseStatus != events.RespDetected || len(r.resp.roots) != 0 {
		t.Fatalf("detect mode: %+v roots %v", d, r.resp.roots)
	}
	r2 := newRig(t, `{"enabled":true,"mode":"protect","min_files":5,"isolate":"auto"}`, sim)
	r2.resp.refuse = errors.New("guardrail safe_mode: feature ransomware_guard is off on this device (safe_mode)")
	for i := 0; i < 8; i++ {
		r2.encryptAndRename(t, i, sim)
	}
	d = r2.detections()
	if len(d) != 1 || d[0].Raw["action"] != "refused" || !strings.Contains(d[0].Raw["refusal"].(string), "safe_mode") ||
		d[0].ResponseStatus != events.RespDetected || r2.resp.isolated != 0 || d[0].Severity != events.SevCritical {
		t.Fatalf("refused: %+v", d)
	}
}

func TestAutoIsolate(t *testing.T) {
	r := newRig(t, `{"enabled":true,"mode":"protect","min_files":5,"isolate":"auto"}`, sim)
	for i := 0; i < 6; i++ {
		r.encryptAndRename(t, i, sim)
	}
	if d := r.detections(); len(d) != 1 || d[0].Raw["isolation"] != "isolated" || r.resp.isolated != 1 {
		t.Fatalf("auto isolate: %+v", d)
	}
}

func TestShadowCopyDeletionStopsTheLauncher(t *testing.T) {
	r := newRig(t, `{"enabled":true,"mode":"protect"}`, sim)
	r.feed(events.Event{Type: events.ProcessStart, Process: &events.Process{PID: 777, PPID: 500, Name: "vssadmin", Path: "/tmp/sim/vssadmin",
		CmdLine: "vssadmin delete shadows /shadow={00000000-0000-0000-0000-000000000000} /quiet"}})
	d := r.detections()
	if len(d) != 1 || d[0].Rule.ID != RuleShadowCopy || d[0].Rule.MitreTechnique != "T1490" || r.resp.roots[0].PID != 500 {
		t.Fatalf("shadow: %+v roots %+v", d, r.resp.roots)
	}
	// Allow-listed backup product: no detection.
	r2 := newRig(t, `{"enabled":true,"mode":"protect","allow_shadow_delete":["/tmp/sim/ransomsim"]}`, sim)
	r2.feed(events.Event{Type: events.ProcessStart, Process: &events.Process{PID: 778, PPID: 500, Name: "vssadmin", CmdLine: "vssadmin delete shadows /all"}})
	if len(r2.detections()) != 0 {
		t.Fatal("allow-listed shadow deletion detected")
	}
	// shadow_copy off.
	r3 := newRig(t, `{"enabled":true,"shadow_copy":false}`, sim)
	r3.feed(events.Event{Type: events.ProcessStart, Process: &events.Process{PID: 779, PPID: 500, Name: "vssadmin", CmdLine: "vssadmin delete shadows /all"}})
	if len(r3.detections()) != 0 {
		t.Fatal("shadow_copy false still detects")
	}
}

func TestCanaryTripStopsAtOnce(t *testing.T) {
	r := newRig(t, `{"enabled":true,"mode":"protect"}`, sim)
	r.feed(events.Event{ID: "can-1", Type: events.Detection, Module: "prevent", Severity: events.SevCritical,
		Rule: &events.Rule{ID: ruleCanaryPrevent}, File: &events.File{Path: "/x/!0000-siq-canary-a.docx"},
		Process: &events.Process{PID: 500, Name: "ransomsim", Path: sim.Path}})
	if d := r.detections(); len(d) != 1 || d[0].Rule.ID != RuleCanary || len(r.resp.roots) != 1 {
		t.Fatalf("canary: %+v", d)
	}
}

func TestEncryptCopyDeletePattern(t *testing.T) {
	r := newRig(t, `{"enabled":true,"mode":"protect","min_files":5}`, sim)
	ps := &events.Process{PID: 500, Name: "ransomsim", Path: sim.Path}
	for i := 0; i < 6; i++ {
		orig := filepath.Join(r.dir, fmt.Sprintf("img%02d.docx", i))
		enc := orig + ".crypt"
		writeFile(t, enc, encrypted(4096))
		r.feed(events.Event{Type: events.FileModify, File: &events.File{Path: enc}, Process: ps})
		r.feed(events.Event{Type: events.FileDelete, File: &events.File{Path: orig}, Process: ps})
	}
	if d := r.detections(); len(d) != 1 || d[0].Raw["create_delete_pairs"].(int) < 5 {
		t.Fatalf("copy-delete: %+v", d)
	}
}

func TestInPlaceEncryptionWithoutRename(t *testing.T) {
	r := newRig(t, `{"enabled":true,"mode":"protect","min_files":5}`, sim)
	for i := 0; i < 6; i++ {
		p := filepath.Join(r.dir, fmt.Sprintf("sheet%02d.xlsx", i))
		r.m.handle(context.Background(), activity{kind: actCloseWrite, pid: 500, path: p, sample: encrypted(4096), at: r.clk})
	}
	if d := r.detections(); len(d) != 1 || d[0].Raw["encrypted_writes"].(int) != 5 {
		t.Fatalf("in place: %+v", d)
	}
}

func TestWindowExpires(t *testing.T) {
	r := newRig(t, `{"enabled":true,"mode":"protect","min_files":5,"window":"2s"}`, sim)
	for i := 0; i < 20; i++ {
		r.encryptAndRename(t, i, sim)
		r.clk = r.clk.Add(time.Second) // slower than 5 files in 2 s
	}
	if d := r.detections(); len(d) != 0 {
		t.Fatalf("slow changes detected: %d", len(d))
	}
}

func TestUnattributedAndSelfIgnored(t *testing.T) {
	r := newRig(t, `{"enabled":true,"mode":"protect","min_files":3}`)
	for i := 0; i < 10; i++ {
		r.feed(events.Event{Type: events.FileRename, File: &events.File{Path: fmt.Sprintf("/d/%d.txt.x", i), OldPath: fmt.Sprintf("/d/%d.txt", i)}})
		r.feed(events.Event{Type: events.FileRename, File: &events.File{Path: fmt.Sprintf("/d/%d.txt.y", i), OldPath: fmt.Sprintf("/d/%d.txt", i)},
			Process: &events.Process{PID: int64(os.Getpid()), Name: "agent"}})
	}
	if len(r.detections()) != 0 {
		t.Fatal("unattributed or the agent's own changes counted")
	}
}
