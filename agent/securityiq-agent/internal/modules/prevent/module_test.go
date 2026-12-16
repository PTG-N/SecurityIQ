package prevent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

type fixture struct {
	t     *testing.T
	m     *Module
	rt    *moduletest.Runtime
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	bad   []byte // content of a blocklisted file
	ctx   context.Context
	clean func()
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv := newKey(t)
	f := &fixture{t: t, m: New(), rt: &moduletest.Runtime{Module: "prevent", Dir: t.TempDir()}, pub: pub, priv: priv,
		bad: []byte("pretend-malware-sample-for-hash-test")}
	f.m.firstRunDelay = 0
	ctx, cancel := context.WithCancel(context.Background())
	f.ctx = ctx
	if err := f.m.Start(ctx, f.rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sctx, c2 := context.WithTimeout(context.Background(), 10*time.Second)
		defer c2()
		if err := f.m.Stop(sctx); err != nil {
			t.Errorf("stop: %v", err)
		}
		cancel()
		if inv := f.rt.Invalid(); len(inv) > 0 {
			t.Errorf("module emitted invalid events: %v", inv)
		}
	})
	return f
}

// writeSets writes a signed hash set and the signed starter rules into the
// state directory and returns their relative paths.
func (f *fixture) writeSets() (hashRel, rulesRel string) {
	f.t.Helper()
	payload, _ := json.Marshal(HashSetPayload{Block: []HashEntry{{SHA256: sha(f.bad), Name: "Test.HashBlock"}}})
	writeFile(f.t, filepath.Join(f.rt.Dir, "artefacts", "hashes.json"), sign(f.t, f.priv, KindHashSet, "h-2026.12.08", payload))
	var text []string
	for _, s := range starterSources(f.t) {
		text = append(text, s.Text)
	}
	writeFile(f.t, filepath.Join(f.rt.Dir, "artefacts", "yara.json"), sign(f.t, f.priv, KindYaraSet, "y-2026.12.08", []byte(strings.Join(text, "\n"))))
	return "artefacts/hashes.json", "artefacts/yara.json"
}

func (f *fixture) policy(extra map[string]interface{}) json.RawMessage {
	hashRel, rulesRel := f.writeSets()
	p := map[string]interface{}{
		"signing_public_keys": []string{base64.StdEncoding.EncodeToString(f.pub)},
		"hash_sets":           []string{hashRel},
		"rule_sets":           []string{rulesRel},
	}
	for k, v := range extra {
		p[k] = v
	}
	b, _ := json.Marshal(p)
	return b
}

func (f *fixture) apply(extra map[string]interface{}) {
	f.t.Helper()
	if err := f.m.ApplyPolicy(f.policy(extra)); err != nil {
		f.t.Fatalf("apply: %v", err)
	}
	if h := f.m.Health(); h.State != module.Healthy {
		f.t.Fatalf("health = %+v", h)
	}
}

func scanCmd(path string) command.Command {
	return command.Command{ID: "cmd-" + fmt.Sprint(time.Now().UnixNano()), Type: command.ScanPath,
		DeviceID: "DEV-TEST000000000000", Params: map[string]string{"path": path}}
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

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestModuleContract(t *testing.T) {
	r := module.NewRegistry(nil)
	if err := r.Register(New()); err != nil {
		t.Fatal(err)
	}
	m := New()
	if m.Name() != "prevent" || m.Supported() != nil || len(m.Handles()) != 2 || m.Handles()[0] != command.ScanPath || m.Handles()[1] != command.ScanDevice {
		t.Fatal("contract")
	}
}

func TestScanRefusedWithoutVerifiedSets(t *testing.T) {
	f := newFixture(t)
	if h := f.m.Health(); h.State != module.Degraded {
		t.Fatalf("health = %+v", h)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sample.bin"), sample())
	res := f.m.Execute(context.Background(), scanCmd(dir))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "no verified signature set") {
		t.Fatalf("result = %+v", res)
	}
	if n := len(f.rt.Events()); n != 0 {
		t.Fatalf("emitted %d events", n)
	}
}

func TestScanPathCommand(t *testing.T) {
	f := newFixture(t)
	f.apply(nil)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sample.bin"), sample())
	writeFile(t, filepath.Join(dir, "sub", "sample.bin"), f.bad)
	writeFile(t, filepath.Join(dir, "sub", "note.txt"), []byte("decryption key, bitcoin, tor browser"))
	writeFile(t, filepath.Join(dir, "clean.txt"), []byte("nothing to see"))

	res := f.m.Execute(context.Background(), scanCmd(dir))
	if res.Status != command.Succeeded {
		t.Fatalf("result = %+v", res)
	}
	out := res.Output
	if out["files_scanned"] != 4 || out["malicious"] != 2 || out["suspicious"] != 1 {
		t.Fatalf("output = %v", out)
	}
	if fs := out["findings"].([]interface{}); len(fs) != 3 {
		t.Fatalf("findings = %v", fs)
	}
	dets := eventsOf(f.rt, events.Detection)
	if len(dets) != 2 {
		t.Fatalf("detections = %d", len(dets))
	}
	byHash := map[string]events.Event{}
	for _, d := range dets {
		if d.File == nil || len(d.File.SHA256) != 64 || (d.Severity != events.SevHigh && d.Severity != events.SevCritical) {
			t.Fatalf("detection = %+v", d)
		}
		if d.Module != "prevent" || d.CommandID != res.CommandID {
			t.Fatalf("detection = %+v", d)
		}
		byHash[d.File.SHA256] = d
	}
	if d, ok := byHash[sha(f.bad)]; !ok || d.Severity != events.SevCritical {
		t.Fatalf("hash detection missing: %v", byHash)
	}
	if d, ok := byHash[sha(sample())]; !ok || d.Rule.ID != "SIQ_Test_Marker" {
		t.Fatalf("eicar detection missing: %v", byHash)
	}
	results := eventsOf(f.rt, events.ScanResult)
	if len(results) != 4 { // three flagged files + one summary
		t.Fatalf("scan_result events = %d", len(results))
	}
	last := results[len(results)-1]
	if last.Raw["summary"] != true || last.Raw["files_scanned"] != 4 || last.Severity != events.SevHigh {
		t.Fatalf("summary = %+v", last)
	}
	for _, e := range f.rt.Events() {
		if err := e.Validate(); err != nil {
			t.Fatalf("invalid event: %v", err)
		}
	}
}

func TestScanPathMissing(t *testing.T) {
	f := newFixture(t)
	f.apply(nil)
	res := f.m.Execute(context.Background(), scanCmd(filepath.Join(t.TempDir(), "missing")))
	if res.Status != command.Failed || !strings.Contains(res.Detail, "cannot stat root") {
		t.Fatalf("result = %+v", res)
	}
}

func TestPolicyRefusalsKeepPreviousEngine(t *testing.T) {
	f := newFixture(t)
	f.apply(nil)
	before := f.m.engine.Load()

	// Tampered rule set: flip a byte in the payload.
	var env map[string]interface{}
	raw, _ := os.ReadFile(filepath.Join(f.rt.Dir, "artefacts", "yara.json"))
	_ = json.Unmarshal(raw, &env)
	p, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
	p = append(p, []byte("\nrule evil { condition: true }")...)
	env["payload"] = base64.StdEncoding.EncodeToString(p)
	tampered, _ := json.Marshal(env)
	writeFile(t, filepath.Join(f.rt.Dir, "artefacts", "tampered.json"), tampered)

	key := base64.StdEncoding.EncodeToString(f.pub)
	cases := []struct {
		name, section, want string
	}{
		{"tampered", `{"signing_public_keys":["` + key + `"],"rule_sets":["artefacts/tampered.json"]}`, "bad signature"},
		{"no key", `{"rule_sets":["artefacts/yara.json"]}`, "signing_public_keys is empty"},
		{"wrong kind", `{"signing_public_keys":["` + key + `"],"hash_sets":["artefacts/yara.json"]}`, "kind"},
		{"missing file", `{"signing_public_keys":["` + key + `"],"hash_sets":["artefacts/none.json"]}`, "artefact refused"},
		{"dotdot", `{"signing_public_keys":["` + key + `"],"hash_sets":["../x.json"]}`, "without '..'"},
		{"unknown field", `{"signing_public_keys":["` + key + `"],"scan_everything":true}`, "unknown field"},
		{"bad key", `{"signing_public_keys":["AAAA"]}`, "public key"},
		{"ceiling", `{"limits":{"max_scan_mb":1024}}`, "ceiling"},
		{"schedule too often", `{"schedule":{"interval":"5m","paths":["/tmp"]}}`, "at least"},
		{"relative schedule path", `{"schedule":{"interval":"24h","paths":["tmp"]}}`, "absolute"},
		{"canary relative", `{"canaries":{"extra_roots":["docs"]}}`, "absolute"},
		{"canary user dirs", `{"canaries":{"dirs":["/home/alice/Documents"]}}`, "no longer supported"},
		{"threshold", `{"mass_modification":{"threshold":2}}`, "at least"},
		{"bad duration", `{"canaries":{"check_interval":5}}`, "duration"},
	}
	for _, tc := range cases {
		err := f.m.ApplyPolicy(json.RawMessage(tc.section))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
		if f.m.engine.Load() != before {
			t.Errorf("%s: engine replaced after refusal", tc.name)
		}
		if h := f.m.Health(); h.State != module.Degraded {
			t.Errorf("%s: health = %+v", tc.name, h)
		}
	}
	// The previous verified engine still detects.
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sample.bin"), sample())
	if res := f.m.Execute(context.Background(), scanCmd(dir)); res.Status != command.Succeeded || res.Output["malicious"] != 1 {
		t.Fatalf("result after refusals = %+v", res)
	}
}

func TestDisabledPolicy(t *testing.T) {
	f := newFixture(t)
	if err := f.m.ApplyPolicy(json.RawMessage(`{"enabled":false}`)); err != nil {
		t.Fatal(err)
	}
	if h := f.m.Health(); h.State != module.Disabled {
		t.Fatalf("health = %+v", h)
	}
	if res := f.m.Execute(context.Background(), scanCmd(t.TempDir())); res.Status != command.Failed {
		t.Fatalf("result = %+v", res)
	}
}

func TestPolicyBeforeStart(t *testing.T) {
	pub, priv := newKey(t)
	rt := &moduletest.Runtime{Module: "prevent", Dir: t.TempDir()}
	writeFile(t, filepath.Join(rt.Dir, "h.json"), sign(t, priv, KindHashSet, "v1", []byte(`{"block":[]}`)))
	m := New()
	sec := `{"signing_public_keys":["` + base64.StdEncoding.EncodeToString(pub) + `"],"hash_sets":["h.json"]}`
	if err := m.ApplyPolicy(json.RawMessage(sec)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	if h := m.Health(); h.State != module.Healthy {
		t.Fatalf("health = %+v", h)
	}
}

func TestCanaryDetectionThroughModule(t *testing.T) {
	useCanaryRoot(t)
	f := newFixture(t)
	f.apply(map[string]interface{}{"canaries": map[string]interface{}{"check_interval": "1h"}})
	paths := f.m.canaries.Paths()
	if len(paths) != 2 {
		t.Fatalf("canaries = %v", paths)
	}
	if err := os.WriteFile(paths[0], []byte("ENCRYPTED"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Event-driven: telemetry reports the write.
	f.m.OnFileEvent(events.Event{Type: events.FileModify, Module: "telemetry", OccurredAt: time.Now(),
		File: &events.File{Path: paths[0]}, Process: &events.Process{PID: 4242, Name: "evil.exe"}})
	waitFor(t, "canary detection", func() bool { return len(eventsOf(f.rt, events.Detection)) == 1 })
	d := eventsOf(f.rt, events.Detection)[0]
	if d.Severity != events.SevCritical || d.Rule.ID != RuleCanary || d.Rule.MitreTechnique != "T1486" || d.File.Path != paths[0] {
		t.Fatalf("detection = %+v", d)
	}
}

func TestMassModificationThroughModule(t *testing.T) {
	f := newFixture(t)
	f.apply(map[string]interface{}{"mass_modification": map[string]interface{}{"threshold": 20, "window": "10s"}})
	now := time.Now()
	for i := 0; i < 30; i++ {
		p := fmt.Sprintf("/home/u/file%d.pdf", i)
		f.m.OnFileEvent(events.Event{Type: events.FileRename, Module: "telemetry", OccurredAt: now,
			File: &events.File{Path: p + ".enc", OldPath: p}, Process: &events.Process{PID: 777, Name: "crypt.exe"}})
	}
	dets := eventsOf(f.rt, events.Detection)
	if len(dets) != 1 {
		t.Fatalf("detections = %d", len(dets))
	}
	d := dets[0]
	if d.Rule.ID != RuleMassMod || d.Rule.MitreTechnique != "T1486" || d.Process == nil || d.Process.PID != 777 || d.Severity != events.SevCritical {
		t.Fatalf("detection = %+v", d)
	}
}

func TestOnAccessScan(t *testing.T) {
	f := newFixture(t)
	f.apply(map[string]interface{}{"on_access": map[string]interface{}{"enabled": true}})
	dir := t.TempDir()
	p := filepath.Join(dir, "download.com")
	writeFile(t, p, sample())
	f.m.OnFileEvent(events.Event{Type: events.FileCreate, Module: "telemetry", OccurredAt: time.Now(), File: &events.File{Path: p}})
	// Events about our own state directory are ignored.
	f.m.OnFileEvent(events.Event{Type: events.FileCreate, Module: "telemetry", OccurredAt: time.Now(),
		File: &events.File{Path: filepath.Join(f.rt.Dir, "artefacts", "yara.json")}})
	waitFor(t, "on-access detection", func() bool { return len(eventsOf(f.rt, events.Detection)) == 1 })
	d := eventsOf(f.rt, events.Detection)[0]
	if d.File.Path != p || d.File.SHA256 != sha(sample()) || d.Raw["trigger"] != "on_access" {
		t.Fatalf("detection = %+v", d)
	}
	r, err := f.m.ScanFileNow(p)
	if err != nil || r.Verdict != VerdictMalicious {
		t.Fatalf("ScanFileNow = %+v, %v", r, err)
	}
}

func TestScheduledScan(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sample.bin"), sample())
	f.apply(map[string]interface{}{"schedule": map[string]interface{}{"interval": "24h", "paths": []string{dir}}})
	waitFor(t, "scheduled scan", func() bool { return f.m.scheduled.Load() >= 1 })
	dets := eventsOf(f.rt, events.Detection)
	if len(dets) != 1 || dets[0].Raw["trigger"] != "scheduled" {
		t.Fatalf("detections = %+v", dets)
	}
	if _, err := os.Stat(filepath.Join(f.rt.Dir, "schedule.json")); err != nil {
		t.Fatal("last run not recorded")
	}
	// The next run is a day away, not immediate.
	next := f.m.nextScheduled(f.m.policy(), kindFull)
	if time.Until(next) < 23*time.Hour {
		t.Fatalf("next run at %v", next)
	}
}

func TestBudgetDeniedOnAccessDrops(t *testing.T) {
	f := newFixture(t)
	f.apply(map[string]interface{}{"on_access": map[string]interface{}{"enabled": true}})
	f.rt.Deny = true
	p := filepath.Join(t.TempDir(), "x.com")
	writeFile(t, p, sample())
	f.m.OnFileEvent(events.Event{Type: events.FileCreate, Module: "telemetry", OccurredAt: time.Now(), File: &events.File{Path: p}})
	waitFor(t, "drop", func() bool { return f.m.dropped.Load() == 1 })
	if h := f.m.Health(); h.State != module.Degraded {
		t.Fatalf("health = %+v", h)
	}
	if n := len(eventsOf(f.rt, events.Detection)); n != 0 {
		t.Fatalf("scanned despite budget: %d", n)
	}
}
