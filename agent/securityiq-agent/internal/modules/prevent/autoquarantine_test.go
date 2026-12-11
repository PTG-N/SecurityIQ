package prevent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/modules/respond"
)

// fakeQuarantine records automatic quarantine requests without moving
// anything (unit tests of the policy decisions).
type fakeQuarantine struct {
	mu    sync.Mutex
	calls []module.Detection
	paths []string
	err   error
}

func (q *fakeQuarantine) QuarantineDetected(_ context.Context, path, sha string, d module.Detection) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.err != nil {
		return "", q.err
	}
	q.calls = append(q.calls, d)
	q.paths = append(q.paths, path)
	return fmt.Sprintf("q%024x", len(q.calls)), nil
}

func (q *fakeQuarantine) count() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.calls)
}

// markerFile returns distinct content that SIQ_Test_Marker (high) matches.
func markerFile(i int) []byte {
	return append(sample(), []byte(fmt.Sprintf("copy %d\n", i))...)
}

func autoQ(extra map[string]interface{}) map[string]interface{} {
	aq := map[string]interface{}{"enabled": true}
	for k, v := range extra {
		aq[k] = v
	}
	return map[string]interface{}{"auto_quarantine": aq}
}

func scanOK(t *testing.T, f *fixture, path string) {
	t.Helper()
	if r := f.m.Execute(context.Background(), scanCmd(path)); r.Status != command.Succeeded {
		t.Fatalf("scan: %+v", r)
	}
}

// detectionFor returns the detection event for path and its
// raw_event.auto_quarantine (nil when absent).
func detectionFor(t *testing.T, rt *moduletest.Runtime, path string) (events.Event, map[string]interface{}) {
	t.Helper()
	for _, e := range eventsOf(rt, events.Detection) {
		if e.File != nil && e.File.Path == path {
			aq, _ := e.Raw["auto_quarantine"].(map[string]interface{})
			return e, aq
		}
	}
	t.Fatalf("no detection for %s", path)
	return events.Event{}, nil
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// startRespond starts a real respond module on its own state directory.
func startRespond(t *testing.T) (*respond.Module, *moduletest.Runtime) {
	t.Helper()
	rt := &moduletest.Runtime{Module: respond.Name, Dir: t.TempDir()}
	m := respond.New()
	if err := m.Supported(); err != nil {
		t.Skipf("respond unsupported here: %v", err)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m, rt
}

// Decision 10 end to end: a detection quarantines the file through the
// real respond module, both events are valid and linked, and the id
// restores with RESTORE_FILE.
func TestAutoQuarantineEndToEnd(t *testing.T) {
	f := newFixture(t)
	rm, rrt := startRespond(t)
	f.rt.Quarantine = rm
	f.apply(autoQ(nil))
	dir := t.TempDir()
	p := filepath.Join(dir, "dropper.bin")
	content := markerFile(1)
	writeFile(t, p, content)

	scanOK(t, f, dir)
	if exists(p) {
		t.Fatal("detected file was not quarantined")
	}
	det, aq := detectionFor(t, f.rt, p)
	id, _ := aq["quarantine_id"].(string)
	if aq["status"] != aqQuarantined || id == "" {
		t.Fatalf("auto_quarantine = %v", aq)
	}
	var act *events.Event
	for _, e := range rrt.Events() {
		if e.Type == events.ResponseAction && e.Automatic {
			e := e
			act = &e
		}
	}
	if act == nil {
		t.Fatal("respond emitted no automatic response_action")
	}
	if err := act.Validate(); err != nil {
		t.Fatal(err)
	}
	if act.CommandID != "auto-"+id || act.ResponseStatus != events.RespQuarantined || act.Severity != events.SevHigh ||
		act.File.Path != p || act.File.SHA256 != sha(content) || act.Rule.ID != "SIQ_Test_Marker" ||
		act.Raw["automatic"] != true || act.Raw["detection"] != "SIQ_Test_Marker" ||
		act.Raw["detection_severity"] != "high" || act.Raw["detected_by"] != "prevent" ||
		act.Raw["detection_event_key"] != det.ID || act.Raw["quarantine_id"] != id || act.Raw["sha256"] != sha(content) {
		t.Fatalf("response_action %+v raw %v", act, act.Raw)
	}
	res := rm.Execute(context.Background(), command.Command{ID: "cmd-restore-1", Type: command.RestoreFile,
		DeviceID: "DEV-TEST000000000000", Params: map[string]string{"quarantineId": id}})
	if res.Status != command.Succeeded {
		t.Fatalf("restore: %+v", res)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != string(content) {
		t.Fatal("file not restored")
	}
	if inv := rrt.Invalid(); len(inv) > 0 {
		t.Fatalf("respond emitted invalid events: %v", inv)
	}
}

// A file in a protected place (here respond's own state directory) is
// refused by respond, reported, and left alone.
func TestAutoQuarantineProtectedPathRefused(t *testing.T) {
	f := newFixture(t)
	rm, rrt := startRespond(t)
	f.rt.Quarantine = rm
	f.apply(autoQ(nil))
	p := filepath.Join(rrt.Dir, "evidence", "marker.bin")
	writeFile(t, p, markerFile(2))
	scanOK(t, f, filepath.Dir(p))
	if !exists(p) {
		t.Fatal("protected file was moved")
	}
	if _, aq := detectionFor(t, f.rt, p); aq["status"] != aqFailed || !strings.Contains(fmt.Sprint(aq["reason"]), "state directory") {
		t.Fatalf("auto_quarantine = %v", aq)
	}
	var failed bool
	for _, e := range rrt.Events() {
		failed = failed || (e.Automatic && e.ResponseStatus == events.RespFailed)
	}
	if !failed {
		t.Fatal("respond did not report the refusal")
	}
}

func TestAutoQuarantineDisabledByDefault(t *testing.T) {
	f := newFixture(t)
	q := &fakeQuarantine{}
	f.rt.Quarantine = q
	f.apply(nil)
	if f.m.policy().AutoQuarantine.Enabled {
		t.Fatal("enabled by default")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "x.bin")
	writeFile(t, p, f.bad)
	scanOK(t, f, dir)
	if _, aq := detectionFor(t, f.rt, p); aq != nil || q.count() != 0 || !exists(p) {
		t.Fatalf("auto_quarantine = %v, calls = %d", aq, q.count())
	}
}

// min_severity critical: the high marker is reported only; the critical
// block-listed hash is quarantined.
func TestAutoQuarantineSeverityThreshold(t *testing.T) {
	f := newFixture(t)
	q := &fakeQuarantine{}
	f.rt.Quarantine = q
	f.apply(autoQ(map[string]interface{}{"min_severity": "critical"}))
	dir := t.TempDir()
	high, crit := filepath.Join(dir, "high.bin"), filepath.Join(dir, "crit.bin")
	writeFile(t, high, markerFile(3))
	writeFile(t, crit, f.bad)
	scanOK(t, f, dir)
	if _, aq := detectionFor(t, f.rt, high); aq["status"] != aqSkipped {
		t.Fatalf("high: %v", aq)
	}
	if _, aq := detectionFor(t, f.rt, crit); aq["status"] != aqQuarantined {
		t.Fatalf("critical: %v", aq)
	}
	if q.count() != 1 || q.paths[0] != crit || q.calls[0].Severity != events.SevCritical || q.calls[0].Module != "prevent" {
		t.Fatalf("calls %+v %v", q.calls, q.paths)
	}
}

func TestAutoQuarantineRateCap(t *testing.T) {
	f := newFixture(t)
	q := &fakeQuarantine{}
	f.rt.Quarantine = q
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	var clock sync.Mutex
	f.m.now = func() time.Time { clock.Lock(); defer clock.Unlock(); return now }
	f.apply(autoQ(map[string]interface{}{"max_per_hour": 2}))
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		writeFile(t, filepath.Join(dir, fmt.Sprintf("m%d.bin", i)), markerFile(10+i))
	}
	scanOK(t, f, dir)
	statuses := map[string]int{}
	for _, e := range eventsOf(f.rt, events.Detection) {
		aq, _ := e.Raw["auto_quarantine"].(map[string]interface{})
		statuses[fmt.Sprint(aq["status"])]++
	}
	if q.count() != 2 || statuses[aqQuarantined] != 2 || statuses[aqRateLimited] != 1 {
		t.Fatalf("calls %d, statuses %v", q.count(), statuses)
	}
	if h := f.m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "automatic quarantine paused") {
		t.Fatalf("health %+v", h)
	}
	// An hour later the window is free again.
	clock.Lock()
	now = now.Add(time.Hour + time.Second)
	clock.Unlock()
	if h := f.m.Health(); h.State != module.Healthy {
		t.Fatalf("health after the window: %+v", h)
	}
}

// A file changed since the scan is not quarantined: prevent's re-hash
// catches it before the call; respond's own check is reported as changed.
func TestAutoQuarantineChangedFile(t *testing.T) {
	f := newFixture(t)
	q := &fakeQuarantine{}
	f.rt.Quarantine = q
	f.apply(nil)
	p := filepath.Join(t.TempDir(), "x.bin")
	writeFile(t, p, markerFile(4))
	r, err := f.m.ScanFileNow(p)
	if err != nil || r.Verdict != VerdictMalicious {
		t.Fatalf("%+v %v", r, err)
	}
	f.apply(autoQ(nil))
	writeFile(t, p, []byte("replaced by an innocent file"))
	if aq := f.m.autoQuarantine(r, topFinding(r), "k1"); aq["status"] != aqChanged || q.count() != 0 {
		t.Fatalf("auto_quarantine = %v, calls = %d", aq, q.count())
	}
	writeFile(t, p, markerFile(4))
	q.err = fmt.Errorf("%w: moved file differs", module.ErrQuarantineChanged)
	if aq := f.m.autoQuarantine(r, topFinding(r), "k2"); aq["status"] != aqChanged {
		t.Fatalf("auto_quarantine = %v", aq)
	}
	// Same check end to end with the real respond module.
	rm, _ := startRespond(t)
	f.rt.Quarantine = rm
	writeFile(t, p, []byte("changed again"))
	if aq := f.m.autoQuarantine(r, topFinding(r), "k3"); aq["status"] != aqChanged || !exists(p) {
		t.Fatalf("auto_quarantine = %v", aq)
	}
}

// Allow-listed files, incomplete or heuristic-only verdicts, canaries and
// (by default) archive members are never quarantined.
func TestAutoQuarantineNeverForIneligible(t *testing.T) {
	f := newFixture(t)
	q := &fakeQuarantine{}
	f.rt.Quarantine = q
	allowDir := t.TempDir()
	f.apply(map[string]interface{}{
		"auto_quarantine": map[string]interface{}{"enabled": true},
		"allow_list":      map[string]interface{}{"paths": []string{allowDir}},
	})
	// Allow-listed path: a block-listed hash still flags there, but is not
	// quarantined.
	ap := filepath.Join(allowDir, "tool.bin")
	writeFile(t, ap, f.bad)
	scanOK(t, f, allowDir)
	if _, aq := detectionFor(t, f.rt, ap); aq["status"] != aqSkipped || !strings.Contains(fmt.Sprint(aq["reason"]), "allow-listed") {
		t.Fatalf("allow-listed: %v", aq)
	}
	// Archive member: reported only.
	zdir := t.TempDir()
	zp := filepath.Join(zdir, "bundle.zip")
	writeFile(t, zp, mkZip(t, member{name: "inner/marker.txt", data: markerFile(5)}))
	scanOK(t, f, zdir)
	if _, aq := detectionFor(t, f.rt, zp); aq["status"] != aqSkipped || !strings.Contains(fmt.Sprint(aq["reason"]), "archive") {
		t.Fatalf("archive: %v", aq)
	}
	sh := strings.Repeat("a", 64)
	cases := map[string]FileResult{
		"incomplete": {Path: ap, SHA256: sh, Verdict: VerdictIncomplete,
			Findings: []Finding{{Source: "heuristic", Rule: "SIQ.Heuristics.Archive.Incomplete", Severity: events.SevLow}}},
		"rules incomplete": {Path: ap, SHA256: sh, Verdict: VerdictMalicious, RulesIncomplete: true,
			Findings: []Finding{{Source: "heuristic", Rule: RuleScanIncomplete, Severity: events.SevCritical}}},
		"heuristic only": {Path: ap, SHA256: sh, Verdict: VerdictMalicious,
			Findings: []Finding{{Source: "heuristic", Rule: "SIQ.Heuristics.Archive.Bomb", Severity: events.SevCritical}}},
		"suspicious": {Path: ap, SHA256: sh, Verdict: VerdictSuspicious,
			Findings: []Finding{{Source: "yara", Rule: "x", Severity: events.SevMedium}}},
		"no hash": {Path: ap, Verdict: VerdictMalicious,
			Findings: []Finding{{Source: "hash", Rule: "x", Severity: events.SevCritical}}},
	}
	for name, r := range cases {
		if aq := f.m.autoQuarantine(r, topFinding(r), "k"); aq["status"] != aqSkipped {
			t.Errorf("%s: %v", name, aq)
		}
	}
	// A canary (or anything in an agent canary folder) is never moved.
	cdir := t.TempDir()
	cp := filepath.Join(cdir, "canary.docx")
	writeFile(t, cp, f.bad)
	f.m.mu.Lock()
	f.m.canaryDirs = append(f.m.canaryDirs, cdir)
	f.m.mu.Unlock()
	r := FileResult{Path: cp, SHA256: sha(f.bad), Verdict: VerdictMalicious,
		Findings: []Finding{{Source: "hash", Rule: "Test.HashBlock", Severity: events.SevCritical}}}
	if aq := f.m.autoQuarantine(r, topFinding(r), "k"); aq["status"] != aqSkipped || !strings.Contains(fmt.Sprint(aq["reason"]), "canary") {
		t.Fatalf("canary: %v", aq)
	}
	if q.count() != 0 {
		t.Fatalf("quarantine called %d times: %v", q.count(), q.paths)
	}
	if !exists(ap) || !exists(zp) || !exists(cp) {
		t.Fatal("an ineligible file was moved")
	}
}

// include_archives quarantines the archive file that holds the member.
func TestAutoQuarantineIncludeArchives(t *testing.T) {
	f := newFixture(t)
	q := &fakeQuarantine{}
	f.rt.Quarantine = q
	f.apply(autoQ(map[string]interface{}{"include_archives": true}))
	zdir := t.TempDir()
	zp := filepath.Join(zdir, "bundle.zip")
	writeFile(t, zp, mkZip(t, member{name: "marker.txt", data: markerFile(6)}))
	scanOK(t, f, zdir)
	if _, aq := detectionFor(t, f.rt, zp); aq["status"] != aqQuarantined || aq["archive"] != true {
		t.Fatalf("auto_quarantine = %v", aq)
	}
	if q.count() != 1 || q.paths[0] != zp {
		t.Fatalf("paths %v", q.paths)
	}
}

// No provider: fail closed, reported.
func TestAutoQuarantineWithoutProvider(t *testing.T) {
	f := newFixture(t)
	f.apply(autoQ(nil))
	dir := t.TempDir()
	p := filepath.Join(dir, "x.bin")
	writeFile(t, p, f.bad)
	scanOK(t, f, dir)
	if _, aq := detectionFor(t, f.rt, p); aq["status"] != aqFailed || !exists(p) {
		t.Fatalf("auto_quarantine = %v", aq)
	}
}

func TestAutoQuarantinePolicyValidation(t *testing.T) {
	for _, bad := range []string{
		`{"auto_quarantine":{"min_severity":"medium"}}`,
		`{"auto_quarantine":{"min_severity":"HIGH"}}`,
		`{"auto_quarantine":{"max_per_hour":-1}}`,
		`{"auto_quarantine":{"max_per_hour":1001}}`,
		`{"auto_quarantine":{"enabled":"yes"}}`,
		`{"auto_quarantine":{"unknown":true}}`,
	} {
		if _, err := ParsePolicy(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	p, err := ParsePolicy(json.RawMessage(`{"auto_quarantine":{"enabled":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	aq := p.AutoQuarantine
	if !aq.Enabled || aq.minSeverity() != events.SevHigh || aq.perHour() != 20 || aq.IncludeArchives {
		t.Fatalf("defaults %+v", aq)
	}
	if detectionName("Win.Trojan Foo/1") != "Win.Trojan_Foo_1" || detectionName("") == "" || len(detectionName(strings.Repeat("x", 300))) != 128 {
		t.Fatal("detectionName")
	}
}
