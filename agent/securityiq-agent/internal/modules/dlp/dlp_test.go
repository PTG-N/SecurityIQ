package dlp

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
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

// Golden is also in services/security-api/src/modules/perimeter/dlp-detectors.spec.ts:
// both sides must count the same.
const Golden = "Card 4111 1111 1111 1111 and 5500-0000-0000-0004; not 4111 1111 1111 1112. " +
	"Aadhaar 2345 6789 0124, not 2345 6789 0125. PAN ABCPE1234F. IBAN GB82 WEST 1234 5698 7654 32. " +
	"Mail priya.k@example.co.in. Key AKIAIOSFODNN7EXAMPLE."

var goldenCounts = map[string]int{"card_number": 2, "aadhaar": 1, "pan_india": 1, "iban": 1, "email": 1, "secret_key": 1}

func builtinSet(t *testing.T) []*compiledDetector {
	t.Helper()
	var out []*compiledDetector
	for _, b := range Builtins {
		c, err := compileDetector(Detector{ID: b, Kind: KindBuiltin, Builtin: b})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func TestBuiltinsGolden(t *testing.T) {
	r := Evaluate(builtinSet(t), []byte(Golden))
	for id, want := range goldenCounts {
		if r.Counts[id] != want {
			t.Errorf("%s: %d, want %d", id, r.Counts[id], want)
		}
	}
	if r.Severity != "medium" {
		t.Errorf("severity %s", r.Severity)
	}
	if got := Evaluate(builtinSet(t), []byte("order 1234567890123 shipped; call 98450 12345")); got.Total != 0 {
		t.Errorf("false positives: %v", got.Counts)
	}
}

func TestKeywordsAndRegex(t *testing.T) {
	kw, err := compileDetector(Detector{ID: "project", Kind: KindKeywords, Keywords: []string{"Project Falcon", "CONFIDENTIAL"}, MinMatches: 2, Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	re, err := compileDetector(Detector{ID: "emp", Kind: KindRegex, Pattern: `EMP-\d{6}`})
	if err != nil {
		t.Fatal(err)
	}
	r := Evaluate([]*compiledDetector{kw, re}, []byte("confidential: project falcon roadmap; emp-123456, EMP-654321"))
	if r.Counts["project"] != 2 || r.Counts["emp"] != 2 || r.Severity != "high" {
		t.Fatalf("%+v", r)
	}
	r = Evaluate([]*compiledDetector{kw}, []byte("confidential"))
	if r.Total != 0 {
		t.Fatal("below min_matches reported")
	}
}

func TestDetectorRefusals(t *testing.T) {
	for name, d := range map[string]Detector{
		"backreference": {ID: "a", Kind: KindRegex, Pattern: `(a)\1`},
		"lookahead":     {ID: "a", Kind: KindRegex, Pattern: `a(?=b)`},
		"too long":      {ID: "a", Kind: KindRegex, Pattern: strings.Repeat("a", MaxPatternLen+1)},
		"huge program":  {ID: "a", Kind: KindRegex, Pattern: `(?:[a-z]{1000}){1000}`},
		"bad id":        {ID: "A B", Kind: KindBuiltin, Builtin: "email"},
		"unknown":       {ID: "a", Kind: KindBuiltin, Builtin: "passport"},
		"mixed":         {ID: "a", Kind: KindBuiltin, Builtin: "email", Pattern: "x"},
		"no keywords":   {ID: "a", Kind: KindKeywords},
		"script kind":   {ID: "a", Kind: "script", Pattern: "rm -rf /"},
		"min":           {ID: "a", Kind: KindBuiltin, Builtin: "email", MinMatches: 1001},
		"severity":      {ID: "a", Kind: KindBuiltin, Builtin: "email", Severity: "urgent"},
	} {
		if _, err := compileDetector(d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestConfigRefusals(t *testing.T) {
	for name, s := range map[string]string{
		"unknown key":  `{"enabled":true,"command":"x"}`,
		"relative":     `{"watched_folders":["data"]}`,
		"unc":          `{"watched_folders":["\\\\server\\share"]}`,
		"dotdot":       `{"watched_folders":["/home/../etc"]}`,
		"action":       `{"removable_media":{"enabled":true,"action":"delete"}}`,
		"size":         `{"max_file_bytes":104857600}`,
		"ext":          `{"extensions":[".txt"]}`,
		"duplicate id": `{"detectors":[{"id":"a","kind":"builtin","builtin":"email"},{"id":"a","kind":"builtin","builtin":"iban"}]}`,
	} {
		if _, err := parseConfig(json.RawMessage(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExtract(t *testing.T) {
	dir := t.TempDir()
	txt := filepath.Join(dir, "a.txt")
	os.WriteFile(txt, []byte(Golden), 0o600)
	x, err := extract(txt, 20)
	if err != nil || len(x.text) != 20 || !x.truncated || x.extractor != ExtractText {
		t.Fatalf("%+v %v", x, err)
	}
	bin := filepath.Join(dir, "b.txt")
	os.WriteFile(bin, []byte("MZ\x00\x00binary"), 0o600)
	if _, err := extract(bin, 1<<20); !errors.Is(err, errBinary) {
		t.Fatalf("binary: %v", err)
	}
	docx := filepath.Join(dir, "c.docx")
	f, _ := os.Create(docx)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("word/document.xml")
	w.Write([]byte(`<w:document><w:body><w:p><w:t>Card 4111 1111</w:t><w:t>1111 1111</w:t></w:p></w:body></w:document>`))
	w, _ = zw.Create("word/media/image1.png")
	w.Write([]byte("AKIAIOSFODNN7EXAMPLE"))
	zw.Close()
	f.Close()
	x, err = extract(docx, 1<<20)
	if err != nil || x.extractor != ExtractOOXML {
		t.Fatalf("%+v %v", x, err)
	}
	r := Evaluate(builtinSet(t), x.text)
	if r.Counts["card_number"] != 1 || r.Counts["secret_key"] != 0 {
		t.Fatalf("docx counts %v (text %q)", r.Counts, x.text)
	}
	if _, err := extract(docx, 50); !errors.Is(err, errTooLarge) {
		t.Fatalf("oversized docx: %v", err)
	}
}

// ── module ─────────────────────────────────────────────────────────────────

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type fakeQ struct{ calls []string }

func (f *fakeQ) QuarantineDetected(_ context.Context, path, sha string, d module.Detection) (string, error) {
	f.calls = append(f.calls, path+"|"+d.Name+"|"+d.Module)
	if err := os.Remove(path); err != nil {
		return "", err
	}
	return "q-1", nil
}

func setup(t *testing.T, section string) (*Module, *moduletest.Runtime, *clock, *fakeQ) {
	t.Helper()
	m := New()
	c := &clock{t: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)}
	m.now = c.now
	q := &fakeQ{}
	rt := &moduletest.Runtime{Module: Name, Dir: t.TempDir(), Quarantine: q}
	if err := m.ApplyPolicy(json.RawMessage(section)); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.initLocked(context.Background(), rt)
	m.mu.Unlock()
	return m, rt, c, q
}

func section(watched, action string) string {
	b, _ := json.Marshal(map[string]interface{}{
		"enabled": true, "watched_folders": []string{watched},
		"removable_media": map[string]interface{}{"enabled": true, "action": action},
		"detectors": []map[string]interface{}{
			{"id": "card_number", "kind": "builtin", "builtin": "card_number", "severity": "high"},
			{"id": "aadhaar", "kind": "builtin", "builtin": "aadhaar"},
		},
	})
	return string(b)
}

func dlpEvents(rt *moduletest.Runtime) []events.Event {
	var out []events.Event
	for _, e := range rt.Events() {
		if e.Type == events.DLPMatch {
			out = append(out, e)
		}
	}
	return out
}

func TestWatchedFolderAuditCountsOnly(t *testing.T) {
	watched := t.TempDir()
	m, rt, c, _ := setup(t, section(watched, ActionAudit))
	os.WriteFile(filepath.Join(watched, "payroll.csv"), []byte("name,card\nA,4111 1111 1111 1111\nB,2345 6789 0124\n"), 0o600)
	os.WriteFile(filepath.Join(watched, "notes.txt"), []byte("nothing here"), 0o600)
	os.WriteFile(filepath.Join(watched, "photo.jpg"), []byte("4111 1111 1111 1111"), 0o600) // extension not listed
	m.round(context.Background())
	evs := dlpEvents(rt)
	if len(evs) != 1 {
		t.Fatalf("events %d", len(evs))
	}
	e := evs[0]
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), "4111") || strings.Contains(string(raw), "2345") {
		t.Fatalf("event carries content: %s", raw)
	}
	counts := e.Raw["detectors"].(map[string]int)
	if counts["card_number"] != 1 || counts["aadhaar"] != 1 || e.Severity != events.SevHigh || e.Raw["action"] != "audit" ||
		e.Raw["channel"] != ChannelWatched || e.ResponseStatus != events.RespDetected {
		t.Fatalf("event %+v", e)
	}
	// Unchanged files are not scanned again.
	c.t = c.t.Add(2 * time.Minute)
	m.round(context.Background())
	if len(dlpEvents(rt)) != 1 || len(rt.Invalid()) != 0 {
		t.Fatalf("rescanned: %d %v", len(dlpEvents(rt)), rt.Invalid())
	}
}

func mount(m *Module, root string) {
	m.handleNotice(notice{mountAdd: root, instance: "usb-1"})
}

func TestRemovableBaselineThenCopy(t *testing.T) {
	usb := t.TempDir()
	os.WriteFile(filepath.Join(usb, "already-there.txt"), []byte("4111 1111 1111 1111"), 0o600)
	m, rt, c, q := setup(t, section(t.TempDir(), ActionBlock))
	mount(m, usb)
	m.round(context.Background()) // baseline only
	if len(dlpEvents(rt)) != 0 {
		t.Fatal("files present before the device was seen were reported as copies")
	}
	copyPath := filepath.Join(usb, "export.csv")
	os.WriteFile(copyPath, []byte("4111 1111 1111 1111"), 0o600)
	c.t = c.t.Add(15 * time.Second)
	m.round(context.Background())
	evs := dlpEvents(rt)
	if len(evs) != 1 || evs[0].Raw["channel"] != ChannelRemovable || evs[0].Raw["action"] != "audit" {
		t.Fatalf("copy events %+v", evs)
	}
	if len(q.calls) != 0 {
		t.Fatal("blocked without APPLY_DLP_POLICY")
	}
	if !strings.Contains(m.Health().Detail, "awaits APPLY_DLP_POLICY") {
		t.Fatal(m.Health().Detail)
	}
}

func TestBlockOnlyWhileApplyHoldsForThisSection(t *testing.T) {
	usb := t.TempDir()
	sec := section(t.TempDir(), ActionBlock)
	m, rt, c, q := setup(t, sec)
	mount(m, usb)
	m.round(context.Background())

	// A command for a different section waits, then times out.
	other := strings.Repeat("ab", 32)
	if r := m.Execute(context.Background(), command.Command{ID: "c0", Type: command.ApplyDLPPolicy, Params: map[string]string{"policySha256": other}}); r.Status != command.Accepted {
		t.Fatalf("other section: %+v", r)
	}
	c.t = c.t.Add(3 * time.Minute)
	m.round(context.Background())
	if done := rt.Completed(); len(done) != 1 || done[0].Status != command.Failed {
		t.Fatalf("pending not timed out: %+v", done)
	}

	sha := sectionSHA256([]byte(sec))
	r := m.Execute(context.Background(), command.Command{ID: "c1", Type: command.ApplyDLPPolicy, Params: map[string]string{"policySha256": sha}})
	if r.Status != command.Succeeded || !strings.Contains(r.Detail, "armed") {
		t.Fatalf("apply: %+v", r)
	}
	p := filepath.Join(usb, "cards.txt")
	os.WriteFile(p, []byte("4111 1111 1111 1111"), 0o600)
	copied := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	os.Chtimes(p, copied, copied)
	c.t = c.t.Add(15 * time.Second)
	m.round(context.Background())
	evs := dlpEvents(rt)
	if len(evs) != 1 || evs[0].Raw["action"] != "blocked" || evs[0].Raw["quarantine_id"] != "q-1" || evs[0].ResponseStatus != events.RespQuarantined ||
		evs[0].File.SHA256 == "" {
		t.Fatalf("block event %+v", evs)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) || len(q.calls) != 1 || !strings.HasSuffix(q.calls[0], "|dlp.card_number|dlp") {
		t.Fatalf("quarantine calls %v", q.calls)
	}
	if !m.armedLocked() {
		t.Fatal("not armed")
	}
	// RESTORE_FILE puts the copy back (same size and modification time as the
	// blocked copy, as a restore or cp -p gives): it is examined again, and
	// because an operator released exactly this file it is not blocked again.
	os.WriteFile(p, []byte("4111 1111 1111 1111"), 0o600)
	os.Chtimes(p, copied, copied)
	sum, _ := hashFile(p)
	m.Observe(events.Event{Type: events.ResponseAction, CommandID: "r1", ResponseStatus: events.RespAllowed,
		File: &events.File{Path: p, SHA256: sum}, Raw: map[string]interface{}{"action": "RESTORE_FILE", "quarantine_id": "q-1"}})
	m.handleNotice(<-m.notices)
	c.t = c.t.Add(15 * time.Second)
	m.round(context.Background())
	evs = dlpEvents(rt)
	if last := evs[len(evs)-1]; len(evs) != 2 || last.Raw["released_by_restore"] != true || last.Raw["action"] != "audit" || len(q.calls) != 1 {
		t.Fatalf("restored copy: %d events, %+v, %d quarantines", len(evs), last.Raw, len(q.calls))
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("restored copy was removed again")
	}

	// A new section (even only a detector change) disarms until a new APPLY.
	if err := m.ApplyPolicy(json.RawMessage(strings.Replace(sec, `"severity":"high"`, `"severity":"critical"`, 1))); err != nil {
		t.Fatal(err)
	}
	if m.armedLocked() {
		t.Fatal("armed for a section APPLY_DLP_POLICY did not name")
	}

	// REMOVE disarms and deletes the record; a restart then is not armed.
	_ = m.ApplyPolicy(json.RawMessage(sec))
	if !m.armedLocked() {
		t.Fatal("record should still hold for the original section")
	}
	if r := m.Execute(context.Background(), command.Command{ID: "c2", Type: command.RemoveDLPPolicy}); r.Status != command.Succeeded {
		t.Fatalf("remove %+v", r)
	}
	m.mu.Lock()
	m.loadEnforcementLocked()
	armed := m.armedLocked()
	m.mu.Unlock()
	if armed {
		t.Fatal("still armed after REMOVE_DLP_POLICY")
	}
}

func TestPendingApplyCompletesOnPolicy(t *testing.T) {
	m, rt, _, _ := setup(t, `null`)
	sec := section("/data/shared", ActionBlock)
	r := m.Execute(context.Background(), command.Command{ID: "c1", Type: command.ApplyDLPPolicy,
		Params: map[string]string{"policySha256": sectionSHA256([]byte(sec))}})
	if r.Status != command.Accepted {
		t.Fatalf("%+v", r)
	}
	if err := m.ApplyPolicy(json.RawMessage(sec)); err != nil {
		t.Fatal(err)
	}
	if done := rt.Completed(); len(done) != 1 || done[0].Status != command.Succeeded {
		t.Fatalf("%+v", done)
	}
	// A refused section fails its command and keeps the previous policy.
	bad := `{"enabled":true,"detectors":[{"id":"x","kind":"regex","pattern":"(a)\\1"}]}`
	r = m.Execute(context.Background(), command.Command{ID: "c2", Type: command.ApplyDLPPolicy,
		Params: map[string]string{"policySha256": sectionSHA256([]byte(bad))}})
	if err := m.ApplyPolicy(json.RawMessage(bad)); err == nil {
		t.Fatal("bad section accepted")
	}
	if done := rt.Completed(); len(done) != 2 || done[1].Status != command.Failed || m.cfg.sha256 != sectionSHA256([]byte(sec)) {
		t.Fatalf("%+v", done)
	}
}

func TestBudgetAndRate(t *testing.T) {
	watched := t.TempDir()
	sec := strings.Replace(section(watched, ActionAudit), `"enabled":true`, `"enabled":true,"max_files_per_minute":2`, 1)
	m, rt, c, _ := setup(t, sec)
	for _, n := range []string{"a", "b", "c", "d"} {
		os.WriteFile(filepath.Join(watched, n+".txt"), []byte("4111 1111 1111 1111"), 0o600)
	}
	rt.Deny = true
	m.round(context.Background())
	if len(dlpEvents(rt)) != 0 {
		t.Fatal("scanned while over budget")
	}
	rt.Deny = false
	c.t = c.t.Add(2 * time.Minute)
	m.round(context.Background())
	if n := len(dlpEvents(rt)); n != 2 {
		t.Fatalf("rate limit: %d files in one minute", n)
	}
	c.t = c.t.Add(time.Minute)
	m.round(context.Background())
	if n := len(dlpEvents(rt)); n != 4 {
		t.Fatalf("after the next minute: %d", n)
	}
}

func TestObserveAndDisconnect(t *testing.T) {
	usb := t.TempDir()
	m, rt, c, _ := setup(t, section(t.TempDir(), ActionAudit))
	m.Observe(events.Event{Type: events.DeviceConnect, ResponseStatus: events.RespAllowed,
		Device: &events.Device{Class: "mass_storage", Bus: "usb", InstanceID: "usb-9", MountPoint: usb}})
	m.handleNotice(<-m.notices)
	m.round(context.Background())
	p := filepath.Join(usb, "x.txt")
	os.WriteFile(p, []byte("4111 1111 1111 1111"), 0o600)
	m.Observe(events.Event{Type: events.FileCreate, File: &events.File{Path: p}})
	m.handleNotice(<-m.notices)
	c.t = c.t.Add(time.Second) // before the next removable sweep: the event queued it
	m.round(context.Background())
	if len(dlpEvents(rt)) != 1 {
		t.Fatal("file event did not trigger a scan")
	}
	m.Observe(events.Event{Type: events.DeviceDisconnect, Device: &events.Device{Class: "mass_storage", Bus: "usb", InstanceID: "usb-9"}})
	m.handleNotice(<-m.notices)
	if len(m.mounts) != 0 {
		t.Fatal("mount not removed on disconnect")
	}
}

func TestStartStop(t *testing.T) {
	m := New()
	rt := &moduletest.Runtime{Module: Name, Dir: t.TempDir()}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	if m.Health().State != module.Disabled {
		t.Fatal(m.Health())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
}
