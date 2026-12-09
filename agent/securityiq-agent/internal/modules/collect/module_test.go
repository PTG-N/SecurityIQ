package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// fakeRunner records invocations and refuses unapproved ones like the real
// runner does.
type fakeRunner struct {
	calls []invocation
	out   []byte
}

func (f *fakeRunner) Run(_ context.Context, inv invocation) ([]byte, error) {
	f.calls = append(f.calls, inv)
	if !isApproved(inv) {
		return nil, errNotApproved
	}
	return f.out, nil
}

func rowsN(n int, extra Row) collectorFunc {
	return func(ctx context.Context, e *env) ([]Row, error) {
		var rows []Row
		for i := 0; i < n; i++ {
			r := Row{"name": "row-" + strings.Repeat("x", 3) + string(rune('a'+i%26)), "i": int64(i)}
			for k, v := range extra {
				r[k] = v
			}
			rows = append(rows, r)
		}
		return rows, nil
	}
}

func fakeCollectors() map[string]collectorFunc {
	return map[string]collectorFunc{
		"processes":       rowsN(3, Row{"cmdline": "/usr/bin/tool --password hunter2 TOKEN=abc123"}),
		"listening_ports": rowsN(2, nil),
		"process_hashes":  rowsN(4, Row{"sha256": strings.Repeat("ab", 32)}),
		"startup_items":   rowsN(2, nil),
		"scheduled_tasks": rowsN(2, nil),
		"auth_log":        func(context.Context, *env) ([]Row, error) { return nil, errors.New("no log") },
	}
}

func newTestModule(t *testing.T, cs map[string]collectorFunc) (*Module, *moduletest.Runtime) {
	t.Helper()
	m := New()
	m.Runner = &fakeRunner{}
	m.Collectors = cs
	m.CatalogueDir = filepath.Join(t.TempDir(), "catalogue")
	m.Tick = time.Hour
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m, rt
}

func cmd(t command.Type, params map[string]string) command.Command {
	now := time.Now()
	return command.Command{ID: "cmd-" + string(t) + "-" + now.Format("150405.000000000"), Type: t, DeviceID: "DEV-TEST000000000000",
		Params: params, ApprovalRef: "gate-1", IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
}

func query(id string) command.Command {
	return cmd(command.RunApprovedQuery, map[string]string{"queryId": id})
}

func artefact(id string) command.Command {
	return cmd(command.CollectArtefact, map[string]string{"artefactId": id})
}

func waitCompleted(t *testing.T, rt *moduletest.Runtime, n int) []command.Result {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c := rt.Completed(); len(c) >= n {
			return c
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no completion after 10s")
	return nil
}

func TestHandlesBothCommands(t *testing.T) {
	m := New()
	got := m.Handles()
	if len(got) != 2 || got[0] != command.RunApprovedQuery || got[1] != command.CollectArtefact {
		t.Fatalf("Handles = %v", got)
	}
	if m.Name() != "collect" {
		t.Fatal(m.Name())
	}
}

func TestUnknownIDsAreRefused(t *testing.T) {
	m, rt := newTestModule(t, fakeCollectors())
	for _, c := range []command.Command{query("select_star"), query("processes;rm"), artefact("memory_dump"), artefact("")} {
		r := m.Execute(context.Background(), c)
		if r.Status != command.Rejected {
			t.Errorf("%s %v: status %s, want rejected", c.Type, c.Params, r.Status)
		}
	}
	if len(rt.Completed()) != 0 {
		t.Fatal("refused artefact must not complete later")
	}
}

func TestMissingPlatformCollectorIsUnsupported(t *testing.T) {
	m, _ := newTestModule(t, fakeCollectors())
	if r := m.Execute(context.Background(), query("dns_cache")); r.Status != command.Unsupported {
		t.Fatalf("dns_cache: %s %s", r.Status, r.Detail)
	}
	if r := m.Execute(context.Background(), artefact("windows_event_logs")); r.Status != command.Unsupported {
		t.Fatalf("windows_event_logs: %s %s", r.Status, r.Detail)
	}
}

func TestQueryReturnsRedactedRows(t *testing.T) {
	m, _ := newTestModule(t, fakeCollectors())
	r := m.Execute(context.Background(), query("processes"))
	if r.Status != command.Succeeded {
		t.Fatalf("%s %s", r.Status, r.Detail)
	}
	if r.Output["row_count"] != 3 || r.Output["truncated"] != false || r.Output["query_id"] != "processes" {
		t.Fatalf("output %v", r.Output)
	}
	raw, _ := json.Marshal(r.Output)
	if strings.Contains(string(raw), "hunter2") || strings.Contains(string(raw), "abc123") {
		t.Fatalf("secret leaked: %s", raw)
	}
	if !strings.Contains(string(raw), "[REDACTED]") {
		t.Fatalf("expected redaction marker: %s", raw)
	}
}

func TestQueryOutputIsBounded(t *testing.T) {
	big := strings.Repeat("A", 10000)
	m, _ := newTestModule(t, map[string]collectorFunc{"processes": rowsN(100000, Row{"path": big})})
	r := m.Execute(context.Background(), query("processes"))
	if r.Status != command.Succeeded {
		t.Fatalf("%s %s", r.Status, r.Detail)
	}
	raw, _ := json.Marshal(r.Output)
	if len(raw) > 60<<10 {
		t.Fatalf("output is %d bytes; the control plane drops anything over 64 KiB", len(raw))
	}
	if r.Output["truncated"] != true || r.Output["total_rows"] != 100000 {
		t.Fatalf("truncation not reported: %v %v", r.Output["truncated"], r.Output["total_rows"])
	}
	rows := r.Output["rows"].([]interface{})
	if p := rows[0].(map[string]interface{})["path"].(string); len(p) > maxValueChars+20 {
		t.Fatalf("value not capped: %d", len(p))
	}
}

func TestQueryRowLimitFromCatalogue(t *testing.T) {
	m, _ := newTestModule(t, map[string]collectorFunc{"processes": rowsN(50, nil)})
	installCatalogue(t, m.CatalogueDir, `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"processes":{"max_rows":7}}}`)
	r := m.Execute(context.Background(), query("processes"))
	if r.Output["row_count"] != 7 || r.Output["truncated"] != true {
		t.Fatalf("row limit not applied: %v", r.Output)
	}
}

func TestBudgetRefusesWork(t *testing.T) {
	m, rt := newTestModule(t, fakeCollectors())
	rt.Deny = true
	if r := m.Execute(context.Background(), query("processes")); r.Status != command.Failed {
		t.Fatalf("query over budget: %s", r.Status)
	}
	if r := m.Execute(context.Background(), artefact("triage")); r.Status != command.Failed {
		t.Fatalf("artefact over budget: %s", r.Status)
	}
}

func TestPolicyDisable(t *testing.T) {
	m, _ := newTestModule(t, fakeCollectors())
	if err := m.ApplyPolicy(json.RawMessage(`{"enabled": false}`)); err != nil {
		t.Fatal(err)
	}
	if m.Health().State != module.Disabled {
		t.Fatalf("health %v", m.Health())
	}
	if r := m.Execute(context.Background(), query("processes")); r.Status != command.Rejected {
		t.Fatalf("disabled module ran a query: %s", r.Status)
	}
}

func TestPolicyValidation(t *testing.T) {
	for _, bad := range []string{`{"bundle_keep": 0.5}`, `{"bundle_keep": 100}`, `{"bundle_max_mb": 500}`,
		`{"bundle_max_mb": 100, "bundle_total_mb": 50}`, `{"run": "id"}`, `{"query": "select 1"}`, `[]`} {
		if _, err := ParsePolicy(json.RawMessage(bad)); err == nil {
			t.Errorf("policy %s accepted", bad)
		}
	}
	p, err := ParsePolicy(nil)
	if err != nil || p.BundleKeep != 5 || p.BundleMaxMB != 50 || p.BundleTotalMB != 200 || !p.enabled() || !p.scheduled() {
		t.Fatalf("defaults %+v %v", p, err)
	}
	m := New()
	if err := m.ApplyPolicy(json.RawMessage(`{"bundle_keep": 1000}`)); err == nil {
		t.Fatal("invalid policy applied")
	}
	if m.policy().BundleKeep != 5 {
		t.Fatal("previous policy not kept")
	}
}

func TestArtefactAcceptedThenCompletedWithBundle(t *testing.T) {
	m, rt := newTestModule(t, fakeCollectors())
	c := artefact("triage")
	r := m.Execute(context.Background(), c)
	if r.Status != command.Accepted {
		t.Fatalf("%s %s", r.Status, r.Detail)
	}
	done := waitCompleted(t, rt, 1)[0]
	if done.CommandID != c.ID || done.Status != command.Succeeded {
		t.Fatalf("completion %+v", done)
	}
	path := done.Output["device_path"].(string)
	if !strings.HasPrefix(path, rt.StateDir()) {
		t.Fatalf("bundle outside state dir: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if done.Output["sha256"] != hex.EncodeToString(sum[:]) || done.Output["size_bytes"] != int64(len(data)) {
		t.Fatalf("summary does not match file: %v", done.Output)
	}
	if strings.Contains(string(data), "hunter2") {
		t.Fatal("secret in bundle")
	}
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil || b.Format != BundleFormat || b.CommandID != c.ID || len(b.Sections) != 7 {
		t.Fatalf("bundle %+v %v", b, err)
	}
	// Sections without a collector on this "platform" report it, not fail
	// the whole bundle.
	var unsupported int
	for _, s := range b.Sections {
		if s.Error == errUnsupported.Error() {
			unsupported++
		}
	}
	if unsupported == 0 {
		t.Fatal("expected unsupported sections in the fake platform")
	}
	raw, _ := json.Marshal(done.Output)
	if len(raw) > 60<<10 {
		t.Fatalf("summary %d bytes", len(raw))
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("bundle mode %v", fi.Mode())
	}
}

func TestArtefactAllSectionsFailed(t *testing.T) {
	m, rt := newTestModule(t, fakeCollectors())
	if r := m.Execute(context.Background(), artefact("linux_auth_log")); r.Status != command.Accepted {
		t.Fatalf("%s", r.Status)
	}
	if done := waitCompleted(t, rt, 1)[0]; done.Status != command.Failed {
		t.Fatalf("all sections failed but status %s", done.Status)
	}
}

func TestBundleIsSizeCapped(t *testing.T) {
	big := strings.Repeat("B", 2000)
	m, rt := newTestModule(t, map[string]collectorFunc{"process_hashes": rowsN(20000, Row{"path": big})})
	if err := m.ApplyPolicy(json.RawMessage(`{"bundle_max_mb": 1, "bundle_total_mb": 2}`)); err != nil {
		t.Fatal(err)
	}
	m.Execute(context.Background(), artefact("process_hashes"))
	done := waitCompleted(t, rt, 1)[0]
	if done.Status != command.Succeeded {
		t.Fatalf("%s %s", done.Status, done.Detail)
	}
	if size := done.Output["size_bytes"].(int64); size > 1<<20 {
		t.Fatalf("bundle %d bytes over the 1 MiB cap", size)
	}
	secs := done.Output["sections"].([]interface{})
	if secs[0].(map[string]interface{})["truncated"] != true {
		t.Fatal("truncation not reported")
	}
}

func TestOneArtefactAtATime(t *testing.T) {
	release := make(chan struct{})
	slow := func(ctx context.Context, e *env) ([]Row, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return []Row{{"a": "b"}}, nil
	}
	m, rt := newTestModule(t, map[string]collectorFunc{"process_hashes": slow})
	if r := m.Execute(context.Background(), artefact("process_hashes")); r.Status != command.Accepted {
		t.Fatal(r.Status)
	}
	if r := m.Execute(context.Background(), artefact("process_hashes")); r.Status != command.Failed {
		t.Fatalf("second concurrent collection: %s", r.Status)
	}
	close(release)
	waitCompleted(t, rt, 1)
}

func TestArtefactStopsWithModule(t *testing.T) {
	slow := func(ctx context.Context, e *env) ([]Row, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	m, rt := newTestModule(t, map[string]collectorFunc{"process_hashes": slow})
	m.Execute(context.Background(), artefact("process_hashes"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if done := rt.Completed(); len(done) != 1 || done[0].Status != command.Failed {
		t.Fatalf("cancelled collection must complete as failed: %+v", done)
	}
}

func TestPruneBundles(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().Add(-time.Hour)
	for i := 0; i < 8; i++ {
		p := filepath.Join(dir, "b"+string(rune('0'+i))+".json")
		if err := os.WriteFile(p, make([]byte, 1000), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(p, base.Add(time.Duration(i)*time.Minute), base.Add(time.Duration(i)*time.Minute))
	}
	_ = os.WriteFile(filepath.Join(dir, ".tmp-bundle-x"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "keep.txt"), []byte("x"), 0o600)
	if err := pruneBundles(dir, 5, 1<<20); err != nil {
		t.Fatal(err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(left) != 5 {
		t.Fatalf("kept %d, want 5", len(left))
	}
	if _, err := os.Stat(filepath.Join(dir, "b0.json")); !os.IsNotExist(err) {
		t.Fatal("oldest bundle kept")
	}
	if _, err := os.Stat(filepath.Join(dir, ".tmp-bundle-x")); !os.IsNotExist(err) {
		t.Fatal("temporary file kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "keep.txt")); err != nil {
		t.Fatal("non-bundle file removed")
	}
	// Total size: 2500 bytes keeps two.
	if err := pruneBundles(dir, 5, 2500); err != nil {
		t.Fatal(err)
	}
	left, _ = filepath.Glob(filepath.Join(dir, "*.json"))
	if len(left) != 2 {
		t.Fatalf("kept %d, want 2", len(left))
	}
	if _, err := os.Stat(filepath.Join(dir, "b7.json")); err != nil {
		t.Fatal("newest bundle removed")
	}
}

func TestBundleKeepAppliedAcrossCollections(t *testing.T) {
	m, rt := newTestModule(t, fakeCollectors())
	if err := m.ApplyPolicy(json.RawMessage(`{"bundle_keep": 2}`)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		c := artefact("process_hashes")
		c.ID = c.ID + string(rune('a'+i))
		if r := m.Execute(context.Background(), c); r.Status != command.Accepted {
			t.Fatal(r.Status)
		}
		waitCompleted(t, rt, i+1)
	}
	left, _ := filepath.Glob(filepath.Join(rt.StateDir(), "bundles", "*.json"))
	if len(left) != 2 {
		t.Fatalf("%d bundles on disk, want 2", len(left))
	}
}

func TestCollectorPanicIsContained(t *testing.T) {
	m, _ := newTestModule(t, map[string]collectorFunc{"processes": func(context.Context, *env) ([]Row, error) { panic("boom") }})
	if r := m.Execute(context.Background(), query("processes")); r.Status != command.Failed || !strings.Contains(r.Detail, "panicked") {
		t.Fatalf("%s %s", r.Status, r.Detail)
	}
}

func TestHealthReportsCatalogueSource(t *testing.T) {
	m, _ := newTestModule(t, fakeCollectors())
	if h := m.Health(); h.State != module.Healthy || !strings.Contains(h.Detail, "defaults") {
		t.Fatalf("health %+v", h)
	}
}
