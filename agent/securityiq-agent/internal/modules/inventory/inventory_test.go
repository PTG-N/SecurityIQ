package inventory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func snap(tables map[string]*collect.Table) *collect.Snapshot {
	for name, t := range tables {
		t.Name = name
	}
	return &collect.Snapshot{DeviceID: "DEV-TEST000000000000", CollectedAt: time.Now().UTC(), Tables: tables}
}

func ok(rows ...collect.Row) *collect.Table { return &collect.Table{Rows: rows, Supported: true} }

type fakeSweeps struct {
	mu    sync.Mutex
	snaps []*collect.Snapshot
	calls int
}

func (f *fakeSweeps) sweep(string) *collect.Snapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.calls
	if i >= len(f.snaps) {
		i = len(f.snaps) - 1
	}
	f.calls++
	return f.snaps[i]
}

func start(t *testing.T, fs *fakeSweeps) (*Module, *moduletest.Runtime) {
	t.Helper()
	m := NewWithSweep(fs.sweep)
	m.firstDelay = time.Hour // tests drive sweeps directly
	m.canaryFolders = func() []string { return nil }
	rt := &moduletest.Runtime{Module: "inventory", Dir: t.TempDir()}
	ctx, cancel := context.WithCancel(context.Background())
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.Stop(context.Background())
		cancel()
		if inv := rt.Invalid(); len(inv) > 0 {
			t.Errorf("invalid events: %v", inv)
		}
	})
	return m, rt
}

func changesOf(rt *moduletest.Runtime) map[string]events.Event {
	out := map[string]events.Event{}
	for _, e := range rt.Events() {
		if e.Type != events.InventoryChange || e.Raw["inventory_change"] != true {
			continue
		}
		out[e.Raw["table"].(string)+"/"+e.Raw["change"].(string)+"/"+e.Raw["key"].(string)] = e
	}
	return out
}

func TestInventoryDiff(t *testing.T) {
	first := snap(map[string]*collect.Table{
		"services": ok(
			collect.Row{"name": "sshd.service", "state": "running", "load": "loaded"},
			collect.Row{"name": "cups.service", "state": "running", "load": "loaded"},
		),
		"local_admins":    ok(collect.Row{"username": "alice", "source": "sudo"}),
		"listening_ports": ok(collect.Row{"address": "0.0.0.0:22", "port": float64(22), "protocol": "tcp"}),
		"firewall":        ok(collect.Row{"enabled": true}), // not an inventory table
	})
	second := snap(map[string]*collect.Table{
		"services": ok(
			collect.Row{"name": "sshd.service", "state": "stopped", "load": "loaded"},
			collect.Row{"name": "evil.service", "state": "running", "load": "loaded"},
		),
		"local_admins": ok(
			collect.Row{"username": "alice", "source": "sudo"},
			collect.Row{"username": "mallory", "source": "sudo"},
		),
		"listening_ports": ok(
			collect.Row{"address": "0.0.0.0:22", "port": float64(22), "protocol": "tcp"},
			collect.Row{"address": "0.0.0.0:4444", "port": float64(4444), "protocol": "tcp"},
		),
		"firewall": ok(collect.Row{"enabled": false}),
	})
	fs := &fakeSweeps{snaps: []*collect.Snapshot{first, second, second}}
	m, rt := start(t, fs)

	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(rt.Events()); n != 0 {
		t.Fatalf("first sweep must only baseline, got %d events", n)
	}
	if _, err := os.Stat(filepath.Join(rt.Dir, "inventory_baseline.json")); err != nil {
		t.Fatal("baseline not stored")
	}
	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := changesOf(rt)
	want := map[string]events.Severity{
		"services/changed/sshd.service":          events.SevInfo,
		"services/removed/cups.service":          events.SevInfo,
		"services/added/evil.service":            events.SevLow,
		"local_admins/added/mallory|sudo":        events.SevMedium,
		"listening_ports/added/0.0.0.0:4444|tcp": events.SevLow,
	}
	if len(got) != len(want) {
		t.Fatalf("changes = %v", keys(got))
	}
	for k, sev := range want {
		e, ok := got[k]
		if !ok {
			t.Fatalf("missing %s in %v", k, keys(got))
		}
		if e.Severity != sev || e.Module != "inventory" || e.DeviceID == "" {
			t.Errorf("%s: %+v", k, e)
		}
		if err := e.Validate(); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
	ch := got["services/changed/sshd.service"]
	if f := ch.Raw["changed_fields"].([]interface{}); len(f) != 1 || f[0] != "state" {
		t.Fatalf("changed fields = %v", f)
	}
	if got["local_admins/added/mallory|sudo"].User != "mallory" {
		t.Fatal("user not set")
	}
	if got["listening_ports/added/0.0.0.0:4444|tcp"].Raw["after"].(map[string]interface{})["port"] != "4444" {
		t.Fatal("port not normalised")
	}
	// Third sweep identical: no new events.
	before := len(rt.Events())
	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(rt.Events()) != before {
		t.Fatalf("identical sweep emitted %d events", len(rt.Events())-before)
	}
	if h := m.Health(); h.State != module.Healthy {
		t.Fatalf("health = %+v", h)
	}
}

func keys(m map[string]events.Event) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestFailedTableKeepsBaseline(t *testing.T) {
	good := snap(map[string]*collect.Table{"services": ok(collect.Row{"name": "a"}, collect.Row{"name": "b"})})
	failed := snap(map[string]*collect.Table{"services": {Supported: true, Err: "systemctl timed out", Rows: []collect.Row{}}})
	unsupported := snap(map[string]*collect.Table{"services": {Supported: false, Rows: []collect.Row{}}})
	after := snap(map[string]*collect.Table{"services": ok(collect.Row{"name": "a"})})
	fs := &fakeSweeps{snaps: []*collect.Snapshot{good, failed, unsupported, after}}
	m, rt := start(t, fs)
	for i := 0; i < 3; i++ {
		if err := m.SweepOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "services") {
				t.Fatalf("health = %+v", h)
			}
		}
	}
	if n := len(rt.Events()); n != 0 {
		t.Fatalf("failed sweeps produced %d events", n)
	}
	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := changesOf(rt)
	if _, ok := got["services/removed/b"]; !ok || len(got) != 1 {
		t.Fatalf("changes = %v", keys(got))
	}
}

func TestDuplicateKeysAreStable(t *testing.T) {
	spec := TableSpec{Key: []string{"address"}}
	a := collect.Row{"address": "[::]:22", "pid": "1"}
	b := collect.Row{"address": "[::]:22", "pid": "2"}
	x := indexTable([]collect.Row{a, b}, spec)
	y := indexTable([]collect.Row{b, a}, spec)
	if len(x) != 2 || len(y) != 2 {
		t.Fatalf("x=%v y=%v", x, y)
	}
	for k := range x {
		if _, ok := y[k]; !ok {
			t.Fatalf("key %q depends on row order", k)
		}
	}
}

func TestMaxChanges(t *testing.T) {
	var rows []collect.Row
	for i := 0; i < 30; i++ {
		rows = append(rows, collect.Row{"name": "svc" + string(rune('A'+i))})
	}
	fs := &fakeSweeps{snaps: []*collect.Snapshot{
		snap(map[string]*collect.Table{"services": ok()}),
		snap(map[string]*collect.Table{"services": ok(rows...)}),
	}}
	m, rt := start(t, fs)
	if err := m.ApplyPolicy(json.RawMessage(`{"max_changes": 10}`)); err != nil {
		t.Fatal(err)
	}
	_ = m.SweepOnce(context.Background())
	_ = m.SweepOnce(context.Background())
	evs := rt.Events()
	if len(evs) != 11 || evs[10].Raw["change"] != "truncated" || evs[10].Raw["total_changes"] != 30 {
		t.Fatalf("events = %d, last = %+v", len(evs), evs[len(evs)-1].Raw)
	}
}

func TestPolicy(t *testing.T) {
	p, err := ParsePolicy(nil)
	if err != nil || time.Duration(p.Interval) != time.Hour || len(p.Tables) != len(DefaultTables) {
		t.Fatalf("defaults: %+v %v", p, err)
	}
	p, err = ParsePolicy(json.RawMessage(`{"interval":"6h","jitter":"30m","tables":{"services":{"key":["name"],"ignore":["active"]}}}`))
	if err != nil || len(p.Tables) != 1 || p.Tables["services"].Ignore[0] != "active" {
		t.Fatalf("custom: %+v %v", p, err)
	}
	for _, bad := range []string{
		`{"interval":"1m"}`,
		`{"interval":"1h","jitter":"2h"}`,
		`{"tables":{"services":{"key":[]}}}`,
		`{"max_changes":-1}`,
		`{"max_changes":999999}`,
		`{"query":"select * from users"}`,
		`{"interval":60}`,
	} {
		if _, err := ParsePolicy(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestIgnoredFields(t *testing.T) {
	tables := map[string]TableSpec{"services": {Key: []string{"name"}, Ignore: []string{"active"}}}
	prev := BuildBaseline(snap(map[string]*collect.Table{"services": ok(collect.Row{"name": "a", "active": "active"})}), tables)
	cur := BuildBaseline(snap(map[string]*collect.Table{"services": ok(collect.Row{"name": "a", "active": "inactive"})}), tables)
	if ch, _ := Diff(prev, cur, tables); len(ch) != 0 {
		t.Fatalf("ignored field reported: %+v", ch)
	}
}

func TestDisabledAndScheduledLoop(t *testing.T) {
	fs := &fakeSweeps{snaps: []*collect.Snapshot{snap(map[string]*collect.Table{"services": ok(collect.Row{"name": "a"})})}}
	m := NewWithSweep(fs.sweep)
	m.firstDelay = 0
	if err := m.ApplyPolicy(json.RawMessage(`{"jitter":"1ms"}`)); err != nil {
		t.Fatal(err)
	}
	rt := &moduletest.Runtime{Module: "inventory", Dir: t.TempDir()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	deadline := time.Now().Add(5 * time.Second)
	for {
		fs.mu.Lock()
		n := fs.calls
		fs.mu.Unlock()
		if n >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("scheduled sweep did not run")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := m.ApplyPolicy(json.RawMessage(`{"enabled":false}`)); err != nil {
		t.Fatal(err)
	}
	if h := m.Health(); h.State != module.Disabled {
		t.Fatalf("health = %+v", h)
	}
}

func TestBudgetDeferral(t *testing.T) {
	fs := &fakeSweeps{snaps: []*collect.Snapshot{snap(map[string]*collect.Table{})}}
	m := NewWithSweep(fs.sweep)
	m.firstDelay = 0
	m.budgetRetry = time.Hour
	_ = m.ApplyPolicy(json.RawMessage(`{"jitter":"1ms"}`))
	rt := &moduletest.Runtime{Module: "inventory", Dir: t.TempDir(), Deny: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	_ = m.Stop(context.Background())
	if fs.calls != 0 {
		t.Fatal("swept while the budget was denied")
	}
}

func TestCorruptBaselineStartsOver(t *testing.T) {
	fs := &fakeSweeps{snaps: []*collect.Snapshot{snap(map[string]*collect.Table{"services": ok(collect.Row{"name": "a"})})}}
	m, rt := start(t, fs)
	if err := os.WriteFile(filepath.Join(rt.Dir, "inventory_baseline.json"), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(rt.Events()) != 0 {
		t.Fatal("corrupt baseline must re-baseline silently")
	}
}

func TestRealSweepContract(t *testing.T) {
	if testing.Short() {
		t.Skip("runs real collectors")
	}
	m := New()
	if m.Supported() != nil {
		t.Skip("platform not supported")
	}
	if m.Name() != "inventory" {
		t.Fatal("name")
	}
	r := module.NewRegistry(nil)
	if err := r.Register(m); err != nil {
		t.Fatal(err)
	}
}

func TestCanaryFoldersReported(t *testing.T) {
	fs := &fakeSweeps{snaps: []*collect.Snapshot{snap(map[string]*collect.Table{
		"services": ok(collect.Row{"name": "svc"}),
	})}}
	m, rt := start(t, fs)
	var mu sync.Mutex
	folders := []string{"/var/lib/securityiq/canary"}
	m.canaryFolders = func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), folders...)
	}
	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got []events.Event
	for _, e := range rt.Events() {
		if e.Raw["table"] == CanaryTable {
			got = append(got, e)
		}
	}
	// First sweep: the canary folder is reported, everything else baselined.
	if len(got) != 1 || got[0].Raw["change"] != "added" || got[0].Raw["key"] != "/var/lib/securityiq/canary" {
		t.Fatalf("events %+v", rt.Events())
	}
	after := got[0].Raw["after"].(map[string]interface{})
	if after["user_data"] != "false" || after["purpose"] != "ransomware_canary" {
		t.Fatalf("row %+v", after)
	}
	if len(rt.Events()) != 1 {
		t.Fatalf("other tables not baselined silently: %+v", rt.Events())
	}
	// Folder removed (canaries switched off): reported as removed.
	mu.Lock()
	folders = nil
	mu.Unlock()
	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	evs := rt.Events()
	if last := evs[len(evs)-1]; last.Raw["table"] != CanaryTable || last.Raw["change"] != "removed" {
		t.Fatalf("last %+v", last)
	}
}

func TestDefaultCanaryFoldersComeFromPrevent(t *testing.T) {
	if New().canaryFolders == nil {
		t.Fatal("inventory does not ask prevent for canary folders")
	}
}
