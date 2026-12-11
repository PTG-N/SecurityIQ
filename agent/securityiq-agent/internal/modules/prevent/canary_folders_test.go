package prevent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// TestMain points the default canary folder at a temporary root, so no test
// ever writes to /var/lib/securityiq or a real drive root.
func TestMain(m *testing.M) {
	// On macOS $TMPDIR is under /var, a symbolic link to /private/var, and
	// automatic quarantine rightly refuses a path with a linked component:
	// give every test (t.TempDir) the real path.
	if runtime.GOOS != "windows" {
		if real, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
			os.Setenv("TMPDIR", real)
		}
	}
	root, err := os.MkdirTemp("", "prevent-canary-root-")
	if err != nil {
		panic(err)
	}
	platformCanaryFolders = func() []string { return []string{filepath.Join(root, "canary")} }
	code := m.Run()
	os.RemoveAll(root)
	os.Exit(code)
}

// useCanaryRoot gives one test its own default canary folder.
func useCanaryRoot(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "canary")
	old := platformCanaryFolders
	platformCanaryFolders = func() []string { return []string{dir} }
	t.Cleanup(func() { platformCanaryFolders = old })
	return dir
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func startModule(t *testing.T, section string) (*Module, *moduletest.Runtime, context.CancelFunc) {
	t.Helper()
	m := New()
	if section != "" {
		if err := m.ApplyPolicy(json.RawMessage(section)); err != nil {
			t.Fatal(err)
		}
	}
	rt := &moduletest.Runtime{Module: "prevent", Dir: t.TempDir()}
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
	return m, rt, cancel
}

func canaryFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if strings.Contains(e.Name(), canaryMarker) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

func TestCanariesOnByDefaultAndRemovedOnStop(t *testing.T) {
	dir := useCanaryRoot(t)
	m, _, _ := startModule(t, "")
	if !isOwnedCanaryFolder(dir) {
		t.Fatal("canary folder not created with owner marker")
	}
	if got := canaryFiles(t, dir); len(got) != 2 {
		t.Fatalf("canaries = %v", got)
	}
	for _, p := range m.canaries.Paths() {
		if filepath.Dir(p) != dir {
			t.Fatalf("canary outside the agent folder: %s", p)
		}
	}
	if got := AgentCanaryFolders(); !reflect.DeepEqual(got, []string{dir}) {
		t.Fatalf("AgentCanaryFolders = %v", got)
	}
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("canary folder left after stop: %v", err)
	}
	if got := AgentCanaryFolders(); len(got) != 0 {
		t.Fatalf("AgentCanaryFolders after stop = %v", got)
	}
}

func TestCanariesSwitchedOffAndOnByPolicy(t *testing.T) {
	dir := useCanaryRoot(t)
	m, _, _ := startModule(t, "")
	if err := m.ApplyPolicy(json.RawMessage(`{"canaries":{"enabled":false}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("canary folder not removed when switched off")
	}
	if len(m.canaries.Paths()) != 0 || len(AgentCanaryFolders()) != 0 {
		t.Fatal("canaries still tracked")
	}
	// The whole module disabled removes them too; re-enabling recreates.
	if err := m.ApplyPolicy(json.RawMessage(`{"canaries":{"deploy":false}}`)); err != nil {
		t.Fatal(err) // deprecated "deploy" is accepted and ignored
	}
	if got := canaryFiles(t, dir); len(got) != 2 {
		t.Fatalf("canaries not recreated: %v", got)
	}
	if err := m.ApplyPolicy(json.RawMessage(`{"enabled":false}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("canary folder kept while module disabled")
	}
}

func TestCanaryExtraRoots(t *testing.T) {
	dir := useCanaryRoot(t)
	vol := t.TempDir()
	userFile := filepath.Join(vol, "report.docx")
	writeFile(t, userFile, []byte("user data"))
	m, _, _ := startModule(t, fmt.Sprintf(`{"canaries":{"extra_roots":[%q]}}`, vol))
	extra := CanaryFolderIn(vol)
	if filepath.Dir(extra) != vol || extra == vol {
		t.Fatalf("extra folder %s", extra)
	}
	if len(canaryFiles(t, extra)) != 2 || len(canaryFiles(t, dir)) != 2 {
		t.Fatal("canaries missing")
	}
	if len(canaryFiles(t, vol)) != 0 {
		t.Fatal("canary placed directly in the volume root")
	}
	want := []string{dir, extra}
	if dir > extra {
		want = []string{extra, dir}
	}
	if got := AgentCanaryFolders(); !reflect.DeepEqual(got, want) {
		t.Fatalf("AgentCanaryFolders = %v, want %v", got, want)
	}
	// Dropping the root removes its folder, never the user's file.
	if err := m.ApplyPolicy(json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(extra); !os.IsNotExist(err) {
		t.Fatal("extra canary folder not removed")
	}
	if b, err := os.ReadFile(userFile); err != nil || string(b) != "user data" {
		t.Fatal("user file touched")
	}
}

func TestForeignFolderIsNotUsed(t *testing.T) {
	dir := useCanaryRoot(t)
	writeFile(t, filepath.Join(dir, "notes.txt"), []byte("someone else's"))
	m, _, _ := startModule(t, "")
	if len(m.canaries.Paths()) != 0 || isOwnedCanaryFolder(dir) {
		t.Fatal("agent adopted a non-empty foreign folder")
	}
	if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "not agent-owned") {
		t.Fatalf("health %+v", h)
	}
	_ = m.Stop(context.Background())
	if b, err := os.ReadFile(filepath.Join(dir, "notes.txt")); err != nil || string(b) != "someone else's" {
		t.Fatal("foreign file touched")
	}
}

func TestTamperedCanaryKeptAsEvidenceOnStop(t *testing.T) {
	dir := useCanaryRoot(t)
	m, _, _ := startModule(t, "")
	p := m.canaries.Paths()[0]
	writeFile(t, p, []byte("ENCRYPTED"))
	if err := m.Stop(context.Background()); err == nil {
		// Stop logs the failure; the folder must still exist with the file.
		if b, err := os.ReadFile(p); err != nil || string(b) != "ENCRYPTED" {
			t.Fatal("tampered canary deleted")
		}
	}
	if len(canaryFiles(t, dir)) != 1 {
		t.Fatal("intact canary not removed")
	}
}

func TestCanaryTripPairsWithMassModification(t *testing.T) {
	useCanaryRoot(t)
	m, rt, _ := startModule(t, `{"canaries":{"check_interval":"1h"},"mass_modification":{"threshold":20,"window":"10s"}}`)
	clk := &clock{t: time.Now()}
	m.now = clk.now
	paths := m.canaries.Paths()

	// The encryptor touches a canary: the trip is attributed to it.
	writeFile(t, paths[0], []byte("ENCRYPTED"))
	evil := &events.Process{PID: 777, Name: "crypt.exe"}
	m.OnFileEvent(events.Event{Type: events.FileModify, Module: "telemetry", OccurredAt: clk.now(),
		File: &events.File{Path: paths[0]}, Process: evil})
	waitFor(t, "canary detection", func() bool { return len(eventsOf(rt, events.Detection)) == 1 })
	d := eventsOf(rt, events.Detection)[0]
	if d.Rule.ID != RuleCanary || d.Process == nil || d.Process.PID != 777 {
		t.Fatalf("canary detection %+v", d)
	}

	// Then the mass-modification heuristic fires for the same process.
	for i := 0; i < 25; i++ {
		p := fmt.Sprintf("/home/u/f%d.pdf", i)
		m.OnFileEvent(events.Event{Type: events.FileModify, Module: "telemetry", OccurredAt: clk.now(),
			File: &events.File{Path: p}, Process: evil})
	}
	var mass []events.Event
	for _, e := range eventsOf(rt, events.Detection) {
		if e.Rule.ID == RuleMassMod {
			mass = append(mass, e)
		}
	}
	if len(mass) != 1 || mass[0].Severity != events.SevCritical || mass[0].Raw["canary_tripped"] != true || mass[0].Raw["canary"] != paths[0] {
		t.Fatalf("mass-mod detection %+v", mass)
	}

	// No re-arm while the attack may still be running...
	m.checkCanaries()
	if n := len(canaryFiles(t, filepath.Dir(paths[0]))); n != 2 { // tampered + intact sibling
		t.Fatalf("re-armed too early: %d files", n)
	}
	// ...but after the re-arm delay the folder gets fresh canaries.
	clk.add(rearmAfter + time.Minute)
	m.checkCanaries()
	if n := len(canaryFiles(t, filepath.Dir(paths[0]))); n != 4 {
		t.Fatalf("not re-armed: %d files", n)
	}
}

func TestMassModificationBeforeCanaryTrip(t *testing.T) {
	useCanaryRoot(t)
	m, rt, _ := startModule(t, `{"canaries":{"check_interval":"1h"},"mass_modification":{"threshold":20,"window":"10s"}}`)
	evil := &events.Process{PID: 888, Name: "lock.exe"}
	for i := 0; i < 25; i++ {
		m.OnFileEvent(events.Event{Type: events.FileModify, Module: "telemetry", OccurredAt: time.Now(),
			File: &events.File{Path: fmt.Sprintf("/data/f%d.xls", i)}, Process: evil})
	}
	p := m.canaries.Paths()[1]
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	m.checkCanaries()
	var trip *events.Event
	for _, e := range eventsOf(rt, events.Detection) {
		if e.Rule.ID == RuleCanary {
			e := e
			trip = &e
		}
	}
	if trip == nil {
		t.Fatal("no canary detection")
	}
	mm, ok := trip.Raw["mass_modification"].(map[string]interface{})
	if !ok || mm["process"] != "lock.exe" {
		t.Fatalf("canary detection not paired: %+v", trip.Raw)
	}
}
