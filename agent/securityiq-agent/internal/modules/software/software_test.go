package software

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type fakeRunner struct {
	mu    sync.Mutex
	out   string
	err   error
	calls []runner.Request
}

func (f *fakeRunner) Available(runner.Binary) bool { return true }
func (f *fakeRunner) Run(_ context.Context, req runner.Request) (runner.Result, error) {
	if err := runner.CheckArgs(req.Args); err != nil {
		return runner.Result{}, err
	}
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	return runner.Result{Stdout: []byte(f.out)}, f.err
}

func TestParseDpkg(t *testing.T) {
	items := ParseDpkg(fixture(t, "dpkg-query.txt"))
	if len(items) != 9 {
		t.Fatalf("got %d (rc must be skipped, hi kept)", len(items))
	}
	if items[5].Name != "libc6" || items[5].Arch != "i386" || items[0].Source != "dpkg" {
		t.Fatalf("%+v", items[5])
	}
}

func TestDpkgArgsPassRunnerChecks(t *testing.T) {
	f := &fakeRunner{out: fixture(t, "dpkg-query.txt")}
	items, err := (&Dpkg{Run: f}).List(context.Background())
	if err != nil || len(items) != 9 {
		t.Fatal(len(items), err)
	}
	if f.calls[0].Bin != runner.DpkgQuery || !strings.HasPrefix(f.calls[0].Args[1], "-f=${Package}") {
		t.Fatalf("%+v", f.calls[0])
	}
}

func TestParseRpm(t *testing.T) {
	items := ParseRpm(fixture(t, "rpm-qa.txt"))
	if len(items) != 4 {
		t.Fatalf("got %d (gpg-pubkey must be skipped)", len(items))
	}
	if items[0].Version != "5.1.8-6.el9_1" || items[1].Version != "1:3.0.7-25.el9_3" || items[2].Publisher != "Google Inc." {
		t.Fatalf("%+v", items)
	}
}

func TestParseSystemProfiler(t *testing.T) {
	items, err := ParseSystemProfiler([]byte(fixture(t, "system_profiler.json")))
	if err != nil || len(items) != 4 {
		t.Fatal(len(items), err)
	}
	if items[1].Publisher != "Developer ID Application: Google LLC (EQHXZ8M8AV)" || items[1].Path != "/Applications/Google Chrome.app" ||
		items[1].Arch != "arm_i64" || items[3].Publisher != "" {
		t.Fatalf("%+v", items)
	}
}

func TestParseRegistry(t *testing.T) {
	items, err := ParseRegistry([]byte(fixture(t, "win-uninstall.json")))
	if err != nil || len(items) != 5 {
		t.Fatal(len(items), err)
	}
	if items[3].Name != "AnyDesk" || items[3].Scope != "user" || items[0].Path == "" {
		t.Fatalf("%+v", items)
	}
	one, err := ParseRegistry([]byte(fixture(t, "win-uninstall-single.json")))
	if err != nil || len(one) != 1 {
		t.Fatal(one, err)
	}
	if _, err := ParseRegistry([]byte("not json")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestRegistryUsesFixedEncodedScript(t *testing.T) {
	f := &fakeRunner{out: fixture(t, "win-uninstall.json")}
	if _, err := (&Registry{Run: f}).List(context.Background()); err != nil {
		t.Fatal(err)
	}
	args := f.calls[0].Args
	if args[len(args)-2] != "-EncodedCommand" {
		t.Fatalf("%q", args)
	}
	b, err := base64.StdEncoding.DecodeString(args[len(args)-1])
	if err != nil {
		t.Fatal(err)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	if string(utf16.Decode(u)) != uninstallScript {
		t.Fatal("encoded command is not the embedded script")
	}
	for _, banned := range []string{"Invoke-Expression", "Start-Process", "Remove-Item", "Set-ItemProperty", "$args"} {
		if strings.Contains(uninstallScript, banned) {
			t.Errorf("inventory script contains %q", banned)
		}
	}
}

func TestMatch(t *testing.T) {
	cases := []struct {
		p, s string
		ok   bool
	}{
		{"teamviewer", "TeamViewer", true},
		{"anydesk*", "AnyDesk", true},
		{"*chrome*", "Google Chrome", true},
		{"Microsoft Visual C++ * Redistributable*", "Microsoft Visual C++ 2015-2022 Redistributable (x86) - 14.38.33130", true},
		{"zoom", "Zoom Workplace", false},
		{"a*a", "a", false},
		{"*", "anything", true},
	}
	for _, c := range cases {
		if Match(c.p, c.s) != c.ok {
			t.Errorf("Match(%q, %q) != %v", c.p, c.s, c.ok)
		}
	}
}

type listProvider struct {
	mu    sync.Mutex
	items []Item
	err   error
	calls int
}

func (l *listProvider) Name() string     { return "list" }
func (l *listProvider) Available() error { return nil }
func (l *listProvider) List(context.Context) ([]Item, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	return append([]Item(nil), l.items...), l.err
}

func start(t *testing.T, lp *listProvider, pol string) (*Module, *moduletest.Runtime) {
	t.Helper()
	m := &Module{Providers: []Provider{lp}, FirstDelay: time.Hour}
	if err := m.ApplyPolicy(json.RawMessage(pol)); err != nil {
		t.Fatal(err)
	}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: "software"}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = m.Stop(context.Background()) })
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	return m, rt
}

func regItems(t *testing.T) []Item {
	items, err := ParseRegistry([]byte(fixture(t, "win-uninstall.json")))
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func TestBaselineThenOnlyAdditions(t *testing.T) {
	lp := &listProvider{items: regItems(t)}
	m, rt := start(t, lp, `{"deny": ["anydesk*", "teamviewer*"], "allow": ["Google Chrome", "7-Zip*", "Zoom"], "allow_publishers": ["Microsoft Corporation"]}`)
	if err := m.RunOnce(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	evs := rt.Events()
	if len(rt.Invalid()) != 0 {
		t.Fatal(rt.Invalid())
	}
	if len(evs) != 1 || evs[0].Rule.ID != "software.denied" || evs[0].Severity != events.SevHigh || evs[0].Raw["change"] != "present" {
		t.Fatalf("baseline events %+v", evs)
	}

	// Second run, nothing new: no events. Then two installs and a version bump.
	if err := m.RunOnce(context.Background(), rt); err != nil || len(rt.Events()) != 1 {
		t.Fatalf("unchanged run emitted events: %d %v", len(rt.Events()), err)
	}
	lp.mu.Lock()
	lp.items = append(lp.items,
		Item{Name: "TeamViewer", Version: "15.59", Publisher: "TeamViewer Germany GmbH", Source: "registry", Scope: "machine", Arch: "x64"},
		Item{Name: "Notepad++ (64-bit x64)", Version: "8.6", Publisher: "Notepad++ Team", Source: "registry", Scope: "machine", Arch: "x64"},
		Item{Name: "Microsoft Edge WebView2 Runtime", Version: "120", Publisher: "Microsoft Corporation", Source: "registry", Scope: "machine", Arch: "x86"})
	lp.items[0].Version = "132.0"
	lp.mu.Unlock()
	if err := m.RunOnce(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	evs = rt.Events()[1:]
	if len(evs) != 2 {
		t.Fatalf("got %d events: %+v", len(evs), evs)
	}
	got := map[string]string{}
	for _, e := range evs {
		got[e.Raw["name"].(string)] = e.Rule.ID
		if e.Raw["change"] != "added" {
			t.Fatalf("%+v", e.Raw)
		}
	}
	if got["TeamViewer"] != "software.denied" || got["Notepad++ (64-bit x64)"] != "software.unapproved" {
		t.Fatalf("%v", got)
	}
}

func TestPolicyChangeReevaluates(t *testing.T) {
	lp := &listProvider{items: regItems(t)}
	m, rt := start(t, lp, `{}`)
	_ = m.RunOnce(context.Background(), rt)
	if len(rt.Events()) != 0 {
		t.Fatal("no policy should mean no drift")
	}
	if err := m.ApplyPolicy(json.RawMessage(`{"deny": ["zoom"]}`)); err != nil {
		t.Fatal(err)
	}
	_ = m.RunOnce(context.Background(), rt)
	if evs := rt.Events(); len(evs) != 1 || evs[0].Raw["name"] != "Zoom" {
		t.Fatalf("%+v", evs)
	}
}

func TestDriftEventsCapped(t *testing.T) {
	var items []Item
	for i := 0; i < maxDriftEvents+30; i++ {
		items = append(items, Item{Name: "tool-" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26)), Source: "dpkg"})
	}
	lp := &listProvider{items: items}
	m, rt := start(t, lp, `{"allow": ["bash"]}`)
	_ = m.RunOnce(context.Background(), rt)
	evs := rt.Events()
	if len(evs) != maxDriftEvents+1 || evs[len(evs)-1].Rule.ID != "software.summary" || evs[len(evs)-1].Raw["suppressed"] != 30 {
		t.Fatalf("%d events", len(evs))
	}
}

func TestDiffItems(t *testing.T) {
	a := []Item{{Name: "x", Version: "1", Source: "dpkg"}, {Name: "y", Version: "1", Source: "dpkg"}}
	b := []Item{{Name: "x", Version: "2", Source: "dpkg"}, {Name: "z", Version: "1", Source: "dpkg"}}
	d := DiffItems(a, b)
	if len(d.Added) != 1 || d.Added[0].Name != "z" || len(d.Removed) != 1 || d.Removed[0].Name != "y" || len(d.Changed) != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestListFailureDegradesAndKeepsState(t *testing.T) {
	lp := &listProvider{items: regItems(t)}
	m, rt := start(t, lp, `{"deny": ["anydesk*"]}`)
	_ = m.RunOnce(context.Background(), rt)
	lp.mu.Lock()
	lp.err = errors.New("boom")
	lp.mu.Unlock()
	if err := m.RunOnce(context.Background(), rt); err == nil || m.Health().State != module.Degraded {
		t.Fatal("failure not reported")
	}
	s, err := loadSnapshot(rt.Dir)
	if err != nil || len(s.Items) != 5 {
		t.Fatal("state lost after failed run", err)
	}
}

func TestInvalidPolicyRejected(t *testing.T) {
	m := &Module{}
	if err := m.ApplyPolicy(json.RawMessage(`{"deny": [""]}`)); err == nil {
		t.Fatal("empty pattern accepted")
	}
	if err := m.ApplyPolicy(json.RawMessage(`{"interval_minutes": 5}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, iv := m.policy(); iv != time.Hour {
		t.Fatal(iv)
	}
}

func TestBudgetAndSchedule(t *testing.T) {
	lp := &listProvider{}
	m := &Module{Providers: []Provider{lp}, FirstDelay: time.Millisecond}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Deny: true}
	ctx, cancel := context.WithCancel(context.Background())
	_ = m.Start(ctx, rt)
	time.Sleep(50 * time.Millisecond)
	cancel()
	_ = m.Stop(context.Background())
	if lp.calls != 0 {
		t.Fatal("ran while over budget")
	}
	if m.Name() != "software" || New() == nil {
		t.Fatal()
	}
	if (&Module{Providers: []Provider{}}).Supported() == nil {
		t.Fatal("supported without provider")
	}
}
