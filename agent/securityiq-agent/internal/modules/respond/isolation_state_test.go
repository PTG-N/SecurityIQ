package respond

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func startOn(t *testing.T, dir string, f *fakeResponder) (*Module, *moduletest.Runtime) {
	t.Helper()
	if f.watchFeed == nil {
		f.watchFeed = make(chan ProcInfo, 8)
	}
	rt := &moduletest.Runtime{Dir: dir, Module: Name}
	m := newWith(func(module.Runtime) (Responder, error) { return f, nil })
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m, rt
}

func TestIsolationReappliedOnStart(t *testing.T) {
	dir := t.TempDir()
	f1 := &fakeResponder{}
	m1, _ := startOn(t, dir, f1)
	if err := m1.ApplyPolicy(json.RawMessage(`{"allow_hosts":["10.20.0.0/16","10.1.1.1"]}`)); err != nil {
		t.Fatal(err)
	}
	ic := cmd(command.IsolateEndpoint, nil)
	if r := m1.Execute(context.Background(), ic); r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	_ = m1.Stop(context.Background())

	// "Reboot": a new module on the same state dir, no policy yet.
	f2 := &fakeResponder{}
	m2, rt2 := startOn(t, dir, f2)
	if len(f2.isolated) != 2 || f2.isolated[0].String() != "10.1.1.1/32" {
		t.Fatalf("not re-applied: %v", f2.isolated)
	}
	evs := checkEvents(t, rt2)
	if len(evs) != 1 || evs[0].CommandID != ic.ID || evs[0].ResponseStatus != events.RespIsolated ||
		evs[0].Raw["trigger"] != "isolation_reapply" {
		t.Fatalf("%+v", evs)
	}
	if h := m2.Health(); h.State != module.Healthy {
		t.Fatalf("%+v", h)
	}
	// Release removes the record: the next start does not isolate.
	if r := m2.Execute(context.Background(), cmd(command.ReleaseIsolation, nil)); r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(intentPath(dir)); !os.IsNotExist(err) {
		t.Fatal("intent left after release")
	}
	_ = m2.Stop(context.Background())
	f3 := &fakeResponder{}
	_, rt3 := startOn(t, dir, f3)
	if f3.isolated != nil || len(rt3.Events()) != 0 {
		t.Fatal("isolated after release")
	}
}

func TestIsolationReapplyFailureIsDegradedAndReported(t *testing.T) {
	dir := t.TempDir()
	if err := writeIntent(dir, "cmd-iso-1", []netip.Prefix{netip.MustParsePrefix("10.1.1.1/32")}); err != nil {
		t.Fatal(err)
	}
	f := &fakeResponder{isoErr: errors.New("WFP and netsh both failed")}
	m, rt := startOn(t, dir, f)
	evs := checkEvents(t, rt)
	if len(evs) != 1 || evs[0].ResponseStatus != events.RespFailed || evs[0].CommandID != "cmd-iso-1" {
		t.Fatalf("%+v", evs)
	}
	if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "isolation") {
		t.Fatalf("%+v", h)
	}
	if _, err := os.Stat(intentPath(dir)); err != nil {
		t.Fatal("intent must be kept after a failed re-apply")
	}
}

func TestIsolationCorruptIntentNotGuessed(t *testing.T) {
	for _, body := range []string{"{", `{"allow":[],"command_id":"x"}`, `{"allow":["0.0.0.0/0"],"command_id":"x"}`, `{"allow":["10.0.0.1/32"]}`} {
		dir := t.TempDir()
		_ = os.WriteFile(intentPath(dir), []byte(body), 0o600)
		f := &fakeResponder{}
		m, _ := startOn(t, dir, f)
		if f.isolated != nil {
			t.Fatalf("%s: isolated with a guessed allow list", body)
		}
		if h := m.Health(); h.State != module.Degraded {
			t.Fatalf("%s: %+v", body, h)
		}
	}
}

type degradedResponder struct{ fakeResponder }

func (d *degradedResponder) IsolationHealth() (bool, string) { return true, "netsh fallback" }

func TestIsolationHealthFromResponder(t *testing.T) {
	d := &degradedResponder{}
	d.watchFeed = make(chan ProcInfo, 1)
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := newWith(func(module.Runtime) (Responder, error) { return d, nil })
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	if h := m.Health(); h.State != module.Degraded || h.Detail != "netsh fallback" {
		t.Fatalf("%+v", h)
	}
}
