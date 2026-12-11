package module_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

type fake struct {
	name        string
	handles     []command.Type
	supported   error
	panicOnExec bool
	started     bool
	policy      json.RawMessage
}

func (f *fake) Name() string               { return f.name }
func (f *fake) Supported() error           { return f.supported }
func (f *fake) Stop(context.Context) error { return nil }
func (f *fake) Health() module.Health {
	return module.Health{State: module.Healthy, Since: time.Unix(0, 0)}
}
func (f *fake) Start(_ context.Context, rt module.Runtime) error {
	f.started = true
	now := time.Now().UTC()
	return rt.Emit(events.Event{ID: events.NewID(now), Type: events.AgentHealth, Severity: events.SevInfo,
		OccurredAt: now, DeviceID: rt.DeviceID(), Module: f.name})
}
func (f *fake) Handles() []command.Type { return f.handles }
func (f *fake) Execute(_ context.Context, c command.Command) command.Result {
	if f.panicOnExec {
		panic("boom")
	}
	return command.Result{Status: command.Succeeded}
}
func (f *fake) ApplyPolicy(sec json.RawMessage) error { f.policy = sec; return nil }

func quiet() *log.Logger { return log.New(io.Discard, "", 0) }

func TestRegisterRejectsDuplicatesAndUnknownCommands(t *testing.T) {
	r := module.NewRegistry(quiet())
	if err := r.Register(&fake{name: "respond", handles: []command.Type{command.TerminateProcess}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(&fake{name: "respond"}); err == nil {
		t.Error("duplicate module name accepted")
	}
	if err := r.Register(&fake{name: "other", handles: []command.Type{command.TerminateProcess}}); err == nil {
		t.Error("second owner for a command accepted")
	}
	if err := r.Register(&fake{name: "rogue", handles: []command.Type{"RUN_COMMAND"}}); err == nil {
		t.Error("command outside the catalogue accepted")
	}
}

func TestStartIsolatesUnsupportedModules(t *testing.T) {
	r := module.NewRegistry(quiet())
	ok := &fake{name: "telemetry"}
	no := &fake{name: "macos-only", supported: errors.New("needs darwin")}
	_ = r.Register(ok)
	_ = r.Register(no)
	rt := &moduletest.Runtime{}
	r.StartAll(context.Background(), func(module.Module) module.Runtime { return rt })
	if !ok.started || no.started {
		t.Fatalf("started: telemetry=%v macos-only=%v", ok.started, no.started)
	}
	h := r.HealthReport()
	if h["macos-only"].State != module.Unsupported {
		t.Errorf("macos-only state = %s", h["macos-only"].State)
	}
	if len(rt.Events()) != 1 || len(rt.Invalid()) != 0 {
		t.Errorf("events=%d invalid=%v", len(rt.Events()), rt.Invalid())
	}
}

func TestDispatchRoutesAndContainsPanics(t *testing.T) {
	r := module.NewRegistry(quiet())
	_ = r.Register(&fake{name: "respond", handles: []command.Type{command.TerminateProcess}})
	_ = r.Register(&fake{name: "patch", handles: []command.Type{command.InstallPatches}, panicOnExec: true})
	r.StartAll(context.Background(), func(module.Module) module.Runtime { return &moduletest.Runtime{} })

	res := r.Dispatch(context.Background(), command.Command{ID: "1", Type: command.TerminateProcess})
	if res.Status != command.Succeeded || res.Module != "respond" || res.CommandID != "1" {
		t.Errorf("respond result = %+v", res)
	}
	res = r.Dispatch(context.Background(), command.Command{ID: "2", Type: command.InstallPatches})
	if res.Status != command.Failed {
		t.Errorf("panicking module returned %s", res.Status)
	}
	if r.HealthReport()["patch"].State != module.Failed {
		t.Error("panicking module not marked failed")
	}
	res = r.Dispatch(context.Background(), command.Command{ID: "3", Type: command.ScanPath})
	if res.Status != command.Unsupported {
		t.Errorf("unhandled command returned %s", res.Status)
	}
}

func TestApplyPolicyRoutesSections(t *testing.T) {
	r := module.NewRegistry(quiet())
	f := &fake{name: "telemetry"}
	_ = r.Register(f)
	errs := r.ApplyPolicy(map[string]json.RawMessage{"telemetry": json.RawMessage(`{"fim":true}`)})
	if len(errs) != 0 || string(f.policy) != `{"fim":true}` {
		t.Fatalf("errs=%v policy=%s", errs, f.policy)
	}
}

type watcher struct {
	fake
	got []events.Event
}

func (w *watcher) Observes() []events.Type { return []events.Type{events.FileCreate} }
func (w *watcher) Observe(e events.Event) {
	if e.Module == "boom" {
		panic("observer bug")
	}
	w.got = append(w.got, e)
}

func TestNotifyFansOutToObservers(t *testing.T) {
	r := module.NewRegistry(quiet())
	w := &watcher{fake: fake{name: "prevent"}}
	_ = r.Register(w)
	file := func(mod string) events.Event {
		return events.Event{Type: events.FileCreate, Module: mod, File: &events.File{Path: "/x"}}
	}
	r.Notify(file("telemetry"))
	r.Notify(file("prevent")) // own event: skipped
	r.Notify(events.Event{Type: events.ProcessStart, Module: "telemetry"})
	if len(w.got) != 1 || w.got[0].Module != "telemetry" {
		t.Fatalf("observer got %+v", w.got)
	}
	r.Notify(file("boom"))
	if r.HealthReport()["prevent"].State != module.Failed {
		t.Fatal("panicking observer not marked failed")
	}
	r.Notify(file("telemetry"))
	if len(w.got) != 1 {
		t.Fatal("failed observer still receives events")
	}
}

type badWatcher struct{ fake }

func (badWatcher) Observes() []events.Type { return []events.Type{"no_such_type"} }
func (badWatcher) Observe(events.Event)    {}

func TestRegisterRejectsUnknownObservedType(t *testing.T) {
	if err := module.NewRegistry(quiet()).Register(&badWatcher{fake{name: "x"}}); err == nil {
		t.Fatal("unknown observed type accepted")
	}
}

type isoFake struct {
	fake
	status *module.IsolationStatus
	panics bool
}

func (f *isoFake) IsolationStatus() *module.IsolationStatus {
	if f.panics {
		panic("boom")
	}
	return f.status
}

func TestIsolationStatusMerges(t *testing.T) {
	r := module.NewRegistry(quiet())
	if s := r.IsolationStatus(); s != nil {
		t.Fatalf("no reporters: %+v", s)
	}
	_ = r.Register(&fake{name: "plain"})
	bad := &isoFake{fake: fake{name: "a-panics"}, panics: true}
	unknown := &isoFake{fake: fake{name: "b-unknown"}}
	_ = r.Register(bad)
	_ = r.Register(unknown)
	if s := r.IsolationStatus(); s != nil {
		t.Fatalf("panicking and unknown reporters: %+v", s)
	}
	not := &isoFake{fake: fake{name: "c-not"}, status: &module.IsolationStatus{}}
	_ = r.Register(not)
	if s := r.IsolationStatus(); s == nil || s.Isolated {
		t.Fatalf("not isolated: %+v", s)
	}
	yes := &isoFake{fake: fake{name: "d-yes"}, status: &module.IsolationStatus{Isolated: true, Method: module.IsolationWFP}}
	_ = r.Register(yes)
	if s := r.IsolationStatus(); s == nil || !s.Isolated || s.Method != "wfp" {
		t.Fatalf("isolated: %+v", s)
	}
}
