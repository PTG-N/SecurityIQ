package module_test

import (
	"context"
	"sync"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

type suspendable struct {
	fake
	mu        sync.Mutex
	suspended bool
	stopped   int
}

func (s *suspendable) SuspendEnforcement(on bool, _ string) error {
	s.mu.Lock()
	s.suspended = on
	s.mu.Unlock()
	return nil
}
func (s *suspendable) Stop(context.Context) error { s.stopped++; return nil }

// Lane agentctl: disabled modules are not started and answer unsupported;
// Disable stops a running module once; SuspendEnforcement reaches only
// modules that implement it; a panic is reported to OnPanic.
func TestRegistryGuardHooks(t *testing.T) {
	r := module.NewRegistry(quiet())
	off := &fake{name: "off", handles: []command.Type{command.ScanPath}}
	sus := &suspendable{fake: fake{name: "sus"}}
	boom := &fake{name: "boom", handles: []command.Type{command.TerminateProcess}, panicOnExec: true}
	for _, m := range []module.Module{off, sus, boom} {
		if err := r.Register(m); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	panics := []string{}
	r.OnPanic = func(m string) { mu.Lock(); panics = append(panics, m); mu.Unlock() }
	r.SetDisabled(map[string]string{"off": "policy", "unknown": "x"})
	rt := &moduletest.Runtime{}
	r.StartAll(context.Background(), func(module.Module) module.Runtime { return rt })
	if off.started {
		t.Fatal("disabled module started")
	}
	if h := r.HealthReport()["off"]; h.State != module.Disabled || h.Detail != "policy" {
		t.Fatalf("health %+v", h)
	}
	if res := r.Dispatch(context.Background(), command.Command{ID: "c1", Type: command.ScanPath}); res.Status != command.Unsupported {
		t.Fatalf("disabled module took a command: %+v", res)
	}
	if !r.CanSuspend("sus") || r.CanSuspend("off") || r.CanSuspend("nope") {
		t.Fatal("CanSuspend")
	}
	if err := r.SuspendEnforcement("sus", true, "safe_mode"); err != nil || !sus.suspended {
		t.Fatalf("suspend: %v %v", err, sus.suspended)
	}
	if err := r.SuspendEnforcement("off", true, "x"); err == nil {
		t.Fatal("module without the interface accepted a suspend")
	}
	if err := r.Disable(context.Background(), "sus", "policy"); err != nil {
		t.Fatal(err)
	}
	_ = r.Disable(context.Background(), "sus", "policy")
	if sus.stopped != 1 || !r.IsDisabled("sus") {
		t.Fatalf("stopped %d", sus.stopped)
	}
	r.StopAll(context.Background())
	if sus.stopped != 1 {
		t.Fatal("StopAll stopped a disabled module again")
	}
	_ = r.Dispatch(context.Background(), command.Command{ID: "c2", Type: command.TerminateProcess})
	mu.Lock()
	defer mu.Unlock()
	if len(panics) != 1 || panics[0] != "boom" {
		t.Fatalf("panics %v", panics)
	}
}
