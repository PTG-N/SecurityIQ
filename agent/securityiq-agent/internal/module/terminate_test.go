package module_test

import (
	"context"
	"errors"
	"testing"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

type fakeTerminator struct {
	fake
	got      module.Detection
	root     module.ProcessRef
	isolated int
}

func (f *fakeTerminator) TerminateTreeDetected(_ context.Context, root module.ProcessRef, d module.Detection) ([]module.TreeKill, error) {
	f.got, f.root = d, root
	return []module.TreeKill{{PID: root.PID, Name: root.Name, Outcome: module.KillTerminated}}, nil
}

func (f *fakeTerminator) IsolateDetected(_ context.Context, d module.Detection) error {
	f.got = d
	f.isolated++
	return nil
}

// Decision 17: tree termination and isolation route like the automatic
// quarantine: one provider, the caller stamped, invalid requests refused.
func TestTerminateAndIsolateRouteToTheProvider(t *testing.T) {
	r := module.NewRegistry(quiet())
	ctx := context.Background()
	d := module.Detection{Name: "ransomguard.mass_encryption", Severity: events.SevCritical, Module: "spoofed"}
	root := module.ProcessRef{PID: 4242, Name: "evil.exe", Path: `C:\Users\a\evil.exe`}
	if _, err := r.TerminateTreeDetected(ctx, "ransomguard", root, d); !errors.Is(err, module.ErrNoTerminate) {
		t.Fatalf("no provider: %v", err)
	}
	if err := r.IsolateDetected(ctx, "ransomguard", d); !errors.Is(err, module.ErrNoIsolate) {
		t.Fatalf("no provider: %v", err)
	}
	p := &fakeTerminator{fake: fake{name: "respond"}}
	if err := r.Register(p); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(&fakeTerminator{fake: fake{name: "other"}}); err == nil {
		t.Fatal("second provider accepted")
	}
	kills, err := r.TerminateTreeDetected(ctx, "ransomguard", root, d)
	if err != nil || len(kills) != 1 || p.got.Module != "ransomguard" || p.root.PID != 4242 {
		t.Fatalf("kills=%v err=%v got=%+v", kills, err, p.got)
	}
	if err := r.IsolateDetected(ctx, "ransomguard", d); err != nil || p.isolated != 1 {
		t.Fatalf("isolate: %v", err)
	}
	low := d
	low.Severity = events.SevMedium
	for name, call := range map[string]func() error{
		"self":   func() error { _, e := r.TerminateTreeDetected(ctx, "respond", root, d); return e },
		"medium": func() error { _, e := r.TerminateTreeDetected(ctx, "ransomguard", root, low); return e },
		"pid 4": func() error {
			_, e := r.TerminateTreeDetected(ctx, "ransomguard", module.ProcessRef{PID: 4, Path: "x"}, d)
			return e
		},
		"no path": func() error {
			_, e := r.TerminateTreeDetected(ctx, "ransomguard", module.ProcessRef{PID: 99}, d)
			return e
		},
		"iso self": func() error { return r.IsolateDetected(ctx, "respond", d) },
		"iso low":  func() error { return r.IsolateDetected(ctx, "ransomguard", low) },
	} {
		if call() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
