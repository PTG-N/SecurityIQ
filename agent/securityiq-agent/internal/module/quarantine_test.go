package module_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

const testSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type fakeQuarantiner struct {
	fake
	got   module.Detection
	calls int
	panic bool
}

func (f *fakeQuarantiner) QuarantineDetected(_ context.Context, path, sha string, d module.Detection) (string, error) {
	if f.panic {
		panic("boom")
	}
	f.calls++
	f.got = d
	return "q000000000000000000000001", nil
}

func detection() module.Detection {
	return module.Detection{Name: "SIQ_Test_Marker", Severity: events.SevHigh, Module: "spoofed"}
}

func TestQuarantineRoutesToTheProvider(t *testing.T) {
	r := module.NewRegistry(quiet())
	ctx := context.Background()
	if _, err := r.QuarantineDetected(ctx, "prevent", "/tmp/x", testSHA, detection()); !errors.Is(err, module.ErrNoQuarantine) {
		t.Fatalf("no provider: err = %v", err)
	}
	q := &fakeQuarantiner{fake: fake{name: "respond"}}
	if err := r.Register(q); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(&fakeQuarantiner{fake: fake{name: "other"}}); err == nil {
		t.Fatal("second quarantine provider accepted")
	}
	id, err := r.QuarantineDetected(ctx, "prevent", "/tmp/x", testSHA, detection())
	if err != nil || id == "" || q.got.Module != "prevent" || q.got.Name != "SIQ_Test_Marker" {
		t.Fatalf("id=%q err=%v got=%+v", id, err, q.got)
	}
	// The provider cannot ask itself; invalid requests never reach it.
	bad := map[string]func() (string, error){
		"self":      func() (string, error) { return r.QuarantineDetected(ctx, "respond", "/tmp/x", testSHA, detection()) },
		"no caller": func() (string, error) { return r.QuarantineDetected(ctx, "", "/tmp/x", testSHA, detection()) },
		"upper sha": func() (string, error) {
			return r.QuarantineDetected(ctx, "prevent", "/tmp/x", strings.ToUpper(testSHA), detection())
		},
		"no sha": func() (string, error) { return r.QuarantineDetected(ctx, "prevent", "/tmp/x", "", detection()) },
		"medium": func() (string, error) {
			d := detection()
			d.Severity = events.SevMedium
			return r.QuarantineDetected(ctx, "prevent", "/tmp/x", testSHA, d)
		},
		"bad name": func() (string, error) {
			d := detection()
			d.Name = "a b"
			return r.QuarantineDetected(ctx, "prevent", "/tmp/x", testSHA, d)
		},
		"empty name": func() (string, error) {
			d := detection()
			d.Name = ""
			return r.QuarantineDetected(ctx, "prevent", "/tmp/x", testSHA, d)
		},
	}
	for name, call := range bad {
		if id, err := call(); err == nil || id != "" {
			t.Errorf("%s: accepted (id %q)", name, id)
		}
	}
	if q.calls != 1 {
		t.Fatalf("provider called %d times, want 1", q.calls)
	}
	q.panic = true
	if _, err := r.QuarantineDetected(ctx, "prevent", "/tmp/x", testSHA, detection()); err == nil {
		t.Fatal("panicking provider must fail")
	}
}

func TestQuarantineRefusedWhenProviderNotRunning(t *testing.T) {
	r := module.NewRegistry(quiet())
	q := &fakeQuarantiner{fake: fake{name: "respond", supported: errors.New("no")}}
	if err := r.Register(q); err != nil {
		t.Fatal(err)
	}
	r.StartAll(context.Background(), func(module.Module) module.Runtime { return &moduletest.Runtime{} })
	if _, err := r.QuarantineDetected(context.Background(), "prevent", "/tmp/x", testSHA, detection()); !errors.Is(err, module.ErrNoQuarantine) || q.calls != 0 {
		t.Fatalf("err = %v, calls = %d", err, q.calls)
	}
}

func TestModuletestQuarantineFailsClosed(t *testing.T) {
	rt := &moduletest.Runtime{Module: "prevent"}
	if _, err := rt.QuarantineDetected(context.Background(), "/tmp/x", testSHA, detection()); !errors.Is(err, module.ErrNoQuarantine) {
		t.Fatalf("err = %v", err)
	}
	q := &fakeQuarantiner{fake: fake{name: "respond"}}
	rt.Quarantine = q
	if _, err := rt.QuarantineDetected(context.Background(), "/tmp/x", testSHA, detection()); err != nil || q.got.Module != "prevent" {
		t.Fatalf("err = %v, got %+v", err, q.got)
	}
}
