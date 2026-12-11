package respond

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

var _ module.IsolationReporter = (*Module)(nil)

// methodResponder is a fake platform responder that names its mechanism.
type methodResponder struct {
	*fakeResponder
	method string
}

func (r methodResponder) IsolationMethod() string { return r.method }

func startReporting(t *testing.T, dir string, f *fakeResponder, method string) *Module {
	t.Helper()
	if f.watchFeed == nil {
		f.watchFeed = make(chan ProcInfo, 8)
	}
	rt := &moduletest.Runtime{Dir: dir, Module: Name}
	m := newWith(func(module.Runtime) (Responder, error) { return methodResponder{f, method}, nil })
	if s := m.IsolationStatus(); s != nil {
		t.Fatalf("before Start: %+v", s)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m
}

// Isolate -> reported isolated (since, method); restart with the persisted
// record -> isolated again after the re-apply; release -> not isolated, and
// a restart after release stays not isolated.
func TestIsolationStatusFollowsPersistedRecord(t *testing.T) {
	dir := t.TempDir()
	m1 := startReporting(t, dir, &fakeResponder{}, module.IsolationNft)
	if s := m1.IsolationStatus(); s == nil || s.Isolated || s.Method != "" || !s.Since.IsZero() {
		t.Fatalf("not isolated yet: %+v", s)
	}
	if err := m1.ApplyPolicy(json.RawMessage(`{"allow_hosts":["10.1.1.1"]}`)); err != nil {
		t.Fatal(err)
	}
	before := time.Now().UTC().Add(-time.Second)
	if r := m1.Execute(context.Background(), cmd(command.IsolateEndpoint, nil)); r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	s := m1.IsolationStatus()
	if s == nil || !s.Isolated || s.Method != module.IsolationNft || s.Since.Before(before) {
		t.Fatalf("after isolate: %+v", s)
	}
	since := s.Since
	_ = m1.Stop(context.Background())

	// Restart on the same state: re-applied, still isolated since the
	// original command (not the restart).
	m2 := startReporting(t, dir, &fakeResponder{}, module.IsolationWFP)
	s = m2.IsolationStatus()
	if s == nil || !s.Isolated || s.Method != module.IsolationWFP || !s.Since.Equal(since) {
		t.Fatalf("after restart: %+v (since %v)", s, since)
	}
	if r := m2.Execute(context.Background(), cmd(command.ReleaseIsolation, nil)); r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	if s = m2.IsolationStatus(); s == nil || s.Isolated || s.Method != "" {
		t.Fatalf("after release: %+v", s)
	}
	_ = m2.Stop(context.Background())
	m3 := startReporting(t, dir, &fakeResponder{}, module.IsolationNft)
	if s = m3.IsolationStatus(); s == nil || s.Isolated {
		t.Fatalf("restart after release: %+v", s)
	}
}

// A failed re-apply keeps reporting isolated (the isolation was commanded
// and never released) but names no enforcing method; a failed isolate
// reports not isolated.
func TestIsolationStatusOnFailures(t *testing.T) {
	dir := t.TempDir()
	if err := writeIntent(dir, "cmd-iso-1", []netip.Prefix{netip.MustParsePrefix("10.1.1.1/32")}); err != nil {
		t.Fatal(err)
	}
	m := startReporting(t, dir, &fakeResponder{isoErr: errors.New("nft failed")}, module.IsolationNft)
	if s := m.IsolationStatus(); s == nil || !s.Isolated || s.Method != "" || s.Since.IsZero() {
		t.Fatalf("failed re-apply: %+v", s)
	}

	dir2 := t.TempDir()
	m2 := startReporting(t, dir2, &fakeResponder{isoErr: errors.New("nft failed")}, module.IsolationNft)
	if err := m2.ApplyPolicy(json.RawMessage(`{"allow_hosts":["10.1.1.1"]}`)); err != nil {
		t.Fatal(err)
	}
	if r := m2.Execute(context.Background(), cmd(command.IsolateEndpoint, nil)); r.Status == command.Succeeded {
		t.Fatalf("%+v", r)
	}
	if s := m2.IsolationStatus(); s == nil || s.Isolated {
		t.Fatalf("failed isolate: %+v", s)
	}
}

// A corrupt record is still "isolated" (never silently "not isolated").
func TestIsolationStatusCorruptRecord(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(intentPath(dir), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := startReporting(t, dir, &fakeResponder{}, module.IsolationPF)
	if s := m.IsolationStatus(); s == nil || !s.Isolated || s.Method != "" || !s.Since.IsZero() {
		t.Fatalf("%+v", s)
	}
}
