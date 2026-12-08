//go:build linux

package linux

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func startFIM(t *testing.T, cfg FIMConfig) (*FIMSensor, *moduletest.Runtime) {
	t.Helper()
	rt := &moduletest.Runtime{}
	s, err := NewFIMSensor(rt, "telemetry", cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("fim did not stop")
		}
	})
	deadline := time.Now().Add(2 * time.Second)
	for s.Watches() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return s, rt
}

func fimAction(e events.Event) string { s, _ := e.Raw["action"].(string); return s }

func TestFIMRejectsRelativePaths(t *testing.T) {
	if _, err := NewFIMSensor(&moduletest.Runtime{}, "telemetry", FIMConfig{Paths: []string{"etc/passwd"}}); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err := NewFIMSensor(&moduletest.Runtime{}, "telemetry", FIMConfig{Paths: []string{"/etc/../etc"}}); err == nil {
		t.Fatal("unclean path accepted")
	}
}

func TestFIMDirectoryCreateModifyRenameDelete(t *testing.T) {
	dir := t.TempDir()
	_, rt := startFIM(t, FIMConfig{Paths: []string{dir}, Recursive: true})

	p := filepath.Join(dir, "a.conf")
	content := []byte("listen 80\n")
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	mod := waitFor(t, rt, 3*time.Second, func(e events.Event) bool {
		return e.Type == events.FIMChange && e.File.Path == p && fimAction(e) == "modified"
	})
	if mod.File.SHA256 != hex.EncodeToString(sum[:]) || mod.File.Size != int64(len(content)) {
		t.Errorf("modify event %+v", mod.File)
	}

	// Recursive: a new subdirectory is watched automatically.
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.File != nil && e.File.Path == sub })
	inner := filepath.Join(sub, "x")
	os.WriteFile(inner, []byte("x"), 0o600)
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.File != nil && e.File.Path == inner && fimAction(e) == "modified" })

	q := filepath.Join(dir, "b.conf")
	if err := os.Rename(p, q); err != nil {
		t.Fatal(err)
	}
	ren := waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.File != nil && e.File.Path == q && fimAction(e) == "renamed" })
	if ren.File.OldPath != p {
		t.Errorf("rename old path %q", ren.File.OldPath)
	}
	os.Chmod(q, 0o644)
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool {
		return e.File != nil && e.File.Path == q && fimAction(e) == "attributes_changed"
	})
	os.Remove(q)
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.File != nil && e.File.Path == q && fimAction(e) == "deleted" })
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatal(bad)
	}
}

func TestFIMSingleFileSurvivesReplaceByRename(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sudoers")
	other := filepath.Join(dir, "unrelated")
	os.WriteFile(target, []byte("v1"), 0o600)
	_, rt := startFIM(t, FIMConfig{Paths: []string{target}})

	os.WriteFile(other, []byte("noise"), 0o600)
	// Editor-style save: write a temp file, rename over the target.
	tmp := filepath.Join(dir, ".sudoers.tmp")
	os.WriteFile(tmp, []byte("v2"), 0o600)
	os.Rename(tmp, target)
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.File != nil && e.File.Path == target && fimAction(e) == "renamed" })
	os.WriteFile(target, []byte("v3"), 0o600)
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.File != nil && e.File.Path == target && fimAction(e) == "modified" })
	for _, e := range rt.Events() {
		if e.File != nil && (e.File.Path == other || e.File.Path == tmp) {
			t.Errorf("unwatched sibling reported: %s %s", e.File.Path, fimAction(e))
		}
	}
}

func TestFIMMissingRootIsDegradedThenRecovers(t *testing.T) {
	dir := t.TempDir()
	later := filepath.Join(dir, "later")
	s, rt := startFIM(t, FIMConfig{Paths: []string{later}, RetryInterval: 100 * time.Millisecond})
	time.Sleep(50 * time.Millisecond)
	if h := s.Health(); h.State != module.Degraded {
		t.Fatalf("health %+v", h)
	}
	os.Mkdir(later, 0o700)
	deadline := time.Now().Add(3 * time.Second)
	for s.Health().State != module.Healthy && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if h := s.Health(); h.State != module.Healthy {
		t.Fatalf("did not recover: %+v", h)
	}
	f := filepath.Join(later, "f")
	os.WriteFile(f, nil, 0o600)
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.File != nil && e.File.Path == f })
}

func TestFIMWatchLimit(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 5; i++ {
		os.MkdirAll(filepath.Join(dir, "d", string(rune('a'+i))), 0o700)
	}
	s, _ := startFIM(t, FIMConfig{Paths: []string{dir}, Recursive: true, MaxWatches: 3})
	if s.Watches() > 3 {
		t.Fatalf("%d watches, cap 3", s.Watches())
	}
	if h := s.Health(); h.State != module.Degraded {
		t.Fatalf("health %+v", h)
	}
}

func TestFIMFileEventsMode(t *testing.T) {
	dir := t.TempDir()
	_, rt := startFIM(t, FIMConfig{Paths: []string{dir}, FileEvents: true})
	p := filepath.Join(dir, "f")
	os.WriteFile(p, []byte("1"), 0o600)
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.Type == events.FileCreate && e.File.Path == p })
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.Type == events.FileModify && e.File.Path == p })
	os.Rename(p, p+"2")
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.Type == events.FileRename && e.File.OldPath == p })
	os.Remove(p + "2")
	waitFor(t, rt, 3*time.Second, func(e events.Event) bool { return e.Type == events.FileDelete && e.File.Path == p+"2" })
	for _, e := range rt.Events() {
		if e.Type == events.FIMChange {
			t.Fatal("fim_change emitted in file-events mode")
		}
	}
}
