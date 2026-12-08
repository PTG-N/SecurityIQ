package telemetry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func TestFIMDetectsCreateModifyDelete(t *testing.T) {
	dir := t.TempDir()
	w := filepath.Join(dir, "w")
	state := filepath.Join(dir, "state")
	for _, d := range []string{w, filepath.Join(w, "sub"), state} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	keep := filepath.Join(w, "keep.conf")
	mod := filepath.Join(w, "sub", "mod.conf")
	del := filepath.Join(w, "del.conf")
	for _, p := range []string{keep, mod, del} {
		if err := os.WriteFile(p, []byte("v1"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rt := &moduletest.Runtime{Dir: state}
	cfg := DefaultConfig().FIM
	cfg.Paths = []string{w, filepath.Join(dir, "missing")}
	f := newFIM(cfg, rt)
	evs, err := f.scan(context.Background())
	if err != nil || len(evs) != 0 {
		t.Fatalf("baseline scan: %v %v", evs, err)
	}

	// Same size, same mtime, different content: caught by the hash.
	st, _ := os.Stat(mod)
	if err := os.WriteFile(mod, []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(mod, st.ModTime(), st.ModTime())
	if err := os.Remove(del); err != nil {
		t.Fatal(err)
	}
	newf := filepath.Join(w, "new.conf")
	if err := os.WriteFile(newf, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A fresh fim instance must reload the persisted baseline.
	f2 := newFIM(cfg, rt)
	evs, err = f2.scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range evs {
		e.ID, e.DeviceID, e.Module = "x", "d", "telemetry"
		if err := e.Validate(); err != nil {
			t.Fatal(err)
		}
		got[e.File.Path] = e.Raw["change"].(string)
	}
	want := map[string]string{mod: "modified", del: "deleted", newf: "created"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for p, c := range want {
		if got[p] != c {
			t.Errorf("%s: got %q want %q", p, got[p], c)
		}
	}
	for _, e := range evs {
		if e.File.Path == newf {
			sum := sha256.Sum256([]byte("hello"))
			if e.File.SHA256 != hex.EncodeToString(sum[:]) || e.Type != events.FIMChange {
				t.Errorf("bad created event %+v", e.File)
			}
		}
	}
	// Steady state: no changes.
	if evs, _ := f2.scan(context.Background()); len(evs) != 0 {
		t.Fatalf("spurious changes: %v", evs)
	}
}

func TestFIMBudgetAbortKeepsBaseline(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 100; i++ {
		_ = os.WriteFile(filepath.Join(dir, "f"+string(rune('a'+i%26))+time.Now().Format("150405.000000000")), []byte("x"), 0o644)
	}
	rt := &moduletest.Runtime{Dir: t.TempDir()}
	cfg := DefaultConfig().FIM
	cfg.Paths = []string{dir}
	f := newFIM(cfg, rt)
	if _, err := f.scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	rt.Deny = true
	if _, err := f.scan(context.Background()); err != errBudget {
		t.Fatalf("err = %v, want budget abort", err)
	}
	rt.Deny = false
	if evs, err := f.scan(context.Background()); err != nil || len(evs) != 0 {
		t.Fatalf("after abort: %v %v", evs, err)
	}
}

func TestFIMMaxFilesTruncates(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		_ = os.WriteFile(filepath.Join(dir, n), []byte(n), 0o644)
	}
	cfg := DefaultConfig().FIM
	cfg.Paths, cfg.MaxFiles = []string{dir}, 2
	f := newFIM(cfg, &moduletest.Runtime{})
	if _, err := f.scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d, _ := f.status(); !d {
		t.Fatal("truncation must report degraded")
	}
}

func TestHashCache(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bin")
	_ = os.WriteFile(p, []byte("abc"), 0o644)
	h := NewHashCache(2, 10)
	s1, err := h.Sum(p)
	if err != nil || s1 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("%s %v", s1, err)
	}
	_ = os.WriteFile(p, []byte("0123456789abc"), 0o644)
	if _, err := h.Sum(p); err != ErrTooLarge {
		t.Fatalf("err = %v", err)
	}
}
