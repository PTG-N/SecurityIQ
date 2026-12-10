package respond

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
)

// TestRestoreLeftoverCopyIsAWarning: a restore that put the file back but
// could not remove the stored copy is reported as succeeded, with the
// problem in Detail and Output["warning"], never as failed.
func TestRestoreLeftoverCopyIsAWarning(t *testing.T) {
	if takeOutFile == nil || putBackFile == nil {
		t.Skip("no quarantine on this platform")
	}
	m, rt := setup(t, &fakeResponder{})
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "doc.txt")
	if err := os.WriteFile(p, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := m.Execute(ctx, cmd(command.QuarantineFile, map[string]string{"path": p}))
	if r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	id := r.Output["quarantineId"].(string)

	// The real restore, then the stored copy's name is taken by something
	// that cannot be removed (a non-empty folder), as a held file would.
	real := putBackFile
	t.Cleanup(func() { putBackFile = real })
	putBackFile = func(src, path string, o fileOrigin) error {
		if err := real(src, path, o); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(src, "held"), 0o700); err != nil {
			return err
		}
		return &storedCopyLeftError{Err: &os.PathError{Op: "remove", Path: src, Err: os.ErrPermission}}
	}
	r = m.Execute(ctx, cmd(command.RestoreFile, map[string]string{"quarantineId": id}))
	if r.Status != command.Succeeded || !strings.Contains(r.Detail, "restored, but removing the stored copy failed") ||
		r.Output["warning"] != r.Detail || r.Output["restoredPath"] != p {
		t.Fatalf("%+v", r)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "content" {
		t.Fatal("not restored")
	}
	if e := lastEvent(t, rt); e.ResponseStatus != events.RespAllowed || e.Raw["warning"] == nil {
		t.Fatalf("event %+v", e)
	}

	// When the leftover can be removed on the second try, no warning.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	putBackFile = real
	r = m.Execute(ctx, cmd(command.QuarantineFile, map[string]string{"path": p}))
	if r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	id = r.Output["quarantineId"].(string)
	putBackFile = func(src, path string, o fileOrigin) error {
		if err := real(src, path, o); err != nil {
			return err
		}
		return &storedCopyLeftError{Err: os.ErrPermission}
	}
	r = m.Execute(ctx, cmd(command.RestoreFile, map[string]string{"quarantineId": id}))
	if r.Status != command.Succeeded || r.Detail != "" || r.Output["warning"] != nil {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(filepath.Join(rt.Dir, "quarantine", id+".bin")); !os.IsNotExist(err) {
		t.Fatalf("stored copy left: %v", err)
	}
}
