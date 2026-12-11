package respond

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func hexSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func autoDetection() module.Detection {
	return module.Detection{Name: "SIQ_Test_Marker", Severity: events.SevCritical, Module: "prevent", EventKey: "det-1"}
}

// lastAuto returns the last event, which must be a valid automatic
// response_action.
func lastAuto(t *testing.T, rt *moduletest.Runtime) events.Event {
	t.Helper()
	e := lastEvent(t, rt)
	if !e.Automatic || !strings.HasPrefix(e.CommandID, events.AutoCommandPrefix) || e.Raw["automatic"] != true ||
		e.Raw["action"] != string(command.QuarantineFile) || e.Raw["detected_by"] != "prevent" {
		t.Fatalf("not an automatic quarantine event: %+v", e)
	}
	return e
}

// Automatic quarantine uses the QUARANTINE_FILE store, reports an
// automatic response_action, and restores with RESTORE_FILE.
func TestQuarantineDetectedAndRestore(t *testing.T) {
	m, rt := setup(t, &fakeResponder{})
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "dropper.exe")
	content := []byte("MZ pretend malware")
	if err := os.WriteFile(p, content, 0o640); err != nil {
		t.Fatal(err)
	}
	h := hexSHA(content)
	id, err := m.QuarantineDetected(ctx, p, h, autoDetection())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("file still in place")
	}
	e := lastAuto(t, rt)
	if e.ResponseStatus != events.RespQuarantined || e.Severity != events.SevCritical || e.CommandID != "auto-"+id ||
		e.File == nil || e.File.Path != p || e.File.SHA256 != h || e.File.Size != int64(len(content)) ||
		e.Rule == nil || e.Rule.ID != "SIQ_Test_Marker" || e.Raw["quarantine_id"] != id ||
		e.Raw["detection"] != "SIQ_Test_Marker" || e.Raw["detection_severity"] != "critical" ||
		e.Raw["sha256"] != h || e.Raw["detection_event_key"] != "det-1" {
		t.Fatalf("event %+v raw %v", e, e.Raw)
	}
	items, _ := m.store.List()
	if len(items) != 1 || items[0].ID != id || items[0].CommandID != "auto-"+id {
		t.Fatalf("items %+v", items)
	}
	r := m.Execute(ctx, cmd(command.RestoreFile, map[string]string{"quarantineId": id}))
	if r.Status != command.Succeeded {
		t.Fatalf("restore: %+v", r)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != string(content) {
		t.Fatal("content not restored")
	}
	checkEvents(t, rt)
}

// A file changed since the scan is put back and reported, not quarantined.
func TestQuarantineDetectedRefusesChangedFile(t *testing.T) {
	m, rt := setup(t, &fakeResponder{})
	p := filepath.Join(t.TempDir(), "f.bin")
	_ = os.WriteFile(p, []byte("now different"), 0o644)
	_, err := m.QuarantineDetected(context.Background(), p, hexSHA([]byte("as scanned")), autoDetection())
	if !errors.Is(err, module.ErrQuarantineChanged) {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "now different" {
		t.Fatal("changed file not left in place")
	}
	if e := lastAuto(t, rt); e.ResponseStatus != events.RespFailed || e.Raw["error"] == nil || e.Raw["quarantine_id"] != nil {
		t.Fatalf("event %+v", e)
	}
	if items, _ := m.store.List(); len(items) != 0 {
		t.Fatalf("items %+v", items)
	}
}

// The same refusals as QUARANTINE_FILE: the agent's own state, links,
// relative and network paths, directories; and requests that are not a
// valid detection.
func TestQuarantineDetectedRefusals(t *testing.T) {
	m, rt := setup(t, &fakeResponder{})
	ctx := context.Background()
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	_ = os.WriteFile(target, []byte("x"), 0o644)
	inState := filepath.Join(rt.Dir, "blocklist.json")
	_ = os.WriteFile(inState, []byte("{}"), 0o600)
	cases := map[string]string{
		"state dir": inState,
		"directory": dir,
		"relative":  "relative/target",
		"missing":   filepath.Join(dir, "missing"),
		"dotdot":    dir + string(filepath.Separator) + ".." + string(filepath.Separator) + "target",
	}
	if runtime.GOOS == "windows" {
		cases["unc"] = `\\host\share\target`
		cases["device"] = `\\?\C:\target`
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err == nil {
		cases["link"] = link
	}
	if exe, err := os.Executable(); err == nil {
		cases["agent exe"] = exe
	}
	for name, p := range cases {
		h := hexSHA([]byte("x"))
		if id, err := m.QuarantineDetected(ctx, p, h, autoDetection()); err == nil || id != "" {
			t.Errorf("%s (%s): accepted", name, p)
			continue
		}
		if e := lastAuto(t, rt); e.ResponseStatus != events.RespFailed {
			t.Errorf("%s: event %+v", name, e)
		}
	}
	if _, err := os.Lstat(link); err == nil {
		if _, err := os.Stat(target); err != nil {
			t.Fatal("link target was moved")
		}
	}
	d := autoDetection()
	d.Severity = events.SevMedium
	if _, err := m.QuarantineDetected(ctx, target, hexSHA([]byte("x")), d); err == nil {
		t.Error("medium detection accepted")
	}
	if _, err := m.QuarantineDetected(ctx, target, "", autoDetection()); err == nil {
		t.Error("missing sha256 accepted")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("target moved by a refused request")
	}
	if items, _ := m.store.List(); len(items) != 0 {
		t.Fatalf("items %+v", items)
	}
	checkEvents(t, rt)
}

func TestQuarantineDetectedNotRunning(t *testing.T) {
	m := newWith(func(module.Runtime) (Responder, error) { return &fakeResponder{}, nil })
	if _, err := m.QuarantineDetected(context.Background(), "/tmp/x", hexSHA(nil), autoDetection()); err == nil {
		t.Fatal("accepted before Start")
	}
}
