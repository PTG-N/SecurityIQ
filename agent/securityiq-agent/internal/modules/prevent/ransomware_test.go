package prevent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

func deployIn(t *testing.T) (*Canaries, string, string, []string) {
	t.Helper()
	state := t.TempDir()
	docs := t.TempDir()
	c, err := LoadCanaries(state)
	if err != nil {
		t.Fatal(err)
	}
	placed, err := c.Deploy([]string{docs})
	if err != nil {
		t.Fatal(err)
	}
	if len(placed) != 2 {
		t.Fatalf("placed = %v", placed)
	}
	return c, state, docs, placed
}

func TestCanaryDeployIsIdempotentAndPersistent(t *testing.T) {
	c, state, docs, placed := deployIn(t)
	again, err := c.Deploy([]string{docs})
	if err != nil || len(again) != 0 {
		t.Fatalf("second deploy placed %v, %v", again, err)
	}
	if alerts := c.Check(); len(alerts) != 0 {
		t.Fatalf("fresh canaries alerted: %v", alerts)
	}
	// Reload from StateDir: same canaries are tracked.
	c2, err := LoadCanaries(state)
	if err != nil {
		t.Fatal(err)
	}
	if got := c2.Paths(); len(got) != 2 || got[0] != placed[0] {
		t.Fatalf("reloaded = %v", got)
	}
	if !c2.IsCanary(placed[1]) || c2.IsCanary(filepath.Join(docs, "report.docx")) {
		t.Fatal("IsCanary wrong")
	}
	// One sorts first, one sorts last.
	if !strings.HasPrefix(filepath.Base(placed[0]), "!") || !strings.HasPrefix(filepath.Base(placed[1]), "~") {
		t.Fatalf("names = %v", placed)
	}
}

func TestCanaryTamper(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(t *testing.T, p string)
		kind   string
	}{
		{"modified", func(t *testing.T, p string) {
			if err := os.WriteFile(p, []byte("encrypted garbage \x00\x01\x02"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "modified"},
		{"deleted", func(t *testing.T, p string) { _ = os.Remove(p) }, "deleted"},
		{"renamed", func(t *testing.T, p string) { _ = os.Rename(p, p+".locked") }, "renamed"},
		{"replaced", func(t *testing.T, p string) {
			_ = os.Remove(p)
			_ = os.Mkdir(p, 0o755)
		}, "replaced"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, state, _, placed := deployIn(t)
			tc.tamper(t, placed[0])
			alerts := c.Check()
			if len(alerts) != 1 || alerts[0].Kind != tc.kind || alerts[0].Path != placed[0] {
				t.Fatalf("alerts = %+v", alerts)
			}
			if tc.kind == "renamed" && alerts[0].NewPath != placed[0]+".locked" {
				t.Fatalf("new path = %q", alerts[0].NewPath)
			}
			if tc.kind == "modified" && (alerts[0].NewSHA256 == "" || alerts[0].NewSHA256 == alerts[0].OldSHA256) {
				t.Fatalf("hashes = %+v", alerts[0])
			}
			// Alert once only, also after a restart.
			if again := c.Check(); len(again) != 0 {
				t.Fatalf("re-alerted: %v", again)
			}
			c2, _ := LoadCanaries(state)
			if again := c2.Check(); len(again) != 0 {
				t.Fatalf("re-alerted after reload: %v", again)
			}
		})
	}
}

func TestCanaryTouchWithoutChange(t *testing.T) {
	c, _, _, placed := deployIn(t)
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(placed[0], later, later); err != nil {
		t.Fatal(err)
	}
	if alerts := c.Check(); len(alerts) != 0 {
		t.Fatalf("touch alerted: %v", alerts)
	}
}

func TestCanaryRetire(t *testing.T) {
	c, _, docs, placed := deployIn(t)
	// The user replaced one canary with their own file: retire must not delete it.
	if err := os.WriteFile(placed[1], []byte("user data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.Retire(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(placed[0]); !os.IsNotExist(err) {
		t.Fatal("intact canary not removed")
	}
	if _, err := os.Stat(placed[1]); err != nil {
		t.Fatal("modified file was removed")
	}
	if len(c.Paths()) != 0 {
		t.Fatal("records kept")
	}
	_ = docs
}

func TestCanaryDeployBadDir(t *testing.T) {
	c, err := LoadCanaries(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Deploy([]string{filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("missing dir accepted")
	}
}

func TestEntropy(t *testing.T) {
	var counts [256]int
	for i := range counts {
		counts[i] = 4
	}
	if e := entropy(counts[:], 1024); e != 8 {
		t.Fatalf("uniform entropy = %v", e)
	}
	var one [256]int
	one['a'] = 100
	if e := entropy(one[:], 100); e != 0 {
		t.Fatalf("constant entropy = %v", e)
	}
}

func TestMassModification(t *testing.T) {
	d := NewMassModDetector(MassModConfig{Window: 10 * time.Second, Threshold: 50, Cooldown: time.Minute})
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	var alerts []*MassModAlert
	// A benign process touching the same 5 files repeatedly never alerts.
	for i := 0; i < 500; i++ {
		if a := d.Observe(FileActivity{Op: events.FileModify, Path: fmt.Sprintf("/home/u/log%d", i%5), At: t0.Add(time.Duration(i) * time.Millisecond), PID: 10, Process: "editor"}); a != nil {
			t.Fatalf("benign alerted: %+v", a)
		}
	}
	// Slow mass change (1 file / second) stays under the threshold within the window.
	for i := 0; i < 100; i++ {
		if a := d.Observe(FileActivity{Op: events.FileModify, Path: fmt.Sprintf("/home/u/slow%d", i), At: t0.Add(time.Duration(i) * time.Second), PID: 11, Process: "backup"}); a != nil {
			t.Fatalf("slow alerted: %+v", a)
		}
	}
	// Ransomware: renames with new extension, fast.
	for i := 0; i < 120; i++ {
		p := fmt.Sprintf("/home/u/doc%d.docx", i)
		if a := d.Observe(FileActivity{Op: events.FileRename, OldPath: p, Path: p + ".locked", At: t0.Add(time.Duration(i) * 10 * time.Millisecond), PID: 66, Process: "evil.exe"}); a != nil {
			alerts = append(alerts, a)
		}
	}
	if len(alerts) != 1 {
		t.Fatalf("alerts = %d (cooldown must suppress repeats)", len(alerts))
	}
	a := alerts[0]
	if a.PID != 66 || a.Distinct != 50 || a.ExtChanges != 50 || a.Renames != 50 || len(a.Sample) == 0 {
		t.Fatalf("alert = %+v", a)
	}
	// After the cooldown, continued activity alerts again.
	if a := d.Observe(FileActivity{Op: events.FileModify, Path: "/home/u/x", At: t0.Add(2 * time.Minute), PID: 66, Process: "evil.exe"}); a != nil {
		t.Fatalf("window should have expired: %+v", a)
	}
	for i := 0; i < 60; i++ {
		if a := d.Observe(FileActivity{Op: events.FileDelete, Path: fmt.Sprintf("/home/u/z%d", i), At: t0.Add(2*time.Minute + time.Duration(i)*time.Millisecond), PID: 66, Process: "evil.exe"}); a != nil {
			if a.Deletes == 0 {
				t.Fatalf("second alert = %+v", a)
			}
			return
		}
	}
	t.Fatal("no second alert after cooldown")
}

func TestMassModIgnoresNonFileEvents(t *testing.T) {
	d := NewMassModDetector(MassModConfig{Threshold: 10})
	for i := 0; i < 100; i++ {
		if a := d.Observe(FileActivity{Op: events.ProcessStart, Path: fmt.Sprint(i)}); a != nil {
			t.Fatal("non-file event counted")
		}
	}
}

func TestMassModBoundedMemory(t *testing.T) {
	d := NewMassModDetector(MassModConfig{Window: time.Hour, Threshold: 1000000})
	t0 := time.Now()
	for i := 0; i < 2*maxTrackedProcesses; i++ {
		d.Observe(FileActivity{Op: events.FileModify, Path: "/x", At: t0, PID: int64(i + 100)})
	}
	if len(d.keys) > maxTrackedProcesses {
		t.Fatalf("tracked %d processes", len(d.keys))
	}
}
