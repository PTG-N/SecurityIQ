package prevent

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
)

func scanDeviceCmd(scope string) command.Command {
	c := scanCmd("")
	c.Type, c.Params = command.ScanDevice, map[string]string{"scope": scope}
	return c
}

// Decision 15: a quick scan covers the policy's quick paths, answers
// accepted, and completes with the totals; every per-root summary carries
// the command id and scan_kind.
func TestScanDeviceQuick(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sample.bin"), sample())
	writeFile(t, filepath.Join(dir, "clean.txt"), []byte("nothing"))
	f.apply(map[string]interface{}{"quick_schedule": map[string]interface{}{"interval": "720h", "paths": []string{dir}}})
	c := scanDeviceCmd("quick")
	res := f.m.Execute(context.Background(), c)
	if res.Status != command.Accepted {
		t.Fatalf("result = %+v", res)
	}
	waitFor(t, "completion", func() bool { return len(f.rt.Completed()) > 0 })
	done := f.rt.Completed()[0]
	if done.Status != command.Succeeded || done.CommandID != c.ID || done.Output["malicious"] != 1 || done.Output["roots_scanned"] != 1 {
		t.Fatalf("completed = %+v", done)
	}
	var summaries int
	for _, e := range eventsOf(f.rt, events.ScanResult) {
		if e.CommandID == c.ID && e.Raw["summary"] == true {
			summaries++
			if e.Raw["scan_kind"] != "quick" || e.Raw["trigger"] != "on_demand" {
				t.Fatalf("summary = %+v", e.Raw)
			}
		}
	}
	if summaries != 1 {
		t.Fatalf("summaries = %d", summaries)
	}
}

func TestScanDeviceRefusals(t *testing.T) {
	f := newFixture(t)
	// No verified sets: refused at once, nothing started.
	if res := f.m.Execute(context.Background(), scanDeviceCmd("full")); res.Status != command.Failed {
		t.Fatalf("result = %+v", res)
	}
	f.apply(nil)
	if res := f.m.Execute(context.Background(), scanDeviceCmd("everything")); res.Status != command.Failed {
		t.Fatalf("unknown scope: %+v", res)
	}
	if n := len(f.rt.Completed()); n != 0 {
		t.Fatalf("completed %d", n)
	}
}

func TestFullScanRoots(t *testing.T) {
	p := &Policy{}
	roots, depth, err := deviceScanRoots(p, "full")
	if err != nil || depth != 0 || len(roots) == 0 {
		t.Fatalf("roots = %v %d %v", roots, depth, err)
	}
	if runtime.GOOS != "windows" && roots[0] != "/" {
		t.Fatalf("roots = %v", roots)
	}
	for _, r := range roots {
		if localAbs(r) != nil {
			t.Fatalf("root %q not local", r)
		}
	}
	p.Schedule = &SchedulePolicy{Paths: []string{t.TempDir()}}
	if roots, _, _ := deviceScanRoots(p, "full"); len(roots) != 1 {
		t.Fatalf("schedule paths not used: %v", roots)
	}
}
