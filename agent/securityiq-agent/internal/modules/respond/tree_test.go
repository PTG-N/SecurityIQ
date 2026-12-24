package respond

import (
	"context"
	"testing"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Decision 17: the tree is stopped root first, descendants by parent pid;
// critical processes and the agent are refused; a wrong image refuses all;
// every process gets an automatic TERMINATE_PROCESS response_action.
func TestTerminateTreeDetected(t *testing.T) {
	f := &fakeResponder{procs: []ProcInfo{
		{PID: 100, PPID: 1, Name: "explorer.exe", Path: `C:\Windows\explorer.exe`},
		{PID: 200, PPID: 100, Name: "evil.exe", Path: `C:\Users\a\evil.exe`},
		{PID: 201, PPID: 200, Name: "evil.exe", Path: `C:\Users\a\evil.exe`},
		{PID: 202, PPID: 200, Name: "cmd.exe", Path: `C:\Windows\System32\cmd.exe`},
		{PID: 300, PPID: 202, Name: "vssadmin.exe", Path: `C:\Windows\System32\vssadmin.exe`},
		{PID: 301, PPID: 202, Name: "csrss.exe", Path: `C:\Windows\System32\csrss.exe`},
		{PID: 400, PPID: 1, Name: "notepad.exe"},
	}}
	m, rt := setup(t, f)
	d := module.Detection{Name: "ransomguard.mass_encryption", Severity: events.SevCritical, Module: "ransomguard", EventKey: "k1"}
	kills, err := m.TerminateTreeDetected(context.Background(), module.ProcessRef{PID: 200, Name: "evil.exe", Path: `C:\Users\a\evil.exe`}, d)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]string{}
	for _, k := range kills {
		got[k.PID] = k.Outcome
	}
	want := map[int64]string{200: "terminated", 201: "terminated", 202: "terminated", 300: "terminated", 301: "refused"}
	if len(got) != len(want) {
		t.Fatalf("kills %+v", kills)
	}
	for pid, o := range want {
		if got[pid] != o {
			t.Errorf("pid %d: %s, want %s", pid, got[pid], o)
		}
	}
	if kills[0].PID != 200 {
		t.Fatalf("root not first: %+v", kills)
	}
	n := 0
	for _, e := range rt.Events() {
		if e.Type == events.ResponseAction && e.Automatic && e.Raw["action"] == "TERMINATE_PROCESS" && e.Raw["detected_by"] == "ransomguard" {
			n++
		}
	}
	if n != 5 {
		t.Fatalf("%d automatic response_action events, want 5", n)
	}
	// A pid that now runs another image is refused, nothing killed.
	before := len(f.killed)
	if _, err := m.TerminateTreeDetected(context.Background(), module.ProcessRef{PID: 400, Name: "notepad.exe", Path: `C:\x\other.exe`}, d); err == nil {
		t.Fatal("wrong image accepted")
	}
	if len(f.killed) != before {
		t.Fatal("something was killed")
	}
	// Gone.
	k, err := m.TerminateTreeDetected(context.Background(), module.ProcessRef{PID: 999999, Name: "x.exe", Path: `C:\x.exe`}, d)
	if err != nil || len(k) != 1 || k[0].Outcome != module.KillGone {
		t.Fatalf("gone: %+v %v", k, err)
	}
}

func TestTreeOfSkipsOlderChildrenOfAReusedPid(t *testing.T) {
	procs := []ProcInfo{{PID: 10, PPID: 1}, {PID: 11, PPID: 10}, {PID: 12, PPID: 10}}
	start := map[int64]int64{10: 100, 11: 50, 12: 150}
	tree := treeOf(procs, procs[0], func(p int64) int64 { return start[p] })
	if len(tree) != 2 || tree[1].PID != 12 {
		t.Fatalf("tree %+v", tree)
	}
}

func TestIsolateDetected(t *testing.T) {
	f := &fakeResponder{}
	m, rt := setup(t, f)
	if err := m.ApplyPolicy([]byte(`{"allow_hosts": ["cp.example.com"]}`)); err != nil {
		t.Fatal(err)
	}
	d := module.Detection{Name: "ransomguard.mass_encryption", Severity: events.SevCritical, Module: "ransomguard"}
	if err := m.IsolateDetected(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	ok := false
	for _, e := range rt.Events() {
		if e.Type == events.ResponseAction && e.Automatic && e.Raw["action"] == "ISOLATE_ENDPOINT" && e.ResponseStatus == events.RespIsolated {
			ok = true
		}
	}
	if !ok || f.isolated == nil {
		t.Fatalf("no automatic isolation: %+v", rt.Events())
	}
}
