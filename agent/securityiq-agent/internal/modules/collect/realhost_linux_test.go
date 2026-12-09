//go:build linux

package collect

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
)

// These tests run the real Linux collectors on the build host. They only
// read; the only processes they may start are the two fixed invocations
// (systemctl list-units, rpm -qa).

func realEnv() *env { return &env{runner: execRunner{}, limit: 5000} }

func TestRealLinuxCollectors(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	for _, id := range append(SupportedQueries(), sectionOnly...) {
		fn, ok := collectors()[id]
		if !ok {
			continue
		}
		t.Run(id, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			start := time.Now()
			rows, err := safeCollect(ctx, realEnv(), fn)
			capped, _ := capRows(rows, 5000, 8<<20)
			b, _ := json.Marshal(capped)
			t.Logf("%d rows, %d bytes, %s, err=%v", len(rows), len(b), time.Since(start).Round(time.Millisecond), err)
			if err != nil && err.Error() == "collector panicked" {
				t.Fatal(err)
			}
		})
	}
}

func TestRealProcessesIncludeThisTest(t *testing.T) {
	rows, err := linuxProcesses(context.Background(), realEnv())
	if err != nil {
		t.Fatal(err)
	}
	self := int64(os.Getpid())
	exe, _ := os.Executable()
	for _, r := range rows {
		if r["pid"] == self {
			if r["path"] != exe {
				t.Errorf("path %v, want %s", r["path"], exe)
			}
			return
		}
	}
	t.Fatalf("own pid %d not among %d processes", self, len(rows))
}

func TestRealProcessHashes(t *testing.T) {
	rows, err := linuxProcessHashes(context.Background(), realEnv())
	if err != nil {
		t.Fatal(err)
	}
	self := int64(os.Getpid())
	exe, _ := os.Executable()
	want, _, err := hashFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r["pid"] == self {
			if r["sha256"] != want {
				t.Fatalf("sha256 %v, want %s", r["sha256"], want)
			}
			return
		}
	}
	t.Fatal("own process not hashed")
}

func TestRealUsersAndAdmins(t *testing.T) {
	users, err := linuxUsers(context.Background(), realEnv())
	if err != nil || len(users) == 0 {
		t.Fatalf("%d users, %v", len(users), err)
	}
	admins, err := linuxLocalAdmins(context.Background(), realEnv())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range admins {
		if a["username"] == "root" && a["group"] == "uid0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("root not reported as admin: %v", admins)
	}
}

func TestRealListeningSocketOwner(t *testing.T) {
	// Open a listener and expect to find it with this process as owner,
	// where the kernel exposes /proc/net (not every sandbox does).
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	rows, err := linuxSockets(context.Background(), realEnv(), true)
	if err != nil {
		t.Skip(err)
	}
	port := int64(l.Addr().(*net.TCPAddr).Port)
	for _, r := range rows {
		if r["port"] == port && r["protocol"] == "tcp" {
			if r["pid"] != int64(os.Getpid()) {
				t.Logf("listener found, owner %v (fd scan may be restricted)", r["pid"])
			}
			return
		}
	}
	t.Skipf("listener on %d not visible in /proc/net (sandboxed kernel)", port)
}

// End to end through Execute with the real collectors and runner.
func TestRealModuleQueryAndArtefact(t *testing.T) {
	m, rt := newTestModule(t, nil)
	m.Collectors = nil
	m.Runner = execRunner{}
	r := m.Execute(context.Background(), query("processes"))
	if r.Status != command.Succeeded || r.Output["row_count"].(int) == 0 {
		t.Fatalf("%s %s", r.Status, r.Detail)
	}
	raw, _ := json.Marshal(r.Output)
	if len(raw) > 64<<10 {
		t.Fatalf("output %d bytes", len(raw))
	}
	c := artefact("triage")
	if r := m.Execute(context.Background(), c); r.Status != command.Accepted {
		t.Fatalf("%s %s", r.Status, r.Detail)
	}
	done := waitCompletedWithin(t, rt, 1, 3*time.Minute)[0]
	if done.Status != command.Succeeded {
		t.Fatalf("%s %s", done.Status, done.Detail)
	}
	t.Logf("triage: %s", done.Detail)
	for _, s := range done.Output["sections"].([]interface{}) {
		t.Logf("  %v", s)
	}
	if r := m.Execute(context.Background(), artefact("windows_event_logs")); r.Status != command.Unsupported {
		t.Fatalf("windows_event_logs on linux: %s", r.Status)
	}
}

func waitCompletedWithin(t *testing.T, rt interface {
	Completed() []command.Result
}, n int, d time.Duration) []command.Result {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if c := rt.Completed(); len(c) >= n {
			return c
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no completion")
	return nil
}
