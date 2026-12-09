//go:build darwin

package telemetry

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/sensors/esf"
)

type noParents struct{}

func (noParents) Lookup(int64) (esf.ProcInfo, bool) { return esf.ProcInfo{}, false }

func TestDarwinSupported(t *testing.T) {
	if err := New().Supported(); err != nil {
		t.Fatalf("telemetry unsupported on darwin: %v", err)
	}
}

func TestDarwinProcessEventValidAndRedacted(t *testing.T) {
	p := esf.ProcInfo{PID: 42, PPID: 1, UID: 0, Name: "curl", Exe: "/usr/bin/curl",
		Args: []string{"curl", "--password=hunter2", "https://x.test"}, Start: time.Now()}
	ev := processEvent(events.ProcessStart, p, noParents{}, &userCache{names: map[int64]string{}},
		func(string) (string, string) { return strings.Repeat("ab", 32), "" })
	ev.ID, ev.DeviceID, ev.Hostname, ev.Module = events.NewID(time.Now()), "dev", "host", Name
	if err := ev.Validate(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ev.Process.CmdLine, "hunter2") {
		t.Fatalf("secret in command line: %s", ev.Process.CmdLine)
	}
	if ev.User != "root" {
		t.Errorf("user %q", ev.User)
	}
}

func TestDarwinFileEventsValid(t *testing.T) {
	for _, c := range []esf.Change{
		{Kind: esf.Created, Path: "/tmp/a"}, {Kind: esf.Modified, Path: "/tmp/a"},
		{Kind: esf.Deleted, Path: "/tmp/a"}, {Kind: esf.Renamed, Path: "/tmp/b", OldPath: "/tmp/a"},
	} {
		ev := fileEvent(c, func(string) string { return "" })
		ev.ID, ev.DeviceID, ev.Hostname, ev.Module = events.NewID(time.Now()), "dev", "host", Name
		if err := ev.Validate(); err != nil {
			t.Errorf("%s: %v", c.Kind, err)
		}
	}
}

// Runs on a Mac: the whole module sees a child process start and exit and
// a file created in a watched directory.
func TestDarwinModuleLive(t *testing.T) {
	dir := t.TempDir()
	watched, _ := filepath.EvalSymlinks(dir) // /var -> /private/var
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := New()
	pol, _ := json.Marshal(map[string]interface{}{
		"enabled":               true,
		"event_types":           []string{"process_start", "process_exit", "file_create", "file_delete"},
		"poll_interval_seconds": 1,
		"fim":                   map[string]interface{}{"paths": []string{watched}},
	})
	if err := m.ApplyPolicy(pol); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	time.Sleep(1500 * time.Millisecond)
	cmd := exec.Command("/bin/sleep", "3")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := int64(cmd.Process.Pid)
	if err := os.WriteFile(filepath.Join(watched, "new.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	var start, exit, file bool
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !(start && exit && file) {
		time.Sleep(200 * time.Millisecond)
		for _, e := range rt.Events() {
			switch {
			case e.Type == events.ProcessStart && e.Process.PID == pid:
				start = e.Process.Path == "/bin/sleep" && e.Process.CmdLine == "/bin/sleep 3"
			case e.Type == events.ProcessExit && e.Process.PID == pid:
				exit = true
			case e.Type == events.FileCreate && e.File.Path == filepath.Join(watched, "new.txt"):
				file = true
			}
		}
	}
	if !start || !exit || !file {
		t.Fatalf("start=%v exit=%v file=%v; events=%d invalid=%v", start, exit, file, len(rt.Events()), rt.Invalid())
	}
	// Everything this policy asks for is collected, so nothing is missing.
	if h := m.Health(); h.State != "healthy" {
		t.Errorf("health %+v: want healthy", h)
	}
}

// Runs on a Mac: a TCP listener opened by the test process is reported as
// network_listen with this process as owner; dns_query makes the module
// degraded and is named.
func TestDarwinModuleNetworkListen(t *testing.T) {
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := New()
	pol, _ := json.Marshal(map[string]interface{}{
		"enabled":     true,
		"event_types": []string{"network_listen", "network_connect", "dns_query", "logon", "logoff"},
	})
	if err := m.ApplyPolicy(pol); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	var found bool
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !found {
		time.Sleep(200 * time.Millisecond)
		for _, e := range rt.Events() {
			if e.Type == events.NetListen && e.Network.SrcPort == port && e.Network.Protocol == "tcp" {
				found = e.Process != nil && e.Process.PID == int64(os.Getpid())
			}
		}
	}
	if !found {
		t.Fatalf("no network_listen for port %d owned by pid %d; events=%d invalid=%v", port, os.Getpid(), len(rt.Events()), rt.Invalid())
	}
	h := m.Health()
	if h.State != "degraded" || !strings.Contains(h.Detail, "dns_query") || strings.Contains(h.Detail, "network:") || strings.Contains(h.Detail, "logon:") {
		t.Errorf("health %+v: want degraded naming only dns_query", h)
	}
}

// Runs on a Mac: the live utmpx parses (signature present).
func TestDarwinUtmpxParses(t *testing.T) {
	b, err := os.ReadFile(esf.UtmpxPath)
	if err != nil {
		t.Skip(err)
	}
	recs, err := esf.ParseUtmpx(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d utmpx records", len(recs))
}
