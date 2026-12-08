//go:build windows

package respond

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/sensors/etw"
)

func TestWindowsProtectedPath(t *testing.T) {
	root := etw.SystemRoot()
	for _, p := range []string{
		filepath.Join(root, "System32", "lsass.exe"),
		filepath.Join(root, "System32", "ntoskrnl.exe"),
		filepath.Join(root, "WinSxS", "x", "y.dll"),
	} {
		if windowsProtectedPath(p) == nil {
			t.Errorf("%s allowed", p)
		}
	}
	if err := windowsProtectedPath(`C:\Users\Public\evil.exe`); err != nil {
		t.Fatal(err)
	}
	if err := windowsProtectedPath(filepath.Join(root, "Temp", "evil.exe")); err != nil {
		t.Fatal(err)
	}
}

func TestNetshPathIsAbsolute(t *testing.T) {
	p := netshPath()
	if !filepath.IsAbs(p) || !strings.HasSuffix(strings.ToLower(p), `\system32\netsh.exe`) {
		t.Fatal(p)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
}

// TestTerminateVerifiesImage starts a harmless child (ping) and checks that
// a wrong name is refused and the right name terminates it.
func TestTerminateVerifiesImage(t *testing.T) {
	cmd := exec.Command(filepath.Join(etw.SystemRoot(), "System32", "PING.EXE"), "-n", "30", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	w := &winResponder{}
	pid := int64(cmd.Process.Pid)
	if err := w.Terminate(pid, "notepad.exe"); err == nil {
		t.Fatal("terminated with mismatched name")
	}
	if err := w.Terminate(pid, "PING.EXE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("process still running")
	}
}

// TestBlockProcessEnforcedByPolling blocks ping.exe and checks that a new
// ping is killed by the polling watcher and reported.
func TestBlockProcessEnforcedByPolling(t *testing.T) {
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := New()
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	c := command.Command{ID: "cmd-block-ping", Type: command.BlockProcess, Params: map[string]string{"processName": "ping.exe"}, ApprovalRef: "gate"}
	if r := m.Execute(context.Background(), c); r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	cmd := exec.Command(filepath.Join(etw.SystemRoot(), "System32", "PING.EXE"), "-n", "30", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("blocked process was not terminated")
	}
	time.Sleep(200 * time.Millisecond)
	found := false
	for _, e := range rt.Events() {
		if e.Type == events.ResponseAction && e.CommandID == c.ID && e.Raw["trigger"] == "blocklist_enforcement" {
			found = true
		}
	}
	if !found || len(rt.Invalid()) != 0 {
		t.Fatalf("enforcement event missing (invalid: %v)", rt.Invalid())
	}
	_ = m.Execute(context.Background(), command.Command{ID: "cmd-unblock", Type: command.UnblockProcess, Params: map[string]string{"processName": "ping.exe"}, ApprovalRef: "gate"})
}

// Isolation is not exercised here: it changes the CI runner's firewall.
// Run TestIsolationLive manually on a disposable VM with
// SECURITYIQ_ISOLATION_TEST=1 and an allow host reachable from it.
func TestIsolationLive(t *testing.T) {
	if os.Getenv("SECURITYIQ_ISOLATION_TEST") != "1" {
		t.Skip("set SECURITYIQ_ISOLATION_TEST=1 on a disposable, elevated VM")
	}
	fw := newNetshFirewall(t.TempDir(), runNetsh)
	allow, err := resolveAllowHosts(context.Background(), []string{"10.0.0.1"}, defaultResolver)
	if err != nil {
		t.Fatal(err)
	}
	if err := fw.Isolate(context.Background(), allow); err != nil {
		t.Fatal(err)
	}
	if err := fw.ReleaseIsolation(context.Background()); err != nil {
		t.Fatal(err)
	}
}
