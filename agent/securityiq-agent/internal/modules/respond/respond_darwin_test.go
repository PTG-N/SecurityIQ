//go:build darwin

package respond

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/module/moduletest"
)

func darwinResponderForTest(t *testing.T) Responder {
	t.Helper()
	if platformResponder == nil {
		t.Fatal("darwin responder not registered")
	}
	r, err := platformResponder(&moduletest.Runtime{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDarwinSupported(t *testing.T) {
	if err := New().Supported(); err != nil {
		t.Fatalf("respond unsupported on darwin: %v", err)
	}
}

func TestDarwinCriticalNamesAdded(t *testing.T) {
	for _, n := range []string{"launchd", "WindowServer", "loginwindow", "kernel_task", "mDNSResponder"} {
		if err := CheckTerminate(1000, n, int64(os.Getpid())); err == nil {
			t.Errorf("%s not protected", n)
		}
	}
}

func TestDarwinProtectedPath(t *testing.T) {
	for _, p := range []string{"/System/Library/CoreServices/Finder.app", "/usr/bin/curl", "/sbin/launchd", "/usr/lib/dyld"} {
		if darwinProtectedPath(p) == nil {
			t.Errorf("%s not protected", p)
		}
	}
	for _, p := range []string{"/Users/x/Downloads/evil.dmg", "/usr/local/bin/tool", "/tmp/x", "/Systemic/x"} {
		if err := darwinProtectedPath(p); err != nil {
			t.Errorf("%s refused: %v", p, err)
		}
	}
}

// Runs on a Mac: start a child, see it in Processes and Watch, refuse a
// wrong name, then kill it by its right name.
func TestDarwinResponderWatchProcessesTerminate(t *testing.T) {
	r := darwinResponderForTest(t)
	procs, err := r.Processes()
	if err != nil {
		t.Fatal(err)
	}
	self := false
	for _, p := range procs {
		if p.PID == int64(os.Getpid()) {
			self = true
		}
		if p.PID == 0 {
			t.Error("kernel_task listed")
		}
	}
	if !self {
		t.Error("own process missing from Processes()")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seen := make(chan ProcInfo, 256)
	go func() { _ = r.Watch(ctx, func(p ProcInfo) { seen <- p }) }()
	time.Sleep(300 * time.Millisecond) // baseline taken at once; be safe

	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	pid := int64(cmd.Process.Pid)
	deadline := time.After(5 * time.Second)
	found := false
	for !found {
		select {
		case p := <-seen:
			if p.PID == pid {
				found = true
				if p.Name != "sleep" || p.Path != "/bin/sleep" {
					t.Errorf("watch saw %+v", p)
				}
			}
		case <-deadline:
			t.Fatal("Watch did not report the child")
		}
	}
	if err := r.Terminate(pid, "not-sleep"); err == nil {
		t.Fatal("terminated under a wrong name")
	}
	if err := r.Terminate(pid, "sleep"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("child survived Terminate")
	}
}

func TestDarwinTerminateRefusesLaunchd(t *testing.T) {
	r := darwinResponderForTest(t)
	if err := r.Terminate(1, "launchd"); err == nil {
		t.Fatal("launchd terminated")
	}
}
