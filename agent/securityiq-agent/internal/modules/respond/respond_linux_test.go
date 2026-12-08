//go:build linux

package respond

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/module/moduletest"
	lx "github.com/securityiq/agent/internal/sensors/linux"
)

func linuxResponderForTest(t *testing.T) Responder {
	t.Helper()
	if platformResponder == nil {
		t.Fatal("linux responder not registered")
	}
	r, err := platformResponder(&moduletest.Runtime{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLinuxCriticalNamesAdded(t *testing.T) {
	for _, n := range []string{"systemd", "init", "kthreadd"} {
		if err := CheckTerminate(1000, n, int64(os.Getpid())); err == nil {
			t.Errorf("%s not protected", n)
		}
	}
}

func TestLinuxResponderWatchProcessesTerminate(t *testing.T) {
	r := linuxResponderForTest(t)

	procs, err := r.Processes()
	if err != nil {
		t.Fatal(err)
	}
	self := false
	for _, p := range procs {
		if p.PID == int64(os.Getpid()) {
			exe, _ := os.Executable()
			self = p.Path == exe
		}
		if p.PID == 2 {
			t.Error("kernel thread listed")
		}
	}
	if !self {
		t.Error("own process missing from Processes()")
	}

	seen := make(chan ProcInfo, 64)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Watch(ctx, func(p ProcInfo) { seen <- p })
	time.Sleep(200 * time.Millisecond)

	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer cmd.Process.Kill()
	pid := int64(cmd.Process.Pid)
	deadline := time.After(5 * time.Second)
	for found := false; !found; {
		select {
		case p := <-seen:
			found = p.PID == pid && p.Name == "sleep"
		case <-deadline:
			t.Fatal("Watch did not report sleep")
		}
	}
	if err := r.Terminate(pid, "cat"); err == nil {
		t.Fatal("terminate with wrong name succeeded")
	}
	if err := r.Terminate(pid, "sleep"); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || ws.Signal() != syscall.SIGKILL {
		t.Fatalf("not SIGKILLed: %v", err)
	}
}

func TestLinuxResponderIsolateReleaseInNetns(t *testing.T) {
	if _, err := lx.FindNFT(); err != nil {
		t.Skip(err)
	}
	r := linuxResponderForTest(t)
	ctx := context.Background()
	done := make(chan struct{})
	var skip string
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread dies with its netns
		if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
			skip = err.Error()
			return
		}
		fw := lx.Firewall{}
		if err := r.Isolate(ctx, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}); err != nil {
			t.Errorf("isolate: %v", err)
			return
		}
		if on, err := fw.Isolated(ctx); !on || err != nil {
			t.Errorf("not isolated: %v", err)
		}
		if err := r.ReleaseIsolation(ctx); err != nil {
			t.Errorf("release: %v", err)
		}
		if err := r.ReleaseIsolation(ctx); err != nil {
			t.Errorf("release when not isolated: %v", err)
		}
		if on, _ := fw.Isolated(ctx); on {
			t.Error("still isolated")
		}
	}()
	<-done
	if skip != "" {
		t.Skip("no network namespace: " + skip)
	}
}
