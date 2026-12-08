//go:build linux

package linux

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func startSleep(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skip("cannot run sleep:", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	// Wait until the child has exec'd sleep (comm changes from the test name).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p, _ := ReadProc(int64(cmd.Process.Pid)); p.Name == "sleep" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cmd
}

func TestKillVerifiesNameThenKills(t *testing.T) {
	cmd := startSleep(t)
	pid := int64(cmd.Process.Pid)

	if _, err := Kill(pid, "bash"); !errors.Is(err, ErrRefused) {
		t.Fatalf("wrong name not refused: %v", err)
	}
	if p, err := ReadProc(pid); err != nil || p.Name != "sleep" {
		t.Fatal("process died after a refused kill")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	res, err := Kill(pid, "sleep")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("kill method %s exited=%v", res.Method, res.Exited)
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatalf("not killed by SIGKILL: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("process still running")
	}
}

func TestKillRefusals(t *testing.T) {
	for _, pid := range []int64{-1, 0, 1, 2, 3, 4} {
		if _, err := Kill(pid, "systemd"); !errors.Is(err, ErrRefused) {
			t.Errorf("pid %d: %v", pid, err)
		}
	}
	self, _ := os.Executable()
	if _, err := Kill(int64(os.Getpid()), self); !errors.Is(err, ErrRefused) {
		t.Errorf("self: %v", err)
	}
	if _, err := Kill(999999999, "sleep"); err == nil {
		t.Error("nonexistent pid accepted")
	}
	// Kernel threads: any child of kthreadd.
	if kt, err := ReadProc(2); err == nil && kt.Name == "kthreadd" {
		pids, _ := ListPIDs()
		for _, pid := range pids {
			if p, err := ReadProc(pid); err == nil && p.PPID == 2 {
				if _, err := Kill(pid, p.Name); !errors.Is(err, ErrRefused) {
					t.Errorf("kernel thread %d (%s): %v", pid, p.Name, err)
				}
				break
			}
		}
	}
	if err := checkKillable(ProcInfo{PID: 500, PPID: 1, Name: "systemd", Exe: "/usr/lib/systemd/systemd"}, "systemd"); !errors.Is(err, ErrRefused) {
		t.Errorf("user systemd: %v", err)
	}
	if err := checkKillable(ProcInfo{PID: 500, PPID: 1, Name: "kworker/0:1", Flags: pfKthread}, "kworker/0:1"); !errors.Is(err, ErrRefused) {
		t.Errorf("PF_KTHREAD: %v", err)
	}
	if err := checkKillable(ProcInfo{PID: 500, PPID: 1, Name: "very-long-name-", Exe: "/opt/x/very-long-name-tool"}, "very-long-name-tool"); err != nil {
		t.Errorf("long exe name should match: %v", err)
	}
}

// inNewNetns runs fn on a locked OS thread moved into a fresh network
// namespace, so nft changes never touch the host. Children started from that
// thread (exec.Command) inherit the namespace.
func inNewNetns(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	var skip string
	go func() {
		defer close(done)
		runtime.LockOSThread()
		// Never unlock: the thread is discarded with its namespace when the
		// goroutine exits.
		if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
			skip = "cannot create network namespace: " + err.Error()
			return
		}
		fn()
	}()
	<-done
	if skip != "" {
		t.Skip(skip)
	}
}

func TestFirewallIsolateAndReleaseInNetns(t *testing.T) {
	if _, err := FindNFT(); err != nil {
		t.Skip(err)
	}
	ctx := context.Background()
	fw := Firewall{Dir: t.TempDir()}
	inNewNetns(t, func() {
		run := func(args ...string) string {
			bin, _ := FindNFT()
			out, err := exec.Command(bin, args...).CombinedOutput()
			if err != nil {
				t.Errorf("nft %v: %v %s", args, err, out)
			}
			return string(out)
		}
		// Someone else's table must survive isolate and release.
		run("add", "table", "inet", "other_vendor")

		if on, err := fw.Isolated(ctx); err != nil || on {
			t.Errorf("isolated before isolate: %v %v", on, err)
		}
		allow := []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("2001:db8::/48")}
		if err := fw.Isolate(ctx, allow); err != nil {
			t.Fatalf("isolate: %v", err)
		}
		if err := fw.Isolate(ctx, allow); err != nil { // idempotent
			t.Fatalf("second isolate: %v", err)
		}
		if on, err := fw.Isolated(ctx); err != nil || !on {
			t.Errorf("not isolated: %v %v", on, err)
		}
		listing := run("list", "table", "inet", IsolationTable)
		for _, want := range []string{"192.0.2.10", "2001:db8::/48", "policy drop", "udp dport 53 accept"} {
			if !strings.Contains(listing, want) {
				t.Errorf("listing lacks %q:\n%s", want, listing)
			}
		}
		if strings.Count(run("list", "tables"), IsolationTable) != 1 {
			t.Error("isolation table duplicated")
		}
		// A bad ruleset leaves the existing one untouched (atomic load).
		if err := fw.Isolate(ctx, nil); err == nil {
			t.Error("empty allow list accepted")
		}
		if on, _ := fw.Isolated(ctx); !on {
			t.Error("failed isolate removed the existing table")
		}

		if err := fw.Release(ctx); err != nil {
			t.Fatalf("release: %v", err)
		}
		if err := fw.Release(ctx); err != nil {
			t.Fatalf("second release: %v", err)
		}
		if on, _ := fw.Isolated(ctx); on {
			t.Error("still isolated after release")
		}
		if !strings.Contains(run("list", "tables"), "other_vendor") {
			t.Error("release removed another table")
		}
	})
}

func TestFirewallRefusesRelativeBinary(t *testing.T) {
	fw := Firewall{NFT: "nft"}
	if err := fw.Release(context.Background()); err == nil {
		t.Fatal("relative nft path accepted")
	}
}
