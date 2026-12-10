//go:build linux

package respond

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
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

// fakeNFT installs an nft stand-in that appends every ruleset it is given
// with -f to <dir>/applied.nft, so a test sees exactly what the real
// responder would load into the kernel.
func fakeNFT(t *testing.T) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "applied.nft")
	script := "#!/bin/sh\n[ \"$1\" = \"-f\" ] || exit 2\ncat \"$2\" >> '" + logPath + "'\necho '#--' >> '" + logPath + "'\n"
	bin := filepath.Join(dir, "nft")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	old := nftOverride
	nftOverride = bin
	t.Cleanup(func() { nftOverride = old })
	return logPath
}

func appliedRulesets(t *testing.T, logPath string) []string {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(string(raw), "#--\n")
	return parts[:len(parts)-1]
}

func startLinux(t *testing.T, dir string) (*Module, *moduletest.Runtime) {
	t.Helper()
	rt := &moduletest.Runtime{Dir: dir, Module: Name}
	m := New()
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m, rt
}

// TestLinuxIsolationSurvivesReboot runs the real Linux responder (with nft
// replaced by a recorder): ISOLATE_ENDPOINT loads the table; after a
// "reboot" (kernel rules gone, new agent process on the same state dir) the
// module re-loads the same table at Start, reports it against the original
// command, and RELEASE_ISOLATION ends it for good.
func TestLinuxIsolationSurvivesReboot(t *testing.T) {
	log := fakeNFT(t)
	dir := t.TempDir()

	m1, _ := startLinux(t, dir)
	if err := m1.ApplyPolicy(json.RawMessage(`{"allow_hosts":["192.0.2.10","2001:db8::7"]}`)); err != nil {
		t.Fatal(err)
	}
	ic := cmd(command.IsolateEndpoint, nil)
	if r := m1.Execute(context.Background(), ic); r.Status != command.Succeeded {
		t.Fatalf("isolate: %+v", r)
	}
	_ = m1.Stop(context.Background())
	first := appliedRulesets(t, log)
	if len(first) != 1 || !strings.Contains(first[0], "192.0.2.10") || !strings.Contains(first[0], "2001:db8::7") {
		t.Fatalf("isolation ruleset: %q", first)
	}

	// Reboot: the kernel table is gone; a new process starts with no policy.
	m2, rt2 := startLinux(t, dir)
	applied := appliedRulesets(t, log)
	if len(applied) != 2 || applied[1] != applied[0] {
		t.Fatalf("isolation not re-applied identically at start-up:\n%q", applied)
	}
	evs := checkEvents(t, rt2)
	if len(evs) != 1 || evs[0].CommandID != ic.ID || evs[0].ResponseStatus != events.RespIsolated ||
		evs[0].Raw["trigger"] != "isolation_reapply" {
		t.Fatalf("re-apply event: %+v", evs)
	}
	if h := m2.Health(); h.State != module.Healthy {
		t.Fatalf("health after re-apply: %+v", h)
	}

	if r := m2.Execute(context.Background(), cmd(command.ReleaseIsolation, nil)); r.Status != command.Succeeded {
		t.Fatalf("release: %+v", r)
	}
	_ = m2.Stop(context.Background())
	applied = appliedRulesets(t, log)
	if len(applied) != 3 || !strings.Contains(applied[2], "delete table inet "+lx.IsolationTable) ||
		strings.Contains(applied[2], "policy drop") {
		t.Fatalf("release ruleset: %q", applied[len(applied)-1])
	}

	// Next boot: released, so nothing is loaded and nothing reported.
	_, rt3 := startLinux(t, dir)
	if n := len(appliedRulesets(t, log)); n != 3 || len(rt3.Events()) != 0 {
		t.Fatalf("isolation re-applied after release: %d rulesets, %d events", n, len(rt3.Events()))
	}
}

// TestLinuxIsolationReapplyFailureKeepsIntent: if nft fails at start-up
// (e.g. nftables missing after an OS change) the module is degraded, the
// failure is reported against the original command, and the intent is kept
// so the next start tries again.
func TestLinuxIsolationReapplyFailureKeepsIntent(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(t.TempDir(), "nft")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'Error: Could not process rule' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := nftOverride
	nftOverride = bin
	t.Cleanup(func() { nftOverride = old })
	if err := writeIntent(dir, "cmd-iso-7", []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}); err != nil {
		t.Fatal(err)
	}
	m, rt := startLinux(t, dir)
	evs := checkEvents(t, rt)
	if len(evs) != 1 || evs[0].CommandID != "cmd-iso-7" || evs[0].ResponseStatus != events.RespFailed {
		t.Fatalf("%+v", evs)
	}
	if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "nft") {
		t.Fatalf("%+v", h)
	}
	if _, err := os.Stat(intentPath(dir)); err != nil {
		t.Fatal("intent dropped after a failed re-apply")
	}
}

// TestLinuxIsolationScope (SR2-04): respond.isolation maps to the nftables
// scope; the defaults limit allow hosts to the agent's uid and DNS to the
// agent and systemd-resolved.
func TestLinuxIsolationScope(t *testing.T) {
	old := resolvedUID
	resolvedUID = func() (uint32, bool) { return 991, true }
	defer func() { resolvedUID = old }()
	s := linuxScope(DefaultIsolationOptions(), 0)
	if len(s.HostUIDs) != 1 || s.HostUIDs[0] != 0 || len(s.DNSUIDs) != 2 || s.DNSUIDs[1] != 991 || s.NoDNS || s.NoDHCP {
		t.Fatalf("default scope %+v", s)
	}
	o := IsolationOptions{AllowHostsAnyProcess: true, DNSDHCPAnyProcess: true}
	if s := linuxScope(o, 0); len(s.HostUIDs) != 0 || len(s.DNSUIDs) != 0 || !s.NoDNS || !s.NoDHCP {
		t.Fatalf("open scope %+v", s)
	}
	resolvedUID = func() (uint32, bool) { return 0, false }
	if s := linuxScope(DefaultIsolationOptions(), 0); len(s.DNSUIDs) != 1 {
		t.Fatalf("no resolved account: %+v", s)
	}
}
