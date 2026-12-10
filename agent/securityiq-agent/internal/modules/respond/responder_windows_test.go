//go:build windows

package respond

// Windows tests. Safety rules (docs/agent/proposals/windows-test-guide.md):
//
//   - Safe on a developer's own PC, elevated or not: nothing here kills a
//     process the test did not start, and block-list tests match only a
//     uniquely named copy of this test binary (never ping.exe or any other
//     name that might be running on the machine).
//   - Tests that change the firewall run only with
//     SECURITYIQ_ISOLATION_TEST=1, on a disposable VM, and skip cleanly
//     when not elevated.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/sensors/etw"
	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

// TestHelperSleep is not a real test: it is the body of the child process
// the other tests start (a copy of this test binary under a unique name).
func TestHelperSleep(t *testing.T) {
	if os.Getenv("SECURITYIQ_TEST_HELPER") != "sleep" {
		t.Skip("helper process body; runs only as a child of another test")
	}
	time.Sleep(60 * time.Second)
	os.Exit(0)
}

// helper is a running child process started by a test.
type helper struct {
	cmd  *exec.Cmd
	name string // unique image name, e.g. siqtest-123-456.exe
	done chan struct{}
}

// exited waits up to d for the helper to exit.
func (h *helper) exited(d time.Duration) bool {
	select {
	case <-h.done:
		return true
	case <-time.After(d):
		return false
	}
}

// copyHelper copies this test binary to a unique name in a temp dir.
func copyHelper(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("siqtest-%d-%d.exe", os.Getpid(), time.Now().UnixNano()%1_000_000_000)
	dst := filepath.Join(t.TempDir(), name)
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	_, cpErr := io.Copy(out, in)
	if err := out.Close(); err != nil || cpErr != nil {
		t.Fatal(err, cpErr)
	}
	return dst
}

// runHelper starts the helper image at path sleeping; it is killed (if
// still alive) when the test ends, before its temp dir is removed.
func runHelper(t *testing.T, path string) *helper {
	t.Helper()
	cmd := exec.Command(path, "-test.run=^TestHelperSleep$")
	cmd.Env = append(os.Environ(), "SECURITYIQ_TEST_HELPER=sleep")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &helper{cmd: cmd, name: filepath.Base(path), done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(h.done) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		h.exited(10 * time.Second)
	})
	return h
}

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

// TestTerminateVerifiesImage starts its own helper and checks that a wrong
// name is refused and the right name terminates it.
func TestTerminateVerifiesImage(t *testing.T) {
	h := runHelper(t, copyHelper(t))
	w := &winResponder{}
	pid := int64(h.cmd.Process.Pid)
	if err := w.Terminate(pid, "notepad.exe"); err == nil {
		t.Fatal("terminated with mismatched name")
	}
	if err := w.Terminate(pid, strings.ToUpper(h.name)); err != nil {
		t.Fatal(err)
	}
	if !h.exited(10 * time.Second) {
		t.Fatal("process still running")
	}
}

// TestBlockProcessEnforcedByPolling blocks the helper's unique name: the
// running instance must be swept by the BLOCK command, and a new instance
// started afterwards must be killed by enforcement and reported.
// Unelevated (and in this test generally) no ETW sensor publishes, so this
// exercises the Toolhelp polling watcher.
func TestBlockProcessEnforcedByPolling(t *testing.T) {
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := New()
	if err := m.ApplyPolicy(json.RawMessage(`{"enforce_blocklist":true}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	img := copyHelper(t)
	first := runHelper(t, img)
	c := command.Command{ID: "cmd-block-helper", Type: command.BlockProcess,
		Params: map[string]string{"processName": first.name}, ApprovalRef: "gate"}
	r := m.Execute(context.Background(), c)
	if r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	if !first.exited(10*time.Second) || r.Output["terminated"] != 1 {
		t.Fatalf("sweep did not terminate the running helper: %+v", r.Output)
	}
	second := runHelper(t, img)
	if !second.exited(15 * time.Second) {
		t.Fatalf("blocked process was not terminated; health %+v", m.Health())
	}
	time.Sleep(200 * time.Millisecond)
	found := false
	for _, e := range rt.Events() {
		if e.Type == events.ResponseAction && e.CommandID == c.ID && e.Raw["trigger"] == "blocklist_enforcement" &&
			e.Process != nil && e.Process.PID == int64(second.cmd.Process.Pid) {
			found = true
		}
	}
	if !found || len(rt.Invalid()) != 0 {
		t.Fatalf("enforcement event missing (invalid: %v)", rt.Invalid())
	}
	_ = m.Execute(context.Background(), command.Command{ID: "cmd-unblock", Type: command.UnblockProcess,
		Params: map[string]string{"processName": first.name}, ApprovalRef: "gate"})
}

// TestBlockProcessNotEnforcedByDefault: with no respond policy a block
// entry is only recorded; the helper keeps running.
func TestBlockProcessNotEnforcedByDefault(t *testing.T) {
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := New()
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	h := runHelper(t, copyHelper(t))
	r := m.Execute(context.Background(), command.Command{ID: "cmd-block-default", Type: command.BlockProcess,
		Params: map[string]string{"processName": h.name}, ApprovalRef: "gate"})
	if r.Status != command.Succeeded || r.Output["terminated"] != 0 {
		t.Fatalf("%+v", r)
	}
	if h.exited(4 * time.Second) {
		t.Fatal("helper was terminated with enforcement off")
	}
}

// TestQuarantineStoreDACL checks the protected DACL on the store, on a
// stored file, and that a restored file inherits again.
func TestQuarantineStoreDACL(t *testing.T) {
	dir := t.TempDir()
	q, err := newQuarantineStore(dir, 1<<20)
	if err != nil || q.protectErr != nil {
		t.Fatal(err, q.protectErr)
	}
	check := func(p string) {
		t.Helper()
		s, err := daclSDDL(p)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(s, "D:P") || !strings.Contains(s, ";;;SY)") || !strings.Contains(s, ";;;BA)") {
			t.Fatalf("%s: DACL %s", p, s)
		}
		for _, broad := range []string{";;;WD)", ";;;BU)", ";;;AU)", ";;;IU)"} {
			if strings.Contains(s, broad) {
				t.Fatalf("%s: DACL grants %s: %s", p, broad, s)
			}
		}
	}
	check(q.dir)
	src := filepath.Join(t.TempDir(), "evil.bin")
	if err := os.WriteFile(src, []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	item, err := q.Quarantine(src, "", "cmd-q", nil)
	if err != nil {
		t.Fatal(err)
	}
	check(q.binPath(item.ID))
	if _, err := q.Restore(item.ID); err != nil {
		t.Fatal(err)
	}
	s, err := daclSDDL(src)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(s, "D:P") {
		t.Fatalf("restored file still has the protected quarantine DACL: %s", s)
	}
}

// TestWFPEngineReadOnly opens the filter engine and looks up a random key:
// read-only, safe anywhere. Skips when the engine refuses an unelevated
// caller.
func TestWFPEngineReadOnly(t *testing.T) {
	eng, err := openWFPEngine()
	if err != nil {
		t.Skipf("WFP engine not available here: %v", err)
	}
	defer eng.Close()
	k, _ := newWFPKey()
	ok, err := eng.FilterExists(k)
	if err != nil {
		t.Skipf("FwpmFilterGetByKey0 refused (not elevated?): %v", err)
	}
	if ok {
		t.Fatal("random key exists")
	}
	res, err := systemDNSResolvers()
	t.Logf("configured DNS resolvers: %v (%v)", res, err)
}

// liveIsolationAllow returns the allow list for the live tests: the
// SECURITYIQ_ISOLATION_ALLOW host/IP (default 10.0.0.1).
func liveIsolationAllow(t *testing.T) []netip.Prefix {
	host := os.Getenv("SECURITYIQ_ISOLATION_ALLOW")
	if host == "" {
		host = "10.0.0.1"
	}
	allow, err := resolveAllowHosts(context.Background(), []string{host}, defaultResolver)
	if err != nil {
		t.Fatal(err)
	}
	return allow
}

func requireIsolationVM(t *testing.T) {
	t.Helper()
	if os.Getenv("SECURITYIQ_ISOLATION_TEST") != "1" {
		t.Skip("set SECURITYIQ_ISOLATION_TEST=1 on a disposable, elevated VM")
	}
	eng, err := openWFPEngine()
	if err != nil {
		t.Skipf("WFP engine unavailable: %v", err)
	}
	defer eng.Close()
	if err := eng.Begin(); err != nil {
		t.Skipf("cannot start a WFP transaction (not elevated?): %v", err)
	}
	_ = eng.Abort()
}

// liveStateDir is a FIXED state directory for the live isolation tests, so
// that a run killed half-way (filters are persistent and survive reboot)
// is cleaned up by simply running the test again.
func liveStateDir(t *testing.T, name string) string {
	d := filepath.Join(os.TempDir(), "securityiq-isolation-live", name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func dialOK(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// TestWFPIsolationLive applies the real WFP isolation, checks that the
// internet is cut and loopback still works, deletes one filter and checks
// the re-apply repairs it, then releases. Disposable VM only.
func TestWFPIsolationLive(t *testing.T) {
	requireIsolationVM(t)
	ctx := context.Background()
	fw := newWFPFirewall(liveStateDir(t, "wfp"), openWFPEngine, systemDNSResolvers)
	if fw.Isolated() {
		t.Log("releasing an isolation left by an earlier, interrupted run")
		if err := fw.Release(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	before := dialOK("1.1.1.1:443")
	t.Logf("before isolation: 1.1.1.1:443 reachable=%v", before)
	// Phase 1: no agent permit, so this test process is blocked like any
	// other.
	strict := IsolationOptions{AllowDNS: true, AllowDHCP: true}
	n, err := fw.Isolate(ctx, liveIsolationAllow(t), strict)
	defer func() {
		if err := fw.Release(ctx); err != nil {
			t.Errorf("RELEASE FAILED — run the test again or reboot the VM: %v", err)
		}
	}()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("isolated with %d WFP filters (no agent permit)", n)
	if dialOK("1.1.1.1:443") {
		t.Error("1.1.1.1:443 still reachable while isolated")
	}
	if !dialOK(ln.Addr().String()) {
		t.Error("loopback blocked while isolated")
	}
	rec, _ := fw.readRecord()
	eng, err := openWFPEngine()
	if err != nil {
		t.Fatal(err)
	}
	_ = eng.Begin()
	_ = eng.DeleteFilter(rec.Filters[0].Key)
	_ = eng.Commit()
	_ = eng.Close()
	if missing, _ := fw.Verify(); missing != 1 {
		t.Errorf("verify: %d missing, want 1", missing)
	}
	if added, err := fw.Isolate(ctx, liveIsolationAllow(t), strict); err != nil || added != 1 {
		t.Errorf("repair added %d (%v), want 1", added, err)
	}

	// Phase 2: with the agent permit for THIS executable (the test binary
	// stands in for the agent), limited to 1.1.1.1:443 (and its IPv6 twin)
	// and to the SYSTEM account (SR2-03). Run from an administrator
	// PowerShell the test is NOT SYSTEM, so it must stay blocked: that is
	// the "a user starts the agent exe" escape, closed. Run as SYSTEM
	// (psexec -s, or a SYSTEM scheduled task) it must reach 1.1.1.1:443
	// and nothing else.
	fw.appID = agentAppID
	fw.endpoints = []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:443"), netip.MustParseAddrPort("[2606:4700:4700::1111]:443")}
	id, err := agentAppID()
	if err != nil {
		t.Fatalf("FwpmGetAppIdFromFileName0: %v", err)
	}
	t.Logf("agent app id: %s", wfpAppIDText(id))
	agent := strict
	agent.AllowAgent = true
	if n, err = fw.Isolate(ctx, liveIsolationAllow(t), agent); err != nil {
		t.Fatal(err)
	}
	t.Logf("re-isolated with %d WFP filters (with agent permit)", n)
	// SECURITYIQ_ISOLATION_HOLD=<seconds> keeps the isolation in force so
	// the filters can be inspected (netsh wfp show filters) from another
	// window before the release; at most 10 minutes.
	if hold, _ := time.ParseDuration(os.Getenv("SECURITYIQ_ISOLATION_HOLD") + "s"); hold > 0 {
		hold = min(hold, 10*time.Minute)
		t.Logf("holding the isolation for %s: inspect it now (record: %s)", hold, fw.statePath)
		time.Sleep(hold)
	}
	asSystem := false
	if u, err := user.Current(); err == nil {
		asSystem = strings.EqualFold(u.Uid, wfp.SIDLocalSystem)
		t.Logf("test runs as %s (%s), SYSTEM=%v", u.Username, u.Uid, asSystem)
	}
	switch {
	case asSystem:
		if before && !dialOK("1.1.1.1:443") {
			t.Error("agent executable (SYSTEM) blocked from its control-plane endpoint")
		}
		if dialOK("1.0.0.1:443") || dialOK("1.1.1.1:80") {
			t.Error("agent permit reached an address or port that is not the control plane")
		} else {
			t.Log("agent permit limited to the control-plane endpoint as expected")
		}
	default:
		if dialOK("1.1.1.1:443") {
			t.Error("SR2-03: the agent executable run by a non-SYSTEM user reached the control-plane endpoint")
		} else {
			t.Log("agent executable as a non-SYSTEM user blocked as expected")
		}
	}
	curl := filepath.Join(etw.SystemRoot(), "System32", "curl.exe")
	if _, err := os.Stat(curl); err == nil {
		out, err := exec.Command(curl, "-s", "-o", "NUL", "--max-time", "5", "https://1.1.1.1/").CombinedOutput()
		if err == nil {
			t.Errorf("another program (curl.exe) reached 1.1.1.1 while isolated: %s", out)
		} else {
			t.Logf("curl.exe blocked as expected: %v", err)
		}
	}
	if err := fw.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if missing, _ := fw.Verify(); missing != 0 {
		t.Error("record left after release")
	}
	time.Sleep(time.Second)
	t.Logf("after release: 1.1.1.1:443 reachable=%v (was %v)", dialOK("1.1.1.1:443"), before)
}

// TestIsolationLive exercises the netsh fallback. Disposable VM only.
func TestIsolationLive(t *testing.T) {
	requireIsolationVM(t)
	fw := newNetshFirewall(liveStateDir(t, "netsh"), runNetsh)
	if fw.Isolated() {
		if err := fw.ReleaseIsolation(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if err := fw.Isolate(context.Background(), liveIsolationAllow(t)); err != nil {
		_ = fw.ReleaseIsolation(context.Background())
		t.Fatal(err)
	}
	if err := fw.ReleaseIsolation(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func wfpAppIDText(id []byte) string { return wfp.AppIDString(id) }
