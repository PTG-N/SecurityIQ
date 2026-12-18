//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/securityiq/agent/internal/guard"
	"github.com/securityiq/agent/internal/selfprotect"
)

var (
	procCreateServiceW = modAdvapi32.NewProc("CreateServiceW")
)

const (
	scManagerCreateService = 0x0002
	serviceAllAccess       = 0xF01FF
	serviceDemandStart     = 3
	serviceErrorNormal     = 1
	errAccessDenied        = syscall.Errno(5)
)

func createService(t *testing.T, name, cmdline string) {
	t.Helper()
	scm, _, e := procOpenSCManagerW.Call(0, 0, scManagerConnect|scManagerCreateService)
	if scm == 0 {
		t.Fatalf("OpenSCManager: %v", e)
	}
	defer procCloseServiceHandle.Call(scm)
	n, _ := syscall.UTF16PtrFromString(name)
	p, _ := syscall.UTF16PtrFromString(cmdline)
	h, _, e := procCreateServiceW.Call(scm, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(n)), serviceAllAccess,
		svcWin32OwnProcess, serviceDemandStart, serviceErrorNormal, uintptr(unsafe.Pointer(p)), 0, 0, 0, 0, 0)
	if h == 0 {
		t.Fatalf("CreateService %s: %v", name, e)
	}
	procCloseServiceHandle.Call(h)
}

func stopService(name string) error {
	scm, h, err := openNamed(name, serviceStop|serviceQueryStatus)
	if err != nil {
		return err
	}
	defer closeAgentService(scm, h)
	var st serviceStatus
	if r, _, e := procControlService.Call(h, svcControlStop, uintptr(unsafe.Pointer(&st))); r == 0 {
		return e
	}
	return nil
}

// TestWindowsServiceHardeningAndWatchdog runs only on the disposable
// GitHub Windows runner (SIQ_WINDOWS_SERVICE_TESTS=1, elevated). It
// installs two throwaway services from this command's own binary in
// watchdog mode (a real SCM service that needs no enrolment):
//
//   - target: `watchdog --agent-unit <none>`  (stands in for the agent)
//   - dog:    `watchdog --agent-unit <target>`
//
// and proves: harden's DACL and recovery actions read back; the DACL
// refuses SERVICE_STOP to this elevated Administrator (only SYSTEM may
// stop); after the target is stopped (by SYSTEM-equivalent means: before
// hardening), the watchdog starts it again and queues service_stopped.
// The services are left on the disposable runner.
func TestWindowsServiceHardeningAndWatchdog(t *testing.T) {
	if os.Getenv("SIQ_WINDOWS_SERVICE_TESTS") != "1" {
		t.Skip("set SIQ_WINDOWS_SERVICE_TESTS=1 on a disposable, elevated Windows runner")
	}
	// Not t.TempDir: the services keep running (and the hardened ones cannot
	// be stopped by this Administrator), so the files stay on the runner.
	work, err := os.MkdirTemp("", "siq-guard-")
	if err != nil {
		t.Fatal(err)
	}
	bin := buildAgentIn(t, work)
	sfx := fmt.Sprint(time.Now().Unix() % 100000)
	target, dog := "SIQTestTarget"+sfx, "SIQTestDog"+sfx
	tState, dState := filepath.Join(work, "t"), filepath.Join(work, "d")
	createService(t, target, fmt.Sprintf(`"%s" watchdog --agent-unit SIQNoSuchService --state "%s"`, bin, tState))
	createService(t, dog, fmt.Sprintf(`"%s" watchdog --agent-unit %s --state "%s"`, bin, target, dState))
	sc := scmGuard{}
	for _, s := range []string{target, dog} {
		if err := sc.Start(s); err != nil {
			t.Fatalf("start %s: %v", s, err)
		}
	}

	// 1. Watchdog restart: stop the target (still allowed: not hardened yet).
	if err := stopService(target); err != nil {
		t.Fatalf("stop target: %v", err)
	}
	deadline := time.Now().Add(60 * time.Second)
	restarted := false
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		if ok, _ := sc.Active(target); ok {
			restarted = true
			break
		}
	}
	if !restarted {
		t.Fatal("the watchdog did not start the stopped service again within 60 s")
	}
	ents, _ := os.ReadDir(filepath.Join(dState, "guard", "queue"))
	found := false
	for _, e := range ents {
		if strings.Contains(e.Name(), "service_stopped") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no service_stopped record queued by the watchdog (%d records)", len(ents))
	}
	t.Logf("watchdog restarted %s and queued service_stopped", target)

	// 2. Hardening: DACL and recovery actions read back.
	for _, s := range []string{target, dog} {
		if err := selfprotect.HardenService(s); err != nil {
			t.Fatalf("harden %s: %v", s, err)
		}
		ok, got, err := selfprotect.CheckService(s)
		if err != nil || !ok {
			t.Fatalf("%s DACL %q (ok %v, err %v)", s, got, ok, err)
		}
		if n, err := selfprotect.RecoveryRestarts(s); err != nil || n != 3 {
			t.Fatalf("%s recovery restarts %d, %v", s, n, err)
		}
		t.Logf("%s hardened: %s", s, got)
	}
	// 3. Only SYSTEM may stop: this elevated Administrator is refused.
	err = stopService(target)
	if !errors.Is(err, errAccessDenied) {
		t.Fatalf("stop of a hardened service by an Administrator: %v, want access denied", err)
	}
	t.Logf("stop by Administrator refused: %v", err)

	// 4. A planned stop is honoured by the watchdog's logic (record only).
	_ = guard.WritePlannedStop(dState, guard.PlannedStop{Purpose: "stop", Until: time.Now().Add(time.Hour)})
	if ps := guard.ReadPlannedStop(dState); !ps.Valid(time.Now()) {
		t.Fatal("planned stop not readable")
	}
}
