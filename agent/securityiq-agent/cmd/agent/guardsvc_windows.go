//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/securityiq/agent/internal/guard"
	"github.com/securityiq/agent/internal/selfprotect"
)

// scmGuard is guard.ServiceControl over the service control manager.
type scmGuard struct{}

func openNamed(name string, access uint32) (scm, h uintptr, err error) {
	scm, _, e := procOpenSCManagerW.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return 0, 0, e
	}
	n, _ := syscall.UTF16PtrFromString(name)
	h, _, e = procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(n)), uintptr(access))
	if h == 0 {
		procCloseServiceHandle.Call(scm)
		return 0, 0, e
	}
	return scm, h, nil
}

func (scmGuard) Active(name string) (bool, error) {
	scm, h, err := openNamed(name, serviceQueryStatus)
	if err != nil {
		return false, err
	}
	defer closeAgentService(scm, h)
	var st serviceStatus
	if r, _, e := procQueryServiceStatus.Call(h, uintptr(unsafe.Pointer(&st))); r == 0 {
		return false, e
	}
	return st.CurrentState == svcRunning || st.CurrentState == svcStartPending, nil
}

func (scmGuard) Start(name string) error {
	scm, h, err := openNamed(name, serviceStart|serviceQueryStatus)
	if err != nil {
		return err
	}
	defer closeAgentService(scm, h)
	if r, _, e := procStartServiceW.Call(h, 0, 0); r == 0 && !errors.Is(e, errServiceAlreadyRunning) {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return waitState(ctx, h, svcRunning)
}

// systemShutdown is set when the SCM sent SERVICE_CONTROL_SHUTDOWN.
var systemShutdown atomic.Bool

// SystemStopping: the SCM sent this service SHUTDOWN (a stop at shutdown
// or reboot is not tamper).
func (scmGuard) SystemStopping() bool { return systemShutdown.Load() }

func guardService() guard.ServiceControl { return scmGuard{} }

func supervised(asService bool) bool { return asService }

func defaultAgentUnit() string    { return selfprotect.AgentService }
func defaultWatchdogUnit() string { return selfprotect.WatchdogService }
func defaultInstallDir() string {
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		return filepath.Join(pf, "SecurityIQ")
	}
	return `C:\Program Files\SecurityIQ`
}
func defaultConfigFiles() []string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return []string{filepath.Join(pd, "SecurityIQ", "config.json")}
}
