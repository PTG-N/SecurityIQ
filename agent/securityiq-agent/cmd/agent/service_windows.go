//go:build windows

package main

// Windows service entry point, standard library only: advapi32 is called
// through syscall, the same way internal/sensors/etw does. It implements the
// small part of the service contract the agent needs:
//
//	StartServiceCtrlDispatcherW  connects the process to the SCM (blocks)
//	RegisterServiceCtrlHandlerExW receives STOP / SHUTDOWN / INTERROGATE
//	SetServiceStatus             reports START_PENDING → RUNNING →
//	                             STOP_PENDING (with checkpoints) → STOPPED
//
// The service is registered by the installer as
//
//	"C:\Program Files\SecurityIQ\securityiq-agent.exe" serve --config "C:\ProgramData\SecurityIQ\config.json"
//
// so the same `serve` command works from a console (Ctrl+C stops it) and
// under the SCM. A process is treated as a service only when its parent is
// services.exe; StartServiceCtrlDispatcherW then decides for certain.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const serviceName = "SecurityIQAgent"

var (
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")

	procStartServiceCtrlDispatcherW   = modAdvapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = modAdvapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = modAdvapi32.NewProc("SetServiceStatus")
)

const (
	svcWin32OwnProcess = 0x00000010

	svcStopped         = 1
	svcStartPending    = 2
	svcStopPending     = 3
	svcRunning         = 4
	svcAcceptStop      = 0x00000001
	svcAcceptShutdown  = 0x00000004
	svcControlStop     = 1
	svcControlInterrog = 4
	svcControlShutdown = 5

	errFailedServiceControllerConnect = syscall.Errno(1063)
	errServiceSpecificError           = 1066
	errCallNotImplemented             = 120
	noError                           = 0
)

// serviceStatus is SERVICE_STATUS.
type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

// serviceTableEntry is SERVICE_TABLE_ENTRYW.
type serviceTableEntry struct {
	name *uint16
	proc uintptr
}

// The SCM calls back on its own threads; everything they touch is here.
var svc struct {
	mu       sync.Mutex
	handle   uintptr
	status   serviceStatus
	run      func(context.Context) error
	cancel   context.CancelFunc
	err      error
	name     *uint16
	stopping bool
}

var (
	serviceMainCallback = syscall.NewCallback(serviceMain)
	ctlHandlerCallback  = syscall.NewCallback(ctlHandler)
)

// runIfService runs run as a Windows service when the SCM started this
// process. handled is false for a console start; the caller then runs
// interactively.
func runIfService(stateDir string, run func(context.Context) error) (handled bool, err error) {
	if !parentIsServicesExe() {
		return false, nil
	}
	// A service has no console: send stdout/stderr (the agent's log) to a
	// file in the state directory, which the installer ACLs to SYSTEM and
	// Administrators.
	if f, err := openServiceLog(stateDir); err == nil {
		os.Stdout, os.Stderr = f, f
	}
	name, _ := syscall.UTF16PtrFromString(serviceName)
	svc.name = name
	svc.run = run
	table := []serviceTableEntry{{name: name, proc: serviceMainCallback}, {}}

	// The dispatcher owns this thread until the service stops.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	r, _, callErr := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		if errors.Is(callErr, errFailedServiceControllerConnect) {
			return false, nil // not a service after all: run on the console
		}
		return true, fmt.Errorf("StartServiceCtrlDispatcher: %w", callErr)
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	return true, svc.err
}

func serviceMain(argc, argv uintptr) uintptr {
	h, _, err := procRegisterServiceCtrlHandlerExW.Call(uintptr(unsafe.Pointer(svc.name)), ctlHandlerCallback, 0)
	if h == 0 {
		svc.mu.Lock()
		svc.err = fmt.Errorf("RegisterServiceCtrlHandlerEx: %w", err)
		svc.mu.Unlock()
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	svc.mu.Lock()
	svc.handle = h
	svc.cancel = cancel
	svc.mu.Unlock()

	setStatus(svcStartPending, 0, 0, 10000)
	done := make(chan error, 1)
	go func() { done <- svc.run(ctx) }()
	setStatus(svcRunning, svcAcceptStop|svcAcceptShutdown, 0, 0)

	// While a stop is pending, advance the checkpoint so the SCM does not
	// give up while modules flush (the agent allows them 15 s).
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var runErr error
wait:
	for {
		select {
		case runErr = <-done:
			break wait
		case <-ticker.C:
			svc.mu.Lock()
			if svc.stopping {
				svc.status.CheckPoint++
				_ = setStatusLocked()
			}
			svc.mu.Unlock()
		}
	}
	cancel()

	svc.mu.Lock()
	svc.err = runErr
	stopping := svc.stopping
	svc.mu.Unlock()
	// Exiting on our own (not asked to stop) with an error is a failure the
	// SCM's recovery actions should see: report a service-specific exit code.
	// The installer sets `sc.exe failureflag SecurityIQAgent 1` so that
	// non-crash failures trigger the restart actions too.
	if runErr != nil || !stopping {
		setStatus(svcStopped, 0, errServiceSpecificError, 0)
	} else {
		setStatus(svcStopped, 0, noError, 0)
	}
	return 0
}

func ctlHandler(ctl, eventType, eventData, userContext uintptr) uintptr {
	switch uint32(ctl) {
	case svcControlStop, svcControlShutdown:
		if uint32(ctl) == svcControlShutdown {
			systemShutdown.Store(true) // lane agentctl: a shutdown stop is not tamper
		}
		svc.mu.Lock()
		svc.stopping = true
		svc.status.CurrentState = svcStopPending
		svc.status.ControlsAccepted = 0
		svc.status.CheckPoint = 1
		svc.status.WaitHint = 30000
		_ = setStatusLocked()
		cancel := svc.cancel
		svc.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return noError
	case svcControlInterrog:
		svc.mu.Lock()
		_ = setStatusLocked()
		svc.mu.Unlock()
		return noError
	}
	return errCallNotImplemented
}

func setStatus(state, accepts, exitCode, waitHint uint32) {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	svc.status = serviceStatus{
		ServiceType:      svcWin32OwnProcess,
		CurrentState:     state,
		ControlsAccepted: accepts,
		WaitHint:         waitHint,
	}
	if exitCode == errServiceSpecificError {
		svc.status.Win32ExitCode = errServiceSpecificError
		svc.status.ServiceSpecificExitCode = 1
	} else {
		svc.status.Win32ExitCode = exitCode
	}
	if state == svcStartPending {
		svc.status.CheckPoint = 1
	}
	_ = setStatusLocked()
}

// setStatusLocked must be called with svc.mu held.
func setStatusLocked() error {
	if svc.handle == 0 {
		return errors.New("no service status handle")
	}
	r, _, err := procSetServiceStatus.Call(svc.handle, uintptr(unsafe.Pointer(&svc.status)))
	if r == 0 {
		return err
	}
	return nil
}

// parentIsServicesExe reports whether the parent process is the SCM.
func parentIsServicesExe() bool {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(snap)
	self := uint32(os.Getpid())
	var parent uint32
	names := map[uint32]string{}
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = syscall.Process32First(snap, &pe); err == nil; err = syscall.Process32Next(snap, &pe) {
		names[pe.ProcessID] = syscall.UTF16ToString(pe.ExeFile[:])
		if pe.ProcessID == self {
			parent = pe.ParentProcessID
		}
	}
	return parent != 0 && strings.EqualFold(names[parent], "services.exe")
}

// openServiceLog opens <state>\logs\agent.log for append, rotating it to
// agent.log.1 once it passes 10 MB.
func openServiceLog(stateDir string) (*os.File, error) {
	dir := filepath.Join(stateDir, "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, serviceLogName)
	if st, err := os.Stat(path); err == nil && st.Size() > 10<<20 {
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}
