//go:build windows

package main

import (
	"context"
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

var (
	procOpenSCManagerW     = modAdvapi32.NewProc("OpenSCManagerW")
	procOpenServiceW       = modAdvapi32.NewProc("OpenServiceW")
	procControlService     = modAdvapi32.NewProc("ControlService")
	procStartServiceW      = modAdvapi32.NewProc("StartServiceW")
	procQueryServiceStatus = modAdvapi32.NewProc("QueryServiceStatus")
	procCloseServiceHandle = modAdvapi32.NewProc("CloseServiceHandle")
)

const (
	scManagerConnect   = 0x0001
	serviceQueryStatus = 0x0004
	serviceStart       = 0x0010
	serviceStop        = 0x0020

	errServiceNotActive      = syscall.Errno(1062)
	errServiceAlreadyRunning = syscall.Errno(1056)
)

type scmControl struct{}

func newServiceControl() (serviceControl, error) { return scmControl{}, nil }

func openAgentService() (scm, svcHandle uintptr, err error) {
	scm, _, e := procOpenSCManagerW.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return 0, 0, fmt.Errorf("OpenSCManager: %w", e)
	}
	name, _ := syscall.UTF16PtrFromString(serviceName)
	svcHandle, _, e = procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(name)), serviceQueryStatus|serviceStart|serviceStop)
	if svcHandle == 0 {
		procCloseServiceHandle.Call(scm)
		return 0, 0, fmt.Errorf("OpenService %s: %w", serviceName, e)
	}
	return scm, svcHandle, nil
}

func closeAgentService(scm, h uintptr) {
	procCloseServiceHandle.Call(h)
	procCloseServiceHandle.Call(scm)
}

func waitState(ctx context.Context, h uintptr, want uint32) error {
	for {
		var st serviceStatus
		r, _, e := procQueryServiceStatus.Call(h, uintptr(unsafe.Pointer(&st)))
		if r == 0 {
			return fmt.Errorf("QueryServiceStatus: %w", e)
		}
		if st.CurrentState == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("service did not reach state %d: %w", want, ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

func (scmControl) Stop(ctx context.Context) error {
	scm, h, err := openAgentService()
	if err != nil {
		return err
	}
	defer closeAgentService(scm, h)
	var st serviceStatus
	r, _, e := procControlService.Call(h, svcControlStop, uintptr(unsafe.Pointer(&st)))
	if r == 0 && e != errServiceNotActive {
		return fmt.Errorf("ControlService STOP: %w", e)
	}
	wctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	return waitState(wctx, h, svcStopped)
}

func (scmControl) Start(ctx context.Context) error {
	scm, h, err := openAgentService()
	if err != nil {
		return err
	}
	defer closeAgentService(scm, h)
	r, _, e := procStartServiceW.Call(h, 0, 0)
	if r == 0 && e != errServiceAlreadyRunning {
		return fmt.Errorf("StartService: %w", e)
	}
	wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return waitState(wctx, h, svcRunning)
}
