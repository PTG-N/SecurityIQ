//go:build windows

package main

import (
	"fmt"
	"syscall"
)

var (
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procFreeConsole           = kernel32.NewProc("FreeConsole")
	procAttachConsole         = kernel32.NewProc("AttachConsole")
	procGenerateConsoleCtrlEv = kernel32.NewProc("GenerateConsoleCtrlEvent")
)

const (
	ctrlBreakEvent      = 1
	attachParentProcess = ^uintptr(0) // (DWORD)-1, as a uintptr argument
)

// interruptProcess sends Ctrl+Break to every process attached to pid's
// console. The target must have its own console: windows-soak.ps1 starts
// the agent and devcp with Start-Process -WindowStyle Hidden, which gives
// each a new hidden console. This process leaves its own console for the
// moment it takes, so nothing else sharing that console is signalled.
// Ctrl+Break (not Ctrl+C) because it cannot be disabled by a new process
// group; Go maps both to os.Interrupt, and devcp's own main already
// handles os.Interrupt, so devcp is not stopped by the event it sends.
func interruptProcess(pid int) error {
	procFreeConsole.Call()
	defer procAttachConsole.Call(attachParentProcess) // best effort, for messages
	if r, _, err := procAttachConsole.Call(uintptr(pid)); r == 0 {
		return fmt.Errorf("AttachConsole: %v (the process has no console of its own; stop it with Stop-Process)", err)
	}
	r, _, err := procGenerateConsoleCtrlEv.Call(ctrlBreakEvent, 0)
	procFreeConsole.Call()
	if r == 0 {
		return fmt.Errorf("GenerateConsoleCtrlEvent: %v", err)
	}
	return nil
}
