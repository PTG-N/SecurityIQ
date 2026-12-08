//go:build linux

package linux

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Syscall numbers shared by every architecture since Linux 5.1/5.3 (the
// unified table used for new syscalls).
const (
	sysPidfdSendSignal = 424
	sysPidfdOpen       = 434
)

// protectedComm are never killed, whatever the command says.
var protectedComm = map[string]bool{
	"systemd": true, "init": true, "kthreadd": true,
	"systemd-journal": true, "systemd-journald": true, "systemd-logind": true, "systemd-udevd": true,
	"dbus-daemon": true, "dbus-broker": true,
}

// ErrRefused wraps every refusal to kill.
var ErrRefused = errors.New("refused")

// KillResult says how the kill was done.
type KillResult struct {
	Method string // "pidfd" or "kill"
	Exited bool   // the process was seen gone (or a zombie) afterwards
}

// Kill sends SIGKILL to pid if, and only if, it is a user-space process whose
// comm or executable base name equals name. It refuses pid <= 4, pid 1's
// role-holders (init/systemd and other core daemons), kernel threads
// (kthreadd and its children) and the agent itself.
//
// Where pidfd_open exists (Linux 5.3+), the identity check and the signal go
// through one pidfd, so a pid reused between check and kill is never hit.
// On older kernels (RHEL 8: 4.18) it falls back to kill(2) guarded by the
// process start time read before and after the check.
func Kill(pid int64, name string) (KillResult, error) {
	var res KillResult
	if pid <= 4 {
		return res, fmt.Errorf("%w: pid %d is a kernel or init process", ErrRefused, pid)
	}
	if pid == int64(os.Getpid()) {
		return res, fmt.Errorf("%w: pid %d is the agent itself", ErrRefused, pid)
	}
	if name == "" {
		return res, fmt.Errorf("%w: expected process name is required", ErrRefused)
	}
	pidfd, err := pidfdOpen(pid)
	switch {
	case err == nil:
		defer syscall.Close(pidfd)
		res.Method = "pidfd"
	case errors.Is(err, syscall.ENOSYS): // kernel < 5.3
		pidfd = -1
		res.Method = "kill"
	case errors.Is(err, syscall.ESRCH):
		return res, fmt.Errorf("process %d not found", pid)
	default:
		return res, fmt.Errorf("pidfd_open(%d): %w", pid, err)
	}

	info, err := ReadProc(pid)
	if err != nil {
		return res, fmt.Errorf("process %d not found: %w", pid, err)
	}
	if err := checkKillable(info, name); err != nil {
		return res, err
	}

	if pidfd >= 0 {
		// Still alive on the same pidfd ⇒ the /proc read above was this
		// very process, not a successor that reused the pid.
		if err := pidfdSendSignal(pidfd, 0); err != nil {
			return res, fmt.Errorf("process %d exited during verification", pid)
		}
		if err := pidfdSendSignal(pidfd, syscall.SIGKILL); err != nil {
			return res, fmt.Errorf("pidfd_send_signal(%d): %w", pid, err)
		}
	} else {
		_, _, _, start, err := readStat(pid)
		if err != nil || start != info.StartTick {
			return res, fmt.Errorf("process %d changed during verification", pid)
		}
		if err := syscall.Kill(int(pid), syscall.SIGKILL); err != nil {
			return res, fmt.Errorf("kill(%d): %w", pid, err)
		}
	}
	res.Exited = waitGone(pid, info.StartTick, 2*time.Second)
	return res, nil
}

// checkKillable applies the identity and protection rules to a /proc read.
func checkKillable(info ProcInfo, name string) error {
	if info.KernelThread() {
		return fmt.Errorf("%w: pid %d is a kernel thread", ErrRefused, info.PID)
	}
	if protectedComm[info.Name] || (info.Exe != "" && protectedComm[filepath.Base(info.Exe)]) {
		return fmt.Errorf("%w: %s (pid %d) is a protected system process", ErrRefused, info.Name, info.PID)
	}
	if self, err := os.Executable(); err == nil && info.Exe != "" && info.Exe == self {
		return fmt.Errorf("%w: pid %d runs the agent binary", ErrRefused, info.PID)
	}
	if !nameMatches(info, name) {
		return fmt.Errorf("%w: pid %d is %q, not %q", ErrRefused, info.PID, info.Name, name)
	}
	return nil
}

func nameMatches(info ProcInfo, name string) bool {
	if info.Exe != "" && filepath.Base(info.Exe) == name {
		return true
	}
	// comm is truncated to 15 bytes, so a longer name can only match through
	// the executable path above.
	return info.Name == name
}

func waitGone(pid int64, start uint64, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		raw, err := os.ReadFile(procPath(pid, "stat"))
		if err != nil {
			return true
		}
		_, _, _, st, err := parseStat(raw)
		if err != nil || st != start {
			return true
		}
		if i := bytes.LastIndexByte(raw, ')'); i >= 0 && i+2 < len(raw) && (raw[i+2] == 'Z' || raw[i+2] == 'X') {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func pidfdOpen(pid int64) (int, error) {
	fd, _, errno := syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
	if errno != 0 {
		return -1, errno
	}
	syscall.CloseOnExec(int(fd))
	return int(fd), nil
}

func pidfdSendSignal(fd int, sig syscall.Signal) error {
	_, _, errno := syscall.Syscall6(sysPidfdSendSignal, uintptr(fd), uintptr(sig), 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
