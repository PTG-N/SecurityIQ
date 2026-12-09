//go:build darwin

package esf

import (
	"fmt"
	"os"
	"syscall"
)

// Kill sends SIGKILL to pid if, and only if, it is the process named name.
//
// macOS has no pidfd, so the identity check and the kill cannot share one
// handle. Instead the process's start time is read with its name and read
// again immediately before kill(2): a pid reused in between would have a
// different start time. macOS hands out pids sequentially up to 99999
// before wrapping, so reuse inside that window needs ~100,000 process
// creations in microseconds.
func Kill(pid int64, name string) error {
	if pid <= 1 {
		return fmt.Errorf("refused: pid %d is the kernel or launchd", pid)
	}
	if pid == int64(os.Getpid()) {
		return fmt.Errorf("refused: pid %d is the agent itself", pid)
	}
	info, err := ReadProc(pid)
	if err != nil {
		return fmt.Errorf("pid %d: %w", pid, err)
	}
	k, err := KinfoPID(pid)
	if err != nil {
		return fmt.Errorf("pid %d: %w", pid, err)
	}
	if k.System() {
		return fmt.Errorf("refused: pid %d is a kernel task", pid)
	}
	if !info.NameMatches(name) {
		got := info.Name
		if got == "" {
			got = info.Comm
		}
		return fmt.Errorf("refused: pid %d is %q, not %q", pid, got, name)
	}
	if !k.Start.Equal(info.Start) {
		return fmt.Errorf("refused: pid %d was reused while it was being checked", pid)
	}
	if err := syscall.Kill(int(pid), syscall.SIGKILL); err != nil {
		return fmt.Errorf("kill pid %d: %w", pid, err)
	}
	return nil
}
