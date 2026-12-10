package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A refused New must not leave any state file open: on Windows an open
// handle stops the state directory from being deleted or replaced (the VM
// run of 2026-12-10 failed TempDir cleanup on commands/executed-commands.log).
// On Windows the TempDir cleanup itself is the check; on Linux the process's
// open descriptors are inspected.
func TestNewRefusalClosesState(t *testing.T) {
	dir := t.TempDir()
	if _, err := New(Config{ServerURL: "http://127.0.0.1:1", StateDir: dir}); err == nil {
		t.Fatal("New accepted a non-https server URL")
	}
	if runtime.GOOS != "linux" {
		return
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip(err)
	}
	real, _ := filepath.EvalSymlinks(dir)
	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name()))
		if err == nil && (strings.HasPrefix(target, dir) || (real != "" && strings.HasPrefix(target, real))) {
			t.Fatalf("%s still open after New refused", target)
		}
	}
}
