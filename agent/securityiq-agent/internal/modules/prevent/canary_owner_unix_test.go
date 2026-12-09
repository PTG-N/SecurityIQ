//go:build unix

package prevent

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// SR-14: a canary folder pre-created by a user is never adopted.
func TestCanaryFolderRefusesUserOwned(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	// Created by the agent: accepted, owner marker written, 0755.
	mine := filepath.Join(root, "mine", ".securityiq-canary")
	old := syscall.Umask(0o002)
	err := ensureCanaryFolder(mine)
	syscall.Umask(old)
	if err != nil {
		t.Fatalf("own folder refused: %v", err)
	}
	if fi, _ := os.Stat(mine); fi.Mode().Perm() != 0o755 || !isOwnedCanaryFolder(mine) {
		t.Fatalf("mode %v owned %v", fi.Mode().Perm(), isOwnedCanaryFolder(mine))
	}

	// Pre-created and writable by others (even if empty, even if root's).
	open := filepath.Join(root, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(open, 0o777)
	if err := ensureCanaryFolder(open); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("world-writable folder adopted: %v", err)
	}
	if isOwnedCanaryFolder(open) {
		t.Fatal("marker written into a refused folder")
	}

	// Pre-created by another user, with a forged owner marker.
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	user := filepath.Join(root, "user")
	if err := os.Mkdir(user, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(user, CanaryOwnerFile), []byte(ownerText))
	if err := os.Chown(user, 1234, 1234); err != nil {
		t.Fatal(err)
	}
	if err := ensureCanaryFolder(user); err == nil || !strings.Contains(err.Error(), "owned by uid 1234") {
		t.Fatalf("user-owned folder adopted: %v", err)
	}
}
