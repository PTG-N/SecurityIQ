//go:build !windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSecureStateDirUnix(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	if err := SecureStateDir(dir); err != nil {
		t.Fatalf("fresh dir: %v", err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v, want 0700", fi.Mode().Perm())
	}
	// Loose modes are repaired.
	os.Chmod(dir, 0o755)
	f := filepath.Join(dir, "controlplane.json")
	os.WriteFile(f, []byte("{}"), 0o666)
	os.Chmod(f, 0o666)
	if err := SecureStateDir(dir); err != nil {
		t.Fatalf("repairable: %v", err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir not repaired: %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(f); fi.Mode().Perm()&0o022 != 0 {
		t.Errorf("file not repaired: %v", fi.Mode().Perm())
	}
	// A symlink inside, or the state dir itself as a symlink, is refused.
	link := filepath.Join(dir, "artifacts")
	if err := os.Symlink("/etc", link); err != nil {
		t.Fatal(err)
	}
	if err := SecureStateDir(dir); !errors.Is(err, ErrUnsafeStateDir) {
		t.Errorf("symlink inside: got %v", err)
	}
	os.Remove(link)
	alias := filepath.Join(base, "alias")
	os.Symlink(dir, alias)
	if err := SecureStateDir(alias); !errors.Is(err, ErrUnsafeStateDir) {
		t.Errorf("state dir is a symlink: got %v", err)
	}
	// A world-writable parent without the sticky bit is refused.
	open := filepath.Join(base, "open")
	os.Mkdir(open, 0o777)
	os.Chmod(open, 0o777)
	if err := SecureStateDir(filepath.Join(open, "state")); !errors.Is(err, ErrUnsafeStateDir) {
		t.Errorf("world-writable parent: got %v", err)
	}
	os.Chmod(open, 0o777|os.ModeSticky)
	if err := SecureStateDir(filepath.Join(open, "state2")); err != nil {
		t.Errorf("sticky world-writable parent: %v", err)
	}

	if os.Geteuid() != 0 {
		t.Skip("ownership cases need root")
	}
	const nobody = 65534
	other := filepath.Join(base, "other")
	os.Mkdir(other, 0o700)
	os.Chown(other, nobody, nobody)
	if err := SecureStateDir(other); !errors.Is(err, ErrUnsafeStateDir) {
		t.Errorf("dir owned by another user: got %v", err)
	}
	if err := SecureStateDir(filepath.Join(other, "state")); !errors.Is(err, ErrUnsafeStateDir) {
		t.Errorf("parent owned by another user: got %v", err)
	}
	// A quarantined sample keeps its owner and does not block start-up.
	q := filepath.Join(dir, QuarantineDir)
	os.MkdirAll(q, 0o700)
	sample := filepath.Join(q, "q1.bin")
	os.WriteFile(sample, []byte("x"), 0o600)
	os.Chown(sample, nobody, nobody)
	if err := SecureStateDir(dir); err != nil {
		t.Errorf("quarantined sample owned by its user: %v", err)
	}
	planted := filepath.Join(dir, "identity.json")
	os.WriteFile(planted, []byte("{}"), 0o600)
	os.Chown(planted, nobody, nobody)
	if err := SecureStateDir(dir); !errors.Is(err, ErrUnsafeStateDir) {
		t.Errorf("entry owned by another user: got %v", err)
	}
}
