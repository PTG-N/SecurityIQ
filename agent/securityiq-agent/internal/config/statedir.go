package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrUnsafeStateDir means the state directory, a parent of it or an entry in
// it is controlled by someone other than the agent's own account or the
// administrators. The agent refuses to start (security review SR-06): the
// state holds the command key, staged binaries and verified artefacts.
var ErrUnsafeStateDir = errors.New("unsafe state directory")

// QuarantineDir is the respond module's quarantine store relative to the
// state directory. Samples in it keep their original owner, so the
// ownership check exempts regular files directly inside it.
const QuarantineDir = "modules/respond/quarantine"

// SecureStateDir creates the state directory if it is missing and checks
// that nobody but the agent's account and the administrators can change it.
//
// Unix: the directory and every parent are owned by root or the agent's
// effective uid; a group- or world-writable parent must have the sticky bit;
// every entry inside is owned by root or the agent and is not a symlink.
// The directory itself is repaired to 0700 and group/world write bits are
// removed from entries inside.
//
// Windows: the directory's owner is SYSTEM, Administrators or the agent's
// own account, and so is every entry directly inside it; its DACL is
// repaired to a protected DACL granting full control to SYSTEM,
// Administrators and the agent's account only, unless it already is one
// whose allow entries grant write access to nobody else.
//
// Anything it cannot repair is ErrUnsafeStateDir.
func SecureStateDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("%w: no state directory configured", ErrUnsafeStateDir)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if fi, err := os.Lstat(abs); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symbolic link", ErrUnsafeStateDir, abs)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return err
	}
	return secureStateDir(abs)
}

// CheckPrivateFile checks a key or trust file inside the state directory
// before it is read: it must be a regular file (not a symbolic link or
// reparse point) owned by the agent's account or the administrators, and
// nobody else may write to it. Unix also refuses group or world write bits.
// A missing file is os.ErrNotExist; anything else unsafe is
// ErrUnsafeStateDir. SecureStateDir checks the same at start-up; this
// repeats it for a file that is read later, such as the command-key
// rotation record.
func CheckPrivateFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafeStateDir, path)
	}
	return checkPrivateFile(path, fi)
}
