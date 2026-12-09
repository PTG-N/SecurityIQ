//go:build unix

package prevent

import (
	"fmt"
	"os"
	"syscall"
)

// checkCanaryFolderOwner refuses a canary folder that a user could have
// pre-created or can still change (security review SR-14): it must be a
// real directory owned by root (or by the account the agent runs as) and
// not writable by group or others.
func checkCanaryFolderOwner(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory; not using it", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot read the owner; not using it", dir)
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not root or the agent; not using it", dir, st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (%v); not using it", dir, fi.Mode().Perm())
	}
	return nil
}

// protectCanaryFolder: Unix permissions are set at creation (0755, owner
// checked above).
func protectCanaryFolder(string) error { return nil }
