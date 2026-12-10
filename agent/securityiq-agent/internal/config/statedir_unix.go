//go:build !windows

package config

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func secureStateDir(dir string) error {
	euid := uint32(os.Geteuid())
	trusted := func(uid uint32) bool { return uid == 0 || uid == euid }
	// Parents: nobody else may rename or replace them.
	for p := filepath.Dir(dir); ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%w: cannot read the owner of %s", ErrUnsafeStateDir, p)
		}
		if !trusted(st.Uid) {
			return fmt.Errorf("%w: parent %s is owned by uid %d", ErrUnsafeStateDir, p, st.Uid)
		}
		if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("%w: parent %s is writable by others (%v) without the sticky bit", ErrUnsafeStateDir, p, fi.Mode().Perm())
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || !trusted(st.Uid) {
		return fmt.Errorf("%w: %s is not a directory owned by root or this agent", ErrUnsafeStateDir, dir)
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("%w: cannot set %s to 0700: %v", ErrUnsafeStateDir, dir, err)
		}
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s is a symbolic link", ErrUnsafeStateDir, p)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		est, ok := info.Sys().(*syscall.Stat_t)
		if ok && !trusted(est.Uid) && isQuarantineSample(dir, p, info) {
			// The respond module keeps the original owner when it moves a
			// file into quarantine; samples are data, never read as state
			// (release-state-dir-trust.md ask 3 removes this exemption).
			ok = true
			est = &syscall.Stat_t{Uid: euid}
		}
		if !ok || !trusted(est.Uid) {
			return fmt.Errorf("%w: %s is owned by another user", ErrUnsafeStateDir, p)
		}
		if info.Mode().Perm()&0o022 != 0 {
			if err := os.Chmod(p, info.Mode().Perm()&^0o022); err != nil {
				return fmt.Errorf("%w: %s is writable by others: %v", ErrUnsafeStateDir, p, err)
			}
		}
		return nil
	})
}

// isQuarantineSample reports whether p is a regular file directly inside
// <state>/modules/respond/quarantine.
func isQuarantineSample(dir, p string, info fs.FileInfo) bool {
	return info.Mode().IsRegular() && filepath.Dir(p) == filepath.Join(dir, QuarantineDir)
}

func checkPrivateFile(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot read the owner of %s", ErrUnsafeStateDir, path)
	}
	if st.Uid != 0 && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: %s is owned by uid %d", ErrUnsafeStateDir, path, st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s is writable by others (%v)", ErrUnsafeStateDir, path, fi.Mode().Perm())
	}
	return nil
}
