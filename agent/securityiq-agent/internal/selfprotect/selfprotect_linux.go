//go:build linux

package selfprotect

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

const (
	fsIocGetflags   = 0x80086601
	fsIocSetflags   = 0x40086602
	fsImmutableFlag = 0x00000010
)

func ioctlFlags(f *os.File, req uintptr, flags *int32) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), req, uintptr(unsafe.Pointer(flags)))
	if e != 0 {
		return e
	}
	return nil
}

// IsImmutable reports the file's immutable attribute.
func IsImmutable(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var flags int32
	if err := ioctlFlags(f, fsIocGetflags, &flags); err != nil {
		return false, err
	}
	return flags&fsImmutableFlag != 0, nil
}

// SetImmutable sets or clears the immutable attribute (needs
// CAP_LINUX_IMMUTABLE, i.e. root outside the agent's own sandbox).
func SetImmutable(path string, on bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var flags int32
	if err := ioctlFlags(f, fsIocGetflags, &flags); err != nil {
		return err
	}
	if on {
		flags |= fsImmutableFlag
	} else {
		flags &^= fsImmutableFlag
	}
	return ioctlFlags(f, fsIocSetflags, &flags)
}

func setAll(o Options, on bool) (Report, error) {
	var rep Report
	units := o.Units
	if len(units) == 0 {
		units = LinuxUnitFiles
	}
	for _, u := range units {
		if _, err := os.Stat(u); errors.Is(err, os.ErrNotExist) {
			rep.Skipped = append(rep.Skipped, u+": not installed")
			continue
		}
		if err := SetImmutable(u, on); err != nil {
			if errors.Is(err, syscall.ENOTTY) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EINVAL) {
				rep.Skipped = append(rep.Skipped, u+": file system has no immutable attribute")
				continue
			}
			return rep, err
		}
		state := "immutable"
		if !on {
			state = "mutable"
		}
		rep.Done = append(rep.Done, u+": "+state)
	}
	return rep, nil
}

// Harden makes the packaged unit files immutable.
func Harden(o Options) (Report, error) { return setAll(o, true) }

// Undo clears the immutable attribute (package upgrade or removal).
func Undo(o Options) (Report, error) { return setAll(o, false) }
