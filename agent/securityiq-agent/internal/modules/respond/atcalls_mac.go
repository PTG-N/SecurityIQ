//go:build darwin

package respond

// openat/unlinkat for the no-follow quarantine walk (quarantine_unix.go).
// The darwin syscall package has no Openat/Unlinkat, and the agent is
// standard-library only, so they are called by number (xnu
// syscalls.master: 463 openat, 472 unlinkat). Named without an OS suffix
// on purpose: shared respond code owned by the windows lane.

import (
	"syscall"
	"unsafe"
)

const (
	atFDCWD      = -2 // AT_FDCWD
	sysOpenatNr  = 463
	sysUnlinkatN = 472
)

func sysOpenat(dirfd int, path string, flags int, mode uint32) (int, error) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return -1, err
	}
	for {
		r, _, e := syscall.Syscall6(sysOpenatNr, uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(flags), uintptr(mode), 0, 0)
		if e == syscall.EINTR {
			continue
		}
		if e != 0 {
			return -1, e
		}
		return int(r), nil
	}
}

func sysUnlinkat(dirfd int, path string) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	_, _, e := syscall.Syscall(sysUnlinkatN, uintptr(dirfd), uintptr(unsafe.Pointer(p)), 0)
	if e != 0 {
		return e
	}
	return nil
}
