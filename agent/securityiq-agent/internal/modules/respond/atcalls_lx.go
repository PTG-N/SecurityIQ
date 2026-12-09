//go:build linux

package respond

// openat/unlinkat for the no-follow quarantine walk (quarantine_unix.go).
// Named without an OS suffix on purpose: this is shared respond code owned
// by the windows lane, not the linux lane's responder.

import "syscall"

const atFDCWD = -0x64 // AT_FDCWD

func sysOpenat(dirfd int, path string, flags int, mode uint32) (int, error) {
	return syscall.Openat(dirfd, path, flags, mode)
}

func sysUnlinkat(dirfd int, path string) error { return syscall.Unlinkat(dirfd, path) }
