//go:build windows

package prevent

import (
	"syscall"
	"unsafe"
)

const (
	driveRemote = 4 // DRIVE_REMOTE
)

// driveType returns GetDriveTypeW for the drive of a drive-absolute path.
func driveType(p string) uintptr {
	root, err := syscall.UTF16PtrFromString(p[:2] + `\`)
	if err != nil {
		return 0
	}
	t, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(root)))
	return t
}

// driveIsRemote reports whether p is on a mapped network drive.
func driveIsRemote(p string) bool { return isWindowsDriveAbs(p) && driveType(p) == driveRemote }

// driveIsFixed reports whether p is on a local fixed drive (canary roots).
func driveIsFixed(p string) bool { return isWindowsDriveAbs(p) && driveType(p) == driveFixed }
