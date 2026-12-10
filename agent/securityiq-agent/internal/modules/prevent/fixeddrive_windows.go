//go:build windows

package prevent

import (
	"syscall"
	"unsafe"
)

// driveIsFixed reports whether p is on a local fixed drive. Canary folders
// are only placed on fixed drives; pathsafe.Local also accepts removable
// drives, so this stricter check stays in the module.
func driveIsFixed(p string) bool {
	if !isWindowsDriveAbs(p) {
		return false
	}
	root, err := syscall.UTF16PtrFromString(p[:2] + `\`)
	if err != nil {
		return false
	}
	t, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(root)))
	return t == driveFixed
}
