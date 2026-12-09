//go:build windows

package pathsafe

import (
	"fmt"
	"syscall"
	"unsafe"
)

var procGetDriveTypeW = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDriveTypeW")

const driveRemote = 4 // DRIVE_REMOTE

// checkVolume refuses a drive letter that is mapped to a network share.
func checkVolume(p string) error {
	root, err := syscall.UTF16PtrFromString(p[:2] + `\`)
	if err != nil {
		return ErrChars
	}
	if err := procGetDriveTypeW.Find(); err != nil {
		return fmt.Errorf("cannot check the drive type of %s: %v", p[:2], err)
	}
	t, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(root)))
	if t == driveRemote {
		return fmt.Errorf("%w: %s is a network drive", ErrNetwork, p[:2])
	}
	return nil
}
