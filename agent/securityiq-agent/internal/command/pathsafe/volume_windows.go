//go:build windows

package pathsafe

import (
	"fmt"
	"syscall"
	"unsafe"
)

var procGetDriveTypeW = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDriveTypeW")

const (
	driveRemovable = 2 // DRIVE_REMOVABLE
	driveFixed     = 3 // DRIVE_FIXED
	driveRemote    = 4 // DRIVE_REMOTE
)

// checkVolume accepts only a local fixed or removable drive: a mapped
// network share, a CD-ROM, a RAM disk or a drive letter that does not exist
// is refused.
func checkVolume(p string) error {
	root, err := syscall.UTF16PtrFromString(p[:2] + `\`)
	if err != nil {
		return ErrChars
	}
	if err := procGetDriveTypeW.Find(); err != nil {
		return fmt.Errorf("cannot check the drive type of %s: %v", p[:2], err)
	}
	t, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(root)))
	switch t {
	case driveFixed, driveRemovable:
		return nil
	case driveRemote:
		return fmt.Errorf("%w: %s is a network drive", ErrNetwork, p[:2])
	default:
		return fmt.Errorf("%w: %s is not a local fixed or removable drive (type %d)", ErrNetwork, p[:2], t)
	}
}
