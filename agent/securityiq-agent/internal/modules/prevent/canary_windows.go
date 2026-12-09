//go:build windows

package prevent

import (
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procGetLogicalDrives = kernel32.NewProc("GetLogicalDrives")
	procGetDriveTypeW    = kernel32.NewProc("GetDriveTypeW")
)

const (
	driveFixed          = 3   // DRIVE_FIXED
	fileAttributeHidden = 0x2 // FILE_ATTRIBUTE_HIDDEN
	fileAttributeSystem = 0x4 // FILE_ATTRIBUTE_SYSTEM
)

// defaultCanaryFolders returns `X:\$SecurityIQ-Canary` for every fixed drive.
// Removable, network, optical and RAM drives are skipped.
func defaultCanaryFolders() []string {
	mask, _, _ := procGetLogicalDrives.Call()
	var out []string
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, err := syscall.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		t, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(p)))
		if t == driveFixed {
			out = append(out, root+CanaryFolderName)
		}
	}
	return out
}

func canaryFolderIn(root string) string { return filepath.Join(root, CanaryFolderName) }

// hideCanaryFolder sets the hidden and system attributes on the folder.
func hideCanaryFolder(dir string) error {
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	attrs, err := syscall.GetFileAttributes(p)
	if err != nil {
		return err
	}
	want := attrs | fileAttributeHidden | fileAttributeSystem
	if want == attrs {
		return nil
	}
	return syscall.SetFileAttributes(p, want)
}
