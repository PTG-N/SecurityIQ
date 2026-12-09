//go:build windows

package etw

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

var (
	procGetDriveTypeW             = kernel32.NewProc("GetDriveTypeW")
	procGetFullPathNameW          = kernel32.NewProc("GetFullPathNameW")
	procGetLongPathNameW          = kernel32.NewProc("GetLongPathNameW")
	procGetFinalPathNameByHandleW = kernel32.NewProc("GetFinalPathNameByHandleW")
)

const (
	driveRemovable = 2
	driveFixed     = 3
)

// CheckLocalVolume refuses a path whose drive is not a local fixed or
// removable volume (mapped network drives, SUBST drives onto a share,
// CD-ROM, RAM disks reported as unknown). Call after CheckLocalAbs.
func CheckLocalVolume(p string) error {
	if !IsWindowsDrivePath(p) {
		return fmt.Errorf("%q is not a drive path", p)
	}
	root, _ := syscall.UTF16PtrFromString(strings.ToUpper(p[:1]) + `:\`)
	t, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(root)))
	if t != driveFixed && t != driveRemovable {
		return fmt.Errorf("%q is not on a local fixed or removable drive (drive type %d)", p, t)
	}
	return nil
}

func callPathAPI(p *syscall.LazyProc, in string, extra bool) (string, error) {
	src, err := syscall.UTF16PtrFromString(in)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 520)
	for i := 0; i < 3; i++ {
		var n uintptr
		var e error
		if extra {
			n, _, e = p.Call(uintptr(unsafe.Pointer(src)), uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])), 0)
		} else {
			n, _, e = p.Call(uintptr(unsafe.Pointer(src)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		}
		if n == 0 {
			return "", e
		}
		if int(n) < len(buf) {
			return syscall.UTF16ToString(buf[:n]), nil
		}
		if n > 32768 {
			return "", fmt.Errorf("path too long")
		}
		buf = make([]uint16, n+1)
	}
	return "", fmt.Errorf("path keeps growing")
}

// CanonicalPath returns p made absolute by GetFullPathNameW (which folds
// "." and separators) with 8.3 short names expanded by GetLongPathNameW
// for the longest existing prefix. It is for comparisons only; the result
// is not trusted to name the same object later (see FinalPathOfHandle).
func CanonicalPath(p string) (string, error) {
	full, err := callPathAPI(procGetFullPathNameW, p, true)
	if err != nil {
		return "", fmt.Errorf("GetFullPathNameW: %w", err)
	}
	// Expand short names on the longest existing prefix.
	head, tail := full, ""
	for {
		if long, err := callPathAPI(procGetLongPathNameW, head, false); err == nil {
			if tail != "" {
				return strings.TrimRight(long, `\`) + `\` + tail, nil
			}
			return long, nil
		}
		i := strings.LastIndexByte(head, '\\')
		if i <= 2 {
			return full, nil
		}
		if tail == "" {
			tail = head[i+1:]
		} else {
			tail = head[i+1:] + `\` + tail
		}
		head = head[:i]
	}
}

// FinalPathOfHandle returns the normalised DOS path of an open handle
// (GetFinalPathNameByHandleW, VOLUME_NAME_DOS), without the "\\?\" prefix.
// For a file on a network share it returns "UNC\server\...", which no
// local path ever equals.
func FinalPathOfHandle(h syscall.Handle) (string, error) {
	buf := make([]uint16, 520)
	for i := 0; i < 3; i++ {
		n, _, e := procGetFinalPathNameByHandleW.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
		if n == 0 {
			return "", fmt.Errorf("GetFinalPathNameByHandleW: %w", e)
		}
		if int(n) < len(buf) {
			s := syscall.UTF16ToString(buf[:n])
			return strings.TrimPrefix(s, `\\?\`), nil
		}
		buf = make([]uint16, n+1)
	}
	return "", fmt.Errorf("GetFinalPathNameByHandleW: path keeps growing")
}
