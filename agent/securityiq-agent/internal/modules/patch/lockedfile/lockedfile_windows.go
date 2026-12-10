package lockedfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	kernel32                     = syscall.NewLazyDLL("kernel32.dll") // a KnownDLL: always System32
	procGetFinalPathNameByHandle = kernel32.NewProc("GetFinalPathNameByHandleW")
	procGetLongPathNameW         = kernel32.NewProc("GetLongPathNameW")
)

const (
	fileNameNormalized = 0x0
	volumeNameDOS      = 0x0
)

func open(path string) (*os.File, string, error) {
	if !filepath.IsAbs(path) || strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, `//`) {
		return nil, "", errors.New("not a local absolute path")
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, "", err
	}
	// FILE_SHARE_READ only: no writer, no delete, no rename while open.
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil,
		syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, "", err
	}
	final, err := finalPath(h)
	if err != nil {
		syscall.CloseHandle(h)
		return nil, "", err
	}
	// GetLongPathNameW expands 8.3 names but, unlike the final path, does
	// not resolve junctions or symbolic links; so a mismatch means a link.
	long, err := longPath(path)
	if err != nil {
		syscall.CloseHandle(h)
		return nil, "", err
	}
	if !strings.EqualFold(filepath.Clean(final), filepath.Clean(long)) {
		syscall.CloseHandle(h)
		return nil, "", fmt.Errorf("path resolves to %s (a link or junction); refusing", final)
	}
	return os.NewFile(uintptr(h), path), final, nil
}

// finalPath returns the DOS path of an open handle without the \\?\ prefix;
// a handle on a network share is refused.
func finalPath(h syscall.Handle) (string, error) {
	buf := make([]uint16, 1024)
	for {
		n, _, e := procGetFinalPathNameByHandle.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), fileNameNormalized|volumeNameDOS)
		if n == 0 {
			return "", fmt.Errorf("GetFinalPathNameByHandleW: %v", e)
		}
		if int(n) < len(buf) {
			s := syscall.UTF16ToString(buf[:n])
			switch {
			case strings.HasPrefix(s, `\\?\UNC\`):
				return "", errors.New("file is on a network share; refusing")
			case strings.HasPrefix(s, `\\?\`):
				return s[4:], nil
			default:
				return "", fmt.Errorf("unexpected final path %q", s)
			}
		}
		if n > 32768 {
			return "", errors.New("final path too long")
		}
		buf = make([]uint16, n)
	}
}

func longPath(path string) (string, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 1024)
	for {
		n, _, e := procGetLongPathNameW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n == 0 {
			return "", fmt.Errorf("GetLongPathNameW: %v", e)
		}
		if int(n) < len(buf) {
			return syscall.UTF16ToString(buf[:n]), nil
		}
		if n > 32768 {
			return "", errors.New("path too long")
		}
		buf = make([]uint16, n)
	}
}
