// Package pathsafe validates paths that arrive from the control plane, in
// commands or in signed policy, before an agent running as root or SYSTEM
// touches them (security review SR-04).
//
// CONTRACT — owned by the core lane. Modules validate every policy path
// with LocalAbs (fleet-wide documents may mix Windows and POSIX forms) and
// every path they are about to open with Local. The command catalogue's
// KindLocalPath uses Local.
//
// Refused everywhere:
//   - UNC and device or namespace paths: anything starting with `\\` or `//`
//     (`\\host\share`, `\\?\C:\x`, `\\?\UNC\host\x`, `\\.\pipe\x`), and the
//     NT object prefixes `\??\` and `\GLOBAL??\`, in every mix of `/` and
//     `\` (`/??\UNC\host\x` is refused even though it starts with `/`).
//     On Windows a SYSTEM process that opens a UNC path authenticates to
//     that host with the machine account.
//   - relative, drive-relative (`C:x`) and root-relative (`\x`) paths;
//   - any `..` component, NUL, CR or LF;
//   - a second ':' in a Windows path (alternate data streams, `C:\x:y`).
//
// On Windows, Local also requires a local fixed or removable drive
// (GetDriveTypeW): mapped network shares, CD-ROMs, RAM disks and unknown
// letters are refused.
package pathsafe

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
)

// Refusal reasons, for errors.Is.
var (
	ErrNetwork  = errors.New("network (UNC), device or namespace paths are not allowed")
	ErrRelative = errors.New("path must be absolute")
	ErrDotDot   = errors.New("path must not contain '..'")
	ErrChars    = errors.New("path contains a forbidden character")
)

// LocalAbs reports whether p is a local absolute path in Windows drive form
// (`C:\x`, `C:/x`) or POSIX form (`/x`), whatever the OS this runs on.
func LocalAbs(p string) error {
	if p == "" {
		return ErrRelative
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return ErrChars
	}
	if isNetworkOrNamespace(p) {
		return ErrNetwork
	}
	switch {
	case isDriveAbs(p):
		if strings.Contains(p[2:], ":") {
			return fmt.Errorf("%w: ':' after the drive letter", ErrChars)
		}
	case strings.HasPrefix(p, "/"):
	default:
		return ErrRelative
	}
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return ErrDotDot
		}
	}
	return nil
}

// ForOS is LocalAbs plus the form goos itself treats as absolute: drive
// form on windows, POSIX form elsewhere.
func ForOS(p, goos string) error {
	if err := LocalAbs(p); err != nil {
		return err
	}
	if goos == "windows" {
		if !isDriveAbs(p) {
			return fmt.Errorf("%w: Windows needs a drive path like C:\\...", ErrRelative)
		}
		return nil
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: %s needs a path starting with /", ErrRelative, goos)
	}
	if strings.Contains(p, `\`) {
		return fmt.Errorf("%w: backslash in a POSIX path", ErrChars)
	}
	return nil
}

// Local is ForOS for this OS plus, on Windows, a local fixed or removable
// drive.
func Local(p string) error {
	if err := ForOS(p, runtime.GOOS); err != nil {
		return err
	}
	return checkVolume(p)
}

// isNetworkOrNamespace reports a UNC, device or NT namespace prefix in any
// mix of slashes: `\\`, `\??\` or `\GLOBAL??\` once every `/` is read as `\`
// (also the bare `\??` and `\GLOBAL??`).
func isNetworkOrNamespace(p string) bool {
	n := strings.ReplaceAll(p, "/", `\`)
	if strings.HasPrefix(n, `\\`) {
		return true
	}
	for _, ns := range []string{`\??`, `\GLOBAL??`} {
		if len(n) >= len(ns) && strings.EqualFold(n[:len(ns)], ns) && (len(n) == len(ns) || n[len(ns)] == '\\') {
			return true
		}
	}
	return false
}

func isDriveAbs(p string) bool {
	if len(p) < 3 || p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
		return false
	}
	c := p[0] | 0x20
	return c >= 'a' && c <= 'z'
}
