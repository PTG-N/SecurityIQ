package prevent

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
)

// Path safety (security review 2026-12-10, SR-04). Every path the module
// opens because policy, a command or telemetry named it must be a local,
// absolute path. A UNC path (\\host\share or //host/share), a Win32 device
// or NT namespace path (\\?\, \\.\, \??\) or a mapped network drive would
// make the agent, running as LocalSystem, authenticate to a remote server
// with the machine account (NTLM coercion) or write canaries off-host.
//
// This is a local stand-in for the shared validator the core lane is
// adding (pathsafe.LocalAbs); it follows the same rules and should be
// replaced by it once merged.

// errUnsafePath wraps every refusal.
var errUnsafePath = errors.New("refused: not a local absolute path")

// remotePrefix reports whether p starts with a UNC, device or NT-namespace
// prefix in any spelling (backslashes, forward slashes or a mix).
func remotePrefix(p string) bool {
	if len(p) >= 2 && isSlash(p[0]) && isSlash(p[1]) {
		return true // \\host, //host, \\?\, \\.\, \/host ...
	}
	if len(p) >= 4 && isSlash(p[0]) && p[1] == '?' && p[2] == '?' && isSlash(p[3]) {
		return true // \??\
	}
	return false
}

func isSlash(c byte) bool { return c == '\\' || c == '/' }

// checkPathSyntax validates a path from policy without looking at the
// local machine, so one policy document can be checked on any OS: either a
// Unix absolute path or a Windows drive-absolute path (C:\x or C:/x), no
// UNC, device or NT prefix, no '..' element, no NUL.
func checkPathSyntax(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("%w: empty path", errUnsafePath)
	case strings.ContainsRune(p, 0):
		return fmt.Errorf("%w: %q contains NUL", errUnsafePath, p)
	case remotePrefix(p):
		return fmt.Errorf("%w: %q is a UNC, device or network path", errUnsafePath, p)
	case hasDotDot(p):
		return fmt.Errorf("%w: %q contains '..'", errUnsafePath, p)
	case isWindowsDriveAbs(p), strings.HasPrefix(p, "/"):
		return nil
	}
	return fmt.Errorf("%w: %q is not absolute (use / or a drive letter such as C:\\)", errUnsafePath, p)
}

func isWindowsDriveAbs(p string) bool {
	if len(p) >= 3 && p[1] == ':' && isSlash(p[2]) {
		c := p[0] | 0x20
		return c >= 'a' && c <= 'z'
	}
	return false
}

// localAbs validates a path the module is about to open on this machine:
// the syntax rules, absolute for this OS, and on Windows not on a remote
// (mapped network) drive.
func localAbs(p string) error {
	if err := checkPathSyntax(p); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		if !isWindowsDriveAbs(p) {
			return fmt.Errorf("%w: %q has no drive letter", errUnsafePath, p)
		}
		if driveIsRemote(p) {
			return fmt.Errorf("%w: %q is on a network drive", errUnsafePath, p)
		}
		return nil
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%w: %q is not absolute", errUnsafePath, p)
	}
	return nil
}

// checkPatternSafe validates an exclusion or allow-list entry: a glob or
// prefix that may be relative ("*.iso"), but never names a UNC, device or
// NT path. Such entries are only compared with strings, never opened; the
// rule keeps policy free of network paths everywhere.
func checkPatternSafe(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("%w: empty entry", errUnsafePath)
	case strings.ContainsRune(p, 0):
		return fmt.Errorf("%w: %q contains NUL", errUnsafePath, p)
	case remotePrefix(p):
		return fmt.Errorf("%w: %q is a UNC, device or network path", errUnsafePath, p)
	}
	return nil
}
