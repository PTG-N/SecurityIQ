package prevent

import (
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/securityiq/agent/internal/command/pathsafe"
)

// Path safety (security review 2026-12-10, SR-04). Every path the module
// opens because policy, a command or telemetry named it must be a local,
// absolute path. A UNC path (\\host\share or //host/share), a Win32 device
// or NT namespace path (\\?\, \\.\, \??\) or a mapped network drive would
// make the agent, running as LocalSystem, authenticate to a remote server
// with the machine account (NTLM coercion) or write canaries off-host.
//
// The rules are core's internal/command/pathsafe: LocalAbs for policy
// paths (checked the same on every OS) and Local before opening a path on
// this device (Local includes the Windows GetDriveTypeW check, which
// refuses mapped network drives). This file only wraps their errors in
// errUnsafePath and adds the two checks pathsafe has no counterpart for:
// patterns (exclusions, allow-list globs) and every mixed-slash spelling of
// the NT prefix.

// errUnsafePath wraps every refusal.
var errUnsafePath = errors.New("refused: not a local absolute path")

func refused(p string, err error) error {
	return fmt.Errorf("%w: %q: %v", errUnsafePath, p, err)
}

// remotePrefix reports whether p starts with a UNC, device or NT-namespace
// prefix in any spelling (backslashes, forward slashes or a mix). pathsafe
// refuses `\\`, `//`, `\/`, `/\`, `\??\` and `/??/`, but LocalAbs accepts
// `/??\x` as a POSIX path (Local refuses it on every OS); this check also
// covers patterns and symlink targets, which pathsafe never sees.
func remotePrefix(p string) bool {
	if len(p) >= 2 && isSlash(p[0]) && isSlash(p[1]) {
		return true
	}
	if len(p) >= 4 && isSlash(p[0]) && p[1] == '?' && p[2] == '?' && isSlash(p[3]) {
		return true
	}
	return false
}

func isSlash(c byte) bool { return c == '\\' || c == '/' }

// checkPathSyntax validates a path from policy without looking at the
// local machine (pathsafe.LocalAbs), so one policy document can be checked
// on any OS.
func checkPathSyntax(p string) error {
	if remotePrefix(p) {
		return refused(p, pathsafe.ErrNetwork)
	}
	if err := pathsafe.LocalAbs(p); err != nil {
		return refused(p, err)
	}
	return nil
}

// isWindowsDriveAbs reports `C:\x` or `C:/x`.
func isWindowsDriveAbs(p string) bool {
	if len(p) >= 3 && p[1] == ':' && isSlash(p[2]) {
		c := p[0] | 0x20
		return c >= 'a' && c <= 'z'
	}
	return false
}

// localAbs validates a path the module is about to open on this machine
// (pathsafe.Local: absolute for this OS and, on Windows, on a local fixed
// or removable drive).
func localAbs(p string) error {
	if remotePrefix(p) {
		return refused(p, pathsafe.ErrNetwork)
	}
	if err := pathsafe.Local(p); err != nil {
		return refused(p, err)
	}
	return nil
}

// driveIsRemote reports whether a symlink target names a drive that is not
// a local fixed or removable disk (a mapped network share above all).
// Drive letters exist only on Windows; elsewhere `C:/x` is a relative name.
func driveIsRemote(target string) bool {
	return runtime.GOOS == "windows" && isWindowsDriveAbs(target) && pathsafe.Local(target) != nil
}

// checkPatternSafe validates an exclusion or allow-list entry: a glob or
// prefix that may be relative ("*.iso"), but never names a UNC, device or
// NT path. Such entries are only compared with strings, never opened; the
// rule keeps policy free of network paths everywhere. pathsafe has no
// pattern validator, so this one stays local.
func checkPatternSafe(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("%w: empty entry", errUnsafePath)
	case strings.ContainsAny(p, "\x00\r\n"):
		return fmt.Errorf("%w: %q contains a forbidden character", errUnsafePath, p)
	case remotePrefix(p):
		return fmt.Errorf("%w: %q is a UNC, device or network path", errUnsafePath, p)
	}
	return nil
}
