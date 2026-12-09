package etw

// Local absolute path validation (security review 2026-12-10, SR-04).
//
// TEMPORARY: the core lane is adding a shared validator (expected
// pathsafe.LocalAbs). Replace CheckLocalAbs / CheckLocalVolume with it once
// it lands on feature/endpoint-agent; the rules here are meant to match.
//
// Every path the respond and telemetry modules act on (quarantine,
// restore, FIM roots) must be a plain local absolute path. A UNC or device
// path would make the agent, running as LocalSystem, authenticate to a
// remote SMB server with the machine account (NTLM coercion) or open a
// device; a drive-relative or '..' path is ambiguous.
//
// CheckLocalAbs is syntactic and OS-neutral (one fleet policy may list
// both "C:\..." and "/etc/..." entries). CheckLocalVolume
// (localpath_windows.go) adds the run-time check that the drive is a
// local fixed or removable volume, which refuses mapped network drives
// and SUBST drives that point to a share.

import (
	"errors"
	"fmt"
	"strings"
)

// windowsReserved are DOS device names, refused as any component.
var windowsReserved = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true, "conin$": true, "conout$": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// IsWindowsDrivePath reports "X:\..." or "X:/...".
func IsWindowsDrivePath(p string) bool {
	if len(p) < 3 || p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
		return false
	}
	c := p[0] | 0x20
	return c >= 'a' && c <= 'z'
}

// CheckLocalAbs accepts a POSIX absolute path ("/x/y") or a Windows
// drive-absolute path ("C:\x\y") and refuses everything else:
//   - UNC and device paths: "\\server\share", "//server/share",
//     "\\?\...", "\\.\...", "\??\..." and any path starting with a
//     backslash;
//   - drive-relative paths ("C:x") and relative paths;
//   - any ".." component; NUL bytes;
//   - on Windows-form paths: a ':' after the drive (alternate data
//     streams), DOS device names ("CON", "NUL", "COM1", also with an
//     extension), and components ending in a dot or space (Windows strips
//     them, so "evil.exe." and "evil.exe" are the same file).
func CheckLocalAbs(p string) error {
	if p == "" {
		return errors.New("empty path")
	}
	if strings.ContainsRune(p, 0) {
		return errors.New("path contains a NUL byte")
	}
	if len(p) >= 2 && (p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') {
		return fmt.Errorf("%q is a network (UNC) or device path; only local paths are allowed", p)
	}
	if strings.HasPrefix(p, `\`) {
		return fmt.Errorf("%q is not a local absolute path", p)
	}
	win := IsWindowsDrivePath(p)
	if !win && !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%q is not an absolute path (drive-relative and relative paths are refused)", p)
	}
	rest := p
	if win {
		rest = p[2:]
		if strings.Contains(rest, ":") {
			return fmt.Errorf("%q names an alternate data stream or device", p)
		}
	}
	sep := func(r rune) bool { return r == '/' || (win && r == '\\') }
	for _, c := range strings.FieldsFunc(rest, sep) {
		if c == ".." {
			return fmt.Errorf("%q must not contain '..'", p)
		}
		if !win {
			continue
		}
		if c != "." && (strings.HasSuffix(c, ".") || strings.HasSuffix(c, " ")) {
			return fmt.Errorf("%q has a component ending in a dot or space", p)
		}
		stem := strings.ToLower(c)
		if i := strings.IndexByte(stem, '.'); i >= 0 {
			stem = stem[:i]
		}
		if windowsReserved[strings.TrimRight(stem, " ")] {
			return fmt.Errorf("%q names a DOS device", p)
		}
	}
	return nil
}

// SplitPathFold splits an absolute path into components for comparison:
// '/' and '\' are separators on Windows-form paths, '.' components are
// dropped, and with fold the components are lower-cased.
func SplitPathFold(p string, fold bool) []string {
	win := IsWindowsDrivePath(p)
	var out []string
	for _, c := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || (win && r == '\\') }) {
		if c == "." {
			continue
		}
		if fold {
			c = strings.ToLower(c)
		}
		out = append(out, c)
	}
	return out
}

// PathWithin reports whether p is root or below it, comparing whole
// components (so "C:\WindowsApps" is not within "C:\Windows").
func PathWithin(root, p string, fold bool) bool {
	r, q := SplitPathFold(root, fold), SplitPathFold(p, fold)
	if len(r) == 0 || len(q) < len(r) {
		return false
	}
	for i := range r {
		if r[i] != q[i] {
			return false
		}
	}
	return true
}
