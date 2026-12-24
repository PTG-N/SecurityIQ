package ransomguard

import (
	"os"
	"runtime"
	"strings"
)

// builtinAllow: backup, compression and build tools (EPP-04.2), each an
// image name AND the folders it must run from, so a copy of the name in a
// user folder is not trusted. Folders on Windows are expanded from the
// environment the agent service has.
type allowEntry struct {
	image string // base name without .exe, lower case
	dirs  []string
}

var builtinAllowWindows = []allowEntry{
	{"7z", []string{`%ProgramFiles%\7-Zip\`, `%ProgramFiles(x86)%\7-Zip\`}},
	{"7zg", []string{`%ProgramFiles%\7-Zip\`, `%ProgramFiles(x86)%\7-Zip\`}},
	{"7zfm", []string{`%ProgramFiles%\7-Zip\`, `%ProgramFiles(x86)%\7-Zip\`}},
	{"winrar", []string{`%ProgramFiles%\WinRAR\`, `%ProgramFiles(x86)%\WinRAR\`}},
	{"rar", []string{`%ProgramFiles%\WinRAR\`, `%ProgramFiles(x86)%\WinRAR\`}},
	{"robocopy", []string{`%SystemRoot%\System32\`}},
	{"xcopy", []string{`%SystemRoot%\System32\`}},
	{"tar", []string{`%SystemRoot%\System32\`}},
	{"compact", []string{`%SystemRoot%\System32\`}},
	{"wbengine", []string{`%SystemRoot%\System32\`}},
	{"wbadmin", []string{`%SystemRoot%\System32\`}},
	{"sdclt", []string{`%SystemRoot%\System32\`}},
	{"vssvc", []string{`%SystemRoot%\System32\`}},
	{"msbuild", []string{`%ProgramFiles%\Microsoft Visual Studio\`, `%ProgramFiles(x86)%\Microsoft Visual Studio\`, `%SystemRoot%\Microsoft.NET\`, `%ProgramFiles%\dotnet\`}},
	{"dotnet", []string{`%ProgramFiles%\dotnet\`}},
	{"cl", []string{`%ProgramFiles%\Microsoft Visual Studio\`, `%ProgramFiles(x86)%\Microsoft Visual Studio\`}},
	{"link", []string{`%ProgramFiles%\Microsoft Visual Studio\`, `%ProgramFiles(x86)%\Microsoft Visual Studio\`}},
	{"devenv", []string{`%ProgramFiles%\Microsoft Visual Studio\`, `%ProgramFiles(x86)%\Microsoft Visual Studio\`}},
	{"git", []string{`%ProgramFiles%\Git\`}},
	{"go", []string{`%ProgramFiles%\Go\`}},
	{"onedrive", []string{`%ProgramFiles%\Microsoft OneDrive\`, `%LOCALAPPDATA%\Microsoft\OneDrive\`}},
}

var builtinAllowLinux = []allowEntry{
	{"tar", []string{"/usr/bin/", "/bin/"}},
	{"gzip", []string{"/usr/bin/", "/bin/"}},
	{"zip", []string{"/usr/bin/"}},
	{"xz", []string{"/usr/bin/"}},
	{"zstd", []string{"/usr/bin/"}},
	{"rsync", []string{"/usr/bin/"}},
	{"cp", []string{"/usr/bin/", "/bin/"}},
	{"git", []string{"/usr/bin/", "/usr/lib/git-core/"}},
	{"make", []string{"/usr/bin/"}},
	{"go", []string{"/usr/local/go/bin/", "/usr/lib/go/bin/", "/usr/bin/"}},
	{"cc1", []string{"/usr/lib/gcc/", "/usr/libexec/gcc/"}},
	{"ld", []string{"/usr/bin/"}},
}

func expandWin(d string) string {
	for _, v := range []string{"ProgramFiles(x86)", "ProgramFiles", "SystemRoot", "LOCALAPPDATA"} {
		tok := "%" + v + "%"
		if strings.Contains(d, tok) {
			val := os.Getenv(v)
			if val == "" {
				return ""
			}
			d = strings.ReplaceAll(d, tok, val)
		}
	}
	return d
}

func hasDirPrefix(path, dir, goos string) bool {
	if dir == "" {
		return false
	}
	if goos == "windows" {
		return strings.HasPrefix(strings.ToLower(path), strings.ToLower(dir))
	}
	return strings.HasPrefix(path, dir)
}

// builtinAllowed reports whether path is a built-in allow-listed tool.
func builtinAllowed(path string, goos string) bool {
	if path == "" {
		return false
	}
	img := imageBase(path)
	list := builtinAllowLinux
	if goos == "windows" {
		list = builtinAllowWindows
	}
	for _, e := range list {
		if e.image != img {
			continue
		}
		for _, d := range e.dirs {
			if goos == "windows" {
				d = expandWin(d)
			}
			if hasDirPrefix(path, d, goos) {
				return true
			}
		}
	}
	return false
}

// allowed: built in, or an exact policy path.
func (s settings) allowed(path string) bool {
	if builtinAllowed(path, runtime.GOOS) {
		return true
	}
	for _, p := range s.allowProcesses {
		if samePath(p, path) {
			return true
		}
	}
	return false
}

func (s settings) shadowAllowed(path string) bool {
	for _, p := range s.allowShadow {
		if samePath(p, path) {
			return true
		}
	}
	return false
}
