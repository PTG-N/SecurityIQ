package collect

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// cmdTimeout bounds every probe. A hung probe must degrade one fact table,
// never the whole sweep.
const cmdTimeout = 8 * time.Second

// run executes a read-only probe and returns trimmed stdout. name is a bare
// program name or an absolute path; either way it must resolve through
// probeBinaries to a fixed absolute path, never through PATH (security
// review SR-12: a user-writable PATH entry would run as root or SYSTEM).
func run(name string, args ...string) (string, error) {
	path, err := resolveProbe(name)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = probeEnv()
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err = cmd.Run()
	text := strings.TrimSpace(out.String())
	if err != nil {
		// Several probes signal state through a non-zero exit (spctl, csrutil).
		// Callers interpret the text; the error is advisory.
		if text == "" {
			text = strings.TrimSpace(errBuf.String())
		}
		return text, err
	}
	return text, nil
}

// have reports whether a probe binary is installed at one of its fixed
// paths (or, for an absolute path such as /usr/local/bin/jamf, whether that
// file exists; it is never run).
func have(bin string) bool {
	if filepath.IsAbs(bin) {
		fi, err := os.Stat(bin)
		return err == nil && fi.Mode().IsRegular()
	}
	_, err := resolveProbe(bin)
	return err == nil
}

// resolveProbe maps a probe name to the first existing regular file among
// its allow-listed absolute paths. An absolute name must itself be listed.
func resolveProbe(name string) (string, error) {
	var candidates []string
	if filepath.IsAbs(name) {
		for _, list := range probeBinaries() {
			for _, c := range list {
				if c == name {
					candidates = []string{name}
				}
			}
		}
	} else {
		candidates = probeBinaries()[name]
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("probe %q is not an allow-listed binary", name)
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && fi.Mode().IsRegular() {
			return c, nil
		}
	}
	return "", fmt.Errorf("probe %q: %w", name, exec.ErrNotFound)
}

// probeBinaries lists every program the posture collectors may run, by name,
// with its fixed absolute locations on this OS.
func probeBinaries() map[string][]string {
	switch runtime.GOOS {
	case "windows":
		sys := `C:\Windows\System32`
		return map[string][]string{
			"powershell.exe": {sys + `\WindowsPowerShell\v1.0\powershell.exe`},
			"dsregcmd.exe":   {sys + `\dsregcmd.exe`},
		}
	case "darwin":
		m := map[string][]string{
			"sw_vers": {"/usr/bin/sw_vers"},
			"uname":   {"/usr/bin/uname"},
		}
		for _, p := range []string{"/bin/launchctl", "/bin/ps", "/usr/bin/csrutil", "/usr/bin/defaults",
			"/usr/bin/dscl", "/usr/bin/fdesetup", "/usr/bin/profiles", "/usr/bin/systemextensionsctl",
			"/usr/bin/who", "/usr/sbin/ioreg", "/usr/sbin/lsof", "/usr/sbin/softwareupdate", "/usr/sbin/spctl", "/usr/sbin/sysctl"} {
			m[filepath.Base(p)] = []string{p}
		}
		return m
	default:
		both := func(name string, dirs ...string) []string {
			var out []string
			for _, d := range dirs {
				out = append(out, d+"/"+name)
			}
			return out
		}
		return map[string][]string{
			"uname":        both("uname", "/usr/bin", "/bin"),
			"lsblk":        both("lsblk", "/usr/bin", "/bin"),
			"ufw":          both("ufw", "/usr/sbin", "/sbin"),
			"firewall-cmd": both("firewall-cmd", "/usr/bin", "/bin"),
			"nft":          both("nft", "/usr/sbin", "/sbin"),
			"getenforce":   both("getenforce", "/usr/sbin", "/sbin"),
			"aa-status":    both("aa-status", "/usr/sbin", "/sbin"),
			"mokutil":      both("mokutil", "/usr/bin", "/bin"),
			"systemctl":    both("systemctl", "/usr/bin", "/bin"),
			"apt-get":      both("apt-get", "/usr/bin"),
			"dnf":          both("dnf", "/usr/bin"),
			"gsettings":    both("gsettings", "/usr/bin"),
			"ss":           both("ss", "/usr/bin", "/usr/sbin", "/bin", "/sbin"),
			"who":          both("who", "/usr/bin", "/bin"),
		}
	}
}

// probeEnv is a minimal environment with a fixed PATH, so a probe that
// starts helpers of its own does not search a user-writable directory.
func probeEnv() []string {
	if runtime.GOOS == "windows" {
		env := []string{`PATH=C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0`}
		for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "ProgramData", "ProgramFiles", "TEMP", "TMP", "USERPROFILE", "COMPUTERNAME"} {
			if v, ok := os.LookupEnv(k); ok {
				env = append(env, k+"="+v)
			}
		}
		return env
	}
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	if v, ok := os.LookupEnv("HOME"); ok {
		env = append(env, "HOME="+v)
	}
	return env
}

func contains(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

// funcCollector adapts a plain function into a Collector.
type funcCollector struct {
	name string
	fn   func() ([]Row, error)
}

func (f funcCollector) Name() string            { return f.name }
func (f funcCollector) Collect() ([]Row, error) { return f.fn() }

func collector(name string, fn func() ([]Row, error)) Collector {
	return funcCollector{name: name, fn: fn}
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}
