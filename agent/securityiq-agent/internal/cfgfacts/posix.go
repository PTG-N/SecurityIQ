// Package cfgfacts reads the configuration settings that the posture checks
// grade and the config module enforces (docs/agent/CONFIG-ENFORCEMENT.md).
//
// It is READ-ONLY and starts no processes. internal/collect turns its
// results into posture fact tables. internal/modules/config uses the same
// readers to decide whether an item is already in its target state and to
// record what was there before a change, so the check and the record cannot
// disagree.
//
// The POSIX readers take a Root (a filesystem prefix, "/" in production) so
// tests can run against a temporary tree.
package cfgfacts

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Root is a filesystem prefix for the POSIX readers.
type Root string

// Path joins p (absolute, slash-separated) under the root.
func (r Root) Path(p string) string {
	if r == "" || r == "/" {
		return p
	}
	return filepath.Join(string(r), filepath.FromSlash(p))
}

// ReadFile reads a file under the root. A missing file is (nil, nil).
func (r Root) ReadFile(p string) ([]byte, error) {
	b, err := os.ReadFile(r.Path(p))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// Exists reports whether a regular file (or a symlink to one, or a directory
// when dir is true) exists under the root.
func (r Root) Exists(p string, dir bool) bool {
	fi, err := os.Stat(r.Path(p))
	if err != nil {
		return false
	}
	if dir {
		return fi.IsDir()
	}
	return fi.Mode().IsRegular()
}

// ── sysctl ────────────────────────────────────────────────────────────────

// Sysctl is one key of the fixed hardening list.
type Sysctl struct {
	Key   string // e.g. net.ipv4.conf.all.send_redirects
	Value string // the hardened value, e.g. "0"
}

// SysctlHardening is the fixed list of keys the posture checks grade and the
// config module may set. Nothing that can stop a device booting or working
// is in it (CONFIG-ENFORCEMENT.md 2.2). The map key is the short name used
// in remediation ids (linux.sysctl.<name>) and in the drop-in file name.
var SysctlHardening = map[string]Sysctl{
	"send_redirects":              {"net.ipv4.conf.all.send_redirects", "0"},
	"accept_redirects":            {"net.ipv4.conf.all.accept_redirects", "0"},
	"accept_source_route":         {"net.ipv4.conf.all.accept_source_route", "0"},
	"tcp_syncookies":              {"net.ipv4.tcp_syncookies", "1"},
	"icmp_echo_ignore_broadcasts": {"net.ipv4.icmp_echo_ignore_broadcasts", "1"},
	"log_martians":                {"net.ipv4.conf.all.log_martians", "1"},
	"kptr_restrict":               {"kernel.kptr_restrict", "1"},
	"dmesg_restrict":              {"kernel.dmesg_restrict", "1"},
	"randomize_va_space":          {"kernel.randomize_va_space", "2"},
	"protected_hardlinks":         {"fs.protected_hardlinks", "1"},
	"protected_symlinks":          {"fs.protected_symlinks", "1"},
}

// SysctlNames lists SysctlHardening's short names, sorted.
func SysctlNames() []string {
	out := make([]string, 0, len(SysctlHardening))
	for k := range SysctlHardening {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// SysctlProcPath is the /proc/sys file of a key (dots become slashes).
func SysctlProcPath(key string) string {
	return "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
}

// SysctlDropIn is the persistence file the config module owns for a name.
func SysctlDropIn(name string) string {
	return "/etc/sysctl.d/90-securityiq-" + strings.ReplaceAll(name, "_", "-") + ".conf"
}

// ReadSysctl returns the running value of a key (trimmed), or ok=false when
// the key does not exist on this kernel.
func (r Root) ReadSysctl(key string) (value string, ok bool, err error) {
	b, err := os.ReadFile(r.Path(SysctlProcPath(key)))
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return strings.TrimSpace(string(b)), true, nil
}

// ── sshd ──────────────────────────────────────────────────────────────────

// SSHConfig is the effective value of the options the checks grade.
type SSHConfig struct {
	Present                bool   // /etc/ssh/sshd_config exists
	IncludesDropIns        bool   // sshd_config.d/*.conf is included before the first Match block
	PermitRootLogin        string // lower case, sshd default "prohibit-password"
	PasswordAuthentication string // lower case, sshd default "yes"
}

// SSHDropInDir is where the config module writes its drop-ins.
const SSHDropInDir = "/etc/ssh/sshd_config.d"

// ReadSSHConfig computes the effective global values the way sshd does:
// lines in order, Include expanded in place (globs sorted), the first value
// of an option wins, and global options end at the first Match block.
func (r Root) ReadSSHConfig() (SSHConfig, error) {
	c := SSHConfig{PermitRootLogin: "prohibit-password", PasswordAuthentication: "yes"}
	main, err := r.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		return c, err
	}
	if main == nil {
		return c, nil
	}
	c.Present = true
	seen := map[string]bool{}
	inMatch := false
	var walk func(data []byte, depth int) error
	walk = func(data []byte, depth int) error {
		if depth > 8 {
			return errors.New("sshd_config: Include nested too deeply")
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() && !inMatch {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			f := strings.Fields(strings.Replace(line, "=", " ", 1))
			if len(f) < 2 {
				continue
			}
			key := strings.ToLower(f[0])
			switch key {
			case "match":
				inMatch = true
			case "include":
				for _, pat := range f[1:] {
					if !strings.HasPrefix(pat, "/") {
						pat = "/etc/ssh/" + pat
					}
					if strings.HasPrefix(pat, SSHDropInDir+"/") {
						c.IncludesDropIns = true
					}
					matches, _ := filepath.Glob(r.Path(pat))
					sort.Strings(matches)
					for _, m := range matches {
						b, err := os.ReadFile(m)
						if err != nil {
							continue
						}
						if err := walk(b, depth+1); err != nil {
							return err
						}
					}
				}
			case "permitrootlogin", "passwordauthentication":
				if !seen[key] {
					seen[key] = true
					v := strings.ToLower(f[1])
					if key == "permitrootlogin" {
						c.PermitRootLogin = v
					} else {
						c.PasswordAuthentication = v
					}
				}
			}
		}
		return sc.Err()
	}
	return c, walk(main, 0)
}

// Admin is a local administrator account (root, or a member of sudo, wheel
// or admin).
type Admin struct {
	Name        string
	Home        string
	LoginShell  bool // shell is not nologin/false
	AuthorizedK bool // has a non-empty authorized_keys (or authorized_keys2)
}

// Admins lists local administrators from /etc/passwd and /etc/group.
func (r Root) Admins() ([]Admin, error) {
	passwd, err := r.ReadFile("/etc/passwd")
	if err != nil {
		return nil, err
	}
	group, err := r.ReadFile("/etc/group")
	if err != nil {
		return nil, err
	}
	members := map[string]bool{"root": true}
	for _, line := range strings.Split(string(group), "\n") {
		f := strings.Split(line, ":")
		if len(f) == 4 && (f[0] == "sudo" || f[0] == "wheel" || f[0] == "admin") {
			for _, u := range strings.Split(f[3], ",") {
				if u = strings.TrimSpace(u); u != "" {
					members[u] = true
				}
			}
		}
	}
	var out []Admin
	for _, line := range strings.Split(string(passwd), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || !members[f[0]] {
			continue
		}
		shell := f[6]
		a := Admin{Name: f[0], Home: f[5],
			LoginShell: shell != "" && !strings.HasSuffix(shell, "/nologin") && !strings.HasSuffix(shell, "/false")}
		for _, k := range []string{"authorized_keys", "authorized_keys2"} {
			if b, _ := r.ReadFile(strings.TrimRight(a.Home, "/") + "/.ssh/" + k); len(bytes.TrimSpace(b)) > 0 {
				a.AuthorizedK = true
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// ── automatic updates ─────────────────────────────────────────────────────

// AutoUpdates is the state of unattended security updates.
type AutoUpdates struct {
	Provider string // "unattended-upgrades", "dnf-automatic" or "" (none installed)
	Enabled  bool
}

// AptAutoUpgradeDropIn is the apt.conf.d file the config module owns.
const AptAutoUpgradeDropIn = "/etc/apt/apt.conf.d/90securityiq-unattended-upgrades"

// DnfAutomaticTimer is the systemd timer that installs updates on dnf systems.
const DnfAutomaticTimer = "dnf-automatic-install.timer"

// UnitFile returns the path of a systemd unit file, or "" when not installed.
func (r Root) UnitFile(unit string) string {
	for _, d := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		if r.Exists(d+"/"+unit, false) {
			return d + "/" + unit
		}
	}
	return ""
}

// UnitEnabled reports whether a unit is linked into a .wants directory under
// /etc/systemd/system (what `systemctl enable` creates).
func (r Root) UnitEnabled(unit string) bool {
	matches, _ := filepath.Glob(r.Path("/etc/systemd/system/*.wants/" + unit))
	return len(matches) > 0
}

// ReadAutoUpdates: apt reads apt.conf.d in lexical order and a later value
// wins; dnf systems use the dnf-automatic install timer.
func (r Root) ReadAutoUpdates() (AutoUpdates, error) {
	if r.Exists("/usr/bin/unattended-upgrade", false) && r.Exists("/etc/apt/apt.conf.d", true) {
		au := AutoUpdates{Provider: "unattended-upgrades"}
		entries, err := os.ReadDir(r.Path("/etc/apt/apt.conf.d"))
		if err != nil {
			return au, err
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		val := ""
		for _, n := range names {
			b, _ := r.ReadFile("/etc/apt/apt.conf.d/" + n)
			if v, ok := aptValue(string(b), "APT::Periodic::Unattended-Upgrade"); ok {
				val = v
			}
		}
		n, _ := strconv.Atoi(val)
		au.Enabled = n > 0
		return au, nil
	}
	if r.UnitFile(DnfAutomaticTimer) != "" {
		return AutoUpdates{Provider: "dnf-automatic", Enabled: r.UnitEnabled(DnfAutomaticTimer)}, nil
	}
	return AutoUpdates{}, nil
}

// aptValue finds `Key "value";` in an apt configuration fragment (last wins).
func aptValue(text, key string) (string, bool) {
	val, ok := "", false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "//") || !strings.HasPrefix(line, key) {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, key))
		if !strings.HasPrefix(rest, `"`) {
			continue
		}
		rest = rest[1:]
		if i := strings.Index(rest, `"`); i >= 0 {
			val, ok = rest[:i], true
		}
	}
	return val, ok
}

// ── auditd ────────────────────────────────────────────────────────────────

// Auditd is the state of the Linux audit daemon.
type Auditd struct {
	Installed bool
	Enabled   bool
	Active    bool
}

// ReadAuditd: installed = unit file present; enabled = linked into a .wants
// directory; active = its pid file names a live process.
func (r Root) ReadAuditd() Auditd {
	a := Auditd{Installed: r.UnitFile("auditd.service") != ""}
	if !a.Installed {
		return a
	}
	a.Enabled = r.UnitEnabled("auditd.service")
	for _, p := range []string{"/run/auditd.pid", "/var/run/auditd.pid"} {
		b, _ := r.ReadFile(p)
		if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
			if r.Exists(fmt.Sprintf("/proc/%d", pid), true) {
				a.Active = true
			}
		}
	}
	return a
}
