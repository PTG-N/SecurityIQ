package patch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// pkgNameRe and pkgVersionRe gate every package name and version that is
// passed to apt-get or dnf. They allow Debian/RPM name and version syntax
// (epochs, "+", "~", multiarch ":") and nothing a shell or option parser
// could misread: no leading "-", no spaces, no quotes.
var (
	pkgNameRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_:~-]*$`)
	pkgVersionRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_:~-]*$`)
)

// rebootRequiredFlag is written by Debian/Ubuntu maintainer scripts when a
// package needs a restart.
const rebootRequiredFlag = "/var/run/reboot-required"

// Apt assesses with `apt-get -s upgrade` (plus `apt list --upgradable` for
// held-back packages) and installs with `apt-get install --only-upgrade`
// pinned to the exact assessed versions.
//
// Catalogue id: "apt-<package>-<candidate version>", e.g.
// apt-openssl-3.0.2-0ubuntu1.15. Classification is "security" when any
// origin of the candidate is a *-security pocket, else "update". apt carries
// no vendor severity, so security updates are reported as high and the rest
// as low.
type Apt struct {
	Run runner.Runner
	// Stat is os.Stat; replaceable in tests.
	Stat func(string) (os.FileInfo, error)
	// Timeout bounds one install transaction.
	Timeout time.Duration
}

var _ Provider = (*Apt)(nil)

func (a *Apt) Name() string { return "apt" }

func (a *Apt) Available() error {
	if !a.Run.Available(runner.AptGet) {
		return errors.New("apt-get not found")
	}
	return nil
}

var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_MODE=l"}

// Assess implements Provider. Read-only: simulation and list only.
func (a *Apt) Assess(ctx context.Context) ([]Update, error) {
	res, err := a.Run.Run(ctx, runner.Request{Bin: runner.AptGet, Args: []string{"-s", "-q", "upgrade"}, Env: aptEnv, Timeout: 5 * time.Minute})
	if err != nil {
		return nil, fmt.Errorf("apt-get -s upgrade: %v: %s", err, runner.Tail(res.Stderr, 300))
	}
	ups := ParseAptSimulate(string(res.Stdout))
	return dedupe(ups), nil
}

// aptInstRe matches one simulated install line:
//
//	Inst openssl [3.0.2-0ubuntu1.14] (3.0.2-0ubuntu1.15 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
var aptInstRe = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) ([^\[\)]*?)\s*(?:\[([^\]]+)\])?\)`)

// ParseAptSimulate parses `apt-get -s upgrade` / `apt-get -s install` output.
func ParseAptSimulate(out string) []Update {
	var ups []Update
	for _, line := range strings.Split(out, "\n") {
		m := aptInstRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		name, cur, cand, origins, arch := m[1], m[2], m[3], m[4], m[5]
		ups = append(ups, aptUpdate(name, cur, cand, arch, splitOrigins(origins)))
	}
	return ups
}

// aptListRe matches one `apt list --upgradable` line:
//
//	openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.14]
var aptListRe = regexp.MustCompile(`^(\S+?)/(\S+) (\S+) (\S+) \[upgradable from: ([^\]]+)\]`)

// ParseAptList parses `apt list --upgradable` output. It is kept for
// captured diagnostics and as a cross-check in tests; the provider assesses
// with the simulation, which also reports exact origins.
func ParseAptList(out string) []Update {
	var ups []Update
	for _, line := range strings.Split(out, "\n") {
		m := aptListRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		ups = append(ups, aptUpdate(m[1], m[5], m[3], m[4], strings.Split(m[2], ",")))
	}
	return ups
}

func splitOrigins(s string) []string {
	var out []string
	for _, o := range strings.Split(s, ",") {
		if o = strings.TrimSpace(o); o != "" {
			out = append(out, o)
		}
	}
	return out
}

func aptUpdate(name, cur, cand, arch string, origins []string) Update {
	class, sev := ClassUpdate, events.SevLow
	for _, o := range origins {
		lo := strings.ToLower(o)
		if strings.Contains(lo, "-security") || strings.HasPrefix(lo, "debian-security") {
			class, sev = ClassSecurity, events.SevHigh
		}
	}
	u := Update{
		ID: CatalogID("apt", name, cand), Source: "apt", Name: name,
		Title: name + " " + cand, Version: cand, CurrentVersion: cur, Arch: arch,
		Classification: class, Severity: sev, Ref: name + "=" + cand,
	}
	if len(origins) > 0 {
		u.VendorSeverity = strings.Join(origins, ",")
	}
	base, _, _ := strings.Cut(name, ":") // libc6:i386 → libc6
	if strings.HasPrefix(base, "linux-image") || base == "libc6" || base == "systemd" {
		u.RebootRequired = true
	}
	return u
}

// aptRef splits and validates a "pkg=version" install handle.
func aptRef(ref string) (string, string, error) {
	name, ver, ok := strings.Cut(ref, "=")
	if !ok || !pkgNameRe.MatchString(name) || !pkgVersionRe.MatchString(ver) {
		return "", "", fmt.Errorf("invalid apt install handle %q", ref)
	}
	return name, ver, nil
}

// Install implements Provider.
func (a *Apt) Install(ctx context.Context, ups []Update, dryRun bool) ([]Outcome, error) {
	args := []string{"-q", "-y",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
		"install", "--only-upgrade"}
	if dryRun {
		args = []string{"-s", "-q", "install", "--only-upgrade"}
	}
	for _, u := range ups {
		name, ver, err := aptRef(u.Ref)
		if err != nil {
			return nil, err
		}
		args = append(args, name+"="+ver)
	}
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Hour
	}
	res, err := a.Run.Run(ctx, runner.Request{Bin: runner.AptGet, Args: args, Env: aptEnv, Timeout: timeout, MaxOutput: 1 << 20})
	out := make([]Outcome, 0, len(ups))
	if dryRun {
		planned := map[string]bool{}
		for _, p := range ParseAptSimulate(string(res.Stdout)) {
			planned[p.Name+"="+p.Version] = true
		}
		for _, u := range ups {
			o := Outcome{ID: u.ID, Status: OutSimulated, RebootRequired: u.RebootRequired}
			if err != nil {
				o.Status, o.Detail = OutFailed, "simulation failed: "+err.Error()+": "+runner.Tail(res.Stderr, 300)
			} else if !planned[u.Ref] {
				o.Status, o.Detail = OutFailed, "simulation would not upgrade this package"
			}
			out = append(out, o)
		}
		return out, nil
	}
	detail := ""
	if err != nil {
		detail = "apt-get: " + err.Error() + ": " + runner.Tail(res.Stderr, 400)
	}
	for _, u := range ups {
		out = append(out, Outcome{ID: u.ID, Status: outUnknown, Detail: detail, RebootRequired: u.RebootRequired})
	}
	return out, nil
}

// RebootPending implements Provider.
func (a *Apt) RebootPending(context.Context) (bool, error) {
	stat := a.Stat
	if stat == nil {
		stat = os.Stat
	}
	_, err := stat(rebootRequiredFlag)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// Reboot implements Provider.
func (a *Apt) Reboot(ctx context.Context) error { return posixReboot(ctx, a.Run) }

// rebootMessage is fixed text shown to logged-in users.
const rebootMessage = "SecurityIQ: restarting in 5 minutes to complete patch installation"

func posixReboot(ctx context.Context, r runner.Runner) error {
	_, err := r.Run(ctx, runner.Request{Bin: runner.Shutdown, Args: []string{"-r", "+5", rebootMessage}, Timeout: 30 * time.Second})
	return err
}
