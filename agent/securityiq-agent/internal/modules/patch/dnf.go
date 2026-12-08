package patch

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// Dnf assesses with `dnf -q check-update` joined with
// `dnf -q updateinfo list --security`, and installs with `dnf upgrade -y`
// pinned to the exact assessed NEVRA.
//
// Catalogue id: "dnf-<name>-<[epoch:]version-release>.<arch>" with ":"
// mapped to "_", e.g. dnf-openssl-libs-1_3.0.7-25.el9_3.x86_64.
// Classification is "security" when an advisory of type security covers
// the package; severity comes from the advisory (Critical, Important,
// Moderate, Low), otherwise "update" / low.
type Dnf struct {
	Run     runner.Runner
	Timeout time.Duration
}

var _ Provider = (*Dnf)(nil)

func (d *Dnf) Name() string { return "dnf" }

func (d *Dnf) Available() error {
	if !d.Run.Available(runner.Dnf) {
		return errors.New("dnf not found")
	}
	return nil
}

// Assess implements Provider.
func (d *Dnf) Assess(ctx context.Context) ([]Update, error) {
	res, err := d.Run.Run(ctx, runner.Request{Bin: runner.Dnf, Args: []string{"-q", "check-update"}, Timeout: 10 * time.Minute})
	// check-update exits 100 when updates are available, 0 when none.
	var ee *runner.ExitError
	if err != nil && !(errors.As(err, &ee) && ee.Code == 100) {
		return nil, fmt.Errorf("dnf check-update: %v: %s", err, runner.Tail(res.Stderr, 300))
	}
	ups := ParseDnfCheckUpdate(string(res.Stdout))
	if len(ups) == 0 {
		return ups, nil
	}
	sec, err := d.Run.Run(ctx, runner.Request{Bin: runner.Dnf, Args: []string{"-q", "updateinfo", "list", "--security"}, Timeout: 5 * time.Minute})
	if err == nil {
		ApplyDnfAdvisories(ups, ParseDnfUpdateinfo(string(sec.Stdout)))
	}
	// Without advisory data every update is still reported, as "update".
	return dedupe(ups), nil
}

// ParseDnfCheckUpdate parses `dnf -q check-update` output:
//
//	openssl-libs.x86_64      1:3.0.7-25.el9_3       baseos
//
// It tolerates the wrapped form dnf prints for long names (name alone on
// one line, version and repo on the next) and stops at "Obsoleting
// Packages".
func ParseDnfCheckUpdate(out string) []Update {
	var ups []Update
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		if strings.HasPrefix(l, "Obsoleting Packages") {
			break
		}
		f := strings.Fields(l)
		if len(f) == 1 && i+1 < len(lines) {
			next := strings.Fields(lines[i+1])
			if len(next) == 2 && strings.HasPrefix(lines[i+1], " ") {
				f = append(f, next...)
				i++
			}
		}
		if len(f) != 3 || strings.HasPrefix(l, "Last metadata") || strings.HasPrefix(l, "Security:") {
			continue
		}
		dot := strings.LastIndex(f[0], ".")
		if dot <= 0 {
			continue
		}
		name, arch, evr := f[0][:dot], f[0][dot+1:], f[1]
		if !pkgNameRe.MatchString(name) || !pkgVersionRe.MatchString(evr) || !pkgNameRe.MatchString(arch) {
			continue
		}
		nevra := name + "-" + evr + "." + arch
		ups = append(ups, Update{
			ID: CatalogID("dnf", name, evr+"."+arch), Source: "dnf", Name: name,
			Title: name + " " + evr, Version: evr, Arch: arch,
			Classification: ClassUpdate, Severity: events.SevLow, Ref: nevra,
			RebootRequired: rpmNeedsReboot(name),
		})
	}
	return ups
}

func rpmNeedsReboot(name string) bool {
	return name == "kernel" || strings.HasPrefix(name, "kernel-") || name == "glibc" || name == "systemd" || name == "linux-firmware"
}

// DnfAdvisory is one row of `dnf updateinfo list --security`.
type DnfAdvisory struct {
	ID       string
	Severity string // Critical, Important, Moderate, Low, None
	Name     string
	Arch     string
	EVR      string
}

// ParseDnfUpdateinfo parses dnf 4:
//
//	RHSA-2023:7549 Important/Sec. kernel-5.14.0-362.13.1.el9_3.x86_64
//
// and dnf 5:
//
//	Name           Type     Severity  Package                              Issued
//	RHSA-2023:7549 security Important kernel-5.14.0-362.13.1.el9_3.x86_64 2023-12-05 ...
func ParseDnfUpdateinfo(out string) []DnfAdvisory {
	var advs []DnfAdvisory
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		var id, sev, pkg string
		switch {
		case len(f) == 3 && strings.HasSuffix(f[1], "/Sec."):
			id, sev, pkg = f[0], strings.TrimSuffix(f[1], "/Sec."), f[2]
		case len(f) >= 4 && f[1] == "security" && f[0] != "Name":
			id, sev, pkg = f[0], f[2], f[3]
		default:
			continue
		}
		name, evr, arch, ok := splitNEVRA(pkg)
		if !ok {
			continue
		}
		advs = append(advs, DnfAdvisory{ID: id, Severity: sev, Name: name, Arch: arch, EVR: evr})
	}
	return advs
}

// splitNEVRA splits name-[epoch:]version-release.arch.
func splitNEVRA(s string) (name, evr, arch string, ok bool) {
	dot := strings.LastIndex(s, ".")
	if dot <= 0 {
		return "", "", "", false
	}
	arch, rest := s[dot+1:], s[:dot]
	rel := strings.LastIndex(rest, "-")
	if rel <= 0 {
		return "", "", "", false
	}
	ver := strings.LastIndex(rest[:rel], "-")
	if ver <= 0 {
		return "", "", "", false
	}
	return rest[:ver], rest[ver+1:], arch, true
}

// ApplyDnfAdvisories marks updates covered by a security advisory.
func ApplyDnfAdvisories(ups []Update, advs []DnfAdvisory) {
	for i := range ups {
		u := &ups[i]
		for _, a := range advs {
			if a.Name != u.Name || (a.Arch != u.Arch && a.Arch != "noarch") {
				continue
			}
			sev := dnfSeverity(a.Severity)
			if u.Classification != ClassSecurity || sevRank[sev] > sevRank[u.Severity] {
				u.Severity, u.VendorSeverity = sev, a.Severity
			}
			u.Classification = ClassSecurity
			if !contains(u.Advisories, a.ID) {
				u.Advisories = append(u.Advisories, a.ID)
			}
		}
	}
}

func dnfSeverity(s string) events.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return events.SevCritical
	case "important":
		return events.SevHigh
	case "moderate":
		return events.SevMedium
	case "low":
		return events.SevLow
	default:
		return events.SevMedium // a security advisory without a rating
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Install implements Provider.
func (d *Dnf) Install(ctx context.Context, ups []Update, dryRun bool) ([]Outcome, error) {
	args := []string{"-y", "-q", "upgrade"}
	if dryRun {
		args = []string{"-q", "--assumeno", "upgrade"}
	}
	for _, u := range ups {
		if _, _, _, ok := splitNEVRA(u.Ref); !ok || !pkgNameRe.MatchString(u.Ref) {
			return nil, fmt.Errorf("invalid dnf install handle %q", u.Ref)
		}
		args = append(args, u.Ref)
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Hour
	}
	res, err := d.Run.Run(ctx, runner.Request{Bin: runner.Dnf, Args: args, Timeout: timeout, MaxOutput: 1 << 20})
	out := make([]Outcome, 0, len(ups))
	if dryRun {
		// --assumeno resolves the transaction then aborts with exit 1.
		var ee *runner.ExitError
		ok := err == nil || (errors.As(err, &ee) && ee.Code == 1 && !strings.Contains(string(res.Stderr), "Error"))
		for _, u := range ups {
			o := Outcome{ID: u.ID, Status: OutSimulated, RebootRequired: u.RebootRequired}
			if !ok {
				o.Status, o.Detail = OutFailed, "simulation failed: "+runner.Tail(res.Stderr, 300)
			}
			out = append(out, o)
		}
		return out, nil
	}
	detail := ""
	if err != nil {
		detail = "dnf: " + err.Error() + ": " + runner.Tail(res.Stderr, 400)
	}
	for _, u := range ups {
		out = append(out, Outcome{ID: u.ID, Status: outUnknown, Detail: detail, RebootRequired: u.RebootRequired})
	}
	return out, nil
}

// RebootPending implements Provider via `dnf needs-restarting -r` (exit 1
// means a reboot is required). Hosts without the plugin report an error.
func (d *Dnf) RebootPending(ctx context.Context) (bool, error) {
	_, err := d.Run.Run(ctx, runner.Request{Bin: runner.Dnf, Args: []string{"-q", "needs-restarting", "-r"}, Timeout: 2 * time.Minute})
	var ee *runner.ExitError
	switch {
	case err == nil:
		return false, nil
	case errors.As(err, &ee) && ee.Code == 1:
		return true, nil
	default:
		return false, err
	}
}

// Reboot implements Provider.
func (d *Dnf) Reboot(ctx context.Context) error { return posixReboot(ctx, d.Run) }
