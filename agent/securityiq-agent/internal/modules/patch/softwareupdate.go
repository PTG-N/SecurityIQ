package patch

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// macLabelRe gates every label passed to `softwareupdate --install`. Apple
// labels are product names with versions and build numbers, e.g.
// "macOS Sonoma 14.2-23C64" or "Safari17.2VenturaAuto-17.2".
var macLabelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+(),-]{0,199}$`)

// SoftwareUpdate assesses with `softwareupdate --list` and installs with
// `softwareupdate --install <label>...`.
//
// Catalogue id: "mac-<label>", e.g. mac-macos_sonoma_14.2-23c64.
// Classification: "security" for Rapid/Background Security Responses and
// titles naming security or XProtect; "upgrade" for a new macOS major
// version; otherwise "update". Severity: security high, restart-requiring
// recommended updates medium, the rest low.
//
// softwareupdate has no simulation mode: a dry run only confirms that each
// label is still offered.
type SoftwareUpdate struct {
	Run     runner.Runner
	Timeout time.Duration
}

var _ Provider = (*SoftwareUpdate)(nil)

func (s *SoftwareUpdate) Name() string { return "softwareupdate" }

func (s *SoftwareUpdate) Available() error {
	if !s.Run.Available(runner.SoftwareUpdate) {
		return errors.New("softwareupdate not found")
	}
	return nil
}

// Assess implements Provider.
func (s *SoftwareUpdate) Assess(ctx context.Context) ([]Update, error) {
	res, err := s.Run.Run(ctx, runner.Request{Bin: runner.SoftwareUpdate, Args: []string{"--list"}, Timeout: 10 * time.Minute})
	if err != nil {
		return nil, fmt.Errorf("softwareupdate --list: %v: %s", err, runner.Tail(res.Stderr, 300))
	}
	// "No new software available." goes to stderr; stdout then has no labels.
	return dedupe(ParseSoftwareUpdateList(string(res.Stdout))), nil
}

var (
	suTitleRe = regexp.MustCompile(`Title: (.*?), Version: ([^,]*), Size: (\d+)\s*([KMG]i?B?)?`)
	suRecRe   = regexp.MustCompile(`Recommended: (YES|NO)`)
	suActRe   = regexp.MustCompile(`Action: ([A-Za-z-]+)`)
	majorRe   = regexp.MustCompile(`^macOS [A-Za-z ]+? (\d+)`)
	// macSecurityRe matches Rapid/Background Security Responses and the
	// XProtect / MRT / Gatekeeper data updates (matched on lower-cased text).
	macSecurityRe = regexp.MustCompile(`\b(security|xprotect\w*|mrt\w*|gatekeeper\w*)\b`)
)

// ParseSoftwareUpdateList parses macOS 10.15+ `softwareupdate --list`:
//
//   - Label: macOS Sonoma 14.2-23C64
//     Title: macOS Sonoma 14.2, Version: 14.2, Size: 7013310KiB, Recommended: YES, Action: restart,
func ParseSoftwareUpdateList(out string) []Update {
	var ups []Update
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		l := strings.TrimSpace(line)
		if !strings.HasPrefix(l, "* Label:") {
			continue
		}
		label := strings.TrimSpace(strings.TrimPrefix(l, "* Label:"))
		if label == "" {
			continue
		}
		u := Update{ID: CatalogID("mac", label), Source: "softwareupdate", Name: label, Title: label, Ref: label,
			Classification: ClassUpdate, Severity: events.SevLow}
		recommended := false
		if i+1 < len(lines) {
			detail := strings.TrimSpace(lines[i+1])
			if m := suTitleRe.FindStringSubmatch(detail); m != nil {
				u.Title, u.Version = m[1], strings.TrimSpace(m[2])
				u.SizeBytes = sizeBytes(m[3], m[4])
			}
			if m := suRecRe.FindStringSubmatch(detail); m != nil {
				recommended = m[1] == "YES"
			}
			if m := suActRe.FindStringSubmatch(detail); m != nil {
				u.VendorSeverity = "action:" + m[1]
				u.RebootRequired = m[1] == "restart" || m[1] == "shut-down"
			}
		}
		classifyMac(&u, recommended)
		ups = append(ups, u)
	}
	return ups
}

func classifyMac(u *Update, recommended bool) {
	t := strings.ToLower(u.Title + " " + u.Name)
	switch {
	case macSecurityRe.MatchString(t):
		u.Classification, u.Severity = ClassSecurity, events.SevHigh
	case majorRe.MatchString(u.Title) && isMajorOnly(u.Version):
		u.Classification, u.Severity = ClassUpgrade, events.SevLow
	case recommended && u.RebootRequired:
		u.Severity = events.SevMedium
	}
}

// isMajorOnly is true for "15" or "15.0": a new major release rather than a
// point update.
func isMajorOnly(v string) bool {
	v = strings.TrimSuffix(strings.TrimSpace(v), ".0")
	_, err := strconv.Atoi(v)
	return v != "" && err == nil
}

func sizeBytes(n, unit string) int64 {
	v, err := strconv.ParseInt(n, 10, 64)
	if err != nil {
		return 0
	}
	switch strings.ToUpper(strings.TrimSuffix(strings.TrimSuffix(unit, "B"), "i")) {
	case "K":
		return v << 10
	case "M":
		return v << 20
	case "G":
		return v << 30
	}
	return v
}

// Install implements Provider.
func (s *SoftwareUpdate) Install(ctx context.Context, ups []Update, dryRun bool) ([]Outcome, error) {
	for _, u := range ups {
		if !macLabelRe.MatchString(u.Ref) {
			return nil, fmt.Errorf("invalid softwareupdate label %q", u.Ref)
		}
	}
	out := make([]Outcome, 0, len(ups))
	if dryRun {
		current, err := s.Assess(ctx)
		offered := map[string]bool{}
		for _, c := range current {
			offered[c.Ref] = true
		}
		for _, u := range ups {
			o := Outcome{ID: u.ID, Status: OutSimulated, RebootRequired: u.RebootRequired}
			if err != nil {
				o.Status, o.Detail = OutFailed, err.Error()
			} else if !offered[u.Ref] {
				o.Status, o.Detail = OutFailed, "no longer offered by softwareupdate"
			}
			out = append(out, o)
		}
		return out, nil
	}
	args := []string{"--install"}
	for _, u := range ups {
		args = append(args, u.Ref)
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Hour
	}
	res, err := s.Run.Run(ctx, runner.Request{Bin: runner.SoftwareUpdate, Args: args, Timeout: timeout, MaxOutput: 1 << 20})
	detail := ""
	if err != nil {
		detail = "softwareupdate: " + err.Error() + ": " + runner.Tail(res.Stderr, 400)
	}
	for _, u := range ups {
		out = append(out, Outcome{ID: u.ID, Status: outUnknown, Detail: detail, RebootRequired: u.RebootRequired})
	}
	return out, nil
}

// RebootPending implements Provider. macOS has no reliable flag; the module
// relies on per-update "Action: restart" instead.
func (s *SoftwareUpdate) RebootPending(context.Context) (bool, error) { return false, nil }

// Reboot implements Provider.
func (s *SoftwareUpdate) Reboot(ctx context.Context) error { return posixReboot(ctx, s.Run) }
