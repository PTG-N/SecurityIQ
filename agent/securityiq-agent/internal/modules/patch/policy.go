package patch

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // IANA zones on Windows and minimal Linux images

	"github.com/securityiq/agent/internal/events"
)

// Config is the `patch` policy section. The schema is documented in
// docs/agent/proposals/patch-policy.md.
type Config struct {
	// AssessIntervalMinutes between scheduled assessments (±20% jitter).
	// Default 240, minimum 30, maximum 10080.
	AssessIntervalMinutes int `json:"assess_interval_minutes"`
	// MaintenanceWindows during which INSTALL_PATCHES may start. None means
	// installs are always refused.
	MaintenanceWindows []Window `json:"maintenance_windows"`
	// Timezone is an IANA zone ("Asia/Kolkata", "UTC"); empty means the
	// device's local time.
	Timezone string `json:"timezone"`
	// AutoApprove is the classification/severity rule under which an id is
	// installable. It never makes the agent install on its own: it filters
	// INSTALL_PATCHES and marks updates "eligible" in patch_status.
	AutoApprove Approval `json:"auto_approve"`
	// ApprovedIDs are installable regardless of AutoApprove. Exact ids, or a
	// prefix ending in "*".
	ApprovedIDs []string `json:"approved_ids"`
	// ExcludedIDs are never installed, even if approved. Same syntax.
	ExcludedIDs []string `json:"excluded_ids"`
	// Reboot is "never" (default) or "if_required_in_window".
	Reboot string `json:"reboot"`
	// DryRun makes every provider simulate only.
	DryRun bool `json:"dry_run"`
	// InstallTimeoutMinutes bounds one install transaction. Default 120,
	// minimum 10, maximum 480.
	InstallTimeoutMinutes int `json:"install_timeout_minutes"`
}

// Approval selects updates by classification and minimum severity.
type Approval struct {
	Classifications []Classification `json:"classifications"`
	MinSeverity     events.Severity  `json:"min_severity"`
}

// Window is one weekly maintenance window. Days name the day the window
// starts on; a window whose end is not after its start runs past midnight.
type Window struct {
	Days  []string `json:"days"`  // mon..sun, or "*" for every day
	Start string   `json:"start"` // HH:MM, 24-hour
	End   string   `json:"end"`   // HH:MM, 24-hour; "24:00" allowed
}

// Reboot behaviours.
const (
	RebootNever          = "never"
	RebootIfRequiredInWn = "if_required_in_window"
)

// policy is the validated, ready-to-use form of Config.
type policy struct {
	cfg      Config
	interval time.Duration
	timeout  time.Duration
	loc      *time.Location
	windows  []window
	classes  map[Classification]bool
	minSev   events.Severity
	approved []string
	excluded []string
}

type window struct {
	days       [7]bool
	start, end int // minutes after midnight; end may be 1440
}

var idPatternRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}\*?$`)

var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

// defaultConfig applies when the policy document has no `patch` section.
// It assesses but cannot install: there is no maintenance window.
func defaultConfig() Config {
	return Config{
		AssessIntervalMinutes: 240,
		AutoApprove:           Approval{Classifications: []Classification{ClassSecurity, ClassCritical}, MinSeverity: events.SevLow},
		Reboot:                RebootNever,
		InstallTimeoutMinutes: 120,
	}
}

// parsePolicy validates a section. Any invalid value rejects the whole
// section, and the module keeps its previous policy.
func parsePolicy(section json.RawMessage) (*policy, error) {
	cfg := defaultConfig()
	if len(section) > 0 && string(section) != "null" {
		if err := json.Unmarshal(section, &cfg); err != nil {
			return nil, fmt.Errorf("patch policy: %w", err)
		}
	}
	p := &policy{cfg: cfg, classes: map[Classification]bool{}}

	switch {
	case cfg.AssessIntervalMinutes == 0:
		cfg.AssessIntervalMinutes = 240
	case cfg.AssessIntervalMinutes < 30:
		cfg.AssessIntervalMinutes = 30
	case cfg.AssessIntervalMinutes > 10080:
		cfg.AssessIntervalMinutes = 10080
	}
	p.interval = time.Duration(cfg.AssessIntervalMinutes) * time.Minute

	switch {
	case cfg.InstallTimeoutMinutes == 0:
		cfg.InstallTimeoutMinutes = 120
	case cfg.InstallTimeoutMinutes < 10:
		cfg.InstallTimeoutMinutes = 10
	case cfg.InstallTimeoutMinutes > 480:
		cfg.InstallTimeoutMinutes = 480
	}
	p.timeout = time.Duration(cfg.InstallTimeoutMinutes) * time.Minute

	switch cfg.Reboot {
	case "":
		cfg.Reboot = RebootNever
	case RebootNever, RebootIfRequiredInWn:
	default:
		return nil, fmt.Errorf("patch policy: reboot must be %q or %q", RebootNever, RebootIfRequiredInWn)
	}

	if cfg.Timezone == "" || strings.EqualFold(cfg.Timezone, "local") {
		p.loc = time.Local
	} else {
		loc, err := time.LoadLocation(cfg.Timezone)
		if err != nil {
			return nil, fmt.Errorf("patch policy: timezone %q: %v", cfg.Timezone, err)
		}
		p.loc = loc
	}

	for i, w := range cfg.MaintenanceWindows {
		pw, err := parseWindow(w)
		if err != nil {
			return nil, fmt.Errorf("patch policy: maintenance_windows[%d]: %v", i, err)
		}
		p.windows = append(p.windows, pw)
	}

	for _, c := range cfg.AutoApprove.Classifications {
		if !knownClasses[c] {
			return nil, fmt.Errorf("patch policy: unknown classification %q", c)
		}
		p.classes[c] = true
	}
	p.minSev = cfg.AutoApprove.MinSeverity
	if p.minSev == "" {
		p.minSev = events.SevLow
	}
	if !validSeverity(p.minSev) {
		return nil, fmt.Errorf("patch policy: invalid min_severity %q", p.minSev)
	}

	for _, list := range []struct {
		name string
		in   []string
		out  *[]string
	}{{"approved_ids", cfg.ApprovedIDs, &p.approved}, {"excluded_ids", cfg.ExcludedIDs, &p.excluded}} {
		for _, id := range list.in {
			if !idPatternRe.MatchString(id) {
				return nil, fmt.Errorf("patch policy: %s entry %q is not a catalogue id or prefix*", list.name, id)
			}
			*list.out = append(*list.out, id)
		}
	}
	p.cfg = cfg
	return p, nil
}

func parseWindow(w Window) (window, error) {
	var pw window
	if len(w.Days) == 0 {
		return pw, fmt.Errorf("days is empty")
	}
	for _, d := range w.Days {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "*" {
			for i := range pw.days {
				pw.days[i] = true
			}
			continue
		}
		if len(d) > 3 {
			d = d[:3] // "monday" → "mon"
		}
		wd, ok := weekdays[d]
		if !ok {
			return pw, fmt.Errorf("unknown day %q", d)
		}
		pw.days[wd] = true
	}
	var err error
	if pw.start, err = hhmm(w.Start, false); err != nil {
		return pw, fmt.Errorf("start: %v", err)
	}
	if pw.end, err = hhmm(w.End, true); err != nil {
		return pw, fmt.Errorf("end: %v", err)
	}
	if pw.start == pw.end {
		return pw, fmt.Errorf("start and end are equal; use 00:00–24:00 for a whole day")
	}
	return pw, nil
}

func hhmm(s string, allow24 bool) (int, error) {
	h, m, ok := strings.Cut(s, ":")
	if !ok || len(h) != 2 || len(m) != 2 {
		return 0, fmt.Errorf("%q is not HH:MM", s)
	}
	hi, err1 := strconv.Atoi(h)
	mi, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || mi < 0 || mi > 59 || hi < 0 || hi > 24 || (hi == 24 && (mi != 0 || !allow24)) {
		return 0, fmt.Errorf("%q is not a valid time", s)
	}
	return hi*60 + mi, nil
}

// at returns the wall-clock time mins minutes after midnight on day's date
// in loc (mins may be 1440, which normalises to the next midnight). Using
// time.Date keeps window edges on the wall clock across DST changes.
func at(day time.Time, mins int, loc *time.Location) time.Time {
	return time.Date(day.Year(), day.Month(), day.Day(), mins/60, mins%60, 0, 0, loc)
}

// inWindow reports whether t falls inside any maintenance window, and if so
// when that window closes.
func (p *policy) inWindow(t time.Time) (bool, time.Time) {
	lt := t.In(p.loc)
	mins := lt.Hour()*60 + lt.Minute()
	yesterday := (lt.Weekday() + 6) % 7
	for _, w := range p.windows {
		if w.end > w.start {
			if w.days[lt.Weekday()] && mins >= w.start && mins < w.end {
				return true, at(lt, w.end, p.loc)
			}
			continue
		}
		// Crosses midnight: [start, 24:00) on a listed day, [00:00, end) the day after.
		if w.days[lt.Weekday()] && mins >= w.start {
			return true, at(lt.AddDate(0, 0, 1), w.end, p.loc)
		}
		if w.days[yesterday] && mins < w.end {
			return true, at(lt, w.end, p.loc)
		}
	}
	return false, time.Time{}
}

// nextWindow returns the next time a window opens after t (zero if none).
func (p *policy) nextWindow(t time.Time) time.Time {
	lt := t.In(p.loc)
	var best time.Time
	for d := 0; d <= 7; d++ {
		day := lt.AddDate(0, 0, d)
		for _, w := range p.windows {
			if !w.days[day.Weekday()] {
				continue
			}
			open := at(day, w.start, p.loc)
			if open.After(t) && (best.IsZero() || open.Before(best)) {
				best = open
			}
		}
	}
	return best
}

func matchID(patterns []string, id string) bool {
	for _, p := range patterns {
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(id, strings.TrimSuffix(p, "*")) {
				return true
			}
		} else if p == id {
			return true
		}
	}
	return false
}

// approve decides whether u may be installed, and why not.
func (p *policy) approve(u Update) (bool, string) {
	if matchID(p.excluded, u.ID) {
		return false, "excluded by policy"
	}
	if u.Ambiguous {
		return false, "catalogue id is ambiguous on this device"
	}
	if matchID(p.approved, u.ID) {
		return true, ""
	}
	if p.classes[u.Classification] && sevRank[u.Severity] >= sevRank[p.minSev] {
		return true, ""
	}
	return false, fmt.Sprintf("not approved by policy (classification %s, severity %s)", u.Classification, u.Severity)
}
