package config

import (
	"fmt"
	"sort"

	"github.com/securityiq/agent/internal/command"
)

// Impact of a remediation. High-impact items can lock people out of a sign-in
// method; enforcing one needs the command's approval_ref
// (CONFIG-ENFORCEMENT.md 4.1, 6.2). The server's HIGH_IMPACT_REMEDIATIONS
// list (wire/catalogue.ts) is checked against this file by a spec.
type Impact string

const (
	Low  Impact = "low"
	High Impact = "high"
)

// ParamSpec is one integer parameter with fixed bounds. There are no other
// parameter types: nothing a command sends can name a path, key, value
// name, service or program.
type ParamSpec struct {
	Name     string
	Min, Max int
	Default  int
}

// Remediation is one entry of the closed catalogue. Its behaviour is the
// platform backend registered under the same ID (backends_<os>.go).
type Remediation struct {
	ID         string
	CheckID    string // the posture rule (rules/baseline.json) that verifies it
	Platform   string // windows | linux | darwin
	Title      string
	Impact     Impact
	ReportOnly bool // audit mode only
	Params     []ParamSpec
	// Validate checks relations between parameters (after the bounds).
	Validate func(p Params) error
}

// Params are an item's parameters after defaults and bounds.
type Params map[string]int

var sysctlChecks = map[string]string{
	"send_redirects": "SR", "accept_redirects": "AR", "accept_source_route": "SRR", "tcp_syncookies": "SYN",
	"icmp_echo_ignore_broadcasts": "ICMPB", "log_martians": "MART", "kptr_restrict": "KPTR", "dmesg_restrict": "DMESG",
	"randomize_va_space": "ASLR", "protected_hardlinks": "HLINK", "protected_symlinks": "SLINK",
}

// catalogue is documented in docs/agent/CONTRACTS.md ("Configuration
// remediation catalogue") and CONFIG-ENFORCEMENT.md section 2. One line per
// entry: the server spec greps the ID and Impact fields of each line.
var catalogue = func() map[string]Remediation {
	list := []Remediation{
		// Windows
		{ID: "win.firewall.profiles", CheckID: "EP-FW-002", Platform: "windows", Impact: Low, Title: "Firewall on for the Domain, Private and Public profiles"},
		{ID: "win.smb1.disabled", CheckID: "EP-CFG-W-SMB1", Platform: "windows", Impact: Low, Title: "SMBv1 server disabled"},
		{ID: "win.lsa.protection", CheckID: "EP-CFG-W-LSA", Platform: "windows", Impact: High, Title: "LSA protection (RunAsPPL)"},
		{ID: "win.screen_lock.timeout", CheckID: "EP-CFG-W-LOCK", Platform: "windows", Impact: Low, Title: "Machine inactivity limit",
			Params: []ParamSpec{{"seconds", 60, 900, 600}}},
		{ID: "win.defender.realtime", CheckID: "EP-CFG-W-DEFENDER", Platform: "windows", Impact: Low, Title: "Defender real-time protection not disabled by policy"},
		{ID: "win.rdp.nla", CheckID: "EP-CFG-W-RDPNLA", Platform: "windows", Impact: High, Title: "Remote Desktop requires NLA"},
		{ID: "win.guest.disabled", CheckID: "EP-CFG-W-GUEST", Platform: "windows", Impact: Low, Title: "Built-in Guest account disabled"},
		{ID: "win.account_policy.password", CheckID: "EP-CFG-W-PWD", Platform: "windows", Impact: Low, Title: "Local password policy",
			Params: []ParamSpec{{"min_length", 8, 14, 12}, {"history", 0, 24, 10}, {"max_age_days", 0, 365, 0}},
			Validate: func(p Params) error {
				if a := p["max_age_days"]; a > 0 && a < 30 {
					return fmt.Errorf("max_age_days must be 0 (never) or 30-365, not %d", a)
				}
				return nil
			}},
		{ID: "win.account_policy.lockout", CheckID: "EP-CFG-W-LOCKOUT", Platform: "windows", Impact: High, Title: "Local account lockout policy",
			Params: []ParamSpec{{"threshold", 5, 50, 10}, {"duration_minutes", 15, 1440, 15}, {"window_minutes", 15, 1440, 15}},
			Validate: func(p Params) error {
				if p["window_minutes"] > p["duration_minutes"] {
					return fmt.Errorf("window_minutes (%d) may not exceed duration_minutes (%d)", p["window_minutes"], p["duration_minutes"])
				}
				return nil
			}},
		{ID: "win.audit_policy.baseline", CheckID: "EP-CFG-W-AUDIT", Platform: "windows", Impact: Low, Title: "Audit policy subcategories (success and failure)"},
		{ID: "win.bitlocker.status", CheckID: "EP-ENC-001-WIN", Platform: "windows", Impact: Low, ReportOnly: true, Title: "BitLocker protection status (report only)"},

		// Linux
		{ID: "linux.sshd.permit_root_login", CheckID: "EP-CFG-L-SSHROOT", Platform: "linux", Impact: High, Title: "sshd: PermitRootLogin no"},
		{ID: "linux.sshd.password_auth", CheckID: "EP-CFG-L-SSHPWD", Platform: "linux", Impact: High, Title: "sshd: PasswordAuthentication no"},
		{ID: "linux.unattended_upgrades", CheckID: "EP-CFG-L-AUTOUPD", Platform: "linux", Impact: Low, Title: "Automatic security updates"},
		{ID: "linux.auditd.enabled", CheckID: "EP-CFG-L-AUDITD", Platform: "linux", Impact: Low, Title: "auditd enabled and running"},

		// macOS
		{ID: "mac.firewall.enabled", CheckID: "EP-FW-002", Platform: "darwin", Impact: Low, Title: "Application firewall on"},
		{ID: "mac.gatekeeper.enabled", CheckID: "EP-CFG-M-GATEKEEPER", Platform: "darwin", Impact: Low, Title: "Gatekeeper on"},
		{ID: "mac.auto_updates", CheckID: "EP-CFG-M-AUTOUPD", Platform: "darwin", Impact: Low, Title: "Automatic macOS updates"},
		{ID: "mac.screen_lock", CheckID: "EP-LOCK-006", Platform: "darwin", Impact: Low, ReportOnly: true, Title: "Screen lock (report only: needs a configuration profile)"},
	}
	for name, code := range sysctlChecks {
		list = append(list, Remediation{ID: "linux.sysctl." + name, CheckID: "EP-CFG-L-SYSCTL-" + code, Platform: "linux",
			Impact: Low, Title: "Kernel setting " + name})
	}
	m := make(map[string]Remediation, len(list))
	for _, r := range list {
		if _, dup := m[r.ID]; dup {
			panic("config: duplicate remediation " + r.ID)
		}
		m[r.ID] = r
	}
	return m
}()

// Lookup returns a catalogue entry.
func Lookup(id string) (Remediation, bool) {
	r, ok := catalogue[id]
	return r, ok
}

// IDs lists the catalogue, sorted.
func IDs() []string {
	out := make([]string, 0, len(catalogue))
	for id := range catalogue {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Mode of a baseline item.
type Mode string

const (
	Audit             Mode = "audit"
	EnforceOnce       Mode = "enforce_once"
	EnforceContinuous Mode = "enforce_continuous"
)

// Item is a validated baseline item.
type Item struct {
	ID     string `json:"id"`
	Mode   Mode   `json:"mode"`
	Params Params `json:"params,omitempty"`
}

// resolve applies defaults and bounds to a parsed item of a known
// remediation. Any violation refuses the whole command (nothing changed).
func (r Remediation) resolve(it command.ConfigItem) (Item, error) {
	mode := Mode(it.Mode)
	if r.ReportOnly && mode != Audit {
		return Item{}, fmt.Errorf("%s is report-only; mode must be audit", r.ID)
	}
	p := Params{}
	declared := map[string]bool{}
	for _, ps := range r.Params {
		declared[ps.Name] = true
		v, ok := it.Params[ps.Name]
		if !ok {
			v = ps.Default
		}
		if v < ps.Min || v > ps.Max {
			return Item{}, fmt.Errorf("%s: %s=%d is outside %d-%d", r.ID, ps.Name, v, ps.Min, ps.Max)
		}
		p[ps.Name] = v
	}
	for name := range it.Params {
		if !declared[name] {
			return Item{}, fmt.Errorf("%s: undeclared parameter %q", r.ID, name)
		}
	}
	if r.Validate != nil {
		if err := r.Validate(p); err != nil {
			return Item{}, fmt.Errorf("%s: %w", r.ID, err)
		}
	}
	return Item{ID: r.ID, Mode: mode, Params: p}, nil
}
