package patch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/securityiq/agent/internal/events"
)

// Classification is the platform-neutral kind of an update. Policy
// auto-approval is expressed in these values.
type Classification string

const (
	ClassSecurity   Classification = "security"   // vendor security fix (MSRC, USN/DSA, RHSA/FEDORA Sec., Apple security)
	ClassCritical   Classification = "critical"   // Windows "Critical Updates" (non-security critical fixes)
	ClassDefinition Classification = "definition" // AV / malware definition updates
	ClassRollup     Classification = "rollup"     // Windows update rollups
	ClassUpdate     Classification = "update"     // ordinary bug-fix updates
	ClassFeature    Classification = "feature"    // feature packs, service packs
	ClassDriver     Classification = "driver"
	ClassUpgrade    Classification = "upgrade" // OS version upgrades
	ClassTool       Classification = "tool"
	ClassOther      Classification = "other"
)

var knownClasses = map[Classification]bool{
	ClassSecurity: true, ClassCritical: true, ClassDefinition: true, ClassRollup: true,
	ClassUpdate: true, ClassFeature: true, ClassDriver: true, ClassUpgrade: true,
	ClassTool: true, ClassOther: true,
}

// Update is one missing update found by a Provider.
type Update struct {
	// ID is the stable catalogue id INSTALL_PATCHES refers to.
	ID string `json:"id"`
	// Source names the provider: wua, apt, dnf, softwareupdate.
	Source string `json:"source"`
	// Name is the vendor's handle: KB number, package name, update label.
	Name           string          `json:"name"`
	Title          string          `json:"title,omitempty"`
	Version        string          `json:"version,omitempty"`         // candidate version
	CurrentVersion string          `json:"current_version,omitempty"` // installed version, where known
	Arch           string          `json:"arch,omitempty"`
	Classification Classification  `json:"classification"`
	Severity       events.Severity `json:"severity"`
	VendorSeverity string          `json:"vendor_severity,omitempty"`
	Advisories     []string        `json:"advisories,omitempty"` // KB, RHSA, CVE ids
	RebootRequired bool            `json:"reboot_required,omitempty"`
	SizeBytes      int64           `json:"size_bytes,omitempty"`
	// Ref is the exact provider-side install handle (WUA UpdateID, apt
	// pkg=version, dnf NEVRA, softwareupdate label). Never sent to the
	// server as an instruction; re-validated by the provider before use.
	Ref string `json:"ref"`
	// altID is an alternative catalogue id used when ID collides with
	// another update in the same assessment.
	altID string
	// Ambiguous marks an update whose id still collides; it is reported but
	// never installed.
	Ambiguous bool `json:"ambiguous,omitempty"`
}

// Outcome is the per-id result of an install.
type Outcome struct {
	ID             string `json:"id"`
	Status         string `json:"status"`
	Detail         string `json:"detail,omitempty"`
	RebootRequired bool   `json:"reboot_required,omitempty"`
}

// Outcome statuses.
const (
	OutInstalled  = "installed"
	OutSimulated  = "simulated"
	OutFailed     = "failed"
	OutNotMissing = "not_missing" // not in the latest assessment: nothing to do
	OutRefused    = "refused"     // excluded or not approved by policy
	outUnknown    = "unknown"     // provider could not attribute; verified by re-assessment
)

// Provider is one platform update source.
type Provider interface {
	// Name is the Update.Source value this provider produces.
	Name() string
	// Available reports nil if this provider can run on this host.
	Available() error
	// Assess lists missing updates. Read-only.
	Assess(ctx context.Context) ([]Update, error)
	// Install applies exactly the given updates (from the latest
	// assessment). With dryRun it only simulates. It returns one Outcome per
	// update; status "unknown" means the module must verify by re-assessing.
	Install(ctx context.Context, ups []Update, dryRun bool) ([]Outcome, error)
	// RebootPending reports whether the OS says a reboot is needed.
	RebootPending(ctx context.Context) (bool, error)
	// Reboot schedules a restart a few minutes out (only ever called from
	// the INSTALL_PATCHES handler, inside a window, when policy allows).
	Reboot(ctx context.Context) error
}

// catalogIDRe mirrors command.catalogIDRe; ids that fail it cannot be named
// in INSTALL_PATCHES.
var catalogIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

// ValidID reports whether s is a well-formed catalogue id.
func ValidID(s string) bool { return catalogIDRe.MatchString(s) }

// CatalogID builds a catalogue id from a provider prefix and vendor parts.
//
// The mapping is deterministic: lower-case; every character outside
// [a-z0-9._-] becomes "_"; parts are joined with "-". Ids longer than 128
// characters keep their first 111 characters and end with "-" plus 16 hex
// characters of the SHA-256 of the untruncated id.
//
//	CatalogID("apt", "openssl", "3.0.2-0ubuntu1.15")   = "apt-openssl-3.0.2-0ubuntu1.15"
//	CatalogID("apt", "bind9", "1:9.18.18-0ubuntu0.22.04.2") = "apt-bind9-1_9.18.18-0ubuntu0.22.04.2"
//	CatalogID("kb5031234")                              = "kb5031234"
func CatalogID(parts ...string) string {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteByte('-')
		}
		for _, r := range strings.ToLower(p) {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
				b.WriteRune(r)
			default:
				b.WriteByte('_')
			}
		}
	}
	id := b.String()
	if len(id) > 128 {
		sum := sha256.Sum256([]byte(id))
		id = id[:111] + "-" + hex.EncodeToString(sum[:8])
	}
	return id
}

// dedupe resolves id collisions inside one assessment: colliding updates
// switch to their altID if they have one, and anything still colliding is
// marked Ambiguous (reported, never installed).
func dedupe(ups []Update) []Update {
	count := func() map[string]int {
		c := map[string]int{}
		for _, u := range ups {
			c[u.ID]++
		}
		return c
	}
	c := count()
	for i := range ups {
		if c[ups[i].ID] > 1 && ups[i].altID != "" {
			ups[i].ID = ups[i].altID
		}
	}
	c = count()
	for i := range ups {
		if c[ups[i].ID] > 1 || !ValidID(ups[i].ID) {
			ups[i].Ambiguous = true
		}
	}
	return ups
}

var sevRank = map[events.Severity]int{
	events.SevInfo: 0, events.SevLow: 1, events.SevMedium: 2, events.SevHigh: 3, events.SevCritical: 4,
}

func maxSeverity(a, b events.Severity) events.Severity {
	if sevRank[b] > sevRank[a] {
		return b
	}
	return a
}

func validSeverity(s events.Severity) bool {
	_, ok := sevRank[s]
	return ok
}
