// Package netscan is the in-house network vulnerability scanner (decision 14,
// item 1b). A scanner node (cmd/scanner) pulls signed scan jobs from the
// control plane, verifies them here, probes only the approved scope with
// non-destructive checks, and uploads what it found.
//
// Safety model (docs/agent/SCANNER.md):
//
//   - A job is data, never code. It names targets, a profile from a closed
//     set, rate limits and a time window. Nothing in it is run (rule 1).
//   - Every job is verified before anything is probed: the command-key
//     signature over the domain-separated signing bytes below, the scanner
//     and tenant it is for, the window and expiry, the profile, the limits,
//     and that every target lies inside the server's approved ranges AND
//     inside the ranges the operator pinned on the scanner itself. Any
//     failure refuses the whole job (fail closed, rule 4).
//   - Every connection goes through Prober, which checks the address against
//     the verified scope again, waits for the global and per-host rate
//     limiter, stops at the end of the window and writes the probe to the
//     audit log before dialling.
package netscan

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

// SigningDomain separates scan-job signatures from every other use of the
// command key (docs/agent/WIRE.md "Scan job signature").
const SigningDomain = "securityiq-scan-job-v1"

// Profile is the closed set of things a job may ask for.
type Profile string

const (
	// ProfileDiscovery finds live hosts and open TCP ports. It sends no
	// application payload at all.
	ProfileDiscovery Profile = "discovery"
	// ProfileStandard adds service fingerprinting, TLS, HTTP and weak
	// configuration checks.
	ProfileStandard Profile = "standard"
	// ProfileTLSOnly is discovery plus the TLS checks on ports that speak TLS.
	ProfileTLSOnly Profile = "tls-only"
	// ProfileWeb is discovery plus the non-destructive HTTP(S) checks on
	// the HTTP and HTTPS ports only (decision 15, web scans): GET requests
	// to "/" and a fixed list of paths, no body, no credentials.
	ProfileWeb Profile = "web"
)

// Profiles lists every profile a job may name.
func Profiles() []Profile {
	return []Profile{ProfileDiscovery, ProfileStandard, ProfileTLSOnly, ProfileWeb}
}

func validProfile(p Profile) bool {
	for _, x := range Profiles() {
		if p == x {
			return true
		}
	}
	return false
}

// Hard ceilings. A signed job cannot raise them.
const (
	MaxHostsPerJob            = 65536
	MaxProbesPerSecond        = 2000
	MaxProbesPerHostPerSecond = 100
	MaxConcurrency            = 256
	MaxWindow                 = 24 * time.Hour
	MaxTargets                = 256
	MaxRanges                 = 256
	clockSkew                 = 2 * time.Minute
)

// Rate is the job's rate limits.
type Rate struct {
	MaxProbesPerSecond        int `json:"max_probes_per_second"`
	MaxProbesPerHostPerSecond int `json:"max_probes_per_host_per_second"`
	MaxConcurrency            int `json:"max_concurrency"`
}

// Job is a scan job exactly as the control plane sends it. Times are Unix
// seconds. Signature is the command key's signature (Ed25519, or ES256 r||s)
// over SigningBytes, standard base64 in JSON.
type Job struct {
	ID                string   `json:"id"`
	ScannerID         string   `json:"scanner_id"`
	TenantID          string   `json:"tenant_id"`
	Profile           Profile  `json:"profile"`
	ApprovalRef       string   `json:"approval_ref"`
	Targets           []string `json:"targets"`
	ApprovedRanges    []string `json:"approved_ranges"`
	Rate              Rate     `json:"rate"`
	TopPorts          int      `json:"top_ports"`
	AllowAnonymousFTP bool     `json:"allow_anonymous_ftp"`
	IssuedAt          int64    `json:"issued_at"`
	ExpiresAt         int64    `json:"expires_at"`
	NotBefore         int64    `json:"not_before"`
	NotAfter          int64    `json:"not_after"`
	Signature         []byte   `json:"signature"`
}

// SigningBytes is what the control plane signs: length-prefixed fields,
// each `<decimal byte length>:<bytes>\n`, in this order:
//
//	SigningDomain, id, scanner_id, tenant_id, profile, approval_ref,
//	issued_at, expires_at, not_before, not_after,
//	max_probes_per_second, max_probes_per_host_per_second, max_concurrency,
//	top_ports, allow_anonymous_ftp ("true" or "false"),
//	number of approved ranges, then each range sorted (byte order),
//	number of targets, then each target sorted (byte order)
//
// Lists are sorted so the signature does not depend on the order the server
// stored them in. The golden vector is in WIRE.md and job_test.go.
func (j Job) SigningBytes() []byte {
	var b strings.Builder
	field := func(s string) {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
		b.WriteByte('\n')
	}
	num := func(n int64) { field(strconv.FormatInt(n, 10)) }
	list := func(xs []string) {
		s := append([]string(nil), xs...)
		sort.Strings(s)
		num(int64(len(s)))
		for _, x := range s {
			field(x)
		}
	}
	field(SigningDomain)
	field(j.ID)
	field(j.ScannerID)
	field(j.TenantID)
	field(string(j.Profile))
	field(j.ApprovalRef)
	num(j.IssuedAt)
	num(j.ExpiresAt)
	num(j.NotBefore)
	num(j.NotAfter)
	num(int64(j.Rate.MaxProbesPerSecond))
	num(int64(j.Rate.MaxProbesPerHostPerSecond))
	num(int64(j.Rate.MaxConcurrency))
	num(int64(j.TopPorts))
	field(strconv.FormatBool(j.AllowAnonymousFTP))
	list(j.ApprovedRanges)
	list(j.Targets)
	return []byte(b.String())
}

// ErrRefused wraps every reason a job is not run.
var ErrRefused = errors.New("scan job refused")

// Verifier decides whether a job may run. Every field is required; a
// missing key, scanner id, tenant or local allow list refuses every job.
type Verifier struct {
	ScannerID string
	TenantID  string
	// Key verifies the control plane's command-key signatures.
	Key sigkey.Verifier
	// LocalAllow is the operator's own pin on this scanner node
	// (--allow): no job may reach outside it, whatever the server signed.
	LocalAllow []netip.Prefix
	Now        func() time.Time
	// Seen reports whether a job id was already accepted on this node.
	Seen func(id string) bool
}

var jobIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Plan is a verified job: what the runner may do and nothing more.
type Plan struct {
	Job      Job
	Scope    *Scope
	Targets  []Target
	NotAfter time.Time
}

// Verify returns a Plan only if the job may run now. The signature is
// checked first, so nothing in an unsigned job is trusted.
func (v *Verifier) Verify(j Job) (*Plan, error) {
	refuse := func(format string, a ...interface{}) (*Plan, error) {
		return nil, fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, a...))
	}
	if !sigkey.Usable(v.Key) {
		return refuse("no command key: the scanner is not enrolled")
	}
	if v.ScannerID == "" || v.TenantID == "" {
		return refuse("scanner identity is incomplete")
	}
	if len(v.LocalAllow) == 0 {
		return refuse("no local allow list (--allow): this scanner may scan nothing")
	}
	if len(j.Signature) == 0 || !v.Key.Verify(j.SigningBytes(), j.Signature) {
		return refuse("bad signature")
	}
	if j.ScannerID != v.ScannerID {
		return refuse("job is for scanner %q", j.ScannerID)
	}
	if j.TenantID != v.TenantID {
		return refuse("job is for another tenant")
	}
	if !jobIDRe.MatchString(j.ID) {
		return refuse("malformed job id")
	}
	if !validProfile(j.Profile) {
		return refuse("unknown profile %q", j.Profile)
	}
	if j.ApprovalRef == "" {
		return refuse("job has no approval reference")
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	t := now()
	issued, expires := time.Unix(j.IssuedAt, 0), time.Unix(j.ExpiresAt, 0)
	notBefore, notAfter := time.Unix(j.NotBefore, 0), time.Unix(j.NotAfter, 0)
	switch {
	case j.IssuedAt <= 0 || j.ExpiresAt <= 0 || j.NotBefore <= 0 || j.NotAfter <= 0:
		return refuse("issued_at, expires_at, not_before and not_after are required")
	case !notAfter.After(notBefore):
		return refuse("the window ends before it starts")
	case notAfter.Sub(notBefore) > MaxWindow:
		return refuse("the window is longer than %s", MaxWindow)
	case expires.After(notAfter):
		return refuse("expires_at is after the end of the window")
	case expires.Sub(issued) > MaxWindow:
		return refuse("the job lives longer than %s", MaxWindow)
	case issued.After(t.Add(clockSkew)):
		return refuse("issued in the future")
	case t.After(expires):
		return refuse("expired at %s", expires.UTC().Format(time.RFC3339))
	case t.Add(clockSkew).Before(notBefore):
		return refuse("the window opens at %s", notBefore.UTC().Format(time.RFC3339))
	}
	r := j.Rate
	switch {
	case r.MaxProbesPerSecond < 1 || r.MaxProbesPerSecond > MaxProbesPerSecond:
		return refuse("max_probes_per_second must be 1..%d", MaxProbesPerSecond)
	case r.MaxProbesPerHostPerSecond < 1 || r.MaxProbesPerHostPerSecond > MaxProbesPerHostPerSecond:
		return refuse("max_probes_per_host_per_second must be 1..%d", MaxProbesPerHostPerSecond)
	case r.MaxProbesPerHostPerSecond > r.MaxProbesPerSecond:
		return refuse("the per-host rate is above the global rate")
	case r.MaxConcurrency < 1 || r.MaxConcurrency > MaxConcurrency:
		return refuse("max_concurrency must be 1..%d", MaxConcurrency)
	case j.TopPorts < 1 || j.TopPorts > len(TopPorts):
		return refuse("top_ports must be 1..%d", len(TopPorts))
	}
	if j.AllowAnonymousFTP && j.Profile != ProfileStandard {
		return refuse("anonymous FTP login is only part of the standard profile")
	}
	if len(j.Targets) == 0 || len(j.Targets) > MaxTargets {
		return refuse("a job names 1..%d targets", MaxTargets)
	}
	if len(j.ApprovedRanges) == 0 || len(j.ApprovedRanges) > MaxRanges {
		return refuse("a job carries 1..%d approved ranges", MaxRanges)
	}
	scope, err := NewScope(j.ApprovedRanges, v.LocalAllow)
	if err != nil {
		return refuse("%v", err)
	}
	targets := make([]Target, 0, len(j.Targets))
	hosts := 0
	for _, s := range j.Targets {
		tg, err := ParseTarget(s)
		if err != nil {
			return refuse("%v", err)
		}
		if tg.IsPrefix() {
			if !scope.ContainsPrefix(tg.Prefix) {
				return refuse("target %s is outside the approved scope", s)
			}
			hosts += tg.HostCount()
		} else {
			hosts++ // a name: every address it resolves to is checked at scan time
		}
		if hosts > MaxHostsPerJob {
			return refuse("the job covers more than %d hosts", MaxHostsPerJob)
		}
		targets = append(targets, tg)
	}
	// Recorded last: a refused job can be fixed and sent again under the
	// same id; an accepted one never runs twice.
	if v.Seen != nil && v.Seen(j.ID) {
		return refuse("job %s already ran on this scanner", j.ID)
	}
	return &Plan{Job: j, Scope: scope, Targets: targets, NotAfter: notAfter}, nil
}
