package prevent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

// Duration is a time.Duration written in JSON as a Go duration string
// ("30s", "24h").
type Duration time.Duration

// UnmarshalJSON accepts a duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"30s\" or \"24h\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	if v < 0 {
		return fmt.Errorf("duration %q is negative", s)
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes a duration string.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// Policy is the "prevent" section of the signed policy document. The schema
// is documented in docs/agent/proposals/prevent-policy.md.
type Policy struct {
	Enabled           *bool           `json:"enabled,omitempty"`
	SigningPublicKeys []string        `json:"signing_public_keys"`
	HashSets          []string        `json:"hash_sets"`
	RuleSets          []string        `json:"rule_sets"`
	Exclusions        []string        `json:"exclusions"`
	Limits            LimitsPolicy    `json:"limits"`
	Schedule          *SchedulePolicy `json:"schedule,omitempty"`
	OnAccess          OnAccessPolicy  `json:"on_access"`
	Canaries          CanaryPolicy    `json:"canaries"`
	MassModification  MassModPolicy   `json:"mass_modification"`
	keys              []sigkey.PublicKey
}

// LimitsPolicy bounds every scan.
type LimitsPolicy struct {
	MaxFiles       int      `json:"max_files,omitempty"`
	MaxDepth       int      `json:"max_depth,omitempty"`
	MaxFileSizeMB  int64    `json:"max_file_size_mb,omitempty"`
	MaxScanMB      int64    `json:"max_scan_mb,omitempty"`
	MaxDuration    Duration `json:"max_duration,omitempty"`
	MaxFindings    int      `json:"max_findings,omitempty"`
	BudgetWait     Duration `json:"budget_wait,omitempty"`
	FollowSymlinks bool     `json:"follow_symlinks,omitempty"`
}

// SchedulePolicy configures the periodic scan.
type SchedulePolicy struct {
	Interval Duration `json:"interval"`
	Jitter   Duration `json:"jitter,omitempty"`
	Paths    []string `json:"paths"`
}

// OnAccessPolicy configures scanning of files reported by telemetry.
type OnAccessPolicy struct {
	Enabled   bool `json:"enabled,omitempty"`
	QueueSize int  `json:"queue_size,omitempty"`
}

// CanaryPolicy configures ransomware canaries (decision 2). Canaries are on
// by default and live only in agent-owned folders (canary_folders.go).
type CanaryPolicy struct {
	// Enabled switches canaries on or off (default true). Off removes the
	// agent's canaries and canary folders.
	Enabled *bool `json:"enabled,omitempty"`
	// ExtraRoots are additional volumes (absolute mount points or drive
	// roots); the module creates one agent-owned canary folder in each.
	ExtraRoots    []string `json:"extra_roots,omitempty"`
	CheckInterval Duration `json:"check_interval,omitempty"`
	// Dirs is no longer accepted: decision 2 forbids canaries in users' own
	// folders. A non-empty list refuses the policy.
	Dirs []string `json:"dirs,omitempty"`
	// Deploy is deprecated and ignored (canaries are on unless Enabled is
	// false); still accepted so older policy documents do not fail.
	Deploy *bool `json:"deploy,omitempty"`
}

// on reports whether canaries are enabled (default true).
func (c CanaryPolicy) on() bool { return c.Enabled == nil || *c.Enabled }

// MassModPolicy tunes the mass-modification heuristic.
type MassModPolicy struct {
	Window    Duration `json:"window,omitempty"`
	Threshold int      `json:"threshold,omitempty"`
	Cooldown  Duration `json:"cooldown,omitempty"`
}

// Hard ceilings: policy may lower limits, never raise them past these.
const (
	ceilScanMB     = 64
	ceilFileSizeMB = 4096
	ceilQueue      = 4096
	floorInterval  = time.Hour
	floorCheck     = 5 * time.Second
	floorThreshold = 10
	defaultQueue   = 256
	defaultCheck   = 30 * time.Second
	maxPolicyPaths = 256
	maxCanaryRoots = 32
	maxPolicyKeys  = 8
	maxPolicySets  = 64
)

// ParsePolicy decodes and validates a policy section. An empty section
// yields the defaults, which load no signature sets (scans are refused
// until a signed set is configured).
func ParsePolicy(section json.RawMessage) (*Policy, error) {
	p := &Policy{}
	if len(bytes.TrimSpace(section)) > 0 && string(bytes.TrimSpace(section)) != "null" {
		dec := json.NewDecoder(bytes.NewReader(section))
		dec.DisallowUnknownFields()
		if err := dec.Decode(p); err != nil {
			return nil, fmt.Errorf("prevent policy: %v", err)
		}
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("prevent policy: %v", err)
	}
	return p, nil
}

// isAbs reports whether a policy path is absolute (a Unix path or a
// Windows drive path). UNC and device paths are refused before this is
// asked (checkPathSyntax, SR-04).
func isAbs(p string) bool {
	return !remotePrefix(p) && (strings.HasPrefix(p, "/") || isWindowsDriveAbs(p))
}

// checkArtefactPath allows an absolute local path or a plain path relative
// to the state directory (no '..', no drive or root prefix).
func checkArtefactPath(f string) error {
	if remotePrefix(f) || strings.HasPrefix(f, "/") || isWindowsDriveAbs(f) {
		return checkPathSyntax(f)
	}
	if err := checkPatternSafe(f); err != nil {
		return err
	}
	if hasDotDot(f) || strings.ContainsRune(f, ':') || strings.HasPrefix(f, `\`) {
		return fmt.Errorf("%w: %q must be absolute or relative to the state directory, without '..'", errUnsafePath, f)
	}
	return nil
}

func hasDotDot(p string) bool {
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

func (p *Policy) validate() error {
	if len(p.SigningPublicKeys) > maxPolicyKeys {
		return fmt.Errorf("at most %d signing_public_keys", maxPolicyKeys)
	}
	for i, k := range p.SigningPublicKeys {
		pk, err := ParseSigningKey(k)
		if err != nil {
			return fmt.Errorf("signing_public_keys[%d]: %v", i, err)
		}
		p.keys = append(p.keys, pk)
	}
	if len(p.HashSets)+len(p.RuleSets) > 0 && len(p.keys) == 0 {
		return fmt.Errorf("hash_sets/rule_sets are configured but signing_public_keys is empty; refusing unsigned sets")
	}
	if len(p.HashSets) > maxPolicySets || len(p.RuleSets) > maxPolicySets {
		return fmt.Errorf("at most %d hash_sets and %d rule_sets", maxPolicySets, maxPolicySets)
	}
	for _, list := range [][]string{p.HashSets, p.RuleSets} {
		for _, f := range list {
			if err := checkArtefactPath(f); err != nil {
				return fmt.Errorf("artefact path: %v", err)
			}
		}
	}
	if len(p.Exclusions) > maxPolicyPaths {
		return fmt.Errorf("at most %d exclusions", maxPolicyPaths)
	}
	for _, ex := range p.Exclusions {
		if err := checkPatternSafe(ex); err != nil {
			return fmt.Errorf("exclusions: %v", err)
		}
	}
	l := &p.Limits
	if l.MaxFiles < 0 || l.MaxDepth < 0 || l.MaxFileSizeMB < 0 || l.MaxScanMB < 0 || l.MaxFindings < 0 {
		return fmt.Errorf("limits must not be negative")
	}
	if l.MaxScanMB > ceilScanMB {
		return fmt.Errorf("limits.max_scan_mb %d exceeds the ceiling of %d", l.MaxScanMB, ceilScanMB)
	}
	if l.MaxFileSizeMB > ceilFileSizeMB {
		return fmt.Errorf("limits.max_file_size_mb %d exceeds the ceiling of %d", l.MaxFileSizeMB, ceilFileSizeMB)
	}
	if s := p.Schedule; s != nil {
		if time.Duration(s.Interval) < floorInterval {
			return fmt.Errorf("schedule.interval must be at least %s", floorInterval)
		}
		if time.Duration(s.Jitter) > time.Duration(s.Interval) {
			return fmt.Errorf("schedule.jitter must not exceed schedule.interval")
		}
		if len(s.Paths) == 0 || len(s.Paths) > maxPolicyPaths {
			return fmt.Errorf("schedule.paths needs 1 to %d absolute paths", maxPolicyPaths)
		}
		for _, sp := range s.Paths {
			if err := checkPathSyntax(sp); err != nil {
				return fmt.Errorf("schedule.paths: %v", err)
			}
		}
	}
	if q := p.OnAccess.QueueSize; q < 0 || q > ceilQueue {
		return fmt.Errorf("on_access.queue_size must be 0..%d", ceilQueue)
	}
	if len(p.Canaries.Dirs) > 0 {
		return fmt.Errorf("canaries.dirs is no longer supported: canaries live only in agent-owned folders (decision 2); use canaries.extra_roots for additional volumes")
	}
	if len(p.Canaries.ExtraRoots) > maxCanaryRoots {
		return fmt.Errorf("at most %d canaries.extra_roots", maxCanaryRoots)
	}
	for _, d := range p.Canaries.ExtraRoots {
		if err := checkPathSyntax(d); err != nil {
			return fmt.Errorf("canaries.extra_roots: %v", err)
		}
	}
	if ci := time.Duration(p.Canaries.CheckInterval); ci != 0 && ci < floorCheck {
		return fmt.Errorf("canaries.check_interval must be at least %s", floorCheck)
	}
	if t := p.MassModification.Threshold; t != 0 && t < floorThreshold {
		return fmt.Errorf("mass_modification.threshold must be at least %d", floorThreshold)
	}
	return nil
}

// IsEnabled reports whether the module should run (default true).
func (p *Policy) IsEnabled() bool { return p.Enabled == nil || *p.Enabled }

// ScanLimits converts the policy limits into scan Limits.
func (p *Policy) ScanLimits() Limits {
	l := p.Limits
	return Limits{
		MaxFiles:       l.MaxFiles,
		MaxDepth:       l.MaxDepth,
		MaxFileSize:    l.MaxFileSizeMB << 20,
		MaxScanBytes:   l.MaxScanMB << 20,
		MaxDuration:    time.Duration(l.MaxDuration),
		MaxFindings:    l.MaxFindings,
		BudgetWait:     time.Duration(l.BudgetWait),
		FollowSymlinks: l.FollowSymlinks,
		Exclusions:     append([]string(nil), p.Exclusions...),
	}.withDefaults()
}

func (p *Policy) canaryInterval() time.Duration {
	if d := time.Duration(p.Canaries.CheckInterval); d > 0 {
		return d
	}
	return defaultCheck
}

func (p *Policy) queueSize() int {
	if p.OnAccess.QueueSize > 0 {
		return p.OnAccess.QueueSize
	}
	return defaultQueue
}

// loadEngine verifies and compiles every configured artefact. Any failure
// refuses the whole set: a partially verified engine is never returned.
func (p *Policy) loadEngine(stateDir string) (*Engine, error) {
	if len(p.HashSets)+len(p.RuleSets) == 0 {
		return nil, nil
	}
	resolve := func(f string) (string, error) {
		if !isAbs(f) {
			f = filepath.Join(stateDir, f)
		}
		return f, localAbs(f)
	}
	eng := &Engine{Hashes: NewHashSet()}
	for _, f := range p.HashSets {
		path, err := resolve(f)
		if err != nil {
			return nil, err
		}
		a, err := LoadArtefactFile(path, p.keys, KindHashSet)
		if err != nil {
			return nil, err
		}
		if err := eng.Hashes.Add(a); err != nil {
			return nil, err
		}
		eng.Versions = append(eng.Versions, KindHashSet+":"+a.Version)
	}
	var srcs []RuleSource
	for _, f := range p.RuleSets {
		path, err := resolve(f)
		if err != nil {
			return nil, err
		}
		a, err := LoadArtefactFile(path, p.keys, KindYaraSet)
		if err != nil {
			return nil, err
		}
		srcs = append(srcs, RuleSource{Name: KindYaraSet + ":" + a.Version, Text: string(a.Payload)})
		eng.Versions = append(eng.Versions, KindYaraSet+":"+a.Version)
	}
	if len(srcs) > 0 {
		rs, err := CompileRules(srcs...)
		if err != nil {
			return nil, fmt.Errorf("compile rule sets: %v", err)
		}
		eng.Rules = rs
	}
	return eng, nil
}
