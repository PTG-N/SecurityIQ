package prevent

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/module"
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
	// QuickSchedule is a frequent, shallow scan of the places malware is
	// dropped (downloads, temp, startup folders); Schedule is the full scan.
	QuickSchedule *QuickSchedulePolicy `json:"quick_schedule,omitempty"`
	Archives      ArchivePolicy        `json:"archives"`
	AllowList     AllowListPolicy      `json:"allow_list"`
	Cache         CachePolicy          `json:"cache"`
	// AutoQuarantine: automatic quarantine of detections (decision 10).
	AutoQuarantine AutoQuarantinePolicy `json:"auto_quarantine"`
	keys           []sigkey.PublicKey
}

// QuickSchedulePolicy configures the quick scan. Paths default to the
// platform's drop locations (quickScanDefaults).
type QuickSchedulePolicy struct {
	Interval Duration `json:"interval"`
	Jitter   Duration `json:"jitter,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	MaxDepth int      `json:"max_depth,omitempty"`
}

// ArchivePolicy bounds archive expansion (archive.go).
type ArchivePolicy struct {
	Enabled     *bool    `json:"enabled,omitempty"`
	MaxDepth    int      `json:"max_depth,omitempty"`
	MaxMembers  int      `json:"max_members,omitempty"`
	MaxTotalMB  int64    `json:"max_total_mb,omitempty"`
	MaxMemberMB int64    `json:"max_member_mb,omitempty"`
	MaxRatio    int64    `json:"max_ratio,omitempty"`
	MaxTime     Duration `json:"max_time,omitempty"`
	// Unscannable: "report" (default) raises SIQ.Heuristics.Archive.Incomplete
	// or .Encrypted when part of an archive could not be inspected; "ignore"
	// raises neither. Either way the verdict is "incomplete", never clean.
	Unscannable string `json:"unscannable,omitempty"`
}

// Values of archives.unscannable.
const (
	UnscannableReport = "report"
	UnscannableIgnore = "ignore"
)

// AllowListPolicy is the device-group allow-list. It complements the
// allow entries and ignore_rules of signed hash sets.
type AllowListPolicy struct {
	// Hashes: lowercase hex SHA-256, SHA-1 or MD5 of files never flagged.
	Hashes []string `json:"hashes,omitempty"`
	// Paths: absolute paths, prefixes or globs whose files are not
	// matched by rules or heuristics (a block-listed hash still flags).
	Paths []string `json:"paths,omitempty"`
	// IgnoreRules: rule names whose findings are dropped everywhere.
	IgnoreRules []string `json:"ignore_rules,omitempty"`
}

// CachePolicy configures the scheduled-scan cache (cache.go).
type CachePolicy struct {
	Enabled    *bool    `json:"enabled,omitempty"`
	MaxEntries int      `json:"max_entries,omitempty"`
	MaxAge     Duration `json:"max_age,omitempty"`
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

	ceilArchiveDepth   = 8
	ceilArchiveMembers = 10000
	ceilArchiveMB      = 1024
	floorArchiveRatio  = 10
	ceilArchiveRatio   = 1000
	ceilArchiveTime    = 10 * time.Minute
	maxAllowHashes     = 10000
	maxIgnoreRules     = 1000
	ceilCacheEntries   = 1000000
	floorCacheAge      = time.Hour
	ceilCacheAge       = 30 * 24 * time.Hour
	defaultQuickDepth  = 4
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
		// An exclusion that is a path follows the policy path rules
		// (pathsafe.LocalAbs, CONTRACTS.md "Path safety"); a bare glob
		// such as "*.iso" is only a pattern.
		if strings.HasPrefix(ex, "/") || strings.HasPrefix(ex, `\`) || isWindowsDriveAbs(ex) {
			if err := checkPathSyntax(ex); err != nil {
				return fmt.Errorf("exclusions: %v", err)
			}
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
	if q := p.QuickSchedule; q != nil {
		if time.Duration(q.Interval) < floorInterval {
			return fmt.Errorf("quick_schedule.interval must be at least %s", floorInterval)
		}
		if time.Duration(q.Jitter) > time.Duration(q.Interval) {
			return fmt.Errorf("quick_schedule.jitter must not exceed quick_schedule.interval")
		}
		if len(q.Paths) > maxPolicyPaths {
			return fmt.Errorf("at most %d quick_schedule.paths", maxPolicyPaths)
		}
		for _, sp := range q.Paths {
			if err := checkPathSyntax(sp); err != nil {
				return fmt.Errorf("quick_schedule.paths: %v", err)
			}
		}
		if q.MaxDepth < 0 || q.MaxDepth > 64 {
			return fmt.Errorf("quick_schedule.max_depth must be 0..64")
		}
	}
	if err := p.Archives.validate(); err != nil {
		return fmt.Errorf("archives: %v", err)
	}
	if err := p.AutoQuarantine.validate(); err != nil {
		return fmt.Errorf("auto_quarantine: %v", err)
	}
	if err := p.AllowList.validate(); err != nil {
		return fmt.Errorf("allow_list: %v", err)
	}
	if c := p.Cache; c.MaxEntries < 0 || c.MaxEntries > ceilCacheEntries {
		return fmt.Errorf("cache.max_entries must be 0..%d", ceilCacheEntries)
	} else if a := time.Duration(c.MaxAge); a != 0 && (a < floorCacheAge || a > ceilCacheAge) {
		return fmt.Errorf("cache.max_age must be between %s and %s", floorCacheAge, ceilCacheAge)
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

func (a ArchivePolicy) validate() error {
	switch {
	case a.MaxDepth < 0 || a.MaxDepth > ceilArchiveDepth:
		return fmt.Errorf("max_depth must be 0..%d", ceilArchiveDepth)
	case a.MaxMembers < 0 || a.MaxMembers > ceilArchiveMembers:
		return fmt.Errorf("max_members must be 0..%d", ceilArchiveMembers)
	case a.MaxTotalMB < 0 || a.MaxTotalMB > ceilArchiveMB:
		return fmt.Errorf("max_total_mb must be 0..%d", ceilArchiveMB)
	case a.MaxMemberMB < 0 || a.MaxMemberMB > ceilArchiveMB:
		return fmt.Errorf("max_member_mb must be 0..%d", ceilArchiveMB)
	case a.MaxRatio != 0 && (a.MaxRatio < floorArchiveRatio || a.MaxRatio > ceilArchiveRatio):
		return fmt.Errorf("max_ratio must be %d..%d", floorArchiveRatio, ceilArchiveRatio)
	case time.Duration(a.MaxTime) > ceilArchiveTime:
		return fmt.Errorf("max_time must not exceed %s", ceilArchiveTime)
	case a.Unscannable != "" && a.Unscannable != UnscannableReport && a.Unscannable != UnscannableIgnore:
		return fmt.Errorf("unscannable must be %q or %q", UnscannableReport, UnscannableIgnore)
	}
	return nil
}

func (a AllowListPolicy) validate() error {
	if len(a.Hashes) > maxAllowHashes {
		return fmt.Errorf("at most %d hashes", maxAllowHashes)
	}
	hs := NewHashSet()
	for _, h := range a.Hashes {
		if err := hs.AddAllowHash(h, "policy"); err != nil {
			return err
		}
	}
	if len(a.IgnoreRules) > maxIgnoreRules {
		return fmt.Errorf("at most %d ignore_rules", maxIgnoreRules)
	}
	for _, r := range a.IgnoreRules {
		if err := hs.AddIgnoreRule(r, "policy"); err != nil {
			return err
		}
	}
	if len(a.Paths) > maxPolicyPaths {
		return fmt.Errorf("at most %d paths", maxPolicyPaths)
	}
	for _, p := range a.Paths {
		if err := checkAllowPath(p); err != nil {
			return err
		}
	}
	return nil
}

// checkAllowPath accepts an absolute path, prefix or glob whose fully
// fixed directory part (before any wildcard) has at least two levels, so an
// entry cannot cover a whole drive or every user ("/opt/*", "C:\\Users\\*").
func checkAllowPath(p string) error {
	if err := checkPathSyntax(p); err != nil {
		return fmt.Errorf("paths: %v", err)
	}
	fixed := p
	if i := strings.IndexAny(p, "*?["); i >= 0 {
		fixed = p[:strings.LastIndexAny(p[:i], `/\`)+1] // the directory before the wildcard
	}
	n := 0
	for _, part := range strings.FieldsFunc(fixed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if !strings.HasSuffix(part, ":") {
			n++
		}
	}
	if n < 2 {
		return fmt.Errorf("paths: %q is too broad: name at least two directory levels before any wildcard", p)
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
		Archive:        p.Archives.limits(),
	}.withDefaults()
}

func (a ArchivePolicy) limits() ArchiveLimits {
	return ArchiveLimits{
		Disabled:    a.Enabled != nil && !*a.Enabled,
		MaxDepth:    a.MaxDepth,
		MaxMembers:  a.MaxMembers,
		MaxTotal:    a.MaxTotalMB << 20,
		MaxMember:   a.MaxMemberMB << 20,
		MaxRatio:    a.MaxRatio,
		MaxDuration: time.Duration(a.MaxTime),

		IgnoreUnscannable: a.Unscannable == UnscannableIgnore,
	}
}

// cacheConfig returns the cache settings, or ok=false when disabled.
func (p *Policy) cacheConfig() (CacheConfig, bool) {
	c := p.Cache
	if c.Enabled != nil && !*c.Enabled {
		return CacheConfig{}, false
	}
	return CacheConfig{MaxEntries: c.MaxEntries, MaxAge: time.Duration(c.MaxAge)}, true
}

// fingerprint identifies everything that changes a verdict: signature set
// versions, allow-list and the limits that decide what rules see. The scan
// cache is only valid for one fingerprint.
func (p *Policy) fingerprint(eng *Engine) [32]byte {
	l := p.ScanLimits()
	b, _ := json.Marshal(struct {
		Versions []string
		Allow    AllowListPolicy
		ScanMB   int64
		FileMB   int64
		Archive  ArchiveLimits
	}{eng.Versions, p.AllowList, l.MaxScanBytes, l.MaxFileSize, l.Archive})
	return sha256.Sum256(b)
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

// pushedKinds maps each pushed artefact kind to its envelope kind.
var pushedKinds = []struct{ artefact, envelope string }{
	{module.ArtefactHashSet, KindHashSet},
	{module.ArtefactYaraSet, KindYaraSet},
}

// pushedState records which pushed set versions an engine was built from
// ("" for none), so a poll can tell when the agent installed a new one.
type pushedState map[string]string

// readPushed reads every pushed set through module.VerifiedArtefacts. It
// fails closed: a runtime without the capability, or any error other than
// module.ErrNoArtefact (a set that exists but does not verify), refuses.
func readPushed(rt module.Runtime) (map[string][]byte, pushedState, error) {
	va, ok := rt.(module.VerifiedArtefacts)
	if !ok {
		return nil, nil, fmt.Errorf("%w: the runtime cannot serve verified artefacts; refusing to load signature sets", ErrUnverified)
	}
	data, state := map[string][]byte{}, pushedState{}
	for _, k := range pushedKinds {
		b, version, err := va.ReadVerifiedArtefact(k.artefact)
		switch {
		case errors.Is(err, module.ErrNoArtefact):
			state[k.artefact] = ""
		case err != nil:
			return nil, nil, fmt.Errorf("%w: pushed %s: %v", ErrUnverified, k.artefact, err)
		default:
			data[k.artefact], state[k.artefact] = b, version
		}
	}
	return data, state, nil
}

// loadEngine verifies and compiles every configured and pushed artefact.
// Any failure refuses the whole set: a partially verified engine is never
// returned. Pushed sets (ARTIFACT_KIND_HASH_SET, ARTIFACT_KIND_YARA_SET)
// come only from module.VerifiedArtefacts; the files policy lists are
// verified here with signing_public_keys.
func (p *Policy) loadEngine(rt module.Runtime) (*Engine, pushedState, error) {
	pushed, state, err := readPushed(rt)
	if err != nil {
		return nil, nil, err
	}
	ti, tiErr := loadIndicators(rt, nil)
	state[module.ArtefactIndicatorSet] = ti.Version()
	if len(p.HashSets)+len(p.RuleSets)+len(pushed) == 0 && ti == nil {
		return nil, state, nil
	}
	eng, err := p.buildEngine(rt.StateDir(), pushed)
	if err != nil {
		return nil, nil, err
	}
	eng.Hashes.setIndicators(ti)
	if ti != nil {
		eng.Versions = append(eng.Versions, "indicators:"+ti.Version())
	}
	eng.TIErr = tiErr
	return eng, state, nil
}

func (p *Policy) buildEngine(stateDir string, pushed map[string][]byte) (*Engine, error) {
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
	if b, ok := pushed[module.ArtefactHashSet]; ok {
		a, err := OpenPushedArtefact(b, p.keys, KindHashSet)
		if err != nil {
			return nil, fmt.Errorf("pushed %s: %w", module.ArtefactHashSet, err)
		}
		if err := eng.Hashes.Add(a); err != nil {
			return nil, err
		}
		eng.Versions = append(eng.Versions, KindHashSet+":"+a.Version)
	}
	var srcs []RuleSource
	if b, ok := pushed[module.ArtefactYaraSet]; ok {
		a, err := OpenPushedArtefact(b, p.keys, KindYaraSet)
		if err != nil {
			return nil, fmt.Errorf("pushed %s: %w", module.ArtefactYaraSet, err)
		}
		srcs = append(srcs, RuleSource{Name: KindYaraSet + ":" + a.Version, Text: string(a.Payload)})
		eng.Versions = append(eng.Versions, KindYaraSet+":"+a.Version)
	}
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
	for _, h := range p.AllowList.Hashes {
		if err := eng.Hashes.AddAllowHash(h, "policy allow_list"); err != nil {
			return nil, err
		}
	}
	for _, r := range p.AllowList.IgnoreRules {
		if err := eng.Hashes.AddIgnoreRule(r, "policy allow_list"); err != nil {
			return nil, err
		}
	}
	eng.AllowPaths = append([]string(nil), p.AllowList.Paths...)
	return eng, nil
}
