// Package inventory is the agent's "inventory" module. It replaces the
// osquery/Fleet scheduled snapshot queries for change tracking: on a jittered
// schedule it runs the existing posture sweep (collect.Sweep), compares the
// inventory tables with the previous sweep kept in its StateDir, and emits
// one event per added, removed or changed row.
//
// Full snapshots keep flowing through the existing posture report path,
// which the core lane owns; this module only reports differences.
//
// Until the contract has a dedicated type, changes are emitted as
// policy_drift events whose raw_event carries "inventory_change": true
// (see docs/agent/proposals/prevent-inventory-event-type.md).
//
// A table that failed or is unsupported in a sweep is not diffed: its
// previous baseline is kept, so a transient collector failure never shows
// up as every row being removed. A table seen for the first time is
// baselined silently.
package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/modules/patch/runner"
	"github.com/securityiq/agent/internal/modules/prevent"
)

// Name is the module name.
const Name = "inventory"

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
)

// TableSpec says how to identify rows of one table and which fields to
// ignore when deciding whether a row changed.
type TableSpec struct {
	Key    []string `json:"key"`
	Ignore []string `json:"ignore,omitempty"`
}

// DefaultTables are the tables diffed when policy does not say otherwise.
// installed_software and users are not collected by internal/collect yet;
// they are diffed as soon as a collector provides them.
var DefaultTables = map[string]TableSpec{
	"installed_software": {Key: []string{"name"}},
	"services":           {Key: []string{"name"}},
	"users":              {Key: []string{"username"}},
	"local_admins":       {Key: []string{"username", "source"}},
	"listening_ports":    {Key: []string{"address", "protocol"}},
}

// CanaryTable lists the agent-owned ransomware canary folders created by the
// prevent module (decision 2). It is always diffed, whatever the policy's
// tables, and its rows are reported (not baselined silently) so the console
// knows these folders hold agent decoys, never user data.
const CanaryTable = "agent_canary_folders"

func canaryRows(dirs []string) map[string]Row {
	out := make(map[string]Row, len(dirs))
	for _, d := range dirs {
		out[d] = Row{"path": d, "owner": "securityiq-agent", "module": prevent.Name,
			"purpose": "ransomware_canary", "user_data": "false"}
	}
	return out
}

// Duration is a JSON duration string.
type Duration time.Duration

// UnmarshalJSON parses "1h", "10m".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`duration must be a string like "1h"`)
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

// Policy is the "inventory" section of the policy document.
type Policy struct {
	Enabled    *bool                `json:"enabled,omitempty"`
	Interval   Duration             `json:"interval,omitempty"`
	Jitter     Duration             `json:"jitter,omitempty"`
	Tables     map[string]TableSpec `json:"tables,omitempty"`
	MaxChanges int                  `json:"max_changes,omitempty"`
	// SoftwareSnapshot sends the full software inventory for CVE matching
	// (decision 14); absent means true.
	SoftwareSnapshot *bool `json:"software_snapshot,omitempty"`
	// SnapshotInterval resends an unchanged software snapshot after this
	// long (default 24h, at least 1h).
	SnapshotInterval Duration `json:"snapshot_interval,omitempty"`
}

const (
	defaultInterval   = time.Hour
	defaultJitter     = 10 * time.Minute
	floorInterval     = 15 * time.Minute
	defaultMaxChanges = 500
	// firstSnapshotJitter spreads the first software snapshot after start.
	firstSnapshotJitter = 2 * time.Minute
	ceilMaxChanges      = 5000
	maxTables           = 64
)

// ParsePolicy validates a policy section; empty means defaults.
func ParsePolicy(section json.RawMessage) (*Policy, error) {
	p := &Policy{}
	trim := bytes.TrimSpace(section)
	if len(trim) > 0 && string(trim) != "null" {
		dec := json.NewDecoder(bytes.NewReader(section))
		dec.DisallowUnknownFields()
		if err := dec.Decode(p); err != nil {
			return nil, fmt.Errorf("inventory policy: %v", err)
		}
	}
	if p.Interval == 0 {
		p.Interval = Duration(defaultInterval)
	}
	if p.Jitter == 0 {
		p.Jitter = Duration(defaultJitter)
	}
	if time.Duration(p.Interval) < floorInterval {
		return nil, fmt.Errorf("inventory policy: interval must be at least %s", floorInterval)
	}
	if p.Jitter > p.Interval {
		return nil, errors.New("inventory policy: jitter must not exceed interval")
	}
	if p.MaxChanges == 0 {
		p.MaxChanges = defaultMaxChanges
	}
	if p.MaxChanges < 0 || p.MaxChanges > ceilMaxChanges {
		return nil, fmt.Errorf("inventory policy: max_changes must be 1..%d", ceilMaxChanges)
	}
	if p.SnapshotInterval == 0 {
		p.SnapshotInterval = Duration(defaultSnapshotInterval)
	}
	if time.Duration(p.SnapshotInterval) < floorSnapshotInterval {
		return nil, fmt.Errorf("inventory policy: snapshot_interval must be at least %s", floorSnapshotInterval)
	}
	if p.Tables == nil {
		p.Tables = DefaultTables
	}
	if len(p.Tables) > maxTables {
		return nil, fmt.Errorf("inventory policy: at most %d tables", maxTables)
	}
	for name, spec := range p.Tables {
		if len(spec.Key) == 0 {
			return nil, fmt.Errorf("inventory policy: table %q needs at least one key field", name)
		}
	}
	return p, nil
}

func (p *Policy) enabled() bool { return p.Enabled == nil || *p.Enabled }

func (p *Policy) snapshotEnabled() bool { return p.SoftwareSnapshot == nil || *p.SoftwareSnapshot }

// ---- diffing -------------------------------------------------------------------

// Row is a normalised row: every value rendered as a string.
type Row map[string]string

// Baseline is the stored result of the previous sweep: table -> key -> row.
type Baseline struct {
	CollectedAt time.Time                 `json:"collected_at"`
	Tables      map[string]map[string]Row `json:"tables"`
}

// Change is one difference between two sweeps.
type Change struct {
	Table   string   `json:"table"`
	Kind    string   `json:"change"` // added | removed | changed
	Key     string   `json:"key"`
	Before  Row      `json:"before,omitempty"`
	After   Row      `json:"after,omitempty"`
	Changed []string `json:"changed_fields,omitempty"`
}

func normalise(r collect.Row) Row {
	out := Row{}
	for k, v := range r {
		switch x := v.(type) {
		case nil:
			out[k] = ""
		case string:
			out[k] = x
		case float64:
			if x == float64(int64(x)) {
				out[k] = fmt.Sprintf("%d", int64(x))
			} else {
				out[k] = fmt.Sprint(x)
			}
		default:
			out[k] = fmt.Sprint(x)
		}
	}
	return out
}

func canonical(r Row) string {
	keys := make([]string, 0, len(r))
	for k := range r {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		sb.WriteString(k)
		sb.WriteByte('=')
		sb.WriteString(r[k])
		sb.WriteByte('\x00')
	}
	return sb.String()
}

// indexTable keys rows by spec.Key. Rows sharing a key are disambiguated by
// a hash of their full content, so the index is deterministic regardless of
// collector row order.
func indexTable(rows []collect.Row, spec TableSpec) map[string]Row {
	out := map[string]Row{}
	dups := map[string]bool{}
	for _, raw := range rows {
		r := normalise(raw)
		parts := make([]string, len(spec.Key))
		for i, k := range spec.Key {
			parts[i] = r[k]
		}
		key := strings.Join(parts, "|")
		if prev, ok := out[key]; ok || dups[key] {
			if ok {
				delete(out, key)
				out[key+"#"+shortHash(canonical(prev))] = prev
				dups[key] = true
			}
			key = key + "#" + shortHash(canonical(r))
		}
		out[key] = r
	}
	return out
}

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

// BuildBaseline extracts the diffed tables from a snapshot. Tables that
// failed or are unsupported are absent from the result.
func BuildBaseline(snap *collect.Snapshot, tables map[string]TableSpec) *Baseline {
	b := &Baseline{CollectedAt: snap.CollectedAt, Tables: map[string]map[string]Row{}}
	for name, spec := range tables {
		t := snap.Table(name)
		if t == nil || !t.Supported || t.Err != "" {
			continue
		}
		b.Tables[name] = indexTable(t.Rows, spec)
	}
	return b
}

// Diff compares cur against prev. Tables missing from cur keep prev's rows
// in the returned merged baseline and produce no changes; tables missing
// from prev are baselined without changes.
func Diff(prev, cur *Baseline, tables map[string]TableSpec) ([]Change, *Baseline) {
	merged := &Baseline{CollectedAt: cur.CollectedAt, Tables: map[string]map[string]Row{}}
	if prev != nil {
		for name, rows := range prev.Tables {
			if _, wanted := tables[name]; wanted {
				merged.Tables[name] = rows
			}
		}
	}
	var changes []Change
	names := make([]string, 0, len(cur.Tables))
	for name := range cur.Tables {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		now := cur.Tables[name]
		merged.Tables[name] = now
		var before map[string]Row
		if prev != nil {
			before = prev.Tables[name]
		}
		if before == nil {
			continue
		}
		ignore := map[string]bool{}
		for _, f := range tables[name].Ignore {
			ignore[f] = true
		}
		keys := map[string]bool{}
		for k := range before {
			keys[k] = true
		}
		for k := range now {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			b, inB := before[k]
			a, inA := now[k]
			switch {
			case !inB:
				changes = append(changes, Change{Table: name, Kind: "added", Key: k, After: a})
			case !inA:
				changes = append(changes, Change{Table: name, Kind: "removed", Key: k, Before: b})
			default:
				var fields []string
				for f := range unionKeys(a, b) {
					if !ignore[f] && a[f] != b[f] {
						fields = append(fields, f)
					}
				}
				if len(fields) > 0 {
					sort.Strings(fields)
					changes = append(changes, Change{Table: name, Kind: "changed", Key: k, Before: b, After: a, Changed: fields})
				}
			}
		}
	}
	return changes, merged
}

func unionKeys(a, b Row) map[string]bool {
	out := map[string]bool{}
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

// severity grades a change: new local administrators matter most.
func severity(c Change) events.Severity {
	switch {
	case (c.Table == "local_admins" || c.Table == "users") && c.Kind == "added":
		return events.SevMedium
	case c.Table == "listening_ports" && c.Kind == "added":
		return events.SevLow
	case c.Table == "services" && c.Kind == "added":
		return events.SevLow
	case c.Kind == "removed" && c.Table == "security_products":
		return events.SevMedium
	}
	return events.SevInfo
}

// ---- module ----------------------------------------------------------------------

// SweepFunc produces a snapshot; collect.Sweep in production.
type SweepFunc func(deviceID string) *collect.Snapshot

// Module is the inventory capability.
type Module struct {
	mu      sync.Mutex
	rt      module.Runtime
	pol     *Policy
	health  module.Health
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	reload  chan struct{}
	sweep   SweepFunc
	now     func() time.Time
	sweeps  int
	running sync.Mutex // one sweep at a time

	// firstDelay is the minimum wait before the first sweep after start.
	firstDelay time.Duration
	// canaryFolders lists the agent's canary folders (tests replace it).
	canaryFolders func() []string
	// budgetRetry is how long to wait when the governor refuses a sweep.
	budgetRetry time.Duration
	// software collects the full software inventory (nil: no snapshots).
	software SoftwareFunc
	// runner starts the fixed rpm / PowerShell invocations.
	runner runner.Runner
	// snapshotJitter spreads the first software snapshot after start.
	snapshotJitter time.Duration
}

// New returns the module using collect.Sweep and the platform's software
// inventory collector.
func New() *Module {
	m := NewWithSweep(collect.Sweep)
	m.software = platformSoftware
	m.runner = runner.Exec{}
	return m
}

// NewWithSweep returns the module with a custom sweep (for tests).
func NewWithSweep(f SweepFunc) *Module {
	p, _ := ParsePolicy(nil)
	return &Module{pol: p, sweep: f, now: time.Now, reload: make(chan struct{}, 1),
		firstDelay: 30 * time.Second, budgetRetry: time.Minute, snapshotJitter: firstSnapshotJitter, canaryFolders: prevent.AgentCanaryFolders,
		health: module.Health{State: module.Degraded, Detail: "no sweep yet", Since: time.Now().UTC()}}
}

func (m *Module) Name() string { return Name }

// Supported matches the platforms internal/collect implements.
func (m *Module) Supported() error {
	switch runtime.GOOS {
	case "linux", "windows", "darwin":
		return nil
	}
	return fmt.Errorf("inventory collection is not implemented on %s", runtime.GOOS)
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *Module) setHealth(s module.HealthState, d string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.health.State != s || m.health.Detail != d {
		m.health = module.Health{State: s, Detail: d, Since: m.now().UTC()}
	}
}

// ApplyPolicy validates and installs the section; on error the previous
// policy stays in force.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	p, err := ParsePolicy(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.pol = p
	m.mu.Unlock()
	if !p.enabled() {
		m.setHealth(module.Disabled, "disabled by policy")
	} else if m.Health().State == module.Disabled {
		m.setHealth(module.Degraded, "no sweep yet")
	}
	select {
	case m.reload <- struct{}{}:
	default:
	}
	return nil
}

func (m *Module) policy() *Policy {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pol
}

// Start begins the jittered sweep loop.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	if rt.StateDir() == "" {
		return errors.New("inventory needs a state directory")
	}
	if err := os.MkdirAll(rt.StateDir(), 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.rt, m.cancel = rt, cancel
	m.mu.Unlock()
	m.wg.Add(1)
	go m.loop(ctx)
	return nil
}

// Stop ends the loop; an in-flight sweep finishes in the background of
// collect's own timeouts.
func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	cancel := m.cancel
	m.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(d)))
}

func (m *Module) loop(ctx context.Context) {
	defer m.wg.Done()
	wait := m.firstDelay + jitter(time.Duration(m.policy().Jitter))
	firstAt := time.Now().Add(wait)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	// The first software snapshot does not wait for the first sweep's
	// jitter: a new device appears in the vulnerability view within a few
	// minutes. After a restart it is sent only if the inventory changed or
	// snapshot_interval has passed (the state is kept in StateDir).
	snapTimer := time.NewTimer(m.firstDelay + jitter(m.snapshotJitter))
	defer snapTimer.Stop()
	snapC := snapTimer.C
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.reload:
			// Interval changes apply from the next sweep. Before the first
			// sweep, a policy with a shorter jitter brings it forward (the
			// policy usually arrives after Start, with the default jitter).
			m.mu.Lock()
			first := m.sweeps == 0
			m.mu.Unlock()
			if d := m.firstDelay + jitter(time.Duration(m.policy().Jitter)); first && time.Now().Add(d).Before(firstAt) {
				timer.Reset(d)
				firstAt = time.Now().Add(d)
			}
		case <-snapC:
			p := m.policy()
			if !p.enabled() || !p.snapshotEnabled() {
				snapC = nil
				continue
			}
			if !m.rt.Budget().Allow() {
				snapTimer.Reset(m.budgetRetry)
				continue
			}
			snapC = nil
			m.running.Lock()
			if _, err := m.snapshotSoftware(ctx, p); err != nil {
				m.rt.Logger().Printf("inventory: %v", err)
				m.setHealth(module.Degraded, err.Error())
			}
			m.running.Unlock()
		case <-timer.C:
			p := m.policy()
			next := time.Duration(p.Interval) + jitter(time.Duration(p.Jitter))
			if p.enabled() {
				if !m.rt.Budget().Allow() {
					next = m.budgetRetry
				} else if err := m.SweepOnce(ctx); err != nil {
					m.rt.Logger().Printf("inventory: %v", err)
				}
			}
			timer.Reset(next)
		}
	}
}

func (m *Module) baselinePath() string {
	return filepath.Join(m.rt.StateDir(), "inventory_baseline.json")
}

func (m *Module) loadBaseline() (*Baseline, error) {
	raw, err := os.ReadFile(m.baselinePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("baseline is corrupt, starting over: %v", err)
	}
	return &b, nil
}

func (m *Module) saveBaseline(b *Baseline) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	dir := filepath.Dir(m.baselinePath())
	tmp, err := os.CreateTemp(dir, ".tmp-baseline-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), m.baselinePath())
}

// SweepOnce runs one sweep, diffs it against the stored baseline, emits
// change events and stores the new baseline.
func (m *Module) SweepOnce(ctx context.Context) error {
	m.running.Lock()
	defer m.running.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	p := m.policy()
	prev, err := m.loadBaseline()
	if err != nil {
		m.rt.Logger().Printf("inventory: %v", err)
		prev = nil
	}
	snap := m.sweep(m.rt.DeviceID())
	if snap == nil {
		m.setHealth(module.Degraded, "sweep returned nothing")
		return errors.New("sweep returned no snapshot")
	}
	cur := BuildBaseline(snap, p.Tables)
	tables := make(map[string]TableSpec, len(p.Tables)+1)
	for k, v := range p.Tables {
		tables[k] = v
	}
	tables[CanaryTable] = TableSpec{Key: []string{"path"}}
	var folders []string
	if m.canaryFolders != nil {
		folders = m.canaryFolders()
	}
	cur.Tables[CanaryTable] = canaryRows(folders)
	if prev == nil {
		prev = &Baseline{Tables: map[string]map[string]Row{}}
	}
	if prev.Tables == nil {
		prev.Tables = map[string]map[string]Row{}
	}
	if prev.Tables[CanaryTable] == nil {
		prev.Tables[CanaryTable] = map[string]Row{} // report, do not baseline silently
	}
	changes, merged := Diff(prev, cur, tables)
	sweepID := events.NewID(m.now())
	for i, c := range changes {
		if i >= p.MaxChanges {
			m.emit(events.Event{Type: events.InventoryChange, Severity: events.SevLow,
				Raw: map[string]interface{}{"inventory_change": true, "change": "truncated",
					"sweep_id": sweepID, "total_changes": len(changes), "emitted": p.MaxChanges}})
			break
		}
		m.emitChange(c, sweepID)
	}
	if err := m.saveBaseline(merged); err != nil {
		m.setHealth(module.Degraded, "cannot store baseline: "+err.Error())
		return err
	}
	var failed []string
	for name := range p.Tables {
		if t := snap.Table(name); t != nil && t.Supported && t.Err != "" {
			failed = append(failed, name)
		}
	}
	m.mu.Lock()
	m.sweeps++
	m.mu.Unlock()
	softDetail, softErr := m.snapshotSoftware(ctx, p)
	switch {
	case len(failed) > 0:
		sort.Strings(failed)
		m.setHealth(module.Degraded, "tables failed: "+strings.Join(failed, ", "))
	case softErr != nil:
		m.setHealth(module.Degraded, softErr.Error())
	default:
		detail := fmt.Sprintf("last sweep %s, %d changes", snap.CollectedAt.UTC().Format(time.RFC3339), len(changes))
		if softDetail != "" {
			detail += "; " + softDetail
		}
		m.setHealth(module.Healthy, detail)
	}
	return softErr
}

func rowRaw(r Row) map[string]interface{} {
	if r == nil {
		return nil
	}
	out := make(map[string]interface{}, len(r))
	for k, v := range r {
		out[k] = v
	}
	return out
}

func (m *Module) emitChange(c Change, sweepID string) {
	raw := map[string]interface{}{
		"inventory_change": true, "sweep_id": sweepID,
		"table": c.Table, "change": c.Kind, "key": c.Key,
	}
	if c.Before != nil {
		raw["before"] = rowRaw(c.Before)
	}
	if c.After != nil {
		raw["after"] = rowRaw(c.After)
	}
	if len(c.Changed) > 0 {
		fs := make([]interface{}, len(c.Changed))
		for i, f := range c.Changed {
			fs[i] = f
		}
		raw["changed_fields"] = fs
	}
	e := events.Event{Type: events.InventoryChange, Severity: severity(c), Raw: raw,
		Rule: &events.Rule{ID: "inventory." + c.Table + "." + c.Kind,
			Description: fmt.Sprintf("%s %s: %s", c.Table, c.Kind, c.Key)}}
	if c.Table == "local_admins" || c.Table == "users" {
		row := c.After
		if row == nil {
			row = c.Before
		}
		e.User = row["username"]
	}
	m.emit(e)
}

func (m *Module) emit(e events.Event) {
	now := m.now().UTC()
	e.ID = events.NewID(now)
	e.OccurredAt = now
	e.DeviceID = m.rt.DeviceID()
	e.Hostname = m.rt.Hostname()
	e.Module = Name
	if err := m.rt.Emit(e); err != nil {
		m.rt.Logger().Printf("inventory: emit: %v", err)
	}
}
