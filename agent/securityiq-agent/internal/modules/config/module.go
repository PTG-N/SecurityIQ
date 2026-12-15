// Package config is configuration enforcement (decision 14, batch F3;
// docs/agent/CONFIG-ENFORCEMENT.md): a closed catalogue of remediations,
// each tied to a posture check, applied and reverted only by the signed
// commands APPLY_CONFIG_BASELINE and REVERT_CONFIG, verified by re-running
// the posture check, with the previous value recorded before every change.
//
// It does not import the posture module. It evaluates the same rule from the
// same bundle with internal/rules against tables from internal/collect.
package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/rules"
)

// Config is the `config` policy section. Unknown keys are ignored.
type Config struct {
	// Enabled false: APPLY_CONFIG_BASELINE fails and drift is not checked;
	// REVERT_CONFIG still works (undoing is always allowed).
	Enabled *bool `json:"enabled"`
	// DriftCheckSeconds between drift checks of the items under enforcement.
	DriftCheckSeconds int `json:"drift_check_seconds"`
	// MaxReapplyPerHour caps re-applies of one enforce_continuous item.
	MaxReapplyPerHour int `json:"max_reapply_per_hour"`
}

const (
	defaultDriftSeconds = 300
	minDriftSeconds     = 15
	maxDriftSeconds     = 86400
	defaultMaxReapply   = 4
)

type settings struct {
	enabled    bool
	drift      time.Duration
	maxReapply int
}

func parseConfig(section json.RawMessage) (settings, error) {
	var c Config
	if len(section) > 0 && string(section) != "null" {
		if err := json.Unmarshal(section, &c); err != nil {
			return settings{}, fmt.Errorf("config policy: %w", err)
		}
	}
	s := settings{enabled: true, drift: defaultDriftSeconds * time.Second, maxReapply: defaultMaxReapply}
	if c.Enabled != nil {
		s.enabled = *c.Enabled
	}
	if c.DriftCheckSeconds != 0 {
		d := c.DriftCheckSeconds
		if d < minDriftSeconds {
			d = minDriftSeconds
		}
		if d > maxDriftSeconds {
			d = maxDriftSeconds
		}
		s.drift = time.Duration(d) * time.Second
	}
	if c.MaxReapplyPerHour != 0 {
		n := c.MaxReapplyPerHour
		if n < 1 {
			n = 1
		}
		if n > 60 {
			n = 60
		}
		s.maxReapply = n
	}
	return s, nil
}

// Module is the `config` module.
type Module struct {
	// Bundle supplies the posture rule bundle (the same one posture uses).
	Bundle func() (*rules.Bundle, error)
	// Collect gathers the named fact tables (collect.SweepTables).
	Collect func(deviceID string, tables ...string) *collect.Snapshot
	// AfterChange runs after a command changed something (posture.Trigger:
	// compliance moves only from a real sweep).
	AfterChange func()
	// Backends overrides the platform backends (tests).
	Backends map[string]Backend
	// Platform overrides runtime.GOOS (tests).
	Platform string
	// VerifyTries and VerifyDelay: posture check retries after a change.
	VerifyTries int
	VerifyDelay time.Duration

	op sync.Mutex // serialises commands and drift sweeps

	mu        sync.Mutex
	rt        module.Runtime
	cfg       settings
	st        state
	stErr     error
	health    module.Health
	reapplies map[string][]time.Time
	limited   map[string]time.Time
	kick      chan struct{}
	done      chan struct{}
}

var (
	_ module.Module         = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
)

// New returns the module with production defaults. cmd/agent sets Bundle
// and AfterChange.
func New() *Module { return &Module{} }

func (m *Module) Name() string { return "config" }

func (m *Module) Supported() error {
	switch m.platform() {
	case "windows", "linux", "darwin":
		return nil
	}
	return fmt.Errorf("configuration enforcement is not implemented on %s", m.platform())
}

func (m *Module) platform() string {
	if m.Platform != "" {
		return m.Platform
	}
	return runtime.GOOS
}

func (m *Module) backends() map[string]Backend {
	if m.Backends != nil {
		return m.Backends
	}
	return platformBackends()
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *Module) setHealth(s module.HealthState, detail string) {
	m.mu.Lock()
	m.health = module.Health{State: s, Detail: detail, Since: time.Now().UTC()}
	m.mu.Unlock()
}

func (m *Module) Handles() []command.Type {
	return []command.Type{command.ApplyConfigBaseline, command.RevertConfig}
}

// ApplyPolicy takes the `config` section. An invalid section is refused and
// the previous settings stay.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	s, err := parseConfig(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = s
	m.mu.Unlock()
	m.refreshHealth()
	m.wake()
	return nil
}

func (m *Module) settings() settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.drift == 0 {
		return settings{enabled: true, drift: defaultDriftSeconds * time.Second, maxReapply: defaultMaxReapply}
	}
	return m.cfg
}

// Start loads the durable state and starts the drift loop.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	if m.Collect == nil {
		m.Collect = collect.SweepTables
	}
	if m.Bundle == nil {
		return errors.New("config module needs the posture rule bundle")
	}
	if m.VerifyTries <= 0 {
		m.VerifyTries = 3
	}
	if m.VerifyDelay <= 0 {
		m.VerifyDelay = 2 * time.Second
	}
	st, err := loadState(rt.StateDir())
	m.mu.Lock()
	m.rt, m.st, m.stErr = rt, st, err
	m.reapplies, m.limited = map[string][]time.Time{}, map[string]time.Time{}
	m.kick, m.done = make(chan struct{}, 1), make(chan struct{})
	m.mu.Unlock()
	m.refreshHealth()
	go m.loop(ctx)
	return nil
}

func (m *Module) Stop(ctx context.Context) error {
	if m.done == nil {
		return nil
	}
	select {
	case <-m.done:
	case <-ctx.Done():
	}
	return nil
}

func (m *Module) wake() {
	m.mu.Lock()
	k := m.kick
	m.mu.Unlock()
	if k == nil {
		return
	}
	select {
	case k <- struct{}{}:
	default:
	}
}

func (m *Module) refreshHealth() {
	m.mu.Lock()
	stErr, enabled, n := m.stErr, m.cfg.enabled || m.cfg.drift == 0, len(m.st.Intents)
	m.mu.Unlock()
	switch {
	case stErr != nil:
		m.setHealth(module.Failed, "state: "+stErr.Error()+"; no change will be made until it is repaired")
	case !enabled:
		m.setHealth(module.Disabled, "disabled by policy; REVERT_CONFIG still works")
	default:
		m.setHealth(module.Healthy, fmt.Sprintf("%d item(s) in the baseline", n))
	}
}

func (m *Module) loop(ctx context.Context) {
	defer close(m.done)
	for {
		d := m.settings().drift
		d = d - d/10 + time.Duration(rand.Int63n(int64(d/5)+1)) // ±10 %
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-m.kick:
			t.Stop()
		case <-t.C:
		}
		m.driftSweep(ctx)
	}
}

// ── posture check ─────────────────────────────────────────────────────────

type checkResult struct {
	State    rules.State
	Reason   string
	Severity rules.Severity
	Name     string
}

// check re-runs one posture rule from the bundle on freshly collected tables.
func (m *Module) check(ruleID string) checkResult {
	b, err := m.Bundle()
	if err != nil {
		return checkResult{State: rules.StateError, Reason: "rule bundle: " + err.Error()}
	}
	var rule *rules.Rule
	for i := range b.Rules {
		if b.Rules[i].RuleID == ruleID {
			rule = &b.Rules[i]
		}
	}
	if rule == nil {
		return checkResult{State: rules.StateError, Reason: "posture check " + ruleID + " is not in the rule bundle"}
	}
	r := *rule
	if r.Status == rules.Draft || r.Status == rules.Deprecated {
		r.Status = rules.Shadow // evaluate it anyway; the verdict is what matters here
	}
	tables := map[string]bool{}
	for _, a := range r.Assertions {
		tables[a.Table] = true
	}
	names := make([]string, 0, len(tables))
	for t := range tables {
		names = append(names, t)
	}
	sort.Strings(names)
	snap := m.Collect(m.rt.DeviceID(), names...)
	res := rules.NewEngine(&rules.Bundle{Rules: []rules.Rule{r}}).Evaluate(snap)
	if len(res) != 1 {
		return checkResult{State: rules.StateError, Reason: "posture check produced no result", Severity: r.Severity, Name: r.Name}
	}
	return checkResult{State: res[0].State, Reason: res[0].Reason, Severity: r.Severity, Name: r.Name}
}

// ── results and events ────────────────────────────────────────────────────

// Outcomes of one item (config_change raw_event.outcome).
const (
	OutApplied         = "applied"
	OutCompliant       = "compliant"
	OutAuditPass       = "audit_pass"
	OutAuditFail       = "audit_fail"
	OutFailed          = "failed"
	OutNotApplicable   = "not_applicable"
	OutUnsupported     = "unsupported"
	OutReverted        = "reverted"
	OutNothingToRevert = "nothing_to_revert"
)

// ItemResult is one item's result, in the command output and the event.
type ItemResult struct {
	ID         string `json:"remediation_id"`
	CheckID    string `json:"check_id,omitempty"`
	Mode       Mode   `json:"mode,omitempty"`
	Outcome    string `json:"outcome"`
	PostCheck  string `json:"post_check,omitempty"`
	Reason     string `json:"reason,omitempty"`
	RolledBack bool   `json:"rolled_back,omitempty"`
	Changed    bool   `json:"changed,omitempty"`
	severity   rules.Severity
	checkName  string
}

func (r ItemResult) failed() bool { return r.Outcome == OutFailed }

func (m *Module) emitChange(r ItemResult, commandID, trigger string) {
	if r.CheckID == "" {
		return // unknown remediation: no posture check to name (reported in the command result)
	}
	sev, status := events.SevInfo, events.RespAllowed
	switch r.Outcome {
	case OutFailed:
		sev, status = events.SevMedium, events.RespFailed
	case OutAuditFail:
		sev = severityOf(r.severity)
	}
	raw := map[string]interface{}{
		"remediation_id": r.ID, "mode": string(r.Mode), "outcome": r.Outcome, "post_check": r.PostCheck,
		"rolled_back": r.RolledBack, "changed": r.Changed, "command_id": commandID, "trigger": trigger,
	}
	if r.Reason != "" {
		raw["reason"] = r.Reason
	}
	_ = m.rt.Emit(events.Event{
		Type: events.ConfigChange, Severity: sev, OccurredAt: time.Now().UTC(), ResponseStatus: status,
		Rule: &events.Rule{ID: r.CheckID, Description: r.checkName}, Raw: raw,
	})
}

func (m *Module) emitDrift(it intent, rem Remediation, chk checkResult, reapplied bool, outcome, reason string) {
	status := events.RespDetected
	if reapplied && outcome == OutApplied {
		status = events.RespAllowed
	} else if outcome == OutFailed {
		status = events.RespFailed
	}
	raw := map[string]interface{}{
		"remediation_id": rem.ID, "mode": string(it.Item.Mode), "reapplied": reapplied, "check_state": string(chk.State),
		"command_id": it.CommandID,
	}
	if outcome != "" {
		raw["outcome"] = outcome
	}
	if reason != "" {
		raw["reason"] = reason
	}
	if chk.Reason != "" {
		raw["check_reason"] = chk.Reason
	}
	_ = m.rt.Emit(events.Event{
		Type: events.ConfigDrift, Severity: severityOf(chk.Severity), OccurredAt: time.Now().UTC(), ResponseStatus: status,
		Rule: &events.Rule{ID: rem.CheckID, Description: chk.Name}, Raw: raw,
	})
}

func severityOf(s rules.Severity) events.Severity {
	switch s {
	case rules.SevCritical, rules.SevHigh, rules.SevMedium, rules.SevLow:
		return events.Severity(s)
	}
	return events.SevMedium
}

// ── one item ──────────────────────────────────────────────────────────────

// applyItem enforces (or audits) one item: CONFIG-ENFORCEMENT.md 4.1.
// Callers hold m.op.
func (m *Module) applyItem(ctx context.Context, it Item, commandID string) ItemResult {
	rem, _ := Lookup(it.ID)
	res := ItemResult{ID: it.ID, CheckID: rem.CheckID, Mode: it.Mode}
	if rem.Platform != m.platform() {
		res.Outcome, res.Reason = OutNotApplicable, "remediation is for "+rem.Platform
		return res
	}
	be := m.backends()[it.ID]
	if rem.ReportOnly && be == nil {
		be = reportOnly{}
	}
	if be == nil {
		res.Outcome, res.Reason = OutUnsupported, "not implemented on this agent"
		return res
	}
	if err := be.Applicable(ctx); err != nil {
		res.Outcome, res.Reason = OutNotApplicable, err.Error()
		if !errors.Is(err, ErrNotApplicable) {
			res.Outcome = OutFailed
		}
		return res
	}
	chk := m.check(rem.CheckID)
	res.severity, res.checkName, res.PostCheck = chk.Severity, chk.Name, string(chk.State)
	if it.Mode == Audit {
		switch chk.State {
		case rules.StatePass:
			res.Outcome = OutAuditPass
		case rules.StateFail:
			res.Outcome, res.Reason = OutAuditFail, chk.Reason
		case rules.StateNotApplicable:
			res.Outcome, res.Reason = OutNotApplicable, chk.Reason
		default:
			res.Outcome, res.Reason = OutFailed, "posture check could not run: "+chk.Reason
		}
		return res
	}
	switch chk.State {
	case rules.StateNotApplicable:
		res.Outcome, res.Reason = OutNotApplicable, chk.Reason
		return res
	case rules.StateError:
		res.Outcome, res.Reason = OutFailed, "posture check could not run (nothing changed): "+chk.Reason
		return res
	}
	cur, err := be.Read(ctx)
	if err != nil {
		res.Outcome, res.Reason = OutFailed, "read current value: "+err.Error()
		return res
	}
	if chk.State == rules.StatePass && be.InTarget(cur, it.Params) {
		res.Outcome = OutCompliant
		return res
	}
	if err := be.Safe(ctx, it.Params); err != nil {
		res.Outcome, res.Reason = OutFailed, "unsafe, nothing changed: "+err.Error()
		return res
	}
	// Record the previous value durably BEFORE the change (kept if one exists).
	m.mu.Lock()
	_, had := m.st.Records[it.ID]
	if !had {
		m.st.Records[it.ID] = record{Prev: cur, ChangedAt: time.Now().UTC(), CommandID: commandID}
	}
	err = saveState(m.rt.StateDir(), m.st)
	if err != nil && !had {
		delete(m.st.Records, it.ID)
	}
	m.mu.Unlock()
	if err != nil {
		res.Outcome, res.Reason = OutFailed, "could not record the previous value (nothing changed): "+err.Error()
		return res
	}
	rollback := func(why string) ItemResult {
		res.Outcome, res.Reason, res.RolledBack, res.Changed = OutFailed, why, true, false
		if rerr := be.Restore(ctx, cur); rerr != nil {
			res.Reason += "; rollback failed: " + rerr.Error()
			res.Changed = true // the record stays so REVERT_CONFIG can retry
			return res
		}
		if !had {
			m.mu.Lock()
			delete(m.st.Records, it.ID)
			_ = saveState(m.rt.StateDir(), m.st)
			m.mu.Unlock()
		}
		return res
	}
	if err := be.Apply(ctx, it.Params); err != nil {
		return rollback("apply: " + err.Error())
	}
	res.Changed = true
	for try := 0; try < m.VerifyTries; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				return rollback("verification interrupted: " + ctx.Err().Error())
			case <-time.After(m.VerifyDelay):
			}
		}
		chk = m.check(rem.CheckID)
		res.PostCheck = string(chk.State)
		now, rerr := be.Read(ctx)
		if chk.State == rules.StatePass && rerr == nil && be.InTarget(now, it.Params) {
			res.Outcome, res.Reason = OutApplied, ""
			return res
		}
		res.Reason = chk.Reason
	}
	return rollback("the posture check did not pass after the change (" + res.Reason + "); the previous value was restored")
}

// ── commands ──────────────────────────────────────────────────────────────

// Execute runs a verified command.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type, Module: m.Name()}
	m.op.Lock()
	defer m.op.Unlock()
	m.mu.Lock()
	stErr := m.stErr
	m.mu.Unlock()
	if stErr != nil {
		res.Status, res.Detail = command.Failed, "state unusable, nothing changed: "+stErr.Error()
		return res
	}
	switch c.Type {
	case command.ApplyConfigBaseline:
		return m.apply(ctx, c, res)
	case command.RevertConfig:
		return m.revert(ctx, c, res)
	}
	res.Status, res.Detail = command.Failed, "not a config command"
	return res
}

func summarise(results []ItemResult) (string, bool) {
	counts := map[string]int{}
	failed := false
	for _, r := range results {
		counts[r.Outcome]++
		failed = failed || r.failed()
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
	}
	return strings.Join(parts, ", "), failed
}

func (m *Module) apply(ctx context.Context, c command.Command, res command.Result) command.Result {
	if !m.settings().enabled {
		res.Status, res.Detail = command.Failed, "configuration enforcement is disabled by policy"
		return res
	}
	parsed, err := command.ParseConfigItems(c.Params["items"])
	if err != nil {
		res.Status, res.Detail = command.Failed, "items: "+err.Error()
		return res
	}
	var items []Item
	var results []ItemResult
	for _, p := range parsed {
		rem, ok := Lookup(p.ID)
		if !ok {
			results = append(results, ItemResult{ID: p.ID, Mode: Mode(p.Mode), Outcome: OutUnsupported,
				Reason: "not in this agent's remediation catalogue"})
			continue
		}
		it, err := rem.resolve(p)
		if err != nil {
			res.Status, res.Detail = command.Failed, "refused, nothing changed: "+err.Error()
			return res
		}
		if rem.Impact == High && it.Mode != Audit && c.ApprovalRef == "" {
			res.Status, res.Detail = command.Failed, "refused, nothing changed: "+rem.ID+" is high-impact and needs an approved command (approval_ref)"
			return res
		}
		items = append(items, it)
	}
	// The command carries the whole baseline: it replaces the intents.
	m.mu.Lock()
	m.st.Intents = map[string]intent{}
	for _, it := range items {
		m.st.Intents[it.ID] = intent{Item: it, CommandID: c.ID, ApprovalRef: c.ApprovalRef,
			BaselineID: c.Params["baselineId"], BaselineVersion: c.Params["baselineVersion"], SetAt: time.Now().UTC()}
	}
	for id := range m.st.Drifted {
		if _, ok := m.st.Intents[id]; !ok {
			delete(m.st.Drifted, id)
		}
	}
	err = saveState(m.rt.StateDir(), m.st)
	m.mu.Unlock()
	if err != nil {
		res.Status, res.Detail = command.Failed, "could not save the baseline (nothing changed): "+err.Error()
		return res
	}
	changed := false
	for _, it := range items {
		var r ItemResult
		if ctx.Err() != nil {
			rem, _ := Lookup(it.ID)
			r = ItemResult{ID: it.ID, CheckID: rem.CheckID, Mode: it.Mode, Outcome: OutFailed, Reason: "command deadline reached before this item"}
		} else {
			r = m.applyItem(ctx, it, c.ID)
		}
		changed = changed || r.Changed
		m.mu.Lock()
		m.st.Drifted[it.ID] = r.Outcome == OutFailed || r.Outcome == OutAuditFail
		m.mu.Unlock()
		m.emitChange(r, c.ID, "command")
		results = append(results, r)
	}
	m.mu.Lock()
	_ = saveState(m.rt.StateDir(), m.st)
	m.mu.Unlock()
	if changed && m.AfterChange != nil {
		m.AfterChange()
	}
	m.refreshHealth()
	detail, failed := summarise(results)
	res.Status, res.Detail = command.Succeeded, detail
	if failed {
		res.Status = command.Failed
	}
	res.Output = map[string]interface{}{"items": results, "baseline_id": c.Params["baselineId"], "baseline_version": c.Params["baselineVersion"]}
	return res
}

func (m *Module) revert(ctx context.Context, c command.Command, res command.Result) command.Result {
	var ids []string
	m.mu.Lock()
	if v := c.Params["remediationIds"]; v != "" {
		ids = strings.Split(v, ",")
	} else {
		for id := range m.st.Records {
			ids = append(ids, id)
		}
		for id := range m.st.Intents {
			if _, ok := m.st.Records[id]; !ok {
				ids = append(ids, id)
			}
		}
	}
	m.mu.Unlock()
	sort.Strings(ids)
	var results []ItemResult
	changed := false
	for _, id := range ids {
		rem, known := Lookup(id)
		r := ItemResult{ID: id, CheckID: rem.CheckID}
		m.mu.Lock()
		rec, has := m.st.Records[id]
		if in, ok := m.st.Intents[id]; ok {
			r.Mode = in.Item.Mode
		}
		delete(m.st.Intents, id) // stop enforcing in every case
		delete(m.st.Drifted, id)
		m.mu.Unlock()
		be := m.backends()[id]
		switch {
		case !known:
			r.Outcome, r.Reason = OutUnsupported, "not in this agent's remediation catalogue"
		case !has:
			r.Outcome, r.Reason = OutNothingToRevert, "the agent never changed this setting"
		case be == nil:
			r.Outcome, r.Reason = OutFailed, "no backend on this platform for a recorded change"
		default:
			if err := be.Restore(ctx, rec.Prev); err != nil {
				r.Outcome, r.Reason = OutFailed, "restore: "+err.Error()
				break
			}
			changed = true
			now, err := be.Read(ctx)
			if err != nil || !jsonEqual(now, rec.Prev) {
				r.Outcome, r.Reason = OutFailed, fmt.Sprintf("after restore the value is %s, recorded %s", now, rec.Prev)
				if err != nil {
					r.Reason = "read back: " + err.Error()
				}
				break
			}
			r.Outcome, r.Changed = OutReverted, true
			m.mu.Lock()
			delete(m.st.Records, id)
			m.mu.Unlock()
		}
		if known {
			chk := m.check(rem.CheckID)
			r.PostCheck, r.severity, r.checkName = string(chk.State), chk.Severity, chk.Name
		}
		m.emitChange(r, c.ID, "command")
		results = append(results, r)
	}
	m.mu.Lock()
	err := saveState(m.rt.StateDir(), m.st)
	m.mu.Unlock()
	if changed && m.AfterChange != nil {
		m.AfterChange()
	}
	m.refreshHealth()
	detail, failed := summarise(results)
	if len(results) == 0 {
		detail = "nothing to revert"
	}
	res.Status, res.Detail = command.Succeeded, detail
	if failed || err != nil {
		res.Status = command.Failed
		if err != nil {
			res.Detail += "; state not saved: " + err.Error()
		}
	}
	res.Output = map[string]interface{}{"items": results}
	return res
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y interface{}
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return bytes.Equal(a, b)
	}
	ax, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return bytes.Equal(ax, by)
}

// ── drift ─────────────────────────────────────────────────────────────────

// driftSweep checks every item under enforcement once (CONFIG-ENFORCEMENT.md 3).
func (m *Module) driftSweep(ctx context.Context) {
	if !m.settings().enabled {
		return
	}
	m.op.Lock()
	defer m.op.Unlock()
	m.mu.Lock()
	if m.stErr != nil {
		m.mu.Unlock()
		return
	}
	intents := make([]intent, 0, len(m.st.Intents))
	for _, in := range m.st.Intents {
		intents = append(intents, in)
	}
	m.mu.Unlock()
	sort.Slice(intents, func(i, j int) bool { return intents[i].Item.ID < intents[j].Item.ID })
	degraded := ""
	changed := false
	for _, in := range intents {
		if ctx.Err() != nil {
			return
		}
		if !m.rt.Budget().Allow() {
			degraded = "drift check deferred: over the resource budget"
			break
		}
		rem, ok := Lookup(in.Item.ID)
		if !ok || rem.Platform != m.platform() {
			continue
		}
		be := m.backends()[rem.ID]
		if be == nil {
			if !rem.ReportOnly {
				continue
			}
			be = reportOnly{}
		}
		if be.Applicable(ctx) != nil {
			continue
		}
		chk := m.check(rem.CheckID)
		if chk.State == rules.StateError {
			degraded = "posture check " + rem.CheckID + " could not run: " + chk.Reason
			continue
		}
		if chk.State == rules.StateNotApplicable {
			continue
		}
		drifted := chk.State == rules.StateFail
		if !drifted && in.Item.Mode != Audit {
			if cur, err := be.Read(ctx); err == nil && !be.InTarget(cur, in.Item.Params) {
				drifted, chk.Reason = true, "value differs from the baseline parameters"
			}
		}
		m.mu.Lock()
		was := m.st.Drifted[rem.ID]
		m.st.Drifted[rem.ID] = drifted
		m.mu.Unlock()
		if !drifted {
			continue
		}
		if in.Item.Mode != EnforceContinuous {
			if !was {
				m.emitDrift(in, rem, chk, false, "", string(in.Item.Mode))
			}
			continue
		}
		if !m.allowReapply(rem.ID) {
			m.mu.Lock()
			last := m.limited[rem.ID]
			report := time.Since(last) > time.Hour
			if report {
				m.limited[rem.ID] = time.Now()
			}
			m.mu.Unlock()
			if report {
				m.emitDrift(in, rem, chk, false, "", "rate_limited")
			}
			degraded = rem.ID + " re-applies are rate-limited"
			continue
		}
		r := m.applyItem(ctx, in.Item, in.CommandID)
		changed = changed || r.Changed
		m.emitChange(r, in.CommandID, "drift")
		reason := ""
		if r.Outcome == OutFailed {
			reason = "failed: " + r.Reason
		}
		m.emitDrift(in, rem, chk, r.Outcome == OutApplied || r.Outcome == OutFailed, r.Outcome, reason)
		m.mu.Lock()
		m.st.Drifted[rem.ID] = r.Outcome != OutApplied && r.Outcome != OutCompliant
		m.mu.Unlock()
	}
	m.mu.Lock()
	_ = saveState(m.rt.StateDir(), m.st)
	m.mu.Unlock()
	if changed && m.AfterChange != nil {
		m.AfterChange()
	}
	if degraded != "" {
		m.setHealth(module.Degraded, degraded)
	} else {
		m.refreshHealth()
	}
}

// allowReapply counts a re-apply against max_reapply_per_hour.
func (m *Module) allowReapply(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	kept := m.reapplies[id][:0]
	for _, t := range m.reapplies[id] {
		if now.Sub(t) < time.Hour {
			kept = append(kept, t)
		}
	}
	if len(kept) >= m.cfg.maxReapplyOrDefault() {
		m.reapplies[id] = kept
		return false
	}
	m.reapplies[id] = append(kept, now)
	return true
}

func (s settings) maxReapplyOrDefault() int {
	if s.maxReapply <= 0 {
		return defaultMaxReapply
	}
	return s.maxReapply
}

// Trigger runs a drift check now (tests, and after a policy change).
func (m *Module) Trigger() { m.wake() }
