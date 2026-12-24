// Package appcontrol manages Windows App Control for Business (formerly
// WDAC) from the console: audit first, then enforce (decision 17, SME
// EPP-01; docs/agent/APP-CONTROL.md).
//
// The `appcontrol` policy section is only a candidate. The device changes in
// three places and nowhere else (rule 7): the APPLY_APP_CONTROL_POLICY and
// REMOVE_APP_CONTROL_POLICY handlers (including the rollback that is part of
// an APPLY's contract), and the guardrail suspension of decision 16a, which
// only ever replaces an enforcing policy by its audit variant and back. Only
// the two SecurityIQ-owned policy IDs are ever deployed or removed.
package appcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name (events, health, policy section).
const Name = "appcontrol"

const (
	appliedFile   = "applied.json"
	previousFile  = "previous.json"
	cursorFile    = "events-cursor.json"
	candidateWait = 5 * time.Minute
	verifyEvery   = 5 * time.Minute
	pollEvery     = 5 * time.Second
	maxPerPoll    = 500
)

var (
	_ module.Module               = (*Module)(nil)
	_ module.PolicyConsumer       = (*Module)(nil)
	_ module.CommandHandler       = (*Module)(nil)
	_ module.EnforcementSuspender = (*Module)(nil)
)

// record is what a verified command applied (applied.json).
type record struct {
	Section   []byte    `json:"section"` // exact signed bytes, so the hash still matches
	Hash      string    `json:"policy_sha256"`
	CommandID string    `json:"command_id"`
	Mode      string    `json:"mode"`
	Key       string    `json:"policy_key,omitempty"`
	Version   string    `json:"policy_version"`
	Method    string    `json:"method"`
	AppliedAt time.Time `json:"applied_at"`
	// AuditVariant: the guard replaced the enforcing base by its audit
	// variant (suspension); resume restores the enforcing one.
	AuditVariant bool `json:"audit_variant,omitempty"`
}

// previous is the device's App Control state before SecurityIQ's first apply.
type previous struct {
	Active     []ActivePolicy `json:"active"`
	RecordedAt time.Time      `json:"recorded_at"`
}

// Module is the appcontrol module.
type Module struct {
	opMu sync.Mutex // serialises apply, remove, suspend and resume

	mu            sync.Mutex
	rt            module.Runtime
	ctx           context.Context
	cancel        context.CancelFunc
	be            backend
	src           eventSource
	beErr         error
	cand          *policy
	candCh        chan struct{}
	refusedHash   string
	refusedReason string
	applied       *record
	suspended     string
	restartPend   bool
	failure       string
	lost          string
	health        module.Health
	rate          rateState

	// Test seams.
	now       func() time.Time
	goos      string
	agentPath string
	newBE     func(stateDir string) (backend, eventSource)
	pollTick  time.Duration
	verifyTk  time.Duration
}

// New returns the module; nothing is deployed until a command applies a
// policy.
func New() *Module {
	m := &Module{now: time.Now, goos: runtime.GOOS, newBE: selectBackend, candCh: make(chan struct{}),
		pollTick: pollEvery, verifyTk: verifyEvery}
	m.cand, _ = parsePolicy(nil)
	if exe, err := os.Executable(); err == nil {
		m.agentPath = exe
	}
	m.health = module.Health{State: module.Disabled, Detail: "no App Control policy applied", Since: m.now().UTC()}
	return m
}

func (m *Module) Name() string { return Name }

// Supported: always registered, so the commands have an owner on every OS;
// Start reports unsupported where no backend exists.
func (m *Module) Supported() error { return nil }

func (m *Module) Handles() []command.Type {
	return []command.Type{command.ApplyAppControlPolicy, command.RemoveAppControlPolicy}
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func (m *Module) setHealthLocked() {
	st, detail := module.Healthy, ""
	method := ""
	if m.be != nil {
		method = m.be.Method()
	}
	switch {
	case m.beErr != nil:
		st, detail = module.Unsupported, m.beErr.Error()
	case m.applied == nil:
		switch {
		case m.failure != "":
			st, detail = module.Failed, m.failure
		case m.lost != "":
			st, detail = module.Degraded, "SecurityIQ App Control policy lost: "+m.lost+"; re-apply it by command"
		case m.restartPend:
			st, detail = module.Healthy, "removed; Windows unloads the audit-only policy at the next restart"
		case m.cand != nil && m.cand.Enabled:
			st, detail = module.Disabled, fmt.Sprintf("not applied; policy sha256:%s (%s) waits for APPLY_APP_CONTROL_POLICY", short(m.cand.Hash), m.cand.Mode)
		default:
			st, detail = module.Disabled, "no App Control policy applied"
		}
	default:
		a := m.applied
		mode := a.Mode
		if a.AuditVariant {
			mode = "audit (suspended: " + m.suspended + ")"
			st = module.Degraded
		}
		key := a.Key
		if key == "" {
			key = "-"
		}
		detail = fmt.Sprintf("policy %s, mode %s, sha256:%s, version %s, method %s", key, mode, short(a.Hash), a.Version, method)
		if m.failure != "" {
			st = module.Degraded
			detail += "; last error: " + m.failure
		}
	}
	if m.health.State != st || m.health.Detail != detail {
		m.health = module.Health{State: st, Detail: detail, Since: m.now().UTC()}
	}
}

// emitStatusLocked emits app_control_status (raw.state).
func (m *Module) emitStatusLocked(state string, sev events.Severity, raw map[string]interface{}) {
	if m.rt == nil {
		return
	}
	if raw == nil {
		raw = map[string]interface{}{}
	}
	raw["state"] = state
	if m.be != nil {
		raw["method"] = m.be.Method()
	}
	_ = m.rt.Emit(events.Event{Type: events.AppControlStatus, Severity: sev, OccurredAt: m.now().UTC(), Raw: raw})
}

func (m *Module) statePath(n string) string { return filepath.Join(m.rt.StateDir(), n) }

func writeFile0600(p string, b []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (m *Module) readJSON(n string, v interface{}) (bool, error) {
	b, err := os.ReadFile(m.statePath(n))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, v)
}

func (m *Module) writeJSON(n string, v interface{}) error {
	if v == nil {
		if err := os.Remove(m.statePath(n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFile0600(m.statePath(n), b)
}

func (m *Module) readRecord() (*record, error) {
	var r record
	ok, err := m.readJSON(appliedFile, &r)
	if err != nil || !ok {
		return nil, err
	}
	if sectionHash(r.Section) != r.Hash {
		return nil, errors.New("applied.json: section does not match its hash")
	}
	return &r, nil
}

// Start loads the applied record, checks it is still in force, and starts
// the event reader. It never deploys anything except the audit variant when
// the guard suspended enforcement before start (decision 16a).
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.rt, m.ctx, m.cancel = rt, ctx, cancel
	be, src := m.newBE(rt.StateDir())
	m.be, m.src = be, src
	if be == nil {
		m.beErr = errUnsupported
	}
	m.mu.Unlock()
	if be != nil {
		cctx, ccancel := context.WithTimeout(ctx, 30*time.Second)
		err := be.Check(cctx)
		ccancel()
		if err != nil {
			m.mu.Lock()
			m.beErr = err
			m.mu.Unlock()
		}
	}
	rec, rerr := m.readRecord()
	m.mu.Lock()
	if rerr != nil {
		m.failure = "applied record unreadable: " + rerr.Error()
	}
	m.applied = rec
	beErr := m.beErr
	m.setHealthLocked()
	m.mu.Unlock()
	if beErr != nil {
		return nil
	}
	m.verify(ctx)
	m.mu.Lock()
	needAudit := m.suspended != "" && m.applied != nil && m.applied.Mode == ModeEnforce && !m.applied.AuditVariant
	m.mu.Unlock()
	if needAudit {
		_ = m.toAudit(ctx, "start (suspended)")
	}
	go m.loop(ctx)
	return nil
}

func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()
	return nil
}

// verify checks that the applied policy is still in force; if Windows lost
// it (break-glass, image restore, a local administrator), it is reported
// and the record dropped: nothing is re-deployed without a command.
func (m *Module) verify(ctx context.Context) {
	m.mu.Lock()
	be, rec := m.be, m.applied
	m.mu.Unlock()
	if be == nil || rec == nil {
		return
	}
	vctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	act, err := be.Active(vctx)
	if err != nil {
		m.mu.Lock()
		m.failure = "listing App Control policies: " + err.Error()
		m.setHealthLocked()
		m.mu.Unlock()
		return
	}
	found := false
	for _, a := range act {
		if normGUID(a.ID) == BasePolicyID {
			found = true
		}
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applied != rec {
		return
	}
	if found {
		if strings.HasPrefix(m.failure, "listing") {
			m.failure = ""
			m.setHealthLocked()
		}
		return
	}
	m.lost = "the SecurityIQ base policy is no longer active (removed outside SecurityIQ, for example by the break-glass script)"
	_ = m.writeJSON(appliedFile, nil)
	m.applied = nil
	m.emitStatusLocked("lost", events.SevHigh, map[string]interface{}{"policy_sha256": rec.Hash, "policy_key": rec.Key, "mode": rec.Mode, "reason": m.lost})
	m.setHealthLocked()
}

func (m *Module) loop(ctx context.Context) {
	poll := time.NewTicker(m.pollTick)
	defer poll.Stop()
	ver := time.NewTicker(m.verifyTk)
	defer ver.Stop()
	cursor := m.initCursor(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			cursor = m.pollEvents(ctx, cursor)
		case <-ver.C:
			m.verify(ctx)
		}
	}
}

// ApplyPolicy takes the candidate section. An invalid section is refused
// as a whole (and reported); the previous candidate stays.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	p, err := parsePolicy(section)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.refusedHash, m.refusedReason = sectionHash(section), err.Error()
		m.emitStatusLocked("refused", events.SevMedium, map[string]interface{}{"policy_sha256": m.refusedHash, "reason": err.Error()})
		close(m.candCh)
		m.candCh = make(chan struct{})
		return err
	}
	m.cand = p
	m.refusedHash, m.refusedReason = "", ""
	close(m.candCh)
	m.candCh = make(chan struct{})
	m.setHealthLocked()
	return nil
}

// Execute handles APPLY_APP_CONTROL_POLICY and REMOVE_APP_CONTROL_POLICY.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type}
	switch c.Type {
	case command.ApplyAppControlPolicy:
		want, mode := c.Params["policySha256"], c.Params["mode"]
		if mode != ModeAudit && mode != ModeEnforce {
			res.Status, res.Detail = command.Failed, "mode must be audit or enforce"
			return res
		}
		m.mu.Lock()
		cand, refusedHash, refused, mctx := m.cand, m.refusedHash, m.refusedReason, m.ctx
		m.mu.Unlock()
		switch {
		case cand != nil && cand.Hash == want:
			res.Status, res.Detail = m.result(m.apply(ctx, cand, mode, c.ID))
		case refusedHash == want:
			res.Status, res.Detail = command.Failed, "the appcontrol policy with this hash was refused: "+refused
		case mctx == nil:
			res.Status, res.Detail = command.Failed, "module not started"
		default:
			res.Status = command.Accepted
			res.Detail = fmt.Sprintf("waiting up to %s for the appcontrol policy sha256:%s", candidateWait, short(want))
			go m.applyWhenArrived(mctx, c, want, mode)
		}
	case command.RemoveAppControlPolicy:
		res.Status, res.Detail = m.result(m.remove(ctx, c.ID))
	default:
		res.Status, res.Detail = command.Unsupported, "not an appcontrol command"
	}
	return res
}

func (m *Module) result(detail string, err error) (command.Status, string) {
	if err != nil {
		return command.Failed, err.Error()
	}
	return command.Succeeded, detail
}

func (m *Module) applyWhenArrived(ctx context.Context, c command.Command, want, mode string) {
	deadline := time.NewTimer(candidateWait)
	defer deadline.Stop()
	for {
		m.mu.Lock()
		cand, refusedHash, refused, ch, rt := m.cand, m.refusedHash, m.refusedReason, m.candCh, m.rt
		m.mu.Unlock()
		res := command.Result{CommandID: c.ID, Type: c.Type}
		switch {
		case cand != nil && cand.Hash == want:
			res.Status, res.Detail = m.result(m.apply(ctx, cand, mode, c.ID))
			rt.CompleteCommand(res)
			return
		case refusedHash == want:
			res.Status, res.Detail = command.Failed, "the appcontrol policy with this hash was refused: "+refused
			rt.CompleteCommand(res)
			return
		}
		select {
		case <-ch:
		case <-deadline.C:
			res.Status, res.Detail = command.Failed, fmt.Sprintf("the appcontrol policy sha256:%s did not arrive within %s", short(want), candidateWait)
			rt.CompleteCommand(res)
			return
		case <-ctx.Done():
			res.Status, res.Detail = command.Failed, "agent stopping"
			rt.CompleteCommand(res)
			return
		}
	}
}

// agentCovered reports whether the agent's own executable is under one of
// the two SecurityIQ path rules (APP-CONTROL.md 8.1).
func (m *Module) agentCovered() error {
	if m.goos != "windows" {
		return nil
	}
	p := strings.ToLower(m.agentPath)
	drive := strings.ToLower(os.Getenv("SystemDrive"))
	if drive == "" {
		drive = "c:"
	}
	for _, pre := range []string{drive + `\program files\securityiq\`, drive + `\programdata\securityiq\`} {
		if strings.HasPrefix(p, pre) {
			return nil
		}
	}
	return fmt.Errorf("refused: the agent runs from %s, outside %%OSDRIVE%%\\Program Files\\SecurityIQ and %%OSDRIVE%%\\ProgramData\\SecurityIQ, so an enforcing policy would block it", m.agentPath)
}

// apply is the APPLY_APP_CONTROL_POLICY handler body.
func (m *Module) apply(ctx context.Context, p *policy, mode, cmdID string) (string, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	be, beErr, suspended, prev := m.be, m.beErr, m.suspended, m.applied
	m.mu.Unlock()
	refuse := func(err error) (string, error) {
		m.mu.Lock()
		m.emitStatusLocked("refused", events.SevMedium, map[string]interface{}{"policy_sha256": p.Hash, "command_id": cmdID, "mode": mode, "reason": err.Error()})
		m.mu.Unlock()
		return "", err
	}
	switch {
	case beErr != nil:
		return "", beErr
	case be == nil:
		return "", errors.New("module not started")
	case !p.Enabled:
		return refuse(errors.New("the appcontrol policy has enabled: false; nothing to apply (REMOVE_APP_CONTROL_POLICY removes the policy)"))
	case mode != p.Mode:
		return refuse(fmt.Errorf("the command's mode %s differs from the policy's mode %s", mode, p.Mode))
	case p.Mode == ModeEnforce && suspended != "":
		return refuse(errors.New("App Control enforcement is suspended by the agent's guard (" + suspended + "); only audit mode applies"))
	}
	if err := m.agentCovered(); err != nil && p.Mode == ModeEnforce {
		return refuse(err)
	}
	actx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	act, err := be.Active(actx)
	if err != nil {
		return refuse(fmt.Errorf("listing App Control policies: %v", err))
	}
	var hadPrev previous
	exists, _ := m.readJSON(previousFile, &hadPrev)
	if !exists {
		ours := false
		for _, a := range act {
			if isOurs(a.ID) {
				ours = true
			}
		}
		if ours && prev == nil {
			return refuse(errors.New("a policy with a SecurityIQ policy ID is already active but this agent has no record of applying it; refusing to take it over"))
		}
		var others []ActivePolicy
		for _, a := range act {
			if !isOurs(a.ID) {
				others = append(others, a)
			}
		}
		if err := m.writeJSON(previousFile, previous{Active: others, RecordedAt: m.now().UTC()}); err != nil {
			return "", fmt.Errorf("recording the previous App Control state: %v", err)
		}
	}
	files := p.files(p.Mode == ModeAudit)
	err = be.Deploy(actx, files)
	if err == nil && p.Supp == nil {
		for _, a := range act {
			if normGUID(a.ID) == SupplementalPolicyID {
				_, err = be.Remove(actx, []string{SupplementalPolicyID})
			}
		}
	}
	if err == nil {
		err = m.checkActive(actx, be, p)
	}
	if err != nil {
		rb := m.rollback(actx, be, prev)
		m.mu.Lock()
		m.failure = "apply failed: " + err.Error() + "; " + rb
		m.emitStatusLocked("rolled_back", events.SevHigh, map[string]interface{}{"policy_sha256": p.Hash, "command_id": cmdID, "mode": p.Mode, "reason": err.Error(), "rollback": rb})
		m.setHealthLocked()
		m.mu.Unlock()
		return "", fmt.Errorf("apply failed (%v); %s", err, rb)
	}
	rec := &record{Section: p.Raw, Hash: p.Hash, CommandID: cmdID, Mode: p.Mode, Key: p.Key, Version: p.Version, Method: be.Method(), AppliedAt: m.now().UTC()}
	if err := m.writeJSON(appliedFile, rec); err != nil {
		return "", fmt.Errorf("policy applied but its record was not saved: %v", err)
	}
	m.mu.Lock()
	m.applied, m.failure, m.lost, m.restartPend = rec, "", "", false
	m.rate.limit = p.EventRate
	m.emitStatusLocked("applied", events.SevInfo, map[string]interface{}{"policy_sha256": p.Hash, "policy_key": p.Key, "mode": p.Mode,
		"policy_version": p.Version, "command_id": cmdID, "supplemental": p.Supp != nil})
	m.setHealthLocked()
	m.mu.Unlock()
	return fmt.Sprintf("App Control policy %s applied in %s mode (sha256:%s, method %s)", p.Key, p.Mode, short(p.Hash), be.Method()), nil
}

// checkActive verifies the deployed policies are listed in the right mode.
func (m *Module) checkActive(ctx context.Context, be backend, p *policy) error {
	act, err := be.Active(ctx)
	if err != nil {
		return fmt.Errorf("verifying: %v", err)
	}
	seen := map[string]ActivePolicy{}
	for _, a := range act {
		seen[normGUID(a.ID)] = a
	}
	b, ok := seen[BasePolicyID]
	if !ok {
		return errors.New("verifying: the base policy is not active after deployment")
	}
	if be.Method() == "citool" && !b.Enforced {
		return errors.New("verifying: CiTool lists the base policy but not as loaded")
	}
	if p.Supp != nil {
		if _, ok := seen[SupplementalPolicyID]; !ok {
			return errors.New("verifying: the supplemental policy is not active after deployment")
		}
	}
	return nil
}

// rollback restores the previously applied record, or removes both
// policies when there was none. Returns a sentence for the result.
func (m *Module) rollback(ctx context.Context, be backend, prev *record) string {
	if prev != nil {
		pp, err := parsePolicy(prev.Section)
		if err == nil {
			if err = be.Deploy(ctx, pp.files(prev.Mode == ModeAudit || prev.AuditVariant)); err == nil {
				return "the previous policy sha256:" + short(prev.Hash) + " was restored"
			}
		}
		return "restoring the previous policy failed: " + err.Error()
	}
	if _, err := be.Remove(ctx, []string{SupplementalPolicyID, BasePolicyID}); err != nil {
		return "removing the partial deployment failed: " + err.Error()
	}
	return "the partial deployment was removed"
}

// remove is the REMOVE_APP_CONTROL_POLICY handler body. Idempotent.
func (m *Module) remove(ctx context.Context, cmdID string) (string, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	be, beErr, rec := m.be, m.beErr, m.applied
	m.mu.Unlock()
	if beErr != nil {
		return "", beErr
	}
	if be == nil {
		return "", errors.New("module not started")
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	relaxed := ""
	if rec != nil && rec.Mode == ModeEnforce && !rec.AuditVariant {
		if pp, err := parsePolicy(rec.Section); err == nil {
			if err := be.Deploy(rctx, pp.files(true)); err != nil {
				relaxed = "; switching to audit first failed: " + err.Error()
			} else {
				relaxed = "; switched to audit first"
			}
		}
	}
	restart, err := be.Remove(rctx, []string{SupplementalPolicyID, BasePolicyID})
	if err != nil {
		m.mu.Lock()
		m.failure = "remove failed: " + err.Error() + relaxed
		m.emitStatusLocked("failed", events.SevHigh, map[string]interface{}{"command_id": cmdID, "reason": m.failure})
		m.setHealthLocked()
		m.mu.Unlock()
		return "", fmt.Errorf("remove failed: %v%s", err, relaxed)
	}
	_ = m.writeJSON(appliedFile, nil)
	var prev previous
	hadPrev, _ := m.readJSON(previousFile, &prev)
	_ = m.writeJSON(previousFile, nil)
	m.mu.Lock()
	m.applied, m.failure, m.lost, m.restartPend = nil, "", "", restart
	raw := map[string]interface{}{"command_id": cmdID, "restart_required": restart}
	if rec != nil {
		raw["policy_sha256"], raw["policy_key"], raw["mode"] = rec.Hash, rec.Key, rec.Mode
	}
	if hadPrev {
		ids := make([]string, 0, len(prev.Active))
		for _, a := range prev.Active {
			ids = append(ids, a.ID)
		}
		raw["previous_policies"] = ids
	}
	m.emitStatusLocked("removed", events.SevInfo, raw)
	m.setHealthLocked()
	m.mu.Unlock()
	d := "SecurityIQ App Control policies removed" + relaxed
	if restart {
		d += "; Windows unloads them at the next restart (nothing is blocked until then)"
	}
	return d, nil
}

// ── Guardrails (decision 16a) ───────────────────────────────────────────

// SuspendEnforcement: suspended, an enforcing policy is replaced by its
// audit variant built from the verified applied record; resumed, the
// enforcing policy is deployed again. Audit policies are left as they are.
func (m *Module) SuspendEnforcement(suspend bool, reason string) error {
	if suspend && reason == "" {
		reason = "suspended"
	}
	m.mu.Lock()
	was := m.suspended
	if suspend {
		m.suspended = reason
	} else {
		m.suspended = ""
	}
	ctx, rec := m.ctx, m.applied
	m.mu.Unlock()
	if (was != "") == suspend || ctx == nil || rec == nil || rec.Mode != ModeEnforce {
		m.mu.Lock()
		m.setHealthLocked()
		m.mu.Unlock()
		return nil // nothing enforcing, or not started: Start honours the flag
	}
	if suspend {
		return m.toAudit(ctx, reason)
	}
	return m.toEnforce(ctx)
}

func (m *Module) toAudit(ctx context.Context, reason string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	be, rec := m.be, m.applied
	m.mu.Unlock()
	if be == nil || rec == nil || rec.AuditVariant || rec.Mode != ModeEnforce {
		return nil
	}
	pp, err := parsePolicy(rec.Section)
	if err == nil {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err = be.Deploy(dctx, pp.files(true))
		cancel()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.failure = "switching to audit for the guard failed: " + err.Error()
		m.emitStatusLocked("failed", events.SevHigh, map[string]interface{}{"policy_sha256": rec.Hash, "reason": m.failure, "trigger": "guard"})
		m.setHealthLocked()
		return err
	}
	cp := *rec
	cp.AuditVariant = true
	_ = m.writeJSON(appliedFile, &cp)
	m.applied = &cp
	m.emitStatusLocked("suspended", events.SevHigh, map[string]interface{}{"policy_sha256": rec.Hash, "policy_key": rec.Key, "mode": ModeAudit,
		"reason": reason, "trigger": "guard"})
	m.setHealthLocked()
	return nil
}

func (m *Module) toEnforce(ctx context.Context) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	be, rec := m.be, m.applied
	m.mu.Unlock()
	if be == nil || rec == nil || !rec.AuditVariant {
		return nil
	}
	pp, err := parsePolicy(rec.Section)
	if err == nil {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err = be.Deploy(dctx, pp.files(false))
		cancel()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.failure = "re-enforcing after the guard resumed failed: " + err.Error()
		m.emitStatusLocked("failed", events.SevHigh, map[string]interface{}{"policy_sha256": rec.Hash, "reason": m.failure, "trigger": "guard"})
		m.setHealthLocked()
		return err
	}
	cp := *rec
	cp.AuditVariant = false
	_ = m.writeJSON(appliedFile, &cp)
	m.applied = &cp
	m.emitStatusLocked("resumed", events.SevInfo, map[string]interface{}{"policy_sha256": rec.Hash, "policy_key": rec.Key, "mode": ModeEnforce, "trigger": "guard"})
	m.setHealthLocked()
	return nil
}
