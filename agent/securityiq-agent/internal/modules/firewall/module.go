// Package firewall is the agent's managed host firewall (decision 14,
// batch F2, replacing CrowdStrike Falcon Firewall Management and the
// ManageEngine firewall policy; docs/agent/HOST-FIREWALL.md).
//
// The `firewall` policy section is only a candidate. The device changes in
// three places and nowhere else (rule 7): the APPLY_FIREWALL_POLICY and
// REMOVE_FIREWALL_POLICY handlers, the start-up re-apply of the record a
// verified command applied, and the automatic rollback that is part of an
// APPLY command's contract. Enforcement is in user mode, in objects
// SecurityIQ owns: a WFP provider and sublayer (Windows), the nftables
// table inet securityiq_firewall (Linux), the pf anchor
// com.apple/010.com.securityiq.firewall (macOS).
package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/tiset"
)

// Name is the module name.
const Name = "firewall"

const (
	appliedFile  = "applied.json"
	previousFile = "previous.json"
	// candidateWait is how long an APPLY whose policy has not arrived yet
	// waits for it (the command answers accepted meanwhile).
	candidateWait = 5 * time.Minute
	probeTimeout  = 3 * time.Second
	statusEvery   = time.Hour
	dedupeWindow  = time.Minute
)

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
	_ module.EventObserver  = (*Module)(nil)
)

// record is what a verified command applied (applied.json): re-applied at
// start, restored by a rollback (previous.json).
type record struct {
	Section    []byte    `json:"section"` // exact signed bytes (base64), so the hash still matches
	Hash       string    `json:"policy_sha256"`
	CommandID  string    `json:"command_id"`
	AppliedAt  time.Time `json:"applied_at"`
	GuardUntil time.Time `json:"guard_until,omitempty"`
	CP         []string  `json:"control_plane"`
	// TIVersion and TIPrefixes: the indicator set and the addresses this
	// apply blocked (indicators.go); re-applied exactly as recorded.
	TIVersion  string   `json:"ti_version,omitempty"`
	TIPrefixes []string `json:"ti_prefixes,omitempty"`
}

// Module is the firewall module.
type Module struct {
	opMu sync.Mutex // serialises apply, remove, rollback and re-apply

	mu            sync.Mutex
	rt            module.Runtime
	ctx           context.Context
	cancel        context.CancelFunc
	started       bool
	enf           enforcer
	enfErr        error
	cand          *policy
	candCh        chan struct{}
	refusedHash   string
	refusedReason string
	applied       *record
	pol           *policy // parsed applied record
	eff           []cRule // effective rules of pol on this OS
	skips         []skipped
	nApplied      int
	gen           uint64 // bumped by every apply, remove and rollback
	guardUntil    time.Time
	guardCancel   context.CancelFunc
	logCancel     context.CancelFunc
	logErr        string
	drift         string
	rollback      string // last rollback reason, until the next apply
	failure       string // last re-apply or apply failure
	health        module.Health
	dedupe        map[string]time.Time
	rateSec       int64
	rateN         int
	obs           chan events.Event
	// suspended: rules removed from the OS by the agent's guard, record
	// kept (lane agentctl; suspend.go).
	suspended string
	tiSet     *tiset.Set
	tiErr     string
	tiCache   *tiset.Cache // nil: tiset.Shared

	// Test seams.
	now        func() time.Time
	goos       string
	agentPath  string
	newEnf     func(stateDir string) (enforcer, error)
	probe      func(ctx context.Context, eps []netip.AddrPort) bool
	guardTick  time.Duration
	driftEvery time.Duration
}

// New returns the module; nothing is enforced until a command applies a
// policy (or a commanded record is re-applied at start).
func New() *Module {
	m := &Module{
		now: time.Now, goos: runtime.GOOS, newEnf: platformEnforcer, probe: probeTCP,
		guardTick: 10 * time.Second, driftEvery: time.Minute,
		candCh: make(chan struct{}), dedupe: map[string]time.Time{}, obs: make(chan events.Event, 256),
	}
	m.cand, _ = parsePolicy(nil)
	m.health = module.Health{State: module.Disabled, Detail: "no firewall policy applied", Since: m.now()}
	return m
}

func (m *Module) Name() string { return Name }

// Supported reports whether an enforcer is built for this platform.
func (m *Module) Supported() error {
	if m.newEnf == nil {
		return errUnsupported
	}
	return nil
}

func (m *Module) Handles() []command.Type {
	return []command.Type{command.ApplyFirewallPolicy, command.RemoveFirewallPolicy}
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

// Observes: telemetry connection events, for simulated audit events where
// the kernel does not report would-be blocks (Windows, macOS).
func (m *Module) Observes() []events.Type { return []events.Type{events.NetConnect} }

// Observe must not block: it queues the event for the module's goroutine.
func (m *Module) Observe(e events.Event) {
	if e.Network == nil {
		return
	}
	cp := e
	n := *e.Network
	cp.Network = &n
	if cp.Process != nil {
		p := *cp.Process
		cp.Process = &p
	}
	cp.Raw = nil
	select {
	case m.obs <- cp:
	default:
	}
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func (m *Module) setHealthLocked() {
	st, detail := module.Healthy, ""
	switch {
	case m.enfErr != nil:
		st, detail = module.Unsupported, m.enfErr.Error()
	case m.applied == nil:
		switch {
		case m.suspended != "":
			st, detail = module.Degraded, "audit-only ("+m.suspended+"): the managed rule set is removed and kept; it is re-applied on resume"
		case m.rollback != "":
			st, detail = module.Degraded, "rolled back, no rule set in force: "+m.rollback
		case m.failure != "":
			st, detail = module.Failed, m.failure
		case m.cand != nil && m.cand.Enabled:
			detail = fmt.Sprintf("not applied; policy sha256:%s waits for APPLY_FIREWALL_POLICY", short(m.cand.Hash))
		default:
			st, detail = module.Disabled, "no firewall policy applied"
		}
	default:
		p := m.pol
		detail = fmt.Sprintf("%s sha256:%s rules %d", p.Mode(), short(m.applied.Hash), m.nApplied)
		if len(m.skips) > 0 {
			detail += fmt.Sprintf(" (%d skipped)", len(m.skips))
		}
		detail += " default_inbound " + p.DefaultInbound()
		if m.enf != nil {
			detail += " via " + m.enf.Method()
		}
		if !m.guardUntil.IsZero() {
			detail += fmt.Sprintf("; guard %s left", m.guardUntil.Sub(m.now()).Round(time.Second))
		}
		if m.logErr != "" {
			detail += "; blocked-connection events unavailable: " + m.logErr
		}
		switch {
		case m.failure != "":
			st, detail = module.Failed, m.failure+"; "+detail
		case m.drift != "":
			st, detail = module.Degraded, "drift: "+m.drift+"; "+detail
		case m.rollback != "":
			st, detail = module.Degraded, "rolled back: "+m.rollback+"; "+detail
		}
	}
	detail += m.tiHealthLocked()
	if len(detail) > 480 {
		detail = detail[:480]
	}
	if m.health.State != st || m.health.Detail != detail {
		m.health = module.Health{State: st, Detail: detail, Since: m.now()}
	}
}

// Start opens the enforcer, re-applies the commanded record (in the
// background: resolving the control plane may take a while) and starts the
// drift, status and observer loops.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	m.mu.Lock()
	m.rt, m.started = rt, true
	m.ctx, m.cancel = context.WithCancel(ctx)
	if m.agentPath == "" {
		if exe, err := os.Executable(); err == nil {
			if r, err := filepath.EvalSymlinks(exe); err == nil {
				exe = r
			}
			m.agentPath = exe
		}
	}
	if m.newEnf == nil {
		m.enfErr = errUnsupported
	} else {
		m.enf, m.enfErr = m.newEnf(rt.StateDir())
	}
	m.loadIndicatorsLocked()
	m.setHealthLocked()
	mctx, gen := m.ctx, m.gen
	m.mu.Unlock()
	// The record is read now: only what a command applied before this
	// start is re-applied, never a later apply's record twice.
	var rec *record
	var recErr error
	if m.enf != nil {
		rec, recErr = m.readRecord(appliedFile)
	}
	go m.reapply(mctx, gen, rec, recErr)
	go m.loops(mctx)
	return nil
}

// Stop ends the loops. The rule set stays in force (a stopped agent keeps
// the host firewall; REMOVE_FIREWALL_POLICY removes it).
func (m *Module) Stop(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.started = false
	if m.cancel != nil {
		m.cancel()
	}
	return nil
}

// ApplyPolicy takes the `firewall` section as the candidate. It changes
// nothing on the device. An invalid section is refused and remembered, so
// an APPLY for its hash fails at once with the reason.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	p, err := parsePolicy(section)
	if err == nil && p.Enabled {
		err = m.checkCandidateCP(p)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.refusedHash, m.refusedReason = sectionHash(section), err.Error()
		// Wake an APPLY waiting for this hash: it fails now with the reason.
		close(m.candCh)
		m.candCh = make(chan struct{})
		if m.rt != nil {
			m.emitStatusLocked("refused", events.SevMedium, map[string]interface{}{"policy_sha256": m.refusedHash, "reason": err.Error()})
		}
		return err
	}
	m.cand = p
	m.refusedHash, m.refusedReason = "", ""
	close(m.candCh)
	m.candCh = make(chan struct{})
	m.setHealthLocked()
	return nil
}

// checkCandidateCP refuses a candidate that would block the control plane
// when the endpoints can be resolved now; the command handler checks again
// and refuses when they cannot.
func (m *Module) checkCandidateCP(p *policy) error {
	m.mu.Lock()
	rt, goos, agent := m.rt, m.goos, m.agentPath
	m.mu.Unlock()
	cp, ok := rt.(module.ControlPlaneEndpoints)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	eps, err := cp.ControlPlaneEndpoints(ctx)
	if err != nil {
		return nil
	}
	eff, _ := effectiveRules(goos, p.Rules)
	return checkControlPlane(eff, eps, agent, goos)
}

// Execute handles APPLY_FIREWALL_POLICY and REMOVE_FIREWALL_POLICY.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type}
	switch c.Type {
	case command.ApplyFirewallPolicy:
		want := c.Params["policySha256"]
		m.mu.Lock()
		cand, refusedHash, refused := m.cand, m.refusedHash, m.refusedReason
		mctx := m.ctx
		m.mu.Unlock()
		switch {
		case cand != nil && cand.Hash == want:
			detail, err := m.apply(ctx, cand, c.ID)
			if err != nil {
				res.Status, res.Detail = command.Failed, err.Error()
			} else {
				res.Status, res.Detail = command.Succeeded, detail
			}
		case refusedHash == want:
			res.Status, res.Detail = command.Failed, "the firewall policy with this hash was refused: "+refused
		default:
			if mctx == nil {
				res.Status, res.Detail = command.Failed, "module not started"
				break
			}
			res.Status = command.Accepted
			res.Detail = fmt.Sprintf("waiting up to %s for the firewall policy sha256:%s", candidateWait, short(want))
			go m.applyWhenArrived(mctx, c, want)
		}
	case command.RemoveFirewallPolicy:
		if err := m.remove(ctx, c.ID); err != nil {
			res.Status, res.Detail = command.Failed, err.Error()
		} else {
			res.Status, res.Detail = command.Succeeded, "managed firewall rule set removed"
		}
	default:
		res.Status, res.Detail = command.Unsupported, "not a firewall command"
	}
	return res
}

func (m *Module) applyWhenArrived(ctx context.Context, c command.Command, want string) {
	deadline := time.NewTimer(candidateWait)
	defer deadline.Stop()
	for {
		m.mu.Lock()
		cand, refusedHash, refused, ch, rt := m.cand, m.refusedHash, m.refusedReason, m.candCh, m.rt
		m.mu.Unlock()
		res := command.Result{CommandID: c.ID, Type: c.Type}
		switch {
		case cand != nil && cand.Hash == want:
			detail, err := m.apply(ctx, cand, c.ID)
			if err != nil {
				res.Status, res.Detail = command.Failed, err.Error()
			} else {
				res.Status, res.Detail = command.Succeeded, detail
			}
			rt.CompleteCommand(res)
			return
		case refusedHash == want:
			res.Status, res.Detail = command.Failed, "the firewall policy with this hash was refused: "+refused
			rt.CompleteCommand(res)
			return
		}
		select {
		case <-ch:
		case <-deadline.C:
			res.Status, res.Detail = command.Failed, fmt.Sprintf("the firewall policy sha256:%s did not arrive within %s", short(want), candidateWait)
			rt.CompleteCommand(res)
			return
		case <-ctx.Done():
			res.Status, res.Detail = command.Failed, "agent stopping"
			rt.CompleteCommand(res)
			return
		}
	}
}

func (m *Module) endpoints(ctx context.Context) ([]netip.AddrPort, error) {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	cp, ok := rt.(module.ControlPlaneEndpoints)
	if !ok {
		return nil, errors.New("refused: the agent cannot tell its control-plane endpoints, so it cannot protect that connection")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	eps, err := cp.ControlPlaneEndpoints(ctx)
	if err != nil {
		return nil, fmt.Errorf("refused: control-plane endpoints unavailable (%v), so that connection cannot be protected", err)
	}
	return eps, nil
}

func epStrings(eps []netip.AddrPort) []string {
	out := make([]string, len(eps))
	for i, e := range eps {
		out[i] = e.String()
	}
	return out
}

func parseEps(ss []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range ss {
		if ap, err := netip.ParseAddrPort(s); err == nil {
			out = append(out, ap)
		}
	}
	return out
}

func (m *Module) statePath(n string) string { return filepath.Join(m.rt.StateDir(), n) }

func (m *Module) readRecord(n string) (*record, error) {
	b, err := os.ReadFile(m.statePath(n))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", n, err)
	}
	if sectionHash(r.Section) != r.Hash {
		return nil, fmt.Errorf("%s: section does not match its hash", n)
	}
	return &r, nil
}

func (m *Module) writeRecord(n string, r *record) error {
	if r == nil {
		if err := os.Remove(m.statePath(n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeFile0600(m.statePath(n), b)
}

// apply is the APPLY_FIREWALL_POLICY handler body.
func (m *Module) apply(ctx context.Context, p *policy, cmdID string) (string, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	enf, enfErr, goos, agent := m.enf, m.enfErr, m.goos, m.agentPath
	m.mu.Unlock()
	if enfErr != nil {
		return "", enfErr
	}
	if enf == nil {
		return "", errors.New("module not started")
	}
	if !p.Enabled {
		return "", errors.New("the firewall policy has enabled: false; nothing to apply (REMOVE_FIREWALL_POLICY removes the rule set)")
	}
	m.mu.Lock()
	suspended := m.suspended
	m.mu.Unlock()
	if suspended != "" {
		return "", errors.New("firewall enforcement is suspended by the agent's guard (" + suspended + ")")
	}
	eps, err := m.endpoints(ctx)
	m.mu.Lock()
	m.loadIndicatorsLocked()
	tiSet := m.tiSet
	m.mu.Unlock()
	tiPrefixes, tiDropped := indicatorPrefixes(tiSet, eps)
	tiRec := &record{TIPrefixes: tiPrefixes}
	if err == nil {
		eff, _ := effectiveRules(goos, p.Rules)
		err = checkControlPlane(withIndicators(tiRec, eff), eps, agent, goos)
	}
	if err != nil {
		m.mu.Lock()
		m.emitStatusLocked("refused", events.SevMedium, map[string]interface{}{"policy_sha256": p.Hash, "command_id": cmdID, "reason": err.Error()})
		m.mu.Unlock()
		return "", err
	}
	eff, skips := effectiveRules(goos, p.Rules)
	eff = withIndicators(tiRec, eff)
	more, err := enf.Apply(ctx, applyInput{P: p, Rules: eff, CP: eps})
	if err != nil {
		m.mu.Lock()
		m.emitStatusLocked("failed", events.SevHigh, map[string]interface{}{"policy_sha256": p.Hash, "command_id": cmdID,
			"reason": err.Error(), "method": enf.Method()})
		m.mu.Unlock()
		return "", fmt.Errorf("apply failed, the previous rule set stays in force: %w", err)
	}
	skips = append(skips, more...)
	now := m.now().UTC()
	rec := &record{Section: p.Raw, Hash: p.Hash, CommandID: cmdID, AppliedAt: now, GuardUntil: now.Add(p.Window), CP: epStrings(eps),
		TIPrefixes: tiPrefixes}
	if len(tiPrefixes) > 0 || (tiSet != nil && tiSet.Layers.IP.Block()) {
		rec.TIVersion = tiSet.Version()
	}
	m.mu.Lock()
	var prev *record
	if m.applied != nil {
		c := *m.applied
		c.GuardUntil = time.Time{}
		prev = &c
	}
	m.mu.Unlock()
	var werr error
	if prev == nil || prev.Hash != rec.Hash {
		werr = m.writeRecord(previousFile, prev)
	}
	if err := m.writeRecord(appliedFile, rec); err != nil {
		werr = err
	}
	m.mu.Lock()
	m.installLocked(rec, p, eff, skips, len(eff)-len(more))
	m.rollback, m.failure = "", ""
	gen := m.gen
	m.emitStatusLocked("applied", events.SevInfo, map[string]interface{}{"command_id": cmdID, "guard_until": rec.GuardUntil.Format(time.RFC3339)})
	m.startGuardLocked(gen, rec, eps, p)
	m.setHealthLocked()
	m.mu.Unlock()
	detail := fmt.Sprintf("%s rule set sha256:%s applied via %s: %d rules (%d skipped), default inbound %s; automatic rollback if the control plane is unreachable within %s",
		p.Mode(), short(p.Hash), enf.Method(), len(eff)-len(more), len(skips), p.DefaultInbound(), p.Window)
	if len(tiPrefixes) > 0 || tiDropped > 0 {
		detail += fmt.Sprintf("; threat-intelligence indicators %s: %d addresses blocked, %d left out (allow list, control plane or cap)", rec.TIVersion, len(tiPrefixes), tiDropped)
	}
	if werr != nil {
		detail += fmt.Sprintf(" (state not saved: %v; the rule set will not be re-applied after a restart)", werr)
	}
	return detail, nil
}

// installLocked records the applied state and restarts the block log.
func (m *Module) installLocked(rec *record, p *policy, eff []cRule, skips []skipped, nApplied int) {
	m.gen++
	if m.guardCancel != nil {
		m.guardCancel()
		m.guardCancel = nil
	}
	m.guardUntil = time.Time{}
	m.applied, m.pol, m.eff, m.skips, m.drift, m.nApplied = rec, p, eff, skips, "", nApplied
	m.startBlockLogLocked()
}

func (m *Module) clearLocked() {
	m.gen++
	if m.guardCancel != nil {
		m.guardCancel()
		m.guardCancel = nil
	}
	if m.logCancel != nil {
		m.logCancel()
		m.logCancel = nil
	}
	m.guardUntil = time.Time{}
	m.applied, m.pol, m.eff, m.skips, m.drift, m.logErr, m.nApplied = nil, nil, nil, nil, "", "", 0
}

// remove is the REMOVE_FIREWALL_POLICY handler body.
func (m *Module) remove(ctx context.Context, cmdID string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	enf, enfErr := m.enf, m.enfErr
	m.mu.Unlock()
	if enfErr != nil {
		return enfErr
	}
	if enf == nil {
		return errors.New("module not started")
	}
	if err := enf.Remove(ctx); err != nil {
		return fmt.Errorf("remove failed: %w", err)
	}
	err1 := m.writeRecord(appliedFile, nil)
	err2 := m.writeRecord(previousFile, nil)
	m.mu.Lock()
	m.clearLocked()
	m.rollback, m.failure = "", ""
	m.emitStatusLocked("removed", events.SevInfo, map[string]interface{}{"command_id": cmdID})
	m.setHealthLocked()
	m.mu.Unlock()
	return errors.Join(err1, err2)
}

// reapply re-asserts the commanded record at start (nft and pf rules do
// not survive a reboot; WFP filters do, and are replaced idempotently).
func (m *Module) reapply(ctx context.Context, gen uint64, rec *record, err error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	enf, goos, current := m.enf, m.goos, m.gen
	m.mu.Unlock()
	if enf == nil || current != gen || (err == nil && rec == nil) {
		return // nothing recorded, or a command already changed the state
	}
	m.mu.Lock()
	suspended := m.suspended
	m.mu.Unlock()
	if suspended != "" {
		return // the guard suspended enforcement; resuming re-applies the record
	}
	var p *policy
	if err == nil {
		p, err = parsePolicy(rec.Section)
	}
	if err != nil {
		m.mu.Lock()
		m.failure = "re-apply failed: " + err.Error()
		m.emitStatusLocked("failed", events.SevHigh, map[string]interface{}{"reason": m.failure, "trigger": "reapply"})
		m.setHealthLocked()
		m.mu.Unlock()
		return
	}
	eps, eerr := m.endpoints(ctx)
	if eerr != nil {
		eps = parseEps(rec.CP) // the endpoints the command protected
	}
	eff, skips := effectiveRules(goos, p.Rules)
	eff = withIndicators(rec, eff)
	more, err := enf.Apply(ctx, applyInput{P: p, Rules: eff, CP: eps})
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.failure = "re-apply failed: " + err.Error()
		m.emitStatusLocked("failed", events.SevHigh, map[string]interface{}{"policy_sha256": rec.Hash, "reason": m.failure,
			"trigger": "reapply", "method": enf.Method()})
		m.setHealthLocked()
		return
	}
	m.installLocked(rec, p, eff, append(skips, more...), len(eff)-len(more))
	m.emitStatusLocked("applied", events.SevInfo, map[string]interface{}{"command_id": rec.CommandID, "trigger": "reapply"})
	if m.now().Before(rec.GuardUntil) {
		m.startGuardLocked(m.gen, rec, eps, p)
	}
	m.setHealthLocked()
}

// startGuardLocked runs the rollback guard for one apply (section 6).
func (m *Module) startGuardLocked(gen uint64, rec *record, eps []netip.AddrPort, p *policy) {
	if m.ctx == nil {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.guardCancel = cancel
	m.guardUntil = rec.GuardUntil
	go m.guard(ctx, gen, rec.GuardUntil, eps, p.Grace)
}

func (m *Module) guard(ctx context.Context, gen uint64, until time.Time, eps []netip.AddrPort, grace time.Duration) {
	start := m.now()
	var lastOK time.Time
	t := time.NewTicker(m.guardTick)
	defer t.Stop()
	for {
		if m.probe(ctx, eps) {
			lastOK = m.now()
		}
		if ctx.Err() != nil {
			return
		}
		now := m.now()
		ref := lastOK
		if ref.IsZero() {
			ref = start
		}
		switch {
		case now.Sub(ref) >= grace:
			m.rollbackTo(gen, fmt.Sprintf("control plane unreachable for %s within the rollback window", now.Sub(ref).Round(time.Second)))
			return
		case !now.Before(until):
			if lastOK.IsZero() {
				m.rollbackTo(gen, "no control-plane contact within the rollback window")
				return
			}
			m.mu.Lock()
			if m.gen == gen {
				m.guardUntil = time.Time{}
				m.guardCancel = nil
				if m.applied != nil {
					m.applied.GuardUntil = time.Time{}
					_ = m.writeRecord(appliedFile, m.applied)
				}
				m.emitStatusLocked("applied", events.SevInfo, map[string]interface{}{"trigger": "confirmed",
					"reason": "control plane reachable through the rollback window"})
				m.setHealthLocked()
			}
			m.mu.Unlock()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// rollbackTo restores the previous applied record (or removes the rule
// set) if no apply, remove or rollback happened since generation gen.
func (m *Module) rollbackTo(gen uint64, reason string) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	if m.gen != gen || m.applied == nil {
		m.mu.Unlock()
		return
	}
	enf, goos := m.enf, m.goos
	reverted := m.applied.Hash
	ctx := m.ctx
	m.mu.Unlock()
	prev, err := m.readRecord(previousFile)
	var p *policy
	if err == nil && prev != nil {
		p, err = parsePolicy(prev.Section)
	}
	var eff []cRule
	var skips []skipped
	nApplied := 0
	if err == nil && p != nil {
		eff, skips = effectiveRules(goos, p.Rules)
		eff = withIndicators(prev, eff)
		eps := parseEps(prev.CP)
		if fresh, e := m.endpoints(ctx); e == nil {
			eps = fresh
		}
		var more []skipped
		more, err = enf.Apply(ctx, applyInput{P: p, Rules: eff, CP: eps})
		skips = append(skips, more...)
		nApplied = len(eff) - len(more)
	}
	if err != nil || p == nil {
		// No usable previous rule set: remove ours entirely, which can only
		// open the device back to the host's own firewall.
		if rerr := enf.Remove(ctx); rerr != nil {
			m.mu.Lock()
			m.failure = "rollback failed: " + rerr.Error()
			m.emitStatusLocked("failed", events.SevHigh, map[string]interface{}{"policy_sha256": reverted, "reason": m.failure})
			m.setHealthLocked()
			m.mu.Unlock()
			return
		}
		prev, p = nil, nil
	}
	_ = m.writeRecord(previousFile, nil)
	if prev != nil {
		prev.GuardUntil = time.Time{}
	}
	_ = m.writeRecord(appliedFile, prev)
	m.mu.Lock()
	defer m.mu.Unlock()
	if prev != nil {
		m.installLocked(prev, p, eff, skips, nApplied)
	} else {
		m.clearLocked()
	}
	m.rollback = reason
	to := "no managed rule set"
	if prev != nil {
		to = "sha256:" + prev.Hash
	}
	m.emitStatusLocked("rolled_back", events.SevHigh, map[string]interface{}{"reason": reason, "reverted_sha256": reverted, "restored": to})
	m.setHealthLocked()
}

// probeTCP reports whether a TCP connection to any endpoint opens.
func probeTCP(ctx context.Context, eps []netip.AddrPort) bool {
	for _, ep := range eps {
		d := net.Dialer{Timeout: probeTimeout}
		c, err := d.DialContext(ctx, "tcp", ep.String())
		if err == nil {
			c.Close()
			return true
		}
	}
	return false
}

// emitStatusLocked emits firewall_status with the current state's facts.
func (m *Module) emitStatusLocked(state string, sev events.Severity, extra map[string]interface{}) {
	if m.rt == nil {
		return
	}
	raw := map[string]interface{}{"state": state}
	if m.enf != nil {
		raw["method"] = m.enf.Method()
	}
	if m.applied != nil && m.pol != nil && state != "refused" {
		raw["policy_sha256"] = m.applied.Hash
		raw["mode"] = m.pol.Mode()
		raw["default_inbound"] = m.pol.DefaultInbound()
		raw["rules_total"] = m.pol.Total
		raw["rules_applied"] = m.nApplied
		sk := make([]interface{}, 0, len(m.skips))
		for _, s := range m.skips {
			sk = append(sk, map[string]interface{}{"id": s.ID, "reason": s.Reason})
		}
		raw["rules_skipped"] = sk
		if !m.applied.AppliedAt.IsZero() {
			raw["applied_at"] = m.applied.AppliedAt.Format(time.RFC3339)
		}
	}
	if m.drift != "" {
		raw["drift"] = m.drift
	}
	for k, v := range extra {
		raw[k] = v
	}
	_ = m.rt.Emit(events.Event{Type: events.FirewallStatus, Severity: sev, OccurredAt: m.now().UTC(),
		ResponseStatus: events.RespAllowed, CommandID: strOf(raw["command_id"]), Raw: raw})
}

func strOf(v interface{}) string {
	s, _ := v.(string)
	return s
}

// loops: drift checks, hourly status, simulated audit events.
func (m *Module) loops(ctx context.Context) {
	drift := time.NewTicker(m.driftEvery)
	status := time.NewTicker(statusEvery)
	ti := time.NewTicker(tiPoll)
	defer drift.Stop()
	defer status.Stop()
	defer ti.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-drift.C:
			m.checkDrift(ctx)
		case <-status.C:
			m.mu.Lock()
			if m.applied != nil {
				m.emitStatusLocked("applied", events.SevInfo, map[string]interface{}{"trigger": "hourly"})
			}
			m.mu.Unlock()
		case e := <-m.obs:
			m.observeIndicators(e)
			if m.goos != "linux" {
				m.simulate(e)
			}
		case <-ti.C:
			m.mu.Lock()
			m.loadIndicatorsLocked()
			m.setHealthLocked()
			m.mu.Unlock()
		}
	}
}

func (m *Module) checkDrift(ctx context.Context) {
	m.mu.Lock()
	enf, applied, rt := m.enf, m.applied != nil, m.rt
	m.mu.Unlock()
	if enf == nil || !applied || (rt != nil && !rt.Budget().Allow()) {
		return
	}
	if !m.opMu.TryLock() {
		return // an apply or rollback is running
	}
	d, err := enf.Drift(ctx)
	m.opMu.Unlock()
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applied == nil {
		return
	}
	if d != m.drift {
		m.drift = d
		if d != "" {
			m.emitStatusLocked("drift", events.SevHigh, map[string]interface{}{"reason": d})
		} else {
			m.emitStatusLocked("applied", events.SevInfo, map[string]interface{}{"trigger": "drift_cleared"})
		}
	}
	m.setHealthLocked()
}

// startBlockLogLocked (re)starts the kernel block log when the enforcer
// has one and the policy wants blocked-connection events.
func (m *Module) startBlockLogLocked() {
	if m.logCancel != nil {
		m.logCancel()
		m.logCancel = nil
	}
	m.logErr = ""
	bl, ok := m.enf.(blockLogger)
	if !ok || m.ctx == nil || m.pol == nil || !m.pol.LogBlocked {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.logCancel = cancel
	go func() {
		for ctx.Err() == nil {
			err := bl.RunBlockLog(ctx, m.onBlock)
			if ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			if err != nil {
				m.logErr = err.Error()
			}
			m.setHealthLocked()
			m.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}()
}

// allowEventLocked applies the per-key dedupe and the per-second cap.
func (m *Module) allowEventLocked(key string, rate int) bool {
	now := m.now()
	if t, ok := m.dedupe[key]; ok && now.Sub(t) < dedupeWindow {
		return false
	}
	sec := now.Unix()
	if sec != m.rateSec {
		m.rateSec, m.rateN = sec, 0
	}
	if m.rateN >= rate {
		return false
	}
	m.rateN++
	if len(m.dedupe) > 4096 {
		for k, t := range m.dedupe {
			if now.Sub(t) >= dedupeWindow {
				delete(m.dedupe, k)
			}
		}
		if len(m.dedupe) > 4096 {
			m.dedupe = map[string]time.Time{}
		}
	}
	m.dedupe[key] = now
	return true
}

// onBlock turns one NFLOG packet into a firewall_block event.
func (m *Module) onBlock(ev blockEvent) {
	rest := strings.TrimPrefix(ev.Prefix, "siqfw:")
	mode, id, ok := strings.Cut(rest, ":")
	if !ok || (mode != "e" && mode != "a") || (id != defaultInboundID && !idRe.MatchString(id)) {
		return
	}
	remote, rport, local, lport := ev.Dst, ev.DstPort, ev.Src, ev.SrcPort
	if ev.Inbound {
		remote, rport, local, lport = ev.Src, ev.SrcPort, ev.Dst, ev.DstPort
	}
	m.emitBlock(id, mode == "a", ev.Inbound, ev.Proto, remote, rport, local, lport, "nflog", nil)
}

func (m *Module) emitBlock(id string, audit, inbound bool, proto string, remote netip.Addr, rport uint16, local netip.Addr, lport uint16, source string, proc *events.Process) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rt == nil || m.pol == nil || !m.pol.LogBlocked {
		return
	}
	dir := "outbound"
	if inbound {
		dir = "inbound"
	}
	key := id + "|" + dir + "|" + remote.String() + "|" + strconv.Itoa(int(lport))
	if !m.allowEventLocked(key, m.pol.LogRate) {
		return
	}
	n := &events.Network{Protocol: proto, Direction: dir}
	if inbound {
		n.SrcIP, n.SrcPort, n.DstIP, n.DstPort = remote.String(), int(rport), addrString(local), int(lport)
	} else {
		n.SrcIP, n.SrcPort, n.DstIP, n.DstPort = addrString(local), int(lport), remote.String(), int(rport)
	}
	status, sev, mode := events.RespBlocked, events.SevLow, "enforce"
	if audit {
		status, mode = events.RespDetected, "audit"
	}
	_ = m.rt.Emit(events.Event{Type: events.FirewallBlock, Severity: sev, OccurredAt: m.now().UTC(), Network: n, Process: proc,
		ResponseStatus: status, Rule: &events.Rule{ID: id},
		Raw: map[string]interface{}{"mode": mode, "source": source, "policy_sha256": m.applied.Hash}})
}

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// simulate evaluates one telemetry connection against an applied audit
// policy (Windows, macOS: the kernel does not report would-be blocks).
func (m *Module) simulate(e events.Event) {
	m.mu.Lock()
	if m.pol == nil || !m.pol.Audit {
		m.mu.Unlock()
		return
	}
	rules, defBlock, goos := m.eff, m.pol.DefaultBlock, m.goos
	m.mu.Unlock()
	n := e.Network
	inbound := n.Direction == "inbound"
	remoteS, rport, localS, lport := n.DstIP, n.DstPort, n.SrcIP, n.SrcPort
	if inbound {
		remoteS, rport, localS, lport = n.SrcIP, n.SrcPort, n.DstIP, n.DstPort
	}
	remote, err := netip.ParseAddr(remoteS)
	if err != nil {
		return
	}
	local, _ := netip.ParseAddr(localS)
	proto := strings.ToLower(n.Protocol)
	procPath := ""
	if e.Process != nil {
		procPath = e.Process.Path
	}
	r, hit := match(rules, inbound, proto, remote, uint16(rport), uint16(lport), procPath, goos)
	var id string
	switch {
	case hit && !r.Allow:
		id = r.ID
	case !hit && inbound && defBlock:
		id = defaultInboundID
	default:
		return
	}
	m.emitBlock(id, true, inbound, proto, remote, uint16(rport), local, uint16(lport), "simulated", e.Process)
}
