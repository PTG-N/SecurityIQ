// Package devicecontrol is the agent's device control module (decision 14
// batch F1, replacing Falcon Device Control and Device Control Plus on
// managed devices; docs/agent/DEVICE-CONTROL.md).
//
// It inventories USB and removable devices and reports them, and enforces
// the signed `devicecontrol` policy section in user mode. Policy alone never
// changes the device (rule 7): APPLY_DEVICE_CONTROL names the SHA-256 of the
// exact section to enforce, and only then does the module act. The applied
// state, the temporary exceptions and every OS change are persisted under
// the module StateDir; Start re-applies the last verified state, and an
// exception is lifted at its expiry by the module's own clock, online or
// offline.
package devicecontrol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name.
const Name = "devicecontrol"

const (
	// pendingApplyWait is how long an APPLY_DEVICE_CONTROL whose section
	// has not arrived yet stays accepted before it fails.
	pendingApplyWait = 30 * time.Minute
	// maxExceptionAhead caps an exception whatever the server says.
	maxExceptionAhead = 7 * 24 * time.Hour
	// expiryCheck bounds how late an exception is lifted.
	expiryCheck = 5 * time.Second
	// retryAfter limits enforcement retries and repeated block events per device.
	retryAfter = time.Minute
	maxRefused = 16
)

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
)

type pendingApply struct {
	cmd      command.Command
	sha      string
	deadline time.Time
}

// stopHook is implemented by backends that must restore a fail-safe OS
// default when the agent stops (Linux strict mode).
type stopHook interface {
	OnStop(rec *Record)
}

// Module is the devicecontrol module.
type Module struct {
	mu  sync.Mutex
	rt  module.Runtime
	be  backend
	now func() time.Time

	latest     *compiled         // newest verified section (not enforced by itself)
	refused    map[string]string // section sha -> refusal
	applied    *appliedState     // last verified APPLY (nil: monitoring only)
	appliedCfg *compiled
	exceptions []exception
	rec        Record
	pending    *pendingApply
	corrupt    string

	present   map[string]Device
	lastTry   map[string]time.Time
	listErr   string
	enfErr    string
	lastUser  string
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	started   bool
	tickEvery time.Duration
	// suspended: audit-only by the agent's guard (lane agentctl; suspend.go).
	suspended string

	hmu    sync.Mutex
	health module.Health
}

// New returns the module with this platform's device backend (or the
// fixture backend in devctlfixture builds when SECURITYIQ_DEVCTL_FIXTURE is
// set).
func New() *Module { return newWith(selectBackend(), time.Now) }

func newWith(be backend, now func() time.Time) *Module {
	c, _ := parseConfig(nil)
	m := &Module{be: be, now: now, latest: c, refused: map[string]string{}, present: map[string]Device{},
		lastTry: map[string]time.Time{}, tickEvery: time.Second}
	m.rec.init()
	m.health = module.Health{State: module.Healthy, Detail: "not started", Since: now()}
	return m
}

func (m *Module) Name() string { return Name }

func (m *Module) Supported() error { return platformSupported() }

func (m *Module) Handles() []command.Type {
	return []command.Type{command.ApplyDeviceControl, command.RemoveDeviceControl,
		command.AllowDeviceTemporarily, command.RevokeDeviceException}
}

func (m *Module) Health() module.Health {
	m.hmu.Lock()
	defer m.hmu.Unlock()
	return m.health
}

func (m *Module) setHealth(s module.HealthState, detail string) {
	m.hmu.Lock()
	defer m.hmu.Unlock()
	if m.health.State != s || m.health.Detail != detail {
		m.health = module.Health{State: s, Detail: detail, Since: m.now()}
	}
}

// ── lifecycle ───────────────────────────────────────────────────────────────

// Start loads the persisted state, lifts exceptions that expired while the
// agent was stopped, re-applies the last verified APPLY_DEVICE_CONTROL
// state and starts the device watcher.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	m.mu.Lock()
	m.rt = rt
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.done = make(chan struct{})
	m.started = true
	m.loadStateLocked()
	m.expireLocked()
	if m.applied != nil && m.appliedCfg != nil {
		m.applyGlobalLocked()
		m.emitAction(m.applied.CommandID, "device_control_reapply", events.RespAllowed,
			map[string]interface{}{"policy_sha256": m.applied.PolicySHA256})
	}
	m.syncLocked("start", true)
	m.refreshHealthLocked()
	m.mu.Unlock()
	go m.loop()
	return nil
}

// Stop ends the watcher. Enforcement stays in force (a stopped agent leaves
// blocked devices blocked), except Linux strict mode, which restores
// authorized_default so new keyboards work while the agent is down.
func (m *Module) Stop(context.Context) error {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return nil
	}
	m.started = false
	m.cancel()
	done := m.done
	m.mu.Unlock()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if h, ok := m.be.(stopHook); ok {
		h.OnStop(&m.rec)
		m.saveRecordLocked()
	}
	return nil
}

func (m *Module) loop() {
	defer close(m.done)
	t := time.NewTicker(m.tickEvery)
	defer t.Stop()
	lastPoll := time.Time{}
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
		}
		m.mu.Lock()
		if m.ctx.Err() != nil {
			m.mu.Unlock()
			return
		}
		now := m.now()
		changed := m.expireLocked()
		m.timeoutPendingLocked(now)
		every := time.Duration(m.pollSecondsLocked()) * time.Second
		if m.rt != nil && !m.rt.Budget().Allow() {
			every *= 5 // under budget pressure: slower, never off
		}
		if changed || now.Sub(lastPoll) >= every {
			lastPoll = now
			trigger := "poll"
			if changed {
				trigger = "exception_expired"
			}
			m.syncLocked(trigger, false)
			m.refreshHealthLocked()
		}
		m.mu.Unlock()
	}
}

// runOnce does one watcher step now (tests; the loop does the same).
func (m *Module) runOnce() {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := m.expireLocked()
	m.timeoutPendingLocked(m.now())
	trigger := "poll"
	if changed {
		trigger = "exception_expired"
	}
	m.syncLocked(trigger, false)
	m.refreshHealthLocked()
}

func (m *Module) pollSecondsLocked() int {
	if m.appliedCfg != nil {
		return m.appliedCfg.cfg.PollSeconds
	}
	return m.latest.cfg.PollSeconds
}

func (m *Module) monitoringLocked() bool {
	if m.appliedCfg != nil {
		return m.appliedCfg.enabled
	}
	return m.latest.enabled
}

func (m *Module) loadStateLocked() {
	dir := m.rt.StateDir()
	var a appliedState
	if ok, err := loadJSON(dir, appliedFile, &a); err != nil {
		// Corrupt state never means "block everything": enforce nothing
		// and wait for the server's next APPLY_DEVICE_CONTROL.
		m.corrupt = "applied state unreadable, enforcing nothing until the next APPLY_DEVICE_CONTROL: " + err.Error()
	} else if ok {
		c, perr := parseConfig(a.Section)
		switch {
		case perr != nil:
			m.corrupt = "applied section no longer parses, enforcing nothing: " + perr.Error()
		case c.sha256 != a.PolicySHA256:
			m.corrupt = "applied section does not match its recorded hash, enforcing nothing"
		default:
			m.applied, m.appliedCfg = &a, c
		}
	}
	var ex []exception
	if _, err := loadJSON(dir, exceptionsFile, &ex); err != nil {
		m.rt.Logger().Printf("devicecontrol: exceptions unreadable, ignored: %v", err)
	} else {
		m.exceptions = ex
	}
	var rec Record
	if _, err := loadJSON(dir, enforcedFile, &rec); err != nil {
		m.rt.Logger().Printf("devicecontrol: enforcement record unreadable: %v", err)
	} else {
		m.rec = rec
	}
	m.rec.init()
}

// ── policy ──────────────────────────────────────────────────────────────────

// ApplyPolicy takes the `devicecontrol` section. It never changes the
// device: it completes a pending APPLY_DEVICE_CONTROL whose hash it matches.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	c, err := parseConfig(section)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		if !emptySection(section) {
			sha := sectionSHA256(section)
			if len(m.refused) >= maxRefused {
				m.refused = map[string]string{}
			}
			m.refused[sha] = err.Error()
			if p := m.pending; p != nil && p.sha == sha {
				m.pending = nil
				m.complete(command.Result{CommandID: p.cmd.ID, Type: p.cmd.Type, Status: command.Failed,
					Detail: "the devicecontrol section this command names was refused: " + err.Error()})
			}
		}
		return err
	}
	m.latest = c
	if p := m.pending; p != nil && c.sha256 == p.sha {
		m.pending = nil
		res := m.applyLocked(p.cmd, c)
		res.CommandID, res.Type = p.cmd.ID, p.cmd.Type
		m.complete(res)
	}
	if m.started {
		m.refreshHealthLocked()
	}
	return nil
}

func (m *Module) complete(r command.Result) {
	if m.rt != nil {
		r.FinishedAt = m.now().UTC()
		m.rt.CompleteCommand(r)
	}
}

func (m *Module) timeoutPendingLocked(now time.Time) {
	if p := m.pending; p != nil && now.After(p.deadline) {
		m.pending = nil
		m.complete(command.Result{CommandID: p.cmd.ID, Type: p.cmd.Type, Status: command.Failed,
			Detail: fmt.Sprintf("the devicecontrol section %s did not arrive within %s", p.sha[:12], pendingApplyWait)})
	}
}

// ── commands ────────────────────────────────────────────────────────────────

// Execute runs the device control commands (already verified).
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started || m.rt == nil {
		return command.Result{Status: command.Failed, Detail: "devicecontrol is not running"}
	}
	switch c.Type {
	case command.ApplyDeviceControl:
		sha := c.Params["policySha256"]
		if why, ok := m.refused[sha]; ok {
			return command.Result{Status: command.Failed, Detail: "the devicecontrol section this command names was refused: " + why}
		}
		if m.latest.sha256 == sha {
			return m.applyLocked(c, m.latest)
		}
		if p := m.pending; p != nil {
			m.complete(command.Result{CommandID: p.cmd.ID, Type: p.cmd.Type, Status: command.Failed,
				Detail: "superseded by APPLY_DEVICE_CONTROL " + c.ID})
		}
		m.pending = &pendingApply{cmd: c, sha: sha, deadline: m.now().Add(pendingApplyWait)}
		return command.Result{Status: command.Accepted,
			Detail: fmt.Sprintf("waiting for the signed devicecontrol section %s (holding %s)", sha[:12], shortSHA(m.latest.sha256))}
	case command.RemoveDeviceControl:
		return m.removeLocked(c)
	case command.AllowDeviceTemporarily:
		return m.grantLocked(c)
	case command.RevokeDeviceException:
		return m.revokeLocked(c)
	}
	return command.Result{Status: command.Rejected, Detail: "not a devicecontrol command"}
}

func shortSHA(s string) string {
	if len(s) < 12 {
		if s == "" {
			return "no section"
		}
		return s
	}
	return s[:12]
}

// applyLocked makes c (the verified section) the enforced state.
func (m *Module) applyLocked(cmd command.Command, c *compiled) command.Result {
	a := &appliedState{CommandID: cmd.ID, PolicySHA256: c.sha256, Section: c.raw, AppliedAt: m.now().UTC()}
	if err := saveJSON(m.rt.StateDir(), appliedFile, a); err != nil {
		return command.Result{Status: command.Failed, Detail: "persisting the applied state: " + err.Error()}
	}
	m.applied, m.appliedCfg, m.corrupt = a, c, ""
	gerr := m.applyGlobalLocked()
	m.syncLocked("policy_applied", false)
	m.refreshHealthLocked()
	m.emitAction(cmd.ID, "device_control_applied", events.RespAllowed, map[string]interface{}{"policy_sha256": c.sha256,
		"mode": c.cfg.Mode, "enforcing": c.enforcing()})
	detail := fmt.Sprintf("devicecontrol section %s applied (%s, %s)", c.sha256[:12], c.cfg.Mode, m.be.Name())
	if !c.enabled {
		detail = fmt.Sprintf("devicecontrol section %s applied: disabled, nothing enforced", c.sha256[:12])
	}
	if gerr != nil {
		return command.Result{Status: command.Failed, Detail: detail + "; OS-wide settings failed: " + gerr.Error()}
	}
	if m.enfErr != "" {
		return command.Result{Status: command.Failed, Detail: detail + "; " + m.enfErr}
	}
	return command.Result{Status: command.Succeeded, Detail: detail}
}

// removeLocked undoes everything recorded (break glass).
func (m *Module) removeLocked(cmd command.Command) command.Result {
	if p := m.pending; p != nil {
		m.pending = nil
		m.complete(command.Result{CommandID: p.cmd.ID, Type: p.cmd.Type, Status: command.Failed,
			Detail: "superseded by REMOVE_DEVICE_CONTROL " + cmd.ID})
	}
	m.applied, m.appliedCfg, m.corrupt = nil, nil, ""
	var problems []string
	if err := removeState(m.rt.StateDir(), appliedFile); err != nil {
		problems = append(problems, err.Error())
	}
	ctx := m.ctx
	if err := m.be.RemoveGlobal(ctx, &m.rec); err != nil {
		problems = append(problems, "OS-wide settings: "+err.Error())
	}
	keys := make([]string, 0, len(m.rec.Disabled)+len(m.rec.ReadOnly))
	for k := range m.rec.Disabled {
		keys = append(keys, k)
	}
	for k := range m.rec.ReadOnly {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	released, waiting := 0, 0
	for _, k := range keys {
		if err := m.be.Release(ctx, k, &m.rec); err != nil {
			waiting++ // retried by the watcher when the device is present
			continue
		}
		released++
	}
	m.saveRecordLocked()
	m.syncLocked("device_control_removed", false)
	m.refreshHealthLocked()
	detail := fmt.Sprintf("device control removed: %d device(s) released", released)
	if waiting > 0 {
		detail += fmt.Sprintf(", %d released when next attached", waiting)
	}
	m.emitAction(cmd.ID, "device_control_removed", events.RespAllowed, map[string]interface{}{"released": released, "waiting": waiting})
	if len(problems) > 0 {
		return command.Result{Status: command.Failed, Detail: detail + "; " + strings.Join(problems, "; ")}
	}
	return command.Result{Status: command.Succeeded, Detail: detail}
}

func (m *Module) grantLocked(cmd command.Command) command.Result {
	dev := cmd.Params["device"]
	secs, err := strconv.ParseInt(cmd.Params["expiresAt"], 10, 64)
	if err != nil {
		return command.Result{Status: command.Failed, Detail: "expiresAt: " + err.Error()}
	}
	exp := time.Unix(secs, 0).UTC()
	now := m.now()
	switch {
	case !exp.After(now):
		return command.Result{Status: command.Failed, Detail: "the exception has already expired"}
	case exp.Sub(now) > maxExceptionAhead:
		return command.Result{Status: command.Failed, Detail: fmt.Sprintf("an exception may last at most %s", maxExceptionAhead)}
	}
	if m.appliedCfg != nil {
		if max := time.Duration(m.appliedCfg.cfg.MaxExceptionHours) * time.Hour; exp.Sub(now) > max+time.Minute {
			return command.Result{Status: command.Failed, Detail: fmt.Sprintf("the applied policy allows exceptions of at most %d hours", m.appliedCfg.cfg.MaxExceptionHours)}
		}
	}
	next := []exception{}
	for _, e := range m.exceptions {
		if e.Device != dev {
			next = append(next, e)
		}
	}
	next = append(next, exception{CommandID: cmd.ID, Device: dev, ExpiresAt: exp, GrantedAt: now.UTC()})
	if err := saveJSON(m.rt.StateDir(), exceptionsFile, next); err != nil {
		return command.Result{Status: command.Failed, Detail: "persisting the exception: " + err.Error()}
	}
	m.exceptions = next
	m.applyGlobalLocked()
	m.syncLocked("exception_granted", false)
	m.refreshHealthLocked()
	m.emitAction(cmd.ID, "exception_granted", events.RespAllowed, map[string]interface{}{"device": dev, "expires_at": exp.Format(time.RFC3339)})
	return command.Result{Status: command.Succeeded, Detail: fmt.Sprintf("device %s allowed until %s", dev, exp.Format(time.RFC3339)),
		Output: map[string]interface{}{"device": dev, "expires_at": exp.Format(time.RFC3339)}}
}

func (m *Module) revokeLocked(cmd command.Command) command.Result {
	dev := cmd.Params["device"]
	next := []exception{}
	var gone []exception
	for _, e := range m.exceptions {
		if e.Device == dev {
			gone = append(gone, e)
		} else {
			next = append(next, e)
		}
	}
	if len(gone) == 0 {
		return command.Result{Status: command.Succeeded, Detail: "no exception for " + dev}
	}
	if err := saveJSON(m.rt.StateDir(), exceptionsFile, next); err != nil {
		return command.Result{Status: command.Failed, Detail: "persisting: " + err.Error()}
	}
	m.exceptions = next
	m.applyGlobalLocked()
	m.syncLocked("exception_revoked", false)
	m.refreshHealthLocked()
	for _, e := range gone {
		m.emitAction(e.CommandID, "exception_revoked", events.RespAllowed, map[string]interface{}{"device": dev, "revoked_by": cmd.ID})
	}
	return command.Result{Status: command.Succeeded, Detail: "exception for " + dev + " ended"}
}

// expireLocked lifts exceptions whose time has come (by the module's own
// clock: no server is needed). Reports whether any expired.
func (m *Module) expireLocked() bool {
	now := m.now()
	next := []exception{}
	var gone []exception
	for _, e := range m.exceptions {
		if now.Before(e.ExpiresAt) {
			next = append(next, e)
		} else {
			gone = append(gone, e)
		}
	}
	if len(gone) == 0 {
		return false
	}
	m.exceptions = next
	if err := saveJSON(m.rt.StateDir(), exceptionsFile, next); err != nil {
		m.rt.Logger().Printf("devicecontrol: persisting expired exceptions: %v", err)
	}
	m.applyGlobalLocked()
	for _, e := range gone {
		m.emitAction(e.CommandID, "exception_expired", events.RespAllowed, map[string]interface{}{"device": e.Device,
			"expires_at": e.ExpiresAt.UTC().Format(time.RFC3339)})
	}
	return true
}

// ── enforcement ─────────────────────────────────────────────────────────────

// globalLocked is the OS-wide part of the applied state.
func (m *Module) globalLocked() (Global, bool) {
	c := m.appliedCfg
	if c == nil || !c.enforcing() || m.suspended != "" {
		return Global{}, false
	}
	g := Global{ClassActions: map[string]string{}, NotifyText: c.cfg.NotifyText, Strict: c.cfg.LinuxStrict}
	for class := range events.DeviceClasses {
		if a := c.classAction(class); a == ActBlock || a == ActReadOnly {
			g.ClassActions[class] = a
		}
	}
	ids := map[string]bool{}
	for k := range c.allowExact {
		ids[k] = true
	}
	for k := range c.allowModel {
		ids[k] = true
	}
	for k := range c.encrypted {
		ids[k] = true
	}
	for _, e := range m.exceptions {
		ids[e.Device] = true
	}
	g.AllowIDs = sortedKeys(ids)
	return g, true
}

func (m *Module) applyGlobalLocked() error {
	var err error
	if g, ok := m.globalLocked(); ok {
		err = m.be.ApplyGlobal(m.ctx, g, &m.rec)
	} else {
		err = m.be.RemoveGlobal(m.ctx, &m.rec)
	}
	m.saveRecordLocked()
	return err
}

func (m *Module) saveRecordLocked() {
	if m.rt == nil {
		return
	}
	if m.rec.empty() {
		_ = removeState(m.rt.StateDir(), enforcedFile)
		return
	}
	if err := saveJSON(m.rt.StateDir(), enforcedFile, &m.rec); err != nil {
		m.rt.Logger().Printf("devicecontrol: persisting the enforcement record: %v", err)
	}
}

// decision is the outcome of the precedence for one device.
type decision struct {
	action string // allow, audit, read_only, block
	reason string // protected_class, protected_disk, no_policy, exception, allow_list, encrypted_model, class, default
	match  string
}

func (m *Module) decideLocked(d Device) decision {
	if protectedClasses[d.Class] || (d.HasHID && !d.InterfaceLevel) {
		return decision{ActAllow, "protected_class", ""}
	}
	if d.Protected {
		return decision{ActAllow, "protected_disk", d.ProtectReason}
	}
	c := m.appliedCfg
	if c == nil || !c.enabled {
		return decision{ActAllow, "no_policy", ""}
	}
	model, exact := deviceKeyIDs(d.VendorID, d.ProductID, d.Serial)
	now := m.now()
	for _, e := range m.exceptions {
		if now.Before(e.ExpiresAt) && model != "" && (e.Device == exact || e.Device == model) {
			return decision{ActAllow, "exception", e.Device}
		}
	}
	if exact != "" && c.allowExact[exact] {
		return decision{ActAllow, "allow_list", exact}
	}
	if model != "" && c.allowModel[model] {
		return decision{ActAllow, "allow_list", model}
	}
	if d.Class == ClassMassStorage && model != "" && c.encrypted[model] {
		return decision{ActAllow, "encrypted_model", model}
	}
	reason := "class"
	if _, ok := c.classes[d.Class]; !ok {
		reason = "default"
	}
	return decision{c.classAction(d.Class), reason, d.Class}
}

// haveLocked is what is currently enforced on the device key.
func (m *Module) haveLocked(key string) string {
	if _, ok := m.rec.Disabled[key]; ok {
		return ActBlock
	}
	if _, ok := m.rec.ReadOnly[key]; ok {
		return ActReadOnly
	}
	return ""
}

// syncLocked lists the devices, reports arrivals and removals, and brings
// each device in line with the applied state. It is the continuing effect
// of the last verified command (DEVICE-CONTROL.md section 3).
func (m *Module) syncLocked(trigger string, initial bool) {
	if m.rt == nil {
		return
	}
	devs, err := m.be.List(m.ctx)
	if err != nil {
		m.listErr = err.Error()
		return
	}
	m.listErr = ""
	m.lastUser = m.be.ConsoleUser()
	monitor := m.monitoringLocked()
	audit := (m.appliedCfg != nil && m.appliedCfg.audit) || m.suspended != ""
	now := m.now()
	seen := map[string]bool{}
	var enfProblems []string
	for _, d := range devs {
		seen[d.Key] = true
		_, known := m.present[d.Key]
		m.present[d.Key] = d
		dec := m.decideLocked(d)
		want := ""
		if (dec.action == ActBlock || dec.action == ActReadOnly) && !audit {
			want = dec.action
		}
		have := m.haveLocked(d.Key)
		status := events.RespAllowed
		if want != "" {
			status = events.RespBlocked
		} else if audit && (dec.action == ActBlock || dec.action == ActReadOnly) {
			status = events.RespDetected
		}
		if !known && monitor {
			raw := map[string]interface{}{"action": dec.action, "reason": dec.reason, "trigger": trigger}
			if dec.match != "" {
				raw["match"] = dec.match
			}
			if initial {
				raw["initial"] = true
			}
			m.emitDevice(events.DeviceConnect, events.SevInfo, d, status, raw)
			if status == events.RespDetected {
				m.emitDevice(events.DeviceBlocked, events.SevLow, d, events.RespDetected, map[string]interface{}{
					"action": dec.action, "reason": dec.reason, "match": dec.match, "mode": "audit"})
			}
		}
		if want == "" && have == "" && d.PendingAuth {
			// Strict mode: an allowed device the OS holds back is authorised.
			if err := m.be.Release(m.ctx, d.Key, &m.rec); err != nil {
				enfProblems = append(enfProblems, fmt.Sprintf("authorise %s: %v", d.Key, err))
			}
			continue
		}
		if want == have {
			continue
		}
		if have != "" {
			if err := m.be.Release(m.ctx, d.Key, &m.rec); err != nil {
				enfProblems = append(enfProblems, fmt.Sprintf("release %s: %v", d.Key, err))
				m.saveRecordLocked()
				continue
			}
			m.saveRecordLocked()
			if want == "" {
				m.emitDevice(events.DeviceConnect, events.SevInfo, d, events.RespAllowed, map[string]interface{}{
					"action": ActAllow, "reason": dec.reason, "match": dec.match, "trigger": trigger, "released": have})
				continue
			}
		}
		if t, ok := m.lastTry[d.Key]; ok && now.Sub(t) < retryAfter && trigger == "poll" {
			continue
		}
		m.lastTry[d.Key] = now
		mech, err := m.be.Enforce(m.ctx, d, want, m.appliedCfg.cfg.NotifyText, &m.rec)
		m.saveRecordLocked()
		raw := map[string]interface{}{"action": want, "reason": dec.reason, "match": dec.match, "trigger": trigger,
			"mechanism": mech, "policy_sha256": m.applied.PolicySHA256}
		if m.appliedCfg.cfg.NotifyText != "" {
			raw["notification"] = m.appliedCfg.cfg.NotifyText
		}
		if errors.Is(err, errNotReady) {
			delete(m.lastTry, d.Key) // e.g. the disk node is not there yet: next poll
			continue
		}
		if err != nil {
			raw["error"] = err.Error()
			if errors.Is(err, errUnsupported) {
				raw["reason"] = "unsupported_on_" + platformName()
			} else {
				enfProblems = append(enfProblems, fmt.Sprintf("%s %s: %v", want, d.Key, err))
			}
			m.emitDevice(events.DeviceBlocked, events.SevMedium, d, events.RespFailed, raw)
			continue
		}
		delete(m.lastTry, d.Key)
		m.emitDevice(events.DeviceBlocked, events.SevMedium, d, events.RespBlocked, raw)
	}
	for key, d := range m.present {
		if seen[key] {
			continue
		}
		delete(m.present, key)
		delete(m.lastTry, key)
		if monitor {
			m.emitDevice(events.DeviceDisconnect, events.SevInfo, d, "", map[string]interface{}{"trigger": trigger})
		}
	}
	m.enfErr = strings.Join(enfProblems, "; ")
}

var (
	errUnsupported = errors.New("not possible in user mode on this platform")
	errNotReady    = errors.New("device not ready yet")
)

func (m *Module) emitDevice(t events.Type, sev events.Severity, d Device, status events.ResponseStatus, raw map[string]interface{}) {
	if m.rt == nil {
		return
	}
	raw["backend"] = m.be.Name()
	if err := m.rt.Emit(events.Event{Type: t, Severity: sev, OccurredAt: m.now().UTC(), User: m.lastUser,
		Device: d.payload(), ResponseStatus: status, Raw: raw}); err != nil {
		m.rt.Logger().Printf("devicecontrol: %s event dropped: %v", t, err)
	}
}

// emitAction reports a command's effect, or a later effect of it (expiry,
// re-apply), as response_action with that command's id.
func (m *Module) emitAction(commandID, trigger string, status events.ResponseStatus, raw map[string]interface{}) {
	if m.rt == nil || commandID == "" {
		return
	}
	raw["trigger"] = trigger
	raw["module"] = Name
	_ = m.rt.Emit(events.Event{Type: events.ResponseAction, Severity: events.SevInfo, OccurredAt: m.now().UTC(),
		CommandID: commandID, ResponseStatus: status, Raw: raw})
}

func (m *Module) refreshHealthLocked() {
	switch {
	case !m.monitoringLocked() && m.appliedCfg == nil:
		m.setHealth(module.Disabled, "disabled by policy")
		return
	case m.corrupt != "":
		m.setHealth(module.Degraded, m.corrupt)
		return
	case m.listErr != "":
		m.setHealth(module.Degraded, "device inventory failed: "+m.listErr)
		return
	case m.enfErr != "":
		m.setHealth(module.Degraded, "enforcement failed: "+m.enfErr)
		return
	}
	n := len(m.present)
	var detail string
	switch {
	case m.appliedCfg == nil:
		detail = fmt.Sprintf("monitoring %d device(s) (%s); no APPLY_DEVICE_CONTROL in force", n, m.be.Name())
	case !m.appliedCfg.enabled:
		detail = fmt.Sprintf("section %s applied: disabled", m.applied.PolicySHA256[:12])
	default:
		detail = fmt.Sprintf("%s section %s (command %s); %d device(s), %d blocked, %d read-only, %d exception(s) (%s)",
			map[bool]string{true: "auditing", false: "enforcing"}[m.appliedCfg.audit], m.applied.PolicySHA256[:12], m.applied.CommandID,
			n, len(m.rec.Disabled), len(m.rec.ReadOnly), len(m.exceptions), m.be.Name())
	}
	if m.latest.sha256 != "" && (m.applied == nil || m.latest.sha256 != m.applied.PolicySHA256) {
		detail += "; newer section " + m.latest.sha256[:12] + " awaits its APPLY_DEVICE_CONTROL"
	}
	if m.suspended != "" {
		detail = "audit-only (" + m.suspended + "): " + detail
	}
	m.setHealth(module.Healthy, detail)
}
