package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Registry is the part of module.Registry the guard uses.
type Registry interface {
	CanSuspend(name string) bool
	SuspendEnforcement(name string, suspend bool, reason string) error
	Disable(ctx context.Context, name, reason string) error
	SetDisabled(names map[string]string)
	IsDisabled(name string) bool
	Names() []string
	IsolationStatus() *module.IsolationStatus
}

// ServiceControl checks and starts the agent's and watchdog's services
// (systemd units, Windows services). Fixed programs and arguments only.
type ServiceControl interface {
	Active(unit string) (bool, error)
	Start(unit string) error
	// SystemStopping reports a shutdown or reboot in progress.
	SystemStopping() bool
}

// Config wires the guard into the agent.
type Config struct {
	StateRoot string
	DeviceID  string
	Registry  Registry
	// Reapply re-applies the policy in force through Overlay (safe mode or
	// a breaker changed the overlay outside a policy update).
	Reapply func()
	// Restart ends the agent for a planned restart (module turned on).
	Restart func()
	// Stats: the governor's smoothed CPU share of the machine (percent)
	// and memory, and the budget limits (percent, bytes).
	Stats func() (cpuPct float64, mem uint64, cpuLimitPct float64, memLimit uint64)
	// PolicyVersion is the version of the policy in force ("" = none).
	PolicyVersion func() string
	// Files are configuration files to watch (config.json, ca.pem, agent.env).
	Files []string
	// Service, AgentUnit and WatchdogUnit enable the watchdog check; nil
	// Service when the agent is not running under a service manager.
	Service      ServiceControl
	AgentUnit    string
	WatchdogUnit string
	// Version is the running agent's version (collect.AgentVersion).
	Version string
	Logger  *log.Logger
	Now     func() time.Time
}

// Guard is the agentctl module.
type Guard struct {
	cfg Config
	now func() time.Time
	log *log.Logger

	mu      sync.Mutex
	pol     *compiled
	st      persisted
	rt      module.Runtime
	ctx     context.Context
	started bool
	pending []events.Event // emitted before Start
	// suspended: modules the guard has suspended (module → reason).
	suspended map[string]string
	// overlayKey: the overlay-relevant features off when Overlay last ran.
	overlayKey string
	// disabledByPolicy: modules turned off by the policy in force.
	disabledByPolicy map[string]bool
	restartAsked     bool
	health           module.Health
	stateKey         string // last emitted guard_state, for change detection

	counters *counters
	work     chan func()
}

var (
	_ module.Module         = (*Guard)(nil)
	_ module.CommandHandler = (*Guard)(nil)
)

// New returns the guard with the stored state and default policy loaded.
func New(cfg Config) *Guard {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	g := &Guard{
		cfg: cfg, now: cfg.Now, log: cfg.Logger, pol: defaults(),
		suspended: map[string]string{}, disabledByPolicy: map[string]bool{},
		counters: newCounters(), work: make(chan func(), 64),
		health: module.Health{State: module.Healthy, Since: cfg.Now().UTC()},
	}
	_ = os.MkdirAll(Dir(cfg.StateRoot), 0o700)
	if err := readJSON(filepath.Join(Dir(cfg.StateRoot), stateFile), &g.st); err != nil && !os.IsNotExist(err) {
		g.log.Printf("agentctl: guard state unreadable, starting fresh: %v", err)
		g.st = persisted{}
	}
	if g.st.Tripped == nil {
		g.st.Tripped = map[string]Trip{}
	}
	if g.st.Crashes == nil {
		g.st.Crashes = map[string][]time.Time{}
	}
	return g
}

func (g *Guard) Name() string     { return Name }
func (g *Guard) Supported() error { return nil }
func (g *Guard) Handles() []command.Type {
	return []command.Type{command.SetSafeMode, command.ResetCircuitBreaker, command.RollbackAgentUpdate, command.SetUninstallCode}
}

func (g *Guard) Health() module.Health {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.health
}

func (g *Guard) saveLocked() {
	if err := writeJSON(filepath.Join(Dir(g.cfg.StateRoot), stateFile), g.st); err != nil {
		g.log.Printf("agentctl: saving guard state: %v", err)
		g.health = module.Health{State: module.Degraded, Detail: "guard state not saved: " + err.Error(), Since: g.now().UTC()}
	}
}

// ── Policy ──────────────────────────────────────────────────────────────

// ApplyPolicy validates and takes the `agentctl` section. The agent calls
// it before handing the other sections (through Overlay) to the registry.
// An invalid section is refused and the previous one stays.
func (g *Guard) ApplyPolicy(section json.RawMessage) error {
	c, err := ParsePolicy(section)
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.pol = c
	if v := g.cfg.PolicyVersion; v != nil {
		if n := parseUint(v()); n > g.st.PolicyHighWater {
			g.st.PolicyHighWater = n
			g.saveLocked()
		}
	}
	g.mu.Unlock()
	_ = writeJSON(filepath.Join(Dir(g.cfg.StateRoot), protectionFile), protection{Enabled: c.uninstallProtect, At: g.now().UTC()})
	return nil
}

// DisabledAtStart lists the modules the policy in force turns off; the
// agent passes it to Registry.SetDisabled before StartAll.
func (g *Guard) DisabledAtStart() map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]string{}
	for name, on := range g.pol.modules {
		if !on {
			out[name] = "disabled by agentctl policy"
			g.disabledByPolicy[name] = true
		}
	}
	return out
}

// offFeatures: each feature that is off, with its reasons.
func (g *Guard) offFeaturesLocked() map[Feature][]string {
	out := map[Feature][]string{}
	if g.pol.safeMode || g.st.SafeModeCommand != nil {
		for _, f := range SafeModeFeatures {
			out[f] = append(out[f], "safe_mode")
		}
	}
	for f := range g.pol.kill {
		out[f] = append(out[f], "kill_switch")
	}
	mods := make([]string, 0, len(g.st.Tripped))
	for m := range g.st.Tripped {
		mods = append(mods, m)
	}
	sort.Strings(mods)
	for _, m := range mods {
		for _, f := range moduleFeatures[m] {
			out[f] = append(out[f], "circuit_breaker:"+m)
		}
	}
	return out
}

// overlayFeatures are turned off through policy keys of other sections.
var overlayFeatures = []Feature{FeatProcessBlock, FeatQuarantine, FeatConfigEnforce}

// Overlay returns the sections with the audit-only keys set for every
// feature that is off and enforced through a policy key: respond's
// blocklist enforcement, prevent's automatic quarantine, config's drift
// re-apply. Only ever less enforcement. Other sections are unchanged.
func (g *Guard) Overlay(sections map[string]json.RawMessage) map[string]json.RawMessage {
	g.mu.Lock()
	off := g.offFeaturesLocked()
	keyParts := []string{}
	for _, f := range overlayFeatures {
		if len(off[f]) > 0 {
			keyParts = append(keyParts, string(f))
		}
	}
	g.overlayKey = strings.Join(keyParts, ",")
	g.mu.Unlock()
	out := make(map[string]json.RawMessage, len(sections))
	for k, v := range sections {
		out[k] = v
	}
	set := func(section string, path []string, value interface{}) {
		obj := map[string]interface{}{}
		if raw := out[section]; len(raw) > 0 && string(raw) != "null" {
			if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
				return // invalid section: the module refuses it itself and keeps its previous policy
			}
		}
		cur := obj
		for _, p := range path[:len(path)-1] {
			next, ok := cur[p].(map[string]interface{})
			if !ok {
				next = map[string]interface{}{}
				cur[p] = next
			}
			cur = next
		}
		cur[path[len(path)-1]] = value
		if raw, err := json.Marshal(obj); err == nil {
			out[section] = raw
		}
	}
	if len(off[FeatProcessBlock]) > 0 {
		set("respond", []string{"enforce_blocklist"}, false)
	}
	if len(off[FeatQuarantine]) > 0 {
		set("prevent", []string{"auto_quarantine", "enabled"}, false)
	}
	if len(off[FeatConfigEnforce]) > 0 {
		set("config", []string{"enabled"}, false)
	}
	return out
}

// Reconcile brings suspended modules, disabled modules and the overlay in
// line with the current state. fromPolicy: called right after the agent
// applied a policy through Overlay (no re-apply needed).
func (g *Guard) Reconcile(fromPolicy bool) {
	g.mu.Lock()
	off := g.offFeaturesLocked()
	keyParts := []string{}
	for _, f := range overlayFeatures {
		if len(off[f]) > 0 {
			keyParts = append(keyParts, string(f))
		}
	}
	needReapply := !fromPolicy && strings.Join(keyParts, ",") != g.overlayKey
	type change struct {
		module, reason string
		on             bool
	}
	var changes []change
	for f, m := range suspenderModule {
		want := len(off[f]) > 0
		_, have := g.suspended[m]
		if want != have {
			reason := strings.Join(off[f], ",")
			if !want {
				reason = "resumed"
			}
			changes = append(changes, change{m, reason, want})
		}
	}
	var disable []string
	enableAsked := false
	started := g.started
	for name, on := range g.pol.modules {
		if !on && !g.disabledByPolicy[name] {
			disable = append(disable, name)
		}
	}
	for name := range g.disabledByPolicy {
		if on, listed := g.pol.modules[name]; !listed || on {
			enableAsked = true
		}
	}
	reg := g.cfg.Registry
	g.mu.Unlock()

	for _, c := range changes {
		if reg == nil || !reg.CanSuspend(c.module) {
			// Not registered on this agent (or not built for this OS): record
			// the intent so the state report stays honest.
			g.mu.Lock()
			if c.on {
				g.suspended[c.module] = c.reason
			} else {
				delete(g.suspended, c.module)
			}
			g.mu.Unlock()
			continue
		}
		if err := reg.SuspendEnforcement(c.module, c.on, c.reason); err != nil {
			g.log.Printf("agentctl: %s enforcement suspend=%v: %v", c.module, c.on, err)
			g.emitHealth("suspend_failed", events.SevHigh, map[string]interface{}{"target_module": c.module, "suspend": c.on, "error": err.Error()})
			continue
		}
		g.mu.Lock()
		if c.on {
			g.suspended[c.module] = c.reason
		} else {
			delete(g.suspended, c.module)
		}
		g.mu.Unlock()
	}
	if started && reg != nil {
		sort.Strings(disable)
		for _, name := range disable {
			if name == "respond" {
				if iso := reg.IsolationStatus(); iso != nil && iso.Isolated {
					g.emitHealth("module_disable_refused", events.SevMedium, map[string]interface{}{"target_module": name, "reason": "device is isolated"})
					continue
				}
			}
			known := false
			for _, n := range reg.Names() {
				if n == name {
					known = true
				}
			}
			if !known {
				continue
			}
			if err := reg.Disable(g.ctxOrBackground(), name, "disabled by agentctl policy"); err != nil {
				g.log.Printf("agentctl: disable %s: %v", name, err)
			}
			g.mu.Lock()
			g.disabledByPolicy[name] = true
			g.mu.Unlock()
			g.emitHealth("module_disabled", events.SevInfo, map[string]interface{}{"target_module": name})
		}
		if enableAsked {
			g.requestRestart()
		}
	}
	if needReapply && g.cfg.Reapply != nil {
		g.cfg.Reapply()
	}
	g.reportStateIfChanged(false)
}

func (g *Guard) ctxOrBackground() context.Context {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx != nil {
		return g.ctx
	}
	return context.Background()
}

// requestRestart records a planned restart and asks the agent to exit;
// the service manager or the watchdog starts it again with every enabled
// module (modules start once per process).
func (g *Guard) requestRestart() {
	g.mu.Lock()
	if g.restartAsked {
		g.mu.Unlock()
		return
	}
	g.restartAsked = true
	g.st.RestartRequested = true
	g.saveLocked()
	g.mu.Unlock()
	now := g.now().UTC()
	_ = WritePlannedStop(g.cfg.StateRoot, PlannedStop{Purpose: "restart", Until: now.Add(3 * time.Minute), At: now})
	g.emitHealth("restart_required", events.SevInfo, map[string]interface{}{"reason": "a module was turned on by policy"})
	if g.cfg.Restart != nil {
		go func() {
			time.Sleep(5 * time.Second) // let the policy ack and the event reach the server
			g.cfg.Restart()
		}()
	}
}

// ── Command gate ────────────────────────────────────────────────────────

// Refusal is why the gate refused a command.
type Refusal struct {
	Rule   string // safe_mode, kill_switch, circuit_breaker:<module>, protected_device, protected_process, protected_path
	Detail string
}

func (r *Refusal) Error() string { return "guardrail " + r.Rule + ": " + r.Detail }

// Gate checks a verified command before dispatch. nil: dispatch it. A
// refusal is reported as an agent_health guardrail_refusal event.
func (g *Guard) Gate(c command.Command) *Refusal {
	r := g.gate(c)
	if r != nil {
		g.emitHealth("guardrail_refusal", events.SevMedium, map[string]interface{}{
			"command_id": c.ID, "command_type": string(c.Type), "rule": r.Rule, "detail": r.Detail})
	}
	return r
}

func (g *Guard) gate(c command.Command) *Refusal {
	g.mu.Lock()
	defer g.mu.Unlock()
	if enforceOnly(c) {
		return nil
	}
	if f := commandFeature[c.Type]; f != "" {
		if reasons := g.offFeaturesLocked()[f]; len(reasons) > 0 {
			rule := reasons[0]
			if strings.HasPrefix(rule, "circuit_breaker:") {
				return &Refusal{Rule: rule, Detail: fmt.Sprintf("%s is audit-only until RESET_CIRCUIT_BREAKER", strings.TrimPrefix(rule, "circuit_breaker:"))}
			}
			return &Refusal{Rule: rule, Detail: fmt.Sprintf("feature %s is off on this device (%s)", f, strings.Join(reasons, ", "))}
		}
	}
	if protectedTypes[c.Type] && c.Params[command.GuardOverrideParam] == "" {
		if g.pol.protectedDevices[g.cfg.DeviceID] {
			return &Refusal{Rule: "protected_device", Detail: "this device is a protected asset; " + string(c.Type) + " needs a two-person override"}
		}
		if isDomainController() {
			return &Refusal{Rule: "protected_device", Detail: "this device is a domain controller; " + string(c.Type) + " needs a two-person override"}
		}
	}
	switch c.Type {
	case command.TerminateProcess, command.BlockProcess:
		if n := c.Params["processName"]; n != "" && g.pol.protectedProcs[strings.ToLower(n)] {
			return &Refusal{Rule: "protected_process", Detail: n + " is a protected process"}
		}
	case command.QuarantineFile:
		if p := c.Params["path"]; p != "" && g.pol.protectedPath(p, runtime.GOOS == "windows") {
			return &Refusal{Rule: "protected_path", Detail: p + " is under a protected path"}
		}
	}
	return nil
}

// AllowAutoQuarantine is checked before an automatic quarantine
// (module.LocalQuarantine). A non-nil error refuses it.
func (g *Guard) AllowAutoQuarantine(path string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if reasons := g.offFeaturesLocked()[FeatQuarantine]; len(reasons) > 0 {
		return &Refusal{Rule: reasons[0], Detail: "automatic quarantine is off on this device"}
	}
	if g.pol.protectedPath(path, runtime.GOOS == "windows") {
		return &Refusal{Rule: "protected_path", Detail: path + " is under a protected path"}
	}
	return nil
}

// AllowAutoTerminate is checked before the ransomware guard stops a process
// tree (module.LocalTerminate, decision 17). names are the image names of
// the tree; a protected process anywhere in it refuses the whole stop. A
// non-nil error refuses it: the guard then detects and alerts only.
func (g *Guard) AllowAutoTerminate(names []string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	off := g.offFeaturesLocked()
	for _, f := range []Feature{FeatRansomware, FeatProcessBlock} {
		if reasons := off[f]; len(reasons) > 0 {
			return &Refusal{Rule: reasons[0], Detail: "automatic process termination is off on this device (" + string(f) + ")"}
		}
	}
	if g.pol.protectedDevices[g.cfg.DeviceID] {
		return &Refusal{Rule: "protected_device", Detail: "this device is a protected asset; a process tree is never stopped automatically"}
	}
	if isDomainController() {
		return &Refusal{Rule: "protected_device", Detail: "this device is a domain controller; a process tree is never stopped automatically"}
	}
	for _, n := range names {
		if n != "" && g.pol.protectedProcs[strings.ToLower(n)] {
			return &Refusal{Rule: "protected_process", Detail: n + " is a protected process"}
		}
	}
	return nil
}

// AllowAutoIsolate is checked before an automatic isolation
// (module.LocalIsolate, decision 17): isolation and the ransomware guard on,
// and not a protected device.
func (g *Guard) AllowAutoIsolate() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	off := g.offFeaturesLocked()
	for _, f := range []Feature{FeatRansomware, FeatIsolation} {
		if reasons := off[f]; len(reasons) > 0 {
			return &Refusal{Rule: reasons[0], Detail: "automatic isolation is off on this device (" + string(f) + ")"}
		}
	}
	if g.pol.protectedDevices[g.cfg.DeviceID] || isDomainController() {
		return &Refusal{Rule: "protected_device", Detail: "this device is a protected asset; it is never isolated automatically"}
	}
	return nil
}

// ── State report ────────────────────────────────────────────────────────

// State is the guard's state as reported in guard_state events.
type State struct {
	SafeMode        bool                `json:"safe_mode"`
	SafeModeSources []string            `json:"safe_mode_sources"`
	KillSwitches    []string            `json:"kill_switches"`
	FeaturesOff     map[string][]string `json:"features_off"`
	Tripped         map[string]Trip     `json:"tripped"`
	Suspended       map[string]string   `json:"suspended"`
	Disabled        []string            `json:"disabled_modules"`
	Protected       bool                `json:"protected"`
	UninstallProt   bool                `json:"uninstall_protection"`
	OfflineCodeGen  string              `json:"offline_code_generation,omitempty"`
}

// Snapshot returns the current state.
func (g *Guard) Snapshot() State {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := State{FeaturesOff: map[string][]string{}, Tripped: map[string]Trip{}, Suspended: map[string]string{},
		KillSwitches: []string{}, SafeModeSources: []string{}, Disabled: []string{}}
	if g.pol.safeMode {
		s.SafeModeSources = append(s.SafeModeSources, "policy")
	}
	if g.st.SafeModeCommand != nil {
		s.SafeModeSources = append(s.SafeModeSources, "command")
	}
	s.SafeMode = len(s.SafeModeSources) > 0
	for f := range g.pol.kill {
		s.KillSwitches = append(s.KillSwitches, string(f))
	}
	sort.Strings(s.KillSwitches)
	for f, r := range g.offFeaturesLocked() {
		s.FeaturesOff[string(f)] = r
	}
	for m, t := range g.st.Tripped {
		s.Tripped[m] = t
	}
	for m, r := range g.suspended {
		s.Suspended[m] = r
	}
	for m := range g.disabledByPolicy {
		s.Disabled = append(s.Disabled, m)
	}
	sort.Strings(s.Disabled)
	s.Protected = g.pol.protectedDevices[g.cfg.DeviceID] || isDomainController()
	s.UninstallProt = g.pol.uninstallProtect
	var cv codeVerifier
	if readJSON(filepath.Join(Dir(g.cfg.StateRoot), codeFile), &cv) == nil {
		s.OfflineCodeGen = cv.Generation
	}
	return s
}

func (g *Guard) reportStateIfChanged(force bool) {
	s := g.Snapshot()
	raw, _ := json.Marshal(s)
	g.mu.Lock()
	changed := string(raw) != g.stateKey
	g.stateKey = string(raw)
	audit := len(s.FeaturesOff) > 0
	if audit {
		g.health = module.Health{State: module.Degraded, Detail: "audit-only: " + strings.Join(featureList(s.FeaturesOff), ", "), Since: g.now().UTC()}
	} else if g.health.State == module.Degraded && strings.HasPrefix(g.health.Detail, "audit-only") {
		g.health = module.Health{State: module.Healthy, Since: g.now().UTC()}
	}
	g.mu.Unlock()
	if !changed && !force {
		return
	}
	var m map[string]interface{}
	_ = json.Unmarshal(raw, &m)
	sev := events.SevInfo
	if s.SafeMode || len(s.Tripped) > 0 || len(s.KillSwitches) > 0 {
		sev = events.SevMedium
	}
	g.emitHealth("guard_state", sev, m)
}

func featureList(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for f := range m {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// ── Events ──────────────────────────────────────────────────────────────

func (g *Guard) emit(t events.Type, kind string, sev events.Severity, raw map[string]interface{}) {
	if raw == nil {
		raw = map[string]interface{}{}
	}
	raw["kind"] = kind
	now := g.now().UTC()
	e := events.Event{ID: events.NewID(now), Type: t, Severity: sev, OccurredAt: now, Raw: raw}
	g.mu.Lock()
	rt := g.rt
	if rt == nil {
		if len(g.pending) < 256 {
			g.pending = append(g.pending, e)
		}
		g.mu.Unlock()
		return
	}
	g.mu.Unlock()
	if err := rt.Emit(e); err != nil {
		g.log.Printf("agentctl: %s %s not emitted: %v", t, kind, err)
	}
}

func (g *Guard) emitHealth(kind string, sev events.Severity, raw map[string]interface{}) {
	g.emit(events.AgentHealth, kind, sev, raw)
}

func (g *Guard) emitTamper(kind string, sev events.Severity, raw map[string]interface{}) {
	g.log.Printf("agentctl: TAMPER %s %v", kind, raw)
	g.emit(events.AgentTamper, kind, sev, raw)
}

func parseUint(s string) uint64 {
	var n uint64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + uint64(c-'0')
		if n > 1<<60 {
			return 0
		}
	}
	return n
}
