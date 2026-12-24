// Package guard is the agent side of agent control and guardrails (lane
// agentctl; docs/agent/AGENT-CONTROL-GUARDRAILS.md): the `agentctl` policy
// section, safe mode, kill switches, module on/off, protected assets, the
// command gate, the policy overlay, circuit breakers, tamper checks, the
// watchdog's logic, uninstall tokens and offline codes.
//
// The guard only ever REMOVES enforcement (safe mode, kill switches,
// breakers) or refuses commands; it never adds enforcement and never
// releases a network isolation.
package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/command/pathsafe"
)

// Name is the guard module's name: events, health, policy section.
const Name = "agentctl"

// Feature is one enforcing capability that safe mode, a kill switch or a
// circuit breaker can turn off. A closed set.
type Feature string

const (
	FeatProcessBlock  Feature = "process_block"
	FeatQuarantine    Feature = "quarantine"
	FeatIsolation     Feature = "isolation"
	FeatFirewall      Feature = "firewall"
	FeatDeviceControl Feature = "device_control"
	FeatDLPBlock      Feature = "dlp_block"
	FeatConfigEnforce Feature = "config_enforce"
	FeatWebFilter     Feature = "web_filter"
	FeatSoftware      Feature = "software_changes"
	// FeatAppControl: App Control enforce mode (decision 17, APP-CONTROL.md
	// 5.5). Off means the SecurityIQ policy runs in audit mode.
	FeatAppControl Feature = "app_control"
	// FeatRansomware: the ransomware guard's automatic actions (decision
	// 17, BITLOCKER-RANSOMWARE.md 3.4): stopping the process tree,
	// quarantining its binary and automatic isolation. Off means the guard
	// detects and alerts only.
	FeatRansomware Feature = "ransomware_guard"
)

// Features lists every feature, in a fixed order.
var Features = []Feature{FeatProcessBlock, FeatQuarantine, FeatIsolation, FeatFirewall, FeatDeviceControl,
	FeatDLPBlock, FeatConfigEnforce, FeatWebFilter, FeatSoftware, FeatAppControl, FeatRansomware}

// SafeModeFeatures are the features safe mode turns off: all but isolation.
var SafeModeFeatures = []Feature{FeatProcessBlock, FeatQuarantine, FeatFirewall, FeatDeviceControl,
	FeatDLPBlock, FeatConfigEnforce, FeatWebFilter, FeatSoftware, FeatAppControl, FeatRansomware}

// commandFeature maps each enforcing command to its feature. Commands not
// listed (reversals, read-only commands, the guard's own) are never refused
// by safe mode, a kill switch or a breaker.
var commandFeature = map[command.Type]Feature{
	command.TerminateProcess:    FeatProcessBlock,
	command.BlockProcess:        FeatProcessBlock,
	command.BlockHash:           FeatProcessBlock,
	command.QuarantineFile:      FeatQuarantine,
	command.IsolateEndpoint:     FeatIsolation,
	command.ApplyFirewallPolicy: FeatFirewall,
	command.ApplyDeviceControl:  FeatDeviceControl,
	command.ApplyDLPPolicy:      FeatDLPBlock,
	command.ApplyConfigBaseline: FeatConfigEnforce,
	command.ApplyDNSFilter:      FeatWebFilter,
	command.InstallSoftware:     FeatSoftware,
	command.UninstallSoftware:   FeatSoftware,
	command.InstallPatches:      FeatSoftware,
	// Gated only with mode enforce (enforceOnly); audit applies always.
	command.ApplyAppControlPolicy: FeatAppControl,
	// Decision 17: turning BitLocker on is a configuration enforcement.
	command.EnableBitLocker: FeatConfigEnforce,
}

// enforceOnly: commands the gate checks only when they enforce (decision
// 17): APPLY_APP_CONTROL_POLICY with mode audit blocks nothing, so safe
// mode, kill switches, breakers and protected devices do not refuse it.
func enforceOnly(c command.Command) bool {
	return c.Type == command.ApplyAppControlPolicy && c.Params["mode"] != "enforce"
}

// FeatureOf returns the feature a command type belongs to ("" for none).
func FeatureOf(t command.Type) Feature { return commandFeature[t] }

// moduleFeatures: the enforcing modules a circuit breaker watches, and the
// features a trip turns off. respond's breaker never touches isolation.
var moduleFeatures = map[string][]Feature{
	"respond":       {FeatProcessBlock},
	"prevent":       {FeatQuarantine},
	"devicecontrol": {FeatDeviceControl},
	"firewall":      {FeatFirewall},
	"dlp":           {FeatDLPBlock},
	"config":        {FeatConfigEnforce},
	"appcontrol":    {FeatAppControl},
	"ransomguard":   {FeatRansomware},
}

// EnforcingModules lists the modules a circuit breaker can trip, sorted.
func EnforcingModules() []string {
	out := make([]string, 0, len(moduleFeatures))
	for m := range moduleFeatures {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// suspenderModule: features enforced by a module.EnforcementSuspender.
var suspenderModule = map[Feature]string{
	FeatFirewall:      "firewall",
	FeatDeviceControl: "devicecontrol",
	FeatDLPBlock:      "dlp",
	FeatAppControl:    "appcontrol",
}

// protectedTypes are refused on a protected device without guardOverride.
var protectedTypes = map[command.Type]bool{
	command.IsolateEndpoint: true, command.QuarantineFile: true, command.BlockHash: true,
	command.BlockProcess: true, command.TerminateProcess: true, command.ApplyFirewallPolicy: true,
	command.ApplyAppControlPolicy: true, // enforce mode only (enforceOnly)
}

// nonDisableable modules cannot be turned off by policy.
var nonDisableable = map[string]bool{"agent": true, Name: true, "posture": true}

// Hard limits (AGENT-CONTROL-GUARDRAILS.md C.4). Out of range refuses the
// section; nothing is clamped silently.
const (
	DefaultMaxEnforcementsPerMinute = 60
	MinEnforcementsPerMinute        = 5
	MaxEnforcementsPerMinute        = 1000
	DefaultMaxCrashes               = 3
	MaxCrashesLimit                 = 20
	DefaultCrashWindow              = time.Hour
	MinCrashWindow                  = 10 * time.Minute
	MaxCrashWindow                  = 24 * time.Hour
	DefaultBudgetWindow             = 5 * time.Minute
	MinBudgetWindow                 = time.Minute
	MaxBudgetWindow                 = time.Hour
	DefaultCheckInterval            = time.Minute
	MinCheckInterval                = 15 * time.Second
	MaxCheckInterval                = time.Hour
	MaxProtectedDevices             = 5000
	MaxProtectedProcesses           = 256
	MaxProtectedPaths               = 256
)

// Duration is a Go duration string in JSON.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("must be a duration string such as \"10m\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// Policy is the `agentctl` section. Unknown keys refuse the section.
type Policy struct {
	SafeMode     bool            `json:"safe_mode"`
	KillSwitches []string        `json:"kill_switches"`
	Modules      map[string]bool `json:"modules"`
	Protected    struct {
		Devices   []string `json:"devices"`
		Processes []string `json:"processes"`
		Paths     []string `json:"paths"`
	} `json:"protected"`
	CircuitBreaker struct {
		Enabled                  *bool    `json:"enabled"`
		MaxEnforcementsPerMinute int      `json:"max_enforcements_per_minute"`
		MaxCrashes               int      `json:"max_crashes"`
		CrashWindow              Duration `json:"crash_window"`
		BudgetWindow             Duration `json:"budget_window"`
	} `json:"circuit_breaker"`
	UninstallProtection struct {
		Enabled *bool `json:"enabled"`
	} `json:"uninstall_protection"`
	Tamper struct {
		CheckInterval  Duration `json:"check_interval"`
		ReportDebugger *bool    `json:"report_debugger"`
	} `json:"tamper"`
	Watchdog struct {
		Enabled *bool `json:"enabled"`
	} `json:"watchdog"`
}

// compiled is a validated Policy with defaults filled in.
type compiled struct {
	safeMode          bool
	kill              map[Feature]bool
	modules           map[string]bool // explicit on/off; absent = on
	protectedDevices  map[string]bool
	protectedProcs    map[string]bool // lower case
	protectedPaths    []string        // as given (case-folded compare on Windows)
	breakerOn         bool
	maxPerMinute      int
	maxCrashes        int
	crashWindow       time.Duration
	budgetWindow      time.Duration
	uninstallProtect  bool
	checkInterval     time.Duration
	reportDebugger    bool
	watchdogEnabled   bool
	raw               json.RawMessage
	protectedProcList []string
}

var (
	moduleNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	deviceIDRe   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	procNameRe   = regexp.MustCompile(`^[^/\\:*?"<>|\x00-\x1f]{1,255}$`)
)

func defaults() *compiled {
	return &compiled{
		kill: map[Feature]bool{}, modules: map[string]bool{}, protectedDevices: map[string]bool{},
		protectedProcs: map[string]bool{}, breakerOn: true,
		maxPerMinute: DefaultMaxEnforcementsPerMinute, maxCrashes: DefaultMaxCrashes,
		crashWindow: DefaultCrashWindow, budgetWindow: DefaultBudgetWindow,
		uninstallProtect: true, checkInterval: DefaultCheckInterval, reportDebugger: true, watchdogEnabled: true,
	}
}

// ParsePolicy validates the section. nil, empty or `null` means defaults.
func ParsePolicy(section json.RawMessage) (*compiled, error) {
	c := defaults()
	if len(bytes.TrimSpace(section)) == 0 || bytes.Equal(bytes.TrimSpace(section), []byte("null")) {
		return c, nil
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(section))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("agentctl section: %w", err)
	}
	if dec.More() {
		return nil, errors.New("agentctl section: trailing data")
	}
	c.raw = append(json.RawMessage(nil), section...)
	c.safeMode = p.SafeMode
	known := map[Feature]bool{}
	for _, f := range Features {
		known[f] = true
	}
	for _, k := range p.KillSwitches {
		if !known[Feature(k)] {
			return nil, fmt.Errorf("agentctl.kill_switches: unknown feature %q", k)
		}
		c.kill[Feature(k)] = true
	}
	if len(p.Modules) > 64 {
		return nil, errors.New("agentctl.modules: at most 64 entries")
	}
	for name, on := range p.Modules {
		if !moduleNameRe.MatchString(name) {
			return nil, fmt.Errorf("agentctl.modules: %q is not a module name", name)
		}
		if !on && nonDisableable[name] {
			return nil, fmt.Errorf("agentctl.modules: %s cannot be turned off", name)
		}
		c.modules[name] = on
	}
	if len(p.Protected.Devices) > MaxProtectedDevices {
		return nil, fmt.Errorf("agentctl.protected.devices: at most %d", MaxProtectedDevices)
	}
	for _, d := range p.Protected.Devices {
		if !deviceIDRe.MatchString(d) {
			return nil, fmt.Errorf("agentctl.protected.devices: %q is not a device id", d)
		}
		c.protectedDevices[d] = true
	}
	if len(p.Protected.Processes) > MaxProtectedProcesses {
		return nil, fmt.Errorf("agentctl.protected.processes: at most %d", MaxProtectedProcesses)
	}
	for _, n := range p.Protected.Processes {
		if !procNameRe.MatchString(n) {
			return nil, fmt.Errorf("agentctl.protected.processes: %q is not a bare executable name", n)
		}
		c.protectedProcs[strings.ToLower(n)] = true
		c.protectedProcList = append(c.protectedProcList, n)
	}
	if len(p.Protected.Paths) > MaxProtectedPaths {
		return nil, fmt.Errorf("agentctl.protected.paths: at most %d", MaxProtectedPaths)
	}
	for _, pth := range p.Protected.Paths {
		if err := pathsafe.LocalAbs(pth); err != nil {
			return nil, fmt.Errorf("agentctl.protected.paths: %q: %v", pth, err)
		}
		c.protectedPaths = append(c.protectedPaths, pth)
	}
	cb := p.CircuitBreaker
	if cb.Enabled != nil {
		c.breakerOn = *cb.Enabled
	}
	if cb.MaxEnforcementsPerMinute != 0 {
		if cb.MaxEnforcementsPerMinute < MinEnforcementsPerMinute || cb.MaxEnforcementsPerMinute > MaxEnforcementsPerMinute {
			return nil, fmt.Errorf("agentctl.circuit_breaker.max_enforcements_per_minute must be %d-%d", MinEnforcementsPerMinute, MaxEnforcementsPerMinute)
		}
		c.maxPerMinute = cb.MaxEnforcementsPerMinute
	}
	if cb.MaxCrashes != 0 {
		if cb.MaxCrashes < 1 || cb.MaxCrashes > MaxCrashesLimit {
			return nil, fmt.Errorf("agentctl.circuit_breaker.max_crashes must be 1-%d", MaxCrashesLimit)
		}
		c.maxCrashes = cb.MaxCrashes
	}
	if cb.CrashWindow.Duration != 0 {
		if cb.CrashWindow.Duration < MinCrashWindow || cb.CrashWindow.Duration > MaxCrashWindow {
			return nil, fmt.Errorf("agentctl.circuit_breaker.crash_window must be %s-%s", MinCrashWindow, MaxCrashWindow)
		}
		c.crashWindow = cb.CrashWindow.Duration
	}
	if cb.BudgetWindow.Duration != 0 {
		if cb.BudgetWindow.Duration < MinBudgetWindow || cb.BudgetWindow.Duration > MaxBudgetWindow {
			return nil, fmt.Errorf("agentctl.circuit_breaker.budget_window must be %s-%s", MinBudgetWindow, MaxBudgetWindow)
		}
		c.budgetWindow = cb.BudgetWindow.Duration
	}
	if p.UninstallProtection.Enabled != nil {
		c.uninstallProtect = *p.UninstallProtection.Enabled
	}
	if p.Tamper.CheckInterval.Duration != 0 {
		if p.Tamper.CheckInterval.Duration < MinCheckInterval || p.Tamper.CheckInterval.Duration > MaxCheckInterval {
			return nil, fmt.Errorf("agentctl.tamper.check_interval must be %s-%s", MinCheckInterval, MaxCheckInterval)
		}
		c.checkInterval = p.Tamper.CheckInterval.Duration
	}
	if p.Tamper.ReportDebugger != nil {
		c.reportDebugger = *p.Tamper.ReportDebugger
	}
	if p.Watchdog.Enabled != nil {
		c.watchdogEnabled = *p.Watchdog.Enabled
	}
	return c, nil
}

// protectedPath reports whether p is at or under a protected path prefix.
func (c *compiled) protectedPath(p string, windows bool) bool {
	norm := func(s string) string {
		s = strings.ReplaceAll(s, "\\", "/")
		s = strings.TrimRight(s, "/")
		if windows {
			s = strings.ToLower(s)
		}
		return s
	}
	np := norm(p)
	for _, pre := range c.protectedPaths {
		q := norm(pre)
		if q == "" {
			continue
		}
		if np == q || strings.HasPrefix(np, q+"/") {
			return true
		}
	}
	return false
}
