// Package module is the plug-in contract every agent capability implements.
//
// CONTRACT — owned by the core lane. Each lane (telemetry, respond, patch,
// prevent, ...) ships one or more Modules in its own folder under
// internal/modules/<name>/ and registers them in cmd/agent. Lanes never
// import each other; they talk only through the Runtime handed to them.
//
// Lifecycle:
//
//	Supported → Start (non-blocking) → [ApplyPolicy | Execute]* → Stop
//
// The Registry isolates modules from each other: a panic in one module marks
// that module failed and leaves the others running.
package module

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
)

// HealthState is reported per module on every heartbeat.
type HealthState string

const (
	Healthy     HealthState = "healthy"
	Degraded    HealthState = "degraded"    // running, but losing data or retrying
	Failed      HealthState = "failed"      // stopped by an error or panic
	Disabled    HealthState = "disabled"    // turned off by policy
	Unsupported HealthState = "unsupported" // not available on this OS or kernel
)

// Health is one module's self-assessment.
type Health struct {
	State  HealthState `json:"state"`
	Detail string      `json:"detail,omitempty"`
	Since  time.Time   `json:"since"`
}

// Runtime is everything a module may use. Modules get no other handle on the
// agent: no transport, no identity, no other module.
type Runtime interface {
	DeviceID() string
	Hostname() string
	// Emit stamps the event with this module's name, the device id, the
	// hostname (if empty) and a new event id (if empty), then validates and
	// queues it. Modules cannot emit on behalf of another module or device.
	// It never blocks for long: when the queue is full the event is
	// dropped, counted, and Emit returns an error the module may log and
	// ignore. Optional (high-volume) event types are shed first: while the
	// governor is over budget, or once the queue is half full (agentrt.Optional
	// lists them; docs/agent/CONTRACTS.md "Event shedding").
	Emit(e events.Event) error
	Logger() *log.Logger
	// StateDir is a private, per-module directory for durable state.
	StateDir() string
	// Budget reports whether the module may do optional work right now
	// (CPU and memory caps, battery saver). Hot loops must check it.
	Budget() Budget
	// CompleteCommand reports the final result of a command whose Execute
	// returned command.Accepted. CommandID must be set; the runtime stamps
	// the module name and finish time.
	CompleteCommand(r command.Result)
}

// Budget is the resource governor's verdict.
type Budget interface {
	Allow() bool
}

// Module is one agent capability.
type Module interface {
	// Name is stable and unique: "telemetry", "respond", "patch", ...
	// It appears in events, health reports and policy documents.
	Name() string
	// Supported returns nil, or a reason this platform cannot run the module.
	Supported() error
	// Start begins work in the background and returns promptly. ctx is
	// cancelled at shutdown.
	Start(ctx context.Context, rt Runtime) error
	// Stop releases sensors and handles. Must return within 10 seconds.
	Stop(ctx context.Context) error
	Health() Health
}

// CommandHandler is implemented by modules that act on commands. Each command
// Type is owned by exactly one module; the Registry refuses duplicates.
type CommandHandler interface {
	Handles() []command.Type
	// Execute runs a command that has already passed command.Verifier.
	Execute(ctx context.Context, c command.Command) command.Result
}

// PolicyConsumer is implemented by modules that take configuration from the
// signed policy document. Section is this module's slice of that document.
type PolicyConsumer interface {
	ApplyPolicy(section json.RawMessage) error
}

// EventObserver is implemented by modules that consume other modules'
// telemetry (for example prevent consuming telemetry's file events) without
// importing them. The runtime calls Observe after an event validates and
// before it is queued for upload, never for the observer's own events.
// Observe must not block and must not keep pointers into e.
type EventObserver interface {
	// Observes lists the event types the module wants. Read once at
	// registration.
	Observes() []events.Type
	Observe(e events.Event)
}

// EnforcementSuspender is implemented by modules whose enforcement stays in
// force between commands and cannot be turned off through their policy
// section alone (devicecontrol, dlp, firewall: their enforcement is bound to
// the SHA-256 of a section a command applied). The agent's guard
// (internal/guard; docs/agent/AGENT-CONTROL-GUARDRAILS.md B.3, C.4) calls it
// for safe mode, a kill switch or a tripped circuit breaker.
//
// SuspendEnforcement(true, reason): stop blocking and changing the device
// at once, lift what the module enforces where it can, report would-be
// actions as audit-only, and keep the applied records so nothing is lost.
// SuspendEnforcement(false, reason): enforce the applied records again
// (only what an earlier verified command applied). Never touches network
// isolation. Must be idempotent, return promptly and be safe before Start
// (the module then starts suspended).
type EnforcementSuspender interface {
	SuspendEnforcement(suspend bool, reason string) error
}
