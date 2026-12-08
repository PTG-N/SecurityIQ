// Package telemetry is the streamed-telemetry module: process, image-load,
// file, network, DNS and registry events, plus a portable file-integrity
// monitor (FIM). Module name: "telemetry".
//
// The platform-neutral code (this package without an OS suffix) is owned by
// the windows lane. The OS lanes add one sensor each.
//
// # Platform hook — how an OS lane plugs in
//
// The neutral code never imports an OS sensor. Instead it declares
//
//	var platformSensor SensorFactory
//
// and exactly one OS-specific file sets it in init():
//
//	//go:build linux
//
//	package telemetry
//
//	func init() { platformSensor = newLinuxSensor }
//
//	func newLinuxSensor(rt module.Runtime, cfg Config) (Sensor, error) { ... }
//
// When no file sets it (for example on an OS whose lane has not landed yet),
// Supported() returns an error and the registry reports the module as
// "unsupported". Every GOOS therefore compiles with or without its sensor.
//
// # What a Sensor must do
//
//   - Run blocks, calling emit for each observation, until ctx is cancelled
//     (return nil) or a fatal error occurs (return it; the module restarts the
//     sensor with exponential backoff and reports Degraded meanwhile).
//   - Fill Type, OccurredAt and the type's required payload (see
//     events.Event.Validate). Severity is optional (defaults to info). The
//     module fills ID, DeviceID, Hostname and Module, applies the policy's
//     event-type filter, process exclusions, the rate limit and the resource
//     budget, and validates before emitting. A sensor may therefore emit every
//     type it can see; but it should not do expensive work (hashing, path
//     resolution) for types the Config passed to the factory does not want:
//     check cfg.Wants(t).
//   - emit is safe for concurrent use and never blocks for long.
//   - A sensor running a fallback (for example process polling because the
//     kernel event source could not be opened without privileges) reports
//     Status().Degraded = true with a human-readable Detail; the module turns
//     that into module.Degraded health.
//   - Publish process starts to sensors/etw.Processes (the shared, OS-neutral
//     process feed) if the respond module on that OS uses it for block-list
//     enforcement. See internal/sensors/etw/feed.go.
//
// The factory is called again with the new Config whenever a policy change
// touches the sensor; the previous sensor's Run has returned by then.
package telemetry

import (
	"context"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name used in events, health reports and policy.
const Name = "telemetry"

// Emitter receives one observation from a sensor. See the package comment
// for which fields the sensor fills and which the module fills.
type Emitter func(e events.Event)

// SensorStatus is the sensor's self-assessment.
type SensorStatus struct {
	// Mode names the event source, e.g. "etw" or "toolhelp-poll".
	Mode string
	// Degraded is true when the sensor runs a fallback that loses data.
	Degraded bool
	Detail   string
}

// Sensor is one OS event source.
type Sensor interface {
	// Run streams events into emit until ctx is cancelled (returns nil) or
	// the sensor fails (returns the error).
	Run(ctx context.Context, emit Emitter) error
	// Status may be called at any time, concurrently with Run.
	Status() SensorStatus
}

// SensorFactory builds the platform sensor for one policy generation.
type SensorFactory func(rt module.Runtime, cfg Config) (Sensor, error)

// platformSensor is set in init() by exactly one OS-specific file. See the
// package comment.
var platformSensor SensorFactory
