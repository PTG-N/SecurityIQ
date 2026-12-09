// Package posture is the existing posture sweep (internal/collect +
// internal/rules) packaged as a module. Owned by the core lane.
//
// Each sweep's full report still goes to the v1 posture endpoint through the
// Deliver callback, so the server's compliance and identity scoring keep
// working unchanged. `serve` delivers it over the agent's mTLS control-plane
// client (docs/agent/WIRE.md "Posture reports"); a delivery error leaves the
// report queued and the module degraded until a later sweep delivers it. In addition the module emits a `policy_drift` event
// whenever an actionable rule changes between pass and fail, which is the
// signal the detection and response pipeline needs in real time.
package posture

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/rules"
)

// Config is the `posture` policy section.
type Config struct {
	// IntervalMinutes between full sweeps. Default 60, minimum 5.
	IntervalMinutes int `json:"interval_minutes"`
}

// Module runs sweeps on a jittered schedule.
type Module struct {
	// Bundle supplies the rule bundle to evaluate.
	Bundle func() (*rules.Bundle, error)
	// Deliver ships the full report (supervisor.Deliver in production).
	Deliver func(*collect.Snapshot, []rules.Result) error
	// Sweep is collect.Sweep; replaceable in tests.
	Sweep func(deviceID string) *collect.Snapshot

	mu       sync.Mutex
	interval time.Duration
	last     map[string]rules.State
	health   module.Health
	kick     chan struct{}
	done     chan struct{}
}

var _ module.Module = (*Module)(nil)
var _ module.PolicyConsumer = (*Module)(nil)

func (m *Module) Name() string     { return "posture" }
func (m *Module) Supported() error { return nil }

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

// ApplyPolicy sets the sweep interval.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	cfg := Config{IntervalMinutes: 60}
	if len(section) > 0 {
		if err := json.Unmarshal(section, &cfg); err != nil {
			return fmt.Errorf("posture policy: %w", err)
		}
	}
	if cfg.IntervalMinutes < 5 {
		cfg.IntervalMinutes = 5
	}
	m.mu.Lock()
	m.interval = time.Duration(cfg.IntervalMinutes) * time.Minute
	m.mu.Unlock()
	return nil
}

func (m *Module) currentInterval() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.interval == 0 {
		return time.Hour
	}
	return m.interval
}

// Start runs one sweep immediately and then on the jittered interval.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	if m.Sweep == nil {
		m.Sweep = collect.Sweep
	}
	if m.Bundle == nil || m.Deliver == nil {
		return fmt.Errorf("posture module needs Bundle and Deliver")
	}
	m.kick = make(chan struct{}, 1)
	m.done = make(chan struct{})
	m.setHealth(module.Healthy, "")
	go func() {
		defer close(m.done)
		for {
			m.RunOnce(rt)
			d := jitter(m.currentInterval())
			t := time.NewTimer(d)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-m.kick:
				t.Stop()
			case <-t.C:
			}
		}
	}()
	return nil
}

// Stop waits for the loop to exit (ctx cancellation stops it).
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

// RunOnce performs one sweep, delivers it and emits drift events.
func (m *Module) RunOnce(rt module.Runtime) {
	bundle, err := m.Bundle()
	if err != nil {
		m.setHealth(module.Degraded, "rule bundle: "+err.Error())
		return
	}
	snap := m.Sweep(rt.DeviceID())
	results := rules.NewEngine(bundle).Evaluate(snap)
	if err := m.Deliver(snap, results); err != nil {
		m.setHealth(module.Degraded, "delivery queued: "+err.Error())
	} else {
		m.setHealth(module.Healthy, "")
	}
	m.emitDrift(rt, results)
}

func (m *Module) emitDrift(rt module.Runtime, results []rules.Result) {
	m.mu.Lock()
	prev := m.last
	next := make(map[string]rules.State, len(results))
	for _, r := range results {
		next[r.RuleID] = r.State
	}
	m.last = next
	m.mu.Unlock()
	if prev == nil {
		// First sweep after start: report current failures once, so a restart
		// does not hide a control that is already broken.
		prev = map[string]rules.State{}
		for _, r := range results {
			prev[r.RuleID] = rules.StatePass
		}
	}
	now := time.Now().UTC()
	for _, r := range results {
		if !r.Actionable {
			continue
		}
		before, after := prev[r.RuleID], r.State
		changed := (before == rules.StatePass && after == rules.StateFail) ||
			(before == rules.StateFail && after == rules.StatePass)
		if !changed {
			continue
		}
		sev := events.Severity(r.Severity)
		if after == rules.StatePass {
			sev = events.SevInfo
		}
		_ = rt.Emit(events.Event{
			Type: events.PolicyDrift, Severity: sev, OccurredAt: now,
			Rule: &events.Rule{ID: r.RuleID, Description: r.Name},
			Raw:  map[string]interface{}{"from": string(before), "to": string(after), "reason": r.Reason},
		})
	}
}

// Trigger requests a sweep now (used after a REFRESH_POLICY).
func (m *Module) Trigger() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

func jitter(d time.Duration) time.Duration {
	span := float64(d) * 0.2
	return time.Duration(float64(d) - span + rand.Float64()*2*span)
}
