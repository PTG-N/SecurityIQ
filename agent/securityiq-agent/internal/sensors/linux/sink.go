package linux

import (
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Sink is the part of module.Runtime the sensors use. A module.Runtime (and
// moduletest.Runtime) satisfies it directly.
type Sink interface {
	DeviceID() string
	Hostname() string
	Emit(e events.Event) error
	Budget() module.Budget
}

// emitter stamps the fields every event needs.
type emitter struct {
	sink   Sink
	module string
	now    func() time.Time

	mu      sync.Mutex
	emitted uint64
	dropped uint64
}

func newEmitter(s Sink, moduleName string) *emitter {
	if moduleName == "" {
		moduleName = "telemetry"
	}
	return &emitter{sink: s, module: moduleName, now: time.Now}
}

func (e *emitter) base(t events.Type, sev events.Severity) events.Event {
	now := e.now().UTC()
	return events.Event{
		ID:         events.NewID(now),
		Type:       t,
		Severity:   sev,
		OccurredAt: now,
		DeviceID:   e.sink.DeviceID(),
		Hostname:   e.sink.Hostname(),
		Module:     e.module,
	}
}

func (e *emitter) emit(ev events.Event) {
	err := e.sink.Emit(ev)
	e.mu.Lock()
	if err != nil {
		e.dropped++
	} else {
		e.emitted++
	}
	e.mu.Unlock()
}

func (e *emitter) allow() bool {
	b := e.sink.Budget()
	return b == nil || b.Allow()
}

// Counters reports events emitted and dropped by the runtime.
func (e *emitter) Counters() (emitted, dropped uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.emitted, e.dropped
}

// status is one sub-sensor's self-reported health.
type status struct {
	mu     sync.Mutex
	state  module.HealthState
	detail string
	since  time.Time
}

func (s *status) set(state module.HealthState, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != state || s.detail != detail {
		s.state, s.detail, s.since = state, detail, time.Now().UTC()
	}
}

func (s *status) get() module.Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state
	if st == "" {
		st = module.Healthy
	}
	return module.Health{State: st, Detail: s.detail, Since: s.since}
}
