package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
)

// Module is the telemetry module.
//
// It does not implement module.CommandHandler yet: RUN_APPROVED_QUERY and
// COLLECT_ARTEFACT need the approved query/artefact catalogues first, and
// until a module claims them the registry answers "unsupported".
type Module struct {
	factory SensorFactory
	now     func() time.Time

	mu        sync.Mutex
	cfg       Config
	rt        module.Runtime
	baseCtx   context.Context
	started   bool
	stopped   bool
	limiter   *limiter
	gen       *generation // running sensor pipeline
	fimGen    *generation // running FIM pipeline
	fim       *fim
	sensor    Sensor
	sensorErr error
	since     time.Time
	lastState module.HealthState
	sumGen    *generation // periodic shed summary
	// shed counts rate and budget drops by type; decodeBase holds the
	// before-decode counts of sensors that have been replaced.
	shed         *shedCounter
	decodeBase   map[events.Type]ShedCount
	lastSummary  map[events.Type]ShedCount
	summaryEvery time.Duration

	emitted     atomic.Uint64
	droppedRate atomic.Uint64
	droppedBudg atomic.Uint64
	droppedEmit atomic.Uint64
	lastDrop    atomic.Int64 // unix nanos of the last loss
}

type generation struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func (g *generation) stop(ctx context.Context) error {
	if g == nil {
		return nil
	}
	g.cancel()
	select {
	case <-g.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// New returns the telemetry module using the platform sensor.
func New() *Module { return newWith(platformSensor) }

func newWith(f SensorFactory) *Module {
	return &Module{factory: f, now: time.Now, cfg: DefaultConfig(), since: time.Now().UTC(),
		shed: newShedCounter(), decodeBase: map[events.Type]ShedCount{},
		lastSummary: map[events.Type]ShedCount{}, summaryEvery: shedSummaryEvery}
}

func (m *Module) Name() string { return Name }

func (m *Module) Supported() error {
	if m.factory == nil {
		return errors.New("no telemetry sensor for this operating system")
	}
	return nil
}

// Start launches the sensor and FIM pipelines in the background.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	if err := m.Supported(); err != nil {
		return err
	}
	if rt == nil {
		return errors.New("nil runtime")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return errors.New("already started")
	}
	m.started, m.rt, m.baseCtx = true, rt, ctx
	m.limiter = newLimiter(m.cfg.RateLimit, m.now)
	m.startPipelinesLocked(true, true)
	m.sumGen = m.spawn(m.runShedSummary)
	return nil
}

// Stop cancels both pipelines and waits for them.
func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	g, fg, sg := m.gen, m.fimGen, m.sumGen
	m.gen, m.fimGen, m.sumGen, m.stopped = nil, nil, nil, true
	m.mu.Unlock()
	err1 := g.stop(ctx)
	err2 := fg.stop(ctx)
	err3 := sg.stop(ctx)
	return errors.Join(err1, err2, err3)
}

// ApplyPolicy swaps the configuration. Pipelines whose inputs changed are
// restarted; the rate limiter is rebuilt in place.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	cfg, err := ParseConfig(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	old := m.cfg
	m.cfg = cfg
	if !m.started || m.stopped {
		m.mu.Unlock()
		return nil
	}
	m.limiter = newLimiter(cfg.RateLimit, m.now)
	restartSensor := old.sensorKey() != cfg.sensorKey()
	restartFIM := old.fimKey() != cfg.fimKey()
	g, fg := m.gen, m.fimGen
	if restartSensor {
		m.gen = nil
	}
	if restartFIM {
		m.fimGen = nil
	}
	m.mu.Unlock()

	stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if restartSensor {
		if err := g.stop(stopCtx); err != nil {
			return fmt.Errorf("telemetry: stopping sensor for new policy: %w", err)
		}
	}
	if restartFIM {
		if err := fg.stop(stopCtx); err != nil {
			return fmt.Errorf("telemetry: stopping fim for new policy: %w", err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.stopped {
		m.startPipelinesLocked(restartSensor, restartFIM)
	}
	return nil
}

func (m *Module) startPipelinesLocked(sensor, fimToo bool) {
	cfg := m.cfg
	if sensor {
		m.foldSensorLocked()
		m.sensor, m.sensorErr = nil, nil
		if cfg.Enabled {
			m.gen = m.spawn(func(ctx context.Context) { m.runSensor(ctx, cfg) })
		}
	}
	if fimToo {
		m.fim = nil
		if cfg.Enabled && cfg.Wants(events.FIMChange) && len(cfg.FIM.Paths) > 0 {
			f := newFIM(cfg.FIM, m.rt)
			m.fim = f
			m.fimGen = m.spawn(func(ctx context.Context) { f.run(ctx, m.emit) })
		}
	}
}

func (m *Module) spawn(fn func(ctx context.Context)) *generation {
	ctx, cancel := context.WithCancel(m.baseCtx)
	g := &generation{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(g.done)
		defer func() {
			if p := recover(); p != nil {
				m.mu.Lock()
				m.sensorErr = fmt.Errorf("panic: %v", p)
				m.mu.Unlock()
				m.rt.Logger().Printf("telemetry: pipeline panic: %v", p)
			}
		}()
		fn(ctx)
	}()
	return g
}

// runSensor builds and runs the sensor, restarting it with exponential
// backoff (1s to 60s) when it fails.
func (m *Module) runSensor(ctx context.Context, cfg Config) {
	backoff := time.Second
	for ctx.Err() == nil {
		s, err := m.factory(m.rt, cfg)
		if err == nil {
			m.mu.Lock()
			m.foldSensorLocked()
			m.sensor, m.sensorErr = s, nil
			m.mu.Unlock()
			started := time.Now()
			err = s.Run(ctx, m.emit)
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				err = errors.New("sensor stopped unexpectedly")
			}
			if time.Since(started) > time.Minute {
				backoff = time.Second
			}
		}
		m.mu.Lock()
		m.sensorErr = err
		m.mu.Unlock()
		m.rt.Logger().Printf("telemetry: sensor: %v (retry in %s)", err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > time.Minute {
			backoff = time.Minute
		}
	}
}

// foldSensorLocked adds the before-decode counts of the sensor about to be
// replaced to decodeBase, so the totals since start never go back.
func (m *Module) foldSensorLocked() {
	if r, ok := m.sensor.(decodeShedReporter); ok {
		m.decodeBase = mergeShed(m.decodeBase, r.DecodeShed())
	}
}

// emit is the Emitter handed to sensors and FIM.
func (m *Module) emit(e events.Event) {
	m.mu.Lock()
	cfg, rt, lim := m.cfg, m.rt, m.limiter
	m.mu.Unlock()
	if rt == nil || !cfg.Wants(e.Type) {
		return
	}
	if e.Process != nil && cfg.Excluded(e.Process.Name) {
		return
	}
	if !essential(e.Type) && !rt.Budget().Allow() {
		m.droppedBudg.Add(1)
		m.shed.add(e.Type, shedBudget)
		m.lastDrop.Store(m.now().UnixNano())
		return
	}
	if lim != nil && !lim.allow(e.Type) {
		m.droppedRate.Add(1)
		m.shed.add(e.Type, shedRate)
		m.lastDrop.Store(m.now().UnixNano())
		return
	}
	now := m.now().UTC()
	if e.OccurredAt.IsZero() {
		e.OccurredAt = now
	}
	if e.ID == "" {
		e.ID = events.NewID(now)
	}
	if e.Severity == "" {
		e.Severity = events.SevInfo
	}
	e.DeviceID, e.Hostname, e.Module = rt.DeviceID(), rt.Hostname(), Name
	if err := rt.Emit(e); err != nil {
		m.droppedEmit.Add(1)
		m.lastDrop.Store(m.now().UnixNano())
		return
	}
	m.emitted.Add(1)
}

// Stats is a snapshot of the module's counters.
type Stats struct {
	Emitted, DroppedRate, DroppedBudget, DroppedEmit uint64
}

// Stats returns the counters since start.
func (m *Module) Stats() Stats {
	return Stats{m.emitted.Load(), m.droppedRate.Load(), m.droppedBudg.Load(), m.droppedEmit.Load()}
}

// Shed returns the events shed since start, by type and reason: rate and
// budget drops in emit, and drops before decoding by the sensor's gates.
func (m *Module) Shed() map[events.Type]ShedCount {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.shedLocked()
}

func (m *Module) shedLocked() map[events.Type]ShedCount {
	out := mergeShed(m.decodeBase, m.shed.snapshot())
	if r, ok := m.sensor.(decodeShedReporter); ok {
		out = mergeShed(out, r.DecodeShed())
	}
	return out
}

// runShedSummary emits a summary of the events shed every summaryEvery.
func (m *Module) runShedSummary(ctx context.Context) {
	m.mu.Lock()
	every := m.summaryEvery
	m.mu.Unlock()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.emitShedSummary()
		}
	}
}

// emitShedSummary emits one agent_health event (raw_event.summary =
// "telemetry_shed") with the counts shed since the previous summary, when
// any were. agent_health is essential to the runtime, so the summary is
// not itself shed.
func (m *Module) emitShedSummary() {
	m.mu.Lock()
	rt, every := m.rt, m.summaryEvery
	now := m.now().UTC()
	total := m.shedLocked()
	delta := map[events.Type]ShedCount{}
	for t, c := range total {
		delta[t] = c.sub(m.lastSummary[t])
	}
	m.lastSummary = total
	m.mu.Unlock()
	if rt == nil {
		return
	}
	e, ok := shedSummaryEvent(delta, every, now)
	if !ok {
		return
	}
	e.DeviceID, e.Hostname, e.Module = rt.DeviceID(), rt.Hostname(), Name
	if err := rt.Emit(e); err != nil {
		m.droppedEmit.Add(1)
	}
}

// lossWindow: a drop within this window makes the module Degraded.
const lossWindow = time.Minute

// Health reports Disabled by policy, Failed when the sensor cannot be
// built, Degraded for a fallback sensor, a failing FIM scan or recent event
// loss, and Healthy otherwise.
func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, detail := module.Healthy, ""
	switch {
	case !m.cfg.Enabled:
		state, detail = module.Disabled, "disabled by policy"
	case !m.started:
		state, detail = module.Healthy, "not started"
	case m.sensorErr != nil && m.sensor == nil:
		state, detail = module.Failed, "sensor: "+m.sensorErr.Error()
	case m.sensorErr != nil:
		state, detail = module.Degraded, "sensor restarting: "+m.sensorErr.Error()
	default:
		var parts []string
		if m.sensor != nil {
			st := m.sensor.Status()
			if st.Degraded {
				state = module.Degraded
				parts = append(parts, fmt.Sprintf("sensor %s: %s", st.Mode, st.Detail))
			}
		}
		if m.fim != nil {
			if d, why := m.fim.status(); d {
				state = module.Degraded
				parts = append(parts, why)
			}
		}
		if last := m.lastDrop.Load(); last != 0 && m.now().Sub(time.Unix(0, last)) < lossWindow {
			state = module.Degraded
			s := Stats{m.emitted.Load(), m.droppedRate.Load(), m.droppedBudg.Load(), m.droppedEmit.Load()}
			parts = append(parts, fmt.Sprintf("events dropped (rate %d, budget %d, invalid/queue %d)", s.DroppedRate, s.DroppedBudget, s.DroppedEmit))
		}
		if d := shedDetail(m.shedLocked()); d != "" {
			parts = append(parts, d)
		}
		for i, p := range parts {
			if i > 0 {
				detail += "; "
			}
			detail += p
		}
	}
	if state != m.lastState {
		m.lastState, m.since = state, m.now().UTC()
	}
	return module.Health{State: state, Detail: detail, Since: m.since}
}
