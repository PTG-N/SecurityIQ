// Package detect is the agent's behaviour-rule module ("detect"): it
// evaluates the signed Sigma-style rule set (ARTIFACT_KIND_DETECTION_RULES,
// docs/agent/DETECTION-CONTENT.md) over other modules' events on the device
// and emits `detection` events. Decision 17, SME EDR-02.
//
// It never changes the device, handles no command and has no policy
// section. Without a verified rule set it evaluates nothing (fail closed:
// there are no built-in rules).
package detect

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/agentrt"
	"github.com/securityiq/agent/internal/detrules"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name in events, health and CONTRACTS.md.
const Name = "detect"

// Limits (DETECTION-CONTENT.md 4).
const (
	queueSize     = 4096
	dedupWindow   = 60 * time.Second
	perRuleMinute = 20
	totalMinute   = 200
	maxDedupKeys  = 8192
)

var observed = []events.Type{
	events.ProcessStart, events.ImageLoad, events.FileCreate, events.FileModify, events.FileDelete, events.FileRename,
	events.RegistrySet, events.RegistryDelete, events.NetConnect, events.DNSQuery, events.Logon,
}

// Module is the detect module.
type Module struct {
	platform string
	now      func() time.Time

	mu       sync.Mutex
	rt       module.Runtime
	set      *detrules.RuleSet
	engine   *detrules.Engine
	refused  string // why the last offered set was refused
	counters counters
	started  bool
	since    time.Time

	queue  chan events.Event
	reload chan struct{}
	stop   chan struct{}
	done   chan struct{}

	// worker-only state
	dedup     map[string]time.Time
	minute    time.Time
	perRule   map[string]int
	minuteAll int
}

type counters struct {
	evaluated, detections, shadow, suppressed, capped, queueDropped, budgetSkipped, emitErrors uint64
}

// New returns the module for this platform.
func New() *Module {
	return &Module{platform: runtime.GOOS, now: time.Now}
}

func (m *Module) Name() string     { return Name }
func (m *Module) Supported() error { return nil }

// Observes lists every event type a library rule may need.
func (m *Module) Observes() []events.Type { return append([]events.Type(nil), observed...) }

// Start loads the current rule set and starts the worker.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	m.mu.Lock()
	m.rt = rt
	m.queue = make(chan events.Event, queueSize)
	m.reload = make(chan struct{}, 1)
	m.stop = make(chan struct{})
	m.done = make(chan struct{})
	m.dedup = map[string]time.Time{}
	m.perRule = map[string]int{}
	m.started = true
	m.since = m.now()
	m.mu.Unlock()
	m.load()
	go m.run(ctx)
	return nil
}

// Stop ends the worker.
func (m *Module) Stop(context.Context) error {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return nil
	}
	m.started = false
	close(m.stop)
	done := m.done
	m.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	return nil
}

// ArtefactInstalled schedules a re-read of a newly installed rule set.
func (m *Module) ArtefactInstalled(kind, _ string) {
	if kind != module.ArtefactDetectionRules {
		return
	}
	m.mu.Lock()
	ch := m.reload
	m.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Health reports the rule set held and the counters.
func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.counters
	stats := fmt.Sprintf("evaluated:%d detections:%d shadow:%d suppressed:%d capped:%d queue_dropped:%d budget_skipped:%d",
		c.evaluated, c.detections, c.shadow, c.suppressed, c.capped, c.queueDropped, c.budgetSkipped)
	if m.set == nil {
		d := "no detection rule set installed"
		if m.refused != "" {
			d = "detection rule set refused: " + m.refused
		}
		return module.Health{State: module.Degraded, Detail: d + "; " + stats, Since: m.since}
	}
	d := fmt.Sprintf("ruleset:%s rules:%d library:%s %s", m.set.Version, len(m.engine.Rules()), m.set.LibraryVersion, stats)
	if m.refused != "" {
		return module.Health{State: module.Degraded, Detail: d + "; newer rule set refused: " + m.refused, Since: m.since}
	}
	if c.queueDropped > 0 {
		return module.Health{State: module.Degraded, Detail: d + "; events dropped from the evaluation queue", Since: m.since}
	}
	return module.Health{State: module.Healthy, Detail: d, Since: m.since}
}

// Observe copies the event into the queue; it never blocks.
func (m *Module) Observe(e events.Event) {
	m.mu.Lock()
	q := m.queue
	has := m.set != nil
	m.mu.Unlock()
	if q == nil || !has {
		return
	}
	select {
	case q <- clone(e):
	default:
		m.mu.Lock()
		m.counters.queueDropped++
		m.mu.Unlock()
	}
}

// clone deep-copies the payload pointers so nothing points into e.
func clone(e events.Event) events.Event {
	if e.Process != nil {
		p := *e.Process
		e.Process = &p
	}
	if e.File != nil {
		f := *e.File
		e.File = &f
	}
	if e.Registry != nil {
		r := *e.Registry
		e.Registry = &r
	}
	if e.Network != nil {
		n := *e.Network
		e.Network = &n
	}
	e.Rule, e.Device = nil, nil
	if e.Raw != nil {
		raw := make(map[string]interface{}, len(e.Raw))
		for k, v := range e.Raw {
			raw[k] = v
		}
		e.Raw = raw
	}
	return e
}

// load reads and verifies the current rule set. A refused set keeps the
// previous one (fail closed).
func (m *Module) load() {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	va, ok := rt.(module.VerifiedArtefacts)
	if !ok {
		m.setRefused("this agent build cannot read verified artefacts")
		return
	}
	data, version, err := va.ReadVerifiedArtefact(module.ArtefactDetectionRules)
	if errors.Is(err, module.ErrNoArtefact) {
		return
	}
	if err != nil {
		m.setRefused(err.Error())
		return
	}
	m.mu.Lock()
	same := m.set != nil && m.set.Version == version && m.refused == ""
	m.mu.Unlock()
	if same {
		return
	}
	set, err := detrules.ParseRuleSet(data)
	if err == nil && set.Version != version {
		err = fmt.Errorf("rule set says version %q, the release says %q", set.Version, version)
	}
	if err != nil {
		m.setRefused(err.Error())
		rt.Logger().Printf("detect: refused detection rule set %s: %v", version, err)
		return
	}
	eng := detrules.NewEngine(m.platform, set.Compiled)
	m.mu.Lock()
	m.set, m.engine, m.refused = set, eng, ""
	m.mu.Unlock()
	rt.Logger().Printf("detect: rule set %s installed (%d rules for %s)", set.Version, len(eng.Rules()), m.platform)
}

func (m *Module) setRefused(why string) {
	if len(why) > 300 {
		why = why[:300]
	}
	m.mu.Lock()
	m.refused = why
	m.mu.Unlock()
}

func (m *Module) run(ctx context.Context) {
	defer close(m.done)
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stop:
			return
		case <-m.reload:
			m.load()
		case e := <-m.queue:
			m.evaluate(&e)
		}
	}
}

func (m *Module) evaluate(e *events.Event) {
	m.mu.Lock()
	eng, set, rt := m.engine, m.set, m.rt
	m.mu.Unlock()
	if eng == nil {
		return
	}
	if agentrt.Optional(e.Type) && !rt.Budget().Allow() {
		m.count(func(c *counters) { c.budgetSkipped++ })
		return
	}
	m.count(func(c *counters) { c.evaluated++ })
	now := m.now()
	for _, h := range eng.Evaluate(e) {
		if id := set.Suppressed(h, now); id != "" {
			m.count(func(c *counters) { c.suppressed++ })
			continue
		}
		if h.Count == 0 && m.duplicate(h, now) {
			continue
		}
		if !m.allow(h.Rule.Rule.ID, now) {
			m.count(func(c *counters) { c.capped++ })
			continue
		}
		ev := detection(h, set)
		if err := rt.Emit(ev); err != nil {
			m.count(func(c *counters) { c.emitErrors++ })
			continue
		}
		if h.Rule.Rule.Lifecycle == "shadow" {
			m.count(func(c *counters) { c.shadow++ })
		} else {
			m.count(func(c *counters) { c.detections++ })
		}
	}
}

func (m *Module) count(f func(*counters)) {
	m.mu.Lock()
	f(&m.counters)
	m.mu.Unlock()
}

// anchorKey identifies "the same thing" for the 60 s de-duplication.
func anchorKey(h detrules.Hit) string {
	e := h.Anchor
	parts := []string{h.Rule.Rule.ID, string(e.Type)}
	if e.Process != nil {
		parts = append(parts, e.Process.Name, e.Process.CmdLine)
	}
	if e.Registry != nil {
		parts = append(parts, e.Registry.Key, e.Registry.Value)
	}
	if e.File != nil {
		parts = append(parts, e.File.Path)
	}
	if e.Network != nil {
		parts = append(parts, e.Network.Domain, e.Network.DstIP, e.Network.SrcIP)
	}
	return strings.Join(parts, "\x1f")
}

func (m *Module) duplicate(h detrules.Hit, now time.Time) bool {
	k := anchorKey(h)
	if t, ok := m.dedup[k]; ok && now.Sub(t) < dedupWindow {
		return true
	}
	if len(m.dedup) >= maxDedupKeys {
		for key, t := range m.dedup {
			if now.Sub(t) >= dedupWindow {
				delete(m.dedup, key)
			}
		}
		if len(m.dedup) >= maxDedupKeys {
			m.dedup = map[string]time.Time{}
		}
	}
	m.dedup[k] = now
	return false
}

// allow applies the per-rule and total per-minute caps.
func (m *Module) allow(rule string, now time.Time) bool {
	if now.Sub(m.minute) >= time.Minute {
		m.minute, m.minuteAll = now, 0
		m.perRule = map[string]int{}
	}
	if m.minuteAll >= totalMinute || m.perRule[rule] >= perRuleMinute {
		return false
	}
	m.minuteAll++
	m.perRule[rule]++
	return true
}

// detection builds the `detection` event of a hit (CONTRACTS.md
// "Detection rule set").
func detection(h detrules.Hit, set *detrules.RuleSet) events.Event {
	r, a := h.Rule.Rule, h.Anchor
	raw := map[string]interface{}{
		"engine": "sdr", "rule_version": r.Version, "ruleset_version": set.Version, "lifecycle": r.Lifecycle,
		"confidence": r.Confidence, "anchor_event_key": a.ID, "anchor_event_type": string(a.Type),
		"anchor_occurred_at": a.OccurredAt.UTC().Format(time.RFC3339Nano),
	}
	if a.Module != "" {
		raw["anchor_module"] = a.Module
	}
	if r.Correlation != nil {
		raw["correlation"] = map[string]interface{}{"type": r.Correlation.Type, "count": h.Count, "timespan_s": r.Correlation.TimespanS, "group": h.Group}
	}
	ev := events.Event{
		Type: events.Detection, Severity: events.Severity(r.Severity), OccurredAt: a.OccurredAt, User: a.User,
		Rule:           &events.Rule{ID: r.ID, Description: r.Title, MitreTechnique: r.Attack.Technique, MitreTactic: r.Attack.Tactic},
		ResponseStatus: events.RespDetected, Raw: raw,
	}
	c := clone(*a)
	ev.Process, ev.File, ev.Registry, ev.Network = c.Process, c.File, c.Registry, c.Network
	return ev
}
