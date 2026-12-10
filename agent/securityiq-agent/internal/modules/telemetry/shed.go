package telemetry

// Shed order (docs/agent/proposals/core-telemetry-shed-order.md).
//
// Every telemetry type has a priority. Under pressure the module sheds the
// lowest priority first, at the earliest point it can:
//
//  1. before decoding (Windows ETW gates, decodeGate): file, registry, DNS,
//     network and image-load events are capped per second before TDH, and
//     the caps drop to a tenth while the governor reports the agent over
//     budget. Process start and stop are never gated.
//  2. in emit, over budget: every optional type is dropped; essential types
//     are kept.
//  3. in the rate limiter: per-type caps first; then low-priority types may
//     only use the global bucket down to a reserve, high-priority types may
//     empty it, and essential types are counted but never refused by it.
//
// The essential set is exactly the telemetry types that the core runtime
// does not treat as optional (agentrt.Optional), so the two layers agree:
// telemetry never keeps under budget pressure an event the runtime would
// shed, and never sheds one the runtime would keep.
//
// Every shed event is counted by type and reason. The counts are in the
// health detail and in a periodic agent_health summary (raw_event).

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
)

type priority uint8

const (
	// prioLow: high-volume, lowest value per event. Shed first.
	prioLow priority = iota
	// prioHigh: optional, but kept ahead of low types in the rate limiter.
	prioHigh
	// prioEssential: never dropped for budget, never refused by the global
	// bucket (only by its own per-type cap, if a policy sets one).
	prioEssential
)

// priorityOf classifies a telemetry event type.
func priorityOf(t events.Type) priority {
	switch t {
	case events.ProcessStart, events.ProcessExit, events.FIMChange,
		events.Logon, events.Logoff:
		return prioEssential
	case events.NetConnect, events.NetListen:
		return prioHigh
	}
	// image_load, file_*, registry_*, dns_query.
	return prioLow
}

// essential event types survive budget pressure; everything else is
// optional work that the governor may shed.
func essential(t events.Type) bool { return priorityOf(t) == prioEssential }

// shedReason says where an event was shed.
type shedReason int

const (
	shedRate   shedReason = iota // rate limiter (per-type cap or global bucket)
	shedBudget                   // governor over budget, in emit
	shedDecode                   // before decoding, by a sensor gate
	numShedReasons
)

// ShedCount is the number of events of one type shed for each reason.
type ShedCount struct {
	Rate, Budget, Decode uint64
}

// Total is the sum over reasons.
func (c ShedCount) Total() uint64 { return c.Rate + c.Budget + c.Decode }

func (c ShedCount) add(o ShedCount) ShedCount {
	return ShedCount{c.Rate + o.Rate, c.Budget + o.Budget, c.Decode + o.Decode}
}

func (c ShedCount) sub(o ShedCount) ShedCount {
	return ShedCount{c.Rate - o.Rate, c.Budget - o.Budget, c.Decode - o.Decode}
}

// shedCounter counts shed events by type and reason. A nil counter ignores
// adds. Safe for concurrent use.
type shedCounter struct {
	mu sync.Mutex
	n  map[events.Type]*[numShedReasons]uint64
}

func newShedCounter() *shedCounter {
	return &shedCounter{n: map[events.Type]*[numShedReasons]uint64{}}
}

func (c *shedCounter) add(t events.Type, r shedReason) {
	if c == nil {
		return
	}
	c.mu.Lock()
	a := c.n[t]
	if a == nil {
		a = new([numShedReasons]uint64)
		c.n[t] = a
	}
	a[r]++
	c.mu.Unlock()
}

func (c *shedCounter) snapshot() map[events.Type]ShedCount {
	out := map[events.Type]ShedCount{}
	if c == nil {
		return out
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for t, a := range c.n {
		out[t] = ShedCount{Rate: a[shedRate], Budget: a[shedBudget], Decode: a[shedDecode]}
	}
	return out
}

// decodeShedReporter is implemented by sensors that shed events before
// decoding them (the Windows ETW sensor).
type decodeShedReporter interface {
	// DecodeShed returns the events shed before decoding since the sensor
	// was built.
	DecodeShed() map[events.Type]ShedCount
}

// pressureDivisor: under budget pressure a decode gate allows at most
// 1/pressureDivisor of its cap.
const pressureDivisor = 10

// decodeGate caps the decode rate of a group of high-volume sensor events
// before they are decoded, and tightens to a tenth of the cap while the
// governor reports the agent over budget. Gated events are counted as shed
// before decode. Safe for concurrent use.
type decodeGate struct {
	rate   *rateGate
	budget func() bool // nil: never over budget
	shed   *shedCounter
}

func newDecodeGate(perSec int, budget func() bool, shed *shedCounter) *decodeGate {
	return &decodeGate{rate: newRateGate(perSec), budget: budget, shed: shed}
}

// allow reports whether one event that would become type t (or feeds the
// tracking for it) may be decoded now.
func (g *decodeGate) allow(t events.Type) bool {
	limit := g.rate.perSec
	if g.budget != nil && !g.budget() {
		limit /= pressureDivisor
		if limit < 1 {
			limit = 1
		}
	}
	if g.rate.allowUpTo(limit) {
		return true
	}
	g.shed.add(t, shedDecode)
	return false
}

// mergeShed adds b into a copy of a.
func mergeShed(a, b map[events.Type]ShedCount) map[events.Type]ShedCount {
	out := make(map[events.Type]ShedCount, len(a)+len(b))
	for t, c := range a {
		out[t] = c
	}
	for t, c := range b {
		out[t] = out[t].add(c)
	}
	return out
}

// shedDetail is the health detail part for the shed counts since start:
// totals by reason, then the most-shed types.
func shedDetail(s map[events.Type]ShedCount) string {
	var tot ShedCount
	types := make([]events.Type, 0, len(s))
	for t, c := range s {
		if c.Total() == 0 {
			continue
		}
		tot = tot.add(c)
		types = append(types, t)
	}
	if tot.Total() == 0 {
		return ""
	}
	sort.Slice(types, func(i, j int) bool {
		a, b := s[types[i]].Total(), s[types[j]].Total()
		if a != b {
			return a > b
		}
		return types[i] < types[j]
	})
	if len(types) > 5 {
		types = types[:5]
	}
	top := make([]string, len(types))
	for i, t := range types {
		top[i] = fmt.Sprintf("%s %d", t, s[t].Total())
	}
	return fmt.Sprintf("shed since start (before decode %d, budget %d, rate %d): %s",
		tot.Decode, tot.Budget, tot.Rate, strings.Join(top, ", "))
}

// shedSummaryEvery is how often the module emits an agent_health summary
// of the events shed in the window (only when something was shed).
const shedSummaryEvery = 60 * time.Second

// shedSummaryEvent builds the periodic summary from the counts shed in one
// window: an agent_health event whose raw_event carries, per type, the
// counts by reason. Severity is low when an essential type was shed (only
// its own per-type cap can do that), info otherwise.
func shedSummaryEvent(delta map[events.Type]ShedCount, window time.Duration, now time.Time) (events.Event, bool) {
	per := map[string]interface{}{}
	var total uint64
	sev := events.SevInfo
	for t, c := range delta {
		if c.Total() == 0 {
			continue
		}
		total += c.Total()
		per[string(t)] = map[string]interface{}{
			"rate": c.Rate, "budget": c.Budget, "before_decode": c.Decode, "total": c.Total(),
		}
		if essential(t) {
			sev = events.SevLow
		}
	}
	if total == 0 {
		return events.Event{}, false
	}
	return events.Event{
		ID: events.NewID(now), Type: events.AgentHealth, Severity: sev, OccurredAt: now,
		Raw: map[string]interface{}{
			"summary":        "telemetry_shed",
			"window_seconds": int64(window / time.Second),
			"shed_total":     total,
			"shed":           per,
		},
	}, true
}
