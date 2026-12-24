package detrules

import (
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// Hit is one rule firing.
type Hit struct {
	Rule *Compiled
	// Anchor is the event that completed the match (for a correlation, the
	// last event of the window).
	Anchor *events.Event
	// Correlation details; zero for single-event rules.
	Count int
	Group string
}

// groupState is one correlation group.
type groupState struct {
	key      string
	lastSeen time.Time
	seq      uint64 // insertion order, for deterministic eviction
	entries  []entry
	cooldown time.Time // no new entries before this time after a firing
	// temporal_ordered
	progress int
	start    time.Time
}

type entry struct {
	t      time.Time
	weight int
	value  string
}

type ruleState struct {
	groups map[string]*groupState
	seq    uint64
}

// Engine evaluates a fixed list of compiled rules for one platform. Not safe
// for concurrent use; the detect module drives it from one goroutine.
type Engine struct {
	platform string
	rules    []*Compiled
	state    []*ruleState
}

// NewEngine keeps the rules that apply to platform, in the given order.
func NewEngine(platform string, rules []*Compiled) *Engine {
	e := &Engine{platform: platform}
	for _, c := range rules {
		if !contains(c.Rule.Platforms, platform) {
			continue
		}
		e.rules = append(e.rules, c)
		e.state = append(e.state, &ruleState{groups: map[string]*groupState{}})
	}
	return e
}

// Rules returns the rules this engine evaluates.
func (e *Engine) Rules() []*Compiled { return e.rules }

// Types returns every event type some rule needs.
func (e *Engine) Types() map[string]bool {
	out := map[string]bool{}
	for _, c := range e.rules {
		for t := range c.types {
			out[t] = true
		}
	}
	return out
}

// Evaluate runs every rule against one event and returns the hits in rule
// order. ev must not be modified while hits referencing it are in use.
func (e *Engine) Evaluate(ev *events.Event) []Hit {
	var hits []Hit
	rec := &record{e: ev}
	for i, c := range e.rules {
		if !c.types[string(ev.Type)] {
			continue
		}
		sel := make([]bool, len(c.selections))
		for j := range c.selections {
			sel[j] = c.selections[j].match(rec)
		}
		if !c.cond.eval(sel) {
			continue
		}
		if c.Rule.Correlation == nil {
			hits = append(hits, Hit{Rule: c, Anchor: ev})
			continue
		}
		if h, ok := e.correlate(i, c, rec, sel); ok {
			hits = append(hits, h)
		}
	}
	return hits
}

func groupKey(c *Compiled, r *record) string {
	if len(c.Rule.Correlation.GroupBy) == 0 {
		return ""
	}
	parts := make([]string, len(c.Rule.Correlation.GroupBy))
	for i, f := range c.Rule.Correlation.GroupBy {
		v := r.get(f)
		if v.ok {
			parts[i] = asciiLower(v.text)
		}
	}
	return strings.Join(parts, "\x1f")
}

func (e *Engine) group(rs *ruleState, key string, t time.Time) *groupState {
	g, ok := rs.groups[key]
	if ok {
		return g
	}
	if len(rs.groups) >= MaxGroups {
		// Evict the least recently seen group (ties: oldest insertion).
		var victim *groupState
		for _, x := range rs.groups {
			if victim == nil || x.lastSeen.Before(victim.lastSeen) || (x.lastSeen.Equal(victim.lastSeen) && x.seq < victim.seq) {
				victim = x
			}
		}
		delete(rs.groups, victim.key)
	}
	rs.seq++
	g = &groupState{key: key, seq: rs.seq, lastSeen: t}
	rs.groups[key] = g
	return g
}

func (e *Engine) correlate(i int, c *Compiled, r *record, sel []bool) (Hit, bool) {
	cr := c.Rule.Correlation
	t := r.e.OccurredAt
	span := time.Duration(cr.TimespanS) * time.Second
	key := groupKey(c, r)
	g := e.group(e.state[i], key, t)
	if t.After(g.lastSeen) {
		g.lastSeen = t
	}
	if t.Before(g.cooldown) {
		return Hit{}, false
	}
	if cr.Type == "temporal_ordered" {
		if g.progress > 0 && t.Sub(g.start) > span {
			g.progress = 0
		}
		if !sel[c.seqIdx[g.progress]] {
			return Hit{}, false
		}
		if g.progress == 0 {
			g.start = t
		}
		g.progress++
		if g.progress < len(c.seqIdx) {
			return Hit{}, false
		}
		n := g.progress
		g.progress = 0
		g.cooldown = t.Add(span)
		return Hit{Rule: c, Anchor: r.e, Count: n, Group: key}, true
	}
	// Drop entries older than the window.
	cut := 0
	for cut < len(g.entries) && g.entries[cut].t.Before(t.Add(-span)) {
		cut++
	}
	g.entries = g.entries[cut:]
	en := entry{t: t, weight: 1}
	if cr.Type == "event_count" && cr.WeightField != "" {
		if v := r.get(cr.WeightField); v.ok && v.isNum && v.num > 0 {
			w := v.num
			if w > MaxGte {
				w = MaxGte
			}
			en.weight = 1 + int(w)
		}
	}
	if cr.Type == "value_count" {
		v := r.get(cr.Field)
		if !v.ok {
			return Hit{}, false
		}
		en.value = asciiLower(v.text)
	}
	g.entries = append(g.entries, en)
	if len(g.entries) > MaxGroupEntries {
		g.entries = g.entries[len(g.entries)-MaxGroupEntries:]
	}
	count := 0
	if cr.Type == "event_count" {
		for _, x := range g.entries {
			count += x.weight
		}
	} else {
		seen := map[string]bool{}
		for _, x := range g.entries {
			seen[x.value] = true
		}
		count = len(seen)
	}
	if count < cr.Gte {
		return Hit{}, false
	}
	g.entries = nil
	g.cooldown = t.Add(span)
	return Hit{Rule: c, Anchor: r.e, Count: count, Group: key}, true
}
