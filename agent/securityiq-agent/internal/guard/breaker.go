package guard

import (
	"fmt"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// counters tracks, per enforcing module, enforcement actions in the
// current minute and all events since the budget window started. Updated
// on the emit path: a mutex and two map increments, nothing else.
type counters struct {
	mu          sync.Mutex
	minute      int64
	enforcement map[string]int
	tripping    map[string]bool
	window      map[string]int // events per module while over budget
}

func newCounters() *counters {
	return &counters{enforcement: map[string]int{}, tripping: map[string]bool{}, window: map[string]int{}}
}

// isEnforcement reports whether e records the module changing the device
// to enforce something (AGENT-CONTROL-GUARDRAILS.md C.4).
func isEnforcement(e events.Event) bool {
	switch e.Type {
	case events.ResponseAction:
		return e.Automatic || e.ResponseStatus == events.RespBlocked || e.ResponseStatus == events.RespQuarantined
	case events.DeviceBlocked, events.FirewallBlock, events.AppControlEvent:
		return e.ResponseStatus == events.RespBlocked
	case events.DLPMatch:
		return e.ResponseStatus == events.RespQuarantined
	case events.ConfigChange:
		return e.Raw["trigger"] == "drift" && e.Raw["outcome"] == "applied"
	case events.Detection:
		// Decision 17: the ransomware guard stopped a process tree.
		return e.Module == "ransomguard" && e.ResponseStatus == events.RespBlocked
	}
	return false
}

// ObserveEvent is called for every validated event before it is queued
// (the agent wraps the registry's Notify). It never blocks: a trip is
// handed to the guard's worker.
func (g *Guard) ObserveEvent(e events.Event) {
	if _, ok := moduleFeatures[e.Module]; !ok {
		return
	}
	c := g.counters
	enf := isEnforcement(e)
	c.mu.Lock()
	c.window[e.Module]++
	if !enf {
		c.mu.Unlock()
		return
	}
	m := g.now().Unix() / 60
	if m != c.minute {
		c.minute = m
		c.enforcement = map[string]int{}
	}
	c.enforcement[e.Module]++
	n := c.enforcement[e.Module]
	c.mu.Unlock()

	g.mu.Lock()
	on, max := g.pol.breakerOn, g.pol.maxPerMinute
	_, tripped := g.st.Tripped[e.Module]
	g.mu.Unlock()
	if !on || tripped || n <= max {
		return
	}
	c.mu.Lock()
	if c.tripping[e.Module] {
		c.mu.Unlock()
		return
	}
	c.tripping[e.Module] = true
	c.mu.Unlock()
	mod := e.Module
	g.async(func() {
		g.trip(mod, "enforcement_rate", map[string]interface{}{"enforcements_in_minute": n, "max_per_minute": max})
	})
}

// OnPanic is the registry's panic hook: a crash of module m.
func (g *Guard) OnPanic(m string) {
	g.async(func() { g.recordCrash(m, "panic") })
}

func (g *Guard) recordCrash(m, what string) {
	if _, ok := moduleFeatures[m]; !ok {
		return
	}
	now := g.now().UTC()
	g.mu.Lock()
	window, max, on := g.pol.crashWindow, g.pol.maxCrashes, g.pol.breakerOn
	kept := []time.Time{}
	for _, t := range append(g.st.Crashes[m], now) {
		if now.Sub(t) <= window {
			kept = append(kept, t)
		}
	}
	g.st.Crashes[m] = kept
	g.saveLocked()
	_, tripped := g.st.Tripped[m]
	g.mu.Unlock()
	g.emitHealth("module_crash", events.SevMedium, map[string]interface{}{"target_module": m, "what": what, "crashes_in_window": len(kept)})
	if on && !tripped && len(kept) >= max {
		g.trip(m, "crash", map[string]interface{}{"crashes": len(kept), "window": window.String(), "max_crashes": max})
	}
}

// trip drops module m to audit-only until RESET_CIRCUIT_BREAKER.
func (g *Guard) trip(m, reason string, detail map[string]interface{}) {
	g.mu.Lock()
	if _, already := g.st.Tripped[m]; already {
		g.mu.Unlock()
		return
	}
	t := Trip{Reason: reason, Detail: detail, At: g.now().UTC()}
	g.st.Tripped[m] = t
	g.saveLocked()
	g.mu.Unlock()
	raw := map[string]interface{}{"target_module": m, "reason": reason, "state": "tripped", "features": moduleFeatures[m]}
	for k, v := range detail {
		raw[k] = v
	}
	g.log.Printf("agentctl: circuit breaker tripped for %s (%s): module is audit-only until RESET_CIRCUIT_BREAKER", m, reason)
	g.emitHealth("circuit_breaker", events.SevHigh, raw)
	g.Reconcile(false)
}

// reset returns module m (or every module for "all") to enforcing.
func (g *Guard) reset(m string) ([]string, error) {
	g.mu.Lock()
	var done []string
	if m == "all" {
		for k := range g.st.Tripped {
			done = append(done, k)
		}
		g.st.Tripped = map[string]Trip{}
	} else {
		if _, ok := g.st.Tripped[m]; !ok {
			g.mu.Unlock()
			return nil, fmt.Errorf("module %s has no tripped circuit breaker", m)
		}
		delete(g.st.Tripped, m)
		done = []string{m}
	}
	for _, k := range done {
		delete(g.st.Crashes, k)
	}
	g.saveLocked()
	g.mu.Unlock()
	g.counters.mu.Lock()
	for _, k := range done {
		delete(g.counters.tripping, k)
		delete(g.counters.enforcement, k)
	}
	g.counters.mu.Unlock()
	for _, k := range done {
		g.emitHealth("circuit_breaker", events.SevInfo, map[string]interface{}{"target_module": k, "state": "reset"})
	}
	g.Reconcile(false)
	return done, nil
}

// budgetTick runs every 15 s: a sustained budget breach trips the
// enforcing module that emitted the most events during it. Go has no
// per-goroutine CPU accounting, so this is attribution by activity; with
// no enforcing activity nothing trips and the breach is only reported.
func (g *Guard) budgetTick(overSince *time.Time) {
	if g.cfg.Stats == nil {
		return
	}
	cpu, mem, cpuLimit, memLimit := g.cfg.Stats()
	over := (cpuLimit > 0 && cpu > 2*cpuLimit) || (memLimit > 0 && mem > memLimit)
	now := g.now()
	if !over {
		*overSince = time.Time{}
		g.counters.mu.Lock()
		g.counters.window = map[string]int{}
		g.counters.mu.Unlock()
		return
	}
	if overSince.IsZero() {
		*overSince = now
		g.counters.mu.Lock()
		g.counters.window = map[string]int{}
		g.counters.mu.Unlock()
		return
	}
	g.mu.Lock()
	window, on := g.pol.budgetWindow, g.pol.breakerOn
	g.mu.Unlock()
	if now.Sub(*overSince) < window {
		return
	}
	g.counters.mu.Lock()
	top, topN := "", 0
	for m, n := range g.counters.window {
		if n > topN || (n == topN && m < top) {
			top, topN = m, n
		}
	}
	g.counters.window = map[string]int{}
	g.counters.mu.Unlock()
	detail := map[string]interface{}{"cpu_percent": cpu, "cpu_limit_percent": cpuLimit, "rss_bytes": mem, "mem_limit_bytes": memLimit,
		"over_budget_for": now.Sub(*overSince).Round(time.Second).String()}
	*overSince = now
	if !on || top == "" {
		g.emitHealth("budget_breach", events.SevMedium, detail)
		return
	}
	detail["events_in_window"] = topN
	detail["attribution"] = "most events while over budget (no per-module CPU accounting in Go)"
	g.trip(top, "budget", detail)
}

func (g *Guard) async(fn func()) {
	select {
	case g.work <- fn:
	default:
		go fn() // worker busy; never block the emit path
	}
}
