package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// Scheduled queries work like osquery's differential results: each run is
// compared with the previous one, kept in <state>/scheduled/<id>.json, and
// every added, removed or changed row is emitted as an inventory_change event
// (the type the inventory module uses for the same purpose). The first run
// of a query is a silent baseline. A failed run keeps the old baseline, so a
// transient error never looks like every row disappearing.

type baseline struct {
	QueryID string                       `json:"query_id"`
	RanAt   time.Time                    `json:"ran_at"`
	Rows    map[string]map[string]string `json:"rows"`
}

func (m *Module) scheduleDir() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return filepath.Join(m.rt.StateDir(), "scheduled")
}

func (m *Module) loop(ctx context.Context) {
	defer m.wg.Done()
	tick := m.Tick
	if tick <= 0 {
		tick = time.Minute
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.reloadCatalogue()
			m.RunDue(ctx)
		}
	}
}

// RunDue runs every scheduled query whose interval has passed since its last
// run (taken from its baseline file), one at a time, while the budget allows.
func (m *Module) RunDue(ctx context.Context) {
	m.schedMu.Lock()
	defer m.schedMu.Unlock()
	p := m.policy()
	if !p.enabled() || !p.scheduled() {
		return
	}
	m.mu.Lock()
	set, started := m.set, m.started
	m.mu.Unlock()
	if m.now().Sub(started) < m.FirstDelay {
		return
	}
	cs := m.collectors()
	for _, q := range querySpecs {
		cfg := set.Queries[q.ID]
		fn, ok := cs[q.ID]
		if !cfg.Enabled || cfg.Interval <= 0 || !ok {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		last := m.lastRun(q.ID)
		// Spread first runs: a per-query random offset within the interval
		// (capped at 30 minutes), so restarts do not run everything at once.
		if last.IsZero() {
			last = started.Add(-cfg.Interval + jitter(minDur(cfg.Interval, 30*time.Minute)))
		}
		if m.now().Before(last.Add(cfg.Interval)) {
			continue
		}
		e := m.env(cfg.MaxRows)
		if !e.allow() {
			return // try again on the next tick
		}
		if err := m.runScheduled(ctx, q, cfg, fn, e, p.MaxEventsPerRun); err != nil {
			// Wait a full interval before retrying a failing query.
			m.setLastRun(q.ID, m.now())
			m.rt.Logger().Printf("collect: scheduled %s: %v", q.ID, err)
		}
	}
}

func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(d)))
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func (m *Module) baselinePath(id string) string {
	return filepath.Join(m.scheduleDir(), id+".json")
}

// lastRun is kept in memory; after a restart it is taken from the baseline
// file's modification time.
func (m *Module) lastRun(id string) time.Time {
	m.mu.Lock()
	t, ok := m.lastRuns[id]
	m.mu.Unlock()
	if ok {
		return t
	}
	fi, err := os.Stat(m.baselinePath(id))
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

func (m *Module) setLastRun(id string, t time.Time) {
	m.mu.Lock()
	if m.lastRuns == nil {
		m.lastRuns = map[string]time.Time{}
	}
	m.lastRuns[id] = t
	m.mu.Unlock()
}

func (m *Module) loadBaseline(id string) *baseline {
	raw, err := os.ReadFile(m.baselinePath(id))
	if err != nil {
		return nil
	}
	var b baseline
	if json.Unmarshal(raw, &b) != nil || b.QueryID != id || b.Rows == nil {
		return nil
	}
	return &b
}

func (m *Module) saveBaseline(b *baseline) error {
	dir := m.scheduleDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-baseline-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), m.baselinePath(b.QueryID))
}

// change is one difference between two runs.
type change struct {
	kind    string // added | removed | changed
	key     string
	before  map[string]string
	after   map[string]string
	changed []string
}

func diffRuns(prev, cur map[string]map[string]string, volatile []string) []change {
	skip := map[string]bool{}
	for _, v := range volatile {
		skip[v] = true
	}
	var out []change
	keys := make([]string, 0, len(cur))
	for k := range cur {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := cur[k]
		b, ok := prev[k]
		if !ok {
			out = append(out, change{kind: "added", key: k, after: a})
			continue
		}
		var fields []string
		seen := map[string]bool{}
		for f := range a {
			seen[f] = true
		}
		for f := range b {
			seen[f] = true
		}
		for f := range seen {
			if !skip[f] && a[f] != b[f] {
				fields = append(fields, f)
			}
		}
		if len(fields) > 0 {
			sort.Strings(fields)
			out = append(out, change{kind: "changed", key: k, before: b, after: a, changed: fields})
		}
	}
	gone := make([]string, 0)
	for k := range prev {
		if _, ok := cur[k]; !ok {
			gone = append(gone, k)
		}
	}
	sort.Strings(gone)
	for _, k := range gone {
		out = append(out, change{kind: "removed", key: k, before: prev[k]})
	}
	return out
}

func (m *Module) runScheduled(ctx context.Context, q QuerySpec, cfg queryCfg, fn collectorFunc, e *env, maxEvents int) error {
	qctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := safeCollect(qctx, e, fn)
	if err != nil {
		return err // keep the old baseline
	}
	// Baselines are bounded by the catalogue row limit and 4 MiB.
	capped, truncated := capRows(rows, cfg.MaxRows, 4<<20)
	cur := make(map[string]map[string]string, len(capped))
	for _, r := range capped {
		n := normalise(r)
		cur[rowKey(n, q.Key)] = n
	}
	prev := m.loadBaseline(q.ID)
	now := m.now().UTC()
	if err := m.saveBaseline(&baseline{QueryID: q.ID, RanAt: now, Rows: cur}); err != nil {
		return fmt.Errorf("store baseline: %w", err)
	}
	m.setLastRun(q.ID, now)
	if prev == nil {
		return nil
	}
	if truncated {
		// A truncated run cannot tell "removed" from "not read"; report
		// additions and changes only.
		for k, v := range prev.Rows {
			if _, ok := cur[k]; !ok {
				cur[k] = v
			}
		}
	}
	changes := diffRuns(prev.Rows, cur, q.Volatile)
	runID := events.NewID(now)
	for i, c := range changes {
		if i >= maxEvents {
			m.emit(events.Event{Type: events.InventoryChange, Severity: events.SevLow, OccurredAt: now,
				Raw: map[string]interface{}{"inventory_change": true, "source": "collect", "query_id": q.ID,
					"table": q.ID, "change": "truncated", "run_id": runID,
					"total_changes": len(changes), "emitted": maxEvents}})
			break
		}
		m.emitChange(q.ID, c, runID, now)
	}
	return nil
}

func scheduledSeverity(id, kind string) events.Severity {
	if kind != "added" && kind != "changed" {
		return events.SevInfo
	}
	switch id {
	case "local_admins", "users":
		return events.SevMedium
	case "startup_items", "scheduled_tasks", "kernel_modules", "browser_extensions", "services", "listening_ports":
		return events.SevLow
	}
	return events.SevInfo
}

func strMap(r map[string]string) map[string]interface{} {
	out := make(map[string]interface{}, len(r))
	for k, v := range r {
		out[k] = v
	}
	return out
}

func (m *Module) emitChange(id string, c change, runID string, now time.Time) {
	raw := map[string]interface{}{
		"inventory_change": true, "source": "collect", "query_id": id, "run_id": runID,
		"table": id, "change": c.kind, "key": c.key,
	}
	if c.before != nil {
		raw["before"] = strMap(c.before)
	}
	if c.after != nil {
		raw["after"] = strMap(c.after)
	}
	if len(c.changed) > 0 {
		fs := make([]interface{}, len(c.changed))
		for i, f := range c.changed {
			fs[i] = f
		}
		raw["changed_fields"] = fs
	}
	e := events.Event{Type: events.InventoryChange, Severity: scheduledSeverity(id, c.kind), OccurredAt: now, Raw: raw,
		Rule: &events.Rule{ID: "collect." + id + "." + c.kind, Description: capString(fmt.Sprintf("%s %s: %s", id, c.kind, c.key))}}
	if id == "local_admins" || id == "users" {
		row := c.after
		if row == nil {
			row = c.before
		}
		e.User = row["username"]
	}
	m.emit(e)
}

func (m *Module) emit(e events.Event) {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	if e.OccurredAt.IsZero() {
		e.OccurredAt = m.now().UTC()
	}
	e.Module = Name
	if err := rt.Emit(e); err != nil && !errors.Is(err, context.Canceled) {
		rt.Logger().Printf("collect: emit: %v", err)
	}
}
