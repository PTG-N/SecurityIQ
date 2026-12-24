package appcontrol

import (
	"context"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// rateState caps app_control_event per minute (event_rate_per_minute).
type rateState struct {
	limit      int
	minute     int64
	n          int
	suppressed int
}

type cursorState struct {
	Record uint64 `json:"record"`
}

// initCursor starts at the stored record, or at the newest record in the
// channel (history before the agent first ran is not replayed).
func (m *Module) initCursor(ctx context.Context) uint64 {
	m.mu.Lock()
	src := m.src
	m.mu.Unlock()
	var c cursorState
	if ok, err := m.readJSON(cursorFile, &c); ok && err == nil {
		return c.Record
	}
	if src == nil {
		return 0
	}
	n, err := src.Latest(ctx)
	if err != nil {
		return 0
	}
	_ = m.writeJSON(cursorFile, cursorState{Record: n})
	return n
}

// pollEvents reads new CodeIntegrity events and emits those of SecurityIQ
// policies. 3089 signature details are merged into the 3076/3077 event with
// the same ActivityID in the same batch.
func (m *Module) pollEvents(ctx context.Context, after uint64) uint64 {
	m.mu.Lock()
	src, rt := m.src, m.rt
	m.mu.Unlock()
	if src == nil || rt == nil || !rt.Budget().Allow() {
		return after
	}
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	xs, err := src.Read(rctx, after, maxPerPoll)
	if err != nil || len(xs) == 0 {
		m.flushSummary()
		return after
	}
	type pending struct {
		ev      ciEvent
		signers []signerInfo
	}
	var order []*pending
	byActivity := map[string]*pending{}
	last := after
	for _, x := range xs {
		e, ok := parseCIEvent(x)
		if !ok {
			continue
		}
		if e.Record > last {
			last = e.Record
		}
		switch e.ID {
		case EvAudit, EvBlock:
			if !isOurs(e.policyID()) {
				continue
			}
			p := &pending{ev: e}
			order = append(order, p)
			if e.Activity != "" {
				byActivity[e.Activity] = p
			}
		case EvSignature:
			if p := byActivity[e.Activity]; p != nil && len(p.signers) < 8 {
				if s, ok := e.signer(); ok {
					p.signers = append(p.signers, s)
				}
			}
		case EvActivated:
			if isOurs(e.policyID()) {
				m.mu.Lock()
				m.emitStatusLocked("activated", events.SevInfo, map[string]interface{}{"policy_id": e.policyID(),
					"policy_name": clip(e.get("PolicyNameBuffer", "PolicyName"), 128), "event_id": e.ID})
				m.mu.Unlock()
			}
		}
	}
	for _, p := range order {
		m.emitCI(p.ev, p.signers)
	}
	m.flushSummary()
	if last != after {
		_ = m.writeJSON(cursorFile, cursorState{Record: last})
	}
	return last
}

// emitCI emits one app_control_event, within the per-minute cap.
func (m *Module) emitCI(e ciEvent, signers []signerInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	minute := now.Unix() / 60
	r := &m.rate
	if r.limit == 0 {
		r.limit = defaultEventRate
	}
	if minute != r.minute {
		m.summaryLocked()
		r.minute, r.n = minute, 0
	}
	if r.n >= r.limit {
		r.suppressed++
		return
	}
	r.n++
	file := m.src.LocalPath(e.get("File Name", "FileName"))
	proc := m.src.LocalPath(e.get("Process Name", "ProcessName"))
	status, sev, mode := events.RespDetected, events.SevLow, ModeAudit
	if e.ID == EvBlock {
		status, sev, mode = events.RespBlocked, events.SevMedium, ModeEnforce
	}
	raw := map[string]interface{}{
		"event_id": e.ID, "mode": mode, "policy_id": e.policyID(), "policy_name": clip(e.get("PolicyName"), 128),
		"original_file_name": clip(e.get("OriginalFileName"), 256), "product_name": clip(e.get("ProductName"), 256),
		"file_version": clip(e.get("FileVersion"), 64), "file_description": clip(e.get("FileDescription"), 256),
		"requested_signing_level": e.get("Requested Signing Level", "RequestedSigningLevel"),
		"validated_signing_level": e.get("Validated Signing Level", "ValidatedSigningLevel"),
		"status":                  e.get("Status"), "record_id": e.Record,
	}
	if h := hexHash(e.get("SHA256 Hash", "SHA256Hash"), 64); h != "" {
		raw["sha256_authenticode"] = h
	}
	if h := hexHash(e.get("SHA1 Hash", "SHA1Hash"), 40); h != "" {
		raw["sha1_authenticode"] = h
	}
	if h := hexHash(e.get("SHA256 Flat Hash", "SHA256FlatHash"), 64); h != "" {
		raw["sha256_flat"] = h
	}
	if len(signers) > 0 {
		raw["signers"] = signers
	} else {
		raw["signers"] = []signerInfo{}
	}
	occurred := e.Time
	if occurred.IsZero() {
		occurred = now.UTC()
	}
	ev := events.Event{Type: events.AppControlEvent, Severity: sev, OccurredAt: occurred, ResponseStatus: status,
		File: &events.File{Path: clip(file, 1024)}, Raw: raw}
	if ev.File.Path == "" {
		ev.File.Path = "(unknown)"
	}
	if proc != "" {
		ev.Process = &events.Process{Path: clip(proc, 1024), Name: baseName(proc)}
	}
	if rt := m.rt; rt != nil {
		if err := rt.Emit(ev); err != nil {
			rt.Logger().Printf("appcontrol: event dropped: %v", err)
		}
	}
}

func (m *Module) flushSummary() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.now().Unix()/60 != m.rate.minute {
		m.summaryLocked()
		m.rate.minute, m.rate.n = m.now().Unix()/60, 0
	}
}

// summaryLocked reports events dropped by the cap in the minute that ended.
func (m *Module) summaryLocked() {
	r := &m.rate
	if r.suppressed == 0 || m.rt == nil {
		return
	}
	_ = m.rt.Emit(events.Event{Type: events.AppControlStatus, Severity: events.SevMedium, OccurredAt: m.now().UTC(),
		Raw: map[string]interface{}{"state": "rate_limited", "kind": "summary", "suppressed": r.suppressed, "limit_per_minute": r.limit}})
	r.suppressed = 0
}
