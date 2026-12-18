package firewall

import (
	"context"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

var _ module.EnforcementSuspender = (*Module)(nil)

// SuspendEnforcement (lane agentctl, AGENT-CONTROL-GUARDRAILS.md B.3, C.4):
// suspended, the managed rule set is removed from the OS (the same
// Remove a REMOVE_FIREWALL_POLICY runs) but the applied and previous
// records are kept, APPLY_FIREWALL_POLICY fails, and nothing is re-applied
// at start. Resumed, the applied record (what a verified command applied)
// is re-applied as at start-up. Never touches isolation (respond's table).
func (m *Module) SuspendEnforcement(suspend bool, reason string) error {
	if suspend && reason == "" {
		reason = "suspended"
	}
	if !suspend {
		reason = ""
	}
	m.mu.Lock()
	was := m.suspended
	m.suspended = reason
	enf, ctx, gen := m.enf, m.ctx, m.gen
	m.mu.Unlock()
	if (was != "") == suspend || enf == nil || ctx == nil {
		return nil // no change, or not started: Start honours the flag
	}
	if suspend {
		m.opMu.Lock()
		defer m.opMu.Unlock()
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if err := enf.Remove(rctx); err != nil {
			m.mu.Lock()
			m.suspended = ""
			m.emitStatusLocked("failed", events.SevHigh, map[string]interface{}{"reason": "suspend: " + err.Error(), "trigger": "guard"})
			m.mu.Unlock()
			return err
		}
		m.mu.Lock()
		had := m.applied != nil
		hash := ""
		if had {
			hash = m.applied.Hash
		}
		m.clearLocked()
		m.emitStatusLocked("suspended", events.SevHigh, map[string]interface{}{"reason": reason, "policy_sha256": hash, "trigger": "guard"})
		m.setHealthLocked()
		m.mu.Unlock()
		return nil
	}
	rec, err := m.readRecord(appliedFile)
	m.mu.Lock()
	m.emitStatusLocked("resumed", events.SevInfo, map[string]interface{}{"trigger": "guard", "reapply": rec != nil})
	m.setHealthLocked()
	m.mu.Unlock()
	m.reapply(ctx, gen, rec, err)
	return nil
}
