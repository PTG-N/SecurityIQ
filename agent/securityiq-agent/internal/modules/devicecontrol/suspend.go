package devicecontrol

import "github.com/securityiq/agent/internal/module"

var _ module.EnforcementSuspender = (*Module)(nil)

// SuspendEnforcement (lane agentctl, AGENT-CONTROL-GUARDRAILS.md B.3, C.4):
// suspended, the applied section is evaluated as in audit mode (blocks and
// read-only restrictions are lifted, would-be blocks are reported
// `detected`) and the OS-wide policies are removed; the applied record is
// kept. Resumed, the next sync enforces the applied section again.
func (m *Module) SuspendEnforcement(suspend bool, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !suspend {
		reason = ""
	} else if reason == "" {
		reason = "suspended"
	}
	if m.suspended == reason {
		return nil
	}
	m.suspended = reason
	if m.rt == nil || m.ctx == nil || m.ctx.Err() != nil {
		return nil // not started: Start enforces (or not) from this state
	}
	err := m.applyGlobalLocked()
	m.syncLocked("guard", false)
	m.refreshHealthLocked()
	return err
}
