package dlp

import "github.com/securityiq/agent/internal/module"

var _ module.EnforcementSuspender = (*Module)(nil)

// SuspendEnforcement (lane agentctl, AGENT-CONTROL-GUARDRAILS.md B.3, C.4):
// suspended, blocking is disarmed (every match is audit only); the
// APPLY_DLP_POLICY record is kept, so resuming arms it again for the same
// section. Files already moved to quarantine stay there (RESTORE_FILE).
func (m *Module) SuspendEnforcement(suspend bool, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !suspend {
		m.suspended = ""
		return nil
	}
	if reason == "" {
		reason = "suspended"
	}
	m.suspended = reason
	return nil
}
