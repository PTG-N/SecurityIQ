package agent

import (
	"time"

	"github.com/securityiq/agent/internal/identity"
	"github.com/securityiq/agent/internal/sigkey"
)

// UninstallVerifier returns what `authorize-uninstall` needs to check an
// uninstall token (lane agentctl, AGENT-CONTROL-GUARDRAILS.md A.3): the
// device's command-key ring (the enrolment key, or the keys a stored
// rotation allows now), the device and tenant ids, and whether the device
// enrolled. It reads the state directory only; no network.
func UninstallVerifier(stateDir string) (keys sigkey.Verifier, deviceID, tenantID string, enrolled bool, err error) {
	id, err := identity.Load(stateDir)
	if err != nil {
		return nil, "", "", false, err
	}
	creds, err := loadCredentials(stateDir)
	if err != nil {
		return nil, id.DeviceID, "", false, err
	}
	if creds == nil {
		return nil, id.DeviceID, "", false, nil
	}
	ring, err := loadCommandKeys(stateDir, id.DeviceID, creds, time.Now)
	if err != nil {
		return nil, id.DeviceID, creds.TenantID, true, err
	}
	return ring, id.DeviceID, creds.TenantID, true, nil
}
