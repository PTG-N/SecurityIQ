package agent

import (
	"context"
	"net/http"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/sigkey"
)

// Exported for services built on the agent's enrolment and control-plane
// channel (cmd/accessgw, decision 14): they enrol and authenticate exactly
// like an agent, without running modules or the session loop.

// CommandKeys is the command-key ring (enrolment key and any accepted
// rotation) as a verifier; nil before enrolment.
func (a *Agent) CommandKeys() sigkey.Verifier {
	a.credMu.RLock()
	defer a.credMu.RUnlock()
	if a.keys == nil {
		return nil
	}
	return a.keys
}

// ClientCertificatePEM is the enrolment certificate chain (leaf, then the
// device CA); nil before enrolment.
func (a *Agent) ClientCertificatePEM() []byte {
	a.credMu.RLock()
	defer a.credMu.RUnlock()
	if a.creds == nil {
		return nil
	}
	return []byte(a.creds.ClientCertificate)
}

// Call posts a signed JSON request to /api/v1/agent-control/<path>.
func (a *Agent) Call(ctx context.Context, path string, body, out interface{}, timeout time.Duration) error {
	return a.client.Call(ctx, http.MethodPost, path, body, out, timeout)
}

// UploadEvents ships events the caller built (device id, module and ids
// must already be set; each is validated first and invalid ones dropped).
// It returns how many were sent.
func (a *Agent) UploadEvents(ctx context.Context, evs []events.Event) (int, error) {
	valid := evs[:0:0]
	for _, e := range evs {
		if e.Validate() == nil {
			valid = append(valid, e)
		}
	}
	if len(valid) == 0 {
		return 0, nil
	}
	b := events.Batch{DeviceID: a.id.DeviceID, SchemaVersion: events.SchemaVersion, AgentVersion: collect.AgentVersion, Events: valid,
		Dropped: len(evs) - len(valid)}
	_, err := a.client.UploadEvents(ctx, b)
	return len(valid), err
}

// RenewIfDue renews the client certificate when less than 30% of its
// lifetime remains (as the session loop does for agents).
func (a *Agent) RenewIfDue(ctx context.Context) { a.maybeRenew(ctx) }
