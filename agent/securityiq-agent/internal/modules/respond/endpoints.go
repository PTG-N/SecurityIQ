package respond

// Control-plane endpoints for the agent permit (SR2-03).
//
// The WFP agent permit lets the agent's own executable, running as SYSTEM,
// reach the control plane while the device is isolated, even if the control
// plane's address changes. It is limited to the addresses the agent itself
// resolved for its configured server URL, on that URL's port. The module
// has no handle on the agent's configuration (module.Runtime gives none), so
// it asks the Runtime through an optional capability, type-asserted like
// module.ArtefactUploads. The capability is proposed to the core lane in
// docs/agent/proposals/windows-control-plane-endpoint.md; until a Runtime
// implements it, no agent permit is ever added (fail closed), and
// respond.isolation.allow_agent defaults to false.

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// controlPlaneEndpoints is the optional Runtime capability (proposal
// windows-control-plane-endpoint.md). It returns the addresses and port
// the agent's transport uses for the configured server URL, as last
// resolved by the agent.
type controlPlaneEndpoints interface {
	ControlPlaneEndpoints(ctx context.Context) ([]netip.AddrPort, error)
}

// agentEndpointSetter is optionally implemented by a Responder that has an
// agent permit (Windows WFP). The module passes the current endpoints
// before every Isolate.
type agentEndpointSetter interface {
	SetAgentEndpoints([]netip.AddrPort)
}

// endpointTimeout bounds one endpoint lookup.
const endpointTimeout = 10 * time.Second

// isoRefreshEvery is how often, while isolated with allow_agent on, the
// module checks whether the control plane's addresses changed.
const isoRefreshEvery = 5 * time.Minute

// agentEndpoints returns the control-plane endpoints for the agent permit
// and a short status for the response_action event: "off" (policy),
// "unavailable" (no runtime capability or lookup failed: no permit) or
// "control_plane" (permit limited to the returned endpoints).
func (m *Module) agentEndpoints(ctx context.Context, opts IsolationOptions) ([]netip.AddrPort, string) {
	if !opts.AllowAgent {
		return nil, "off"
	}
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	cp, ok := rt.(controlPlaneEndpoints)
	if !ok {
		return nil, "unavailable"
	}
	ctx, cancel := context.WithTimeout(ctx, endpointTimeout)
	defer cancel()
	eps, err := cp.ControlPlaneEndpoints(ctx)
	if err != nil || len(eps) == 0 {
		return nil, "unavailable"
	}
	eps, err = normaliseEndpoints(eps)
	if err != nil {
		rt.Logger().Printf("respond: control-plane endpoints refused for the agent permit: %v", err)
		return nil, "unavailable"
	}
	return eps, "control_plane"
}

// prepareIsolation hands the options and endpoints to the responder before
// an Isolate call and remembers the endpoints for the refresh.
func (m *Module) prepareIsolation(ctx context.Context, opts IsolationOptions) string {
	eps, status := m.agentEndpoints(ctx, opts)
	m.mu.Lock()
	resp := m.resp
	m.lastEndpoints = eps
	m.mu.Unlock()
	if o, ok := resp.(isolationOptioner); ok {
		o.SetIsolationOptions(opts)
	}
	if s, ok := resp.(agentEndpointSetter); ok {
		s.SetAgentEndpoints(eps)
	}
	return status
}

// refreshIsolation runs from the expiry loop. While the device is isolated
// with the agent permit on, it re-resolves the control-plane endpoints and,
// when they changed, re-applies the recorded isolation so the permit
// follows them (the plan's signature changes and its filters are replaced in
// one transaction). It re-asserts the commanded isolation with its recorded
// allow list and options only; it never widens anything else (the rule 7
// note in isolation_state.go applies).
func (m *Module) refreshIsolation(ctx context.Context) {
	m.mu.Lock()
	rt, resp, opts, last := m.rt, m.resp, m.cfg.Isolation, m.lastEndpoints
	m.mu.Unlock()
	if rt == nil || resp == nil {
		return
	}
	if _, ok := resp.(agentEndpointSetter); !ok {
		return
	}
	in, allow, err := readIntent(rt.StateDir())
	if err != nil || in == nil {
		return
	}
	if in.Options != nil {
		opts = *in.Options
	}
	eps, status := m.agentEndpoints(ctx, opts)
	if status != "control_plane" || slices.Equal(eps, last) {
		// Unchanged, off, or the lookup failed: a failed lookup keeps the
		// permit for the last known addresses rather than cutting the
		// agent off its control plane.
		return
	}
	ctx, cancel := context.WithTimeout(ctx, reapplyTimeout)
	defer cancel()
	m.prepareIsolation(ctx, opts)
	err = resp.Isolate(ctx, allow)
	m.mu.Lock()
	m.isoErr = err
	m.mu.Unlock()
	list := make([]string, 0, len(eps))
	for _, ep := range eps {
		list = append(list, ep.String())
	}
	ev := m.actionEvent(in.CommandID, map[string]string{
		"action": "ISOLATE_ENDPOINT", "trigger": "isolation_refresh",
		"agent_permit": status, "agent_endpoints": strings.Join(list, ","),
	}, events.RespIsolated, err)
	if emitErr := rt.Emit(ev); emitErr != nil {
		rt.Logger().Printf("respond: emit isolation refresh event: %v", emitErr)
	}
}
