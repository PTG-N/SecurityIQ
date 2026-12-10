package module

import (
	"context"
	"net/netip"
)

// ControlPlaneEndpoints is an optional Runtime capability (type-asserted,
// like ArtefactUploads): the addresses and port the agent's transport uses
// for its configured server URL (proposal windows-control-plane-endpoint.md,
// security review 2 SR2-03). respond uses it to limit the isolation agent
// permit to the control plane.
//
// The port is the server URL's port (443 when absent). The addresses are
// the URL's IP literal, or what the agent itself resolved for the URL's
// host with the resolver its transport dials with; never an address the
// server sent. A host that cannot be resolved is an error, never an empty
// "any" answer. The agent's transport does not use a proxy, so no proxy
// address is ever returned.
type ControlPlaneEndpoints interface {
	ControlPlaneEndpoints(ctx context.Context) ([]netip.AddrPort, error)
}
