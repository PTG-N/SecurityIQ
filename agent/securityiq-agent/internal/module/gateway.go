package module

import (
	"context"
	"crypto/tls"
	"errors"
)

// GatewayTarget names one SecurityIQ access gateway (decision 14,
// docs/agent/ZTNA-SWG-DESIGN.md section 3.4). Every field comes from the
// command-key-signed policy; the runtime trusts nothing else.
type GatewayTarget struct {
	// Address is host:port the device dials.
	Address string
	// ServerName must appear in the gateway certificate (DNS name or IP).
	ServerName string
	// CertificatePEM is the gateway's TLS certificate as registered with
	// the control plane. It is the ONLY trust anchor for this connection:
	// no system roots, no control-plane CA.
	CertificatePEM []byte
}

// ErrNoGatewayDialer means the agent cannot dial gateways: it is not
// enrolled (no client certificate) or the runtime has no dialer.
var ErrNoGatewayDialer = errors.New("gateway connections are not available on this agent")

// GatewayDialer is an optional Runtime capability (type-asserted, like
// VerifiedArtefacts). DialGateway opens TLS 1.3 to the gateway with ALPN
// "h2", presenting the device's enrolment certificate as the client
// certificate, and verifies the gateway against exactly
// target.CertificatePEM and target.ServerName. The module never sees the
// device private key. It fails closed (ErrNoGatewayDialer) before
// enrolment, and refuses a handshake that did not negotiate h2.
type GatewayDialer interface {
	DialGateway(ctx context.Context, target GatewayTarget) (*tls.Conn, error)
}

// IsolationView is an optional Runtime capability: the agent's current
// network isolation as the isolation-owning module reports it (the same
// merged report the heartbeat carries; Registry.IsolationStatus). Nil means
// no module reports (respond not started). The access module refuses every
// tunnel while it reports isolated.
type IsolationView interface {
	CurrentIsolation() *IsolationStatus
}
