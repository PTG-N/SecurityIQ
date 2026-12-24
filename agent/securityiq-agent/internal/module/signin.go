package module

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// User sign-in for private access (lane idp, docs/agent/IDENTITY.md
// section 8): a loopback OIDC-style flow (RFC 8252) in which the user signs
// in to the identity provider, with MFA, in their own browser, and the
// control plane issues an access ticket bound to this device and its
// certificate. The module never talks to the control plane itself and
// never sees the device key: the runtime sends both calls over the agent's
// mTLS channel with its request signature.

// ErrNoUserSignIn means the agent cannot start user sign-ins: it is not
// enrolled or the runtime has no control-plane route.
var ErrNoUserSignIn = errors.New("user sign-in is not available on this agent")

// UserSignInStart asks the control plane to begin one sign-in.
type UserSignInStart struct {
	// CodeChallenge is base64url(SHA-256(verifier)), no padding (PKCE S256).
	CodeChallenge string `json:"code_challenge"`
	// State is echoed back to RedirectURI; the module checks it.
	State string `json:"state"`
	// RedirectURI is the module's loopback callback; see ValidLoopbackRedirect.
	RedirectURI string `json:"redirect_uri"`
}

// UserSignInStarted is the control plane's answer.
type UserSignInStarted struct {
	RequestID string    `json:"request_id"`
	SignInURL string    `json:"signin_url"` // where the module sends the browser
	ExpiresAt time.Time `json:"expires_at"`
}

// UserSignInRedeem exchanges the one-time code the browser brought back.
type UserSignInRedeem struct {
	RequestID    string `json:"request_id"`
	Code         string `json:"code"`
	CodeVerifier string `json:"code_verifier"`
}

// UserAccessTicket is what a redeem returns. Ticket is a bearer secret for
// this device only: keep it in memory, never log or persist it.
type UserAccessTicket struct {
	Ticket    string    `json:"ticket"`
	TicketID  string    `json:"ticket_id"`
	User      string    `json:"user"`
	MFA       bool      `json:"mfa"`
	ExpiresAt time.Time `json:"expires_at"`
}

// UserSignIn is an optional Runtime capability (type-asserted, like
// GatewayDialer). Each call fails closed (ErrNoUserSignIn) before
// enrolment.
type UserSignIn interface {
	StartUserSignIn(ctx context.Context, req UserSignInStart) (UserSignInStarted, error)
	RedeemUserSignIn(ctx context.Context, req UserSignInRedeem) (UserAccessTicket, error)
	// EndUserSignIn asks the control plane to revoke a ticket (best effort).
	EndUserSignIn(ctx context.Context, ticketID string) error
}

// ValidLoopbackRedirect reports whether u is http://127.0.0.1:<port>/... or
// http://[::1]:<port>/... with no user info, query or fragment. The control
// plane applies the same rule.
func ValidLoopbackRedirect(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" || p.User != nil || p.RawQuery != "" || p.Fragment != "" || p.Opaque != "" {
		return false
	}
	h := p.Hostname()
	if h != "127.0.0.1" && h != "::1" {
		return false
	}
	port, err := strconv.Atoi(p.Port())
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	return strings.HasPrefix(p.Path, "/") && len(p.Path) > 1 && len(u) <= 256
}
