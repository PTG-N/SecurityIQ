package agent

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/module"
)

// Control-plane paths of the user sign-in for private access (lane idp,
// WIRE.md "User sign-in for private access").
const (
	signInStartPath  = "access-user/start"
	signInRedeemPath = "access-user/redeem"
	signInLogoutPath = "access-user/logout"
)

// userSignIn backs agentrt.Host.UserSignIn with the agent's control-plane
// client (mTLS + request signature). Every call fails closed before
// enrolment.
type userSignIn struct{ a *Agent }

func (s userSignIn) enrolled() bool {
	s.a.credMu.RLock()
	defer s.a.credMu.RUnlock()
	return s.a.creds != nil && s.a.creds.ClientCertificate != ""
}

func (s userSignIn) StartUserSignIn(ctx context.Context, req module.UserSignInStart) (module.UserSignInStarted, error) {
	var out module.UserSignInStarted
	if !s.enrolled() {
		return out, module.ErrNoUserSignIn
	}
	if !module.ValidLoopbackRedirect(req.RedirectURI) || req.CodeChallenge == "" || req.State == "" {
		return out, errors.New("user sign-in: bad start request")
	}
	if err := s.a.client.Call(ctx, http.MethodPost, signInStartPath, req, &out, 30*time.Second); err != nil {
		return out, err
	}
	if out.RequestID == "" || !(strings.HasPrefix(out.SignInURL, "https://") || strings.HasPrefix(out.SignInURL, "http://")) {
		return module.UserSignInStarted{}, errors.New("user sign-in: the control plane returned no sign-in URL")
	}
	return out, nil
}

func (s userSignIn) RedeemUserSignIn(ctx context.Context, req module.UserSignInRedeem) (module.UserAccessTicket, error) {
	var out module.UserAccessTicket
	if !s.enrolled() {
		return out, module.ErrNoUserSignIn
	}
	if err := s.a.client.Call(ctx, http.MethodPost, signInRedeemPath, req, &out, 30*time.Second); err != nil {
		return out, err
	}
	if out.Ticket == "" || out.ExpiresAt.IsZero() {
		return module.UserAccessTicket{}, errors.New("user sign-in: the control plane returned no ticket")
	}
	return out, nil
}

func (s userSignIn) EndUserSignIn(ctx context.Context, ticketID string) error {
	if !s.enrolled() {
		return module.ErrNoUserSignIn
	}
	return s.a.client.Call(ctx, http.MethodPost, signInLogoutPath, map[string]string{"ticket_id": ticketID}, nil, 30*time.Second)
}
