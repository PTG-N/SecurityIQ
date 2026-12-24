package accessgw

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// fakeSignIn plays the control plane's access-user endpoints.
type fakeSignIn struct {
	mu        sync.Mutex
	challenge string
	state     string
	redirect  string
	ended     []string
}

func (f *fakeSignIn) StartUserSignIn(_ context.Context, req module.UserSignInStart) (module.UserSignInStarted, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !module.ValidLoopbackRedirect(req.RedirectURI) {
		return module.UserSignInStarted{}, errors.New("bad redirect")
	}
	f.challenge, f.state, f.redirect = req.CodeChallenge, req.State, req.RedirectURI
	return module.UserSignInStarted{RequestID: "req-1", SignInURL: "https://cp.test/auth/device-login?request=req-1",
		ExpiresAt: time.Now().Add(10 * time.Minute)}, nil
}

func (f *fakeSignIn) RedeemUserSignIn(_ context.Context, req module.UserSignInRedeem) (module.UserAccessTicket, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := sha256.Sum256([]byte(req.CodeVerifier))
	if req.Code != "code-1" || req.RequestID != "req-1" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
		return module.UserAccessTicket{}, errors.New("refused")
	}
	return module.UserAccessTicket{Ticket: "tk-alice-secret", TicketID: "t-1", User: "alice@corp.test", MFA: true,
		ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (f *fakeSignIn) EndUserSignIn(_ context.Context, id string) error {
	f.mu.Lock()
	f.ended = append(f.ended, id)
	f.mu.Unlock()
	return nil
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ZTA-02 end to end in process: the private app needs the IdP user with
// MFA (lane idp, docs/agent/IDENTITY.md 8): the loopback sign-in gets a
// ticket, the agent sends it, the gateway checks it against the signed
// document, and dropping the ticket from the document closes the open
// connection.
func TestIdPUserTicketGatesPrivateApp(t *testing.T) {
	w := newWorld(t)
	fs := &fakeSignIn{}
	w.rt.SignIn = fs
	idp := func(withTicket bool) func(*accesspolicy.Document) {
		return func(d *accesspolicy.Document) {
			d.Format = accesspolicy.FormatV2
			d.Rules = []accesspolicy.Rule{{ID: "staff-echo", AppID: "echo", Priority: 10, Action: "allow",
				IdPGroups: []string{"SecurityIQ.PrivateApps"}, Require: accesspolicy.Require{MFA: true, HealthyAgent: true}}}
			if withTicket {
				d.Devices[0].UserTickets = []accesspolicy.UserTicket{{SHA256: sha("tk-alice-secret"), User: "alice@corp.test",
					Groups: []string{"SecurityIQ.PrivateApps"}, MFA: true, CertSHA256: w.dev.CertSHA, ExpiresAt: time.Now().Add(time.Hour).Unix()}}
			}
		}
	}
	w.setPolicy(idp(true))

	// 1. No sign-in yet: refused at the gateway, user_signin_required.
	if code, _ := w.socks(w.echoPort); code == 0 {
		t.Fatal("connected without a sign-in")
	}
	w.waitEvent("signin required", true, reason(accesspolicy.ReasonSignInRequired))

	// 2. Loopback sign-in.
	httpAddr, _ := w.mod.Addresses()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 10 * time.Second}
	// DNS-rebinding guard: a non-loopback Host is refused.
	req, _ := http.NewRequest(http.MethodGet, "http://"+httpAddr+"/signin", nil)
	req.Host = "evil.example"
	if resp, err := noFollow.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-loopback Host: %v %v", resp, err)
	}
	resp, err := noFollow.Get("http://" + httpAddr + "/signin")
	if err != nil || resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "https://cp.test/auth/device-login") {
		t.Fatalf("/signin: %v %+v", err, resp)
	}
	if fs.redirect != "http://"+httpAddr+"/signin/callback" {
		t.Fatalf("redirect uri %q", fs.redirect)
	}
	// A wrong state is refused and does not consume the real one.
	if r, _ := noFollow.Get("http://" + httpAddr + "/signin/callback?code=code-1&state=wrong"); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong state: %d", r.StatusCode)
	}
	r, err := noFollow.Get(fmt.Sprintf("http://%s/signin/callback?code=code-1&state=%s", httpAddr, url.QueryEscape(fs.state)))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 200 || !strings.Contains(string(body), "alice@corp.test") {
		t.Fatalf("callback: %d %s", r.StatusCode, body)
	}
	// The state is single use.
	if r2, _ := noFollow.Get(fmt.Sprintf("http://%s/signin/callback?code=code-1&state=%s", httpAddr, url.QueryEscape(fs.state))); r2.StatusCode != http.StatusBadRequest {
		t.Fatalf("state replay: %d", r2.StatusCode)
	}
	st, _ := noFollow.Get("http://" + httpAddr + "/signin/status")
	sb, _ := io.ReadAll(st.Body)
	if !strings.Contains(string(sb), `"signed_in":true`) || strings.Contains(string(sb), "tk-alice-secret") {
		t.Fatalf("status leaks or is wrong: %s", sb)
	}

	// 3. Allowed, and the gateway's event names the IdP user.
	code, c := w.socks(w.echoPort)
	if code != 0 {
		t.Fatalf("socks reply %d after sign-in", code)
	}
	echoOnce(t, c, "with-ticket")

	// 4. The ticket is withdrawn (revoked at the control plane): the open
	// connection is closed at the next document.
	w.setPolicy(idp(false))
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte("after"))
	buf := make([]byte, 16)
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("connection open after the ticket was withdrawn: %q", buf[:n])
	}
	// The connection's event (written when it ends) names the IdP user.
	g := w.waitEvent("revoked", true, func(e events.Event) bool {
		return e.Raw["decision"] == "revoke" && e.Raw["revoked_reason"] == accesspolicy.ReasonSignInRequired
	})
	if g.Raw["user"] != "alice@corp.test" || g.Raw["mfa"] != true || len(g.Raw["ticket"].(string)) != 12 {
		t.Fatalf("gateway event: %+v", g.Raw)
	}

	// 5. Sign out forgets the ticket and asks the control plane to revoke it.
	lreq, _ := http.NewRequest(http.MethodPost, "http://"+httpAddr+"/signin/logout", nil)
	if lr, _ := noFollow.Do(lreq); lr.StatusCode != http.StatusBadRequest {
		t.Fatalf("logout without header: %d", lr.StatusCode)
	}
	lreq.Header.Set("X-Siq-Signout", "1")
	if lr, err := noFollow.Do(lreq); err != nil || lr.StatusCode != 200 {
		t.Fatalf("logout: %v", err)
	}
	if len(fs.ended) != 1 || fs.ended[0] != "t-1" {
		t.Fatalf("ended %v", fs.ended)
	}
	for _, err := range w.rt.Invalid() {
		t.Errorf("invalid event: %v", err)
	}
}
