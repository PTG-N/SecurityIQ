package access

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/module"
)

// User sign-in for private access (lane idp, docs/agent/IDENTITY.md 8.3):
// a loopback flow (RFC 8252) on the HTTP proxy listener. The browser
// opens /signin, the control plane runs the IdP sign-in with MFA, the
// browser comes back to /signin/callback with a one-time code, and the
// module redeems it (with its PKCE verifier, over the runtime's mTLS
// channel) for an access ticket it keeps in memory only and sends to the
// gateway on every tunnel stream.

// pendingSignIns bounds the open sign-ins (each lives 10 minutes).
const pendingSignIns = 8

type pendingSignIn struct {
	requestID string
	verifier  string
	expires   time.Time
}

type signInState struct {
	mu      sync.Mutex
	pending map[string]pendingSignIn // by state
	ticket  *module.UserAccessTicket
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// currentTicket returns the live ticket value, or "".
func (m *Module) currentTicket() string {
	m.signin.mu.Lock()
	defer m.signin.mu.Unlock()
	t := m.signin.ticket
	if t == nil || !m.now().Before(t.ExpiresAt) {
		return ""
	}
	return t.Ticket
}

func (m *Module) signInRuntime() (module.UserSignIn, error) {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	s, ok := rt.(module.UserSignIn)
	if !ok {
		return nil, module.ErrNoUserSignIn
	}
	return s, nil
}

// signInPage writes a small HTML page (no scripts, nothing remote).
func signInPage(w http.ResponseWriter, code int, title, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>"+html.EscapeString(title)+
		"</title></head><body style=\"font-family:sans-serif;max-width:36rem;margin:4rem auto\"><h1>"+html.EscapeString(title)+
		"</h1><p>"+html.EscapeString(text)+"</p></body></html>")
}

// loopbackOnly refuses requests whose Host is not a loopback literal (DNS
// rebinding: a web page must not drive the sign-in through a name that
// resolves to 127.0.0.1).
func loopbackOnly(r *http.Request) bool {
	h, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		h = r.Host
	}
	return h == "127.0.0.1" || h == "::1" || h == "[::1]"
}

func (m *Module) callbackURL() (string, error) {
	m.mu.Lock()
	addr := m.httpAddr
	m.mu.Unlock()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	u := "http://" + net.JoinHostPort(host, port) + "/signin/callback"
	if !module.ValidLoopbackRedirect(u) {
		return "", errors.New("the access listener is not on a loopback address")
	}
	return u, nil
}

func (m *Module) handleSignIn(w http.ResponseWriter, r *http.Request) {
	if !loopbackOnly(r) {
		http.Error(w, "loopback only", http.StatusForbidden)
		return
	}
	switch {
	case r.URL.Path == "/signin" && r.Method == http.MethodGet:
		m.signInStart(w, r)
	case r.URL.Path == "/signin/callback" && r.Method == http.MethodGet:
		m.signInCallback(w, r)
	case r.URL.Path == "/signin/status" && r.Method == http.MethodGet:
		m.signInStatus(w)
	case r.URL.Path == "/signin/logout" && r.Method == http.MethodPost:
		m.signInLogout(w, r)
	default:
		http.Error(w, "SecurityIQ access proxy", http.StatusNotFound)
	}
}

func (m *Module) signInStart(w http.ResponseWriter, r *http.Request) {
	s, err := m.signInRuntime()
	if err != nil {
		signInPage(w, http.StatusServiceUnavailable, "Sign-in unavailable", "This device cannot start a sign-in yet (not enrolled).")
		return
	}
	cb, err := m.callbackURL()
	if err != nil {
		signInPage(w, http.StatusServiceUnavailable, "Sign-in unavailable", err.Error())
		return
	}
	state, err1 := randomToken(24)
	verifier, err2 := randomToken(48)
	if err1 != nil || err2 != nil {
		signInPage(w, http.StatusInternalServerError, "Sign-in failed", "No randomness.")
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	st, err := s.StartUserSignIn(ctx, module.UserSignInStart{
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), State: state, RedirectURI: cb})
	if err != nil {
		m.rt.Logger().Printf("user sign-in start: %v", err)
		signInPage(w, http.StatusBadGateway, "Sign-in failed", "The SecurityIQ server did not start the sign-in. Try again later.")
		return
	}
	u, err := url.Parse(st.SignInURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		signInPage(w, http.StatusBadGateway, "Sign-in failed", "The SecurityIQ server returned no usable sign-in address.")
		return
	}
	now := m.now()
	m.signin.mu.Lock()
	for k, p := range m.signin.pending {
		if now.After(p.expires) {
			delete(m.signin.pending, k)
		}
	}
	if len(m.signin.pending) >= pendingSignIns {
		m.signin.mu.Unlock()
		signInPage(w, http.StatusTooManyRequests, "Too many sign-ins", "Finish or wait for the open sign-ins (10 minutes).")
		return
	}
	exp := st.ExpiresAt
	if exp.IsZero() || exp.After(now.Add(10*time.Minute)) {
		exp = now.Add(10 * time.Minute)
	}
	m.signin.pending[state] = pendingSignIn{requestID: st.RequestID, verifier: verifier, expires: exp}
	m.signin.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (m *Module) signInCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	m.signin.mu.Lock()
	var p pendingSignIn
	var ok bool
	for k, v := range m.signin.pending {
		if subtle.ConstantTimeCompare([]byte(k), []byte(state)) == 1 && state != "" {
			p, ok = v, true
			delete(m.signin.pending, k) // single use, whatever the outcome
			break
		}
	}
	m.signin.mu.Unlock()
	if !ok || m.now().After(p.expires) {
		signInPage(w, http.StatusBadRequest, "Sign-in failed", "This sign-in was not started here or has expired. Open /signin again.")
		return
	}
	if e := q.Get("error"); e != "" {
		msg := "The sign-in was refused (" + e + ")."
		if e == "mfa_required" {
			msg = "Private access needs a sign-in with multi-factor authentication. Sign in again and complete MFA."
		}
		signInPage(w, http.StatusForbidden, "Sign-in refused", msg)
		return
	}
	s, err := m.signInRuntime()
	if err != nil {
		signInPage(w, http.StatusServiceUnavailable, "Sign-in unavailable", "This device cannot redeem a sign-in.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	t, err := s.RedeemUserSignIn(ctx, module.UserSignInRedeem{RequestID: p.requestID, Code: q.Get("code"), CodeVerifier: p.verifier})
	if err != nil || t.Ticket == "" || !m.now().Before(t.ExpiresAt) {
		if err != nil {
			m.rt.Logger().Printf("user sign-in redeem: %v", err)
		}
		signInPage(w, http.StatusForbidden, "Sign-in failed", "The SecurityIQ server refused the sign-in.")
		return
	}
	m.signin.mu.Lock()
	old := m.signin.ticket
	m.signin.ticket = &t
	m.signin.mu.Unlock()
	if old != nil && old.TicketID != "" && old.TicketID != t.TicketID {
		go func(id string) {
			c, cancel := context.WithTimeout(m.ctxOr(), 30*time.Second)
			defer cancel()
			_ = s.EndUserSignIn(c, id)
		}(old.TicketID)
	}
	m.rt.Logger().Printf("user sign-in: %s signed in for private access until %s", t.User, t.ExpiresAt.UTC().Format(time.RFC3339))
	signInPage(w, http.StatusOK, "Signed in", "Signed in as "+t.User+" for private access until "+
		t.ExpiresAt.Local().Format("15:04 on 2 Jan")+". You can close this tab.")
}

func (m *Module) signInStatus(w http.ResponseWriter) {
	m.signin.mu.Lock()
	t := m.signin.ticket
	m.signin.mu.Unlock()
	out := map[string]interface{}{"signed_in": false}
	if t != nil && m.now().Before(t.ExpiresAt) {
		out = map[string]interface{}{"signed_in": true, "user": t.User, "mfa": t.MFA, "expires_at": t.ExpiresAt.UTC().Format(time.RFC3339),
			"ticket_id": t.TicketID}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

func (m *Module) signInLogout(w http.ResponseWriter, r *http.Request) {
	// A cross-site form post cannot set this header (simple requests only).
	if r.Header.Get("X-Siq-Signout") != "1" {
		http.Error(w, "missing X-Siq-Signout: 1", http.StatusBadRequest)
		return
	}
	m.signin.mu.Lock()
	t := m.signin.ticket
	m.signin.ticket = nil
	m.signin.mu.Unlock()
	revoked := false
	if t != nil && t.TicketID != "" {
		if s, err := m.signInRuntime(); err == nil {
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			revoked = s.EndUserSignIn(ctx, t.TicketID) == nil
			cancel()
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"signed_out":true,"revoked":`+strconv.FormatBool(revoked)+"}\n")
}

func isSignInPath(p string) bool { return p == "/signin" || strings.HasPrefix(p, "/signin/") }
