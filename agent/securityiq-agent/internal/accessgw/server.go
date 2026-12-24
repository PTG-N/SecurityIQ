// Package accessgw is the SecurityIQ access gateway (app connector;
// decision 14, docs/agent/ZTNA-SWG-DESIGN.md section 3). It accepts device
// tunnels over mTLS (HTTP/2, one stream per application connection),
// decides every connection from the command-key-signed access policy
// document, dials the internal target and logs an access_connection event
// per connection. cmd/accessgw wires it to the control plane.
package accessgw

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/events"
)

// Module is the module name on the gateway's own events.
const Module = "accessgw"

// Resolver resolves app host names (net.DefaultResolver in production).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Server is one gateway.
type Server struct {
	GatewayID string
	DeviceID  string // the gateway's own enrolled id (events are its own)
	Hostname  string
	// Certificate is the gateway's TLS server certificate.
	Certificate tls.Certificate
	// ClientCAs verifies device certificates (the tenant device CA, from
	// the gateway's own enrolment chain).
	ClientCAs *x509.CertPool
	Resolver  Resolver
	// Emit receives every connection event (cmd/accessgw uploads them).
	Emit func(events.Event)
	Log  *log.Logger
	// DialTimeout bounds the connection to the target (default 10 s).
	DialTimeout time.Duration
	Now         func() time.Time
	// Assist, when set, serves the remote-assistance relay's device
	// streams (paths under /v1/assist/) on the same mTLS listener
	// (decision 14 batch D2, internal/assistrelay).
	Assist http.Handler

	policy atomic.Pointer[accesspolicy.Policy]
	mu     sync.Mutex
	active map[*stream]struct{}
	stats  Stats
}

// Stats are reported to the control plane with every session poll.
type Stats struct {
	Allowed   int64 `json:"allowed"`
	Denied    int64 `json:"denied"`
	Errors    int64 `json:"errors"`
	Revoked   int64 `json:"revoked"`
	Active    int64 `json:"active"`
	BytesUp   int64 `json:"bytes_up"`
	BytesDown int64 `json:"bytes_down"`
}

type stream struct {
	req    accesspolicy.Request
	cancel context.CancelFunc
	reason atomic.Value // string: why it was revoked
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) logf(format string, args ...interface{}) {
	if s.Log != nil {
		s.Log.Printf(format, args...)
	}
}

// Policy returns the policy in force (nil before the first document).
func (s *Server) Policy() *accesspolicy.Policy { return s.policy.Load() }

// SetPolicy installs a verified policy and re-decides every open
// connection; those now denied are closed (reason revoked_by_policy plus
// the new reason).
func (s *Server) SetPolicy(p *accesspolicy.Policy) {
	s.policy.Store(p)
	s.recheck()
}

// Recheck re-decides open connections (also called on a timer, so an
// expired document closes them even without a new one).
func (s *Server) recheck() {
	p := s.policy.Load()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for st := range s.active {
		if d := p.Decide(st.req, now); !d.Allow {
			st.reason.Store(d.Reason)
			st.cancel()
		}
	}
}

// Recheck is the exported form for the serve loop.
func (s *Server) Recheck() { s.recheck() }

// TakeStats returns the counters (Active is current, the rest since start).
func (s *Server) TakeStats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Active = int64(len(s.active))
	return st
}

// TLSConfig is the listener's configuration: TLS 1.3, h2 only, a device
// certificate from the tenant device CA required.
func (s *Server) TLSConfig() (*tls.Config, error) {
	if s.ClientCAs == nil {
		return nil, errors.New("no device CA to verify device certificates (refusing to serve)")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{s.Certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    s.ClientCAs,
		NextProtos:   []string{"h2"},
	}, nil
}

// Serve accepts device tunnels on l until ctx ends.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	cfg, err := s.TLSConfig()
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.active == nil {
		s.active = map[*stream]struct{}{}
	}
	s.mu.Unlock()
	srv := &http.Server{
		Handler:           s,
		TLSConfig:         cfg,
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          s.Log,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err = srv.Serve(tls.NewListener(l, cfg))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) count(f func(*Stats)) {
	s.mu.Lock()
	f(&s.stats)
	s.mu.Unlock()
}

// ServeHTTP handles POST /v1/tunnel (and /v1/assist/ when Assist is set).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.Assist != nil && strings.HasPrefix(r.URL.Path, "/v1/assist/") {
		s.Assist.ServeHTTP(w, r)
		return
	}
	if r.URL.Path != accesspolicy.TunnelPath || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if r.ProtoMajor != 2 || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "HTTP/2 over mTLS only", http.StatusBadRequest)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	host, port, err := accesspolicy.SplitTarget(r.Header.Get(accesspolicy.HeaderTarget))
	if err != nil {
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	req := accesspolicy.Request{
		DeviceID: leaf.Subject.CommonName, CertSHA256: hex.EncodeToString(sum[:]),
		AppID: r.Header.Get(accesspolicy.HeaderApp), Host: host, Port: port, GatewayID: s.GatewayID,
		Ticket: r.Header.Get(accesspolicy.HeaderTicket),
	}
	started := s.now()
	ev := &connEvent{req: req, started: started, peer: r.RemoteAddr}
	d := s.policy.Load().Decide(req, started)
	ev.decision = d
	if d.RuleID != "" {
		w.Header().Set(accesspolicy.HeaderRule, d.RuleID)
	}
	if !d.Allow {
		w.Header().Set(accesspolicy.HeaderDeny, d.Reason)
		code := http.StatusForbidden
		if d.Reason == accesspolicy.ReasonPolicyStale {
			code = http.StatusServiceUnavailable
		}
		w.WriteHeader(code)
		s.count(func(st *Stats) { st.Denied++ })
		s.emit(ev, 0, 0)
		return
	}
	target, reason, err := s.dial(r.Context(), host, port)
	if err != nil {
		ev.decision.Allow, ev.decision.Reason, ev.err = false, reason, err.Error()
		w.Header().Set(accesspolicy.HeaderError, reason)
		w.WriteHeader(http.StatusBadGateway)
		s.count(func(st *Stats) { st.Errors++ })
		s.emit(ev, 0, 0)
		return
	}
	defer target.Close()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	st := &stream{req: req, cancel: cancel}
	s.mu.Lock()
	s.active[st] = struct{}{}
	s.stats.Allowed++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.active, st)
		s.mu.Unlock()
	}()

	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	var up, down atomic.Int64
	go func() {
		n, _ := io.Copy(target, r.Body)
		up.Add(n)
		if tc, ok := target.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		<-ctx.Done()
		target.Close() // revoked, or the device reset the stream
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := target.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			_ = rc.Flush()
			down.Add(int64(n))
		}
		if err != nil {
			break
		}
	}
	revoked, _ := st.reason.Load().(string)
	s.count(func(x *Stats) { x.BytesUp += up.Load(); x.BytesDown += down.Load() })
	if revoked != "" {
		ev.revoked = revoked
		s.count(func(x *Stats) { x.Revoked++ })
		s.emit(ev, up.Load(), down.Load())
		panic(http.ErrAbortHandler) // RST_STREAM: the device sees an abort, not a clean close
	}
	s.emit(ev, up.Load(), down.Load())
}

// dial connects to host:port. Names are resolved here; a name that
// resolves only to loopback, link-local, unspecified or multicast
// addresses is refused (blocked_target). IP literals were matched against
// the app's own IP or CIDR entries, so an administrator chose them.
func (s *Server) dial(ctx context.Context, host string, port uint16) (net.Conn, string, error) {
	timeout := s.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		res := s.Resolver
		if res == nil {
			res = net.DefaultResolver
		}
		all, err := res.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, accesspolicy.ReasonDialFailed, err
		}
		for _, a := range all {
			if !accesspolicy.ForbiddenDial(a) {
				addrs = append(addrs, a.Unmap())
			}
		}
		if len(addrs) == 0 {
			return nil, accesspolicy.ReasonBlockedTarget, errors.New(host + " resolves only to addresses the gateway never dials")
		}
	}
	var d net.Dialer
	var last error
	for _, a := range addrs {
		c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(a, port).String())
		if err == nil {
			return c, "", nil
		}
		last = err
	}
	return nil, accesspolicy.ReasonDialFailed, last
}

type connEvent struct {
	req      accesspolicy.Request
	decision accesspolicy.Decision
	started  time.Time
	peer     string
	err      string
	revoked  string
}

func (s *Server) emit(ev *connEvent, up, down int64) {
	if s.Emit == nil {
		return
	}
	now := s.now()
	nw := &events.Network{Protocol: "tcp", Direction: "outbound", DstPort: int(ev.req.Port)}
	if a, err := netip.ParseAddr(ev.req.Host); err == nil {
		nw.DstIP = a.String()
	} else {
		nw.Domain = ev.req.Host
	}
	if h, _, err := net.SplitHostPort(ev.peer); err == nil {
		if a, err := netip.ParseAddr(h); err == nil {
			nw.SrcIP = a.Unmap().String()
		}
	}
	reason := ev.decision.Reason
	sev, status, decision := events.SevInfo, events.RespAllowed, "allow"
	switch {
	case ev.revoked != "":
		sev, status, decision, reason = events.SevMedium, events.RespBlocked, "revoke", accesspolicy.ReasonRevoked
	case ev.err != "":
		sev, status, decision = events.SevLow, events.RespFailed, "error"
	case !ev.decision.Allow:
		sev, status, decision = events.SevLow, events.RespBlocked, "deny"
		if reason == accesspolicy.ReasonIsolated || reason == accesspolicy.ReasonUnknownDevice {
			sev = events.SevMedium
		}
	}
	raw := map[string]interface{}{
		"decision": decision, "reason": reason, "decided_by": "gateway", "gateway_id": s.GatewayID,
		"client_device_id": ev.req.DeviceID, "client_cert_sha256": ev.req.CertSHA256, "app_id": ev.decision.AppID,
		"target": net.JoinHostPort(ev.req.Host, strconv.Itoa(int(ev.req.Port))),
	}
	if ev.decision.AppID == "" {
		raw["app_id"] = ev.req.AppID
	}
	if ev.decision.RuleID != "" {
		raw["rule_id"] = ev.decision.RuleID
	}
	// ZTA-02.3: every attempt names the IdP user when a live ticket came.
	if ev.decision.User != "" {
		raw["user"], raw["mfa"], raw["ticket"] = ev.decision.User, ev.decision.MFA, ev.decision.TicketRef
	} else if ev.req.Ticket != "" {
		raw["ticket"] = "not_live"
	}
	if ev.err != "" {
		raw["error"] = ev.err
	}
	if ev.revoked != "" {
		raw["revoked_reason"] = ev.revoked
	}
	if p := s.policy.Load(); p != nil {
		raw["policy_version"] = p.Doc.Version
	}
	if decision == "allow" || decision == "revoke" {
		raw["bytes_up"], raw["bytes_down"] = up, down
		raw["duration_ms"] = now.Sub(ev.started).Milliseconds()
	}
	s.Emit(events.Event{
		ID: events.NewID(now), Type: events.AccessConnection, Severity: sev, OccurredAt: now.UTC(),
		DeviceID: s.DeviceID, Hostname: s.Hostname, Module: Module, Network: nw, ResponseStatus: status, Raw: raw,
	})
}
