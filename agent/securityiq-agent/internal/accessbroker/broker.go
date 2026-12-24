// Package accessbroker is the SecurityIQ access broker (decision 17 item
// 6, docs/agent/ZTA-BROKER.md): the only internet-facing part of
// zero-trust access without VPN. Devices open the existing access tunnel
// (TLS 1.3, HTTP/2, device certificate, POST /v1/tunnel) to it; app
// connectors dial it from inside the network and keep links open. For each
// device stream the broker decides from its command-key-signed document
// (identity and MFA from the access ticket, device posture and isolation
// from the control plane, per-app rules, default deny) and only then opens
// a stream to a connector that serves the app. The broker has no dialer
// into any network: it can only ask connectors, and connectors dial only
// what their own signed configuration lists.
package accessbroker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/ztawire"
)

// Module is the module name on the broker's events.
const Module = "accessbroker"

// Server is one broker.
type Server struct {
	BrokerID string
	DeviceID string // the broker's own enrolled id (its events are its own)
	Hostname string
	// Certificate is the broker's TLS server certificate (devices and
	// connectors pin it from their signed policy).
	Certificate tls.Certificate
	// ClientCAs is the tenant device CA (devices and connectors).
	ClientCAs *x509.CertPool
	Emit      func(events.Event)
	Log       *slog.Logger
	Limits    Limits
	Now       func() time.Time

	doc       atomic.Pointer[ztawire.Broker]
	initOnce  sync.Once
	lim       Limits
	devConns  counter
	devRate   *buckets
	mu        sync.Mutex
	links     map[string][]*link // by connector id
	active    map[*stream]struct{}
	stats     Stats
	edgeDev   atomic.Pointer[edgeListener]
	edgeConn  atomic.Pointer[edgeListener]
	nextConn  atomic.Uint64
	connPrefx string
}

// Stats are reported with every session poll and on the health listener.
type Stats struct {
	Allowed        int64 `json:"allowed"`
	Denied         int64 `json:"denied"`
	Errors         int64 `json:"errors"`
	Revoked        int64 `json:"revoked"`
	RateLimited    int64 `json:"rate_limited"`
	Active         int64 `json:"active"`
	BytesUp        int64 `json:"bytes_up"`
	BytesDown      int64 `json:"bytes_down"`
	ConnectorLinks int64 `json:"connector_links"`
	EdgeRefused    int64 `json:"edge_refused"`
	SetupMsP50     int64 `json:"setup_ms_p50"`
	SetupMsP95     int64 `json:"setup_ms_p95"`
	setups         []int64
}

type stream struct {
	req       accesspolicy.Request
	connector string
	cancel    context.CancelFunc
	reason    atomic.Value
}

func (s *Server) init() {
	s.initOnce.Do(func() {
		s.lim = s.Limits.withDefaults()
		s.devRate = newBuckets(s.lim.PerDeviceStreamRate, s.lim.PerDeviceStreamBurst)
		s.links = map[string][]*link{}
		s.active = map[*stream]struct{}{}
		var b [4]byte
		_, _ = rand.Read(b[:])
		s.connPrefx = s.BrokerID + "-" + hex.EncodeToString(b[:])
	})
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

// Document returns the document in force (nil before the first one).
func (s *Server) Document() *ztawire.Broker { return s.doc.Load() }

// SetDocument installs a verified document, re-decides every open stream
// and drops connector links that are no longer listed.
func (s *Server) SetDocument(d *ztawire.Broker) {
	s.init()
	s.doc.Store(d)
	s.Recheck()
}

// Recheck re-decides open streams (also on a timer, so an expired
// document closes them without a new one) and closes links of connectors
// that are no longer listed or whose certificate was replaced.
func (s *Server) Recheck() {
	s.init()
	d := s.doc.Load()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for st := range s.active {
		var reason string
		if d.Stale(now) {
			reason = accesspolicy.ReasonPolicyStale
		} else if dec := d.Policy.Decide(st.req, now); !dec.Allow {
			reason = dec.Reason
		} else if c := d.Connector(st.connector); c == nil || !c.Serves(dec.AppID) {
			reason = ztawire.ReasonConnectorUnavailable
		}
		if reason != "" {
			st.reason.Store(reason)
			st.cancel()
		}
	}
	for id, ls := range s.links {
		for _, l := range ls {
			c := d.ConnectorByCert(l.certSHA)
			if d.Stale(now) || c == nil || c.ID != id {
				l.close("connector no longer listed")
			}
		}
	}
}

// TakeStats returns the counters.
func (s *Server) TakeStats() Stats {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.setups = nil
	st.Active = int64(len(s.active))
	for _, ls := range s.links {
		for _, l := range ls {
			if !l.dead.Load() {
				st.ConnectorLinks++
			}
		}
	}
	if e := s.edgeDev.Load(); e != nil {
		st.EdgeRefused += e.refused.Load()
	}
	if e := s.edgeConn.Load(); e != nil {
		st.EdgeRefused += e.refused.Load()
	}
	if n := len(s.stats.setups); n > 0 {
		x := append([]int64(nil), s.stats.setups...)
		sort.Slice(x, func(i, j int) bool { return x[i] < x[j] })
		st.SetupMsP50, st.SetupMsP95 = x[n/2], x[min(n-1, n*95/100)]
	}
	return st
}

func (s *Server) count(f func(*Stats)) {
	s.mu.Lock()
	f(&s.stats)
	s.mu.Unlock()
}

func certSHA(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// tlsConfig is TLS 1.3, h2 only, a client certificate from the device CA
// required; verify checks the leaf against the signed document inside the
// handshake (no HTTP work for an unknown certificate).
func (s *Server) tlsConfig(verify func(hello *tls.ClientHelloInfo, cs tls.ConnectionState) error) (*tls.Config, error) {
	if s.ClientCAs == nil {
		return nil, errors.New("no device CA to verify client certificates (refusing to serve)")
	}
	base := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{s.Certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    s.ClientCAs,
		NextProtos:   []string{"h2"},
	}
	cfg := base.Clone()
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		c := base.Clone()
		c.VerifyConnection = func(cs tls.ConnectionState) error { return verify(hello, cs) }
		return c, nil
	}
	return cfg, nil
}

// verifyDevice: the leaf must be a device certificate the document lists,
// and the device must stay under its connection cap. A missing or stale
// document still lets a CA-verified device in, so it gets an explicit 503
// policy_stale instead of a handshake failure.
func (s *Server) verifyDevice(hello *tls.ClientHelloInfo, cs tls.ConnectionState) error {
	if cs.NegotiatedProtocol != "h2" || len(cs.PeerCertificates) == 0 {
		return errors.New("h2 and a client certificate are required")
	}
	leaf := cs.PeerCertificates[0]
	d := s.doc.Load()
	if !d.Stale(s.now()) && !d.KnownDeviceCert(certSHA(leaf.Raw)) {
		return errors.New("device certificate is not listed")
	}
	if ec, ok := hello.Conn.(*edgeConn); ok && !ec.bindDevice(leaf.Subject.CommonName, &s.devConns, s.lim.PerDeviceConns) {
		return errors.New("too many connections for this device")
	}
	return nil
}

// verifyConnector: the leaf must be a connector certificate the current,
// fresh document lists, with the connector's enrolled device id.
func (s *Server) verifyConnector(_ *tls.ClientHelloInfo, cs tls.ConnectionState) error {
	if cs.NegotiatedProtocol != "h2" || len(cs.PeerCertificates) == 0 {
		return errors.New("h2 and a client certificate are required")
	}
	d := s.doc.Load()
	if d.Stale(s.now()) {
		return errors.New("no fresh broker document: connector links refused")
	}
	leaf := cs.PeerCertificates[0]
	c := d.ConnectorByCert(certSHA(leaf.Raw))
	if c == nil || c.DeviceID != leaf.Subject.CommonName {
		return errors.New("connector certificate is not listed")
	}
	return nil
}

// ServeDevices accepts device tunnels on l until ctx ends.
func (s *Server) ServeDevices(ctx context.Context, l net.Listener) error {
	s.init()
	cfg, err := s.tlsConfig(s.verifyDevice)
	if err != nil {
		return err
	}
	edge := newEdgeListener(l, s.lim.MaxDeviceConns, s.lim.PerIPConns, s.lim.PerIPHandshakeRate, s.lim.PerIPBurst, s.now)
	s.edgeDev.Store(edge)
	srv := &http.Server{
		Handler:           http.HandlerFunc(s.serveDevice),
		TLSConfig:         cfg,
		ReadHeaderTimeout: s.lim.HandshakeTimeout,
		IdleTimeout:       s.lim.IdleTimeout,
		MaxHeaderBytes:    16 << 10,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: s.lim.PerDeviceStreams,
			SendPingTimeout:      30 * time.Second,
			PingTimeout:          15 * time.Second,
		},
		ErrorLog:    slog.NewLogLogger(s.log().Handler(), slog.LevelDebug),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err = srv.Serve(tls.NewListener(edge, cfg))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ServeHealth serves GET /healthz (JSON) on l. The caller must bind l to
// loopback (cmd/accessbroker refuses anything else): nothing about the
// broker is served on a public listener.
func (s *Server) ServeHealth(ctx context.Context, l net.Listener) error {
	s.init()
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" || r.Method != http.MethodGet {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			d := s.doc.Load()
			body := map[string]interface{}{"broker_id": s.BrokerID, "stats": s.TakeStats(), "policy_stale": d.Stale(s.now())}
			if d != nil {
				body["policy_version"] = d.Doc.Version
			}
			w.Header().Set("Content-Type", "application/json")
			if d.Stale(s.now()) {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			_ = json.NewEncoder(w).Encode(body)
		}),
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err := srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// serveDevice handles POST /v1/tunnel; nothing else exists.
func (s *Server) serveDevice(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != accesspolicy.TunnelPath || r.Method != http.MethodPost || r.ProtoMajor != 2 || r.TLS == nil ||
		len(r.TLS.PeerCertificates) == 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	app, target, ticket := r.Header.Get(accesspolicy.HeaderApp), r.Header.Get(accesspolicy.HeaderTarget), r.Header.Get(accesspolicy.HeaderTicket)
	if len(app) > 64 || len(target) > 300 || len(ticket) > 512 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	host, port, err := accesspolicy.SplitTarget(target)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	started := s.now()
	req := accesspolicy.Request{
		DeviceID: leaf.Subject.CommonName, CertSHA256: certSHA(leaf.Raw), AppID: app, Host: host, Port: port,
		GatewayID: s.BrokerID, Ticket: ticket,
	}
	ev := &connEvent{req: req, started: started, peer: r.RemoteAddr, connID: fmt.Sprintf("%s-%d", s.connPrefx, s.nextConn.Add(1))}
	deny := func(code int, header, reason string) {
		w.Header().Set(header, reason)
		w.WriteHeader(code)
		s.emit(ev, 0, 0)
	}
	if !s.devRate.allow(req.DeviceID, started) {
		ev.decision = accesspolicy.Decision{Reason: ztawire.ReasonRateLimited, AppID: app}
		s.count(func(x *Stats) { x.RateLimited++; x.Denied++ })
		deny(http.StatusTooManyRequests, accesspolicy.HeaderDeny, ztawire.ReasonRateLimited)
		return
	}
	d := s.doc.Load()
	var dec accesspolicy.Decision
	if d.Stale(started) {
		dec = accesspolicy.Decision{Reason: accesspolicy.ReasonPolicyStale, AppID: app}
	} else {
		dec = d.Policy.Decide(req, started)
	}
	ev.decision = dec
	if dec.RuleID != "" {
		w.Header().Set(accesspolicy.HeaderRule, dec.RuleID)
	}
	if !dec.Allow {
		code := http.StatusForbidden
		if dec.Reason == accesspolicy.ReasonPolicyStale {
			code = http.StatusServiceUnavailable
		}
		s.count(func(x *Stats) { x.Denied++ })
		deny(code, accesspolicy.HeaderDeny, dec.Reason)
		return
	}

	// Allowed: pair with a connector that serves the app.
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), upCounterKey{}, &ev.up))
	defer cancel()
	resp, l, err := s.openUpstream(ctx, d, dec.AppID, req, r.Body, ev.connID)
	if err != nil {
		reason := ztawire.ReasonConnectorUnavailable
		var ue *upstreamError
		if errors.As(err, &ue) {
			reason = ue.reason
		}
		ev.decision.Allow, ev.decision.Reason, ev.err = false, reason, err.Error()
		if l != nil {
			ev.connector = l.connectorID
		}
		var de *upstreamDeny
		if errors.As(err, &de) {
			// The connector's own check refused it (not_an_app, policy_stale).
			ev.decision.Reason, ev.err = de.reason, ""
			s.count(func(x *Stats) { x.Denied++ })
			deny(http.StatusForbidden, accesspolicy.HeaderDeny, de.reason)
			return
		}
		s.count(func(x *Stats) { x.Errors++ })
		deny(http.StatusBadGateway, accesspolicy.HeaderError, reason)
		return
	}
	defer resp.Body.Close()
	defer l.inflight.Add(-1)
	ev.connector = l.connectorID
	setup := s.now().Sub(started)
	ev.setupMs = setup.Milliseconds()
	st := &stream{req: req, connector: l.connectorID, cancel: cancel}
	s.mu.Lock()
	s.active[st] = struct{}{}
	s.stats.Allowed++
	if len(s.stats.setups) >= 4096 {
		s.stats.setups = s.stats.setups[2048:]
	}
	s.stats.setups = append(s.stats.setups, ev.setupMs)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.active, st)
		s.mu.Unlock()
	}()
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	buf := make([]byte, 32<<10)
	var down int64
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			_ = rc.Flush()
			down += int64(n)
		}
		if rerr != nil {
			break
		}
	}
	up := ev.up.Load()
	s.count(func(x *Stats) { x.BytesUp += up; x.BytesDown += down })
	if why, _ := st.reason.Load().(string); why != "" {
		ev.revoked = why
		s.count(func(x *Stats) { x.Revoked++ })
		s.emit(ev, up, down)
		panic(http.ErrAbortHandler) // RST_STREAM to the device
	}
	s.emit(ev, up, down)
}

// upstreamError is a failure to get a stream through a connector.
type upstreamError struct {
	reason string
	err    error
}

func (e *upstreamError) Error() string { return e.reason + ": " + e.err.Error() }

// upstreamDeny is the connector's own refusal.
type upstreamDeny struct{ reason string }

func (e *upstreamDeny) Error() string { return "connector refused: " + e.reason }

// openUpstream opens a stream to a connector serving app, trying the next
// live link only when a link failed before the connector answered.
func (s *Server) openUpstream(ctx context.Context, d *ztawire.Broker, app string, req accesspolicy.Request,
	body io.Reader, connID string) (*http.Response, *link, error) {
	cands := s.candidates(d, app)
	if len(cands) == 0 {
		return nil, nil, &upstreamError{ztawire.ReasonConnectorUnavailable, errors.New("no live connector serves app " + app)}
	}
	target := net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port)))
	var last error = errors.New("no link answered")
	for _, l := range cands {
		l.inflight.Add(1)
		resp, answered, err := l.open(ctx, app, target, connID, body, s.lim.ConnectorAnswerTimeout)
		if err == nil {
			switch resp.StatusCode {
			case http.StatusOK:
				return resp, l, nil
			case http.StatusForbidden:
				reason := resp.Header.Get(accesspolicy.HeaderDeny)
				resp.Body.Close()
				l.inflight.Add(-1)
				if reason == "" {
					reason = "connector_refused"
				}
				return nil, l, &upstreamDeny{reason}
			default:
				reason := resp.Header.Get(accesspolicy.HeaderError)
				resp.Body.Close()
				l.inflight.Add(-1)
				if reason == "" {
					reason = "connector_http_" + strconv.Itoa(resp.StatusCode)
				}
				return nil, l, &upstreamError{reason, fmt.Errorf("connector %s answered %d", l.connectorID, resp.StatusCode)}
			}
		}
		l.inflight.Add(-1)
		if answered || ctx.Err() != nil {
			return nil, l, &upstreamError{accesspolicy.ReasonDialFailed, err}
		}
		last = err
		s.log().Warn("connector link failed before answering; trying the next", "connector", l.connectorID, "error", err.Error())
	}
	return nil, nil, &upstreamError{ztawire.ReasonConnectorUnavailable, last}
}

// candidates lists live links of connectors serving app, fewest open
// streams first.
func (s *Server) candidates(d *ztawire.Broker, app string) []*link {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*link
	for id, ls := range s.links {
		c := d.Connector(id)
		if c == nil || !c.Serves(app) {
			continue
		}
		for _, l := range ls {
			if !l.dead.Load() && l.inflight.Load() < int64(s.lim.PerLinkStreams) {
				out = append(out, l)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].inflight.Load() < out[j].inflight.Load() })
	return out
}

type connEvent struct {
	req       accesspolicy.Request
	decision  accesspolicy.Decision
	started   time.Time
	peer      string
	err       string
	revoked   string
	connector string
	connID    string
	setupMs   int64
	up        atomic.Int64
}

func (s *Server) emit(ev *connEvent, up, down int64) {
	now := s.now()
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
	appID := ev.decision.AppID
	if appID == "" {
		appID = ev.req.AppID
	}
	target := net.JoinHostPort(ev.req.Host, strconv.Itoa(int(ev.req.Port)))
	user := ev.decision.User
	logAttrs := []any{"event", "access_attempt", "decision", decision, "reason", reason, "device", ev.req.DeviceID,
		"user", user, "mfa", ev.decision.MFA, "app", appID, "target", target, "connector", ev.connector, "connection", ev.connID,
		"setup_ms", ev.setupMs}
	if ev.revoked != "" {
		logAttrs = append(logAttrs, "revoked_reason", ev.revoked)
	}
	s.log().Info("access", logAttrs...)
	if s.Emit == nil {
		return
	}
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
	raw := map[string]interface{}{
		"decision": decision, "reason": reason, "decided_by": "broker", "broker_id": s.BrokerID,
		"client_device_id": ev.req.DeviceID, "client_cert_sha256": ev.req.CertSHA256, "app_id": appID, "target": target,
		"broker_connection": ev.connID,
	}
	if ev.decision.RuleID != "" {
		raw["rule_id"] = ev.decision.RuleID
	}
	if user != "" {
		raw["user"], raw["mfa"], raw["ticket"] = user, ev.decision.MFA, ev.decision.TicketRef
	} else if ev.req.Ticket != "" {
		raw["ticket"] = "not_live"
	}
	if ev.connector != "" {
		raw["connector_id"] = ev.connector
	}
	if ev.err != "" {
		raw["error"] = ev.err
	}
	if ev.revoked != "" {
		raw["revoked_reason"] = ev.revoked
	}
	if d := s.doc.Load(); d != nil {
		raw["policy_version"] = d.Doc.Version
	}
	if decision == "allow" || decision == "revoke" {
		raw["bytes_up"], raw["bytes_down"] = up, down
		raw["duration_ms"] = now.Sub(ev.started).Milliseconds()
		raw["setup_ms"] = ev.setupMs
	}
	s.Emit(events.Event{
		ID: events.NewID(now), Type: events.AccessConnection, Severity: sev, OccurredAt: now.UTC(),
		DeviceID: s.DeviceID, Hostname: s.Hostname, Module: Module, Network: nw, ResponseStatus: status, Raw: raw,
	})
}
