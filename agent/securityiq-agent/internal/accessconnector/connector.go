// Package accessconnector is the SecurityIQ app connector (decision 17
// item 6, docs/agent/ZTA-BROKER.md section 5). It sits beside internal
// applications and listens on nothing: it keeps outbound mutual-TLS links
// to the access brokers its signed configuration lists, and on each link
// serves HTTP/2 streams the broker opens (reversed roles: the connector is
// the HTTP/2 server on a TLS connection it dialled). Each stream names an
// app and a target; the connector dials it only when the target is inside
// that app of its own signed configuration. cmd/accessconnector wires it to
// the control plane.
package accessconnector

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/ztawire"
)

// Module is the module name on the connector's own events.
const Module = "accessconnector"

// Resolver resolves app host names (net.DefaultResolver in production).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialBroker opens a TLS 1.3 h2 connection to a broker with the
// connector's client certificate, trusting only ep.CertificatePEM.
type DialBroker func(ctx context.Context, ep ztawire.BrokerEndpoint) (*tls.Conn, error)

// Connector is one app connector.
type Connector struct {
	ID       string
	DeviceID string
	Hostname string
	Dial     DialBroker
	Resolver Resolver
	Log      *slog.Logger
	Emit     func(events.Event)
	// LinksPerBroker is how many links to keep to each broker (1-4, default 1).
	LinksPerBroker int
	// DialTimeout bounds the connection to an app target (default 10 s).
	DialTimeout time.Duration
	// Backoff bounds (defaults 1 s and 60 s).
	MinBackoff, MaxBackoff time.Duration
	Now                    func() time.Time

	cfg     atomic.Pointer[ztawire.Connector]
	mu      sync.Mutex
	links   map[string]*linkSet // by broker id
	active  map[*stream]struct{}
	stats   Stats
	running context.Context
}

// Stats are reported with every session poll.
type Stats struct {
	Allowed   int64 `json:"allowed"`
	Refused   int64 `json:"refused"`
	Errors    int64 `json:"errors"`
	Revoked   int64 `json:"revoked"`
	Active    int64 `json:"active"`
	BytesUp   int64 `json:"bytes_up"`
	BytesDown int64 `json:"bytes_down"`
}

// LinkHealth is the state of the links to one broker.
type LinkHealth struct {
	BrokerID  string    `json:"broker_id"`
	State     string    `json:"state"` // connected | connecting | backoff
	Links     int       `json:"links"`
	Since     time.Time `json:"since"`
	LastError string    `json:"last_error,omitempty"`
	Connects  int64     `json:"connects"`
}

// Health is what the connector reports.
type Health struct {
	ConfigVersion string       `json:"config_version"`
	ConfigStale   bool         `json:"config_stale"`
	Brokers       []LinkHealth `json:"brokers"`
	Stats         Stats        `json:"stats"`
}

type linkSet struct {
	ep     ztawire.BrokerEndpoint
	cancel context.CancelFunc
	mu     sync.Mutex
	up     int
	state  string
	since  time.Time
	err    string
	conns  int64
}

type stream struct {
	app, host string
	port      uint16
	cancel    context.CancelFunc
	reason    atomic.Value
}

func (c *Connector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Connector) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

// Config returns the configuration in force (nil before the first one).
func (c *Connector) Config() *ztawire.Connector { return c.cfg.Load() }

// SetConfig installs a verified configuration, closes open streams it no
// longer allows and reconciles the broker links.
func (c *Connector) SetConfig(cfg *ztawire.Connector) {
	c.cfg.Store(cfg)
	c.Recheck()
	c.reconcile()
}

// Recheck closes open streams the configuration in force no longer allows
// (all of them once it has expired).
func (c *Connector) Recheck() {
	cfg := c.cfg.Load()
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for st := range c.active {
		if cfg.Stale(now) {
			st.reason.Store(accesspolicy.ReasonPolicyStale)
			st.cancel()
		} else if _, ok := cfg.Allows(st.app, st.host, st.port); !ok {
			st.reason.Store(accesspolicy.ReasonNotAnApp)
			st.cancel()
		}
	}
}

// Run keeps the broker links until ctx ends.
func (c *Connector) Run(ctx context.Context) {
	c.mu.Lock()
	c.running = ctx
	if c.links == nil {
		c.links = map[string]*linkSet{}
	}
	if c.active == nil {
		c.active = map[*stream]struct{}{}
	}
	c.mu.Unlock()
	c.reconcile()
	<-ctx.Done()
	c.mu.Lock()
	for id, ls := range c.links {
		ls.cancel()
		delete(c.links, id)
	}
	c.mu.Unlock()
}

// reconcile starts links to new brokers and stops links to removed or
// changed ones. A stale configuration keeps no links.
func (c *Connector) reconcile() {
	cfg := c.cfg.Load()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running == nil {
		return
	}
	want := map[string]ztawire.BrokerEndpoint{}
	if !cfg.Stale(c.now()) {
		for _, b := range cfg.Doc.Brokers {
			want[b.ID] = b
		}
	}
	for id, ls := range c.links {
		if ep, ok := want[id]; !ok || ep != ls.ep {
			ls.cancel()
			delete(c.links, id)
		}
	}
	n := c.LinksPerBroker
	if n < 1 || n > 4 {
		n = 1
	}
	for id, ep := range want {
		if c.links[id] != nil {
			continue
		}
		ctx, cancel := context.WithCancel(c.running)
		ls := &linkSet{ep: ep, cancel: cancel, state: "connecting", since: c.now()}
		c.links[id] = ls
		for i := 0; i < n; i++ {
			go c.linkLoop(ctx, ls)
		}
	}
}

// linkLoop keeps one link to a broker: dial, serve until it drops, back
// off (exponential with jitter), repeat.
func (c *Connector) linkLoop(ctx context.Context, ls *linkSet) {
	minB, maxB := c.MinBackoff, c.MaxBackoff
	if minB <= 0 {
		minB = time.Second
	}
	if maxB <= 0 {
		maxB = time.Minute
	}
	wait := minB
	for ctx.Err() == nil {
		conn, err := c.Dial(ctx, ls.ep)
		if err != nil {
			ls.set(c.now(), "backoff", err.Error(), 0)
			c.log().Warn("broker link failed", "broker", ls.ep.ID, "address", ls.ep.Address, "error", err.Error(), "retry_in", wait.String())
		} else {
			wait = minB
			ls.set(c.now(), "connected", "", +1)
			c.log().Info("broker link up", "broker", ls.ep.ID, "address", ls.ep.Address)
			err = c.serveLink(ctx, conn)
			ls.set(c.now(), "backoff", errString(err), -1)
			c.log().Warn("broker link down", "broker", ls.ep.ID, "error", errString(err))
		}
		// Jitter: 50-100% of the wait, so a broker restart does not get every connector at once.
		d := wait/2 + time.Duration(rand.Int64N(int64(wait/2)+1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
		wait = min(wait*2, maxB)
	}
}

func errString(err error) string {
	if err == nil {
		return "closed"
	}
	return err.Error()
}

func (ls *linkSet) set(now time.Time, state, err string, delta int) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.up += delta
	if delta > 0 {
		ls.conns++
	}
	st := state
	if ls.up > 0 {
		st = "connected"
	}
	if st != ls.state {
		ls.since = now
	}
	ls.state = st
	if err != "" {
		ls.err = err
	}
}

// serveLink runs the HTTP/2 server side on a connection the connector
// dialled, until the connection closes or ctx ends.
func (c *Connector) serveLink(ctx context.Context, conn *tls.Conn) error {
	l := newOneConnListener(conn)
	srv := &http.Server{
		Handler:           c,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    16 << 10,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: 1000,
			SendPingTimeout:      15 * time.Second,
			PingTimeout:          15 * time.Second,
		},
		ConnState:   l.connState,
		ErrorLog:    slog.NewLogLogger(c.log().Handler(), slog.LevelDebug),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = srv.Serve(l)
	<-l.done
	conn.Close()
	return errors.New("link closed")
}

// ServeHTTP handles POST /v1/connect from a broker.
func (c *Connector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != ztawire.ConnectPath || r.Method != http.MethodPost || r.ProtoMajor != 2 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	app := r.Header.Get(accesspolicy.HeaderApp)
	target := r.Header.Get(accesspolicy.HeaderTarget)
	connID := r.Header.Get(accesspolicy.HeaderConnID)
	if len(app) > 64 || len(target) > 300 || len(connID) > 64 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	cfg := c.cfg.Load()
	ev := &connEvent{app: app, target: target, connID: connID, started: c.now()}
	if cfg.Stale(c.now()) {
		w.Header().Set(accesspolicy.HeaderDeny, accesspolicy.ReasonPolicyStale)
		w.WriteHeader(http.StatusForbidden)
		c.count(func(s *Stats) { s.Refused++ })
		ev.reason = accesspolicy.ReasonPolicyStale
		c.emit(ev)
		return
	}
	host, port, err := accesspolicy.SplitTarget(target)
	var m *accesspolicy.Matcher
	ok := false
	if err == nil {
		m, ok = cfg.Allows(app, host, port)
	}
	if !ok {
		// Not inside an app this connector was signed for: no dial, ever.
		w.Header().Set(accesspolicy.HeaderDeny, accesspolicy.ReasonNotAnApp)
		w.WriteHeader(http.StatusForbidden)
		c.count(func(s *Stats) { s.Refused++ })
		ev.reason = accesspolicy.ReasonNotAnApp
		c.log().Warn("refused a target outside the signed configuration", "app", app, "target", target, "connection", connID)
		c.emit(ev)
		return
	}
	tc, reason, err := c.dial(r.Context(), m, host, port)
	if err != nil {
		w.Header().Set(accesspolicy.HeaderError, reason)
		w.WriteHeader(http.StatusBadGateway)
		c.count(func(s *Stats) { s.Errors++ })
		ev.reason, ev.err = reason, err.Error()
		c.emit(ev)
		return
	}
	defer tc.Close()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	st := &stream{app: app, host: host, port: port, cancel: cancel}
	c.mu.Lock()
	if c.active == nil {
		c.active = map[*stream]struct{}{}
	}
	c.active[st] = struct{}{}
	c.stats.Allowed++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.active, st)
		c.mu.Unlock()
	}()
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	var up, down atomic.Int64
	go func() {
		n, _ := io.Copy(tc, r.Body)
		up.Add(n)
		if t, ok := tc.(*net.TCPConn); ok {
			_ = t.CloseWrite()
		}
	}()
	go func() {
		<-ctx.Done()
		tc.Close()
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := tc.Read(buf)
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
	c.count(func(s *Stats) { s.BytesUp += up.Load(); s.BytesDown += down.Load() })
	if why, _ := st.reason.Load().(string); why != "" {
		c.count(func(s *Stats) { s.Revoked++ })
		panic(http.ErrAbortHandler) // RST_STREAM towards the broker
	}
}

// dial resolves and connects. Names never reach loopback, link-local,
// unspecified or multicast addresses; for an app made only of IP and CIDR
// entries a name is refused (it cannot match one anyway).
func (c *Connector) dial(ctx context.Context, m *accesspolicy.Matcher, host string, port uint16) (net.Conn, string, error) {
	timeout := c.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a.Unmap()}
	} else {
		res := c.Resolver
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
			return nil, accesspolicy.ReasonBlockedTarget, errors.New(host + " resolves only to addresses the connector never dials")
		}
	}
	var d net.Dialer
	var last error
	for _, a := range addrs {
		conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(a, port).String())
		if err == nil {
			return conn, "", nil
		}
		last = err
	}
	return nil, accesspolicy.ReasonDialFailed, last
}

func (c *Connector) count(f func(*Stats)) {
	c.mu.Lock()
	f(&c.stats)
	c.mu.Unlock()
}

// Health reports the configuration, the broker links and the counters.
func (c *Connector) Health() Health {
	cfg := c.cfg.Load()
	h := Health{ConfigStale: cfg.Stale(c.now())}
	if cfg != nil {
		h.ConfigVersion = cfg.Doc.Version
	}
	c.mu.Lock()
	h.Stats = c.stats
	h.Stats.Active = int64(len(c.active))
	for _, ls := range c.links {
		ls.mu.Lock()
		h.Brokers = append(h.Brokers, LinkHealth{BrokerID: ls.ep.ID, State: ls.state, Links: ls.up, Since: ls.since.UTC(),
			LastError: ls.err, Connects: ls.conns})
		ls.mu.Unlock()
	}
	c.mu.Unlock()
	return h
}

// LiveLinks is the number of connected broker links.
func (c *Connector) LiveLinks() int {
	n := 0
	for _, b := range c.Health().Brokers {
		n += b.Links
	}
	return n
}

type connEvent struct {
	app, target, connID string
	reason, err         string
	started             time.Time
}

// emit records refusals and dial errors (the broker's event is the
// authoritative record of every attempt; the connector's is the check
// from inside the network that a broker never got more than it was signed for).
func (c *Connector) emit(ev *connEvent) {
	if c.Emit == nil {
		return
	}
	now := c.now()
	nw := &events.Network{Protocol: "tcp", Direction: "outbound"}
	if h, p, err := net.SplitHostPort(ev.target); err == nil {
		if a, err := netip.ParseAddr(h); err == nil {
			nw.DstIP = a.String()
		} else if accesspolicy.ValidHostName(accesspolicy.NormaliseHost(h)) {
			nw.Domain = accesspolicy.NormaliseHost(h)
		}
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
			nw.DstPort = n
		}
	}
	sev, status, decision := events.SevMedium, events.RespBlocked, "deny"
	if ev.err != "" {
		sev, status, decision = events.SevLow, events.RespFailed, "error"
	}
	raw := map[string]interface{}{
		"decision": decision, "reason": ev.reason, "decided_by": "connector", "connector_id": c.ID,
		"app_id": ev.app, "target": ev.target, "broker_connection": ev.connID,
	}
	if ev.err != "" {
		raw["error"] = ev.err
	}
	if cfg := c.cfg.Load(); cfg != nil {
		raw["config_version"] = cfg.Doc.Version
	}
	c.Emit(events.Event{
		ID: events.NewID(now), Type: events.AccessConnection, Severity: sev, OccurredAt: now.UTC(),
		DeviceID: c.DeviceID, Hostname: c.Hostname, Module: Module, Network: nw, ResponseStatus: status, Raw: raw,
	})
}

// oneConnListener hands http.Server exactly one connection (the
// *tls.Conn itself: the server only switches to HTTP/2 for a *tls.Conn),
// then blocks until the server reports it closed.
type oneConnListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
	shut sync.Once
}

func newOneConnListener(c *tls.Conn) *oneConnListener {
	return &oneConnListener{conn: c, done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// connState is the server's ConnState hook: closed ends the link.
func (l *oneConnListener) connState(_ net.Conn, s http.ConnState) {
	if s == http.StateClosed || s == http.StateHijacked {
		l.shut.Do(func() { close(l.done) })
	}
}
