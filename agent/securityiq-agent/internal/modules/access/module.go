// Package access is the agent's private-access module (decision 14,
// replacing the Zscaler ZPA client; docs/agent/ZTNA-SWG-DESIGN.md section
// 4). It exposes the approved internal apps through user-mode listeners on
// loopback only (an HTTP proxy with CONNECT and a PAC file, a SOCKS5
// proxy, and per-app forwards) and carries every connection as one HTTP/2
// stream of an mTLS connection to a SecurityIQ access gateway, which
// decides per connection from signed policy.
//
// No driver, no TUN device, no system setting is changed: the system proxy
// is pointed at the PAC URL by MDM or GPO.
package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name.
const Name = "access"

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
)

// Module is the access module.
type Module struct {
	mu        sync.Mutex
	rt        module.Runtime
	ctx       context.Context
	cfg       *compiled
	clients   map[string]*gatewayClient
	listeners []net.Listener
	httpAddr  string // actual address of the HTTP listener (PAC)
	socksAddr string
	health    module.Health
	started   bool
	conns     sync.WaitGroup
	open      map[*tunnelConn]struct{}
	dedupe    map[string]time.Time
	now       func() time.Time
	signin    signInState // lane idp: the user's access ticket (memory only)
}

// New returns the module, disabled until policy enables it.
func New() *Module {
	c, _ := parseConfig(nil)
	return &Module{cfg: c, clients: map[string]*gatewayClient{}, open: map[*tunnelConn]struct{}{},
		dedupe: map[string]time.Time{}, now: time.Now, signin: signInState{pending: map[string]pendingSignIn{}},
		health: module.Health{State: module.Disabled, Detail: "no access policy", Since: time.Now()}}
}

func (m *Module) Name() string     { return Name }
func (m *Module) Supported() error { return nil }

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *Module) setHealth(s module.HealthState, detail string) {
	if m.health.State != s || m.health.Detail != detail {
		m.health = module.Health{State: s, Detail: detail, Since: time.Now()}
	}
}

// Start opens the listeners when the policy enables the module.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rt, m.ctx, m.started = rt, ctx, true
	m.reconfigureLocked()
	return nil
}

// Stop closes the listeners and every open tunnel.
func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	m.started = false
	m.closeListenersLocked()
	for c := range m.open {
		c.Close()
	}
	for _, g := range m.clients {
		g.close()
	}
	m.mu.Unlock()
	done := make(chan struct{})
	go func() { m.conns.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
	}
	return nil
}

// ApplyPolicy takes the `access` section. An invalid section is refused
// whole and the previous one stays in force.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	c, err := parseConfig(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = c
	if m.started {
		m.reconfigureLocked()
	}
	return nil
}

// Addresses returns the bound HTTP and SOCKS listener addresses (tests).
func (m *Module) Addresses() (httpAddr, socksAddr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.httpAddr, m.socksAddr
}

func (m *Module) closeListenersLocked() {
	for _, l := range m.listeners {
		l.Close()
	}
	m.listeners, m.httpAddr, m.socksAddr = nil, "", ""
}

func (m *Module) reconfigureLocked() {
	m.closeListenersLocked()
	for _, g := range m.clients {
		g.close()
	}
	m.clients = map[string]*gatewayClient{}
	if !m.cfg.cfg.Enabled {
		m.setHealth(module.Disabled, "disabled by policy")
		return
	}
	dialer, ok := m.rt.(module.GatewayDialer)
	if !ok {
		m.setHealth(module.Failed, "the agent runtime cannot dial gateways")
		return
	}
	for id, g := range m.cfg.gateways {
		m.clients[id] = newGatewayClient(g, dialer)
	}
	var problems []string
	listen := func(addr string, serve func(net.Listener)) string {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			problems = append(problems, err.Error())
			return ""
		}
		m.listeners = append(m.listeners, l)
		go serve(l)
		return l.Addr().String()
	}
	m.httpAddr = listen(m.cfg.cfg.HTTPListen, m.serveHTTP)
	m.socksAddr = listen(m.cfg.cfg.SOCKSListen, m.serveSOCKS)
	for _, f := range m.cfg.cfg.Forwards {
		f := f
		listen(f.Listen, func(l net.Listener) { m.serveForward(l, f) })
	}
	switch {
	case len(problems) > 0:
		m.setHealth(module.Degraded, "listen: "+problems[0])
	case len(m.cfg.apps) == 0:
		m.setHealth(module.Healthy, "enabled; no apps in policy")
	default:
		m.setHealth(module.Healthy, fmt.Sprintf("%d apps via %d gateways; PAC http://%s/proxy.pac", len(m.cfg.apps), len(m.cfg.gateways), m.httpAddr))
	}
}

// connInfo describes one application connection, for its event.
type connInfo struct {
	frontEnd string // socks | connect | http | forward
	app      string
	gateway  string
	host     string
	port     uint16
	reason   string
	rule     string
	by       string
	started  time.Time
}

// dial opens a tunnel for host:port (app id optional). It applies the local
// checks first: the target must be an app, and the device must not be
// isolated.
func (m *Module) dial(ctx context.Context, info *connInfo) (*tunnelConn, error) {
	m.mu.Lock()
	cfg, rt := m.cfg, m.rt
	clients := m.clients
	m.mu.Unlock()
	info.started = m.now()
	info.by = "agent"
	if !cfg.cfg.Enabled {
		info.reason = "disabled"
		return nil, &denyError{reason: "disabled", by: "agent"}
	}
	app := cfg.appFor(info.app, info.host, info.port)
	if app == nil {
		info.reason = accesspolicy.ReasonNotAnApp
		return nil, &denyError{reason: info.reason, by: "agent"}
	}
	info.app = app.App.ID
	if iv, ok := rt.(module.IsolationView); ok {
		if s := iv.CurrentIsolation(); s != nil && s.Isolated {
			info.reason = accesspolicy.ReasonIsolated
			return nil, &denyError{reason: info.reason, by: "agent"}
		}
	}
	var lastErr error = &dialError{accesspolicy.ReasonGatewayDown, errors.New("no gateway serves this app")}
	for _, gw := range cfg.gatewaysFor(app) {
		gc := clients[gw.ID]
		if gc == nil {
			continue
		}
		info.gateway = gw.ID
		tc, rule, err := gc.open(ctx, app.App.ID, info.host, info.port, cfg.connectTimeout, m.currentTicket())
		info.rule = rule
		if err == nil {
			info.reason, info.by = accesspolicy.ReasonAllowed, gw.decider()
			m.mu.Lock()
			if m.health.State == module.Degraded {
				m.setHealth(module.Healthy, "gateway reachable again")
			}
			m.open[tc] = struct{}{}
			m.mu.Unlock()
			return tc, nil
		}
		var de *denyError
		if errors.As(err, &de) {
			info.reason, info.by = de.reason, gw.decider()
			return nil, err // a decision: do not ask another gateway
		}
		lastErr = err
		var dl *dialError
		if errors.As(err, &dl) && dl.reason == accesspolicy.ReasonGatewayDown {
			m.mu.Lock()
			m.setHealth(module.Degraded, "gateway "+gw.ID+": "+dl.err.Error())
			m.mu.Unlock()
			continue
		}
		break // the gateway answered (target unreachable): no failover
	}
	var dl *dialError
	if errors.As(lastErr, &dl) {
		info.reason = dl.reason
	} else {
		info.reason = accesspolicy.ReasonGatewayDown
	}
	return nil, lastErr
}

// splice copies both ways until the app closes or the client is done, then
// emits the connection event.
func (m *Module) splice(client net.Conn, tc *tunnelConn, info *connInfo) {
	m.conns.Add(1)
	defer m.conns.Done()
	up := make(chan struct{})
	go func() {
		_, _ = io.Copy(tc, client)
		_ = tc.CloseWrite() // client half-close → END_STREAM
		close(up)
	}()
	_, _ = io.Copy(client, tc)
	if cw, ok := client.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	select {
	case <-up:
	case <-time.After(2 * time.Second):
	}
	client.Close()
	tc.Close()
	<-up
	m.mu.Lock()
	delete(m.open, tc)
	m.mu.Unlock()
	m.emit(info, tc.up.Load(), tc.down.Load())
}

// emit sends access_connection. Refusals are deduplicated per target and
// reason for 10 seconds so a retrying client cannot flood the queue.
func (m *Module) emit(info *connInfo, up, down int64) {
	m.mu.Lock()
	rt := m.rt
	allowed := info.reason == accesspolicy.ReasonAllowed
	if !allowed {
		key := info.by + "|" + info.reason + "|" + info.host + "|" + strconv.Itoa(int(info.port))
		now := m.now()
		if t, ok := m.dedupe[key]; ok && now.Sub(t) < 10*time.Second {
			m.mu.Unlock()
			return
		}
		m.dedupe[key] = now
		if len(m.dedupe) > 4096 {
			for k, t := range m.dedupe {
				if now.Sub(t) > 10*time.Second {
					delete(m.dedupe, k)
				}
			}
		}
	}
	m.mu.Unlock()
	if rt == nil {
		return
	}
	nw := &events.Network{Protocol: "tcp", Direction: "outbound", DstPort: int(info.port)}
	if a, err := netip.ParseAddr(info.host); err == nil {
		nw.DstIP = a.String()
	} else {
		nw.Domain = info.host
	}
	sev, status, decision := events.SevInfo, events.RespAllowed, "allow"
	if !allowed {
		sev, status, decision = events.SevLow, events.RespBlocked, "deny"
		if info.reason == accesspolicy.ReasonIsolated || info.reason == accesspolicy.ReasonUnknownDevice {
			sev = events.SevMedium
		}
		if info.reason == accesspolicy.ReasonGatewayDown || info.reason == accesspolicy.ReasonDialFailed {
			decision, status = "error", events.RespFailed
		}
	}
	raw := map[string]interface{}{
		"decision": decision, "reason": info.reason, "decided_by": info.by, "front_end": info.frontEnd,
		"app_id": info.app, "gateway_id": info.gateway, "target": net.JoinHostPort(info.host, strconv.Itoa(int(info.port))),
	}
	if info.rule != "" {
		raw["rule_id"] = info.rule
	}
	if allowed {
		raw["bytes_up"], raw["bytes_down"] = up, down
		raw["duration_ms"] = m.now().Sub(info.started).Milliseconds()
	}
	_ = rt.Emit(events.Event{Type: events.AccessConnection, Severity: sev, OccurredAt: m.now().UTC(),
		Network: nw, ResponseStatus: status, Raw: raw})
}
