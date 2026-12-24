package accessbroker

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/accessconnector"
	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/accesstest"
	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/modules/access"
	"github.com/securityiq/agent/internal/ztawire"
)

const (
	ticketMFA   = "siqt1.ticket-with-mfa"
	ticketNoMFA = "siqt1.ticket-without-mfa"
	ticketOther = "siqt1.ticket-other-user"
)

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// world: one device, one broker, connectors, and two internal apps on
// loopback (HTTP and a TCP echo) that only connectors dial.
type world struct {
	t          *testing.T
	ca         *accesstest.CA
	dev        *accesstest.Device
	brokerCert *accesstest.Gateway
	broker     *Server
	devAddr    string
	connAddr   string
	stopBroker context.CancelFunc
	conns      map[string]*accessconnector.Connector
	connDevs   map[string]*accesstest.Device
	connStop   map[string]context.CancelFunc
	webPort    uint16
	echoPort   uint16
	mu         sync.Mutex
	evs        []events.Event
	connEvs    []events.Event
	mutate     func(*ztawire.BrokerDocument)
	limits     Limits
}

func port(t *testing.T, addr string) uint16 {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return ap.Port()
}

func newWorld(t *testing.T, limits Limits, connectors ...string) *world {
	t.Helper()
	w := &world{t: t, ca: accesstest.NewCA(), conns: map[string]*accessconnector.Connector{}, connDevs: map[string]*accesstest.Device{},
		connStop: map[string]context.CancelFunc{}, limits: limits}
	w.dev = w.ca.Device("DEV-0123456789ABCDEF")
	w.brokerCert = accesstest.NewGateway("broker.test", "127.0.0.1")
	web := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(rw, "hello from the internal app %s", r.URL.Path)
	}))
	t.Cleanup(web.Close)
	w.webPort = port(t, web.Listener.Addr().String())
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	w.echoPort = port(t, echo.Addr().String())
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()
	dl, _ := net.Listen("tcp", "127.0.0.1:0")
	cl, _ := net.Listen("tcp", "127.0.0.1:0")
	w.devAddr, w.connAddr = dl.Addr().String(), cl.Addr().String()
	for _, id := range connectors {
		w.connDevs[id] = w.ca.Device("DEV-CONN-" + strings.ToUpper(id))
	}
	w.startBroker(dl, cl)
	for _, id := range connectors {
		w.startConnector(id)
	}
	w.waitLinks(len(connectors))
	return w
}

func (w *world) startBroker(dl, cl net.Listener) {
	pool := x509.NewCertPool()
	pool.AddCert(w.ca.Cert)
	w.broker = &Server{BrokerID: "brk-1", DeviceID: "DEV-BROKER0000000000", Hostname: "broker", Certificate: w.brokerCert.TLSCert,
		ClientCAs: pool, Limits: w.limits, Log: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Emit: func(e events.Event) {
			if err := e.Validate(); err != nil {
				w.t.Errorf("broker emitted an invalid event: %v", err)
			}
			w.mu.Lock()
			w.evs = append(w.evs, e)
			w.mu.Unlock()
		}}
	w.setDoc(w.mutate)
	ctx, cancel := context.WithCancel(context.Background())
	w.stopBroker = cancel
	go func() { _ = w.broker.ServeDevices(ctx, dl) }()
	go func() { _ = w.broker.ServeConnectors(ctx, cl) }()
	w.t.Cleanup(cancel)
}

func (w *world) apps() []accesspolicy.App {
	return []accesspolicy.App{
		{ID: "web", Hosts: []string{"127.0.0.1"}, Ports: []accesspolicy.PortSpec{accesspolicy.PortSpec(strconv.Itoa(int(w.webPort)))}},
		{ID: "echo", Hosts: []string{"127.0.0.1"}, Ports: []accesspolicy.PortSpec{accesspolicy.PortSpec(strconv.Itoa(int(w.echoPort)))}},
	}
}

// setDoc installs a broker document: both apps, an IdP rule for web
// (group grp-apps, MFA, posture pass), an open rule for echo, the device
// healthy with three tickets, every connector serving both apps.
func (w *world) setDoc(mutate func(*ztawire.BrokerDocument)) {
	now := time.Now()
	d := ztawire.BrokerDocument{
		Format: ztawire.BrokerFormat, BrokerID: "brk-1", Version: strconv.FormatInt(now.UnixNano(), 10),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(15 * time.Minute).Unix(), Apps: w.apps(),
		Rules: []accesspolicy.Rule{
			{ID: "allow-web", AppID: "web", Priority: 10, Action: "allow", IdPGroups: []string{"grp-apps"},
				Require: accesspolicy.Require{MFA: true, HealthyAgent: true, PosturePass: true}},
			{ID: "allow-echo", AppID: "echo", Priority: 10, Action: "allow"},
		},
		Devices: []accesspolicy.DeviceState{{DeviceID: w.dev.ID, Group: "staff", CertSHA256: []string{w.dev.CertSHA},
			StateAt: now.Unix(), AgentHealthy: true, PostureAt: now.Unix(),
			UserTickets: []accesspolicy.UserTicket{
				{SHA256: sha(ticketMFA), User: "apps@idp.test", Groups: []string{"grp-apps"}, MFA: true, CertSHA256: w.dev.CertSHA, ExpiresAt: now.Add(time.Hour).Unix()},
				{SHA256: sha(ticketNoMFA), User: "apps@idp.test", Groups: []string{"grp-apps"}, MFA: false, CertSHA256: w.dev.CertSHA, ExpiresAt: now.Add(time.Hour).Unix()},
				{SHA256: sha(ticketOther), User: "other@idp.test", Groups: []string{"grp-other"}, MFA: true, CertSHA256: w.dev.CertSHA, ExpiresAt: now.Add(time.Hour).Unix()},
			}}},
		Settings: ztawire.Settings{WithdrawWithinSeconds: 60},
	}
	ids := make([]string, 0, len(w.connDevs))
	for id := range w.connDevs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		d.Connectors = append(d.Connectors, ztawire.ConnectorEntry{ID: id, DeviceID: w.connDevs[id].ID,
			CertSHA256: []string{w.connDevs[id].CertSHA}, Apps: []string{"web", "echo"}})
	}
	if mutate != nil {
		mutate(&d)
	}
	b, err := ztawire.CompileBroker(d)
	if err != nil {
		w.t.Fatal(err)
	}
	w.broker.SetDocument(b)
}

func (w *world) connectorConfig(id string, apps []accesspolicy.App) *ztawire.Connector {
	now := time.Now()
	c, err := ztawire.CompileConnector(ztawire.ConnectorDocument{
		Format: ztawire.ConnectorFormat, ConnectorID: id, Version: strconv.FormatInt(now.UnixNano(), 10),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(15 * time.Minute).Unix(), Apps: apps,
		Brokers: []ztawire.BrokerEndpoint{{ID: "brk-1", Address: w.connAddr, ServerName: "broker.test", CertificatePEM: string(w.brokerCert.PEM)}},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func (w *world) startConnector(id string) {
	dev := w.connDevs[id]
	c := &accessconnector.Connector{ID: id, DeviceID: dev.ID, Hostname: id, MinBackoff: 50 * time.Millisecond, MaxBackoff: 400 * time.Millisecond,
		Log: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Dial: func(ctx context.Context, ep ztawire.BrokerEndpoint) (*tls.Conn, error) {
			tg := module.GatewayTarget{Address: ep.Address, ServerName: ep.ServerName, CertificatePEM: []byte(ep.CertificatePEM)}
			cfg, err := agent.GatewayTLSConfig(tg, dev.ChainPEM, dev.Key)
			if err != nil {
				return nil, err
			}
			return agent.DialGatewayTLS(ctx, tg, cfg)
		},
		Emit: func(e events.Event) {
			if err := e.Validate(); err != nil {
				w.t.Errorf("connector emitted an invalid event: %v", err)
			}
			w.mu.Lock()
			w.connEvs = append(w.connEvs, e)
			w.mu.Unlock()
		}}
	c.SetConfig(w.connectorConfig(id, w.apps()))
	ctx, cancel := context.WithCancel(context.Background())
	w.conns[id], w.connStop[id] = c, cancel
	go c.Run(ctx)
	w.t.Cleanup(cancel)
}

func (w *world) waitLinks(n int) {
	w.t.Helper()
	end := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		total := 0
		for _, v := range w.broker.LiveLinks() {
			total += v
		}
		if total >= n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	w.t.Fatalf("broker has %v links, want %d", w.broker.LiveLinks(), n)
}

// deviceClient is the device side of the tunnel (what the agent's access
// module does), so tests can set the access ticket.
func (w *world) deviceClient(dev *accesstest.Device) *http.Client {
	tg := module.GatewayTarget{Address: w.devAddr, ServerName: "broker.test", CertificatePEM: w.brokerCert.PEM}
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			cfg, err := agent.GatewayTLSConfig(tg, dev.ChainPEM, dev.Key)
			if err != nil {
				return nil, err
			}
			return agent.DialGatewayTLS(ctx, tg, cfg)
		},
		ForceAttemptHTTP2: true, MaxConnsPerHost: 1,
	}
	w.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 0}
}

type tunnel struct {
	resp *http.Response
	pw   *io.PipeWriter
}

func open(t *testing.T, c *http.Client, app string, targetPort uint16, ticket string) (*tunnel, error) {
	t.Helper()
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodPost, "https://broker.test"+accesspolicy.TunnelPath, pr)
	req.ContentLength = -1
	req.Header.Set(accesspolicy.HeaderApp, app)
	req.Header.Set(accesspolicy.HeaderTarget, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(targetPort))))
	if ticket != "" {
		req.Header.Set(accesspolicy.HeaderTicket, ticket)
	}
	resp, err := c.Do(req)
	if err != nil {
		pw.Close()
		return nil, err
	}
	return &tunnel{resp: resp, pw: pw}, nil
}

func (tn *tunnel) close() { tn.pw.Close(); tn.resp.Body.Close() }

func (tn *tunnel) echo(t *testing.T, msg string) {
	t.Helper()
	go func() { _, _ = tn.pw.Write([]byte(msg)) }()
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(tn.resp.Body, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo through broker and connector: %q %v", buf[:min(len(buf), 40)], err)
	}
}

func (w *world) brokerEvents() []events.Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]events.Event(nil), w.evs...)
}

func (w *world) waitEvent(t *testing.T, what string, pred func(events.Event) bool) events.Event {
	t.Helper()
	end := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		for _, e := range w.brokerEvents() {
			if pred(e) {
				return e
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no broker event %s; have %d", what, len(w.brokerEvents()))
	return events.Event{}
}

func reasonIs(r string) func(events.Event) bool {
	return func(e events.Event) bool { return e.Raw["reason"] == r }
}

func expectDeny(t *testing.T, c *http.Client, app string, p uint16, ticket string, code int, reason string) {
	t.Helper()
	tn, err := open(t, c, app, p, ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.close()
	got := tn.resp.Header.Get(accesspolicy.HeaderDeny)
	if got == "" {
		got = tn.resp.Header.Get(accesspolicy.HeaderError)
	}
	if tn.resp.StatusCode != code || got != reason {
		t.Fatalf("%s: want %d %s, got %d %q", app, code, reason, tn.resp.StatusCode, got)
	}
}

func TestAllowedThroughBrokerAndConnector(t *testing.T) {
	w := newWorld(t, Limits{}, "conn-a")
	c := w.deviceClient(w.dev)
	tn, err := open(t, c, "web", w.webPort, ticketMFA)
	if err != nil {
		t.Fatal(err)
	}
	if tn.resp.StatusCode != 200 {
		t.Fatalf("web: %d %s", tn.resp.StatusCode, tn.resp.Header.Get(accesspolicy.HeaderDeny))
	}
	go func() {
		_, _ = tn.pw.Write([]byte("GET /wiki HTTP/1.1\r\nHost: app\r\nConnection: close\r\n\r\n"))
	}()
	body, _ := io.ReadAll(tn.resp.Body)
	tn.close()
	if !strings.Contains(string(body), "hello from the internal app /wiki") {
		t.Fatalf("web body: %q", body)
	}
	e := w.waitEvent(t, "allow", func(e events.Event) bool { return e.Raw["decision"] == "allow" && e.Raw["app_id"] == "web" })
	if e.Raw["user"] != "apps@idp.test" || e.Raw["mfa"] != true || e.Raw["connector_id"] != "conn-a" || e.Raw["decided_by"] != "broker" ||
		e.Raw["client_device_id"] != w.dev.ID || e.Raw["rule_id"] != "allow-web" || e.Module != Module {
		t.Fatalf("broker allow event: %+v", e.Raw)
	}
	if _, ok := e.Raw["setup_ms"]; !ok {
		t.Fatalf("no setup_ms: %+v", e.Raw)
	}
	// Raw TCP, larger than one flow-control window.
	tn, err = open(t, c, "echo", w.echoPort, "")
	if err != nil || tn.resp.StatusCode != 200 {
		t.Fatalf("echo: %v %v", err, tn)
	}
	tn.echo(t, "ping through the broker")
	tn.echo(t, strings.Repeat("z", 300000))
	tn.close()
}

func TestDeniedByIdentityMFAGroupAndPosture(t *testing.T) {
	w := newWorld(t, Limits{}, "conn-a")
	c := w.deviceClient(w.dev)
	expectDeny(t, c, "web", w.webPort, "", 403, accesspolicy.ReasonSignInRequired)
	expectDeny(t, c, "web", w.webPort, ticketNoMFA, 403, accesspolicy.ReasonMFARequired)
	expectDeny(t, c, "web", w.webPort, ticketOther, 403, accesspolicy.ReasonUserNotAllowed)
	expectDeny(t, c, "web", 1, ticketMFA, 403, accesspolicy.ReasonNotAnApp)
	w.setDoc(func(d *ztawire.BrokerDocument) { d.Devices[0].PostureCriticalFailures = 2 })
	expectDeny(t, c, "web", w.webPort, ticketMFA, 403, accesspolicy.ReasonPostureFailed)
	w.setDoc(func(d *ztawire.BrokerDocument) { d.Devices[0].Isolated = true })
	expectDeny(t, c, "echo", w.echoPort, "", 403, accesspolicy.ReasonIsolated)
	w.setDoc(func(d *ztawire.BrokerDocument) { d.Rules = d.Rules[:1] })
	expectDeny(t, c, "echo", w.echoPort, "", 403, accesspolicy.ReasonNoRule)
	e := w.waitEvent(t, "mfa deny", reasonIs(accesspolicy.ReasonMFARequired))
	if e.Raw["decision"] != "deny" || e.Raw["user"] != "apps@idp.test" || e.Raw["client_device_id"] != w.dev.ID {
		t.Fatalf("deny event: %+v", e.Raw)
	}
	for _, ev := range w.brokerEvents() {
		if strings.Contains(fmt.Sprint(ev.Raw), "siqt1.") {
			t.Fatalf("a ticket leaked into an event: %+v", ev.Raw)
		}
	}
}

func TestUnknownCertificateRefusedInHandshake(t *testing.T) {
	w := newWorld(t, Limits{}, "conn-a")
	stranger := w.ca.Device("DEV-NOTLISTED00000000") // valid CA, not in the document
	_, err := open(t, w.deviceClient(stranger), "echo", w.echoPort, "")
	if err == nil {
		t.Fatal("an unlisted device got past the handshake")
	}
	other := accesstest.NewCA().Device(w.dev.ID) // same id, foreign CA
	if _, err := open(t, w.deviceClient(other), "echo", w.echoPort, ""); err == nil {
		t.Fatal("a certificate from another CA got past the handshake")
	}
	// A device certificate cannot be used as a connector.
	tg := module.GatewayTarget{Address: w.connAddr, ServerName: "broker.test", CertificatePEM: w.brokerCert.PEM}
	cfg, _ := agent.GatewayTLSConfig(tg, w.dev.ChainPEM, w.dev.Key)
	conn, err := agent.DialGatewayTLS(context.Background(), tg, cfg)
	if err == nil {
		// TLS 1.3: the client learns of the refusal on its first read.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = conn.Read(make([]byte, 1))
		conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("a device certificate linked as a connector: %v", err)
	}
	if n := w.broker.LiveLinks()["conn-a"]; n != 1 {
		t.Fatalf("links: %v", w.broker.LiveLinks())
	}
}

func TestStaleDocumentFailsClosed(t *testing.T) {
	w := newWorld(t, Limits{}, "conn-a")
	c := w.deviceClient(w.dev)
	tn, err := open(t, c, "echo", w.echoPort, "")
	if err != nil || tn.resp.StatusCode != 200 {
		t.Fatalf("echo: %v", err)
	}
	past := time.Now().Add(-time.Hour)
	w.setDoc(func(d *ztawire.BrokerDocument) {
		d.IssuedAt, d.ExpiresAt = past.Unix(), past.Add(15*time.Minute).Unix()
	})
	if _, err := io.ReadAll(tn.resp.Body); err == nil {
		t.Fatal("an open stream survived an expired document")
	}
	tn.close()
	expectDeny(t, c, "echo", w.echoPort, "", 503, accesspolicy.ReasonPolicyStale)
	w.waitEvent(t, "revoke", func(e events.Event) bool {
		return e.Raw["decision"] == "revoke" && e.Raw["revoked_reason"] == accesspolicy.ReasonPolicyStale
	})
	// Connector links are refused at the handshake while stale.
	time.Sleep(100 * time.Millisecond)
	if n := len(w.broker.LiveLinks()); n != 0 {
		t.Fatalf("links survived a stale document: %v", w.broker.LiveLinks())
	}
}

// ZTA-02.2: an open stream is withdrawn when posture fails.
func TestPostureFailureWithdrawsOpenStream(t *testing.T) {
	w := newWorld(t, Limits{}, "conn-a")
	c := w.deviceClient(w.dev)
	tn, err := open(t, c, "web", w.webPort, ticketMFA)
	if err != nil || tn.resp.StatusCode != 200 {
		t.Fatalf("web: %v", err)
	}
	start := time.Now()
	w.setDoc(func(d *ztawire.BrokerDocument) { d.Devices[0].PostureCriticalFailures = 1 })
	_, err = io.ReadAll(tn.resp.Body)
	if err == nil {
		t.Fatal("stream not reset")
	}
	tn.close()
	e := w.waitEvent(t, "revoke", func(e events.Event) bool { return e.Raw["decision"] == "revoke" })
	if e.Raw["revoked_reason"] != accesspolicy.ReasonPostureFailed || e.Raw["user"] != "apps@idp.test" {
		t.Fatalf("revoke event: %+v", e.Raw)
	}
	t.Logf("open stream withdrawn %v after the document reported the posture failure", time.Since(start))
}

func TestNoConnectorAndRateLimit(t *testing.T) {
	w := newWorld(t, Limits{PerDeviceStreamRate: 1, PerDeviceStreamBurst: 3}, "conn-a")
	c := w.deviceClient(w.dev)
	w.setDoc(func(d *ztawire.BrokerDocument) { d.Connectors[0].Apps = []string{"web"} })
	expectDeny(t, c, "echo", w.echoPort, "", 502, ztawire.ReasonConnectorUnavailable)
	var codes []int
	for i := 0; i < 5; i++ {
		tn, err := open(t, c, "echo", w.echoPort, "")
		if err != nil {
			t.Fatal(err)
		}
		codes = append(codes, tn.resp.StatusCode)
		tn.close()
	}
	if codes[len(codes)-1] != http.StatusTooManyRequests {
		t.Fatalf("rate limit not applied: %v", codes)
	}
}

// A broker (or anyone holding a link) cannot make a connector dial a
// target outside its signed configuration: no open proxy.
func TestConnectorRefusesUnlistedTarget(t *testing.T) {
	w := newWorld(t, Limits{}, "conn-a")
	// The connector serves only the echo app.
	w.conns["conn-a"].SetConfig(w.connectorConfig("conn-a", w.apps()[1:]))
	w.broker.mu.Lock()
	lk := w.broker.links["conn-a"][0]
	w.broker.mu.Unlock()
	try := func(app, target string) (int, string) {
		resp, _, err := lk.open(context.Background(), app, target, "test", strings.NewReader(""), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, resp.Header.Get(accesspolicy.HeaderDeny) + resp.Header.Get(accesspolicy.HeaderError)
	}
	for _, c := range []struct{ app, target string }{
		{"web", fmt.Sprintf("127.0.0.1:%d", w.webPort)},       // an app it is not configured for
		{"echo", fmt.Sprintf("127.0.0.1:%d", w.webPort)},      // listed app, other port
		{"echo", "10.0.0.1:" + strconv.Itoa(int(w.echoPort))}, // listed port, other host
		{"echo", "169.254.169.254:80"},                        // metadata endpoint
		{"echo", fmt.Sprintf("localhost:%d", w.echoPort)},     // a name, not inside the IP-only app
	} {
		if code, why := try(c.app, c.target); code != 403 || why != accesspolicy.ReasonNotAnApp {
			t.Fatalf("connector dialled %s %s: %d %s", c.app, c.target, code, why)
		}
	}
	if code, _ := try("echo", fmt.Sprintf("127.0.0.1:%d", w.echoPort)); code != 200 {
		t.Fatalf("listed target refused: %d", code)
	}
	w.mu.Lock()
	n := len(w.connEvs)
	w.mu.Unlock()
	if n < 5 {
		t.Fatalf("connector logged %d refusals, want 5", n)
	}
	// Names that resolve to forbidden addresses are never dialled.
	w.conns["conn-a"].Resolver = fixedResolver{netip.MustParseAddr("127.0.0.1")}
	named := w.apps()[1]
	named.Hosts = []string{"app.internal.test"}
	w.conns["conn-a"].SetConfig(w.connectorConfig("conn-a", []accesspolicy.App{named}))
	if code, why := try("echo", fmt.Sprintf("app.internal.test:%d", w.echoPort)); code != 502 || why != accesspolicy.ReasonBlockedTarget {
		t.Fatalf("name resolving to loopback: %d %s", code, why)
	}
}

type fixedResolver []netip.Addr

func (f fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return f, nil
}

func TestFailoverAcrossConnectors(t *testing.T) {
	w := newWorld(t, Limits{}, "conn-a", "conn-b")
	c := w.deviceClient(w.dev)
	used := map[string]bool{}
	var open6 []*tunnel
	for i := 0; i < 6; i++ {
		tn, err := open(t, c, "echo", w.echoPort, "")
		if err != nil || tn.resp.StatusCode != 200 {
			t.Fatalf("echo %d: %v", i, err)
		}
		tn.echo(t, "x")
		open6 = append(open6, tn) // keep them open so the least-loaded link changes
	}
	for _, tn := range open6 {
		tn.close()
	}
	end0 := time.Now().Add(5 * time.Second)
	for len(used) < 2 && time.Now().Before(end0) {
		for _, e := range w.brokerEvents() {
			if id, ok := e.Raw["connector_id"].(string); ok {
				used[id] = true
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !used["conn-a"] || !used["conn-b"] {
		t.Fatalf("streams not spread over both connectors: %v", used)
	}
	stopped := time.Now()
	// Stop one connector; the other keeps serving.
	w.connStop["conn-a"]()
	end := time.Now().Add(5 * time.Second)
	for w.broker.LiveLinks()["conn-a"] > 0 && time.Now().Before(end) {
		time.Sleep(20 * time.Millisecond)
	}
	tn, err := open(t, c, "echo", w.echoPort, "")
	if err != nil || tn.resp.StatusCode != 200 {
		t.Fatalf("echo after one connector stopped: %v %v", err, tn)
	}
	tn.echo(t, "still here")
	tn.close()
	t.Logf("streams spread over connectors %v; served by conn-b %v after conn-a stopped", used, time.Since(stopped).Round(time.Millisecond))
}

func TestBrokerRestartAndConnectorReconnect(t *testing.T) {
	w := newWorld(t, Limits{}, "conn-a")
	c := w.deviceClient(w.dev)
	tn, _ := open(t, c, "echo", w.echoPort, "")
	tn.echo(t, "before")
	tn.close()
	w.stopBroker()
	time.Sleep(200 * time.Millisecond)
	var dl, cl net.Listener
	var err error
	for i := 0; i < 50; i++ { // the old listeners release their ports
		if dl, err = net.Listen("tcp", w.devAddr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if cl, err = net.Listen("tcp", w.connAddr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	restarted := time.Now()
	w.startBroker(dl, cl)
	w.waitLinks(1)
	t.Logf("connector relinked %v after the broker restarted", time.Since(restarted))
	c2 := w.deviceClient(w.dev)
	tn, err = open(t, c2, "echo", w.echoPort, "")
	if err != nil || tn.resp.StatusCode != 200 {
		t.Fatalf("echo after restart: %v", err)
	}
	tn.echo(t, "after")
	tn.close()
	if h := w.conns["conn-a"].Health(); h.Brokers[0].Connects < 2 {
		t.Fatalf("connector health: %+v", h)
	}
}

// The agent's access module dials the broker exactly like a gateway when
// its policy marks the entry kind "broker".
func TestAgentAccessModuleThroughBroker(t *testing.T) {
	w := newWorld(t, Limits{}, "conn-a")
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: access.Name,
		Gateway: func(ctx context.Context, tg module.GatewayTarget) (*tls.Conn, error) {
			cfg, err := agent.GatewayTLSConfig(tg, w.dev.ChainPEM, w.dev.Key)
			if err != nil {
				return nil, err
			}
			return agent.DialGatewayTLS(ctx, tg, cfg)
		}}
	mod := access.New()
	apps := w.apps()
	for i := range apps {
		apps[i].Gateways = []string{"brk-1"}
	}
	raw, _ := json.Marshal(access.Config{Enabled: true, HTTPListen: "127.0.0.1:0", SOCKSListen: "127.0.0.1:0",
		Gateways: []access.Gateway{{ID: "brk-1", Kind: access.KindBroker, Address: w.devAddr, ServerName: "broker.test", CertificatePEM: string(w.brokerCert.PEM)}},
		Apps:     apps})
	if err := mod.ApplyPolicy(raw); err != nil {
		t.Fatal(err)
	}
	if err := mod.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer mod.Stop(context.Background())
	_, socksAddr := mod.Addresses()
	sc, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_ = sc.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = sc.Write([]byte{5, 1, 0})
	br := bufio.NewReader(sc)
	sel := make([]byte, 2)
	_, _ = io.ReadFull(br, sel)
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1}
	req = binary.BigEndian.AppendUint16(req, w.echoPort)
	_, _ = sc.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(br, rep); err != nil || rep[1] != 0 {
		t.Fatalf("socks through broker: %v %v", rep, err)
	}
	_, _ = sc.Write([]byte("agent via broker"))
	buf := make([]byte, 16)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "agent via broker" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	sc.Close()
	// HTTP proxy, with the IdP rule unmet (no sign-in): the broker refuses and the agent says so.
	httpAddr, _ := mod.Addresses()
	pu, _ := url.Parse("http://" + httpAddr)
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 15 * time.Second}
	if resp, err := hc.Get(fmt.Sprintf("http://127.0.0.1:%d/x", w.webPort)); err == nil {
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("web allowed without a sign-in")
		}
	}
	end := time.Now().Add(10 * time.Second)
	var sawAllow, sawDeny bool
	for time.Now().Before(end) && !(sawAllow && sawDeny) {
		for _, e := range rt.Events() {
			if e.Raw["decided_by"] == "broker" && e.Raw["decision"] == "allow" && e.Raw["gateway_id"] == "brk-1" {
				sawAllow = true
			}
			if e.Raw["decided_by"] == "broker" && e.Raw["reason"] == accesspolicy.ReasonSignInRequired {
				sawDeny = true
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawAllow || !sawDeny {
		t.Fatalf("agent events (allow %v, deny %v): %+v", sawAllow, sawDeny, rt.Events())
	}
	for _, err := range rt.Invalid() {
		t.Errorf("invalid agent event: %v", err)
	}
}

// TestLoadConcurrentStreams opens many concurrent streams through broker
// and connector and reports stream setup latency. SIQ_ZTA_LOAD sets the
// number (default 300).
func TestLoadConcurrentStreams(t *testing.T) {
	n := 300
	if v, err := strconv.Atoi(os.Getenv("SIQ_ZTA_LOAD")); err == nil && v > 0 {
		n = v
	}
	w := newWorld(t, Limits{PerDeviceStreamRate: 100000, PerDeviceStreamBurst: 100000, PerDeviceStreams: 1000}, "conn-a", "conn-b")
	// Several devices, as a real broker sees.
	devs := 10
	var clients []*http.Client
	var devices []accesspolicy.DeviceState
	now := time.Now()
	for i := 0; i < devs; i++ {
		d := w.ca.Device(fmt.Sprintf("DEV-LOAD%012d", i))
		clients = append(clients, w.deviceClient(d))
		devices = append(devices, accesspolicy.DeviceState{DeviceID: d.ID, CertSHA256: []string{d.CertSHA}, StateAt: now.Unix(), AgentHealthy: true})
	}
	w.setDoc(func(doc *ztawire.BrokerDocument) { doc.Devices = append(doc.Devices, devices...) })
	lat := make([]time.Duration, n)
	errs := make(chan error, n)
	var wg sync.WaitGroup
	gate := make(chan struct{})
	tunnels := make([]*tunnel, n)
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-gate
			t0 := time.Now()
			tn, err := open(t, clients[i%devs], "echo", w.echoPort, "")
			if err != nil {
				errs <- err
				return
			}
			if tn.resp.StatusCode != 200 {
				errs <- fmt.Errorf("status %d %s", tn.resp.StatusCode, tn.resp.Header.Get(accesspolicy.HeaderDeny))
				tn.close()
				return
			}
			lat[i] = time.Since(t0)
			tunnels[i] = tn
			msg := fmt.Sprintf("stream-%d", i)
			go func() { _, _ = tn.pw.Write([]byte(msg)) }()
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(tn.resp.Body, buf); err != nil || string(buf) != msg {
				errs <- fmt.Errorf("echo %d: %v", i, err)
			}
		}(i)
	}
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	total := time.Since(start)
	st := w.broker.TakeStats()
	if st.Active != int64(n) {
		t.Fatalf("broker has %d active streams, want %d", st.Active, n)
	}
	for _, tn := range tunnels {
		tn.close()
	}
	// Warm: connections up, one stream at a time.
	warm := make([]time.Duration, 200)
	for i := range warm {
		t0 := time.Now()
		tn, err := open(t, clients[i%devs], "echo", w.echoPort, "")
		if err != nil || tn.resp.StatusCode != 200 {
			t.Fatalf("warm stream: %v", err)
		}
		warm[i] = time.Since(t0)
		tn.close()
	}
	sort.Slice(warm, func(i, j int) bool { return warm[i] < warm[j] })
	t.Logf("LOAD: warm stream setup (TLS up, sequential, 200 streams) p50 %v p95 %v", warm[100].Round(time.Microsecond), warm[190].Round(time.Microsecond))
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	t.Logf("LOAD: %d concurrent streams (%d devices, 2 connectors) all open at once in %v; setup latency p50 %v p95 %v p99 %v max %v",
		n, devs, total.Round(time.Millisecond), lat[n/2].Round(time.Microsecond), lat[n*95/100].Round(time.Microsecond),
		lat[min(n-1, n*99/100)].Round(time.Microsecond), lat[n-1].Round(time.Microsecond))
}
