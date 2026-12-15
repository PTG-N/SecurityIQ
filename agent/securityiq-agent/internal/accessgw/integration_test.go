package accessgw

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/accesstest"
	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/modules/access"
)

// world is one device, one gateway and two internal apps on loopback:
// an HTTP server and a raw TCP echo server.
type world struct {
	t        *testing.T
	ca       *accesstest.CA
	dev      *accesstest.Device
	gw       *Server
	gwAddr   string
	gwCert   *accesstest.Gateway
	webPort  uint16
	echoPort uint16
	mod      *access.Module
	rt       *moduletest.Runtime
	mu       sync.Mutex
	gwEvents []events.Event
	cancel   context.CancelFunc
}

func listenPort(t *testing.T, l net.Listener) uint16 {
	t.Helper()
	ap, err := netip.ParseAddrPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return ap.Port()
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, ca: accesstest.NewCA()}
	w.dev = w.ca.Device("DEV-0123456789ABCDEF")
	w.gwCert = accesstest.NewGateway("gw.test", "127.0.0.1")

	web := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(rw, "hello from the internal app %s", r.URL.Path)
	}))
	t.Cleanup(web.Close)
	w.webPort = uint16(web.Listener.Addr().(*net.TCPAddr).Port)

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	w.echoPort = listenPort(t, echo)
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()

	pool := x509.NewCertPool()
	pool.AddCert(w.ca.Cert)
	w.gw = &Server{
		GatewayID: "gw-1", DeviceID: "DEV-GATEWAY000000000", Hostname: "gateway", Certificate: w.gwCert.TLSCert,
		ClientCAs: pool, Emit: func(e events.Event) {
			if err := e.Validate(); err != nil {
				t.Errorf("gateway emitted an invalid event: %v", err)
			}
			w.mu.Lock()
			w.gwEvents = append(w.gwEvents, e)
			w.mu.Unlock()
		},
	}
	w.setPolicy(func(*accesspolicy.Document) {})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w.gwAddr = l.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel = cancel
	go func() { _ = w.gw.Serve(ctx, l) }()
	t.Cleanup(cancel)

	w.rt = &moduletest.Runtime{Dir: t.TempDir(), Module: access.Name,
		Gateway: func(ctx context.Context, tg module.GatewayTarget) (*tls.Conn, error) {
			cfg, err := agent.GatewayTLSConfig(tg, w.dev.ChainPEM, w.dev.Key)
			if err != nil {
				return nil, err
			}
			return agent.DialGatewayTLS(ctx, tg, cfg)
		}}
	w.mod = access.New()
	w.applyAgentPolicy(nil)
	if err := w.mod.Start(context.Background(), w.rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.mod.Stop(context.Background()) })
	return w
}

// setPolicy installs a gateway policy: web and echo apps, one allow rule
// each, this device healthy and compliant; mutate adjusts it.
func (w *world) setPolicy(mutate func(*accesspolicy.Document)) {
	now := time.Now()
	d := accesspolicy.Document{
		Format: accesspolicy.Format, GatewayID: "gw-1", Version: strconv.FormatInt(now.UnixNano(), 10),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(15 * time.Minute).Unix(),
		Apps: []accesspolicy.App{
			{ID: "web", Hosts: []string{"127.0.0.1"}, Ports: []accesspolicy.PortSpec{accesspolicy.PortSpec(strconv.Itoa(int(w.webPort)))}},
			{ID: "echo", Hosts: []string{"127.0.0.1"}, Ports: []accesspolicy.PortSpec{accesspolicy.PortSpec(strconv.Itoa(int(w.echoPort)))}},
		},
		Rules: []accesspolicy.Rule{
			{ID: "allow-web", AppID: "web", Priority: 10, Action: "allow", Require: accesspolicy.Require{HealthyAgent: true, PosturePass: true}},
			{ID: "allow-echo", AppID: "echo", Priority: 10, Action: "allow"},
		},
		Devices: []accesspolicy.DeviceState{{DeviceID: w.dev.ID, Group: "staff", CertSHA256: []string{w.dev.CertSHA},
			StateAt: now.Unix(), AgentHealthy: true, PostureAt: now.Unix()}},
	}
	mutate(&d)
	p, err := accesspolicy.Compile(d)
	if err != nil {
		w.t.Fatal(err)
	}
	w.gw.SetPolicy(p)
}

func (w *world) applyAgentPolicy(mutate func(*access.Config)) {
	cfg := access.Config{
		Enabled: true, HTTPListen: "127.0.0.1:0", SOCKSListen: "127.0.0.1:0",
		Gateways: []access.Gateway{{ID: "gw-1", Address: w.gwAddrOr(), ServerName: "gw.test", CertificatePEM: string(w.gwCert.PEM)}},
		Apps: []accesspolicy.App{
			{ID: "web", Hosts: []string{"127.0.0.1"}, Ports: []accesspolicy.PortSpec{accesspolicy.PortSpec(strconv.Itoa(int(w.webPort)))}},
			{ID: "echo", Hosts: []string{"127.0.0.1"}, Ports: []accesspolicy.PortSpec{accesspolicy.PortSpec(strconv.Itoa(int(w.echoPort)))}},
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	raw, _ := json.Marshal(cfg)
	if err := w.mod.ApplyPolicy(raw); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) gwAddrOr() string {
	if w.gwAddr == "" {
		return "127.0.0.1:1" // replaced once the gateway listens
	}
	return w.gwAddr
}

func (w *world) gatewayEvents() []events.Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]events.Event(nil), w.gwEvents...)
}

// socks connects through the SOCKS5 listener; it returns the reply code
// and, on success, the connection.
func (w *world) socks(port uint16) (byte, net.Conn) {
	w.t.Helper()
	_, socksAddr := w.mod.Addresses()
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		w.t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = c.Write([]byte{5, 1, 0})
	r := bufio.NewReader(c)
	sel := make([]byte, 2)
	if _, err := io.ReadFull(r, sel); err != nil || sel[1] != 0 {
		w.t.Fatalf("socks method: %v %v", sel, err)
	}
	host := "127.0.0.1"
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, port)
	_, _ = c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(r, rep); err != nil {
		w.t.Fatalf("socks reply: %v", err)
	}
	if rep[1] != 0 {
		c.Close()
		return rep[1], nil
	}
	return 0, c
}

func echoOnce(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo: %q %v", buf, err)
	}
}

func (w *world) waitEvent(what string, gateway bool, pred func(events.Event) bool) events.Event {
	w.t.Helper()
	end := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		evs := w.rt.Events()
		if gateway {
			evs = w.gatewayEvents()
		}
		for _, e := range evs {
			if pred(e) {
				return e
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	w.t.Fatalf("no %s event (agent %d, gateway %d events)", what, len(w.rt.Events()), len(w.gatewayEvents()))
	return events.Event{}
}

func reason(r string) func(events.Event) bool {
	return func(e events.Event) bool { return e.Type == events.AccessConnection && e.Raw["reason"] == r }
}

func TestHTTPAppThroughProxyAndGateway(t *testing.T) {
	w := newWorld(t)
	httpAddr, _ := w.mod.Addresses()
	proxyURL, _ := url.Parse("http://" + httpAddr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 20 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/wiki", w.webPort))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello from the internal app /wiki" {
		t.Fatalf("HTTP through the proxy: %d %q", resp.StatusCode, body)
	}
	e := w.waitEvent("allowed agent", false, reason(accesspolicy.ReasonAllowed))
	if e.Raw["app_id"] != "web" || e.Raw["gateway_id"] != "gw-1" || e.ResponseStatus != events.RespAllowed || e.Raw["front_end"] != "http" {
		t.Fatalf("agent event: %+v", e)
	}
	g := w.waitEvent("allowed gateway", true, reason(accesspolicy.ReasonAllowed))
	if g.Raw["client_device_id"] != w.dev.ID || g.Raw["rule_id"] != "allow-web" || g.Module != Module {
		t.Fatalf("gateway event: %+v", g.Raw)
	}
	for _, err := range w.rt.Invalid() {
		t.Errorf("invalid event: %v", err)
	}

	// The PAC sends the app host to the proxy and the rest DIRECT.
	pr, err := http.Get("http://" + httpAddr + "/proxy.pac")
	if err != nil {
		t.Fatal(err)
	}
	pac, _ := io.ReadAll(pr.Body)
	pr.Body.Close()
	if !strings.Contains(string(pac), `host == "127.0.0.1"`) || !strings.Contains(string(pac), `"PROXY `+httpAddr+`"`) ||
		!strings.Contains(string(pac), `return "DIRECT"`) {
		t.Fatalf("PAC:\n%s", pac)
	}
}

func TestRawTCPThroughSOCKSConnectAndForward(t *testing.T) {
	w := newWorld(t)
	code, c := w.socks(w.echoPort)
	if code != 0 {
		t.Fatalf("socks reply %d", code)
	}
	echoOnce(t, c, "ping over socks5")
	echoOnce(t, c, strings.Repeat("x", 200000)) // larger than one HTTP/2 window frame
	c.Close()

	// CONNECT
	httpAddr, _ := w.mod.Addresses()
	cc, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(cc, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", w.echoPort, w.echoPort)
	br := bufio.NewReader(cc)
	line, _ := br.ReadString('\n')
	if !strings.Contains(line, "200") {
		t.Fatalf("CONNECT: %q", line)
	}
	for l, _ := br.ReadString('\n'); l != "\r\n" && l != ""; l, _ = br.ReadString('\n') {
	}
	_, _ = cc.Write([]byte("over connect"))
	buf := make([]byte, 12)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "over connect" {
		t.Fatalf("CONNECT echo %q %v", buf, err)
	}
	cc.Close()

	// A per-app loopback forward.
	fl, _ := net.Listen("tcp", "127.0.0.1:0")
	faddr := fl.Addr().String()
	fl.Close()
	w.applyAgentPolicy(func(c *access.Config) {
		c.Forwards = []access.Forward{{Listen: faddr, App: "echo", Target: fmt.Sprintf("127.0.0.1:%d", w.echoPort)}}
	})
	var fc net.Conn
	for i := 0; i < 50; i++ {
		if fc, err = net.Dial("tcp", faddr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	echoOnce(t, fc, "over a forward")
	fc.Close()
	w.waitEvent("forward", false, func(e events.Event) bool { return e.Raw["front_end"] == "forward" && e.Raw["reason"] == "allowed" })
}

func TestPolicyDenies(t *testing.T) {
	w := newWorld(t)
	// Rule deny.
	w.setPolicy(func(d *accesspolicy.Document) {
		d.Rules = append([]accesspolicy.Rule{{ID: "deny-staff", AppID: "echo", Priority: 1, Action: "deny", DeviceGroups: []string{"staff"}}}, d.Rules...)
	})
	if code, _ := w.socks(w.echoPort); code != 2 {
		t.Fatalf("rule deny: socks reply %d, want 2 (not allowed)", code)
	}
	e := w.waitEvent("rule deny", false, reason(accesspolicy.ReasonRuleDeny))
	if e.ResponseStatus != events.RespBlocked || e.Raw["decided_by"] != "gateway" || e.Raw["rule_id"] != "deny-staff" {
		t.Fatalf("rule deny event: %+v", e.Raw)
	}
	w.waitEvent("gateway rule deny", true, reason(accesspolicy.ReasonRuleDeny))

	// Posture deny: a failing critical control and the web rule requires posture.
	w.setPolicy(func(d *accesspolicy.Document) { d.Devices[0].PostureCriticalFailures = 1 })
	httpAddr, _ := w.mod.Addresses()
	proxyURL, _ := url.Parse("http://" + httpAddr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 20 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", w.webPort))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(accesspolicy.HeaderDeny) != accesspolicy.ReasonPostureFailed {
		t.Fatalf("posture deny: %d %q", resp.StatusCode, resp.Header.Get(accesspolicy.HeaderDeny))
	}
	w.waitEvent("posture deny", true, reason(accesspolicy.ReasonPostureFailed))

	// Stale device state.
	w.setPolicy(func(d *accesspolicy.Document) { d.Devices[0].StateAt = time.Now().Add(-time.Hour).Unix() })
	if code, _ := w.socks(w.echoPort); code != 2 {
		t.Fatalf("stale state: socks reply %d", code)
	}
	w.waitEvent("posture stale", true, reason(accesspolicy.ReasonPostureStale))

	// A certificate the control plane does not list (e.g. superseded).
	w.setPolicy(func(d *accesspolicy.Document) { d.Devices[0].CertSHA256 = []string{strings.Repeat("0", 64)} })
	if code, _ := w.socks(w.echoPort); code != 2 {
		t.Fatalf("unknown certificate: socks reply %d", code)
	}
	w.waitEvent("unknown device", true, reason(accesspolicy.ReasonUnknownDevice))

	// No document at all: fail closed.
	w.gw.SetPolicy(nil)
	if code, _ := w.socks(w.echoPort); code != 2 {
		t.Fatalf("no policy: socks reply %d", code)
	}
	w.waitEvent("policy stale", true, reason(accesspolicy.ReasonPolicyStale))

	// A target that is not an app is refused by the agent, never sent.
	before := len(w.gatewayEvents())
	if code, _ := w.socks(9); code != 2 {
		t.Fatalf("not an app: socks reply %d", code)
	}
	e = w.waitEvent("not an app", false, reason(accesspolicy.ReasonNotAnApp))
	if e.Raw["decided_by"] != "agent" || len(w.gatewayEvents()) != before {
		t.Fatalf("not_an_app must be decided locally: %+v", e.Raw)
	}
}

func TestIsolationDeniesAtGatewayAndLocally(t *testing.T) {
	w := newWorld(t)
	// The gateway refuses a device the control plane reports isolated.
	w.setPolicy(func(d *accesspolicy.Document) { d.Devices[0].Isolated = true })
	if code, _ := w.socks(w.echoPort); code != 2 {
		t.Fatalf("isolated at gateway: socks reply %d", code)
	}
	g := w.waitEvent("gateway isolation", true, reason(accesspolicy.ReasonIsolated))
	if g.Severity != events.SevMedium {
		t.Fatalf("isolation deny severity %s", g.Severity)
	}

	// The agent refuses on its own while respond reports isolation, without
	// asking the gateway.
	w.setPolicy(func(*accesspolicy.Document) {})
	w.rt.SetIsolation(&module.IsolationStatus{Isolated: true, Method: module.IsolationNft})
	before := len(w.gatewayEvents())
	if code, _ := w.socks(w.echoPort); code != 2 {
		t.Fatalf("isolated locally: socks reply %d", code)
	}
	e := w.waitEvent("local isolation", false, func(e events.Event) bool {
		return e.Raw["reason"] == accesspolicy.ReasonIsolated && e.Raw["decided_by"] == "agent"
	})
	if len(w.gatewayEvents()) != before || e.Severity != events.SevMedium {
		t.Fatalf("local isolation deny reached the gateway or wrong severity: %+v", e)
	}
	w.rt.SetIsolation(&module.IsolationStatus{Isolated: false})
	code, c := w.socks(w.echoPort)
	if code != 0 {
		t.Fatalf("after release: socks reply %d", code)
	}
	c.Close()
}

func TestOpenConnectionRevokedByPolicyRefresh(t *testing.T) {
	w := newWorld(t)
	code, c := w.socks(w.echoPort)
	if code != 0 {
		t.Fatalf("socks reply %d", code)
	}
	echoOnce(t, c, "before")
	w.setPolicy(func(d *accesspolicy.Document) { d.Devices[0].Isolated = true })
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 16)
	_, _ = c.Write([]byte("after"))
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("connection still open after revocation: read %q", buf[:n])
	}
	g := w.waitEvent("revoke", true, func(e events.Event) bool { return e.Raw["decision"] == "revoke" })
	if g.Raw["revoked_reason"] != accesspolicy.ReasonIsolated || w.gw.TakeStats().Revoked != 1 {
		t.Fatalf("revoke event: %+v", g.Raw)
	}
}

func TestGatewayUnreachableDegradesHealth(t *testing.T) {
	w := newWorld(t)
	w.cancel()
	time.Sleep(200 * time.Millisecond)
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := dead.Addr().String()
	dead.Close()
	w.applyAgentPolicy(func(c *access.Config) { c.Gateways[0].Address = addr; c.ConnectTimeout = "2s" })
	if code, _ := w.socks(w.echoPort); code != 4 {
		t.Fatalf("gateway down: socks reply %d, want 4 (host unreachable)", code)
	}
	w.waitEvent("gateway down", false, reason(accesspolicy.ReasonGatewayDown))
	if h := w.mod.Health(); h.State != module.Degraded {
		t.Fatalf("health %+v", h)
	}
}

func TestNameResolvingToLoopbackIsRefused(t *testing.T) {
	s := &Server{Resolver: fakeResolver{"evil.corp.test": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("169.254.169.254")}}}
	if _, reason, err := s.dial(context.Background(), "evil.corp.test", 80); err == nil || reason != accesspolicy.ReasonBlockedTarget {
		t.Fatalf("dial: %q %v", reason, err)
	}
}

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
