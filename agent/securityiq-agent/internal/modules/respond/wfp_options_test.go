package respond

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

// utf16z encodes s as an application id (UTF-16LE, NUL-terminated).
func utf16z(s string) []byte {
	var b []byte
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return append(b, 0, 0)
}

const agentPath = `\device\harddiskvolume3\program files\securityiq\securityiq-agent.exe`

var testEndpoints = []netip.AddrPort{
	netip.MustParseAddrPort("203.0.113.10:443"),
	netip.MustParseAddrPort("[2001:db8::10]:443"),
}

func agentOpts() IsolationOptions {
	o := DefaultIsolationOptions()
	o.AllowAgent = true
	return o
}

// TestWFPPlanAgentPermit (SR2-03): the agent permit matches the agent's
// image AND the SYSTEM account AND one control-plane address AND its port
// AND TCP. Nothing else.
func TestWFPPlanAgentPermit(t *testing.T) {
	id := utf16z(agentPath)
	plan, err := buildWFPPlan(wfpPlanInput{Allow: pfx("203.0.113.10"), Resolvers: addrs("10.0.0.53"),
		AgentAppID: id, AgentEndpoints: testEndpoints, Opts: agentOpts()})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range wfpLayers {
		got := findFilters(plan, l, "permit agent")
		if l.inbound() {
			if len(got) != 0 {
				t.Fatalf("%s: agent permitted inbound: %+v", l, got)
			}
			continue
		}
		if len(got) != 1 {
			t.Fatalf("%s: agent permits %+v", l, got)
		}
		f := got[0]
		if f.Action != wfpPermit || f.Weight <= weightBlockAll || f.Weight >= weightAllowHost {
			t.Fatalf("%s: agent permit action/weight %+v", l, f)
		}
		var app, user, tcp, port bool
		var dst netip.Prefix
		for _, c := range f.Conditions {
			switch c.Field {
			case fieldAppID:
				app = bytes.Equal(c.Blob, id) && c.Field.key() == wfpGUID(wfp.CondALEAppID)
			case fieldUserID:
				user = len(c.SIDs) == 1 && c.SIDs[0] == "S-1-5-18" && c.Field.key() == wfpGUID(wfp.CondALEUserID)
			case fieldProtocol:
				tcp = c.U8 == protoTCP
			case fieldRemotePort:
				port = c.U16 == 443
			case fieldRemoteAddr:
				dst = c.Prefix
			default:
				t.Fatalf("unexpected condition %+v", c)
			}
		}
		want := "203.0.113.10/32"
		if l.v6() {
			want = "2001:db8::10/128"
		}
		if !app || !user || !tcp || !port || dst.String() != want {
			t.Fatalf("%s: agent conditions %+v", l, f.Conditions)
		}
	}
	// The record survives JSON (blob as base64) unchanged.
	b, _ := json.Marshal(plan)
	var back []wfpFilterSpec
	if err := json.Unmarshal(b, &back); err != nil || planSignature(back) != planSignature(plan) {
		t.Fatalf("round trip: %v", err)
	}

	// Option off, no id, or no endpoints: no agent permit at all. In
	// particular there is never an agent permit without an address.
	for _, in := range []wfpPlanInput{
		{Allow: pfx("203.0.113.10"), AgentAppID: id, AgentEndpoints: testEndpoints, Opts: DefaultIsolationOptions()},
		{Allow: pfx("203.0.113.10"), AgentEndpoints: testEndpoints, Opts: agentOpts()},
		{Allow: pfx("203.0.113.10"), AgentAppID: id, Opts: agentOpts()},
	} {
		p, err := buildWFPPlan(in)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range p {
			if strings.HasPrefix(f.Name, "permit agent") {
				t.Fatalf("agent permit with %+v", in)
			}
		}
	}
	// A malformed id or endpoint is refused, not turned into a broken or
	// wider filter.
	if _, err := buildWFPPlan(wfpPlanInput{Allow: pfx("203.0.113.10"), AgentAppID: []byte("abc"), AgentEndpoints: testEndpoints, Opts: agentOpts()}); err == nil {
		t.Fatal("malformed app id accepted")
	}
	for _, ep := range []string{"0.0.0.0:443", "[::]:443", "203.0.113.10:0", "224.0.0.1:443"} {
		in := wfpPlanInput{Allow: pfx("203.0.113.10"), AgentAppID: id,
			AgentEndpoints: []netip.AddrPort{netip.MustParseAddrPort(ep)}, Opts: agentOpts()}
		if _, err := buildWFPPlan(in); err == nil {
			t.Fatalf("endpoint %s accepted", ep)
		}
	}
	if _, err := buildWFPPlan(wfpPlanInput{Allow: pfx("203.0.113.10"), AgentAppID: id,
		AgentEndpoints: []netip.AddrPort{{}}, Opts: agentOpts()}); err == nil {
		t.Fatal("zero endpoint accepted")
	}
	// Endpoints are normalised: order and duplicates do not change the plan.
	a, _ := buildWFPPlan(wfpPlanInput{Allow: pfx("203.0.113.10"), AgentAppID: id,
		AgentEndpoints: []netip.AddrPort{testEndpoints[1], testEndpoints[0], netip.MustParseAddrPort("[::ffff:203.0.113.10]:443")}, Opts: agentOpts()})
	if planSignature(a) != planSignature(mustPlan(t, id)) {
		t.Fatal("endpoint order or mapping changed the plan")
	}
}

func mustPlan(t *testing.T, id []byte) []wfpFilterSpec {
	t.Helper()
	p, err := buildWFPPlan(wfpPlanInput{Allow: pfx("203.0.113.10"), AgentAppID: id, AgentEndpoints: testEndpoints, Opts: agentOpts()})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWFPPlanOptions(t *testing.T) {
	in := wfpPlanInput{Allow: pfx("203.0.113.10", "2001:db8::/64"), Resolvers: addrs("10.0.0.53", "fd00::53"),
		AgentAppID: utf16z(agentPath), AgentEndpoints: testEndpoints, Opts: IsolationOptions{AllowAgent: true}}
	plan, err := buildWFPPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range plan {
		if strings.HasPrefix(f.Name, "permit dns") || strings.HasPrefix(f.Name, "permit dhcp") {
			t.Fatalf("DNS/DHCP permitted against policy: %+v", f)
		}
		for _, c := range f.Conditions {
			if (c.Field == fieldRemotePort || c.Field == fieldLocalPort) && (c.U16 == 53 || c.U16 == 67 || c.U16 == 68 || c.U16 == 546 || c.U16 == 547) &&
				!strings.HasPrefix(f.Name, "permit ndp") {
				t.Fatalf("port %d open: %+v", c.U16, f)
			}
		}
	}
	// Neighbour discovery stays: without it no IPv6 allow host answers.
	if len(findFilters(plan, wfpConnectV6, "permit ndp")) != 1 || len(findFilters(plan, wfpRecvV6, "permit ndp")) != 1 {
		t.Fatal("ndp missing")
	}
	full, _ := buildWFPPlan(wfpPlanInput{Allow: in.Allow, Resolvers: in.Resolvers, Opts: DefaultIsolationOptions()})
	if planSignature(full) == planSignature(plan) {
		t.Fatal("options do not change the plan signature")
	}
}

func TestWFPFirewallAgentAppID(t *testing.T) {
	eng := newFakeWFP()
	fw := newWFPFirewall(t.TempDir(), eng.opener(), nil)
	calls := 0
	fw.appID = func() ([]byte, error) { calls++; return utf16z(agentPath), nil }
	fw.endpoints = testEndpoints
	ctx := context.Background()
	if _, err := fw.Isolate(ctx, pfx("203.0.113.10"), agentOpts()); err != nil {
		t.Fatal(err)
	}
	rec, err := fw.readRecord()
	if err != nil || rec.AgentApp != agentPath || !rec.Options.AllowAgent ||
		strings.Join(rec.AgentEndpoints, ",") != "203.0.113.10:443,[2001:db8::10]:443" {
		t.Fatalf("record %+v %v", rec, err)
	}
	if n := len(findFilters(rec.Filters, wfpConnectV4, "permit agent")); n != 1 {
		t.Fatalf("agent permits %d", n)
	}
	if fw.FilterCount() != len(rec.Filters) || len(eng.filters) != len(rec.Filters) {
		t.Fatalf("count %d / engine %d / record %d", fw.FilterCount(), len(eng.filters), len(rec.Filters))
	}
	// New control-plane address: the plan changes and the permit follows.
	fw.endpoints = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:8443")}
	if _, err := fw.Isolate(ctx, pfx("203.0.113.10"), agentOpts()); err != nil {
		t.Fatal(err)
	}
	rec, _ = fw.readRecord()
	if got := findFilters(rec.Filters, wfpConnectV4, "permit agent"); len(got) != 1 || got[0].Name != "permit agent 198.51.100.7:8443 out" ||
		len(findFilters(rec.Filters, wfpConnectV6, "permit agent")) != 0 || len(eng.filters) != len(rec.Filters) {
		t.Fatalf("permit did not follow the endpoint: %+v", rec.Filters)
	}
	// Without the option, and with allow hosts open to every process, the
	// id is not even looked up; the plan changes, so the old filters are
	// replaced and the agent permit is gone.
	open := DefaultIsolationOptions()
	open.AllowHostsAnyProcess = true
	if _, err := fw.Isolate(ctx, pfx("203.0.113.10"), open); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("app id looked up %d times", calls)
	}
	rec, _ = fw.readRecord()
	if rec.AgentApp != "" || len(rec.AgentEndpoints) != 0 || len(findFilters(rec.Filters, wfpConnectV4, "permit agent")) != 0 || len(eng.filters) != len(rec.Filters) {
		t.Fatalf("agent permit left: %+v", rec)
	}
	// No endpoints (runtime cannot say): no agent permit; the id is still
	// used for the agent-only allow-host permit (SR2-04).
	fw.endpoints = nil
	if _, err := fw.Isolate(ctx, pfx("203.0.113.10"), agentOpts()); err != nil {
		t.Fatal(err)
	}
	rec, _ = fw.readRecord()
	if calls != 3 || len(findFilters(rec.Filters, wfpConnectV4, "permit agent")) != 0 || len(rec.AgentEndpoints) != 0 {
		t.Fatal("agent permit without endpoints")
	}
	if h := findFilters(rec.Filters, wfpConnectV4, "permit host"); len(h) != 1 || len(h[0].Conditions) != 3 || h[0].Conditions[1].Field != fieldAppID {
		t.Fatalf("allow host not limited to the agent image: %+v", h)
	}
	// A failing lookup isolates without the agent permit (stricter).
	fw.endpoints = testEndpoints
	fw.appID = func() ([]byte, error) { return nil, errors.New("no id") }
	if _, err := fw.Isolate(ctx, pfx("203.0.113.10"), agentOpts()); err != nil {
		t.Fatal(err)
	}
	rec, _ = fw.readRecord()
	if len(findFilters(rec.Filters, wfpConnectV4, "permit agent")) != 0 {
		t.Fatal("agent permit without an id")
	}
	if err := fw.Release(ctx); err != nil || len(eng.filters) != 0 {
		t.Fatalf("release: %v, %d left", err, len(eng.filters))
	}
}

func TestParseIsolationOptions(t *testing.T) {
	c, err := ParseConfig(nil)
	if err != nil || c.Isolation != DefaultIsolationOptions() {
		t.Fatalf("defaults %+v %v", c.Isolation, err)
	}
	c, err = ParseConfig(json.RawMessage(`{"isolation":{"allow_dns":false}}`))
	if err != nil || c.Isolation != (IsolationOptions{AllowDNS: false, AllowDHCP: true}) {
		t.Fatalf("%+v %v", c.Isolation, err)
	}
	c, err = ParseConfig(json.RawMessage(`{"isolation":{"allow_dhcp":false,"allow_agent":false}}`))
	if err != nil || c.Isolation != (IsolationOptions{AllowDNS: true}) {
		t.Fatalf("%+v %v", c.Isolation, err)
	}
	// SR2-03: the agent permit is off unless the policy turns it on.
	if DefaultIsolationOptions().AllowAgent {
		t.Fatal("allow_agent defaults to true")
	}
	c, err = ParseConfig(json.RawMessage(`{"isolation":{"allow_agent":true}}`))
	if err != nil || !c.Isolation.AllowAgent {
		t.Fatalf("%+v %v", c.Isolation, err)
	}
	if _, err := ParseConfig(json.RawMessage(`{"isolation":{"allow_dns":"no"}}`)); err == nil {
		t.Fatal("bad type accepted")
	}
}

func TestNetshHonoursOptions(t *testing.T) {
	args := isolationRuleArgsOpts(pfx("203.0.113.10"), IsolationOptions{})
	for _, a := range args {
		j := strings.Join(a, " ")
		if strings.Contains(j, "port=53") || strings.Contains(j, "port=67") || strings.Contains(j, "port=547") {
			t.Fatalf("DNS/DHCP rule against policy: %s", j)
		}
	}
	if len(args) != 2 {
		t.Fatalf("%d rules, want 2 (allow host in/out)", len(args))
	}
	if n := len(isolationRuleArgsOpts(pfx("203.0.113.10"), IsolationOptions{AllowDNS: true})); n != 4 {
		t.Fatalf("dns only: %d rules", n)
	}
}

// optResponder records the options it was given before each Isolate.
type optResponder struct {
	fakeResponder
	opts []IsolationOptions
}

func (o *optResponder) SetIsolationOptions(x IsolationOptions) { o.opts = append(o.opts, x) }

func (o *optResponder) IsolationHealth() (bool, string) {
	if len(o.isolated) > 0 {
		return false, "isolation: WFP active, 9 persistent filters"
	}
	return false, ""
}

// TestIsolationOptionsRecordedAndReapplied: the options in force when the
// command ran are the ones re-applied after a restart, even before (or
// whatever) the policy says then — a reboot never loosens an isolation.
func TestIsolationOptionsRecordedAndReapplied(t *testing.T) {
	dir := t.TempDir()
	o1 := &optResponder{}
	o1.watchFeed = make(chan ProcInfo, 1)
	rt := &moduletest.Runtime{Dir: dir, Module: Name}
	m1 := newWith(func(module.Runtime) (Responder, error) { return o1, nil })
	if err := m1.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	if err := m1.ApplyPolicy(json.RawMessage(`{"allow_hosts":["10.1.1.1"],"isolation":{"allow_dns":false,"allow_agent":false}}`)); err != nil {
		t.Fatal(err)
	}
	if r := m1.Execute(context.Background(), cmd(command.IsolateEndpoint, nil)); r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	want := IsolationOptions{AllowDHCP: true}
	if len(o1.opts) != 1 || o1.opts[0] != want {
		t.Fatalf("options given %+v", o1.opts)
	}
	if h := m1.Health(); h.State != module.Healthy || !strings.Contains(h.Detail, "WFP active") {
		t.Fatalf("health %+v", h)
	}
	_ = m1.Stop(context.Background())

	o2 := &optResponder{}
	o2.watchFeed = make(chan ProcInfo, 1)
	m2 := newWith(func(module.Runtime) (Responder, error) { return o2, nil })
	if err := m2.Start(context.Background(), &moduletest.Runtime{Dir: dir, Module: Name}); err != nil {
		t.Fatal(err)
	}
	defer m2.Stop(context.Background())
	if len(o2.opts) != 1 || o2.opts[0] != want || len(o2.isolated) != 1 {
		t.Fatalf("re-apply options %+v isolated %v", o2.opts, o2.isolated)
	}
}

// TestWFPPlanScopes (SR2-04): DNS, DHCP and the allow hosts are limited to
// service and agent identities by default; the "any process" switches
// restore the pre-round-5 shapes, nothing wider.
func TestWFPPlanScopes(t *testing.T) {
	in := goldenPlanInput()
	in.Opts.AllowAgent = false
	strict, err := buildWFPPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	users := func(f wfpFilterSpec) string {
		for _, c := range f.Conditions {
			if c.Field == fieldUserID {
				return wfp.SDDL(c.SIDs)
			}
		}
		return ""
	}
	for _, f := range strict {
		switch {
		case strings.HasPrefix(f.Name, "permit dns"):
			if users(f) != "O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;NS)" {
				t.Fatalf("dns open to everyone: %+v", f)
			}
		case strings.HasPrefix(f.Name, "permit dhcp"):
			if users(f) != "O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;LS)(A;;CC;;;NS)" {
				t.Fatalf("dhcp open to everyone: %+v", f)
			}
		case strings.HasPrefix(f.Name, "permit host"):
			if f.Layer.inbound() || users(f) != "O:SYG:SYD:(A;;CC;;;SY)" {
				t.Fatalf("allow host open: %+v", f)
			}
		}
	}
	in.Opts.AllowHostsAnyProcess, in.Opts.DNSDHCPAnyProcess = true, true
	open, err := buildWFPPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range open {
		if users(f) != "" {
			t.Fatalf("user condition with any-process switches: %+v", f)
		}
		for _, c := range f.Conditions {
			if c.Field == fieldAppID {
				t.Fatalf("app id condition without the agent permit: %+v", f)
			}
		}
	}
	for _, l := range wfpLayers {
		if n := len(findFilters(open, l, "permit host")); n != 1 {
			t.Fatalf("%s: %d host permits with allow_hosts_any_process", l, n)
		}
	}
	if planSignature(open) == planSignature(strict) {
		t.Fatal("switches do not change the plan")
	}
	// DHCP stays on its ports either way.
	for _, p := range [][]wfpFilterSpec{strict, open} {
		for _, f := range findFilters(p, wfpConnectV4, "permit dhcp ") {
			if f.Conditions[1].U16 != 68 || f.Conditions[2].U16 != 67 {
				t.Fatalf("dhcp ports %+v", f)
			}
		}
	}
	c, err := ParseConfig(json.RawMessage(`{"isolation":{"allow_hosts_any_process":true,"dns_dhcp_any_process":true}}`))
	if err != nil || !c.Isolation.AllowHostsAnyProcess || !c.Isolation.DNSDHCPAnyProcess {
		t.Fatalf("%+v %v", c.Isolation, err)
	}
	if d := DefaultIsolationOptions(); d.AllowHostsAnyProcess || d.DNSDHCPAnyProcess {
		t.Fatalf("defaults not strict: %+v", d)
	}
}
