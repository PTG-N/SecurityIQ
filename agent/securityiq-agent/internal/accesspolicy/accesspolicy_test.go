package accesspolicy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

// Golden vector, also pinned by the control plane (access/wire/access-policy.spec.ts).
const goldenDoc = `{"format":"securityiq.access-policy/v1"}`
const goldenBytes = "27:securityiq-access-policy-v1\n4:gw-1\n1:7\n10:1765195200\n10:1765196100\n" +
	"64:596c00dbeb920d96c5e310f6af80b4773e15483c46666b52609f29bf2c19c9dd\n"

func TestSigningBytesGolden(t *testing.T) {
	if got := string(SigningBytes("gw-1", "7", 1765195200, 1765196100, []byte(goldenDoc))); got != goldenBytes {
		t.Fatalf("signing bytes:\n%q\nwant\n%q", got, goldenBytes)
	}
}

func TestAppMatching(t *testing.T) {
	m, err := App{ID: "wiki", Hosts: []string{"wiki.corp.test", "*.dev.corp.test", "10.1.0.0/16", "fd00::1"},
		Ports: []PortSpec{"443", "8000-8010"}}.Compile()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host string
		port uint16
		want bool
	}{
		{"wiki.corp.test", 443, true}, {"WIKI.corp.test.", 443, true}, {"wiki.corp.test", 80, false},
		{"a.dev.corp.test", 8005, true}, {"dev.corp.test", 443, false}, {"evilwiki.corp.test", 443, false},
		{"x.dev.corp.test.evil", 443, false}, {"10.1.2.3", 443, true}, {"10.2.0.1", 443, false},
		{"[fd00::1]", 443, true}, {"fd00::2", 443, false}, {"::ffff:10.1.0.5", 443, true},
	} {
		if got := m.Matches(c.host, c.port); got != c.want {
			t.Errorf("%s:%d = %v, want %v", c.host, c.port, got, c.want)
		}
	}
	for _, bad := range []App{
		{ID: "Bad", Hosts: []string{"a.test"}, Ports: []PortSpec{"1"}},
		{ID: "a", Hosts: []string{"0.0.0.0/0"}, Ports: []PortSpec{"1"}},
		{ID: "a", Hosts: []string{"*.test"}, Ports: []PortSpec{"1"}},
		{ID: "a", Hosts: []string{"a b"}, Ports: []PortSpec{"1"}},
		{ID: "a", Hosts: []string{"a.test"}, Ports: []PortSpec{"0"}},
		{ID: "a", Hosts: []string{"a.test"}, Ports: []PortSpec{"9-3"}},
		{ID: "a", Hosts: []string{"a.test"}},
	} {
		if _, err := bad.Compile(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	var ports []PortSpec
	if err := json.Unmarshal([]byte(`[443,"8000-8001"]`), &ports); err != nil || ports[0] != "443" {
		t.Fatalf("ports from JSON numbers and strings: %v %v", ports, err)
	}
}

func testPolicy(now time.Time) Document {
	return Document{
		Format: Format, GatewayID: "gw-1", Version: "3", IssuedAt: now.Unix(), ExpiresAt: now.Add(15 * time.Minute).Unix(),
		Apps: []App{
			{ID: "wiki", Hosts: []string{"wiki.corp.test"}, Ports: []PortSpec{"443"}},
			{ID: "db", Hosts: []string{"10.9.0.0/24"}, Ports: []PortSpec{"5432"}, Gateways: []string{"gw-2"}},
			{ID: "hr", Hosts: []string{"hr.corp.test"}, Ports: []PortSpec{"443"}},
		},
		Rules: []Rule{
			{ID: "r-deny-contractors", AppID: "wiki", Priority: 10, Action: "deny", DeviceGroups: []string{"contractors"}},
			{ID: "r-wiki", AppID: "wiki", Priority: 20, Action: "allow", Require: Require{HealthyAgent: true, PosturePass: true}},
			{ID: "r-db", AppID: "db", Priority: 1, Action: "allow"},
			{ID: "r-hr", AppID: "hr", Priority: 1, Action: "allow", Users: []string{"alice"}},
		},
		Devices: []DeviceState{
			{DeviceID: "DEV-A", Group: "staff", Users: []string{`CORP\alice`}, CertSHA256: []string{"aa"}, StateAt: now.Unix(), AgentHealthy: true, PostureAt: now.Unix()},
			{DeviceID: "DEV-C", Group: "contractors", CertSHA256: []string{"cc"}, StateAt: now.Unix(), AgentHealthy: true, PostureAt: now.Unix()},
			{DeviceID: "DEV-I", CertSHA256: []string{"ii"}, Isolated: true, StateAt: now.Unix(), AgentHealthy: true},
			{DeviceID: "DEV-P", CertSHA256: []string{"pp"}, StateAt: now.Unix(), AgentHealthy: true, PostureAt: now.Unix(), PostureCriticalFailures: 2},
			{DeviceID: "DEV-U", CertSHA256: []string{"uu"}, StateAt: now.Unix(), AgentHealthy: false, PostureAt: now.Unix()},
			{DeviceID: "DEV-S", CertSHA256: []string{"ss"}, StateAt: now.Add(-time.Hour).Unix(), AgentHealthy: true, PostureAt: now.Unix()},
		},
	}
}

func TestDecide(t *testing.T) {
	now := time.Unix(1765195200, 0)
	p, err := Compile(testPolicy(now))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		r    Request
		want string
		rule string
	}{
		{"allowed", Request{DeviceID: "DEV-A", CertSHA256: "AA", AppID: "wiki", Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonAllowed, "r-wiki"},
		{"app found by target", Request{DeviceID: "DEV-A", CertSHA256: "aa", Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonAllowed, "r-wiki"},
		{"unknown device", Request{DeviceID: "DEV-X", CertSHA256: "aa", AppID: "wiki", Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonUnknownDevice, ""},
		{"superseded certificate", Request{DeviceID: "DEV-A", CertSHA256: "bb", AppID: "wiki", Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonUnknownDevice, ""},
		{"target outside the app", Request{DeviceID: "DEV-A", CertSHA256: "aa", AppID: "wiki", Host: "intranet.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonNotAnApp, ""},
		{"wrong port", Request{DeviceID: "DEV-A", CertSHA256: "aa", AppID: "wiki", Host: "wiki.corp.test", Port: 22, GatewayID: "gw-1"}, ReasonNotAnApp, ""},
		{"wrong gateway", Request{DeviceID: "DEV-A", CertSHA256: "aa", AppID: "db", Host: "10.9.0.5", Port: 5432, GatewayID: "gw-1"}, ReasonWrongGateway, ""},
		{"isolated", Request{DeviceID: "DEV-I", CertSHA256: "ii", AppID: "wiki", Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonIsolated, ""},
		{"rule deny", Request{DeviceID: "DEV-C", CertSHA256: "cc", AppID: "wiki", Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonRuleDeny, "r-deny-contractors"},
		{"posture failed", Request{DeviceID: "DEV-P", CertSHA256: "pp", AppID: "wiki", Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonPostureFailed, "r-wiki"},
		{"unhealthy", Request{DeviceID: "DEV-U", CertSHA256: "uu", AppID: "wiki", Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonAgentUnhealthy, "r-wiki"},
		{"stale state", Request{DeviceID: "DEV-S", CertSHA256: "ss", AppID: "wiki", Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonPostureStale, "r-wiki"},
		{"user rule matches DOMAIN\\user", Request{DeviceID: "DEV-A", CertSHA256: "aa", AppID: "hr", Host: "hr.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonAllowed, "r-hr"},
		{"user rule, other user", Request{DeviceID: "DEV-C", CertSHA256: "cc", AppID: "hr", Host: "hr.corp.test", Port: 443, GatewayID: "gw-1"}, ReasonNoRule, ""},
	} {
		d := p.Decide(c.r, now)
		if d.Reason != c.want || d.RuleID != c.rule || d.Allow != (c.want == ReasonAllowed) {
			t.Errorf("%s: got %+v, want %s (rule %q)", c.name, d, c.want, c.rule)
		}
	}
	if d := p.Decide(Request{DeviceID: "DEV-A", CertSHA256: "aa", AppID: "wiki", Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1"},
		now.Add(16*time.Minute)); d.Reason != ReasonPolicyStale {
		t.Fatalf("expired document: %+v", d)
	}
	var nilPolicy *Policy
	if d := nilPolicy.Decide(Request{}, now); d.Reason != ReasonPolicyStale {
		t.Fatalf("no document: %+v", d)
	}
}

func sign(t *testing.T, key ed25519.PrivateKey, d Document) Envelope {
	t.Helper()
	raw, _ := json.Marshal(d)
	return Envelope{Document: raw, Version: d.Version, IssuedAt: d.IssuedAt, ExpiresAt: d.ExpiresAt,
		Signature: ed25519.Sign(key, SigningBytes(d.GatewayID, d.Version, d.IssuedAt, d.ExpiresAt, raw))}
}

func TestVerify(t *testing.T) {
	now := time.Unix(1765195200, 0)
	pub, key, _ := ed25519.GenerateKey(nil)
	k := sigkey.FromEd25519(pub)
	d := testPolicy(now)
	env := sign(t, key, d)
	p, err := Verify(env, k, "gw-1", "2", now)
	if err != nil || p.App("wiki") == nil {
		t.Fatalf("valid document: %v", err)
	}
	// JSON round trip of the envelope (base64 bytes).
	raw, _ := json.Marshal(env)
	var back Envelope
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(back, k, "gw-1", "", now); err != nil {
		t.Fatalf("after JSON: %v", err)
	}

	cases := map[string]func() (Envelope, string, string, time.Time){
		"other gateway": func() (Envelope, string, string, time.Time) { return env, "gw-2", "", now },
		"rollback":      func() (Envelope, string, string, time.Time) { return env, "gw-1", "4", now },
		"expired":       func() (Envelope, string, string, time.Time) { return env, "gw-1", "", now.Add(time.Hour) },
		"tampered body": func() (Envelope, string, string, time.Time) {
			e := env
			e.Document = append([]byte(nil), env.Document...)
			e.Document[10] ^= 1
			return e, "gw-1", "", now
		},
		"version changed": func() (Envelope, string, string, time.Time) { e := env; e.Version = "9"; return e, "gw-1", "", now },
		"unsigned field mismatch": func() (Envelope, string, string, time.Time) {
			d2 := d
			d2.Version = "8"
			raw, _ := json.Marshal(d2)
			e := Envelope{Document: raw, Version: "3", IssuedAt: d.IssuedAt, ExpiresAt: d.ExpiresAt,
				Signature: ed25519.Sign(key, SigningBytes("gw-1", "3", d.IssuedAt, d.ExpiresAt, raw))}
			return e, "gw-1", "", now
		},
		"too long-lived": func() (Envelope, string, string, time.Time) {
			d2 := d
			d2.ExpiresAt = d.IssuedAt + int64(48*time.Hour/time.Second)
			return sign(t, key, d2), "gw-1", "", now
		},
		"bad rule": func() (Envelope, string, string, time.Time) {
			d2 := d
			d2.Rules = append([]Rule{{ID: "x", AppID: "nope", Action: "allow"}}, d.Rules...)
			return sign(t, key, d2), "gw-1", "", now
		},
	}
	for name, f := range cases {
		e, gw, min, at := f()
		if _, err := Verify(e, k, gw, min, at); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Verify(env, k, "gw-1", "", now.Add(time.Hour)); !errors.Is(err, ErrStale) {
		t.Fatalf("stale error: %v", err)
	}
	if _, err := Verify(env, sigkey.PublicKey{}, "gw-1", "", now); err == nil || !strings.Contains(err.Error(), "command key") {
		t.Fatalf("no key: %v", err)
	}
}

func TestSplitTargetAndForbidden(t *testing.T) {
	for in, ok := range map[string]bool{"wiki.corp.test:443": true, "[fd00::1]:22": true, "10.0.0.1:0": false,
		"bad host:1": false, "x:99999": false, "noport": false} {
		if _, _, err := SplitTarget(in); (err == nil) != ok {
			t.Errorf("%s: %v", in, err)
		}
	}
}
