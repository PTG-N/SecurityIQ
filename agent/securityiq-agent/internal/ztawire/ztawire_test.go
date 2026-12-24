package ztawire

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/accesstest"
	"github.com/securityiq/agent/internal/sigkey"
)

// Golden vectors, also pinned by the control plane (access/zta-wire.spec.ts).
const (
	goldenBroker = "27:securityiq-access-broker-v1\n5:brk-1\n1:7\n10:1765195200\n10:1765196100\n" +
		"64:9cbfcbd60ab55fc7421b27e26e84ae3dea4bf51b0fd424d3cfb8cb0b92d40386\n"
	goldenConnector = "30:securityiq-access-connector-v1\n6:conn-1\n1:7\n10:1765195200\n10:1765196100\n" +
		"64:438371d3343449e730a7df5919016b424632557340862081d79ab809b2488705\n"
)

func TestSigningBytesGolden(t *testing.T) {
	if got := string(SigningBytes(BrokerSigningDomain, "brk-1", "7", 1765195200, 1765196100, []byte(`{"format":"securityiq.access-broker/v1"}`))); got != goldenBroker {
		t.Fatalf("broker signing bytes:\n%q", got)
	}
	if got := string(SigningBytes(ConnectorSigningDomain, "conn-1", "7", 1765195200, 1765196100, []byte(`{"format":"securityiq.access-connector/v1"}`))); got != goldenConnector {
		t.Fatalf("connector signing bytes:\n%q", got)
	}
}

func sign(t *testing.T, key ed25519.PrivateKey, domain, id string, doc interface{}, version string, iat, exp int64) Envelope {
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Envelope{Document: raw, Version: version, IssuedAt: iat, ExpiresAt: exp,
		Signature: ed25519.Sign(key, SigningBytes(domain, id, version, iat, exp, raw))}
}

func TestVerifyBroker(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	k := sigkey.FromEd25519(pub)
	now := time.Now()
	iat, exp := now.Unix(), now.Add(15*time.Minute).Unix()
	doc := BrokerDocument{Format: BrokerFormat, BrokerID: "brk-1", Version: "10", IssuedAt: iat, ExpiresAt: exp,
		Apps:       []accesspolicy.App{{ID: "wiki", Hosts: []string{"wiki.corp.test"}, Ports: []accesspolicy.PortSpec{"443"}}},
		Rules:      []accesspolicy.Rule{{ID: "r1", AppID: "wiki", Action: "allow", IdPGroups: []string{"g"}, Require: accesspolicy.Require{MFA: true}}},
		Connectors: []ConnectorEntry{{ID: "conn-1", DeviceID: "DEV-C", CertSHA256: []string{strings.Repeat("ab", 32)}, Apps: []string{"wiki"}}},
	}
	env := sign(t, key, BrokerSigningDomain, "brk-1", doc, "10", iat, exp)
	b, err := VerifyBroker(env, k, "brk-1", "9", now)
	if err != nil {
		t.Fatal(err)
	}
	if b.ConnectorByCert(strings.Repeat("AB", 32)) == nil || b.Doc.Settings.WithdrawWithinSeconds != DefaultWithdraw || b.Doc.Settings.RecheckSeconds != 5 {
		t.Fatalf("compiled: %+v", b.Doc.Settings)
	}
	for name, c := range map[string]func() (Envelope, string, string, time.Time){
		"other broker id": func() (Envelope, string, string, time.Time) { return env, "brk-2", "", now },
		"rollback":        func() (Envelope, string, string, time.Time) { return env, "brk-1", "11", now },
		"expired":         func() (Envelope, string, string, time.Time) { return env, "brk-1", "", now.Add(time.Hour) },
		"tampered": func() (Envelope, string, string, time.Time) {
			e := env
			e.Document = []byte(strings.Replace(string(env.Document), "wiki.corp.test", "db.corp.test", 1))
			return e, "brk-1", "", now
		},
		"access-policy domain": func() (Envelope, string, string, time.Time) {
			e := env
			e.Signature = ed25519.Sign(key, accesspolicy.SigningBytes("brk-1", "10", iat, exp, env.Document))
			return e, "brk-1", "", now
		},
		"connector domain": func() (Envelope, string, string, time.Time) {
			e := env
			e.Signature = ed25519.Sign(key, SigningBytes(ConnectorSigningDomain, "brk-1", "10", iat, exp, env.Document))
			return e, "brk-1", "", now
		},
	} {
		e, id, minV, at := c()
		if _, err := VerifyBroker(e, k, id, minV, at); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := VerifyBroker(env, sigkey.PublicKey{}, "brk-1", "", now); err == nil {
		t.Error("no key: accepted")
	}
	// Apps bound to gateways, unknown connector apps and bad settings refuse the whole document.
	bad := doc
	bad.Connectors = []ConnectorEntry{{ID: "conn-1", DeviceID: "D", Apps: []string{"nope"}}}
	if _, err := CompileBroker(bad); err == nil {
		t.Error("connector serving an unknown app accepted")
	}
	bad = doc
	bad.Settings.WithdrawWithinSeconds = 5
	if _, err := CompileBroker(bad); err == nil {
		t.Error("withdraw_within_seconds 5 accepted")
	}
	bad = doc
	bad.Apps = []accesspolicy.App{{ID: "wiki", Hosts: []string{"wiki.corp.test"}, Ports: []accesspolicy.PortSpec{"443"}, Gateways: []string{"gw"}}}
	if _, err := CompileBroker(bad); err == nil {
		t.Error("app with gateways accepted")
	}
}

func TestVerifyConnector(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	k := sigkey.FromEd25519(pub)
	now := time.Now()
	iat, exp := now.Unix(), now.Add(15*time.Minute).Unix()
	gw := accesstest.NewGateway("broker.test")
	doc := ConnectorDocument{Format: ConnectorFormat, ConnectorID: "conn-1", Version: strconv.FormatInt(now.UnixNano(), 10), IssuedAt: iat, ExpiresAt: exp,
		Apps:    []accesspolicy.App{{ID: "db", Hosts: []string{"10.1.0.0/24"}, Ports: []accesspolicy.PortSpec{"5432"}}},
		Brokers: []BrokerEndpoint{{ID: "brk-1", Address: "broker.test:8443", ServerName: "broker.test", CertificatePEM: string(gw.PEM)}}}
	env := sign(t, key, ConnectorSigningDomain, "conn-1", doc, doc.Version, iat, exp)
	c, err := VerifyConnector(env, k, "conn-1", "", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		app, host string
		port      uint16
		ok        bool
	}{{"db", "10.1.0.7", 5432, true}, {"db", "10.1.1.7", 5432, false}, {"db", "10.1.0.7", 22, false}, {"db", "db.corp.test", 5432, false}, {"other", "10.1.0.7", 5432, false}} {
		if _, ok := c.Allows(x.app, x.host, x.port); ok != x.ok {
			t.Errorf("Allows(%s %s:%d) = %v", x.app, x.host, x.port, ok)
		}
	}
	if _, err := VerifyConnector(env, k, "conn-2", "", now); err == nil {
		t.Error("other connector id accepted")
	}
	nopin := doc
	nopin.Brokers = []BrokerEndpoint{{ID: "brk-1", Address: "broker.test:8443", ServerName: "broker.test"}}
	if _, err := CompileConnector(nopin); err == nil {
		t.Error("broker without a pinned certificate accepted")
	}
	var nilc *Connector
	if !nilc.Stale(now) {
		t.Error("nil configuration not stale")
	}
	if _, ok := nilc.Allows("db", "10.1.0.7", 5432); ok {
		t.Error("nil configuration allowed a target")
	}
}
