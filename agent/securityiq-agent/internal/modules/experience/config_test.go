package experience

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func testCertPEM(t *testing.T, isCA bool) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "SIQ test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: isCA, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestConfigMissingSectionIsDisabled(t *testing.T) {
	for _, in := range []string{"", "null", "  "} {
		s, err := parseConfig(json.RawMessage(in))
		if err != nil || s.enabled {
			t.Fatalf("%q: enabled=%v err=%v", in, s.enabled, err)
		}
		if s.sample != time.Minute || s.report != 5*time.Minute || s.probe != 5*time.Minute || s.accessProxy != "127.0.0.1:3128" {
			t.Fatalf("defaults: %+v", s)
		}
	}
	s, err := parseConfig(json.RawMessage(`{}`))
	if err != nil || s.enabled || !s.collectNetwork || !s.collectCrashes || !s.collectBoot {
		t.Fatalf("{}: %+v %v", s, err)
	}
}

func TestConfigFullSection(t *testing.T) {
	ca := testCertPEM(t, true)
	sec, _ := json.Marshal(map[string]interface{}{
		"enabled": true, "sample_interval": "30s", "report_interval": "2m", "probe_interval": "1m", "probe_timeout": "5s",
		"collect_network": false, "collect_crashes": true, "collect_boot": false, "access_proxy": "[::1]:3128",
		"ca_certificates_pem": ca,
		"targets": []map[string]interface{}{
			{"id": "intranet", "name": "Intranet", "url": "https://intranet.quest.example/health?x=1", "slow_ms": 800},
			{"id": "erp.gw", "url": "https://erp.internal:8443", "method": "HEAD", "via_access": true, "expect_status": []int{200, 401}, "max_body_bytes": 0},
		},
	})
	s, err := parseConfig(sec)
	if err != nil {
		t.Fatal(err)
	}
	if !s.enabled || s.sample != 30*time.Second || s.report != 2*time.Minute || s.probe != time.Minute || s.probeTimeout != 5*time.Second {
		t.Fatalf("intervals: %+v", s)
	}
	if s.collectNetwork || s.collectBoot || !s.collectCrashes || s.accessProxy != "[::1]:3128" || len(s.extraRoots) != 1 {
		t.Fatalf("switches: %+v", s)
	}
	if len(s.targets) != 2 || s.targets[0].SlowMs != 800 || s.targets[0].Method != "GET" || s.targets[0].MaxBody != defaultMaxBody {
		t.Fatalf("target 0: %+v", s.targets[0])
	}
	t1 := s.targets[1]
	if t1.Method != "HEAD" || !t1.ViaAccess || !t1.expected(401) || t1.expected(302) || t1.MaxBody != 0 || t1.URL.Path != "/" || t1.Host() != "erp.internal" {
		t.Fatalf("target 1: %+v", t1)
	}
	if !s.targets[0].expected(302) || s.targets[0].expected(404) {
		t.Fatal("default expected statuses are 200-399")
	}
}

func TestConfigRefusals(t *testing.T) {
	target := func(extra string) string {
		return `{"enabled":true,"targets":[{"id":"a","url":"https://a.example/"` + extra + `}]}`
	}
	cases := map[string]string{
		"unknown key":             `{"enabled":true,"interval":"5m"}`,
		"unknown target key":      target(`,"headers":{"Cookie":"x"}`),
		"command key":             target(`,"command":"curl"`),
		"http url":                `{"targets":[{"id":"a","url":"http://a.example/"}]}`,
		"user info":               `{"targets":[{"id":"a","url":"https://u:p@a.example/"}]}`,
		"fragment":                `{"targets":[{"id":"a","url":"https://a.example/#x"}]}`,
		"no host":                 `{"targets":[{"id":"a","url":"https:///x"}]}`,
		"file url":                `{"targets":[{"id":"a","url":"file:///etc/passwd"}]}`,
		"bad port":                `{"targets":[{"id":"a","url":"https://a.example:0/"}]}`,
		"backslash":               `{"targets":[{"id":"a","url":"https://a.example\\x"}]}`,
		"post":                    target(`,"method":"POST"`),
		"bad id":                  `{"targets":[{"id":"A b","url":"https://a.example/"}]}`,
		"duplicate id":            `{"targets":[{"id":"a","url":"https://a.example/"},{"id":"a","url":"https://b.example/"}]}`,
		"slow too small":          target(`,"slow_ms":10`),
		"body too large":          target(`,"max_body_bytes":2000000`),
		"status out of range":     target(`,"expect_status":[42]`),
		"proxy not loopback":      `{"access_proxy":"10.0.0.1:3128"}`,
		"proxy name":              `{"access_proxy":"localhost:3128"}`,
		"sample too short":        `{"sample_interval":"1s"}`,
		"report shorter":          `{"sample_interval":"5m","report_interval":"1m"}`,
		"probe too long":          `{"probe_interval":"2h"}`,
		"timeout too long":        `{"probe_timeout":"5m"}`,
		"bad duration":            `{"probe_interval":"soon"}`,
		"not a CA":                `{"ca_certificates_pem":` + jsonString(testCertPEM(t, false)) + `}`,
		"not PEM":                 `{"ca_certificates_pem":"hello"}`,
		"trailing data":           `{"enabled":true} {"enabled":false}`,
		"verification switch off": `{"insecure_skip_verify":true}`,
	}
	for name, in := range cases {
		if _, err := parseConfig(json.RawMessage(in)); err == nil {
			t.Errorf("%s: accepted %s", name, in)
		}
	}
	var many []string
	for i := 0; i < maxTargets+1; i++ {
		many = append(many, `{"id":"t`+string(rune('a'+i%26))+strings.Repeat("x", i/26)+`","url":"https://a.example/"}`)
	}
	if _, err := parseConfig(json.RawMessage(`{"targets":[` + strings.Join(many, ",") + `]}`)); err == nil {
		t.Error("33 targets accepted")
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestTargetsKeyChangesWithTargets(t *testing.T) {
	a, _ := parseConfig(json.RawMessage(`{"targets":[{"id":"a","url":"https://a.example/"}]}`))
	b, _ := parseConfig(json.RawMessage(`{"targets":[{"id":"a","url":"https://a.example/"}],"sample_interval":"30s"}`))
	c, _ := parseConfig(json.RawMessage(`{"targets":[{"id":"a","url":"https://b.example/"}]}`))
	if a.targetsKey != b.targetsKey || a.targetsKey == c.targetsKey {
		t.Fatalf("targetsKey: %q %q %q", a.targetsKey, b.targetsKey, c.targetsKey)
	}
}

// The control plane validates the same cases (experience.spec.ts reads this
// file), so neither side signs or accepts what the other refuses.
func TestSharedPolicyCases(t *testing.T) {
	raw, err := os.ReadFile("testdata/policy-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Accept []json.RawMessage `json:"accept"`
		Refuse []json.RawMessage `json:"refuse"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases.Accept {
		if _, err := parseConfig(c); err != nil {
			t.Errorf("refused %s: %v", c, err)
		}
	}
	for _, c := range cases.Refuse {
		if _, err := parseConfig(c); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
}
