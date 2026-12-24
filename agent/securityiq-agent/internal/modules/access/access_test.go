package access

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/accesstest"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func section(t *testing.T, v interface{}) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func goodConfig() map[string]interface{} {
	gw := accesstest.NewGateway("gw.corp.test")
	return map[string]interface{}{
		"enabled":     true,
		"pac_default": "PROXY 127.0.0.1:3129; DIRECT",
		"gateways":    []map[string]string{{"id": "gw-1", "address": "gw.corp.test:8444", "server_name": "gw.corp.test", "certificate_pem": string(gw.PEM)}},
		"apps": []map[string]interface{}{
			{"id": "wiki", "hosts": []string{"wiki.corp.test", "*.dev.corp.test", "10.1.0.0/16"}, "ports": []interface{}{443, "8000-8010"}},
		},
		"forwards": []map[string]string{{"listen": "127.0.0.1:15000", "app": "wiki", "target": "wiki.corp.test:443"}},
	}
}

func TestPolicyValidation(t *testing.T) {
	if _, err := parseConfig(section(t, goodConfig())); err != nil {
		t.Fatalf("good config: %v", err)
	}
	// ZTA-BROKER.md: an access broker is a gateway entry of kind "broker".
	b := goodConfig()
	b["gateways"] = []map[string]string{{"id": "brk-1", "kind": KindBroker, "address": "broker.example.com:443", "server_name": "broker.example.com",
		"certificate_pem": string(accesstest.NewGateway("broker.example.com").PEM)}}
	if bc, err := parseConfig(section(t, b)); err != nil || bc.gateways["brk-1"].decider() != KindBroker {
		t.Fatalf("broker entry: %v", err)
	}
	c, err := parseConfig(nil)
	if err != nil || c.cfg.Enabled || c.cfg.HTTPListen != DefaultHTTPListen {
		t.Fatalf("missing section must be the disabled default: %+v %v", c, err)
	}
	cases := map[string]func(m map[string]interface{}){
		"non-loopback http listen":  func(m map[string]interface{}) { m["http_listen"] = "0.0.0.0:3128" },
		"non-loopback socks listen": func(m map[string]interface{}) { m["socks_listen"] = "192.168.1.5:1080" },
		"pac default to a remote proxy": func(m map[string]interface{}) {
			m["pac_default"] = "PROXY evil.example:8080"
		},
		"gateway without certificate": func(m map[string]interface{}) {
			m["gateways"] = []map[string]string{{"id": "gw-1", "address": "gw:1", "server_name": "gw"}}
		},
		"gateway without server name": func(m map[string]interface{}) {
			m["gateways"] = []map[string]string{{"id": "gw-1", "address": "gw:1", "certificate_pem": string(accesstest.NewGateway("gw").PEM)}}
		},
		"app naming an unknown gateway": func(m map[string]interface{}) {
			m["apps"] = []map[string]interface{}{{"id": "x", "hosts": []string{"x.test"}, "ports": []int{1}, "gateways": []string{"gw-9"}}}
			m["forwards"] = nil
		},
		"bad app host": func(m map[string]interface{}) {
			m["apps"] = []map[string]interface{}{{"id": "x", "hosts": []string{"0.0.0.0/0"}, "ports": []int{1}}}
		},
		"forward outside its app": func(m map[string]interface{}) {
			m["forwards"] = []map[string]string{{"listen": "127.0.0.1:15000", "app": "wiki", "target": "other.corp.test:443"}}
		},
		"forward on a LAN address": func(m map[string]interface{}) {
			m["forwards"] = []map[string]string{{"listen": "10.0.0.5:15000", "app": "wiki", "target": "wiki.corp.test:443"}}
		},
		"forward reusing the proxy port": func(m map[string]interface{}) {
			m["forwards"] = []map[string]string{{"listen": DefaultHTTPListen, "app": "wiki", "target": "wiki.corp.test:443"}}
		},
		"connect timeout out of range": func(m map[string]interface{}) { m["connect_timeout"] = "1h" },
		"unknown gateway kind": func(m map[string]interface{}) {
			m["gateways"] = []map[string]string{{"id": "gw-1", "kind": "relay", "address": "gw:1", "server_name": "gw", "certificate_pem": string(accesstest.NewGateway("gw").PEM)}}
		},
		"unknown key type": func(m map[string]interface{}) { m["enabled"] = "yes" },
	}
	for name, mutate := range cases {
		m := goodConfig()
		mutate(m)
		if _, err := parseConfig(section(t, m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPAC(t *testing.T) {
	c, err := parseConfig(section(t, goodConfig()))
	if err != nil {
		t.Fatal(err)
	}
	pac := buildPAC(c, "127.0.0.1:3128")
	for _, want := range []string{
		`host == "wiki.corp.test"`, `dnsDomainIs(host, ".dev.corp.test")`,
		`(ip4 && isInNet(host, "10.1.0.0", "255.255.0.0"))`, `return "PROXY 127.0.0.1:3128";`,
		`return "PROXY 127.0.0.1:3129; DIRECT";`,
	} {
		if !strings.Contains(pac, want) {
			t.Errorf("PAC lacks %s:\n%s", want, pac)
		}
	}
	off, _ := parseConfig(nil)
	if p := buildPAC(off, "127.0.0.1:3128"); strings.Contains(p, "PROXY") {
		t.Fatalf("disabled PAC routes something: %s", p)
	}
}

func TestLifecycleAndRefusedPolicyKeepsPrevious(t *testing.T) {
	m := New()
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	if h := m.Health(); h.State != module.Disabled {
		t.Fatalf("no policy: %+v", h)
	}
	cfg := goodConfig()
	cfg["http_listen"], cfg["socks_listen"] = "127.0.0.1:0", "127.0.0.1:0"
	cfg["forwards"] = nil
	if err := m.ApplyPolicy(section(t, cfg)); err != nil {
		t.Fatal(err)
	}
	if h := m.Health(); h.State != module.Healthy || !strings.Contains(h.Detail, "1 apps") {
		t.Fatalf("enabled: %+v", h)
	}
	httpAddr, socksAddr := m.Addresses()
	if httpAddr == "" || socksAddr == "" {
		t.Fatal("listeners not open")
	}
	bad := goodConfig()
	bad["http_listen"] = "0.0.0.0:0"
	if err := m.ApplyPolicy(section(t, bad)); err == nil {
		t.Fatal("refused section applied")
	}
	if h, _ := m.Addresses(); h != httpAddr {
		t.Fatal("a refused section changed the listeners")
	}
	if err := m.ApplyPolicy(json.RawMessage(`{"enabled":false}`)); err != nil {
		t.Fatal(err)
	}
	if h := m.Health(); h.State != module.Disabled {
		t.Fatalf("disabled: %+v", h)
	}
	if h, _ := m.Addresses(); h != "" {
		t.Fatal("listeners still open while disabled")
	}
}
