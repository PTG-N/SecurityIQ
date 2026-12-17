package netdetect

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func start(t *testing.T, section string) (*Module, *moduletest.Runtime, *clock) {
	t.Helper()
	m := New()
	c := &clock{t: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)}
	m.now = c.now
	rt := &moduletest.Runtime{Module: Name, Dir: t.TempDir()}
	if err := m.ApplyPolicy(json.RawMessage(section)); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	return m, rt, c
}

func conn(dst string, port int) events.Event {
	return events.Event{Type: events.NetConnect, Network: &events.Network{Protocol: "tcp", Direction: "outbound",
		SrcIP: "10.0.0.5", SrcPort: 50000, DstIP: dst, DstPort: port}}
}

func rules(rt *moduletest.Runtime) map[string]int {
	out := map[string]int{}
	for _, e := range rt.Events() {
		out[e.Rule.ID]++
	}
	return out
}

func TestDisabledByDefault(t *testing.T) {
	m, rt, _ := start(t, `null`)
	for p := 1; p < 200; p++ {
		m.Observe(conn("10.0.0.9", p))
	}
	if len(rt.Events()) != 0 {
		t.Fatal("detections while disabled")
	}
	if m.Health().State != "disabled" {
		t.Fatal(m.Health())
	}
}

func TestVerticalPortScanOnceWithCooldown(t *testing.T) {
	m, rt, c := start(t, `{"enabled":true,"port_scan":{"enabled":true,"window":"60s","distinct_ports":10,"distinct_hosts":50}}`)
	for p := 1; p <= 30; p++ {
		m.Observe(conn("10.0.0.9", p))
		c.t = c.t.Add(time.Second)
	}
	if got := rules(rt)[RulePortScan]; got != 1 {
		t.Fatalf("port scan detections %d, want 1 (cooldown)", got)
	}
	e := rt.Events()[0]
	if e.Raw["pattern"] != "vertical" || e.Raw["basis"] != Basis || e.Rule.MitreTechnique != "T1046" {
		t.Fatalf("event %+v", e.Raw)
	}
	if len(rt.Invalid()) > 0 {
		t.Fatal(rt.Invalid())
	}
}

func TestSlowPortsOutsideWindowDoNotFire(t *testing.T) {
	m, rt, c := start(t, `{"enabled":true,"port_scan":{"enabled":true,"window":"10s","distinct_ports":5,"distinct_hosts":50}}`)
	for p := 1; p <= 20; p++ {
		m.Observe(conn("10.0.0.9", p))
		c.t = c.t.Add(5 * time.Second)
	}
	if len(rt.Events()) != 0 {
		t.Fatalf("fired on a slow series: %v", rules(rt))
	}
}

func TestHorizontalAndInboundScan(t *testing.T) {
	m, rt, _ := start(t, `{"enabled":true,"port_scan":{"enabled":true,"distinct_ports":5,"distinct_hosts":5}}`)
	for i := 1; i <= 6; i++ {
		m.Observe(conn(fmt.Sprintf("10.1.0.%d", i), 445))
	}
	for p := 1; p <= 6; p++ {
		m.Observe(events.Event{Type: events.NetConnect, Network: &events.Network{Protocol: "tcp", Direction: "inbound",
			SrcIP: "192.0.2.7", SrcPort: 40000, DstIP: "10.0.0.5", DstPort: p}})
	}
	pat := map[string]bool{}
	for _, e := range rt.Events() {
		pat[e.Raw["pattern"].(string)] = true
	}
	if !pat["horizontal"] || !pat["inbound_ports"] {
		t.Fatalf("patterns %v", pat)
	}
}

func TestBeaconing(t *testing.T) {
	m, rt, c := start(t, `{"enabled":true,"beaconing":{"enabled":true,"min_connections":6,"max_jitter_pct":10,"min_interval":"10s","max_interval":"1h"}}`)
	for i := 0; i < 8; i++ {
		m.Observe(conn("198.51.100.4", 443))
		c.t = c.t.Add(30*time.Second + time.Duration(i%2)*time.Second)
	}
	if rules(rt)[RuleBeaconing] != 1 {
		t.Fatalf("beaconing %v", rules(rt))
	}
	// Irregular traffic to another destination does not fire.
	for _, d := range []int{3, 40, 7, 90, 15, 200, 11, 60} {
		m.Observe(conn("198.51.100.5", 443))
		c.t = c.t.Add(time.Duration(d) * time.Second)
	}
	if rules(rt)[RuleBeaconing] != 1 {
		t.Fatalf("irregular series fired: %v", rules(rt))
	}
}

func TestIndicatorsUnusualPortAndIgnore(t *testing.T) {
	m, rt, _ := start(t, `{"enabled":true,"indicators":{"ips":["203.0.113.0/24"],"domains":["*.evil.example"]},
		"unusual_ports":{"enabled":true},"ignore_destinations":["10.9.0.0/16"],"port_scan":{"enabled":false},"beaconing":{"enabled":false}}`)
	m.Observe(conn("203.0.113.9", 443))
	m.Observe(conn("198.51.100.1", 4444))
	m.Observe(conn("10.9.1.1", 4444)) // ignored
	m.Observe(events.Event{Type: events.DNSQuery, Network: &events.Network{Protocol: "dns", Domain: "c2.EVIL.example."}})
	m.Observe(events.Event{Type: events.DNSQuery, Network: &events.Network{Protocol: "dns", Domain: "notevil.example"}})
	got := rules(rt)
	if got[RuleIndicatorIP] != 1 || got[RuleIndicatorDomain] != 1 || got[RuleUnusualPort] != 1 || len(rt.Events()) != 3 {
		t.Fatalf("detections %v", got)
	}
	for _, e := range rt.Events() {
		if e.Rule.ID == RuleIndicatorIP && e.Severity != events.SevHigh {
			t.Errorf("indicator severity %s", e.Severity)
		}
	}
}

func TestConfigRefusals(t *testing.T) {
	for name, s := range map[string]string{
		"unknown key": `{"enabled":true,"rules":"alert tcp any any"}`,
		"slash zero":  `{"indicators":{"ips":["0.0.0.0/0"]}}`,
		"bad domain":  `{"indicators":{"domains":["evil"]}}`,
		"window":      `{"port_scan":{"window":"1s"}}`,
		"interval":    `{"beaconing":{"min_interval":"1h","max_interval":"10s"}}`,
		"port":        `{"unusual_ports":{"ports":[70000]}}`,
		"too many ports": func() string {
			b, _ := json.Marshal(map[string]interface{}{"unusual_ports": map[string]interface{}{"ports": make([]int, 65)}})
			return string(b)
		}(),
	} {
		if _, err := parseConfig(json.RawMessage(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	m := New()
	_ = m.ApplyPolicy(json.RawMessage(`{"enabled":true}`))
	if err := m.ApplyPolicy(json.RawMessage(`{"enabled":true,"cooldown":"1s"}`)); err == nil || m.cfg == nil || !m.cfg.cfg.Enabled {
		t.Fatal("refused section replaced the previous one")
	}
}

func TestMemoryBound(t *testing.T) {
	m, _, c := start(t, `{"enabled":true,"port_scan":{"enabled":true,"distinct_ports":1000,"distinct_hosts":1000},"beaconing":{"enabled":true}}`)
	for i := 0; i < maxKeys+500; i++ {
		m.Observe(conn(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), 443))
		c.t = c.t.Add(time.Millisecond)
	}
	if len(m.ports) > maxKeys || len(m.beacons) > maxKeys {
		t.Fatalf("tracked %d ports keys, %d beacons", len(m.ports), len(m.beacons))
	}
}
