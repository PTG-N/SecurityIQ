package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/tiset"
)

// rulesEnforcer records the rules of every apply.
type rulesEnforcer struct {
	*fakeEnforcer
	mu    sync.Mutex
	rules [][]cRule
}

func (r *rulesEnforcer) Apply(ctx context.Context, in applyInput) ([]skipped, error) {
	r.mu.Lock()
	r.rules = append(r.rules, append([]cRule(nil), in.Rules...))
	r.mu.Unlock()
	return r.fakeEnforcer.Apply(ctx, in)
}

func (r *rulesEnforcer) last() []cRule {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.rules) == 0 {
		return nil
	}
	return r.rules[len(r.rules)-1]
}

var tiVer atomic.Int64

func tiArtefact(mode string, es ...tiset.Entry) moduletest.Artefact {
	v := fmt.Sprintf("8.%d", tiVer.Add(1))
	h := tiset.Header{Version: v, IssuedAt: "2026-12-18T10:00:00Z", Layers: tiset.Layers{Hash: tiset.Layer{Mode: tiset.ModeOff},
		Domain: tiset.Layer{Mode: tiset.ModeOff}, IP: tiset.Layer{Mode: mode, MinConfidence: 70}}}
	return moduletest.Artefact{Data: tiset.Encode(h, es), Version: v}
}

func tiHarness(t *testing.T, art moduletest.Artefact, dir string) (*Module, *moduletest.Runtime, *rulesEnforcer) {
	enf := &rulesEnforcer{fakeEnforcer: &fakeEnforcer{}}
	m := New()
	m.goos = "linux"
	m.agentPath = "/opt/securityiq/securityiq-agent"
	m.newEnf = func(string) (enforcer, error) { return enf, nil }
	m.probe = func(context.Context, []netip.AddrPort) bool { return true }
	m.guardTick = time.Millisecond
	m.driftEvery = time.Hour
	if dir == "" {
		dir = t.TempDir()
	}
	rt := &moduletest.Runtime{Dir: dir, Module: Name, ControlPlane: cp,
		Artefacts: map[string]moduletest.Artefact{module.ArtefactIndicatorSet: art}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if errs := rt.Invalid(); len(errs) > 0 {
			t.Errorf("invalid events: %v", errs)
		}
	})
	return m, rt, enf
}

func connect(dst string) events.Event {
	return events.Event{Type: events.NetConnect, Network: &events.Network{Protocol: "tcp", Direction: "outbound",
		SrcIP: "10.200.1.2", SrcPort: 40000, DstIP: dst, DstPort: 443}}
}

func tiEvents(rt *moduletest.Runtime) []events.Event {
	var out []events.Event
	for _, e := range rt.Events() {
		if e.Type == events.FirewallBlock && e.Rule != nil && e.Rule.ID == TIRuleID {
			out = append(out, e)
		}
	}
	return out
}

// Audit: connections to indicator addresses are reported; allow entries,
// low scores and other addresses are not; nothing is applied.
func TestIndicatorIPAudit(t *testing.T) {
	m, rt, enf := tiHarness(t, tiArtefact(tiset.ModeAudit,
		tiset.Entry{Type: "ip", Value: "203.0.113.7", Score: 90},
		tiset.Entry{Type: "ip", Value: "198.51.100.0/24", Score: 90},
		tiset.Entry{Type: "ip", Value: "192.0.2.5", Score: 10},
		tiset.Entry{Type: "allow-ip", Value: "198.51.100.9"}), "")
	for _, d := range []string{"203.0.113.7", "198.51.100.20", "198.51.100.9", "192.0.2.5", "192.0.2.6"} {
		m.Observe(connect(d))
	}
	waitFor(t, "two audit events", func() bool { return len(tiEvents(rt)) == 2 })
	time.Sleep(50 * time.Millisecond)
	evs := tiEvents(rt)
	if len(evs) != 2 || evs[0].ResponseStatus != events.RespDetected || evs[0].Network.DstIP != "203.0.113.7" {
		t.Fatalf("events %+v", evs)
	}
	ti := evs[1].Raw["threat_intel"].(map[string]interface{})
	if ti["match"] != "198.51.100.0/24" || ti["mode"] != "audit" {
		t.Fatalf("raw %v", evs[1].Raw)
	}
	if n, _, _ := enf.state(); n != 0 {
		t.Fatal("audit changed the device")
	}
	if h := m.Health(); !strings.Contains(h.Detail, "ip layer audit") {
		t.Fatalf("health %+v", h)
	}
}

// Block: the group appears only with APPLY_FIREWALL_POLICY, never covers the
// control plane, is recorded and re-applied as recorded after a restart.
func TestIndicatorIPBlockOnlyByCommand(t *testing.T) {
	dir := t.TempDir()
	art := tiArtefact(tiset.ModeBlock,
		tiset.Entry{Type: "ip", Value: "203.0.113.7", Score: 90},
		tiset.Entry{Type: "ip", Value: "10.200.1.0/24", Score: 99}, // covers the control plane
		tiset.Entry{Type: "ip", Value: "2001:db8::/32", Score: 90})
	m, rt, enf := tiHarness(t, art, dir)
	if err := m.ApplyPolicy(json.RawMessage(enforcePolicy)); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := enf.state(); n != 0 {
		t.Fatal("policy alone applied rules")
	}
	if h := m.Health(); !strings.Contains(h.Detail, "needs APPLY_FIREWALL_POLICY") {
		t.Fatalf("health %+v", h)
	}
	// Not applied yet: connections are reported with pending_apply.
	m.Observe(connect("203.0.113.7"))
	waitFor(t, "pending event", func() bool { return len(tiEvents(rt)) == 1 })
	if tiEvents(rt)[0].Raw["pending_apply"] != true {
		t.Fatal("pending_apply missing")
	}
	res := m.Execute(context.Background(), applyCmd(sectionHash([]byte(enforcePolicy))))
	if res.Status != command.Succeeded || !strings.Contains(res.Detail, "2 addresses blocked, 1 left out") {
		t.Fatalf("%+v", res)
	}
	rules := enf.last()
	if len(rules) < 2 || rules[0].ID != "ti-indicator.o1" || rules[1].ID != "ti-indicator.i1" || !rules[1].Inbound || rules[0].Allow {
		t.Fatalf("rules %+v", rules)
	}
	for _, a := range rules[0].Addrs {
		if a.Contains(cp[0].Addr()) {
			t.Fatal("control plane blocked")
		}
	}
	rec, _ := m.readRecord(appliedFile)
	if rec == nil || rec.TIVersion != art.Version || len(rec.TIPrefixes) != 2 {
		t.Fatalf("record %+v", rec)
	}
	// Applied: the kernel rules report; no more simulated events.
	m.Observe(connect("2001:db8::1"))
	time.Sleep(50 * time.Millisecond)
	if len(tiEvents(rt)) != 1 {
		t.Fatal("simulated event while the set is enforced")
	}
	// A restart re-applies exactly the recorded addresses, even with a newer set.
	m2, _, enf2 := tiHarness(t, tiArtefact(tiset.ModeBlock, tiset.Entry{Type: "ip", Value: "192.0.2.99", Score: 99}), dir)
	waitFor(t, "re-apply", func() bool { return len(enf2.last()) > 0 })
	r2 := enf2.last()
	if r2[0].ID != "ti-indicator.o1" || len(r2[0].Addrs) != 2 || r2[0].Addrs[0].String() != "203.0.113.7/32" {
		t.Fatalf("re-applied %+v", r2[0])
	}
	waitFor(t, "pending health", func() bool { return strings.Contains(m2.Health().Detail, "pending apply") })
}

func TestIndicatorSetInstalledReloadsFirewall(t *testing.T) {
	m, rt, _ := tiHarness(t, tiArtefact(tiset.ModeOff), "")
	next := tiArtefact(tiset.ModeAudit, tiset.Entry{Type: "ip", Value: "192.0.2.77", Score: 99})
	rt.Artefacts[module.ArtefactIndicatorSet] = next
	m.ArtefactInstalled(module.ArtefactIndicatorSet, next.Version)
	waitFor(t, "reload", func() bool { return strings.Contains(m.Health().Detail, "indicators:"+next.Version) })
	m.Observe(connect("192.0.2.77"))
	waitFor(t, "audit event", func() bool { return len(tiEvents(rt)) == 1 })
}
