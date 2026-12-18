package webfilter

import (
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/tiset"
)

func tiArt(v string, domain tiset.Layer, es ...tiset.Entry) map[string]moduletest.Artefact {
	h := tiset.Header{Version: v, IssuedAt: "2026-12-18T10:00:00Z", Layers: tiset.Layers{
		Hash: tiset.Layer{Mode: tiset.ModeOff}, Domain: domain, IP: tiset.Layer{Mode: tiset.ModeOff}}}
	return map[string]moduletest.Artefact{module.ArtefactIndicatorSet: {Data: tiset.Encode(h, es), Version: v}}
}

func TestIndicatorDomainsBlockAuditAllow(t *testing.T) {
	e := start(t, map[string]interface{}{"block_ipv4": "10.99.0.1", "allow_domains": []string{"policy-ok.ti.example"}},
		tiArt("7.1", tiset.Layer{Mode: tiset.ModeBlock, MinConfidence: 70},
			tiset.Entry{Type: "domain", Value: "evil.ti.example", Score: 90},
			tiset.Entry{Type: "domain", Value: "low.ti.example", Score: 40},
			tiset.Entry{Type: "domain", Value: "policy-ok.ti.example", Score: 99},
			tiset.Entry{Type: "domain", Value: "listed.ti.example", Score: 99},
			tiset.Entry{Type: "allow-domain", Value: "safe.listed.ti.example"}))
	if _, rrs := e.query("www.evil.ti.example", typeA, false); addrOf(rrs, typeA) != "10.99.0.1" {
		t.Fatalf("indicator not blocked: %v", rrs)
	}
	ev := e.blockEvent("www.evil.ti.example")
	ti, _ := ev.Raw["threat_intel"].(map[string]interface{})
	if ev.Raw["reason"] != ReasonThreatIntel || ev.ResponseStatus != events.RespBlocked || ti["set_version"] != "7.1" || ti["mode"] != "block" {
		t.Fatalf("event %+v", ev.Raw)
	}
	for _, n := range []string{"low.ti.example", "policy-ok.ti.example", "x.safe.listed.ti.example"} {
		if _, rrs := e.query(n, typeA, false); addrOf(rrs, typeA) == "10.99.0.1" {
			t.Fatalf("%s blocked", n)
		}
	}
	if h := e.m.Health(); h.State != module.Healthy || !contains(h.Detail, "indicators:7.1") {
		t.Fatalf("health %+v", h)
	}
}

func TestIndicatorDomainsAudit(t *testing.T) {
	e := start(t, map[string]interface{}{"block_ipv4": "10.99.0.1"},
		tiArt("7.2", tiset.Layer{Mode: tiset.ModeAudit, MinConfidence: 70},
			tiset.Entry{Type: "domain", Value: "audit.ti.example", Score: 90}))
	if _, rrs := e.query("audit.ti.example", typeA, false); addrOf(rrs, typeA) == "10.99.0.1" || len(rrs) == 0 {
		t.Fatalf("audit must resolve normally: %v", rrs)
	}
	ev := e.blockEvent("audit.ti.example")
	if ev.ResponseStatus != events.RespDetected || ev.Raw["reason"] != ReasonThreatIntel {
		t.Fatalf("audit event %+v %s", ev.Raw, ev.ResponseStatus)
	}
	if inv := e.rt.Invalid(); len(inv) > 0 {
		t.Fatal(inv)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestIndicatorSetInstalledReloadsWebfilter(t *testing.T) {
	arts := tiArt("7.3", tiset.Layer{Mode: tiset.ModeOff})
	e := start(t, map[string]interface{}{"block_ipv4": "10.99.0.1"}, arts)
	e.rt.Artefacts[module.ArtefactIndicatorSet] = tiArt("7.4", tiset.Layer{Mode: tiset.ModeBlock, MinConfidence: 10},
		tiset.Entry{Type: "domain", Value: "late.ti.example", Score: 50})[module.ArtefactIndicatorSet]
	e.m.ArtefactInstalled(module.ArtefactIndicatorSet, "7.4")
	for i := 0; i < 200; i++ {
		if _, rrs := e.query("late.ti.example", typeA, false); addrOf(rrs, typeA) == "10.99.0.1" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("new set not applied")
}
