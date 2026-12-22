package prevent

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/tiset"
)

var tiVersion atomic.Int64

// pushIndicators installs an indicator set with a fresh version (the shared
// cache is keyed by version).
func pushIndicators(f *fixture, hash tiset.Layer, entries ...tiset.Entry) string {
	v := fmt.Sprintf("9.%d", tiVersion.Add(1))
	h := tiset.Header{Version: v, IssuedAt: "2026-12-18T10:00:00Z", Layers: tiset.Layers{Hash: hash,
		Domain: tiset.Layer{Mode: tiset.ModeOff}, IP: tiset.Layer{Mode: tiset.ModeOff}}}
	if f.rt.Artefacts == nil {
		f.rt.Artefacts = map[string]moduletest.Artefact{}
	}
	f.rt.Artefacts[module.ArtefactIndicatorSet] = moduletest.Artefact{Data: tiset.Encode(h, entries), Version: v}
	return v
}

func tiDetection(t *testing.T, f *fixture, p string) (events.Event, bool) {
	t.Helper()
	for _, e := range eventsOf(f.rt, events.Detection) {
		if e.File != nil && e.File.Path == p {
			return e, true
		}
	}
	return events.Event{}, false
}

// Block mode: an indicator hash is quarantined through the decision-10 path
// although auto_quarantine is off, with the shared safeguards.
func TestIndicatorHashBlockQuarantines(t *testing.T) {
	f := newFixture(t)
	q := &fakeQuarantine{}
	f.rt.Quarantine = q
	content := []byte("ti-indicator-sample-block")
	v := pushIndicators(f, tiset.Layer{Mode: tiset.ModeBlock, MinConfidence: 90}, tiset.Entry{Type: "sha256", Value: sha(content), Score: 95})
	f.apply(nil)
	if h := f.m.Health(); h.State != module.Healthy {
		t.Fatalf("health %+v", h)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "drop.exe")
	writeFile(t, p, content)
	scanOK(t, f, dir)
	e, ok := tiDetection(t, f, p)
	if !ok {
		t.Fatal("no detection")
	}
	if e.Rule.ID != RuleThreatIntelHash || e.Severity != events.SevCritical {
		t.Fatalf("rule %+v sev %s", e.Rule, e.Severity)
	}
	aq, _ := e.Raw["auto_quarantine"].(map[string]interface{})
	if aq["status"] != aqQuarantined || q.count() != 1 || q.calls[0].Name != RuleThreatIntelHash {
		t.Fatalf("auto_quarantine %v calls %v", aq, q.calls)
	}
	fs := e.Raw["findings"].([]interface{})
	ti := fs[0].(map[string]interface{})["threat_intel"].(map[string]interface{})
	if ti["set_version"] != v || ti["mode"] != "block" || ti["score"] != 95 {
		t.Fatalf("threat_intel %v", ti)
	}
}

// Audit mode, a score under the minimum, an allow entry, and the policy
// allow list never quarantine.
func TestIndicatorHashAuditMinAllow(t *testing.T) {
	f := newFixture(t)
	q := &fakeQuarantine{}
	f.rt.Quarantine = q
	audit := []byte("ti-audit")
	low := []byte("ti-low-score")
	allowed := []byte("ti-allowed")
	pushIndicators(f, tiset.Layer{Mode: tiset.ModeAudit, MinConfidence: 80},
		tiset.Entry{Type: "sha256", Value: sha(audit), Score: 99},
		tiset.Entry{Type: "sha256", Value: sha(low), Score: 50},
		tiset.Entry{Type: "sha256", Value: sha(allowed), Score: 99},
		tiset.Entry{Type: "allow-sha256", Value: sha(allowed)})
	f.apply(autoQ(nil)) // auto_quarantine on: audit findings must still never qualify
	dir := t.TempDir()
	for n, c := range map[string][]byte{"a": audit, "l": low, "o": allowed} {
		writeFile(t, filepath.Join(dir, n), c)
	}
	scanOK(t, f, dir)
	if q.count() != 0 {
		t.Fatalf("quarantined %v", q.paths)
	}
	var auditSeen bool
	for _, e := range eventsOf(f.rt, events.ScanResult) {
		if e.File == nil {
			continue
		}
		switch filepath.Base(e.File.Path) {
		case "a":
			auditSeen = e.Rule.ID == RuleThreatIntelHash && e.Raw["verdict"] == string(VerdictSuspicious) && e.Severity == events.SevMedium
		case "l":
			if e.Raw["verdict"] != string(VerdictClean) {
				t.Fatalf("low score: %v", e.Raw["verdict"])
			}
		case "o":
			if e.Raw["verdict"] != string(VerdictAllowed) {
				t.Fatalf("allow entry: %v", e.Raw["verdict"])
			}
		}
	}
	if !auditSeen {
		t.Fatal("audit finding not reported as suspicious/medium")
	}
	if _, ok := tiDetection(t, f, filepath.Join(dir, "a")); ok {
		t.Fatal("audit must not raise a malicious detection")
	}
}

// MD5 indicators switch on the MD5 digest only while the set holds them.
func TestIndicatorMD5(t *testing.T) {
	f := newFixture(t)
	q := &fakeQuarantine{}
	f.rt.Quarantine = q
	content := []byte("ti-md5-only")
	m := md5.Sum(content)
	pushIndicators(f, tiset.Layer{Mode: tiset.ModeBlock, MinConfidence: 90}, tiset.Entry{Type: "md5", Value: hex.EncodeToString(m[:]), Score: 92})
	f.apply(nil)
	dir := t.TempDir()
	p := filepath.Join(dir, "m")
	writeFile(t, p, content)
	scanOK(t, f, dir)
	if e, ok := tiDetection(t, f, p); !ok || e.Raw["md5"] != hex.EncodeToString(m[:]) || q.count() != 1 {
		t.Fatalf("md5 detection %v %v", ok, e.Raw)
	}
}

// A set that does not parse keeps the last good one and reports degraded.
func TestIndicatorSetRefusedKeepsLastGood(t *testing.T) {
	f := newFixture(t)
	f.rt.Quarantine = &fakeQuarantine{}
	content := []byte("ti-keep")
	v := pushIndicators(f, tiset.Layer{Mode: tiset.ModeBlock, MinConfidence: 90}, tiset.Entry{Type: "sha256", Value: sha(content), Score: 95})
	f.apply(nil)
	f.rt.Artefacts[module.ArtefactIndicatorSet] = moduletest.Artefact{Data: []byte("junk"), Version: "9.999999"}
	if err := f.m.ApplyPolicy(f.policy(nil)); err != nil {
		t.Fatal(err)
	}
	if h := f.m.Health(); h.State != module.Degraded {
		t.Fatalf("health %+v", h)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	writeFile(t, p, content)
	scanOK(t, f, dir)
	if e, ok := tiDetection(t, f, p); !ok || e.Raw["findings"].([]interface{})[0].(map[string]interface{})["threat_intel"].(map[string]interface{})["set_version"] != v {
		t.Fatal("last good set not used")
	}
}

// A newly installed indicator set is read at once (module.ArtefactWatcher),
// not at the next 5-minute poll.
func TestIndicatorSetInstalledReloadsAtOnce(t *testing.T) {
	f := newFixture(t)
	f.rt.Quarantine = &fakeQuarantine{}
	f.apply(nil)
	content := []byte("ti-watch")
	v := pushIndicators(f, tiset.Layer{Mode: tiset.ModeBlock, MinConfidence: 90}, tiset.Entry{Type: "sha256", Value: sha(content), Score: 95})
	f.m.ArtefactInstalled(module.ArtefactIndicatorSet, v)
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(f.m.Health().Detail, "indicators:"+v) {
		if time.Now().After(deadline) {
			t.Fatalf("health %+v", f.m.Health())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
