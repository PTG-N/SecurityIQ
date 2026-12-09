package agent

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/modules/posture"
	"github.com/securityiq/agent/internal/rules"
	"github.com/securityiq/agent/internal/supervisor"
)

// postureSink is the v1 report endpoint on the fake control plane. It is
// mounted behind f.authed, so a request without the mTLS client certificate
// or the request signature never reaches it.
type postureSink struct {
	mu      sync.Mutex
	fail    bool
	batches []struct {
		DeviceID string            `json:"device_id"`
		Reports  []json.RawMessage `json:"reports"`
	}
}

func (p *postureSink) handler(w http.ResponseWriter, body []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail {
		http.Error(w, "ingest unavailable", http.StatusServiceUnavailable)
		return
	}
	var b struct {
		DeviceID string            `json:"device_id"`
		Reports  []json.RawMessage `json:"reports"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p.batches = append(p.batches, b)
	_ = json.NewEncoder(w).Encode(controlplane.PostureAck{Accepted: len(b.Reports)})
}

func (p *postureSink) reports() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, b := range p.batches {
		n += len(b.Reports)
	}
	return n
}

func postureBundle() (*rules.Bundle, error) {
	var b rules.Bundle
	err := json.Unmarshal([]byte(`{"bundle_id": "t", "version": "1", "rules": [{
	  "rule_id": "FW-1", "version": "1", "name": "Firewall on", "severity": "high",
	  "domain": "network", "status": "active",
	  "assert": [{"table": "firewall", "require": "all",
	              "conditions": [{"field": "enabled", "op": "eq", "value": "on"}]}]}]}`), &b)
	return &b, err
}

func fakeSweep(id string) *collect.Snapshot {
	return &collect.Snapshot{DeviceID: id, Hostname: "vm", Platform: "test", CollectedAt: time.Now().UTC(),
		Tables: map[string]*collect.Table{
			"firewall": {Name: "firewall", Supported: true, Rows: []collect.Row{{"enabled": "off"}}},
		}}
}

// TestPostureReportsTravelOverMTLS: with `serve`'s wiring (supervisor spool,
// reporter = Agent.ReportPosture) the full report reaches the v1 path over
// the pinned CA and client certificate, and the module stays healthy. A
// failed delivery degrades the module, keeps the report queued and the next
// sweep delivers both.
func TestPostureReportsTravelOverMTLS(t *testing.T) {
	cp := newFakeCP(t)
	sink := &postureSink{}
	cp.srv.Config.Handler.(*http.ServeMux).HandleFunc(controlplane.PostureReportPath, cp.authed(sink.handler))

	state := t.TempDir()
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: state, EnrolmentToken: "single-use-token",
		RootCAs: cp.rootCAs(), Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })

	cfg := config.Default()
	// The v1 transport would use the system CA store and fail against the
	// test server: if anything still used it, delivery would fail below.
	cfg.ServerURL, cfg.StateDir = cp.srv.URL, state
	sup, err := supervisor.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sup.UseReporter(func(b interface{}) (int, error) { return a.ReportPosture(context.Background(), b) })

	m := &posture.Module{Bundle: postureBundle, Sweep: fakeSweep,
		Deliver: func(s *collect.Snapshot, r []rules.Result) error { _, err := sup.Deliver(s, r); return err }}
	rt := &moduletest.Runtime{Device: a.DeviceID()}

	// Not enrolled yet: refused, queued, degraded.
	m.RunOnce(rt)
	if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "not enrolled") {
		t.Fatalf("before enrolment: health %+v", h)
	}
	if err := a.Enrol(context.Background()); err != nil {
		t.Fatal(err)
	}

	m.RunOnce(rt)
	if h := m.Health(); h.State != module.Healthy {
		t.Fatalf("health after delivery: %+v", h)
	}
	if n := sink.reports(); n != 2 {
		t.Fatalf("server received %d reports, want 2 (queued one and the new one)", n)
	}
	if sup.SpoolDepth() != 0 {
		t.Fatalf("spool depth %d after delivery", sup.SpoolDepth())
	}

	sink.mu.Lock()
	sink.fail = true
	sink.mu.Unlock()
	m.RunOnce(rt)
	if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "503") {
		t.Fatalf("health after failed delivery: %+v", h)
	}
	sink.mu.Lock()
	sink.fail = false
	sink.mu.Unlock()
	m.RunOnce(rt)
	if h := m.Health(); h.State != module.Healthy || sink.reports() != 4 {
		t.Fatalf("after recovery: health %+v, %d reports", h, sink.reports())
	}

	// The body is the v1 batch with the full report, for this device.
	sink.mu.Lock()
	last := sink.batches[len(sink.batches)-1]
	sink.mu.Unlock()
	var rep supervisor.Report
	if err := json.Unmarshal(last.Reports[0], &rep); err != nil {
		t.Fatal(err)
	}
	if last.DeviceID != a.DeviceID() || rep.DeviceID != a.DeviceID() || rep.Summary.Fail != 1 || len(rep.Results) != 1 {
		t.Fatalf("unexpected report: device %q, %+v", last.DeviceID, rep.Summary)
	}
}

// TestPostureReportNeedsClientCertificate: the report path is reached only
// with the client certificate the agent got at enrolment.
func TestPostureReportNeedsClientCertificate(t *testing.T) {
	cp := newFakeCP(t)
	sink := &postureSink{}
	cp.srv.Config.Handler.(*http.ServeMux).HandleFunc(controlplane.PostureReportPath, cp.authed(sink.handler))
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), RootCAs: cp.rootCAs(),
		Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	// Bypass the agent's own refusal to show the server side refuses too.
	_, err = a.client.ReportPosture(context.Background(), map[string]interface{}{"device_id": a.DeviceID()})
	if err == nil || sink.reports() != 0 {
		t.Fatalf("report without client certificate: err %v, %d stored", err, sink.reports())
	}
}
