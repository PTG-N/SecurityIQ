package agent

import (
	"encoding/json"
	"io"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/module"
)

// isoProbe is a module reporting a fixed isolation status.
type isoProbe struct {
	probeModule
	status *module.IsolationStatus
}

func (p *isoProbe) IsolationStatus() *module.IsolationStatus { return p.status }

// buildSession carries the isolation report of the module that owns it
// (docs/agent/proposals/local-stack-heartbeat-isolated.md), and none when
// no module reports one.
func TestHeartbeatCarriesIsolation(t *testing.T) {
	cp := newFakeCP(t)
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), RootCAs: cp.rootCAs(),
		Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	a.sendHello = false // Hello needs an enrolled agent; only the heartbeat is under test

	req, _ := a.buildSession()
	if req.Heartbeat.Isolated || req.Heartbeat.Isolation != nil {
		t.Fatalf("no reporter: %+v", req.Heartbeat)
	}
	if b, _ := json.Marshal(req.Heartbeat); strings.Contains(string(b), `"isolation"`) {
		t.Fatalf("absent report serialised: %s", b)
	}

	p := &isoProbe{probeModule: "respond", status: &module.IsolationStatus{}}
	if err := a.registry.Register(p); err != nil {
		t.Fatal(err)
	}
	a.sendHello = false
	req, _ = a.buildSession()
	if hb := req.Heartbeat; hb.Isolated || hb.Isolation == nil || hb.Isolation.Isolated || hb.Isolation.Since != nil {
		t.Fatalf("not isolated: %+v %+v", hb, hb.Isolation)
	}

	since := time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC)
	p.status = &module.IsolationStatus{Isolated: true, Since: since, Method: module.IsolationNft}
	req, _ = a.buildSession()
	hb := req.Heartbeat
	if !hb.Isolated || hb.Isolation == nil || !hb.Isolation.Isolated || hb.Isolation.Method != "nft" ||
		hb.Isolation.Since == nil || !hb.Isolation.Since.Equal(since) {
		t.Fatalf("isolated: %+v %+v", hb, hb.Isolation)
	}
	b, _ := json.Marshal(hb)
	if !strings.Contains(string(b), `"isolated":true`) ||
		!strings.Contains(string(b), `"isolation":{"isolated":true,"since":"2026-12-11T09:30:00Z","method":"nft"}`) {
		t.Fatalf("wire: %s", b)
	}
}
