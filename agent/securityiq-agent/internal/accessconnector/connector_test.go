package accessconnector

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/accesstest"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/ztawire"
)

func cfg(t *testing.T, exp time.Time) *ztawire.Connector {
	c, err := ztawire.CompileConnector(ztawire.ConnectorDocument{Format: ztawire.ConnectorFormat, ConnectorID: "conn-1", Version: "1",
		IssuedAt: exp.Add(-15 * time.Minute).Unix(), ExpiresAt: exp.Unix(),
		Apps:    []accesspolicy.App{{ID: "db", Hosts: []string{"10.9.0.0/24"}, Ports: []accesspolicy.PortSpec{"5432"}}},
		Brokers: []ztawire.BrokerEndpoint{{ID: "brk-1", Address: "b.test:1", ServerName: "b.test", CertificatePEM: string(accesstest.NewGateway("b.test").PEM)}}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func connect(c *Connector, app, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, ztawire.ConnectPath, http.NoBody)
	r.ProtoMajor = 2
	r.Header.Set(accesspolicy.HeaderApp, app)
	r.Header.Set(accesspolicy.HeaderTarget, target)
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	return w
}

func TestRefusalsWithoutDialling(t *testing.T) {
	var evs []events.Event
	c := &Connector{ID: "conn-1", DeviceID: "DEV-CONN", Hostname: "c", Emit: func(e events.Event) {
		if err := e.Validate(); err != nil {
			t.Errorf("invalid event: %v", err)
		}
		evs = append(evs, e)
	}}
	// No configuration: fail closed.
	if w := connect(c, "db", "10.9.0.5:5432"); w.Code != 403 || w.Header().Get(accesspolicy.HeaderDeny) != accesspolicy.ReasonPolicyStale {
		t.Fatalf("no config: %d %v", w.Code, w.Header())
	}
	c.SetConfig(cfg(t, time.Now().Add(time.Minute)))
	for _, target := range []string{"10.9.1.5:5432", "10.9.0.5:22", "db.internal:5432", "bad"} {
		if w := connect(c, "db", target); w.Code != 403 || w.Header().Get(accesspolicy.HeaderDeny) != accesspolicy.ReasonNotAnApp {
			t.Fatalf("%s: %d %v", target, w.Code, w.Header())
		}
	}
	if w := connect(c, "other", "10.9.0.5:5432"); w.Code != 403 {
		t.Fatalf("other app: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
	r.ProtoMajor = 2
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("ping: %d", w.Code)
	}
	c.SetConfig(cfg(t, time.Now().Add(-time.Second)))
	if w := connect(c, "db", "10.9.0.5:5432"); w.Header().Get(accesspolicy.HeaderDeny) != accesspolicy.ReasonPolicyStale {
		t.Fatalf("expired config: %v", w.Header())
	}
	h := c.Health()
	if !h.ConfigStale || h.Stats.Refused != 7 || len(evs) != 7 || evs[1].Raw["decided_by"] != "connector" {
		t.Fatalf("health %+v events %d", h, len(evs))
	}
}
