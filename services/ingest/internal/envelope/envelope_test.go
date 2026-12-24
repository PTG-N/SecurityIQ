package envelope

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const tenant = "11111111-1111-1111-1111-111111111111"

// The same vector is in services/security-api/src/modules/event-store/event-id.spec.ts.
func TestEventIDVector(t *testing.T) {
	got := EventID(tenant, "evt-0001")
	if got != EventIDVector {
		t.Fatalf("EventID = %s, want %s", got, EventIDVector)
	}
	if EventID(tenant, "evt-0002") == got || EventID("22222222-2222-2222-2222-222222222222", "evt-0001") == got {
		t.Fatal("ids must differ by key and tenant")
	}
}

// EventIDVector is EventID(tenant, "evt-0001").
const EventIDVector = "f81866d6-f462-8ffe-83fd-aa9b68d19fc0"

func row(key string) Row {
	return Row{ID: EventID(tenant, key), TenantID: tenant, EventKey: key, EventType: "process_start", Severity: "info",
		OccurredAt: time.Now().UTC(), DeviceID: "DEV-1", RawEvent: json.RawMessage(`{"a":1}`), Metadata: json.RawMessage(`{}`)}
}

func env(n int) *Envelope {
	e := &Envelope{V: Version, TenantID: tenant, DeviceID: "DEV-1", ReceivedAt: time.Now().UTC(), SchemaVersion: "2.10.0", Dropped: 3}
	for i := 0; i < n; i++ {
		e.Rows = append(e.Rows, row(strings.Repeat("k", 1)+string(rune('a'+i%26))+time.Duration(i).String()))
	}
	return e
}

func TestValidate(t *testing.T) {
	if err := env(3).Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(e *Envelope){
		"version":        func(e *Envelope) { e.V = 2 },
		"tenant":         func(e *Envelope) { e.TenantID = "not-a-uuid" },
		"device":         func(e *Envelope) { e.DeviceID = "bad device" },
		"no rows":        func(e *Envelope) { e.Rows = nil },
		"row tenant":     func(e *Envelope) { e.Rows[1].TenantID = "22222222-2222-2222-2222-222222222222" },
		"row device":     func(e *Envelope) { e.Rows[0].DeviceID = "DEV-2" },
		"id":             func(e *Envelope) { e.Rows[0].ID = EventID(tenant, "other") },
		"type":           func(e *Envelope) { e.Rows[0].EventType = "DROP TABLE" },
		"port":           func(e *Envelope) { p := 70000; e.Rows[0].SourcePort = &p },
		"raw not object": func(e *Envelope) { e.Rows[0].RawEvent = json.RawMessage(`"x"`) },
		"received":       func(e *Envelope) { e.ReceivedAt = time.Time{} },
		"dropped":        func(e *Envelope) { e.Dropped = -1 },
	}
	for name, mut := range cases {
		e := env(3)
		mut(e)
		if e.Validate() == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	big := env(MaxRows + 1)
	if big.Validate() == nil {
		t.Error("too many rows must be refused")
	}
}

func TestSubject(t *testing.T) {
	if Subject("DEV-ABC_1") != "telemetry.DEV-ABC_1" {
		t.Fatal(Subject("DEV-ABC_1"))
	}
	for _, id := range []string{"host.corp:1", "x123"} {
		s := Subject(id)
		if strings.Count(s, ".") != 1 || !strings.HasPrefix(s, "telemetry.x") {
			t.Fatalf("%s -> %s", id, s)
		}
	}
	if Subject("a.b") == Subject("a_b") {
		t.Fatal("distinct ids must give distinct subjects")
	}
}

func TestSplitKeepsOrderAndSize(t *testing.T) {
	e := env(400)
	for i := range e.Rows {
		e.Rows[i].CommandLine = ptr(strings.Repeat("c", 2000))
	}
	parts, err := Split(e, 64*1024)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) < 2 {
		t.Fatalf("expected several parts, got %d", len(parts))
	}
	var keys []string
	for i, p := range parts {
		if len(p.Data) > 64*1024 {
			t.Fatalf("part %d is %d bytes", i, len(p.Data))
		}
		var sub Envelope
		if err := json.Unmarshal(p.Data, &sub); err != nil {
			t.Fatal(err)
		}
		if err := sub.Validate(); err != nil {
			t.Fatalf("part %d invalid: %v", i, err)
		}
		if (i == 0) != (sub.Dropped == 3) {
			t.Fatalf("dropped must travel in the first part only (part %d: %d)", i, sub.Dropped)
		}
		for _, r := range sub.Rows {
			keys = append(keys, r.EventKey)
		}
	}
	for i := range e.Rows {
		if keys[i] != e.Rows[i].EventKey {
			t.Fatalf("order lost at %d", i)
		}
	}
	again, _ := Split(e, 64*1024)
	for i := range parts {
		if parts[i].MsgID != again[i].MsgID {
			t.Fatal("message ids must be deterministic (de-duplication of re-sent batches)")
		}
	}
}

func ptr(s string) *string { return &s }
