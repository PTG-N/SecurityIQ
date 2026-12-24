package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/ingest/internal/chstore"
	"github.com/securityiq/ingest/internal/envelope"
	"github.com/securityiq/ingest/internal/natsjs"
)

const tenant = "11111111-1111-1111-1111-111111111111"
const token = "test-token-0123456789abcdef"

type fakePub struct {
	mu   sync.Mutex
	fail error
	seen map[string]bool
	msgs []string
	seq  uint64
}

func (f *fakePub) Publish(_ context.Context, subject, id string, data []byte) (*natsjs.PubAck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	if f.seen == nil {
		f.seen = map[string]bool{}
	}
	if f.seen[id] {
		return &natsjs.PubAck{Stream: StreamName, Seq: f.seq, Duplicate: true}, nil
	}
	f.seen[id] = true
	f.seq++
	f.msgs = append(f.msgs, subject)
	return &natsjs.PubAck{Stream: StreamName, Seq: f.seq}, nil
}

func batch(device string, keys ...string) *envelope.Envelope {
	e := &envelope.Envelope{V: 1, TenantID: tenant, DeviceID: device, ReceivedAt: time.Now().UTC(), SchemaVersion: "2.10.0"}
	for _, k := range keys {
		e.Rows = append(e.Rows, envelope.Row{ID: envelope.EventID(tenant, k), TenantID: tenant, EventKey: k, EventType: "process_start",
			Severity: "info", OccurredAt: time.Now().UTC(), DeviceID: device, Metadata: json.RawMessage(`{"agent":{"module":"telemetry"}}`)})
	}
	return e
}

func post(t *testing.T, h http.Handler, tok string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, "/v1/publish", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPublishAuthValidationAndDedup(t *testing.T) {
	pub := &fakePub{}
	api := &API{Token: token, Pub: pub, Stats: &Stats{}, Logf: t.Logf}
	h := api.Handler()
	if w := post(t, h, "", batch("DEV-1", "a")); w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := post(t, h, "wrong-token-0123456789", batch("DEV-1", "a")); w.Code != 401 {
		t.Fatalf("wrong token: %d", w.Code)
	}
	bad := batch("DEV-1", "a")
	bad.Rows[0].TenantID = "22222222-2222-2222-2222-222222222222"
	if w := post(t, h, token, bad); w.Code != 400 {
		t.Fatalf("cross-tenant row must be refused: %d", w.Code)
	}
	if w := post(t, h, token, map[string]any{"v": 1, "tenant_id": tenant, "extra": 1}); w.Code != 400 {
		t.Fatalf("unknown fields must be refused: %d", w.Code)
	}
	w := post(t, h, token, batch("DEV-1", "a", "b"))
	if w.Code != 202 {
		t.Fatalf("publish: %d %s", w.Code, w.Body)
	}
	w = post(t, h, token, batch("DEV-1", "a", "b"))
	if w.Code != 202 || !strings.Contains(w.Body.String(), `"duplicates":1`) {
		t.Fatalf("re-sent batch must be a duplicate: %d %s", w.Code, w.Body)
	}
	if len(pub.msgs) != 1 || pub.msgs[0] != "telemetry.DEV-1" {
		t.Fatalf("subjects: %v", pub.msgs)
	}
}

func TestPublishFailureIs503WithRetryAfter(t *testing.T) {
	api := &API{Token: token, Pub: &fakePub{fail: natsjs.ErrDisconnected}, Stats: &Stats{}, Logf: t.Logf}
	w := post(t, api.Handler(), token, batch("DEV-1", "a"))
	if w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("NATS down must be 503 + Retry-After: %d %v", w.Code, w.Header())
	}
}

func TestStatusNeedsToken(t *testing.T) {
	api := &API{Token: token, Pub: &fakePub{}, Stats: &Stats{}, Logf: t.Logf}
	r := httptest.NewRequest(http.MethodGet, "/status", nil)
	w := httptest.NewRecorder()
	api.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("status without token: %d", w.Code)
	}
}

type fakeAck struct{ acked, wpi, term, nak int }

func (a *fakeAck) Nak() error { a.nak++; return nil }

func (a *fakeAck) Ack() error        { a.acked++; return nil }
func (a *fakeAck) InProgress() error { a.wpi++; return nil }
func (a *fakeAck) Term() error       { a.term++; return nil }

type fakeStore struct {
	fails  int
	bodies [][]byte
	tokens []string
	losses []chstore.Loss
}

func (s *fakeStore) Insert(_ context.Context, body []byte, tok string) error {
	if s.fails > 0 {
		s.fails--
		return errors.New("clickhouse down")
	}
	s.bodies = append(s.bodies, body)
	s.tokens = append(s.tokens, tok)
	return nil
}
func (s *fakeStore) RecordLoss(_ context.Context, l []chstore.Loss) error {
	s.losses = append(s.losses, l...)
	return nil
}

func item(seq uint64, e *envelope.Envelope) (Item, *fakeAck) {
	b, _ := json.Marshal(e)
	a := &fakeAck{}
	return Item{Seq: seq, Data: b, Ack: a}, a
}

func TestWriterRetriesThenAcksInOrder(t *testing.T) {
	st := &fakeStore{fails: 2}
	w := &Writer{Store: st, Stats: &Stats{}, Logf: t.Logf, SingleWriter: true, maxSeen: 0}
	i1, a1 := item(1, batch("DEV-1", "a", "b"))
	i2, a2 := item(2, batch("DEV-1", "c"))
	w.Process(context.Background(), []Item{i1, i2})
	if a1.acked != 1 || a2.acked != 1 {
		t.Fatal("both messages must be acked after the insert succeeded")
	}
	if len(st.bodies) != 1 || w.Stats.InsertFailures.Load() != 2 {
		t.Fatalf("one block after two failures: %d bodies, %d failures", len(st.bodies), w.Stats.InsertFailures.Load())
	}
	lines := strings.Split(strings.TrimSpace(string(st.bodies[0])), "\n")
	if len(lines) != 3 {
		t.Fatalf("3 rows expected, got %d", len(lines))
	}
	for i, want := range []string{`"event_key":"a"`, `"event_key":"b"`, `"event_key":"c"`} {
		if !strings.Contains(lines[i], want) {
			t.Fatalf("row %d out of order: %s", i, lines[i])
		}
	}
}

func TestWriterNoAckWhenStopped(t *testing.T) {
	st := &fakeStore{fails: 1000}
	w := &Writer{Store: st, Stats: &Stats{}, Logf: t.Logf}
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	i1, a1 := item(1, batch("DEV-1", "a"))
	w.Process(ctx, []Item{i1})
	if a1.acked != 0 || a1.nak != 1 {
		t.Fatal("a message must never be acked before it is stored; it is handed back (nak)")
	}
}

func TestWriterCountsGapsAndRefusals(t *testing.T) {
	st := &fakeStore{}
	w := &Writer{Store: st, Stats: &Stats{}, Logf: t.Logf, SingleWriter: true, maxSeen: 10}
	i1, _ := item(14, batch("DEV-1", "a")) // 11..13 expired
	bad := Item{Seq: 15, Data: []byte(`{"v":1,"tenant_id":"` + tenant + `","device_id":"DEV-1","rows":[]}`), Ack: &fakeAck{}}
	w.Process(context.Background(), []Item{i1, bad})
	if w.Stats.QueueExpiredMsgs.Load() != 3 || w.Stats.WriteRefusedMsgs.Load() != 1 {
		t.Fatalf("expired %d refused %d", w.Stats.QueueExpiredMsgs.Load(), w.Stats.WriteRefusedMsgs.Load())
	}
	if bad.Ack.(*fakeAck).term != 1 {
		t.Fatal("an undecodable message is terminated")
	}
	reasons := map[string]uint64{}
	for _, l := range st.losses {
		reasons[l.Reason] += l.Messages
	}
	if reasons[chstore.LossQueueExpired] != 3 || reasons[chstore.LossWriteRefused] != 1 {
		t.Fatalf("loss counters: %v", reasons)
	}
	// A redelivery (lower or equal sequence) is never a gap.
	i3, _ := item(12, batch("DEV-1", "z"))
	i3.Redelivered = true
	w.Process(context.Background(), []Item{i3})
	if w.Stats.QueueExpiredMsgs.Load() != 3 {
		t.Fatal("redelivery counted as a gap")
	}
}

func TestBuildInsertClockAdjust(t *testing.T) {
	e := batch("DEV-1", "future", "ok")
	e.Rows[0].OccurredAt = e.ReceivedAt.Add(72 * time.Hour)
	body, n, tok := chstore.BuildInsert([]chstore.Message{{Seq: 1, Env: e}}, time.Now())
	if n != 2 || tok == "" {
		t.Fatal(n, tok)
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if !strings.Contains(lines[0], `"clock_adjusted":1`) || !strings.Contains(lines[0], "clock_original_occurred_at") {
		t.Fatalf("future event must be adjusted: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"clock_adjusted":0`) || !strings.Contains(lines[1], `"module":"telemetry"`) {
		t.Fatalf("normal event: %s", lines[1])
	}
	_, _, tok2 := chstore.BuildInsert([]chstore.Message{{Seq: 1, Env: e}}, time.Now().Add(time.Second))
	if tok != tok2 {
		t.Fatal("dedup token must not depend on the insert time")
	}
}
