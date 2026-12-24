// Package service is the ingest service: the publish API agent-control
// calls, the ClickHouse writer that drains the JetStream work queue, and the
// health and status endpoints. docs/agent/EVENT-PIPELINE.md.
package service

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/ingest/internal/chstore"
	"github.com/securityiq/ingest/internal/envelope"
	"github.com/securityiq/ingest/internal/natsjs"
)

// Stream and consumer names (SME B.3).
const (
	StreamName   = "TELEMETRY"
	ConsumerName = "clickhouse-writer"
)

// Publisher stores messages in the stream (JetStream in production, a fake in tests).
type Publisher interface {
	Publish(ctx context.Context, subject, msgID string, data []byte) (*natsjs.PubAck, error)
}

// StreamConfig for EnsureStream.
func StreamConfig(maxBytes int64, maxAge time.Duration, replicas int) natsjs.StreamConfig {
	return natsjs.StreamConfig{
		Name: StreamName, Subjects: []string{"telemetry.>"}, Retention: "workqueue", Storage: "file",
		MaxAge: maxAge.Nanoseconds(), MaxBytes: maxBytes, Discard: "new", DuplicateWindow: (10 * time.Minute).Nanoseconds(),
		Replicas: replicas, DenyDelete: true, DenyPurge: false,
	}
}

// ConsumerConfig for the writer.
func ConsumerConfig() natsjs.ConsumerConfig {
	return natsjs.ConsumerConfig{Durable: ConsumerName, AckPolicy: "explicit", DeliverPolicy: "all", AckWait: (60 * time.Second).Nanoseconds(),
		MaxDeliver: -1, MaxAckPending: 20000, ReplayPolicy: "instant"}
}

// Stats are the counters the status endpoint reports.
type Stats struct {
	PublishedMessages atomic.Uint64
	PublishedEvents   atomic.Uint64
	DuplicateMessages atomic.Uint64
	PublishFailures   atomic.Uint64
	StoredMessages    atomic.Uint64
	StoredEvents      atomic.Uint64
	InsertFailures    atomic.Uint64
	QueueExpiredMsgs  atomic.Uint64
	WriteRefusedMsgs  atomic.Uint64
	lastInsert        atomic.Int64 // unix ms
	mu                sync.Mutex
	lastError         string
}

func (s *Stats) setError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.lastError = ""
	} else {
		s.lastError = err.Error()
	}
}

func (s *Stats) error() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastError
}

// API serves /v1/publish, /healthz and /status.
type API struct {
	Token   string
	Pub     Publisher
	Stats   *Stats
	Status  func(ctx context.Context) map[string]any // extra status (stream, consumer, ClickHouse)
	Healthy func() bool
	MaxMsg  int
	Logf    func(string, ...any)
}

func (a *API) authorised(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") || a.Token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(h, "Bearer ")), []byte(a.Token)) == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Handler returns the HTTP routes.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if a.Healthy != nil && !a.Healthy() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "degraded"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		if !a.authorised(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		st := map[string]any{
			"published_messages": a.Stats.PublishedMessages.Load(), "published_events": a.Stats.PublishedEvents.Load(),
			"duplicate_messages": a.Stats.DuplicateMessages.Load(), "publish_failures": a.Stats.PublishFailures.Load(),
			"stored_messages": a.Stats.StoredMessages.Load(), "stored_events": a.Stats.StoredEvents.Load(),
			"insert_failures": a.Stats.InsertFailures.Load(),
			"loss": map[string]any{chstore.LossQueueExpired + "_messages": a.Stats.QueueExpiredMsgs.Load(),
				chstore.LossWriteRefused + "_messages": a.Stats.WriteRefusedMsgs.Load()},
			"last_error": a.Stats.error(),
		}
		if t := a.Stats.lastInsert.Load(); t > 0 {
			st["last_insert_at"] = time.UnixMilli(t).UTC().Format(time.RFC3339Nano)
		}
		if a.Status != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			for k, v := range a.Status(ctx) {
				st[k] = v
			}
			cancel()
		}
		writeJSON(w, http.StatusOK, st)
	})
	mux.HandleFunc("POST /v1/publish", a.publish)
	return mux
}

func (a *API) publish(w http.ResponseWriter, r *http.Request) {
	if !a.authorised(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0])); ct != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"error": "send application/json"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, envelope.MaxBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unreadable body"})
		return
	}
	if len(body) > envelope.MaxBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "body too large"})
		return
	}
	var env envelope.Envelope
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid envelope: " + truncate(err.Error(), 200)})
		return
	}
	if err := env.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid envelope: " + truncate(err.Error(), 200)})
		return
	}
	maxMsg := a.MaxMsg
	if maxMsg <= 0 {
		maxMsg = envelope.MaxMessageSize
	}
	parts, err := envelope.Split(&env, maxMsg)
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": truncate(err.Error(), 200)})
		return
	}
	subject := envelope.Subject(env.DeviceID)
	var dups int
	var first uint64
	// In order; each waits for the stream's ack before the next. A failure
	// leaves earlier parts stored: the agent re-sends the whole batch and
	// those parts are de-duplicated by their message ids.
	for i, p := range parts {
		ack, err := a.Pub.Publish(r.Context(), subject, p.MsgID, p.Data)
		if err != nil {
			a.Stats.PublishFailures.Add(1)
			a.Logf("publish %s part %d/%d: %v", subject, i+1, len(parts), err)
			w.Header().Set("Retry-After", "5")
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "event pipeline unavailable; retry later"})
			return
		}
		if i == 0 {
			first = ack.Seq
		}
		if ack.Duplicate {
			dups++
			a.Stats.DuplicateMessages.Add(1)
		} else {
			a.Stats.PublishedMessages.Add(1)
			a.Stats.PublishedEvents.Add(uint64(p.Rows))
		}
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"messages": len(parts), "duplicates": dups, "first_seq": first, "events": len(env.Rows)})
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Fetcher pulls messages (JetStream in production).
type Fetcher interface {
	Fetch(ctx context.Context, stream, consumer string, batch int, wait time.Duration) ([]*natsjs.JSMsg, error)
}

// Store is the ClickHouse side of the writer.
type Store interface {
	Insert(ctx context.Context, body []byte, token string) error
	RecordLoss(ctx context.Context, l []chstore.Loss) error
}

// Acker is what the writer does with a message (natsjs.JSMsg implements it).
type Acker interface {
	Ack() error
	Nak() error
	InProgress() error
	Term() error
}

// Writer drains the work queue into ClickHouse.
type Writer struct {
	Fetch Fetcher
	Store Store
	Stats *Stats
	Batch int
	Wait  time.Duration
	Logf  func(string, ...any)
	Now   func() time.Time
	// StartSeq is the consumer's ack floor at start-up; gaps after it are
	// messages that expired in the stream before they were stored.
	StartSeq uint64
	// SingleWriter enables gap detection (only one writer replica).
	SingleWriter bool
	maxSeen      uint64
}

// Run loops until ctx ends.
func (w *Writer) Run(ctx context.Context) {
	if w.Now == nil {
		w.Now = time.Now
	}
	w.maxSeen = w.StartSeq
	for ctx.Err() == nil {
		msgs, err := w.Fetch.Fetch(ctx, StreamName, ConsumerName, w.Batch, w.Wait)
		if err != nil && len(msgs) == 0 {
			if ctx.Err() == nil {
				w.Stats.setError(fmt.Errorf("fetch: %w", err))
				sleep(ctx, time.Second)
			}
			continue
		}
		if len(msgs) == 0 {
			continue
		}
		items := make([]Item, len(msgs))
		for i, m := range msgs {
			items[i] = Item{Seq: m.StreamSeq, Data: m.Data, Ack: m, Redelivered: m.Delivered > 1}
		}
		w.Process(ctx, items)
	}
}

// Item is one fetched message.
type Item struct {
	Seq         uint64
	Data        []byte
	Ack         Acker
	Redelivered bool
}

// Process stores one fetched block, retrying until it is stored or ctx
// ends, then acknowledges it. Messages that cannot be decoded are
// terminated and counted as write_refused (never silently dropped).
func (w *Writer) Process(ctx context.Context, items []Item) {
	if w.Now == nil {
		w.Now = time.Now
	}
	var good []chstore.Message
	var goodAck []Acker
	var losses []chstore.Loss
	day := w.Now().UTC().Format("2006-01-02")
	for _, it := range items {
		if w.SingleWriter && !it.Redelivered && it.Seq > w.maxSeen+1 && w.maxSeen > 0 {
			gap := it.Seq - w.maxSeen - 1
			w.Stats.QueueExpiredMsgs.Add(gap)
			losses = append(losses, chstore.Loss{TenantID: chstore.NoTenant, Day: day, Reason: chstore.LossQueueExpired, Messages: gap})
			w.Logf("stream sequence jumped from %d to %d: %d message(s) expired before they were stored", w.maxSeen, it.Seq, gap)
		}
		if it.Seq > w.maxSeen {
			w.maxSeen = it.Seq
		}
		var env envelope.Envelope
		err := json.Unmarshal(it.Data, &env)
		if err == nil {
			err = env.Validate()
		}
		if err != nil {
			w.Stats.WriteRefusedMsgs.Add(1)
			l := chstore.Loss{TenantID: chstore.NoTenant, Day: day, Reason: chstore.LossWriteRefused, Messages: 1}
			if envelope.ValidTenant(env.TenantID) && envelope.ValidDevice(env.DeviceID) {
				l.TenantID, l.DeviceID, l.Events = env.TenantID, env.DeviceID, uint64(len(env.Rows))
			}
			losses = append(losses, l)
			w.Logf("message %d refused: %v", it.Seq, err)
			_ = it.Ack.Term()
			continue
		}
		good = append(good, chstore.Message{Seq: it.Seq, Env: &env})
		goodAck = append(goodAck, it.Ack)
	}
	if len(good) > 0 {
		body, n, token := chstore.BuildInsert(good, w.Now())
		backoff := 500 * time.Millisecond
		lastWPI := time.Now()
		for {
			ictx, cancel := context.WithTimeout(ctx, 60*time.Second)
			err := w.Store.Insert(ictx, body, token)
			cancel()
			if err == nil {
				break
			}
			w.Stats.InsertFailures.Add(1)
			w.Stats.setError(fmt.Errorf("insert: %w", err))
			w.Logf("insert of %d events failed (retrying in %s): %v", n, backoff, err)
			if ctx.Err() != nil {
				// Not stored: hand the messages back at once so the next
				// writer gets them without waiting for the ack timeout.
				for _, a := range goodAck {
					_ = a.Nak()
				}
				return
			}
			if time.Since(lastWPI) > 20*time.Second {
				for _, a := range goodAck {
					_ = a.InProgress()
				}
				lastWPI = time.Now()
			}
			sleep(ctx, backoff)
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
		for _, a := range goodAck {
			_ = a.Ack()
		}
		w.Stats.StoredMessages.Add(uint64(len(good)))
		w.Stats.StoredEvents.Add(uint64(n))
		w.Stats.lastInsert.Store(w.Now().UnixMilli())
		w.Stats.setError(nil)
	}
	if len(losses) > 0 {
		if err := w.Store.RecordLoss(ctx, losses); err != nil {
			w.Logf("recording %d loss counter(s) failed: %v", len(losses), err)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// ErrNotConfigured is returned when a required setting is missing.
var ErrNotConfigured = errors.New("not configured")

// DefaultLogf logs with the standard logger.
func DefaultLogf(format string, args ...any) { log.Printf(format, args...) }
