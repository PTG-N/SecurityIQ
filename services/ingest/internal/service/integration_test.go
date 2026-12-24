package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/ingest/internal/chstore"
	"github.com/securityiq/ingest/internal/envelope"
	"github.com/securityiq/ingest/internal/natsjs"
)

// Integration with a real NATS (JetStream) and ClickHouse configured like
// the local pilot (ingest pilot-init users.xml). Skipped unless
// SIQ_TEST_NATS_URL, SIQ_TEST_NATS_TOKEN, SIQ_TEST_CH_URL,
// SIQ_TEST_CH_WRITER_PASSWORD and SIQ_TEST_CH_READER_PASSWORD are set
// (.github/workflows/pipeline.yml sets them).
type rig struct {
	nc     *natsjs.Conn
	js     *natsjs.JS
	writer *chstore.Client
	reader *chstore.Client
	api    *httptest.Server
	stats  *Stats
	cancel context.CancelFunc
}

func newRig(t *testing.T) *rig {
	t.Helper()
	nu, nt := os.Getenv("SIQ_TEST_NATS_URL"), os.Getenv("SIQ_TEST_NATS_TOKEN")
	cu, wp, rp := os.Getenv("SIQ_TEST_CH_URL"), os.Getenv("SIQ_TEST_CH_WRITER_PASSWORD"), os.Getenv("SIQ_TEST_CH_READER_PASSWORD")
	if nu == "" || cu == "" {
		t.Skip("integration servers not configured")
	}
	ctx, cancel := context.WithCancel(context.Background())
	nc, err := natsjs.Connect(ctx, natsjs.Options{URL: nu, Token: nt, Name: "ingest-it"})
	if err != nil {
		t.Fatal(err)
	}
	js := nc.JetStream(10 * time.Second)
	if _, err := js.EnsureStream(ctx, StreamConfig(1<<28, time.Hour, 1)); err != nil {
		t.Fatal(err)
	}
	ci, err := js.EnsureConsumer(ctx, StreamName, ConsumerConfig())
	if err != nil {
		t.Fatal(err)
	}
	w, err := chstore.New(cu, "siq_writer", wp, "siq")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := chstore.New(cu, "siq_reader", rp, "siq")
	if err != nil {
		t.Fatal(err)
	}
	st := &Stats{}
	api := &API{Token: token, Pub: js, Stats: st, Logf: t.Logf}
	srv := httptest.NewServer(api.Handler())
	wr := &Writer{Fetch: js, Store: w, Stats: st, Batch: 200, Wait: 500 * time.Millisecond, Logf: t.Logf, StartSeq: ci.AckFloor.Stream}
	go wr.Run(ctx)
	rg := &rig{nc: nc, js: js, writer: w, reader: r, api: srv, stats: st, cancel: cancel}
	t.Cleanup(func() { cancel(); srv.Close(); nc.Close() })
	return rg
}

func newTenant() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-4" + x[13:16] + "-a" + x[17:20] + "-" + x[20:32]
}

func tenantBatch(tenantID, device string, keys ...string) *envelope.Envelope {
	e := batch(device, keys...)
	e.TenantID = tenantID
	for i := range e.Rows {
		e.Rows[i].TenantID = tenantID
		e.Rows[i].ID = envelope.EventID(tenantID, e.Rows[i].EventKey)
		e.Rows[i].OccurredAt = time.Now().UTC().Add(time.Duration(i) * time.Millisecond)
	}
	return e
}

// readerCount counts a tenant's events as the API's reader would.
func (r *rig) readerCount(t *testing.T, tenantID, extra string) (int, error) {
	var out []struct {
		N string `json:"n"`
	}
	err := r.reader.QueryJSONSettings(context.Background(), "SELECT count() AS n FROM siq.events FINAL WHERE tenant_id = {t:UUID}"+extra,
		map[string]string{"t": tenantID}, map[string]string{"SQL_siq_tenant": tenantID}, &out)
	if err != nil {
		return 0, err
	}
	var n int
	fmt.Sscan(out[0].N, &n)
	return n, nil
}

func waitCount(t *testing.T, r *rig, tenantID string, want int) {
	t.Helper()
	end := time.Now().Add(30 * time.Second)
	for time.Now().Before(end) {
		if n, err := r.readerCount(t, tenantID, ""); err == nil && n == want {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	n, err := r.readerCount(t, tenantID, "")
	t.Fatalf("tenant %s: want %d events, have %d (%v)", tenantID, want, n, err)
}

func TestIntegrationPublishStoreOnceInOrder(t *testing.T) {
	r := newRig(t)
	ten := newTenant()
	var keys []string
	var first *envelope.Envelope
	for b := 0; b < 20; b++ {
		var ks []string
		for i := 0; i < 10; i++ {
			k := fmt.Sprintf("k%03d", b*10+i)
			ks = append(ks, k)
			keys = append(keys, k)
		}
		eb := tenantBatch(ten, "DEV-ORDER", ks...)
		if b == 0 {
			first = eb
		}
		if w := post(t, r.api.Config.Handler, token, eb); w.Code != 202 {
			t.Fatalf("publish %d: %d %s", b, w.Code, w.Body)
		}
	}
	// A re-sent batch (same keys) is a duplicate message.
	if w := post(t, r.api.Config.Handler, token, first); w.Code != 202 || !strings.Contains(w.Body.String(), `"duplicates":1`) {
		t.Fatalf("re-send: %d %s", w.Code, w.Body)
	}
	waitCount(t, r, ten, 200)

	// Past the duplicate window (simulated: the same events in a new
	// message with a different id) the table still keeps one row each.
	body, _, tok := chstore.BuildInsert([]chstore.Message{{Seq: 999999, Env: first}}, time.Now())
	if err := r.writer.Insert(context.Background(), body, tok+"x"); err != nil {
		t.Fatal(err)
	}
	waitCount(t, r, ten, 200)

	var rows []struct {
		Key string `json:"event_key"`
		Seq string `json:"ingest_seq"`
	}
	if err := r.reader.QueryJSONSettings(context.Background(),
		"SELECT event_key, ingest_seq FROM siq.events FINAL WHERE tenant_id = {t:UUID} AND ingest_seq < 999999 ORDER BY ingest_seq, ingest_idx",
		map[string]string{"t": ten}, map[string]string{"SQL_siq_tenant": ten}, &rows); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(rows); i++ {
		if rows[i].Key < rows[i-1].Key {
			t.Fatalf("order broken at %d: %s after %s", i, rows[i].Key, rows[i-1].Key)
		}
	}
}

func TestIntegrationTenantIsolationInDatabase(t *testing.T) {
	r := newRig(t)
	a, b := newTenant(), newTenant()
	post(t, r.api.Config.Handler, token, tenantBatch(a, "DEV-A", "a1", "a2"))
	post(t, r.api.Config.Handler, token, tenantBatch(b, "DEV-B", "b1"))
	waitCount(t, r, a, 2)
	waitCount(t, r, b, 1)
	// The reader asks for tenant b's rows while its setting names tenant a:
	// the row policy returns nothing.
	var out []struct {
		N string `json:"n"`
	}
	if err := r.reader.QueryJSONSettings(context.Background(), "SELECT count() AS n FROM siq.events WHERE tenant_id = {t:UUID}",
		map[string]string{"t": b}, map[string]string{"SQL_siq_tenant": a}, &out); err != nil || out[0].N != "0" {
		t.Fatalf("row policy must hide other tenants: %v %v", err, out)
	}
	// No tenant filter at all: still only tenant a.
	if err := r.reader.QueryJSONSettings(context.Background(), "SELECT count() AS n FROM siq.events WHERE device_id = 'DEV-B'",
		nil, map[string]string{"SQL_siq_tenant": a}, &out); err != nil || out[0].N != "0" {
		t.Fatalf("row policy without a predicate: %v %v", err, out)
	}
	// Without the setting the server refuses the query (fail closed).
	if err := r.reader.QueryJSON(context.Background(), "SELECT count() AS n FROM siq.events", nil, &out); err == nil {
		t.Fatal("a query without SQL_siq_tenant must be refused")
	}
	// The reader cannot write or drop.
	if err := r.reader.Exec(context.Background(), "DROP TABLE siq.events"); err == nil {
		t.Fatal("reader must not drop tables")
	}
	if err := r.reader.Insert(context.Background(), []byte("{}"), "t"); err == nil {
		t.Fatal("reader must not insert")
	}
}

func TestIntegrationClickHouseOutageLosesNothing(t *testing.T) {
	r := newRig(t)
	r.cancel() // stop the rig's writer; run one against a broken store
	time.Sleep(700 * time.Millisecond)
	ten := newTenant()
	broken, _ := chstore.New(os.Getenv("SIQ_TEST_CH_URL"), "siq_writer", "wrong-password-xxxxxxxx", "siq")
	ctx, cancel := context.WithCancel(context.Background())
	st := &Stats{}
	go (&Writer{Fetch: r.js, Store: broken, Stats: st, Batch: 100, Wait: 300 * time.Millisecond, Logf: t.Logf}).Run(ctx)
	api := &API{Token: token, Pub: r.js, Stats: st, Logf: t.Logf}
	for i := 0; i < 5; i++ {
		if w := post(t, api.Handler(), token, tenantBatch(ten, "DEV-OUT", fmt.Sprintf("o%d", i))); w.Code != 202 {
			t.Fatalf("publish during a ClickHouse outage must still be accepted: %d", w.Code)
		}
	}
	time.Sleep(2 * time.Second)
	if st.InsertFailures.Load() == 0 {
		t.Fatal("the broken writer should have failed")
	}
	cancel()
	time.Sleep(500 * time.Millisecond)
	// ClickHouse "recovers": a working writer drains the queue.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go (&Writer{Fetch: r.js, Store: r.writer, Stats: &Stats{}, Batch: 100, Wait: 300 * time.Millisecond, Logf: t.Logf}).Run(ctx2)
	waitCount(t, r, ten, 5)
}
