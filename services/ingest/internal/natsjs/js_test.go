package natsjs

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestParseAck(t *testing.T) {
	d, s, ok := parseAck("$JS.ACK.TELEMETRY.clickhouse-writer.1.42.40.1734000000000000000.3")
	if !ok || d != 1 || s != 42 {
		t.Fatalf("v1: %d %d %v", d, s, ok)
	}
	d, s, ok = parseAck("$JS.ACK.dom.ACCHASH.TELEMETRY.clickhouse-writer.2.43.41.1734000000000000000.0.tok")
	if !ok || d != 2 || s != 43 {
		t.Fatalf("v2: %d %d %v", d, s, ok)
	}
	if _, _, ok := parseAck("_INBOX.x.y"); ok {
		t.Fatal("not an ack subject")
	}
}

func TestParseHeader(t *testing.T) {
	h, st := parseHeader([]byte("NATS/1.0 404 No Messages\r\nNats-Msg-Id: abc\r\n\r\n"))
	if st != 404 || h["Nats-Msg-Id"] != "abc" {
		t.Fatalf("%v %d", h, st)
	}
}

func TestConnectRequiresToken(t *testing.T) {
	if _, err := Connect(context.Background(), Options{URL: "nats://127.0.0.1:1"}); err == nil {
		t.Fatal("connect without a token must be refused")
	}
}

// Integration with a real server: SIQ_TEST_NATS_URL and SIQ_TEST_NATS_TOKEN
// (nats-server -js --auth <token>). Skipped otherwise.
func testConn(t *testing.T) *Conn {
	t.Helper()
	u, tok := os.Getenv("SIQ_TEST_NATS_URL"), os.Getenv("SIQ_TEST_NATS_TOKEN")
	if u == "" {
		t.Skip("SIQ_TEST_NATS_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Connect(ctx, Options{URL: u, Token: tok, Name: "natsjs-test", Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestWrongTokenRefused(t *testing.T) {
	u := os.Getenv("SIQ_TEST_NATS_URL")
	if u == "" {
		t.Skip("SIQ_TEST_NATS_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := Connect(ctx, Options{URL: u, Token: "wrong-token"}); err == nil {
		c.Close()
		t.Fatal("a wrong token must be refused")
	}
}

func TestJetStreamRoundTrip(t *testing.T) {
	c := testConn(t)
	js := c.JetStream(5 * time.Second)
	ctx := context.Background()
	name := fmt.Sprintf("T%d", time.Now().UnixNano())
	subj := "rt" + name
	if _, err := js.EnsureStream(ctx, StreamConfig{Name: name, Subjects: []string{subj + ".>"}, Retention: "workqueue", Storage: "file",
		MaxAge: int64(time.Hour), MaxBytes: 1 << 24, Discard: "new", DuplicateWindow: int64(time.Minute), Replicas: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := js.EnsureConsumer(ctx, name, ConsumerConfig{Durable: "w", AckPolicy: "explicit", DeliverPolicy: "all",
		AckWait: int64(30 * time.Second), MaxDeliver: -1, MaxAckPending: 1000, ReplayPolicy: "instant"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		ack, err := js.Publish(ctx, subj+".dev1", fmt.Sprintf("id-%d", i), []byte(fmt.Sprintf("m%d", i)))
		if err != nil || ack.Duplicate {
			t.Fatalf("publish %d: %v %+v", i, err, ack)
		}
	}
	ack, err := js.Publish(ctx, subj+".dev1", "id-0", []byte("m0"))
	if err != nil || !ack.Duplicate {
		t.Fatalf("re-publish must be a duplicate: %v %+v", err, ack)
	}
	msgs, err := js.Fetch(ctx, name, "w", 10, time.Second)
	if err != nil || len(msgs) != 5 {
		t.Fatalf("fetch: %v, %d msgs", err, len(msgs))
	}
	for i, m := range msgs {
		if string(m.Data) != fmt.Sprintf("m%d", i) || m.StreamSeq != uint64(i+1) {
			t.Fatalf("order: %d %q seq %d", i, m.Data, m.StreamSeq)
		}
		if err := m.Ack(); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	si, err := js.StreamInfo(ctx, name)
	if err != nil || si.State.Messages != 0 {
		t.Fatalf("work queue must be empty after acks: %v %+v", err, si)
	}
	if _, err := js.Publish(ctx, "nostream"+name, "", []byte("x")); err == nil {
		t.Fatal("publish without a stream must fail")
	}
}
