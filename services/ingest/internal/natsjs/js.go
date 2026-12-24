package natsjs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// APIError is a JetStream API error answer.
type APIError struct {
	Code        int    `json:"code"`
	ErrCode     int    `json:"err_code"`
	Description string `json:"description"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("jetstream: %s (code %d, err_code %d)", e.Description, e.Code, e.ErrCode)
}

// IsNotFound reports a JetStream "not found" answer (stream or consumer).
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == 404
}

// StreamConfig is the part of the JetStream stream configuration we set.
type StreamConfig struct {
	Name              string   `json:"name"`
	Subjects          []string `json:"subjects"`
	Retention         string   `json:"retention"` // workqueue
	Storage           string   `json:"storage"`   // file
	MaxAge            int64    `json:"max_age"`   // ns
	MaxBytes          int64    `json:"max_bytes"`
	MaxMsgSize        int32    `json:"max_msg_size,omitempty"`
	Discard           string   `json:"discard"` // new
	DuplicateWindow   int64    `json:"duplicate_window"`
	Replicas          int      `json:"num_replicas"`
	DenyDelete        bool     `json:"deny_delete"`
	DenyPurge         bool     `json:"deny_purge"`
	AllowDirect       bool     `json:"allow_direct"`
	AllowRollupHeader bool     `json:"allow_rollup_hdrs"`
}

// StreamState from STREAM.INFO.
type StreamState struct {
	Messages   uint64    `json:"messages"`
	Bytes      uint64    `json:"bytes"`
	FirstSeq   uint64    `json:"first_seq"`
	FirstTime  time.Time `json:"first_ts"`
	LastSeq    uint64    `json:"last_seq"`
	LastTime   time.Time `json:"last_ts"`
	NumDeleted int64     `json:"num_deleted"`
	Consumers  int       `json:"consumer_count"`
}

// StreamInfo from STREAM.INFO / CREATE / UPDATE.
type StreamInfo struct {
	Config StreamConfig `json:"config"`
	State  StreamState  `json:"state"`
}

// ConsumerConfig for a durable pull consumer.
type ConsumerConfig struct {
	Durable       string `json:"durable_name"`
	AckPolicy     string `json:"ack_policy"`     // explicit
	DeliverPolicy string `json:"deliver_policy"` // all
	AckWait       int64  `json:"ack_wait"`       // ns
	MaxDeliver    int    `json:"max_deliver"`
	MaxAckPending int    `json:"max_ack_pending"`
	MaxBatch      int    `json:"max_batch,omitempty"`
	ReplayPolicy  string `json:"replay_policy"` // instant
}

// SeqPair is a stream/consumer sequence pair.
type SeqPair struct {
	Consumer uint64 `json:"consumer_seq"`
	Stream   uint64 `json:"stream_seq"`
}

// ConsumerInfo from CONSUMER.INFO / CREATE.
type ConsumerInfo struct {
	Config         ConsumerConfig `json:"config"`
	Delivered      SeqPair        `json:"delivered"`
	AckFloor       SeqPair        `json:"ack_floor"`
	NumAckPending  int            `json:"num_ack_pending"`
	NumRedelivered int            `json:"num_redelivered"`
	NumPending     uint64         `json:"num_pending"`
}

// PubAck is the stream's answer to a publish.
type PubAck struct {
	Stream    string `json:"stream"`
	Seq       uint64 `json:"seq"`
	Duplicate bool   `json:"duplicate"`
}

// JS is the JetStream API over a connection.
type JS struct {
	nc      *Conn
	timeout time.Duration
}

// JetStream returns the API with a per-call timeout.
func (c *Conn) JetStream(timeout time.Duration) *JS {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &JS{nc: c, timeout: timeout}
}

func (j *JS) api(ctx context.Context, subject string, req any, out any) error {
	var data []byte
	if req != nil {
		var err error
		if data, err = json.Marshal(req); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, j.timeout)
	defer cancel()
	m, err := j.nc.Request(ctx, subject, nil, data)
	if err != nil {
		if errors.Is(err, ErrNoResponders) {
			return errors.New("jetstream: not enabled on the server (no responders)")
		}
		return err
	}
	return decodeAPI(m.Data, out)
}

func decodeAPI(data []byte, out any) error {
	var e struct {
		Error *APIError `json:"error"`
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return fmt.Errorf("jetstream: bad answer: %w", err)
	}
	if e.Error != nil {
		return e.Error
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func validName(s string) bool {
	return s != "" && !strings.ContainsAny(s, " .*>\t\r\n")
}

// StreamInfo of one stream.
func (j *JS) StreamInfo(ctx context.Context, name string) (*StreamInfo, error) {
	if !validName(name) {
		return nil, errors.New("jetstream: invalid stream name")
	}
	var si StreamInfo
	return &si, j.api(ctx, "$JS.API.STREAM.INFO."+name, nil, &si)
}

// EnsureStream creates the stream or updates it to cfg.
func (j *JS) EnsureStream(ctx context.Context, cfg StreamConfig) (*StreamInfo, error) {
	if !validName(cfg.Name) {
		return nil, errors.New("jetstream: invalid stream name")
	}
	var si StreamInfo
	_, err := j.StreamInfo(ctx, cfg.Name)
	switch {
	case err == nil:
		err = j.api(ctx, "$JS.API.STREAM.UPDATE."+cfg.Name, cfg, &si)
	case IsNotFound(err):
		err = j.api(ctx, "$JS.API.STREAM.CREATE."+cfg.Name, cfg, &si)
	}
	return &si, err
}

// EnsureConsumer creates (or keeps) a durable pull consumer.
func (j *JS) EnsureConsumer(ctx context.Context, stream string, cfg ConsumerConfig) (*ConsumerInfo, error) {
	if !validName(stream) || !validName(cfg.Durable) {
		return nil, errors.New("jetstream: invalid stream or consumer name")
	}
	var ci ConsumerInfo
	req := map[string]any{"stream_name": stream, "config": cfg}
	err := j.api(ctx, "$JS.API.CONSUMER.DURABLE.CREATE."+stream+"."+cfg.Durable, req, &ci)
	return &ci, err
}

// ConsumerInfo of one consumer.
func (j *JS) ConsumerInfo(ctx context.Context, stream, consumer string) (*ConsumerInfo, error) {
	if !validName(stream) || !validName(consumer) {
		return nil, errors.New("jetstream: invalid stream or consumer name")
	}
	var ci ConsumerInfo
	return &ci, j.api(ctx, "$JS.API.CONSUMER.INFO."+stream+"."+consumer, nil, &ci)
}

// Publish stores data on subject and waits for the stream's ack. msgID is
// the de-duplication id (Nats-Msg-Id).
func (j *JS) Publish(ctx context.Context, subject, msgID string, data []byte) (*PubAck, error) {
	ctx, cancel := context.WithTimeout(ctx, j.timeout)
	defer cancel()
	var hdr map[string]string
	if msgID != "" {
		hdr = map[string]string{"Nats-Msg-Id": msgID}
	}
	m, err := j.nc.Request(ctx, subject, hdr, data)
	if err != nil {
		return nil, err
	}
	var ack PubAck
	if err := decodeAPI(m.Data, &ack); err != nil {
		return nil, err
	}
	if ack.Stream == "" {
		return nil, errors.New("jetstream: publish answer without a stream")
	}
	return &ack, nil
}

// JSMsg is a message delivered by a pull consumer.
type JSMsg struct {
	Subject   string
	Data      []byte
	Header    map[string]string
	reply     string
	StreamSeq uint64
	Delivered uint64
	nc        *Conn
}

// parseAck reads the stream sequence and delivery count from the reply
// subject: $JS.ACK.<stream>.<consumer>.<delivered>.<sseq>.<cseq>.<ts>.<pending>
// or the v2 form $JS.ACK.<domain>.<account>.<stream>.<consumer>.<delivered>.<sseq>...
func parseAck(reply string) (delivered, sseq uint64, ok bool) {
	t := strings.Split(reply, ".")
	if len(t) < 9 || t[0] != "$JS" || t[1] != "ACK" {
		return 0, 0, false
	}
	off := 4
	if len(t) >= 12 {
		off = 6
	}
	d, err1 := strconv.ParseUint(t[off], 10, 64)
	s, err2 := strconv.ParseUint(t[off+1], 10, 64)
	return d, s, err1 == nil && err2 == nil
}

// Ack acknowledges the message (it is removed from a work-queue stream).
func (m *JSMsg) Ack() error { return m.nc.Publish(m.reply, []byte("+ACK")) }

// Nak asks for redelivery.
func (m *JSMsg) Nak() error { return m.nc.Publish(m.reply, []byte("-NAK")) }

// InProgress resets the ack timer.
func (m *JSMsg) InProgress() error { return m.nc.Publish(m.reply, []byte("+WPI")) }

// Term stops redelivery for good.
func (m *JSMsg) Term() error { return m.nc.Publish(m.reply, []byte("+TERM")) }

// Fetch pulls up to batch messages, waiting at most wait for the first ones.
// It returns early when the server says there are no more for now.
func (j *JS) Fetch(ctx context.Context, stream, consumer string, batch int, wait time.Duration) ([]*JSMsg, error) {
	if !validName(stream) || !validName(consumer) || batch <= 0 {
		return nil, errors.New("jetstream: invalid fetch")
	}
	inbox := j.nc.inboxPfx + ".f" + nuid()
	sid, ch, err := j.nc.subscribe(inbox, batch+8)
	if err != nil {
		return nil, err
	}
	defer j.nc.unsubscribe(sid)
	req, _ := json.Marshal(map[string]any{"batch": batch, "expires": wait.Nanoseconds()})
	if err := j.nc.write(fmt.Sprintf("PUB $JS.API.CONSUMER.MSG.NEXT.%s.%s %s %d\r\n", stream, consumer, inbox, len(req)), req); err != nil {
		return nil, err
	}
	var out []*JSMsg
	timer := time.NewTimer(wait + 2*time.Second)
	defer timer.Stop()
	for len(out) < batch {
		select {
		case m := <-ch:
			if m.Status != 0 {
				// 404 no messages, 408 request expired, 409 leadership or limits: done for now.
				if m.Status == 404 || m.Status == 408 || m.Status == 409 || m.Status == 100 {
					return out, nil
				}
				return out, fmt.Errorf("jetstream: fetch status %d", m.Status)
			}
			d, s, ok := parseAck(m.Reply)
			if !ok {
				continue
			}
			out = append(out, &JSMsg{Subject: m.Subject, Data: m.Data, Header: m.Header, reply: m.Reply, StreamSeq: s, Delivered: d, nc: j.nc})
		case <-timer.C:
			return out, nil
		case <-ctx.Done():
			return out, ctx.Err()
		}
	}
	return out, nil
}
