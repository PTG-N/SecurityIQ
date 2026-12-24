// Package chstore writes agent events to ClickHouse over its HTTP interface
// (standard library only): schema at start-up, one INSERT ... FORMAT
// JSONEachRow per fetched block, loss counters, and the status queries.
package chstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/securityiq/ingest/internal/envelope"
)

// Retention of searchable events (SME section 10 and B.4).
const RetentionDays = 180

// Client talks to one ClickHouse HTTP endpoint as one user.
type Client struct {
	base     *url.URL
	user     string
	password string
	database string
	hc       *http.Client
}

var dbRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// New returns a client. The user and password are required (fail closed).
func New(rawURL, user, password, database string) (*Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("clickhouse: URL must be http(s)://host:port")
	}
	if user == "" || password == "" {
		return nil, errors.New("clickhouse: user and password are required")
	}
	if !dbRe.MatchString(database) {
		return nil, errors.New("clickhouse: invalid database name")
	}
	return &Client{base: u, user: user, password: password, database: database, hc: &http.Client{Timeout: 60 * time.Second}}, nil
}

// Database name.
func (c *Client) Database() string { return c.database }

func (c *Client) do(ctx context.Context, query string, settings url.Values, body io.Reader) ([]byte, error) {
	q := url.Values{}
	for k, v := range settings {
		q[k] = v
	}
	var rd io.Reader
	if body == nil {
		rd = strings.NewReader(query)
	} else {
		q.Set("query", query)
		rd = body
	}
	u := *c.base
	u.Path = "/"
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-ClickHouse-User", c.user)
	req.Header.Set("X-ClickHouse-Key", c.password)
	res, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return nil, fmt.Errorf("clickhouse: HTTP %d: %s", res.StatusCode, msg)
	}
	return out, nil
}

// Exec runs a statement without results.
func (c *Client) Exec(ctx context.Context, query string) error {
	_, err := c.do(ctx, query, nil, nil)
	return err
}

// QueryJSON runs a SELECT with parameters ({name:Type}) and decodes
// FORMAT JSON's "data" into out.
func (c *Client) QueryJSON(ctx context.Context, query string, params map[string]string, out any) error {
	return c.QueryJSONSettings(ctx, query, params, nil, out)
}

// QueryJSONSettings is QueryJSON with per-query settings (for example the
// reader's SQL_siq_tenant).
func (c *Client) QueryJSONSettings(ctx context.Context, query string, params, settings map[string]string, out any) error {
	s := url.Values{}
	for k, v := range settings {
		s.Set(k, v)
	}
	for k, v := range params {
		s.Set("param_"+k, v)
	}
	body, err := c.do(ctx, query+" FORMAT JSON", s, nil)
	if err != nil {
		return err
	}
	var w struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &w); err != nil {
		return err
	}
	return json.Unmarshal(w.Data, out)
}

// Ping checks the server answers.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.do(ctx, "SELECT 1", nil, nil)
	return err
}

// Schema returns the DDL, in order. Additive only: CREATE ... IF NOT EXISTS
// and ADD ... IF NOT EXISTS.
func Schema(db string) []string {
	return []string{
		fmt.Sprintf("CREATE DATABASE IF NOT EXISTS %s", db),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.events (
  tenant_id UUID,
  device_id String,
  occurred_at DateTime64(3, 'UTC'),
  event_key String,
  id UUID,
  event_type LowCardinality(String),
  severity LowCardinality(String),
  module LowCardinality(String),
  hostname String,
  user_name String,
  source_ip String,
  destination_ip String,
  source_port Nullable(UInt16),
  destination_port Nullable(UInt16),
  domain String,
  process_name String,
  process_path String,
  command_line String CODEC(ZSTD(3)),
  file_path String,
  file_hash String,
  rule_id String,
  rule_description String,
  mitre_technique LowCardinality(String),
  mitre_tactic LowCardinality(String),
  registry_key String,
  registry_value String,
  response_status LowCardinality(String),
  raw_event String CODEC(ZSTD(3)),
  metadata String CODEC(ZSTD(3)),
  schema_version LowCardinality(String),
  agent_version LowCardinality(String),
  clock_adjusted UInt8,
  received_at DateTime64(3, 'UTC'),
  ingested_at DateTime64(3, 'UTC') DEFAULT now64(3),
  ingest_seq UInt64,
  ingest_idx UInt32,
  INDEX ix_id id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX ix_key event_key TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX ix_hash file_hash TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX ix_dst destination_ip TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX ix_src source_ip TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX ix_domain domain TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX ix_type event_type TYPE set(64) GRANULARITY 4,
  INDEX ix_ingested ingested_at TYPE minmax GRANULARITY 4
) ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(occurred_at)
ORDER BY (tenant_id, device_id, occurred_at, event_key)
TTL toDateTime(occurred_at) + INTERVAL %d DAY DELETE
SETTINGS non_replicated_deduplication_window = 1000, index_granularity = 8192`, db, RetentionDays),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.event_loss (
  tenant_id UUID,
  device_id String,
  day Date,
  reason LowCardinality(String),
  events UInt64,
  messages UInt64
) ENGINE = SummingMergeTree((events, messages))
ORDER BY (tenant_id, day, reason, device_id)
TTL day + INTERVAL 400 DAY DELETE`, db),
	}
}

// Migrate applies the schema.
func (c *Client) Migrate(ctx context.Context) error {
	for _, s := range Schema(c.database) {
		if err := c.Exec(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// chRow is one row of siq.events in JSONEachRow.
type chRow struct {
	TenantID        string `json:"tenant_id"`
	DeviceID        string `json:"device_id"`
	OccurredAt      string `json:"occurred_at"`
	EventKey        string `json:"event_key"`
	ID              string `json:"id"`
	EventType       string `json:"event_type"`
	Severity        string `json:"severity"`
	Module          string `json:"module"`
	Hostname        string `json:"hostname"`
	UserName        string `json:"user_name"`
	SourceIP        string `json:"source_ip"`
	DestinationIP   string `json:"destination_ip"`
	SourcePort      *int   `json:"source_port"`
	DestinationPort *int   `json:"destination_port"`
	Domain          string `json:"domain"`
	ProcessName     string `json:"process_name"`
	ProcessPath     string `json:"process_path"`
	CommandLine     string `json:"command_line"`
	FilePath        string `json:"file_path"`
	FileHash        string `json:"file_hash"`
	RuleID          string `json:"rule_id"`
	RuleDescription string `json:"rule_description"`
	MitreTechnique  string `json:"mitre_technique"`
	MitreTactic     string `json:"mitre_tactic"`
	RegistryKey     string `json:"registry_key"`
	RegistryValue   string `json:"registry_value"`
	ResponseStatus  string `json:"response_status"`
	RawEvent        string `json:"raw_event"`
	Metadata        string `json:"metadata"`
	SchemaVersion   string `json:"schema_version"`
	AgentVersion    string `json:"agent_version"`
	ClockAdjusted   uint8  `json:"clock_adjusted"`
	ReceivedAt      string `json:"received_at"`
	IngestedAt      string `json:"ingested_at"`
	IngestSeq       uint64 `json:"ingest_seq"`
	IngestIdx       uint32 `json:"ingest_idx"`
}

func s(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

const chTime = "2006-01-02 15:04:05.000"

// Clock window: an event more than a day in the future, or older than the
// retention, relative to when the server received it, is stored at the
// receive time with clock_adjusted = 1 and the original time in metadata.
const (
	maxFuture = 24 * time.Hour
	maxPast   = RetentionDays * 24 * time.Hour
)

// Message is one decoded NATS message with its stream sequence.
type Message struct {
	Seq uint64
	Env *envelope.Envelope
}

// BuildInsert encodes rows of the messages as JSONEachRow, in message
// order then row order, and returns the body, the row count and the
// deduplication token (SHA-256 of the message sequence numbers and sizes).
func BuildInsert(msgs []Message, now time.Time) ([]byte, int, string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	tok := sha256.New()
	n := 0
	for _, m := range msgs {
		e := m.Env
		fmt.Fprintf(tok, "%d:%d|", m.Seq, len(e.Rows))
		for i, r := range e.Rows {
			meta := r.Metadata
			occurred := r.OccurredAt.UTC()
			adjusted := uint8(0)
			if occurred.After(e.ReceivedAt.Add(maxFuture)) || occurred.Before(e.ReceivedAt.Add(-maxPast)) {
				meta = withOriginalTime(meta, occurred)
				occurred = e.ReceivedAt.UTC()
				adjusted = 1
			}
			module, domain := metaFields(r.Metadata)
			raw := string(r.RawEvent)
			if raw == "null" {
				raw = ""
			}
			metaS := string(meta)
			if metaS == "null" {
				metaS = ""
			}
			_ = enc.Encode(chRow{
				TenantID: r.TenantID, DeviceID: r.DeviceID, OccurredAt: occurred.Format(chTime), EventKey: r.EventKey, ID: r.ID,
				EventType: r.EventType, Severity: r.Severity, Module: module, Hostname: s(r.Hostname), UserName: s(r.UserName),
				SourceIP: s(r.SourceIP), DestinationIP: s(r.DestinationIP), SourcePort: r.SourcePort, DestinationPort: r.DestinationPort,
				Domain: domain, ProcessName: s(r.ProcessName), ProcessPath: s(r.ProcessPath), CommandLine: s(r.CommandLine),
				FilePath: s(r.FilePath), FileHash: s(r.FileHash), RuleID: s(r.RuleID), RuleDescription: s(r.RuleDescription),
				MitreTechnique: s(r.MitreTechnique), MitreTactic: s(r.MitreTactic), RegistryKey: s(r.RegistryKey),
				RegistryValue: s(r.RegistryValue), ResponseStatus: s(r.ResponseStatus), RawEvent: raw, Metadata: metaS,
				SchemaVersion: e.SchemaVersion, AgentVersion: e.AgentVersion, ClockAdjusted: adjusted,
				ReceivedAt: e.ReceivedAt.UTC().Format(chTime), IngestedAt: now.UTC().Format(chTime), IngestSeq: m.Seq, IngestIdx: uint32(i),
			})
			n++
		}
	}
	return buf.Bytes(), n, hex.EncodeToString(tok.Sum(nil))
}

func metaFields(meta json.RawMessage) (module, domain string) {
	var m struct {
		Agent struct {
			Module  string `json:"module"`
			Network struct {
				Domain string `json:"domain"`
			} `json:"network"`
		} `json:"agent"`
	}
	if len(meta) > 0 && json.Unmarshal(meta, &m) == nil {
		module = m.Agent.Module
		domain = strings.ToLower(m.Agent.Network.Domain)
	}
	if len(module) > 64 {
		module = module[:64]
	}
	if len(domain) > 512 {
		domain = domain[:512]
	}
	return module, domain
}

func withOriginalTime(meta json.RawMessage, t time.Time) json.RawMessage {
	m := map[string]json.RawMessage{}
	if len(meta) > 0 {
		_ = json.Unmarshal(meta, &m)
	}
	v, _ := json.Marshal(t.Format(time.RFC3339Nano))
	m["clock_original_occurred_at"] = v
	out, _ := json.Marshal(m)
	return out
}

// Insert writes one block. The token makes ClickHouse drop a repeat of the
// same block (redelivery after a lost ack).
func (c *Client) Insert(ctx context.Context, body []byte, token string) error {
	set := url.Values{}
	set.Set("insert_deduplication_token", token)
	set.Set("input_format_skip_unknown_fields", "0")
	set.Set("date_time_input_format", "basic")
	set.Set("async_insert", "0")
	_, err := c.do(ctx, fmt.Sprintf("INSERT INTO %s.events FORMAT JSONEachRow", c.database), set, bytes.NewReader(body))
	return err
}

// Loss is one loss counter increment.
type Loss struct {
	TenantID string `json:"tenant_id"`
	DeviceID string `json:"device_id"`
	Day      string `json:"day"`
	Reason   string `json:"reason"`
	Events   uint64 `json:"events"`
	Messages uint64 `json:"messages"`
}

// Loss reasons recorded by the writer.
const (
	LossQueueExpired = "queue_expired"
	LossWriteRefused = "write_refused"
)

// NoTenant is used for losses whose tenant is unknown (an expired message
// is gone before anyone can read it). Tenants never see these rows (row
// policy); operators see them in the ingest status.
const NoTenant = "00000000-0000-0000-0000-000000000000"

// RecordLoss adds loss counters.
func (c *Client) RecordLoss(ctx context.Context, l []Loss) error {
	if len(l) == 0 {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, x := range l {
		_ = enc.Encode(x)
	}
	_, err := c.do(ctx, fmt.Sprintf("INSERT INTO %s.event_loss FORMAT JSONEachRow", c.database), url.Values{"async_insert": {"0"}}, &buf)
	return err
}
