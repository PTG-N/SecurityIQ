// Package envelope is the message agent-control sends the ingest service and
// the ingest service stores in NATS: one authenticated device's validated
// events, already mapped onto security_event rows by agent-control
// (services/security-api/src/modules/agent-control/wire/events.ts).
//
// The ingest service does not re-validate the events (agent-control is the
// single validator); it re-checks the envelope as defence in depth: tenant
// and device of every row equal the envelope's, sizes are bounded, and the
// fields it stores have the expected types.
package envelope

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Version of the envelope format.
const Version = 1

// Limits.
const (
	MaxRows        = 1000       // MAX_EVENTS_PER_BATCH
	MaxBodyBytes   = 8 << 20    // request body to /v1/publish
	MaxMessageSize = 900 * 1024 // one NATS message (default server max_payload is 1 MiB)
	maxKey         = 512
)

var (
	uuidRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	deviceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	typeRe   = regexp.MustCompile(`^[a-z_]{1,64}$`)
	tokenRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

// Row is one security_event row as agent-control maps it (snake_case keys).
type Row struct {
	ID              string          `json:"id"`
	TenantID        string          `json:"tenant_id"`
	EventKey        string          `json:"event_key"`
	EventType       string          `json:"event_type"`
	Severity        string          `json:"severity"`
	OccurredAt      time.Time       `json:"occurred_at"`
	DeviceID        string          `json:"device_id"`
	Hostname        *string         `json:"hostname"`
	UserName        *string         `json:"user_name"`
	SourceIP        *string         `json:"source_ip"`
	DestinationIP   *string         `json:"destination_ip"`
	SourcePort      *int            `json:"source_port"`
	DestinationPort *int            `json:"destination_port"`
	ProcessName     *string         `json:"process_name"`
	ProcessPath     *string         `json:"process_path"`
	CommandLine     *string         `json:"command_line"`
	FilePath        *string         `json:"file_path"`
	FileHash        *string         `json:"file_hash"`
	RuleID          *string         `json:"rule_id"`
	RuleDescription *string         `json:"rule_description"`
	MitreTechnique  *string         `json:"mitre_technique"`
	MitreTactic     *string         `json:"mitre_tactic"`
	RegistryKey     *string         `json:"registry_key"`
	RegistryValue   *string         `json:"registry_value"`
	ResponseStatus  *string         `json:"response_status"`
	RawEvent        json.RawMessage `json:"raw_event"`
	Metadata        json.RawMessage `json:"metadata"`
}

// Envelope is one device batch (or one part of it).
type Envelope struct {
	V             int       `json:"v"`
	TenantID      string    `json:"tenant_id"`
	DeviceID      string    `json:"device_id"`
	ReceivedAt    time.Time `json:"received_at"`
	SchemaVersion string    `json:"schema_version"`
	AgentVersion  string    `json:"agent_version"`
	Dropped       int       `json:"dropped"`
	Rows          []Row     `json:"rows"`
}

// Validate the envelope and every row against it.
func (e *Envelope) Validate() error {
	if e.V != Version {
		return fmt.Errorf("unsupported envelope version %d", e.V)
	}
	if !uuidRe.MatchString(e.TenantID) {
		return errors.New("tenant_id must be a lowercase UUID")
	}
	if !deviceRe.MatchString(e.DeviceID) {
		return errors.New("device_id is not a valid device id")
	}
	if e.ReceivedAt.IsZero() {
		return errors.New("received_at is required")
	}
	if len(e.Rows) == 0 || len(e.Rows) > MaxRows {
		return fmt.Errorf("rows: 1 to %d", MaxRows)
	}
	if e.Dropped < 0 {
		return errors.New("dropped must not be negative")
	}
	if len(e.SchemaVersion) > 32 || len(e.AgentVersion) > 64 {
		return errors.New("schema_version or agent_version is too long")
	}
	for i := range e.Rows {
		r := &e.Rows[i]
		if r.TenantID != e.TenantID || r.DeviceID != e.DeviceID {
			return fmt.Errorf("row %d: tenant or device differs from the envelope", i)
		}
		if r.EventKey == "" || len(r.EventKey) > maxKey {
			return fmt.Errorf("row %d: event_key is required (at most %d bytes)", i, maxKey)
		}
		if !uuidRe.MatchString(r.ID) || r.ID != EventID(r.TenantID, r.EventKey) {
			return fmt.Errorf("row %d: id must be the event id of tenant and event_key", i)
		}
		if !typeRe.MatchString(r.EventType) || !typeRe.MatchString(r.Severity) {
			return fmt.Errorf("row %d: event_type or severity is not valid", i)
		}
		if r.OccurredAt.IsZero() {
			return fmt.Errorf("row %d: occurred_at is required", i)
		}
		for _, p := range []*int{r.SourcePort, r.DestinationPort} {
			if p != nil && (*p < 0 || *p > 65535) {
				return fmt.Errorf("row %d: port out of range", i)
			}
		}
		for _, j := range []json.RawMessage{r.RawEvent, r.Metadata} {
			if len(j) > 0 && !(j[0] == '{' || string(j) == "null") {
				return fmt.Errorf("row %d: raw_event and metadata must be objects", i)
			}
		}
	}
	return nil
}

// EventID is the deterministic id of an event: the same in PostgreSQL and
// ClickHouse, so evidence references resolve in either store. A UUID (v8
// layout) from SHA-256("siq-event|" + tenant + "|" + event_key).
// services/security-api/src/modules/event-store/event-id.ts has the same
// function and test vector.
func EventID(tenantID, eventKey string) string {
	h := sha256.Sum256([]byte("siq-event|" + tenantID + "|" + eventKey))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x80 // version 8
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// SubjectToken is the device's NATS subject token: the id itself when it is
// a plain token, else "x" + hex of the id (ids may contain '.' or ':').
func SubjectToken(deviceID string) string {
	if tokenRe.MatchString(deviceID) && !strings.HasPrefix(deviceID, "x") {
		return deviceID
	}
	return "x" + hex.EncodeToString([]byte(deviceID))
}

// Subject is telemetry.<device token> (SME B.3).
func Subject(deviceID string) string { return "telemetry." + SubjectToken(deviceID) }

// Part is one NATS message of an envelope.
type Part struct {
	MsgID string
	Data  []byte
	Rows  int
}

// Split encodes the envelope into messages of at most maxBytes, in row
// order. Each message is a complete envelope with a subset of the rows; the
// device's dropped count travels in the first only. The message id is the
// SHA-256 of tenant, device and the event keys of the message, so a re-sent
// batch maps onto the same ids (JetStream de-duplication).
func Split(e *Envelope, maxBytes int) ([]Part, error) {
	var parts []Part
	start := 0
	for start < len(e.Rows) {
		end := len(e.Rows)
		for {
			sub := *e
			sub.Rows = e.Rows[start:end]
			if start > 0 {
				sub.Dropped = 0
			}
			data, err := json.Marshal(&sub)
			if err != nil {
				return nil, err
			}
			if len(data) <= maxBytes {
				parts = append(parts, Part{MsgID: msgID(e.TenantID, e.DeviceID, sub.Rows), Data: data, Rows: len(sub.Rows)})
				start = end
				break
			}
			if end-start == 1 {
				return nil, fmt.Errorf("row %d alone is %d bytes, over the %d-byte message limit", start, len(data), maxBytes)
			}
			end = start + (end-start)/2
		}
	}
	return parts, nil
}

func msgID(tenant, device string, rows []Row) string {
	h := sha256.New()
	h.Write([]byte(tenant + "|" + device))
	for i := range rows {
		h.Write([]byte{'|'})
		h.Write([]byte(rows[i].EventKey))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ValidTenant reports whether s is a lowercase UUID.
func ValidTenant(s string) bool { return uuidRe.MatchString(s) }

// ValidDevice reports whether s is a valid device id.
func ValidDevice(s string) bool { return deviceRe.MatchString(s) }
