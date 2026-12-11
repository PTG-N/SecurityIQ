// Package controlplane is the v1 agent ↔ control-plane client: JSON over
// HTTPS with mTLS, as specified in docs/agent/WIRE.md. Field names match the
// proto snake_case names; []byte fields are standard base64.
package controlplane

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/policy"
)

// EnrolRequest mirrors securityiq.agent.v1.EnrolRequest.
type EnrolRequest struct {
	DeviceID       string `json:"device_id"`
	PublicKey      []byte `json:"public_key"`
	CSR            []byte `json:"csr"`
	Hostname       string `json:"hostname"`
	Platform       string `json:"platform"`
	OSVersion      string `json:"os_version,omitempty"`
	AgentVersion   string `json:"agent_version"`
	EnrolmentToken string `json:"enrolment_token"`
	KeyBackend     string `json:"key_backend"`
	HardwareSerial string `json:"hardware_serial,omitempty"`
}

// EnrolResponse mirrors securityiq.agent.v1.EnrolResponse.
type EnrolResponse struct {
	Accepted             bool      `json:"accepted"`
	Message              string    `json:"message"`
	TenantID             string    `json:"tenant_id"`
	ClientCertificate    []byte    `json:"client_certificate"` // PEM chain
	CommandPublicKey     []byte    `json:"command_public_key"`
	CertificateExpiresAt time.Time `json:"certificate_expires_at"`
}

// RenewRequest / RenewResponse mirror the proto messages.
type RenewRequest struct {
	CSR []byte `json:"csr"`
}

type RenewResponse struct {
	ClientCertificate    []byte    `json:"client_certificate"`
	CertificateExpiresAt time.Time `json:"certificate_expires_at"`
}

// Hello is sent on the first poll after start or reconnect.
type Hello struct {
	DeviceID           string   `json:"device_id"`
	AgentVersion       string   `json:"agent_version"`
	EventSchemaVersion string   `json:"event_schema_version"`
	PolicyVersion      string   `json:"policy_version"`
	Modules            []string `json:"modules"`
	SupportedCommands  []string `json:"supported_commands"`
}

// ModuleHealth mirrors the proto message; State is the enum name.
type ModuleHealth struct {
	Module string    `json:"module"`
	State  string    `json:"state"`
	Detail string    `json:"detail,omitempty"`
	Since  time.Time `json:"since"`
}

// Heartbeat is sent on every poll.
type Heartbeat struct {
	SentAt        time.Time      `json:"sent_at"`
	Modules       []ModuleHealth `json:"modules"`
	SpoolDepth    uint32         `json:"spool_depth"`
	EventsDropped uint64         `json:"events_dropped"`
	CPUPercent    float64        `json:"cpu_percent"`
	RSSBytes      uint64         `json:"rss_bytes"`
	Isolated      bool           `json:"isolated"`
	ClockSkewMs   int64          `json:"clock_skew_ms"`
	// Isolation is the owning module's report (respond); absent when no
	// module reports one (older agents, respond not started). Isolated
	// mirrors Isolation.Isolated when present.
	Isolation *IsolationStatus `json:"isolation,omitempty"`
}

// IsolationStatus mirrors the proto message: whether network isolation is
// in force, since when, and the method enforcing it ("wfp", "netsh",
// "nft", "pf"; empty when unknown).
type IsolationStatus struct {
	Isolated bool       `json:"isolated"`
	Since    *time.Time `json:"since,omitempty"`
	Method   string     `json:"method,omitempty"`
}

// CommandResult mirrors the proto message (status as enum name).
type CommandResult struct {
	CommandID  string                 `json:"command_id"`
	Type       string                 `json:"type"`
	Status     string                 `json:"status"`
	Detail     string                 `json:"detail,omitempty"`
	Module     string                 `json:"module,omitempty"`
	FinishedAt time.Time              `json:"finished_at"`
	Output     map[string]interface{} `json:"output,omitempty"`
}

// FromResult converts the agent's command.Result to the wire form.
func FromResult(r command.Result) CommandResult {
	status := map[command.Status]string{
		command.Succeeded:   "COMMAND_STATUS_SUCCEEDED",
		command.Failed:      "COMMAND_STATUS_FAILED",
		command.Rejected:    "COMMAND_STATUS_REJECTED",
		command.Unsupported: "COMMAND_STATUS_UNSUPPORTED",
		command.Accepted:    "COMMAND_STATUS_ACCEPTED",
	}[r.Status]
	if status == "" {
		status = "COMMAND_STATUS_FAILED"
	}
	return CommandResult{
		CommandID: r.CommandID, Type: string(r.Type), Status: status, Detail: r.Detail,
		Module: r.Module, FinishedAt: r.FinishedAt, Output: r.Output,
	}
}

// PolicyAck mirrors the proto message.
type PolicyAck struct {
	Version      string            `json:"version"`
	ModuleErrors map[string]string `json:"module_errors,omitempty"`
}

// UpdateStatus mirrors the proto message.
type UpdateStatus struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
	State   string `json:"state"`
	Detail  string `json:"detail,omitempty"`
}

// WirePolicy is Policy as sent: sections are base64-encoded JSON bytes.
type WirePolicy struct {
	Version   string            `json:"version"`
	Sections  map[string][]byte `json:"sections"`
	Signature []byte            `json:"signature"`
}

// Document converts the wire form to the policy package's type.
func (w WirePolicy) Document() policy.Document {
	d := policy.Document{Version: w.Version, Signature: w.Signature, Sections: map[string]json.RawMessage{}}
	for k, v := range w.Sections {
		d.Sections[k] = json.RawMessage(v)
	}
	return d
}

// UpdateNotice mirrors the proto message.
type UpdateNotice struct {
	Kind      string    `json:"kind"`
	Version   string    `json:"version"`
	Ring      string    `json:"ring"`
	SHA256    []byte    `json:"sha256"`
	NotBefore time.Time `json:"not_before"`
}

// ServerMessage carries exactly one of its fields.
type ServerMessage struct {
	Command *command.Command `json:"command,omitempty"`
	Policy  *WirePolicy      `json:"policy,omitempty"`
	Update  *UpdateNotice    `json:"update,omitempty"`
	Ping    *struct {
		SentAt time.Time `json:"sent_at"`
	} `json:"ping,omitempty"`
}

// SessionRequest is the long-poll request body.
type SessionRequest struct {
	Hello          *Hello          `json:"hello,omitempty"`
	Heartbeat      Heartbeat       `json:"heartbeat"`
	CommandResults []CommandResult `json:"command_results"`
	PolicyAck      *PolicyAck      `json:"policy_ack,omitempty"`
	UpdateStatus   []UpdateStatus  `json:"update_status"`
	// CommandKeySHA256 is the lowercase hex SHA-256 of the command key the
	// agent treats as current (the new key once a rotation's not_before has
	// passed). Sent on every poll (WIRE.md "Command key rotation").
	CommandKeySHA256 string `json:"command_key_sha256"`
}

// SessionResponse is the long-poll response body.
type SessionResponse struct {
	Messages         []ServerMessage `json:"messages"`
	PollAfterSeconds int             `json:"poll_after_seconds"`
	// KeyRotation, when present, asks the agent to rotate its command key.
	KeyRotation *KeyRotation `json:"key_rotation,omitempty"`
}

// KeyRotation mirrors securityiq.agent.v1.KeyRotation (WIRE.md "Command
// key rotation"). Signature is the agent's current command key over
// agent.KeyRotationSigningBytes.
type KeyRotation struct {
	NewPublicKey []byte   `json:"new_public_key"` // 32-byte Ed25519 or DER P-256
	NotBefore    UnixTime `json:"not_before"`
	Signature    []byte   `json:"signature"`
}

// UnixTime is Unix seconds on the wire: a JSON number, or a decimal string
// (the protobuf JSON mapping of int64).
type UnixTime int64

// UnmarshalJSON accepts 1765195200 and "1765195200".
func (u *UnixTime) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("not_before: want Unix seconds, got %s", string(b))
	}
	*u = UnixTime(n)
	return nil
}

// UploadAck mirrors the proto message.
type UploadAck struct {
	Accepted         uint32   `json:"accepted"`
	Rejected         uint32   `json:"rejected"`
	RejectionReasons []string `json:"rejection_reasons,omitempty"`
}
