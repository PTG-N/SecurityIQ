package assistwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

// HTTP surface of the relay.
const (
	// StreamPath: POST from the device over mTLS HTTP/2; the request body
	// is the device's message stream, the response body stays empty until
	// the relay ends the stream.
	StreamPath = "/v1/assist/stream"
	// ViewPath: GET by the control plane on the relay's viewer listener.
	ViewPath = "/v1/assist/view"
	// HeaderSession names the session on the stream request.
	HeaderSession = "X-Securityiq-Assist-Session"
)

// Consent outcomes (assist_session_consent raw_event.outcome).
const (
	ConsentAccepted = "accepted"
	ConsentDeclined = "declined"
	ConsentTimeout  = "timeout"
	ConsentNoUser   = "no_user"
	ConsentError    = "error"
)

// End reasons (assist_session_end raw_event.reason).
const (
	EndUserStop       = "user_stop"
	EndTechnician     = "technician_end"
	EndExpired        = "expired"
	EndRelayClosed    = "relay_closed"
	EndPolicyDisabled = "policy_disabled"
	EndAgentStop      = "agent_stop"
	EndHelperExited   = "helper_exited"
	EndError          = "error"
)

// Prompt is what the helper shows. Every field comes from the verified
// command (technician, reason, ticket, endsAt) or the device itself.
type Prompt struct {
	SessionID      string `json:"session_id"`
	Technician     string `json:"technician"`
	Reason         string `json:"reason"`
	Ticket         string `json:"ticket,omitempty"`
	Hostname       string `json:"hostname,omitempty"`
	EndsAt         int64  `json:"ends_at"`
	ConsentSeconds int    `json:"consent_seconds"`
}

// Text is the consent prompt's body. View only is stated, and so is that
// No is safe.
func (p Prompt) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "SecurityIQ remote assistance (Quest Global IT)\n\n%s asks to VIEW your screen.\n\n", p.Technician)
	fmt.Fprintf(&b, "Reason: %s\n", p.Reason)
	if p.Ticket != "" {
		fmt.Fprintf(&b, "Ticket: %s\n", p.Ticket)
	}
	if p.EndsAt > 0 {
		fmt.Fprintf(&b, "Until: %s at the latest\n", time.Unix(p.EndsAt, 0).Local().Format("15:04 on 2 Jan"))
	}
	b.WriteString("\nThe technician can see your screen but cannot control it, open files or run anything. ")
	b.WriteString("A bar at the top of the screen shows while sharing; press Stop sharing at any time.\n\n")
	b.WriteString("Allow? If you are not expecting this, choose No.")
	return b.String()
}

// RelaySigningDomain separates relay documents from every other use of the
// command key.
const RelaySigningDomain = "securityiq-assist-relay-v1"

// RelayFormat is the relay document's format string.
const RelayFormat = "securityiq.assist-relay/v1"

// RelayMaxLifetime is the longest issued_at -> expires_at a relay accepts:
// a relay cut off from the control plane drops every session soon.
const RelayMaxLifetime = 10 * time.Minute

// MaxRelayDocument bounds one relay document.
const MaxRelayDocument = 1 << 20

// RelayEnvelope is the answer of POST assist-relay/session.
type RelayEnvelope struct {
	Document         []byte `json:"document"`
	Signature        []byte `json:"signature"`
	Version          string `json:"version"`
	IssuedAt         int64  `json:"issued_at"`
	ExpiresAt        int64  `json:"expires_at"`
	PollAfterSeconds int    `json:"poll_after_seconds,omitempty"`
}

// RelaySession is one session a relay may carry.
type RelaySession struct {
	SessionID  string   `json:"session_id"`
	DeviceID   string   `json:"device_id"`
	CertSHA256 []string `json:"cert_sha256"`
	Technician string   `json:"technician"`
	EndsAt     int64    `json:"ends_at"`
	// ViewerTokenSHA256 is the lowercase hex SHA-256 of the viewer token;
	// the relay never sees the token until the viewer presents it.
	ViewerTokenSHA256 string `json:"viewer_token_sha256"`
}

// RelayDocument is the signed list of sessions for one relay.
type RelayDocument struct {
	Format    string         `json:"format"`
	GatewayID string         `json:"gateway_id"`
	Version   string         `json:"version"`
	IssuedAt  int64          `json:"issued_at"`
	ExpiresAt int64          `json:"expires_at"`
	Sessions  []RelaySession `json:"sessions"`
}

// RelaySigningBytes: length-prefixed fields `<len>:<bytes>\n` of the
// domain, gateway id, version, issued_at, expires_at and the lowercase hex
// SHA-256 of the document (as the access policy, ZTNA-SWG-DESIGN.md 3.2).
func RelaySigningBytes(gatewayID, version string, issuedAt, expiresAt int64, document []byte) []byte {
	sum := sha256.Sum256(document)
	var b strings.Builder
	for _, f := range []string{RelaySigningDomain, gatewayID, version, strconv.FormatInt(issuedAt, 10),
		strconv.FormatInt(expiresAt, 10), hex.EncodeToString(sum[:])} {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

var (
	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	deviceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	hexRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidSessionID reports whether id has the catalogue-id shape the command
// uses.
func ValidSessionID(id string) bool { return idRe.MatchString(id) }

// VerifyRelay checks env for gatewayID: the command-key signature, the
// document fields against the signed ones, the format, the lifetime and
// expiry at now, and every session's shape.
func VerifyRelay(env RelayEnvelope, key sigkey.Verifier, gatewayID string, now time.Time) (*RelayDocument, error) {
	if !sigkey.Usable(key) {
		return nil, errors.New("no command key to verify the relay document with")
	}
	if len(env.Document) == 0 || len(env.Document) > MaxRelayDocument {
		return nil, errors.New("relay document is empty or too large")
	}
	if !key.Verify(RelaySigningBytes(gatewayID, env.Version, env.IssuedAt, env.ExpiresAt, env.Document), env.Signature) {
		return nil, errors.New("relay document signature does not verify with the command key")
	}
	var d RelayDocument
	dec := json.NewDecoder(bytes.NewReader(env.Document))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("relay document: %w", err)
	}
	switch {
	case d.Format != RelayFormat:
		return nil, fmt.Errorf("relay document format %q", d.Format)
	case d.GatewayID != gatewayID || d.Version != env.Version || d.IssuedAt != env.IssuedAt || d.ExpiresAt != env.ExpiresAt:
		return nil, errors.New("relay document fields differ from the signed ones")
	case d.ExpiresAt <= d.IssuedAt || time.Duration(d.ExpiresAt-d.IssuedAt)*time.Second > RelayMaxLifetime:
		return nil, errors.New("relay document lifetime out of range")
	case now.Unix() >= d.ExpiresAt:
		return nil, errors.New("relay document has expired")
	case d.IssuedAt > now.Add(2*time.Minute).Unix():
		return nil, errors.New("relay document issued in the future")
	}
	seen := map[string]bool{}
	for _, s := range d.Sessions {
		if !idRe.MatchString(s.SessionID) || seen[s.SessionID] || !deviceRe.MatchString(s.DeviceID) ||
			!hexRe.MatchString(s.ViewerTokenSHA256) || s.EndsAt <= 0 || len(s.CertSHA256) == 0 {
			return nil, fmt.Errorf("relay document: bad session %q", s.SessionID)
		}
		for _, c := range s.CertSHA256 {
			if !hexRe.MatchString(c) {
				return nil, fmt.Errorf("relay document: session %q has a bad certificate hash", s.SessionID)
			}
		}
		seen[s.SessionID] = true
	}
	return &d, nil
}

// GoldenRelaySigningBytes pins RelaySigningBytes("gw-1", "7", 1765195200,
// 1765195320, `{"format":"securityiq.assist-relay/v1"}`); the control plane
// pins the same string (assist-wire.spec.ts).
const GoldenRelaySigningBytes = "26:securityiq-assist-relay-v1\n4:gw-1\n1:7\n10:1765195200\n10:1765195320\n" +
	"64:913b012f5f36fbded60b49d729061f07ca326eb21c9005737f065e13f234a777\n"
