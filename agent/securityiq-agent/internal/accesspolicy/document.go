package accesspolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

// SigningDomain separates access policy signatures from every other use of
// the command key (WIRE.md style length-prefixed fields).
const SigningDomain = "securityiq-access-policy-v1"

// Format is the document's format string.
const Format = "securityiq.access-policy/v1"

// FormatV2 adds IdP rules and user access tickets (lane idp,
// docs/agent/IDENTITY.md 8.4). The control plane sends it only when an
// enabled rule is an IdP rule, so a gateway that knows only v1 refuses the
// document (fail closed) instead of ignoring the IdP fields.
const FormatV2 = "securityiq.access-policy/v2"

// MaxDocumentBytes bounds one document (about 20,000 devices; the
// control-plane client reads at most 8 MiB of JSON, base64 included).
const MaxDocumentBytes = 6 << 20

// MaxLifetime is the longest issued_at → expires_at a gateway accepts.
const MaxLifetime = 24 * time.Hour

// Envelope is the body of POST access-gateway/session's answer.
type Envelope struct {
	Document  []byte `json:"document"`  // base64 in JSON
	Signature []byte `json:"signature"` // base64 in JSON
	// Version, IssuedAt and ExpiresAt repeat the signed fields; they must
	// equal the document's.
	Version          string `json:"version"`
	IssuedAt         int64  `json:"issued_at"`
	ExpiresAt        int64  `json:"expires_at"`
	PollAfterSeconds int    `json:"poll_after_seconds,omitempty"`
}

// Require holds a rule's posture requirements.
type Require struct {
	// MaxStateAgeSeconds: the control plane's view of the device must be at
	// most this old (0 means the default, 300).
	MaxStateAgeSeconds int `json:"max_state_age_seconds,omitempty"`
	// HealthyAgent: no failed module and a recent heartbeat.
	HealthyAgent bool `json:"healthy_agent,omitempty"`
	// PosturePass: no failing critical control in the latest posture report.
	PosturePass bool `json:"posture_pass,omitempty"`
	// IdPUser: the connection must carry a live access ticket (v2).
	IdPUser bool `json:"idp_user,omitempty"`
	// MFA: the ticket's sign-in passed MFA (v2).
	MFA bool `json:"mfa,omitempty"`
	// MaxPostureAgeSeconds: the latest posture report must be at most this
	// old (0: 7 days, as before; v2).
	MaxPostureAgeSeconds int `json:"max_posture_age_seconds,omitempty"`
}

// DefaultMaxStateAge applies when a rule sets no max_state_age_seconds.
const DefaultMaxStateAge = 300 * time.Second

// Rule grants or refuses an app to a set of devices and users.
type Rule struct {
	ID           string   `json:"id"`
	AppID        string   `json:"app_id"`
	Priority     int      `json:"priority"`
	Action       string   `json:"action"`                  // allow | deny
	DeviceGroups []string `json:"device_groups,omitempty"` // empty: any group
	Users        []string `json:"users,omitempty"`         // empty: any user; case-insensitive
	// IdPUsers and IdPGroups (v2) restrict the rule to the identity-provider
	// user of the connection's access ticket: user name / object id, or
	// role and group values. Case-insensitive.
	IdPUsers  []string `json:"idp_users,omitempty"`
	IdPGroups []string `json:"idp_groups,omitempty"`
	Require   Require  `json:"require"`
}

// IsIdPRule reports whether the rule needs the connection's IdP user.
func (r Rule) IsIdPRule() bool {
	return len(r.IdPUsers) > 0 || len(r.IdPGroups) > 0 || r.Require.IdPUser || r.Require.MFA
}

// NeedsV2 reports whether a v1-only gateway would misread the rule (IdP
// fields, posture age), so the document must be v2.
func (r Rule) NeedsV2() bool { return r.IsIdPRule() || r.Require.MaxPostureAgeSeconds > 0 }

// UserTicket is one live access ticket of a device (v2): the control
// plane's record of an IdP sign-in on that device. The ticket value itself
// is never in the document, only its SHA-256.
type UserTicket struct {
	SHA256     string   `json:"sha256"`            // lowercase hex SHA-256 of the ticket
	User       string   `json:"user"`              // UPN / email
	Subject    string   `json:"subject,omitempty"` // provider object id
	Groups     []string `json:"groups,omitempty"`
	MFA        bool     `json:"mfa"`
	CertSHA256 string   `json:"cert_sha256"` // the device certificate it was issued for
	ExpiresAt  int64    `json:"expires_at"`
}

// DeviceState is the control plane's view of one device.
type DeviceState struct {
	DeviceID   string   `json:"device_id"`
	Group      string   `json:"group,omitempty"`
	Users      []string `json:"users,omitempty"`
	CertSHA256 []string `json:"cert_sha256"`
	Isolated   bool     `json:"isolated"`
	// StateAt is when the control plane last heard from the device (Unix s).
	StateAt                 int64 `json:"state_at"`
	AgentHealthy            bool  `json:"agent_healthy"`
	PostureCriticalFailures int   `json:"posture_critical_failures"`
	PostureAt               int64 `json:"posture_at,omitempty"`
	// UserTickets are the device's live access tickets (v2).
	UserTickets []UserTicket `json:"user_tickets,omitempty"`
}

// Document is the signed access policy one gateway receives.
type Document struct {
	Format    string        `json:"format"`
	GatewayID string        `json:"gateway_id"`
	Version   string        `json:"version"`
	IssuedAt  int64         `json:"issued_at"`
	ExpiresAt int64         `json:"expires_at"`
	Apps      []App         `json:"apps"`
	Rules     []Rule        `json:"rules"`
	Devices   []DeviceState `json:"devices"`
}

// SigningBytes is what the command key signs: length-prefixed fields
// `<decimal byte length>:<bytes>\n` of the domain, gateway id, version,
// issued_at and expires_at (Unix seconds, decimal) and the lowercase hex
// SHA-256 of the document bytes.
func SigningBytes(gatewayID, version string, issuedAt, expiresAt int64, document []byte) []byte {
	sum := sha256.Sum256(document)
	var b strings.Builder
	for _, f := range []string{SigningDomain, gatewayID, version, strconv.FormatInt(issuedAt, 10),
		strconv.FormatInt(expiresAt, 10), hex.EncodeToString(sum[:])} {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// Policy is a verified, compiled document.
type Policy struct {
	Doc     Document
	apps    map[string]*Matcher
	order   []*Matcher
	rules   map[string][]Rule // by app, priority then id
	devices map[string]*DeviceState
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrStale is returned by Verify for an expired document.
var ErrStale = errors.New("access policy document has expired")

// Verify checks an envelope for gatewayID: the command-key signature over
// SigningBytes, the document fields against the signed ones, the format,
// the lifetime, expiry at now and that the version is not lower than
// minVersion (rollback; "" accepts any). It returns the compiled policy.
func Verify(env Envelope, key sigkey.Verifier, gatewayID, minVersion string, now time.Time) (*Policy, error) {
	if !sigkey.Usable(key) {
		return nil, errors.New("no command key to verify the access policy with")
	}
	if len(env.Document) == 0 || len(env.Document) > MaxDocumentBytes {
		return nil, fmt.Errorf("access policy document is empty or larger than %d bytes", MaxDocumentBytes)
	}
	if !key.Verify(SigningBytes(gatewayID, env.Version, env.IssuedAt, env.ExpiresAt, env.Document), env.Signature) {
		return nil, errors.New("access policy signature does not verify with the command key")
	}
	var d Document
	dec := json.NewDecoder(bytes.NewReader(env.Document))
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("access policy document: %w", err)
	}
	if d.Format != Format && d.Format != FormatV2 {
		return nil, fmt.Errorf("access policy format %q, want %q or %q", d.Format, Format, FormatV2)
	}
	if d.GatewayID != gatewayID || d.Version != env.Version || d.IssuedAt != env.IssuedAt || d.ExpiresAt != env.ExpiresAt {
		return nil, errors.New("access policy document does not match its signed fields")
	}
	if _, ok := new(big.Int).SetString(d.Version, 10); !ok || strings.HasPrefix(d.Version, "-") {
		return nil, fmt.Errorf("access policy version %q is not a decimal number", d.Version)
	}
	if minVersion != "" && compareDecimal(d.Version, minVersion) < 0 {
		return nil, fmt.Errorf("access policy version %s is older than the one held (%s)", d.Version, minVersion)
	}
	if d.ExpiresAt <= d.IssuedAt || time.Duration(d.ExpiresAt-d.IssuedAt)*time.Second > MaxLifetime {
		return nil, errors.New("access policy lifetime is invalid")
	}
	if now.Unix() >= d.ExpiresAt {
		return nil, ErrStale
	}
	return Compile(d)
}

func compareDecimal(a, b string) int {
	x, _ := new(big.Int).SetString(a, 10)
	y, ok := new(big.Int).SetString(b, 10)
	if x == nil || !ok {
		return 0
	}
	return x.Cmp(y)
}

// Compile indexes a document. Invalid apps or rules refuse the whole
// document (a half-applied policy is worse than the previous one).
func Compile(d Document) (*Policy, error) {
	if len(d.Apps) > MaxApps {
		return nil, fmt.Errorf("access policy: more than %d apps", MaxApps)
	}
	p := &Policy{Doc: d, apps: map[string]*Matcher{}, rules: map[string][]Rule{}, devices: map[string]*DeviceState{}}
	for _, a := range d.Apps {
		m, err := a.Compile()
		if err != nil {
			return nil, err
		}
		if p.apps[a.ID] != nil {
			return nil, fmt.Errorf("access policy: duplicate app %s", a.ID)
		}
		p.apps[a.ID] = m
		p.order = append(p.order, m)
	}
	for _, r := range d.Rules {
		if !IDRe.MatchString(r.ID) || p.apps[r.AppID] == nil {
			return nil, fmt.Errorf("access policy: rule %q names unknown app %q", r.ID, r.AppID)
		}
		if r.Action != "allow" && r.Action != "deny" {
			return nil, fmt.Errorf("access policy: rule %s action %q", r.ID, r.Action)
		}
		if r.NeedsV2() && d.Format != FormatV2 {
			return nil, fmt.Errorf("access policy: rule %s uses v2 fields but the document is not %s", r.ID, FormatV2)
		}
		p.rules[r.AppID] = append(p.rules[r.AppID], r)
	}
	for id := range p.rules {
		rs := p.rules[id]
		sort.SliceStable(rs, func(i, j int) bool {
			if rs[i].Priority != rs[j].Priority {
				return rs[i].Priority < rs[j].Priority
			}
			return rs[i].ID < rs[j].ID
		})
	}
	for i := range d.Devices {
		s := &d.Devices[i]
		for _, t := range s.UserTickets {
			if !sha256Hex.MatchString(t.SHA256) {
				return nil, fmt.Errorf("access policy: device %s has a ticket that is not a SHA-256", s.DeviceID)
			}
		}
		p.devices[s.DeviceID] = s
	}
	return p, nil
}

// App returns the compiled app with id.
func (p *Policy) App(id string) *Matcher { return p.apps[id] }

// Apps returns the compiled apps in document order.
func (p *Policy) Apps() []*Matcher { return p.order }

// Stale reports whether the document has expired at now.
func (p *Policy) Stale(now time.Time) bool { return now.Unix() >= p.Doc.ExpiresAt }
