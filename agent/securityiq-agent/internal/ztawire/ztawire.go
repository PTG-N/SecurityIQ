// Package ztawire holds the signed documents of zero-trust access without
// VPN (decision 17 item 6, docs/agent/ZTA-BROKER.md): the broker document
// (what the internet-facing access broker decides from) and the connector
// configuration (the only app targets an app connector may dial, and the
// brokers it links to). Both are signed by the tenant command key with
// their own signing domains; the server side is
// services/security-api/src/modules/agent-control/access/zta-wire.ts and the
// signing bytes are pinned by the same golden vectors in both.
package ztawire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/sigkey"
)

// Signing domains and formats.
const (
	BrokerSigningDomain    = "securityiq-access-broker-v1"
	ConnectorSigningDomain = "securityiq-access-connector-v1"
	BrokerFormat           = "securityiq.access-broker/v1"
	ConnectorFormat        = "securityiq.access-connector/v1"
)

// Limits.
const (
	MaxDocumentBytes  = accesspolicy.MaxDocumentBytes
	MaxLifetime       = 24 * time.Hour
	MaxConnectors     = 1000
	MaxBrokers        = 16
	MaxAppsPerConn    = accesspolicy.MaxApps
	DefaultWithdraw   = 60
	MinWithdraw       = 10
	MaxWithdraw       = 900
	DefaultRecheckSec = 5
)

// The connector stream (docs/agent/ZTA-BROKER.md 3.2): the broker opens
// one HTTP/2 stream per paired device connection on a link the connector
// dialled.
const (
	ConnectPath = "/v1/connect"
	// Deny and error reasons added by the broker (the rest are accesspolicy's).
	ReasonRateLimited          = "rate_limited"
	ReasonConnectorUnavailable = "connector_unavailable"
)

// Envelope is the body of the session answers (broker and connector).
type Envelope struct {
	Document         []byte `json:"document"`
	Signature        []byte `json:"signature"`
	Version          string `json:"version"`
	IssuedAt         int64  `json:"issued_at"`
	ExpiresAt        int64  `json:"expires_at"`
	PollAfterSeconds int    `json:"poll_after_seconds,omitempty"`
}

// SigningBytes is `<len>:<field>\n` of domain, id, version, issued_at,
// expires_at and the lowercase hex SHA-256 of the document.
func SigningBytes(domain, id, version string, issuedAt, expiresAt int64, document []byte) []byte {
	sum := sha256.Sum256(document)
	var b strings.Builder
	for _, f := range []string{domain, id, version, strconv.FormatInt(issuedAt, 10), strconv.FormatInt(expiresAt, 10), hex.EncodeToString(sum[:])} {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// ConnectorEntry is one app connector in the broker document.
type ConnectorEntry struct {
	ID         string   `json:"id"`
	DeviceID   string   `json:"device_id"`
	CertSHA256 []string `json:"cert_sha256"`
	Apps       []string `json:"apps"`
}

// Settings tune the broker.
type Settings struct {
	WithdrawWithinSeconds int `json:"withdraw_within_seconds"`
	RecheckSeconds        int `json:"recheck_seconds"`
}

// BrokerDocument is what one broker decides from.
type BrokerDocument struct {
	Format     string                     `json:"format"`
	BrokerID   string                     `json:"broker_id"`
	Version    string                     `json:"version"`
	IssuedAt   int64                      `json:"issued_at"`
	ExpiresAt  int64                      `json:"expires_at"`
	Apps       []accesspolicy.App         `json:"apps"`
	Rules      []accesspolicy.Rule        `json:"rules"`
	Devices    []accesspolicy.DeviceState `json:"devices"`
	Connectors []ConnectorEntry           `json:"connectors"`
	Settings   Settings                   `json:"settings"`
}

// Broker is a verified, compiled broker document.
type Broker struct {
	Doc BrokerDocument
	// Policy is the decision engine over apps, rules and devices (the
	// broker id stands in for the gateway id; apps carry no gateways).
	Policy *accesspolicy.Policy
	// byCert maps a connector certificate fingerprint to its entry.
	byCert map[string]*ConnectorEntry
	byID   map[string]*ConnectorEntry
	// devCerts holds every listed device certificate fingerprint.
	devCerts map[string]bool
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrStale is returned for an expired document.
var ErrStale = errors.New("document has expired")

func checkEnvelope(env Envelope, key sigkey.Verifier, domain, id, minVersion string, now time.Time) error {
	if !sigkey.Usable(key) {
		return errors.New("no command key to verify with")
	}
	if len(env.Document) == 0 || len(env.Document) > MaxDocumentBytes {
		return fmt.Errorf("document is empty or larger than %d bytes", MaxDocumentBytes)
	}
	if !key.Verify(SigningBytes(domain, id, env.Version, env.IssuedAt, env.ExpiresAt, env.Document), env.Signature) {
		return errors.New("signature does not verify with the command key")
	}
	if _, ok := new(big.Int).SetString(env.Version, 10); !ok || strings.HasPrefix(env.Version, "-") || strings.HasPrefix(env.Version, "+") {
		return fmt.Errorf("version %q is not a decimal number", env.Version)
	}
	if minVersion != "" && compareDecimal(env.Version, minVersion) < 0 {
		return fmt.Errorf("version %s is older than the one held (%s)", env.Version, minVersion)
	}
	if env.ExpiresAt <= env.IssuedAt || time.Duration(env.ExpiresAt-env.IssuedAt)*time.Second > MaxLifetime {
		return errors.New("lifetime is invalid")
	}
	if now.Unix() >= env.ExpiresAt {
		return ErrStale
	}
	return nil
}

func compareDecimal(a, b string) int {
	x, ok1 := new(big.Int).SetString(a, 10)
	y, ok2 := new(big.Int).SetString(b, 10)
	if !ok1 || !ok2 {
		return 0
	}
	return x.Cmp(y)
}

func decode(raw []byte, v interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	return dec.Decode(v)
}

// VerifyBroker checks a broker envelope for brokerID and compiles it.
func VerifyBroker(env Envelope, key sigkey.Verifier, brokerID, minVersion string, now time.Time) (*Broker, error) {
	if err := checkEnvelope(env, key, BrokerSigningDomain, brokerID, minVersion, now); err != nil {
		return nil, fmt.Errorf("broker document: %w", err)
	}
	var d BrokerDocument
	if err := decode(env.Document, &d); err != nil {
		return nil, fmt.Errorf("broker document: %w", err)
	}
	if d.Format != BrokerFormat {
		return nil, fmt.Errorf("broker document format %q, want %q", d.Format, BrokerFormat)
	}
	if d.BrokerID != brokerID || d.Version != env.Version || d.IssuedAt != env.IssuedAt || d.ExpiresAt != env.ExpiresAt {
		return nil, errors.New("broker document does not match its signed fields")
	}
	return CompileBroker(d)
}

// CompileBroker indexes a broker document; anything invalid refuses all of it.
func CompileBroker(d BrokerDocument) (*Broker, error) {
	if len(d.Connectors) > MaxConnectors {
		return nil, fmt.Errorf("broker document: more than %d connectors", MaxConnectors)
	}
	for _, a := range d.Apps {
		if len(a.Gateways) > 0 {
			return nil, fmt.Errorf("broker document: app %s names gateways", a.ID)
		}
	}
	p, err := accesspolicy.Compile(accesspolicy.Document{
		Format: accesspolicy.FormatV2, GatewayID: d.BrokerID, Version: d.Version, IssuedAt: d.IssuedAt, ExpiresAt: d.ExpiresAt,
		Apps: d.Apps, Rules: d.Rules, Devices: d.Devices,
	})
	if err != nil {
		return nil, fmt.Errorf("broker document: %w", err)
	}
	b := &Broker{Doc: d, Policy: p, byCert: map[string]*ConnectorEntry{}, byID: map[string]*ConnectorEntry{}, devCerts: map[string]bool{}}
	for i := range d.Connectors {
		c := &b.Doc.Connectors[i]
		if !accesspolicy.IDRe.MatchString(c.ID) || b.byID[c.ID] != nil {
			return nil, fmt.Errorf("broker document: connector id %q is invalid or repeated", c.ID)
		}
		for _, a := range c.Apps {
			if p.App(a) == nil {
				return nil, fmt.Errorf("broker document: connector %s serves unknown app %q", c.ID, a)
			}
		}
		for _, s := range c.CertSHA256 {
			s = strings.ToLower(s)
			if !sha256Hex.MatchString(s) {
				return nil, fmt.Errorf("broker document: connector %s certificate fingerprint is not a SHA-256", c.ID)
			}
			b.byCert[s] = c
		}
		b.byID[c.ID] = c
	}
	for _, dev := range d.Devices {
		for _, s := range dev.CertSHA256 {
			b.devCerts[strings.ToLower(s)] = true
		}
	}
	w := d.Settings.WithdrawWithinSeconds
	if w == 0 {
		w = DefaultWithdraw
	}
	if w < MinWithdraw || w > MaxWithdraw {
		return nil, fmt.Errorf("broker document: withdraw_within_seconds %d outside %d-%d", w, MinWithdraw, MaxWithdraw)
	}
	b.Doc.Settings.WithdrawWithinSeconds = w
	if r := b.Doc.Settings.RecheckSeconds; r <= 0 || r > DefaultRecheckSec {
		b.Doc.Settings.RecheckSeconds = min(DefaultRecheckSec, max(1, w/6))
	}
	return b, nil
}

// Stale reports whether the document has expired.
func (b *Broker) Stale(now time.Time) bool { return b == nil || now.Unix() >= b.Doc.ExpiresAt }

// ConnectorByCert returns the connector whose certificate fingerprint this is.
func (b *Broker) ConnectorByCert(sha string) *ConnectorEntry {
	if b == nil {
		return nil
	}
	return b.byCert[strings.ToLower(sha)]
}

// Connector returns the connector with id.
func (b *Broker) Connector(id string) *ConnectorEntry {
	if b == nil {
		return nil
	}
	return b.byID[id]
}

// KnownDeviceCert reports whether a device certificate is listed.
func (b *Broker) KnownDeviceCert(sha string) bool {
	return b != nil && b.devCerts[strings.ToLower(sha)]
}

// Serves reports whether connector c serves app.
func (c *ConnectorEntry) Serves(app string) bool {
	for _, a := range c.Apps {
		if a == app {
			return true
		}
	}
	return false
}

// BrokerEndpoint is one broker in a connector's configuration.
type BrokerEndpoint struct {
	ID             string `json:"id"`
	Address        string `json:"address"`
	ServerName     string `json:"server_name"`
	CertificatePEM string `json:"certificate_pem"`
}

// ConnectorDocument is one connector's signed configuration.
type ConnectorDocument struct {
	Format      string             `json:"format"`
	ConnectorID string             `json:"connector_id"`
	Version     string             `json:"version"`
	IssuedAt    int64              `json:"issued_at"`
	ExpiresAt   int64              `json:"expires_at"`
	Apps        []accesspolicy.App `json:"apps"`
	Brokers     []BrokerEndpoint   `json:"brokers"`
}

// Connector is a verified, compiled connector configuration.
type Connector struct {
	Doc  ConnectorDocument
	apps map[string]*accesspolicy.Matcher
}

// VerifyConnector checks a connector envelope for connectorID.
func VerifyConnector(env Envelope, key sigkey.Verifier, connectorID, minVersion string, now time.Time) (*Connector, error) {
	if err := checkEnvelope(env, key, ConnectorSigningDomain, connectorID, minVersion, now); err != nil {
		return nil, fmt.Errorf("connector configuration: %w", err)
	}
	var d ConnectorDocument
	if err := decode(env.Document, &d); err != nil {
		return nil, fmt.Errorf("connector configuration: %w", err)
	}
	if d.Format != ConnectorFormat {
		return nil, fmt.Errorf("connector configuration format %q, want %q", d.Format, ConnectorFormat)
	}
	if d.ConnectorID != connectorID || d.Version != env.Version || d.IssuedAt != env.IssuedAt || d.ExpiresAt != env.ExpiresAt {
		return nil, errors.New("connector configuration does not match its signed fields")
	}
	return CompileConnector(d)
}

// CompileConnector checks a connector configuration.
func CompileConnector(d ConnectorDocument) (*Connector, error) {
	if len(d.Apps) > MaxAppsPerConn || len(d.Brokers) > MaxBrokers {
		return nil, errors.New("connector configuration: too many apps or brokers")
	}
	c := &Connector{Doc: d, apps: map[string]*accesspolicy.Matcher{}}
	for _, a := range d.Apps {
		if len(a.Gateways) > 0 {
			return nil, fmt.Errorf("connector configuration: app %s names gateways", a.ID)
		}
		m, err := a.Compile()
		if err != nil {
			return nil, fmt.Errorf("connector configuration: %w", err)
		}
		if c.apps[a.ID] != nil {
			return nil, fmt.Errorf("connector configuration: app %s repeated", a.ID)
		}
		c.apps[a.ID] = m
	}
	seen := map[string]bool{}
	for _, b := range d.Brokers {
		if !accesspolicy.IDRe.MatchString(b.ID) || seen[b.ID] {
			return nil, fmt.Errorf("connector configuration: broker id %q is invalid or repeated", b.ID)
		}
		seen[b.ID] = true
		if _, _, err := net.SplitHostPort(b.Address); err != nil || b.ServerName == "" {
			return nil, fmt.Errorf("connector configuration: broker %s address or server name is invalid", b.ID)
		}
		if blk, _ := pem.Decode([]byte(b.CertificatePEM)); blk == nil || blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("connector configuration: broker %s has no pinned certificate", b.ID)
		}
	}
	return c, nil
}

// Stale reports whether the configuration has expired.
func (c *Connector) Stale(now time.Time) bool { return c == nil || now.Unix() >= c.Doc.ExpiresAt }

// Allows reports whether host:port is inside app (exact app id) in this
// configuration. It does not resolve names.
func (c *Connector) Allows(app, host string, port uint16) (*accesspolicy.Matcher, bool) {
	if c == nil {
		return nil, false
	}
	m := c.apps[app]
	if m == nil || !m.Matches(host, port) {
		return nil, false
	}
	return m, true
}
