package prevent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// ArtefactFormat is the envelope format identifier.
const ArtefactFormat = "securityiq.prevent.artefact/v1"

// Artefact kinds understood by the prevent module.
const (
	KindHashSet = "hash_set"
	KindYaraSet = "yara_set"
)

// maxArtefactBytes bounds an artefact file read from disk.
const maxArtefactBytes = 64 << 20

// signingDomain separates artefact signatures from every other use of the
// control-plane key (commands, policy).
const signingDomain = "securityiq-prevent-artefact-v1"

// ErrUnverified wraps every artefact verification failure. The module
// refuses the artefact: a set that cannot be verified is never used.
var ErrUnverified = errors.New("artefact refused")

// Artefact is the signed envelope around a hash set or a YARA rule set:
//
//	{
//	  "format":    "securityiq.prevent.artefact/v1",
//	  "kind":      "hash_set" | "yara_set",
//	  "version":   "2026.12.08.1",
//	  "issued_at": "2026-12-08T10:00:00Z",
//	  "payload":   "<base64 of the payload bytes>",
//	  "signature": "<base64 Ed25519 signature over SigningBytes()>"
//	}
//
// The payload of a hash_set is HashSetPayload as JSON; the payload of a
// yara_set is rule source text.
type Artefact struct {
	Format    string    `json:"format"`
	Kind      string    `json:"kind"`
	Version   string    `json:"version"`
	IssuedAt  time.Time `json:"issued_at"`
	Payload   []byte    `json:"payload"`
	Signature []byte    `json:"signature"`
}

// SigningBytes is what the publisher signs: a domain tag, the kind, the
// version, the issue time and the SHA-256 of the payload, newline separated.
func (a *Artefact) SigningBytes() []byte {
	sum := sha256.Sum256(a.Payload)
	var b bytes.Buffer
	b.WriteString(signingDomain)
	b.WriteByte('\n')
	b.WriteString(a.Kind)
	b.WriteByte('\n')
	b.WriteString(a.Version)
	b.WriteByte('\n')
	b.WriteString(a.IssuedAt.UTC().Format(time.RFC3339))
	b.WriteByte('\n')
	b.WriteString(hex.EncodeToString(sum[:]))
	return b.Bytes()
}

// SignArtefact builds a signed envelope. The agent never holds a private
// key; this exists for the publishing pipeline and for tests.
func SignArtefact(priv ed25519.PrivateKey, kind, version string, issued time.Time, payload []byte) ([]byte, error) {
	a := &Artefact{Format: ArtefactFormat, Kind: kind, Version: version,
		IssuedAt: issued.UTC().Truncate(time.Second), Payload: payload}
	a.Signature = ed25519.Sign(priv, a.SigningBytes())
	return json.MarshalIndent(a, "", "  ")
}

var versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// OpenArtefact parses and verifies an envelope. It fails closed: no keys,
// a wrong kind, a malformed envelope or a signature that no key verifies
// all return an error wrapping ErrUnverified.
func OpenArtefact(data []byte, keys []ed25519.PublicKey, wantKind string) (*Artefact, error) {
	refuse := func(format string, a ...interface{}) error {
		return fmt.Errorf("%w: %s", ErrUnverified, fmt.Sprintf(format, a...))
	}
	if len(keys) == 0 {
		return nil, refuse("no signing public key configured")
	}
	if len(data) > maxArtefactBytes {
		return nil, refuse("larger than %d bytes", maxArtefactBytes)
	}
	var a Artefact
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, refuse("malformed envelope: %v", err)
	}
	switch {
	case a.Format != ArtefactFormat:
		return nil, refuse("format %q is not %q", a.Format, ArtefactFormat)
	case a.Kind != wantKind:
		return nil, refuse("kind %q, expected %q", a.Kind, wantKind)
	case !versionRe.MatchString(a.Version):
		return nil, refuse("invalid version %q", a.Version)
	case a.IssuedAt.IsZero():
		return nil, refuse("issued_at is required")
	case len(a.Signature) != ed25519.SignatureSize:
		return nil, refuse("unsigned or malformed signature")
	}
	msg := a.SigningBytes()
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, a.Signature) {
			return &a, nil
		}
	}
	return nil, refuse("bad signature on %s %s", a.Kind, a.Version)
}

// LoadArtefactFile reads and verifies an artefact from disk.
func LoadArtefactFile(path string, keys []ed25519.PublicKey, wantKind string) (*Artefact, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnverified, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxArtefactBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnverified, err)
	}
	a, err := OpenArtefact(data, keys, wantKind)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

// ParsePublicKey decodes a base64 (std or URL alphabet) Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("public key is %d bytes, want %d", len(b), ed25519.PublicKeySize)
			}
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, errors.New("public key is not valid base64")
}

// ---- hash reputation --------------------------------------------------------

// HashEntry is one blocklisted or allowlisted SHA-256.
type HashEntry struct {
	SHA256   string `json:"sha256"`
	Name     string `json:"name,omitempty"`
	Severity string `json:"severity,omitempty"` // blocklist only; default critical
}

// HashSetPayload is the payload of a hash_set artefact.
type HashSetPayload struct {
	Block []HashEntry `json:"block"`
	Allow []HashEntry `json:"allow"`
}

type blockInfo struct {
	name     string
	severity events.Severity
	source   string
}

// HashSet is the merged reputation of every loaded hash_set artefact.
// Allow wins over block when a hash appears in both.
type HashSet struct {
	block map[[32]byte]blockInfo
	allow map[[32]byte]string
}

// NewHashSet returns an empty set.
func NewHashSet() *HashSet {
	return &HashSet{block: map[[32]byte]blockInfo{}, allow: map[[32]byte]string{}}
}

func parseHash(s string) ([32]byte, error) {
	var h [32]byte
	if !sha256Re.MatchString(s) {
		return h, fmt.Errorf("%q is not lowercase hex SHA-256", s)
	}
	_, err := hex.Decode(h[:], []byte(s))
	return h, err
}

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Add merges a verified hash_set artefact.
func (hs *HashSet) Add(a *Artefact) error {
	if a.Kind != KindHashSet {
		return fmt.Errorf("artefact kind %q is not %q", a.Kind, KindHashSet)
	}
	var p HashSetPayload
	dec := json.NewDecoder(bytes.NewReader(a.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return fmt.Errorf("hash set %s: %v", a.Version, err)
	}
	src := "hash_set:" + a.Version
	for _, e := range p.Block {
		h, err := parseHash(e.SHA256)
		if err != nil {
			return fmt.Errorf("hash set %s: block: %v", a.Version, err)
		}
		sev := events.SevCritical
		if e.Severity != "" {
			sev = events.Severity(strings.ToLower(e.Severity))
			if sevRank(sev) < sevRank(events.SevHigh) {
				return fmt.Errorf("hash set %s: block entry %s has severity %q; blocklist entries must be high or critical", a.Version, e.SHA256, e.Severity)
			}
		}
		hs.block[h] = blockInfo{name: e.Name, severity: sev, source: src}
	}
	for _, e := range p.Allow {
		h, err := parseHash(e.SHA256)
		if err != nil {
			return fmt.Errorf("hash set %s: allow: %v", a.Version, err)
		}
		hs.allow[h] = e.Name
	}
	return nil
}

// Lookup reports the reputation of a digest.
func (hs *HashSet) Lookup(sum [32]byte) (allowed bool, blocked *blockInfo) {
	if hs == nil {
		return false, nil
	}
	if _, ok := hs.allow[sum]; ok {
		return true, nil
	}
	if b, ok := hs.block[sum]; ok {
		return false, &b
	}
	return false, nil
}

// Len returns the number of blocked and allowed hashes.
func (hs *HashSet) Len() (block, allow int) {
	if hs == nil {
		return 0, 0
	}
	return len(hs.block), len(hs.allow)
}
