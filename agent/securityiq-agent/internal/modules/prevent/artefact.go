package prevent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/sigkey"
	"github.com/securityiq/agent/internal/tiset"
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

// maxSignatureBytes bounds a signature: 64 for Ed25519 and raw ES256,
// about 72 for DER ES256.
const maxSignatureBytes = 128

// OpenArtefact parses and verifies an envelope signed with Ed25519. It is
// kept for callers that hold only Ed25519 keys; see OpenArtefactKeys.
func OpenArtefact(data []byte, keys []ed25519.PublicKey, wantKind string) (*Artefact, error) {
	ks := make([]sigkey.PublicKey, 0, len(keys))
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize {
			ks = append(ks, sigkey.FromEd25519(k))
		}
	}
	return OpenArtefactKeys(data, ks, wantKind)
}

// OpenArtefactKeys parses and verifies an envelope with Ed25519 or ECDSA
// P-256 (ES256, decision 8) keys. It fails closed: no keys, a wrong kind,
// a malformed envelope or a signature that no key verifies all return an
// error wrapping ErrUnverified.
func OpenArtefactKeys(data []byte, keys []sigkey.PublicKey, wantKind string) (*Artefact, error) {
	if validKeys(keys) == 0 {
		return nil, fmt.Errorf("%w: no signing public key configured", ErrUnverified)
	}
	a, err := parseEnvelope(data, wantKind)
	if err != nil {
		return nil, err
	}
	return a, verifyEnvelope(a, keys)
}

func validKeys(keys []sigkey.PublicKey) int {
	n := 0
	for _, k := range keys {
		if k.Valid() {
			n++
		}
	}
	return n
}

// parseEnvelope decodes and checks an envelope without its signature.
func parseEnvelope(data []byte, wantKind string) (*Artefact, error) {
	refuse := func(format string, a ...interface{}) error {
		return fmt.Errorf("%w: %s", ErrUnverified, fmt.Sprintf(format, a...))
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
	if dec.More() {
		return nil, refuse("trailing data after the envelope")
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
	}
	return &a, nil
}

// verifyEnvelope checks the envelope signature against keys.
func verifyEnvelope(a *Artefact, keys []sigkey.PublicKey) error {
	if len(a.Signature) < 8 || len(a.Signature) > maxSignatureBytes {
		return fmt.Errorf("%w: unsigned or malformed signature", ErrUnverified)
	}
	msg := a.SigningBytes()
	for _, k := range keys {
		if k.Verify(msg, a.Signature) {
			return nil
		}
	}
	return fmt.Errorf("%w: bad signature on %s %s", ErrUnverified, a.Kind, a.Version)
}

// OpenPushedArtefact opens an envelope the agent served through
// module.VerifiedArtefacts. The agent has already verified the bytes
// against the command key, the root every policy key also derives from,
// so the module does not require a second signature. When policy pins
// signing_public_keys the envelope must also verify with one of them
// (publisher pinning, a different key and signing domain); without pinned
// keys only the envelope structure is checked.
func OpenPushedArtefact(data []byte, keys []sigkey.PublicKey, wantKind string) (*Artefact, error) {
	a, err := parseEnvelope(data, wantKind)
	if err != nil {
		return nil, err
	}
	if validKeys(keys) > 0 {
		if err := verifyEnvelope(a, keys); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// LoadArtefactFile reads and verifies an artefact from disk.
func LoadArtefactFile(path string, keys []sigkey.PublicKey, wantKind string) (*Artefact, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnverified, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxArtefactBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnverified, err)
	}
	a, err := OpenArtefactKeys(data, keys, wantKind)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

// ParsePublicKey decodes a base64 (std or URL alphabet) Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := decodeB64(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key is %d bytes, want %d", len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// ParseSigningKey decodes a base64 artefact-signing key: 32 raw bytes for
// Ed25519, or a DER SubjectPublicKeyInfo for ECDSA P-256 (decision 8).
func ParseSigningKey(s string) (sigkey.PublicKey, error) {
	b, err := decodeB64(s)
	if err != nil {
		return sigkey.PublicKey{}, err
	}
	if len(b) != ed25519.PublicKeySize && len(b) < 64 {
		return sigkey.PublicKey{}, fmt.Errorf("public key is %d bytes: want 32 (Ed25519) or a DER P-256 key", len(b))
	}
	return sigkey.Parse(b)
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("public key is not valid base64")
}

// ---- hash reputation --------------------------------------------------------

// HashEntry is one blocklisted or allowlisted file hash. Exactly one of
// SHA256, SHA1 and MD5 is set (lowercase hex). SHA-256 is preferred;
// SHA-1 and MD5 exist for threat-intelligence feeds that publish only
// those, and the scanner computes them only while a loaded set uses them.
type HashEntry struct {
	SHA256   string `json:"sha256,omitempty"`
	SHA1     string `json:"sha1,omitempty"`
	MD5      string `json:"md5,omitempty"`
	Name     string `json:"name,omitempty"`
	Severity string `json:"severity,omitempty"` // blocklist only; default critical
}

// IgnoreRule suppresses every finding of one rule (ClamAV's .ign2), for
// false positives that cannot be fixed by allow-listing a hash.
type IgnoreRule struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason,omitempty"`
}

// HashSetPayload is the payload of a hash_set artefact.
type HashSetPayload struct {
	Block       []HashEntry  `json:"block"`
	Allow       []HashEntry  `json:"allow"`
	IgnoreRules []IgnoreRule `json:"ignore_rules,omitempty"`
}

type blockInfo struct {
	name     string
	severity events.Severity
	source   string
	algo     string // sha256, sha1 or md5: which digest matched
	ti       *tiFinding
}

// digests holds the hashes of one file or member. sha1 and md5 are only
// computed when the loaded sets need them.
type digests struct {
	sha256          [32]byte
	sha1            [20]byte
	md5             [16]byte
	hasSHA1, hasMD5 bool
}

// digester computes the digests a HashSet needs in one pass.
type digester struct {
	h256 hash.Hash
	h1   hash.Hash
	h5   hash.Hash
}

func (hs *HashSet) newDigester() *digester {
	d := &digester{h256: sha256.New()}
	if hs != nil && hs.needSHA1 {
		d.h1 = sha1.New()
	}
	if hs != nil && hs.needMD5 {
		d.h5 = md5.New()
	}
	return d
}

func (d *digester) Write(p []byte) (int, error) {
	d.h256.Write(p)
	if d.h1 != nil {
		d.h1.Write(p)
	}
	if d.h5 != nil {
		d.h5.Write(p)
	}
	return len(p), nil
}

func (d *digester) sum() digests {
	var out digests
	copy(out.sha256[:], d.h256.Sum(nil))
	if d.h1 != nil {
		copy(out.sha1[:], d.h1.Sum(nil))
		out.hasSHA1 = true
	}
	if d.h5 != nil {
		copy(out.md5[:], d.h5.Sum(nil))
		out.hasMD5 = true
	}
	return out
}

func digestBytes(hs *HashSet, b []byte) digests {
	d := hs.newDigester()
	d.Write(b)
	return d.sum()
}

// HashSet is the merged reputation of every loaded hash_set artefact and
// the policy allow-list. Allow wins over block when a file matches both.
type HashSet struct {
	block    map[[32]byte]blockInfo
	allow    map[[32]byte]string
	block1   map[[20]byte]blockInfo
	allow1   map[[20]byte]string
	block5   map[[16]byte]blockInfo
	allow5   map[[16]byte]string
	ignore   map[string]string // rule name -> reason
	needSHA1 bool
	needMD5  bool
	ti       *tiset.Set // threat-intelligence hash layer (indicators.go)
}

// NewHashSet returns an empty set.
func NewHashSet() *HashSet {
	return &HashSet{block: map[[32]byte]blockInfo{}, allow: map[[32]byte]string{},
		block1: map[[20]byte]blockInfo{}, allow1: map[[20]byte]string{},
		block5: map[[16]byte]blockInfo{}, allow5: map[[16]byte]string{},
		ignore: map[string]string{}}
}

var (
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sha1Re   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	md5Re    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	ruleRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]{0,127}$`)
)

func parseHash(s string) ([32]byte, error) {
	var h [32]byte
	if !sha256Re.MatchString(s) {
		return h, fmt.Errorf("%q is not lowercase hex SHA-256", s)
	}
	_, err := hex.Decode(h[:], []byte(s))
	return h, err
}

// addHash records one entry in the block or allow maps.
func (hs *HashSet) addHash(e HashEntry, allow bool, bi blockInfo) error {
	set := 0
	for _, v := range []string{e.SHA256, e.SHA1, e.MD5} {
		if v != "" {
			set++
		}
	}
	if set != 1 {
		return fmt.Errorf("entry %q needs exactly one of sha256, sha1, md5", e.Name)
	}
	switch {
	case e.SHA256 != "":
		h, err := parseHash(e.SHA256)
		if err != nil {
			return err
		}
		if allow {
			hs.allow[h] = e.Name
		} else {
			bi.algo = "sha256"
			hs.block[h] = bi
		}
	case e.SHA1 != "":
		if !sha1Re.MatchString(e.SHA1) {
			return fmt.Errorf("%q is not lowercase hex SHA-1", e.SHA1)
		}
		var h [20]byte
		_, _ = hex.Decode(h[:], []byte(e.SHA1))
		if allow {
			hs.allow1[h] = e.Name
		} else {
			bi.algo = "sha1"
			hs.block1[h] = bi
		}
		hs.needSHA1 = true
	default:
		if !md5Re.MatchString(e.MD5) {
			return fmt.Errorf("%q is not lowercase hex MD5", e.MD5)
		}
		var h [16]byte
		_, _ = hex.Decode(h[:], []byte(e.MD5))
		if allow {
			hs.allow5[h] = e.Name
		} else {
			bi.algo = "md5"
			hs.block5[h] = bi
		}
		hs.needMD5 = true
	}
	return nil
}

// AddAllowHash adds one allow-listed hash (any of the three algorithms,
// told apart by length) from policy.
func (hs *HashSet) AddAllowHash(hexSum, name string) error {
	e := HashEntry{Name: name}
	switch len(hexSum) {
	case 64:
		e.SHA256 = hexSum
	case 40:
		e.SHA1 = hexSum
	case 32:
		e.MD5 = hexSum
	default:
		return fmt.Errorf("%q is not a lowercase hex SHA-256, SHA-1 or MD5", hexSum)
	}
	return hs.addHash(e, true, blockInfo{})
}

// AddIgnoreRule suppresses every finding of a rule.
func (hs *HashSet) AddIgnoreRule(rule, reason string) error {
	if !ruleRe.MatchString(rule) {
		return fmt.Errorf("ignore rule %q is not a rule name", rule)
	}
	hs.ignore[rule] = reason
	return nil
}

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
		sev := events.SevCritical
		if e.Severity != "" {
			sev = events.Severity(strings.ToLower(e.Severity))
			if sevRank(sev) < sevRank(events.SevHigh) {
				return fmt.Errorf("hash set %s: block entry %s%s%s has severity %q; blocklist entries must be high or critical", a.Version, e.SHA256, e.SHA1, e.MD5, e.Severity)
			}
		}
		if err := hs.addHash(e, false, blockInfo{name: e.Name, severity: sev, source: src}); err != nil {
			return fmt.Errorf("hash set %s: block: %v", a.Version, err)
		}
	}
	for _, e := range p.Allow {
		if err := hs.addHash(e, true, blockInfo{}); err != nil {
			return fmt.Errorf("hash set %s: allow: %v", a.Version, err)
		}
	}
	for _, ig := range p.IgnoreRules {
		if err := hs.AddIgnoreRule(ig.Rule, ig.Reason); err != nil {
			return fmt.Errorf("hash set %s: %v", a.Version, err)
		}
	}
	return nil
}

// Lookup reports the reputation of a SHA-256 digest.
func (hs *HashSet) Lookup(sum [32]byte) (allowed bool, blocked *blockInfo) {
	return hs.LookupDigests(digests{sha256: sum})
}

// LookupDigests reports the reputation of a file by every digest it has.
func (hs *HashSet) LookupDigests(d digests) (allowed bool, blocked *blockInfo) {
	if hs == nil {
		return false, nil
	}
	if _, ok := hs.allow[d.sha256]; ok {
		return true, nil
	}
	if d.hasSHA1 {
		if _, ok := hs.allow1[d.sha1]; ok {
			return true, nil
		}
	}
	if d.hasMD5 {
		if _, ok := hs.allow5[d.md5]; ok {
			return true, nil
		}
	}
	tiAllowed, tiBlock := hs.lookupIndicators(d)
	if tiAllowed {
		return true, nil
	}
	if b, ok := hs.block[d.sha256]; ok {
		return false, &b
	}
	if d.hasSHA1 {
		if b, ok := hs.block1[d.sha1]; ok {
			return false, &b
		}
	}
	if d.hasMD5 {
		if b, ok := hs.block5[d.md5]; ok {
			return false, &b
		}
	}
	if tiBlock != nil {
		return false, tiBlock
	}
	return false, nil
}

// ignored reports whether findings of rule are suppressed.
func (hs *HashSet) ignored(rule string) bool {
	if hs == nil {
		return false
	}
	_, ok := hs.ignore[rule]
	return ok
}

// Len returns the number of blocked and allowed hashes.
func (hs *HashSet) Len() (block, allow int) {
	if hs == nil {
		return 0, 0
	}
	return len(hs.block) + len(hs.block1) + len(hs.block5), len(hs.allow) + len(hs.allow1) + len(hs.allow5)
}
