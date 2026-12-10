// Package sigkey is the control plane's signing key as the agent sees it:
// Ed25519, or ECDSA P-256 so the key can live in an HSM that cannot hold
// Ed25519 (Azure Key Vault / Managed HSM). Decision 8, docs/agent/decisions.
//
// Encoding of the public key sent at enrolment (command_public_key):
//   - exactly 32 bytes: a raw Ed25519 public key
//   - otherwise: a DER SubjectPublicKeyInfo holding an ECDSA P-256 key
//
// Signatures:
//   - Ed25519: the 64-byte signature over the signing bytes
//   - P-256 (ES256): ECDSA over SHA-256 of the signing bytes, as the
//     64-byte r||s form that Key Vault and JWS return. ASN.1 DER is refused
//     (security review SR-21).
//
// Low S (SR-21). An ECDSA signature (r, s) and its twin (r, n-s) both
// verify. Azure Key Vault returns whichever S its random nonce gives, so
// about half of its signatures have a high S, and the control plane does
// not normalise them yet. The agent therefore does NOT refuse a high S:
// that would refuse half of a correct server's signatures and gain nothing,
// because no agent decision is keyed on signature bytes (replay is keyed on
// the command id, artefacts on kind and version, policy on its version).
// Instead the agent normalises: Canonical maps both twins to the low-S
// form, and the agent stores only that form (artefact .sig files, the key
// rotation record), so every stored signature has one byte form. Verify
// accepts either S, which is exactly what verifying the canonical form
// would accept.
package sigkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
)

// Verifier checks control-plane signatures: a single PublicKey, or the
// agent's command-key ring, which accepts the old and the new key during a
// rotation's grace period (docs/agent/WIRE.md "Command key rotation").
// Implementations must fail closed: a nil or empty Verifier verifies
// nothing.
type Verifier interface {
	Valid() bool
	Verify(msg, sig []byte) bool
}

// Usable reports whether v is non-nil and can verify anything.
func Usable(v Verifier) bool {
	if v == nil {
		return false
	}
	return v.Valid()
}

var _ Verifier = PublicKey{}

// PublicKey verifies control-plane signatures. The zero value verifies
// nothing (fail closed).
type PublicKey struct {
	raw []byte
	ed  ed25519.PublicKey
	ec  *ecdsa.PublicKey
}

// Parse decodes a command_public_key.
func Parse(b []byte) (PublicKey, error) {
	if len(b) == ed25519.PublicKeySize {
		return PublicKey{raw: append([]byte(nil), b...), ed: ed25519.PublicKey(append([]byte(nil), b...))}, nil
	}
	pub, err := x509.ParsePKIXPublicKey(b)
	if err != nil {
		return PublicKey{}, errors.New("command key is neither Ed25519 nor a DER P-256 key")
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return PublicKey{}, errors.New("command key must be Ed25519 or ECDSA P-256")
	}
	return PublicKey{raw: append([]byte(nil), b...), ec: ec}, nil
}

// FromEd25519 wraps an Ed25519 key (tests and existing enrolments).
func FromEd25519(k ed25519.PublicKey) PublicKey {
	p, _ := Parse(k)
	return p
}

// Valid reports whether the key can verify anything.
func (k PublicKey) Valid() bool { return k.ed != nil || k.ec != nil }

// Bytes returns the encoding Parse accepts.
func (k PublicKey) Bytes() []byte { return append([]byte(nil), k.raw...) }

// Algorithm names the key type: "Ed25519", "ES256" or "".
func (k PublicKey) Algorithm() string {
	switch {
	case k.ed != nil:
		return "Ed25519"
	case k.ec != nil:
		return "ES256"
	}
	return ""
}

// Verify checks sig over msg. It never panics and fails closed.
func (k PublicKey) Verify(msg, sig []byte) bool {
	switch {
	case k.ed != nil:
		return len(sig) == ed25519.SignatureSize && ed25519.Verify(k.ed, msg, sig)
	case k.ec != nil:
		// One encoding only: the 64-byte r||s form Azure Key Vault returns.
		// ASN.1 DER is refused (SR-21). Either S is accepted; see the
		// package comment for why low S is not enforced.
		if len(sig) != 64 {
			return false
		}
		h := sha256.Sum256(msg)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(k.ec, h[:], r, s)
	}
	return false
}

// p256HalfN is n/2 for P-256: S above it is "high".
var p256HalfN = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

// Canonical returns the one byte form the agent stores for a signature
// made by k: for an ES256 key, a 64-byte r||s signature with a high S
// becomes (r, n-s); anything else (an Ed25519 key, a low S, a wrong length)
// is returned unchanged, as a copy. Both forms verify identically.
func (k PublicKey) Canonical(sig []byte) []byte {
	out := append([]byte(nil), sig...)
	if k.ec == nil || len(sig) != 64 {
		return out
	}
	s := new(big.Int).SetBytes(sig[32:])
	if s.Cmp(p256HalfN) <= 0 {
		return out
	}
	n := elliptic.P256().Params().N
	if s.Cmp(n) >= 0 {
		return out // not a valid S; Verify refuses it anyway
	}
	s.Sub(n, s)
	s.FillBytes(out[32:])
	return out
}

// IsLowS reports whether a 64-byte r||s signature has s <= n/2.
func IsLowS(sig []byte) bool {
	return len(sig) == 64 && new(big.Int).SetBytes(sig[32:]).Cmp(p256HalfN) <= 0
}
