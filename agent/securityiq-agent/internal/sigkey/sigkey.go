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
//   - P-256 (ES256): ECDSA over SHA-256 of the signing bytes, either the
//     64-byte r||s form that Key Vault and JWS return, or ASN.1 DER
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
		// ASN.1 DER is refused so one signature has one byte form (security
		// review SR-21). ECDSA is still malleable ((r, n-s) also verifies)
		// until the control plane normalises to low S; never use a
		// signature as an identifier.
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
