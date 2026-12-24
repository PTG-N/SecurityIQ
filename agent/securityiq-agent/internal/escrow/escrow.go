// Package escrow seals a BitLocker recovery password to the control plane's
// escrow key (decision 17, SME MGT-02.1; docs/agent/BITLOCKER-RANSOMWARE.md
// 2.3). It is the "dedicated encrypted message" on top of mutual TLS: the
// TLS proxy, request logs and body parsers never see the password.
//
// ECDH P-256 with an ephemeral key, HKDF-SHA256 (salt: ephemeral public key
// then escrow public key; info Info) to a 32-byte AES-256-GCM key and a
// 32-byte MAC key, AES-256-GCM over {"protector_id","recovery_password"}
// with AdditionalData binding device, command, volume, protector and key id.
// Standard library only. The server mirror is
// services/security-api/src/modules/agent-control/bitlocker/escrow-crypto.ts.
package escrow

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// Info is the HKDF info string and the first field of the additional data.
const Info = "securityiq-bitlocker-escrow/v1"

// Sealed is one sealed recovery password.
type Sealed struct {
	EphemeralPublicKey []byte // uncompressed P-256 point (65 bytes)
	Nonce              []byte // 12 bytes
	Ciphertext         []byte // AES-256-GCM, 16-byte tag appended
}

// Binding is what the additional data binds the message to.
type Binding struct {
	DeviceID, CommandID, Volume, ProtectorID, KeyID string
}

// AdditionalData is Info then each Binding field, every field prefixed with
// its length as a big-endian uint16.
func AdditionalData(b Binding) []byte {
	var out []byte
	for _, f := range []string{Info, b.DeviceID, b.CommandID, b.Volume, b.ProtectorID, b.KeyID} {
		out = binary.BigEndian.AppendUint16(out, uint16(len(f)))
		out = append(out, f...)
	}
	return out
}

// ParsePublicKey reads the escrow public key: DER SubjectPublicKeyInfo of a
// P-256 key. Anything else is refused.
func ParsePublicKey(der []byte) (*ecdh.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("escrow public key: %v", err)
	}
	ek, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("escrow public key: not an EC key")
	}
	pub, err := ek.ECDH()
	if err != nil || pub.Curve() != ecdh.P256() {
		return nil, errors.New("escrow public key: not a P-256 key")
	}
	return pub, nil
}

func derive(shared, ephPub, escrowPub []byte) (aesKey, macKey []byte, err error) {
	salt := append(append([]byte{}, ephPub...), escrowPub...)
	okm, err := hkdf.Key(sha256.New, shared, salt, Info, 64)
	if err != nil {
		return nil, nil, err
	}
	return okm[:32], okm[32:], nil
}

type payload struct {
	ProtectorID      string `json:"protector_id"`
	RecoveryPassword string `json:"recovery_password"`
}

// Seal encrypts password for pub. It returns the sealed message and the
// fingerprint the server must answer with (Fingerprint with the message's
// MAC key). The caller should clear password after use.
func Seal(pub *ecdh.PublicKey, b Binding, password []byte) (Sealed, []byte, error) {
	if pub == nil || pub.Curve() != ecdh.P256() {
		return Sealed{}, nil, errors.New("escrow: no P-256 escrow key")
	}
	if len(password) == 0 || b.ProtectorID == "" {
		return Sealed{}, nil, errors.New("escrow: empty password or protector id")
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return Sealed{}, nil, err
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return Sealed{}, nil, err
	}
	aesKey, macKey, err := derive(shared, eph.PublicKey().Bytes(), pub.Bytes())
	clear(shared)
	if err != nil {
		return Sealed{}, nil, err
	}
	defer clear(aesKey)
	gcm, err := newGCM(aesKey)
	if err != nil {
		return Sealed{}, nil, err
	}
	pt, err := json.Marshal(payload{ProtectorID: b.ProtectorID, RecoveryPassword: string(password)})
	if err != nil {
		return Sealed{}, nil, err
	}
	defer clear(pt)
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Sealed{}, nil, err
	}
	ct := gcm.Seal(nil, nonce, pt, AdditionalData(b))
	fp := Fingerprint(macKey, b.ProtectorID, password)
	clear(macKey)
	return Sealed{EphemeralPublicKey: eph.PublicKey().Bytes(), Nonce: nonce, Ciphertext: ct}, fp, nil
}

// Open is the server's half (used by tests, the local-pilot fixture and as
// the reference for the TypeScript mirror). It returns the password and the
// fingerprint to answer with.
func Open(priv *ecdh.PrivateKey, b Binding, s Sealed) (password, fingerprint []byte, err error) {
	if priv == nil || priv.Curve() != ecdh.P256() {
		return nil, nil, errors.New("escrow: no P-256 private key")
	}
	eph, err := ecdh.P256().NewPublicKey(s.EphemeralPublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("escrow: ephemeral key: %v", err)
	}
	shared, err := priv.ECDH(eph)
	if err != nil {
		return nil, nil, err
	}
	aesKey, macKey, err := derive(shared, s.EphemeralPublicKey, priv.PublicKey().Bytes())
	clear(shared)
	if err != nil {
		return nil, nil, err
	}
	defer clear(aesKey)
	defer clear(macKey)
	gcm, err := newGCM(aesKey)
	if err != nil {
		return nil, nil, err
	}
	if len(s.Nonce) != gcm.NonceSize() {
		return nil, nil, errors.New("escrow: bad nonce")
	}
	pt, err := gcm.Open(nil, s.Nonce, s.Ciphertext, AdditionalData(b))
	if err != nil {
		return nil, nil, errors.New("escrow: message does not open (wrong key or binding)")
	}
	defer clear(pt)
	var p payload
	if err := json.Unmarshal(pt, &p); err != nil || p.ProtectorID != b.ProtectorID || p.RecoveryPassword == "" {
		return nil, nil, errors.New("escrow: malformed or mismatched payload")
	}
	pw := []byte(p.RecoveryPassword)
	return pw, Fingerprint(macKey, b.ProtectorID, pw), nil
}

// Fingerprint is HMAC-SHA256(macKey, protectorID || 0x00 || password).
func Fingerprint(macKey []byte, protectorID string, password []byte) []byte {
	m := hmac.New(sha256.New, macKey)
	m.Write([]byte(protectorID))
	m.Write([]byte{0})
	m.Write(password)
	return m.Sum(nil)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}
