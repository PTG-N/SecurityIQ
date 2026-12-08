// Package identity manages the device's cryptographic identity.
//
// Production design: the private key is generated in and never leaves a TPM 2.0
// (Windows/Linux) or the Secure Enclave (macOS); the agent presents a client
// certificate issued at enrolment and all traffic is mTLS. That is what makes
// the resulting evidence non-clonable, and it is why an agent-sourced fact
// scores higher on `verification_strength` in the D1 confidence model than a
// CMDB row does.
//
// This implementation provides the software-key development path plus the
// enrolment state machine. The TPM/Secure Enclave backend is a drop-in
// replacement for keyStore — see the Signer interface.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Signer abstracts where the private key lives. Swap the implementation for a
// TPM-backed one without touching enrolment or transport.
type Signer interface {
	Public() ed25519.PublicKey
	Sign(message []byte) []byte
	KeyBackend() string
}

// Compile-time proof that the software-key identity satisfies Signer, so a
// TPM-backed implementation can replace it without touching call sites.
var _ Signer = (*Identity)(nil)

type Identity struct {
	DeviceID   string    `json:"device_id"`
	PublicKey  string    `json:"public_key"`
	PrivateKey string    `json:"private_key,omitempty"`
	Enrolled   bool      `json:"enrolled"`
	EnrolledAt time.Time `json:"enrolled_at,omitempty"`
	TenantID   string    `json:"tenant_id,omitempty"`
	Backend    string    `json:"key_backend"`

	priv ed25519.PrivateKey
}

func (i *Identity) Public() ed25519.PublicKey { return i.priv.Public().(ed25519.PublicKey) }
func (i *Identity) Sign(msg []byte) []byte    { return ed25519.Sign(i.priv, msg) }
func (i *Identity) KeyBackend() string        { return i.Backend }

// Load returns the device identity, creating one on first run.
func Load(stateDir string) (*Identity, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(stateDir, "identity.json")

	if raw, err := os.ReadFile(path); err == nil {
		var id Identity
		if err := json.Unmarshal(raw, &id); err != nil {
			return nil, fmt.Errorf("corrupt identity file: %w", err)
		}
		key, err := hex.DecodeString(id.PrivateKey)
		if err != nil || len(key) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("corrupt device key")
		}
		id.priv = ed25519.PrivateKey(key)
		return &id, nil
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	id := &Identity{
		DeviceID:   deriveDeviceID(pub),
		PublicKey:  hex.EncodeToString(pub),
		PrivateKey: hex.EncodeToString(priv),
		Backend:    "software", // "tpm2" | "secure_enclave" in production
		priv:       priv,
	}
	if err := id.save(stateDir); err != nil {
		return nil, err
	}
	return id, nil
}

func (i *Identity) save(stateDir string) error {
	body, err := json.MarshalIndent(i, "", "  ")
	if err != nil {
		return err
	}
	// 0600: the identity file is the device's credential.
	return os.WriteFile(filepath.Join(stateDir, "identity.json"), body, 0o600)
}

// MarkEnrolled records a successful enrolment. The one-time token is burned by
// the caller and is never written to disk.
func (i *Identity) MarkEnrolled(stateDir, tenantID string) error {
	i.Enrolled = true
	i.EnrolledAt = time.Now().UTC()
	i.TenantID = tenantID
	return i.save(stateDir)
}

// deriveDeviceID produces a stable, non-reversible device identifier from the
// device public key. Deriving it from the key rather than from a hostname means
// a renamed laptop keeps one identity — which is exactly the identifier-integrity
// rule the D1 resolution pipeline depends on.
func deriveDeviceID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	hexed := hex.EncodeToString(sum[:])
	return "DEV-" + strings.ToUpper(hexed[:16])
}

// SigningKey exposes the key for TLS client authentication and CSR signing.
// A TPM-backed identity returns a crypto.Signer wrapper instead; callers must
// not persist or transmit the value.
func (i *Identity) SigningKey() ed25519.PrivateKey { return i.priv }
