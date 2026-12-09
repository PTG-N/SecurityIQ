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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/securityiq/agent/internal/config"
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
	DeviceID   string `json:"device_id"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key,omitempty"`
	// ProtectedKey is the private key sealed by the OS (DPAPI on Windows),
	// base64. When present, PrivateKey is empty.
	ProtectedKey string    `json:"protected_key,omitempty"`
	Enrolled     bool      `json:"enrolled"`
	EnrolledAt   time.Time `json:"enrolled_at,omitempty"`
	TenantID     string    `json:"tenant_id,omitempty"`
	Backend      string    `json:"key_backend"`

	priv ed25519.PrivateKey
}

func (i *Identity) Public() ed25519.PublicKey { return i.priv.Public().(ed25519.PublicKey) }
func (i *Identity) Sign(msg []byte) []byte    { return ed25519.Sign(i.priv, msg) }
func (i *Identity) KeyBackend() string        { return i.Backend }

// Load returns the device identity, creating one on first run. It refuses a
// state directory that someone other than the agent or the administrators
// controls (config.SecureStateDir, security review SR-06).
func Load(stateDir string) (*Identity, error) {
	if err := config.SecureStateDir(stateDir); err != nil {
		return nil, err
	}
	path := filepath.Join(stateDir, "identity.json")

	if raw, err := os.ReadFile(path); err == nil {
		var id Identity
		if err := json.Unmarshal(raw, &id); err != nil {
			return nil, fmt.Errorf("corrupt identity file: %w", err)
		}
		key, err := id.unsealKey()
		if err != nil {
			return nil, err
		}
		id.priv = key
		// The key must match the recorded public key and device id; a
		// mismatch means a tampered or mixed-up state directory.
		if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != id.PublicKey ||
			deriveDeviceID(key.Public().(ed25519.PublicKey)) != id.DeviceID {
			return nil, fmt.Errorf("device key does not match identity %s", id.DeviceID)
		}
		// Seal a plaintext key from an older agent the first time we can.
		if id.ProtectedKey == "" && protector != nil {
			if err := id.seal(); err == nil {
				_ = id.save(stateDir)
			}
		}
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
	if protector != nil {
		if err := id.seal(); err != nil {
			return nil, fmt.Errorf("sealing device key: %w", err)
		}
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

// keyProtector seals the private key with an OS facility. Set by a platform
// file's init(); nil means the key is stored as a 0600 file only.
type keyProtector interface {
	Name() string
	Protect(plain []byte) ([]byte, error)
	Unprotect(sealed []byte) ([]byte, error)
}

var protector keyProtector

func (i *Identity) seal() error {
	sealed, err := protector.Protect(i.priv)
	if err != nil {
		return err
	}
	i.ProtectedKey = base64.StdEncoding.EncodeToString(sealed)
	i.PrivateKey = ""
	i.Backend = protector.Name()
	return nil
}

func (i *Identity) unsealKey() (ed25519.PrivateKey, error) {
	var raw []byte
	var err error
	if i.ProtectedKey != "" {
		if protector == nil {
			return nil, fmt.Errorf("device key is sealed with %s, which this platform cannot open", i.Backend)
		}
		sealed, derr := base64.StdEncoding.DecodeString(i.ProtectedKey)
		if derr != nil {
			return nil, fmt.Errorf("corrupt sealed device key")
		}
		raw, err = protector.Unprotect(sealed)
		if err != nil {
			return nil, fmt.Errorf("cannot unseal device key (copied from another machine?): %w", err)
		}
	} else {
		raw, err = hex.DecodeString(i.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("corrupt device key")
		}
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("corrupt device key")
	}
	return ed25519.PrivateKey(raw), nil
}
