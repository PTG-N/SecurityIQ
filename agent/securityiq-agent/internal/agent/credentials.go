package agent

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/securityiq/agent/internal/sigkey"
	"os"
	"path/filepath"
	"time"
)

// credentials is what enrolment yields. The device private key is NOT here:
// it stays with the identity (and, in production, in the TPM).
type credentials struct {
	TenantID          string `json:"tenant_id"`
	ClientCertificate string `json:"client_certificate"` // PEM chain
	CommandPublicKey  string `json:"command_public_key"` // hex Ed25519
}

func credentialsPath(stateDir string) string { return filepath.Join(stateDir, "controlplane.json") }

func loadCredentials(stateDir string) (*credentials, error) {
	raw, err := os.ReadFile(credentialsPath(stateDir))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c credentials
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if _, err := c.commandKey(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *credentials) save(stateDir string) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := credentialsPath(stateDir) + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, credentialsPath(stateDir))
}

func (c *credentials) commandKey() (sigkey.PublicKey, error) {
	b, err := hex.DecodeString(c.CommandPublicKey)
	if err != nil {
		return sigkey.PublicKey{}, errors.New("stored command key is invalid")
	}
	k, err := sigkey.Parse(b)
	if err != nil {
		return sigkey.PublicKey{}, fmt.Errorf("stored command key: %w", err)
	}
	return k, nil
}

// renewDue reports whether 70% of the certificate's lifetime has passed.
func (c *credentials) renewDue(now time.Time) bool {
	blk, _ := pem.Decode([]byte(c.ClientCertificate))
	if blk == nil {
		return true
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return true
	}
	life := cert.NotAfter.Sub(cert.NotBefore)
	return now.After(cert.NotBefore.Add(life * 7 / 10))
}
