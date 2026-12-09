package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStagedAgentBinary(t *testing.T) {
	state := t.TempDir()
	if _, err := StagedAgentBinary(state); !errors.Is(err, ErrNothingStaged) {
		t.Fatalf("empty state: got %v, want ErrNothingStaged", err)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	creds := &credentials{TenantID: "t", ClientCertificate: "x", CommandPublicKey: hex.EncodeToString(pub)}
	bin := []byte("new agent binary")

	// Staged but not enrolled: refuse.
	if err := installArtifact(state, kindAgentBinary, "1.2.3", bin, signArt(priv, kindAgentBinary, "1.2.3", bin)); err != nil {
		t.Fatal(err)
	}
	if _, err := StagedAgentBinary(state); err == nil {
		t.Fatal("verified without a command key")
	}

	if err := creds.save(state); err != nil {
		t.Fatal(err)
	}
	sb, err := StagedAgentBinary(state)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(sb.Path)
	if sb.Version != "1.2.3" || string(got) != string(bin) || len(sb.SHA256) != 64 {
		t.Fatalf("unexpected staged binary %+v", sb)
	}

	// Tampered signature: refuse.
	sigPath := filepath.Join(state, "artifacts", kindAgentBinary, "1.2.3.sig")
	if err := os.WriteFile(sigPath, make([]byte, ed25519.SignatureSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StagedAgentBinary(state); err == nil {
		t.Fatal("accepted a bad signature")
	}

	// current replaced with bytes no version file holds: refuse.
	cur := filepath.Join(state, "artifacts", kindAgentBinary, "current")
	if err := os.WriteFile(cur, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StagedAgentBinary(state); err == nil {
		t.Fatal("accepted current without a signed version file")
	}
}
