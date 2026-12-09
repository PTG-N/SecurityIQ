package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrNothingStaged means no agent binary is waiting to be applied.
var ErrNothingStaged = errors.New("no agent binary is staged")

// StagedBinary is an agent binary that handleUpdate downloaded and staged,
// verified a second time by StagedAgentBinary.
type StagedBinary struct {
	Version string
	SHA256  string // lowercase hex
	Data    []byte // the exact bytes that were verified
}

// StagedAgentBinary reads <state>/artifacts/ARTIFACT_KIND_AGENT_BINARY/current,
// finds the <version> file with the same bytes, and verifies its .sig with
// the command key stored at enrolment. It fails closed: no credentials, no
// matching version, or a bad signature all return an error.
//
// The bytes are returned so the caller writes exactly what was verified
// (the agent may stage a newer binary while the caller runs).
func StagedAgentBinary(stateDir string) (*StagedBinary, error) {
	dir := filepath.Join(stateDir, "artifacts", kindAgentBinary)
	data, err := readLimited(filepath.Join(dir, "current"), artifactLimits[kindAgentBinary])
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNothingStaged
	}
	if err != nil {
		return nil, err
	}
	creds, err := loadCredentials(stateDir)
	if err != nil {
		return nil, fmt.Errorf("credentials: %w", err)
	}
	if creds == nil {
		return nil, errors.New("device is not enrolled: no command key to verify against")
	}
	key, err := creds.commandKey()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || name == "current" || strings.HasPrefix(name, ".") ||
			strings.HasSuffix(name, ".sig") || !versionRe.MatchString(name) {
			continue
		}
		candidate, err := readLimited(filepath.Join(dir, name), artifactLimits[kindAgentBinary])
		if err != nil || !bytes.Equal(candidate, data) {
			continue
		}
		sig, err := readLimited(filepath.Join(dir, name+".sig"), 1024)
		if err != nil {
			return nil, fmt.Errorf("signature for %s: %w", name, err)
		}
		if !ed25519.Verify(key, data, sig) {
			return nil, fmt.Errorf("staged agent binary %s: signature does not verify", name)
		}
		sum := sha256.Sum256(data)
		return &StagedBinary{Version: name, SHA256: hex.EncodeToString(sum[:]), Data: data}, nil
	}
	return nil, errors.New("staged agent binary matches no signed version file")
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", filepath.Base(path), limit)
	}
	return data, nil
}
