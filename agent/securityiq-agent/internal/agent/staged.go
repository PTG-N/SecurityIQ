package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// ErrNothingStaged means no agent binary is waiting to be applied.
var ErrNothingStaged = errors.New("no agent binary is staged")

// StagedBinary is an agent binary that handleUpdate downloaded and staged,
// verified a second time by StagedAgentBinary.
type StagedBinary struct {
	Version string
	SHA256  string // lowercase hex
	// Path is a private copy (0600, in the agent-binary artefact folder) of
	// exactly the bytes that were verified. The caller copies from it and
	// removes it; it is never re-read from the staged location.
	Path string
}

// StagedAgentBinary copies <state>/artifacts/ARTIFACT_KIND_AGENT_BINARY/current
// into a private file while hashing it, then verifies that digest against a
// signed <version> with the command key ring (the enrolment key, or the
// keys a stored rotation allows now; keyring.go). It fails
// closed: no credentials, no matching version, or a bad signature all return
// an error. Memory use does not depend on the binary's size (SR-19).
func StagedAgentBinary(stateDir string) (*StagedBinary, error) {
	cur := ArtifactPath(stateDir, kindAgentBinary)
	if _, err := os.Stat(cur); errors.Is(err, os.ErrNotExist) {
		return nil, ErrNothingStaged
	} else if err != nil {
		return nil, err
	}
	creds, err := loadCredentials(stateDir)
	if err != nil {
		return nil, fmt.Errorf("credentials: %w", err)
	}
	if creds == nil {
		return nil, errors.New("device is not enrolled: no command key to verify against")
	}
	key, err := loadCommandKeys(stateDir, "", creds, time.Now)
	if err != nil {
		return nil, err
	}
	src, err := os.Open(cur)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	dst, err := createTemp(filepath.Dir(cur), ".verified-")
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	limit := artifactLimits[kindAgentBinary]
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, limit+1))
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = fmt.Errorf("staged agent binary exceeds %d bytes", limit)
	}
	if err != nil {
		os.Remove(dst.Name())
		return nil, err
	}
	sum := h.Sum(nil)
	version, err := signedVersionFor(stateDir, key, kindAgentBinary, sum, n)
	if err != nil {
		os.Remove(dst.Name())
		return nil, fmt.Errorf("staged agent binary: %w", err)
	}
	return &StagedBinary{Version: version, SHA256: hex.EncodeToString(sum), Path: dst.Name()}, nil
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
