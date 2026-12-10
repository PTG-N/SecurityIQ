package agent

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/sigkey"
)

// moduleReadable is the set of kinds Host.Artefacts serves to modules
// (module.ReadableArtefactKinds). Agent binaries and software packages are
// never handed to modules this way.
var moduleReadable = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range module.ReadableArtefactKinds {
		m[k] = true
	}
	return m
}()

// ReadVerifiedArtifact returns the current artefact of kind and its version,
// verified on this call against the command key: <kind>/current must have
// the SHA-256 of a <kind>/<version> file whose <version>.sig is a valid
// command-key signature over ArtifactSigningBytes for that kind, version and
// digest (installArtifactFile writes all three).
//
// It fails closed: an unknown kind, a missing key, a current file that
// matches no signed version, or a bad signature is an error. When no
// artefact of the kind was ever installed it returns module.ErrNoArtefact.
func ReadVerifiedArtifact(stateDir string, key sigkey.PublicKey, kind string) ([]byte, string, error) {
	limit, ok := artifactLimits[kind]
	if !ok {
		return nil, "", fmt.Errorf("unknown artefact kind %q", kind)
	}
	data, err := readLimited(ArtifactPath(stateDir, kind), limit)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", module.ErrNoArtefact
	}
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(data)
	version, err := signedVersionFor(stateDir, key, kind, sum[:], int64(len(data)))
	if err != nil {
		return nil, "", err
	}
	return data, version, nil
}

// signedVersionFor finds the <kind>/<version> file with this digest and size
// and verifies its signature. Only files of the right size are hashed.
func signedVersionFor(stateDir string, key sigkey.PublicKey, kind string, sum []byte, size int64) (string, error) {
	if !key.Valid() {
		return "", errors.New("no command key to verify the artefact against")
	}
	dir := filepath.Join(stateDir, "artifacts", kind)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || name == "current" || strings.HasPrefix(name, ".") ||
			strings.HasSuffix(name, ".sig") || !versionRe.MatchString(name) {
			continue
		}
		if fi, err := e.Info(); err != nil || fi.Size() != size {
			continue
		}
		vsum, err := fileSHA256(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(vsum, sum) {
			continue
		}
		sig, err := readLimited(filepath.Join(dir, name+".sig"), 1024)
		if err != nil {
			return "", fmt.Errorf("signature for %s %s: %w", kind, name, err)
		}
		if !verifyArtifactSignature(key, kind, name, sum, sig) {
			return "", fmt.Errorf("%s %s: signature does not verify", kind, name)
		}
		return name, nil
	}
	return "", fmt.Errorf("%s: current matches no signed version file", kind)
}

// readVerifiedArtefact is Host.Artefacts (module.VerifiedArtefacts).
func (a *Agent) readVerifiedArtefact(kind string) ([]byte, string, error) {
	if !moduleReadable[kind] {
		return nil, "", fmt.Errorf("artefact kind %q is not readable by modules", kind)
	}
	if a.creds == nil {
		if _, err := os.Stat(ArtifactPath(a.cfg.StateDir, kind)); errors.Is(err, os.ErrNotExist) {
			return nil, "", module.ErrNoArtefact
		}
		return nil, "", errors.New("device is not enrolled: no command key to verify against")
	}
	key, err := a.creds.commandKey()
	if err != nil {
		return nil, "", err
	}
	return ReadVerifiedArtifact(a.cfg.StateDir, key, kind)
}

// ReadVerifiedArtefact is module.VerifiedArtefacts for the agent's own
// callers (cmd/agent's posture module reads the pushed rule bundle this
// way): the bytes are re-verified with the command key on every call.
func (a *Agent) ReadVerifiedArtefact(kind string) ([]byte, string, error) {
	return a.readVerifiedArtefact(kind)
}
