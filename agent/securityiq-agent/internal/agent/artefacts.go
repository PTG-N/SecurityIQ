package agent

import (
	"bytes"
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
// verified on this call against the command key: <kind>/current must be
// byte-identical to a <kind>/<version> file whose <version>.sig is a valid
// command-key signature over those bytes (installArtifact writes all three).
//
// It fails closed: an unknown kind, a missing key, a current file that
// matches no signed version, or a bad signature is an error. When no
// artefact of the kind was ever installed it returns module.ErrNoArtefact.
func ReadVerifiedArtifact(stateDir string, key sigkey.PublicKey, kind string) ([]byte, string, error) {
	limit, ok := artifactLimits[kind]
	if !ok {
		return nil, "", fmt.Errorf("unknown artefact kind %q", kind)
	}
	dir := filepath.Join(stateDir, "artifacts", kind)
	data, err := readLimited(filepath.Join(dir, "current"), limit)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", module.ErrNoArtefact
	}
	if err != nil {
		return nil, "", err
	}
	if !key.Valid() {
		return nil, "", errors.New("no command key to verify the artefact against")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", err
	}
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || name == "current" || strings.HasPrefix(name, ".") ||
			strings.HasSuffix(name, ".sig") || !versionRe.MatchString(name) {
			continue
		}
		if fi, err := e.Info(); err != nil || fi.Size() != int64(len(data)) {
			continue // cheap skip: old versions are kept for rollback
		}
		candidate, err := readLimited(filepath.Join(dir, name), limit)
		if err != nil || !bytes.Equal(candidate, data) {
			continue
		}
		sig, err := readLimited(filepath.Join(dir, name+".sig"), 1024)
		if err != nil {
			return nil, "", fmt.Errorf("signature for %s %s: %w", kind, name, err)
		}
		if !key.Verify(data, sig) {
			return nil, "", fmt.Errorf("%s %s: signature does not verify", kind, name)
		}
		return data, name, nil
	}
	return nil, "", fmt.Errorf("%s: current matches no signed version file", kind)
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
