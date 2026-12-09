package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"

	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/sigkey"
)

// Software packages (decision 4). A package is two artefacts, both fetched
// with GET artifacts/{kind}/{softwareId}:
//
//   - ARTIFACT_KIND_SOFTWARE_MANIFEST: the manifest JSON, signed by the
//     command key over ManifestSigningBytes (domain-separated, so a manifest
//     signature can never be replayed as another artefact's).
//   - ARTIFACT_KIND_SOFTWARE_PACKAGE: the package bytes, signed like every
//     artefact, and also checked against the manifest's SHA-256 and size.
//
// No URL, path or command line from the server is ever used; the file name
// on disk is derived from the catalogue id and the closed format set.
const (
	kindSoftwareManifest   = "ARTIFACT_KIND_SOFTWARE_MANIFEST"
	SoftwareManifestDomain = "securityiq-software-manifest-v1"
	maxManifestBytes       = 64 << 10
)

var (
	softwareIDRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	hexSHA256Re     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	softwareFormats = map[string]bool{"msi": true, "msix": true, "pkg": true, "deb": true, "rpm": true}
)

// ManifestSigningBytes is what the command key signs for a software
// manifest: the length-prefixed domain and body, as for commands and policy.
func ManifestSigningBytes(body []byte) []byte {
	d := SoftwareManifestDomain
	out := []byte(strconv.Itoa(len(d)) + ":" + d + "\n" + strconv.Itoa(len(body)) + ":")
	out = append(out, body...)
	return append(out, '\n')
}

// fetchSoftwarePackage is Host.Packages. It fails closed at every step.
func (a *Agent) fetchSoftwarePackage(ctx context.Context, id string) (module.SoftwarePackage, error) {
	var none module.SoftwarePackage
	if !softwareIDRe.MatchString(id) {
		return none, errors.New("invalid software id")
	}
	if a.client == nil {
		return none, errors.New("not connected to the control plane")
	}
	key, err := a.creds.commandKey()
	if err != nil {
		return none, fmt.Errorf("no command key: %w", err)
	}
	a.swMu.Lock()
	defer a.swMu.Unlock()

	body, sig, err := a.client.FetchArtifact(ctx, kindSoftwareManifest, id, runtime.GOOS, runtime.GOARCH, maxManifestBytes)
	if err != nil {
		return none, fmt.Errorf("manifest download: %w", err)
	}
	man, err := checkManifest(key, id, runtime.GOOS, runtime.GOARCH, body, sig)
	if err != nil {
		return none, err
	}

	dir := filepath.Join(a.cfg.StateDir, "artifacts", kindSoftware, id)
	path := filepath.Join(dir, "package."+man.Format)
	if fileMatches(path, man) {
		return module.SoftwarePackage{Manifest: man, Path: path}, nil
	}
	data, psig, err := a.client.FetchArtifact(ctx, kindSoftware, id, runtime.GOOS, runtime.GOARCH, artifactLimits[kindSoftware])
	if err != nil {
		return none, fmt.Errorf("package download: %w", err)
	}
	if int64(len(data)) != man.Size {
		return none, errors.New("package size does not match the manifest")
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != man.SHA256 {
		return none, errors.New("package SHA-256 does not match the manifest")
	}
	if !key.Verify(data, psig) {
		return none, errors.New("package signature does not verify")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return none, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return none, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return none, err
	}
	return module.SoftwarePackage{Manifest: man, Path: path}, nil
}

// checkManifest verifies the manifest signature and that it describes the
// requested id on this platform with sane fields.
func checkManifest(key sigkey.PublicKey, id, goos, goarch string, body, sig []byte) (module.SoftwareManifest, error) {
	var man module.SoftwareManifest
	if !key.Verify(ManifestSigningBytes(body), sig) {
		return man, errors.New("manifest signature does not verify")
	}
	if err := json.Unmarshal(body, &man); err != nil {
		return man, fmt.Errorf("manifest: %w", err)
	}
	switch {
	case man.ID != id:
		return man, errors.New("manifest is for a different software id")
	case man.Platform != goos:
		return man, fmt.Errorf("manifest is for platform %q", man.Platform)
	case man.Arch != "" && man.Arch != goarch:
		return man, fmt.Errorf("manifest is for architecture %q", man.Arch)
	case !softwareFormats[man.Format]:
		return man, fmt.Errorf("unknown package format %q", man.Format)
	case !hexSHA256Re.MatchString(man.SHA256):
		return man, errors.New("manifest SHA-256 is not 64 lower-case hex digits")
	case man.Size <= 0 || man.Size > artifactLimits[kindSoftware]:
		return man, errors.New("manifest size is outside the package limit")
	}
	return man, nil
}

// fileMatches reports whether a previously verified package is still intact.
func fileMatches(path string, man module.SoftwareManifest) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() != man.Size {
		return false
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == man.SHA256
}
