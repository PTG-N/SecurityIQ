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
//   - ARTIFACT_KIND_SOFTWARE_PACKAGE: the package bytes, streamed to disk
//     and accepted only if they match the signed manifest's SHA-256 and
//     size. The manifest signature binds the hash, so the package needs no
//     signature of its own (it may be several GB; Ed25519 cannot be
//     verified without the whole message in memory).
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
	if !a.keys.Valid() {
		return none, errors.New("no command key: device is not enrolled")
	}
	a.swMu.Lock()
	defer a.swMu.Unlock()

	body, sig, err := a.client.FetchArtifact(ctx, kindSoftwareManifest, id, runtime.GOOS, runtime.GOARCH, maxManifestBytes)
	if err != nil {
		return none, fmt.Errorf("manifest download: %w", err)
	}
	man, err := checkManifest(a.keys, id, runtime.GOOS, runtime.GOARCH, body, sig, a.cfg.MaxPackageBytes)
	if err != nil {
		return none, err
	}

	dir := filepath.Join(a.cfg.StateDir, "artifacts", kindSoftware, id)
	path := filepath.Join(dir, "package."+man.Format)
	if fileMatches(path, man) {
		return module.SoftwarePackage{Manifest: man, Path: path}, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return none, err
	}
	if err := a.downloadPackage(ctx, id, dir, path, man); err != nil {
		return none, err
	}
	return module.SoftwarePackage{Manifest: man, Path: path}, nil
}

// downloadPackage streams the package bytes into a 0600 temporary file in
// dir while hashing them, and renames it to path only when size and SHA-256
// match the verified manifest. Memory use does not depend on the package
// size. The manifest signature binds the hash, so the package's own raw
// signature is not needed and not checked (WIRE.md "Software packages").
func (a *Agent) downloadPackage(ctx context.Context, id, dir, path string, man module.SoftwareManifest) (err error) {
	f, err := os.CreateTemp(dir, ".package-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if f != nil {
			f.Close()
		}
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		return err
	}
	h := sha256.New()
	// At most man.Size bytes are written: a longer body fails at once.
	n, _, err := a.client.FetchArtifactTo(ctx, kindSoftware, id, runtime.GOOS, runtime.GOARCH, io.MultiWriter(f, h), man.Size)
	if err != nil {
		return fmt.Errorf("package download: %w", err)
	}
	if n != man.Size {
		return errors.New("package size does not match the manifest")
	}
	if hex.EncodeToString(h.Sum(nil)) != man.SHA256 {
		return errors.New("package SHA-256 does not match the manifest")
	}
	if err = f.Sync(); err != nil {
		return err
	}
	err = f.Close()
	f = nil
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}

// checkManifest verifies the manifest signature and that it describes the
// requested id on this platform with sane fields.
func checkManifest(key sigkey.Verifier, id, goos, goarch string, body, sig []byte, maxSize int64) (module.SoftwareManifest, error) {
	var man module.SoftwareManifest
	if !sigkey.Usable(key) || !key.Verify(ManifestSigningBytes(body), sig) {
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
	case man.Size <= 0 || man.Size > maxSize:
		return man, fmt.Errorf("manifest size %d is outside the package limit of %d bytes", man.Size, maxSize)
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
