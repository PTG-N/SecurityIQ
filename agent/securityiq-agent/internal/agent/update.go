package agent

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"strings"
	"time"

	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/rules"
	"github.com/securityiq/agent/internal/sigkey"
)

// Artefact kinds as the proto enum names them.
const (
	kindAgentBinary    = "ARTIFACT_KIND_AGENT_BINARY"
	kindRuleBundle     = "ARTIFACT_KIND_RULE_BUNDLE"
	kindYaraSet        = "ARTIFACT_KIND_YARA_SET"
	kindPatchCatalogue = "ARTIFACT_KIND_PATCH_CATALOGUE"
	kindQueryCatalogue = "ARTIFACT_KIND_QUERY_CATALOGUE"
	kindHashSet        = "ARTIFACT_KIND_HASH_SET"
	kindWebCategories  = "ARTIFACT_KIND_WEB_CATEGORIES"
	kindIndicatorSet   = "ARTIFACT_KIND_INDICATOR_SET"
	kindDetectionRules = "ARTIFACT_KIND_DETECTION_RULES"
	// Software packages are fetched on demand by fetchSoftwarePackage,
	// never pushed through an UpdateNotice.
	kindSoftware = "ARTIFACT_KIND_SOFTWARE_PACKAGE"
)

// artifactLimits caps each pushed kind. Downloads are streamed to disk and
// hashed, so these bound disk use; only module-readable kinds (at most
// 50 MB) are ever read into memory.
var artifactLimits = map[string]int64{
	kindAgentBinary:    200 << 20,
	kindRuleBundle:     10 << 20,
	kindYaraSet:        50 << 20,
	kindPatchCatalogue: 20 << 20,
	kindQueryCatalogue: 5 << 20,
	kindHashSet:        50 << 20,
	kindWebCategories:  50 << 20,
	kindIndicatorSet:   48 << 20,
	kindDetectionRules: 4 << 20,
}

// DefaultMaxPackageBytes caps a software package (Config.MaxPackageBytes).
// Packages are streamed to disk and hashed, never held in memory.
const DefaultMaxPackageBytes int64 = 2 << 30

var versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)

// ArtifactSigningDomain separates artefact signatures from command, policy
// and manifest signatures (security review SR-07).
const ArtifactSigningDomain = "securityiq-artifact-v1"

// ArtifactSigningBytes is what the command key signs for a pushed artefact
// (every kind except software manifests, which have their own domain, and
// software packages, which their manifest binds). Length-prefixed fields,
// `<decimal byte length>:<bytes>\n`, in this order: the domain, the kind
// enum name, the version, the platform ("" = any), the arch ("" = any) and
// the lowercase hex SHA-256 of the body. docs/agent/WIRE.md has a golden
// vector.
func ArtifactSigningBytes(kind, version, platform, arch string, sum []byte) []byte {
	var b strings.Builder
	for _, f := range []string{ArtifactSigningDomain, kind, version, platform, arch, hex.EncodeToString(sum)} {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// verifyArtifactSignature accepts a signature made for this device's
// platform and arch, or for "any" in either field. It returns the signature
// in the form to store: canonical (low S, sigkey.PublicKey.Canonical) when
// key is the agent's key ring.
func verifyArtifactSignature(key sigkey.Verifier, kind, version string, sum, sig []byte) ([]byte, bool) {
	if !sigkey.Usable(key) || len(sig) == 0 {
		return nil, false
	}
	for _, p := range []string{runtime.GOOS, ""} {
		for _, a := range []string{runtime.GOARCH, ""} {
			msg := ArtifactSigningBytes(kind, version, p, a, sum)
			if ring, ok := key.(*commandKeys); ok {
				if c, ok := ring.verify(msg, sig); ok {
					return c, true
				}
				continue
			}
			if key.Verify(msg, sig) {
				return append([]byte(nil), sig...), true
			}
		}
	}
	return nil, false
}

// signedByCurrentKey reports whether the stored signature of an installed
// version verifies with the current command key alone. After a key
// rotation, a version signed only by the old key is re-fetched for its new
// signature (same bytes) so it still verifies after the grace period.
func (a *Agent) signedByCurrentKey(kind, version string, sum []byte) bool {
	sig, err := readLimited(filepath.Join(a.cfg.StateDir, "artifacts", kind, version+".sig"), 1024)
	return err == nil && a.currentKeySigned(kind, version, sum, sig)
}

// currentKeySigned reports whether sig is an artefact signature by the
// current command key alone.
func (a *Agent) currentKeySigned(kind, version string, sum, sig []byte) bool {
	for _, p := range []string{runtime.GOOS, ""} {
		for _, ar := range []string{runtime.GOARCH, ""} {
			if a.keys.verifyCurrent(ArtifactSigningBytes(kind, version, p, ar, sum), sig) {
				return true
			}
		}
	}
	return false
}

// ---- rollback protection --------------------------------------------------

// parseArtifactVersion accepts dotted numeric versions ("2026.12.09.1",
// "1.4.0", "7"): the only scheme whose order is unambiguous. Pushed
// artefacts must use it so a downgrade can always be detected.
func parseArtifactVersion(v string) ([]uint64, bool) {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) == 0 || len(parts) > 8 {
		return nil, false
	}
	out := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" || len(p) > 18 {
			return nil, false
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// compareArtifactVersions returns -1, 0 or 1; missing parts count as 0.
func compareArtifactVersions(a, b []uint64) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y uint64
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

const highestFile = ".highest"

// highestArtifactVersion is the highest version of kind ever installed: the
// recorded high-water mark, or any version file still present.
func highestArtifactVersion(stateDir, kind string) (string, []uint64) {
	dir := filepath.Join(stateDir, "artifacts", kind)
	best, bestV := "", []uint64(nil)
	consider := func(name string) {
		if v, ok := parseArtifactVersion(name); ok && (bestV == nil || compareArtifactVersions(v, bestV) > 0) {
			best, bestV = name, v
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dir, highestFile)); err == nil {
		consider(strings.TrimSpace(string(raw)))
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			n := e.Name()
			if e.Type().IsRegular() && !strings.HasPrefix(n, ".") && n != "current" && !strings.HasSuffix(n, ".sig") {
				consider(n)
			}
		}
	}
	return best, bestV
}

// errSameVersion means the notice names the version already installed.
var errSameVersion = errors.New("version already installed")

// checkNewer refuses a version that is not newer than the highest installed
// one of its kind (SR-07 rollback protection).
func checkNewer(stateDir, kind, version string) error {
	v, ok := parseArtifactVersion(version)
	if !ok {
		return fmt.Errorf("version %q is not dotted numeric (e.g. 2026.12.09.1); refused, a downgrade could not be detected", version)
	}
	best, bestV := highestArtifactVersion(stateDir, kind)
	if bestV == nil {
		return nil
	}
	switch compareArtifactVersions(v, bestV) {
	case 1:
		return nil
	case 0:
		return errSameVersion
	default:
		return fmt.Errorf("version %s is older than installed %s; refusing a downgrade", version, best)
	}
}

// ---- update handling ------------------------------------------------------

// ArtifactPath is where the current artefact of a kind lives. Only this file
// writes it. Modules do not read it directly: they call
// module.VerifiedArtefacts, which re-verifies the bytes (artefacts.go).
func ArtifactPath(stateDir, kind string) string {
	return filepath.Join(stateDir, "artifacts", kind, "current")
}

// handleUpdate downloads, verifies and stages an artefact. Rule bundles are
// applied immediately (the posture module reads ArtifactPath on every
// sweep). Agent binaries are staged for the installer/service wrapper, which
// the release lane owns; the status says so honestly.
func (a *Agent) handleUpdate(ctx context.Context, n controlplane.UpdateNotice) {
	report := func(state, detail string) {
		a.mu.Lock()
		a.updates = append(a.updates, controlplane.UpdateStatus{Kind: n.Kind, Version: n.Version, State: state, Detail: detail})
		a.mu.Unlock()
	}
	limit, known := artifactLimits[n.Kind]
	if n.Kind == kindSoftware {
		report("failed", "software packages are fetched on demand by INSTALL_SOFTWARE, not pushed")
		return
	}
	if !known {
		report("failed", "unknown artifact kind")
		return
	}
	if !versionRe.MatchString(n.Version) {
		report("failed", "invalid version string")
		return
	}
	if len(n.SHA256) != sha256.Size {
		report("failed", "update notice carries no SHA-256")
		return
	}
	resign := false
	if err := checkNewer(a.cfg.StateDir, n.Kind, n.Version); err != nil {
		if !errors.Is(err, errSameVersion) {
			report("failed", err.Error())
			return
		}
		sum, ferr := fileSHA256(ArtifactPath(a.cfg.StateDir, n.Kind))
		if ferr != nil || !bytes.Equal(sum, n.SHA256) {
			report("failed", "version "+n.Version+" is already installed with different content; refused")
			return
		}
		if a.signedByCurrentKey(n.Kind, n.Version, sum) {
			report("applied", "already installed")
			return
		}
		resign = true // same bytes; fetch the signature made by the current key
	}
	if wait := time.Until(n.NotBefore); wait > 0 {
		if wait > 24*time.Hour {
			report("failed", "not_before is more than 24 hours away")
			return
		}
		a.deferUpdate(ctx, n, wait)
		return
	}

	if !a.keys.Valid() {
		report("failed", "no command key: device is not enrolled")
		return
	}
	tmp, sum, sig, err := a.download(ctx, n.Kind, n.Version, limit)
	if err != nil {
		report("failed", "download: "+err.Error())
		return
	}
	defer os.Remove(tmp) // a no-op once installed (renamed)
	if !bytes.Equal(sum, n.SHA256) {
		report("failed", "SHA-256 does not match the update notice")
		return
	}
	sig, ok := verifyArtifactSignature(a.keys, n.Kind, n.Version, sum, sig)
	if !ok {
		report("failed", "artifact signature does not verify")
		return
	}
	if resign {
		if !a.currentKeySigned(n.Kind, n.Version, sum, sig) {
			report("applied", "already installed (the server sent no signature by the current command key)")
			return
		}
		sigPath := filepath.Join(a.cfg.StateDir, "artifacts", n.Kind, n.Version+".sig")
		a.artMu.Lock()
		err := writeFileAtomic(sigPath, sig)
		a.artMu.Unlock()
		if err != nil {
			report("failed", "storing the new signature: "+err.Error())
			return
		}
		report("applied", "already installed; signature by the current command key stored")
		return
	}
	if n.Kind == kindRuleBundle {
		data, err := readLimited(tmp, limit)
		if err == nil {
			err = validateRuleBundle(data)
		}
		if err != nil {
			report("failed", err.Error())
			return
		}
	}
	a.artMu.Lock()
	err = installArtifactFile(a.cfg.StateDir, n.Kind, n.Version, tmp, sig)
	a.artMu.Unlock()
	if err != nil {
		report("failed", "install: "+err.Error())
		return
	}
	switch n.Kind {
	case kindRuleBundle:
		report("applied", "")
	case kindAgentBinary:
		report("downloaded", "verified and staged; the service wrapper applies it")
	default:
		report("applied", "available to modules through module.VerifiedArtefacts")
	}
	if moduleReadable[n.Kind] {
		// Modules that watch for new artefacts re-read now (module.ArtefactWatcher).
		a.registry.ArtefactInstalled(n.Kind, n.Version)
	}
}

// deferUpdate waits for not_before. At most one notice per kind waits: a
// newer notice for the same kind replaces the waiting one (SR-19).
func (a *Agent) deferUpdate(ctx context.Context, n controlplane.UpdateNotice, wait time.Duration) {
	wctx, cancel := context.WithCancel(ctx)
	me := &pendingUpdate{cancel: cancel}
	a.mu.Lock()
	if a.pendingUpdates == nil {
		a.pendingUpdates = map[string]*pendingUpdate{}
	}
	if prev := a.pendingUpdates[n.Kind]; prev != nil {
		prev.cancel()
	}
	a.pendingUpdates[n.Kind] = me
	a.mu.Unlock()
	a.commandsRun.Add(1)
	go func() {
		defer a.commandsRun.Done()
		defer cancel()
		ok := sleepCtx(wctx, wait)
		a.mu.Lock()
		if a.pendingUpdates[n.Kind] == me {
			delete(a.pendingUpdates, n.Kind)
		}
		a.mu.Unlock()
		if ok {
			n.NotBefore = time.Time{}
			a.handleUpdate(ctx, n)
		}
	}()
}

type pendingUpdate struct{ cancel context.CancelFunc }

// download streams an artefact into a private temporary file in its kind's
// directory while hashing it; memory use does not depend on its size.
func (a *Agent) download(ctx context.Context, kind, version string, limit int64) (path string, sum, sig []byte, err error) {
	dir := filepath.Join(a.cfg.StateDir, "artifacts", kind)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, nil, err
	}
	f, err := createTemp(dir, ".download-")
	if err != nil {
		return "", nil, nil, err
	}
	path = f.Name()
	h := sha256.New()
	_, sig, err = a.client.FetchArtifactTo(ctx, kind, version, runtime.GOOS, runtime.GOARCH, io.MultiWriter(f, h), limit)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return "", nil, nil, err
	}
	return path, h.Sum(nil), sig, nil
}

func validateRuleBundle(data []byte) error {
	var b rules.Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return fmt.Errorf("rule bundle is not valid JSON: %w", err)
	}
	if len(b.Rules) == 0 {
		return fmt.Errorf("rule bundle contains no rules")
	}
	return nil
}

// installArtifactFile moves a verified download to <kind>/<version>, writes
// its signature, records the high-water mark, then atomically replaces
// <kind>/current with a copy. Earlier versions stay for reference; they can
// never be installed again (checkNewer).
func installArtifactFile(stateDir, kind, version, tmp string, sig []byte) error {
	dir := filepath.Join(stateDir, "artifacts", kind)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	verPath := filepath.Join(dir, version)
	if err := os.Rename(tmp, verPath); err != nil {
		return err
	}
	if err := os.WriteFile(verPath+".sig", sig, 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, highestFile), []byte(version+"\n")); err != nil {
		return err
	}
	src, err := os.Open(verPath)
	if err != nil {
		return err
	}
	defer src.Close()
	cur, err := createTemp(dir, ".current-")
	if err != nil {
		return err
	}
	if _, err := io.Copy(cur, src); err != nil {
		cur.Close()
		os.Remove(cur.Name())
		return err
	}
	if err := cur.Close(); err != nil {
		os.Remove(cur.Name())
		return err
	}
	return os.Rename(cur.Name(), filepath.Join(dir, "current"))
}

// installArtifact installs in-memory bytes (tests and small kinds).
func installArtifact(stateDir, kind, version string, data, sig []byte) error {
	dir := filepath.Join(stateDir, "artifacts", kind)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := createTemp(dir, ".download-")
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return err
	}
	return installArtifactFile(stateDir, kind, version, f.Name(), sig)
}

// createTemp makes a 0600 file with a random name in dir.
func createTemp(dir, prefix string) (*os.File, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return os.OpenFile(filepath.Join(dir, prefix+hex.EncodeToString(b[:])), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func writeFileAtomic(path string, data []byte) error {
	f, err := createTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return err
	}
	return os.Rename(f.Name(), path)
}

// fileSHA256 streams a file through SHA-256.
func fileSHA256(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}
