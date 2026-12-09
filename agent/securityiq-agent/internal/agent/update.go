package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/rules"
)

// Artefact kinds as the proto enum names them.
const (
	kindAgentBinary    = "ARTIFACT_KIND_AGENT_BINARY"
	kindRuleBundle     = "ARTIFACT_KIND_RULE_BUNDLE"
	kindYaraSet        = "ARTIFACT_KIND_YARA_SET"
	kindPatchCatalogue = "ARTIFACT_KIND_PATCH_CATALOGUE"
	kindQueryCatalogue = "ARTIFACT_KIND_QUERY_CATALOGUE"
	kindHashSet        = "ARTIFACT_KIND_HASH_SET"
	// Software packages are fetched on demand by fetchSoftwarePackage,
	// never pushed through an UpdateNotice.
	kindSoftware = "ARTIFACT_KIND_SOFTWARE_PACKAGE"
)

var artifactLimits = map[string]int64{
	kindAgentBinary:    200 << 20,
	kindRuleBundle:     10 << 20,
	kindYaraSet:        50 << 20,
	kindPatchCatalogue: 20 << 20,
	kindQueryCatalogue: 5 << 20,
	kindHashSet:        50 << 20,
}

// DefaultMaxPackageBytes caps a software package (Config.MaxPackageBytes).
// Packages are streamed to disk and hashed, never held in memory.
const DefaultMaxPackageBytes int64 = 2 << 30

var versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)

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
	if wait := time.Until(n.NotBefore); wait > 0 {
		if wait > 24*time.Hour {
			report("failed", "not_before is more than 24 hours away")
			return
		}
		a.commandsRun.Add(1)
		go func() {
			defer a.commandsRun.Done()
			if sleepCtx(ctx, wait) {
				n.NotBefore = time.Time{}
				a.handleUpdate(ctx, n)
			}
		}()
		return
	}

	data, sig, err := a.client.FetchArtifact(ctx, n.Kind, n.Version, runtime.GOOS, runtime.GOARCH, limit)
	if err != nil {
		report("failed", "download: "+err.Error())
		return
	}
	sum := sha256.Sum256(data)
	if !bytes.Equal(sum[:], n.SHA256) {
		report("failed", "SHA-256 does not match the update notice")
		return
	}
	key, err := a.creds.commandKey()
	if err != nil || !key.Verify(data, sig) {
		report("failed", "artifact signature does not verify")
		return
	}
	if n.Kind == kindRuleBundle {
		if err := validateRuleBundle(data); err != nil {
			report("failed", err.Error())
			return
		}
	}
	if err := installArtifact(a.cfg.StateDir, n.Kind, n.Version, data, sig); err != nil {
		report("failed", "install: "+err.Error())
		return
	}
	switch n.Kind {
	case kindRuleBundle:
		report("applied", "")
	case kindAgentBinary:
		report("downloaded", "verified and staged; the service wrapper applies it")
	default:
		report("applied", "available to modules at "+ArtifactPath(a.cfg.StateDir, n.Kind))
	}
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

// installArtifact writes <kind>/<version> plus its signature, then atomically
// points <kind>/current at it. The previous version stays for rollback.
func installArtifact(stateDir, kind, version string, data, sig []byte) error {
	dir := filepath.Join(stateDir, "artifacts", kind)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	verPath := filepath.Join(dir, version)
	if err := os.WriteFile(verPath, data, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(verPath+".sig", sig, 0o600); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".current.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "current"))
}
