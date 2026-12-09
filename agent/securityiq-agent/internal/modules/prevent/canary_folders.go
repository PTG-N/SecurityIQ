package prevent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Canary folders (decision 2, docs/agent/decisions/2026-12-09-decisions-1-4-8-9.md).
//
// Canaries live only in agent-owned folders, never in users' own folders:
//
//   - Windows: `<drive>:\$SecurityIQ-Canary\` on every fixed drive, with the
//     hidden and system attributes set;
//   - Linux and macOS: /var/lib/securityiq/canary;
//   - plus, on every OS, one folder inside each extra root listed in policy
//     (canaries.extra_roots, e.g. a data volume): `<root>\$SecurityIQ-Canary`
//     on Windows, `<root>/.securityiq-canary` elsewhere.
//
// Each folder holds an owner marker file. The agent only ever uses, fills
// or removes a folder that carries the marker, or that it creates, or that
// is empty; anything else at that path is left alone and reported.

const (
	// CanaryFolderName is the Windows per-drive canary folder name.
	CanaryFolderName = "$SecurityIQ-Canary"
	// CanaryFolderUnix is the fixed canary folder on Linux and macOS.
	CanaryFolderUnix = "/var/lib/securityiq/canary"
	// canaryFolderNameUnix is the folder created inside an extra root on
	// Linux and macOS.
	canaryFolderNameUnix = ".securityiq-canary"
	// CanaryOwnerFile marks a folder as created and owned by the agent.
	CanaryOwnerFile = ".securityiq-canary-owner"
	ownerText       = "This folder belongs to the SecurityIQ endpoint agent. It holds ransomware decoy files, not user data. The agent creates and removes it.\n"
)

// platformCanaryFolders returns the default canary folders for this host.
// It is a variable so tests can point it at temporary roots.
var platformCanaryFolders = defaultCanaryFolders

// CanaryFolderIn returns the agent-owned canary folder for an extra root.
func CanaryFolderIn(root string) string { return canaryFolderIn(root) }

// active is the set of canary folders the running prevent module manages,
// shared with the inventory module through AgentCanaryFolders.
var active struct {
	mu   sync.Mutex
	set  bool
	dirs []string
}

func setActiveCanaryFolders(dirs []string) {
	active.mu.Lock()
	defer active.mu.Unlock()
	active.set = true
	active.dirs = append([]string(nil), dirs...)
	sort.Strings(active.dirs)
}

// AgentCanaryFolders lists the agent-owned canary folders on this device, so
// that other modules (inventory) can report them as agent data, never as
// user data. Before the prevent module has applied a policy it falls back
// to the default folders that carry the owner marker.
func AgentCanaryFolders() []string {
	active.mu.Lock()
	if active.set {
		out := append([]string(nil), active.dirs...)
		active.mu.Unlock()
		return out
	}
	active.mu.Unlock()
	var out []string
	for _, d := range platformCanaryFolders() {
		if isOwnedCanaryFolder(d) {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

func isOwnedCanaryFolder(dir string) bool {
	if localAbs(dir) != nil {
		return false // never probe a network or device path (SR-04)
	}
	fi, err := os.Lstat(filepath.Join(dir, CanaryOwnerFile))
	return err == nil && fi.Mode().IsRegular()
}

// ensureCanaryFolder creates dir (and its parents) if missing, adopts it if
// it exists empty and is owned by the system, and refuses a folder the
// agent does not own: a non-empty folder without the owner marker, or any
// folder owned by a user or writable by others (SR-14).
func ensureCanaryFolder(dir string) error {
	if err := localAbs(dir); err != nil {
		return err
	}
	if !driveIsFixed(dir) {
		return fmt.Errorf("%s is not on a local fixed drive; not using it", dir)
	}
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o755); err != nil { // whatever the umask
			return err
		}
	case err != nil:
		return err
	case !fi.IsDir():
		return fmt.Errorf("%s exists and is not a directory; not using it", dir)
	case !isOwnedCanaryFolder(dir):
		empty, err := dirEmpty(dir)
		if err != nil {
			return err
		}
		if !empty {
			return fmt.Errorf("%s exists, is not empty and is not agent-owned; not using it", dir)
		}
	}
	// Whether created now (MkdirAll succeeds on a folder that appeared in
	// the meantime) or found, the folder must belong to the system, and is
	// then locked down before anything is written into it (SR-14).
	if err := checkCanaryFolderOwner(dir); err != nil {
		return err
	}
	if err := protectCanaryFolder(dir); err != nil {
		return err
	}
	if !isOwnedCanaryFolder(dir) {
		if err := os.WriteFile(filepath.Join(dir, CanaryOwnerFile), []byte(ownerText), 0o644); err != nil {
			return err
		}
	}
	return hideCanaryFolder(dir)
}

func dirEmpty(dir string) (bool, error) {
	f, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer f.Close()
	_, err = f.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		return true, nil
	}
	return false, err
}

// removeCanaryFolder removes the owner marker and the folder, but only if the
// folder is agent-owned and nothing else is left in it (canaries must have
// been retired first; a tampered canary stays as evidence).
func removeCanaryFolder(dir string) error {
	if !isOwnedCanaryFolder(dir) {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var others []string
	for _, e := range ents {
		if e.Name() != CanaryOwnerFile {
			others = append(others, e.Name())
		}
	}
	if len(others) > 0 {
		return fmt.Errorf("%s still holds %s; left in place", dir, strings.Join(others, ", "))
	}
	if err := os.Remove(filepath.Join(dir, CanaryOwnerFile)); err != nil {
		return err
	}
	return os.Remove(dir)
}

// canaryFolders returns the folders policy p asks for, de-duplicated.
func canaryFolders(p *Policy) []string {
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		d = filepath.Clean(d)
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	for _, d := range platformCanaryFolders() {
		add(d)
	}
	for _, r := range p.Canaries.ExtraRoots {
		add(CanaryFolderIn(r))
	}
	return out
}
