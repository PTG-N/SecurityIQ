//go:build unix

package respond

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRestoreRefusesSwappedParent is the security review's PoC for SR-03
// (docs/agent/reviews/poc/quarantine_restore_redirect_test.go) turned into
// a regression test: after the quarantine, the user replaces the file's
// folder with a symlink to a root-only directory. Restore must refuse and
// write nothing there.
func TestRestoreRefusesSwappedParent(t *testing.T) {
	base := t.TempDir()
	state := filepath.Join(base, "state")
	userDir := filepath.Join(base, "home", "bob", "dl")
	target := filepath.Join(base, "root-only")
	for _, d := range []string{state, userDir, target} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	evil := filepath.Join(userDir, "root")
	if err := os.WriteFile(evil, []byte("* * * * * id > /tmp/pwned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	q, err := newQuarantineStore(state, 0)
	if err != nil {
		t.Fatal(err)
	}
	item, err := q.Quarantine(evil, "", "cmd-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(userDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, userDir); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Restore(item.ID); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("restore through a swapped parent: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(target, "root")); !os.IsNotExist(err) {
		t.Fatalf("restore wrote into the link target (%v)", err)
	}
	// The stored copy is kept for a later, legitimate restore.
	if _, err := os.Stat(q.binPath(item.ID)); err != nil {
		t.Fatalf("stored copy lost: %v", err)
	}

	// A link higher up (grand-parent) is refused too.
	_ = os.Remove(userDir)
	bob := filepath.Join(base, "home", "bob")
	if err := os.Rename(bob, bob+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, bob); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Restore(item.ID); err == nil {
		t.Fatal("restore through a swapped grand-parent accepted")
	}
}

func TestQuarantineRefusesLinkedFolder(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(real, "x.bin")
	_ = os.WriteFile(f, []byte("payload"), 0o644)
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	q, _ := newQuarantineStore(filepath.Join(base, "state"), 0)
	if _, err := q.Quarantine(filepath.Join(link, "x.bin"), "", "c", nil); err == nil {
		t.Fatal("quarantine through a symlinked folder accepted")
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("file moved through a link")
	}
	// The final component being a link is refused as before.
	fl := filepath.Join(real, "fl")
	_ = os.Symlink(f, fl)
	if _, err := q.Quarantine(fl, "", "c", nil); err == nil {
		t.Fatal("symlink quarantined")
	}
}

func TestRestoreModeAndOwner(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "d")
	_ = os.MkdirAll(dir, 0o755)
	f := filepath.Join(dir, "tool")
	_ = os.WriteFile(f, []byte("#!/bin/sh\n"), 0o755)
	if err := os.Chmod(f, 0o4755); err != nil { // set-uid
		t.Fatal(err)
	}
	q, _ := newQuarantineStore(filepath.Join(base, "state"), 0)
	item, err := q.Quarantine(f, "", "c", nil)
	if err != nil {
		t.Fatal(err)
	}
	if item.OwnerUID == nil || *item.OwnerUID != os.Geteuid() || item.ParentID == "" {
		t.Fatalf("origin not recorded: %+v", item)
	}
	if _, err := q.Restore(item.ID); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(f)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSetuid != 0 || st.Mode().Perm() != 0o755 {
		t.Fatalf("restored mode %v, want 0755 without set-uid", st.Mode())
	}

	// A record naming another owner cannot be restored without root.
	if os.Geteuid() != 0 {
		item, err := q.Quarantine(f, "", "c", nil)
		if err != nil {
			t.Fatal(err)
		}
		other := os.Geteuid() + 1
		item.OwnerUID = &other
		b, _ := json.Marshal(item)
		_ = os.WriteFile(q.metaPath(item.ID), b, 0o600)
		if _, err := q.Restore(item.ID); err == nil {
			t.Fatal("restored with an owner the agent cannot set")
		}
	}
}

// TestNetworkPathsRefused: SR-04 on the quarantine store, on every OS.
func TestNetworkPathsRefused(t *testing.T) {
	q, _ := newQuarantineStore(t.TempDir(), 0)
	for _, p := range []string{`\\attacker\share\x.exe`, `//attacker/share/x`, `\\?\UNC\a\b\c`, `\\.\pipe\x`, `/tmp/../etc/passwd`} {
		if _, err := q.Quarantine(p, "", "c", nil); err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%q: %v", p, err)
		}
	}
	// A tampered record cannot steer restore to a network path either.
	item := QuarantineItem{ID: "q000000000000000000000001", OriginalPath: `//attacker/share/x`, SHA256: strings.Repeat("0", 64)}
	b, _ := json.Marshal(item)
	_ = os.WriteFile(q.metaPath(item.ID), b, 0o600)
	if _, err := q.Restore(item.ID); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("restore to a network path: %v", err)
	}
}
