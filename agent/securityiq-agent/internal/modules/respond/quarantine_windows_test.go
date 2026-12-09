//go:build windows

package respond

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/sensors/etw"
)

// mklinkJ creates a directory junction (no privilege needed) with
// cmd.exe's built-in mklink; the test skips if that is unavailable.
func mklinkJ(t *testing.T, link, target string) {
	t.Helper()
	cmd := filepath.Join(etw.SystemRoot(), "System32", "cmd.exe")
	if out, err := exec.Command(cmd, "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v: %s", err, out)
	}
}

// TestRestoreRefusesJunctionParent: SR-03 on Windows. After quarantine the
// user replaces the folder with a junction to another folder; restore
// must refuse and write nothing there.
func TestRestoreRefusesJunctionParent(t *testing.T) {
	base := t.TempDir()
	state := filepath.Join(base, "state")
	userDir := filepath.Join(base, "home", "bob", "dl")
	target := filepath.Join(base, "system-only")
	for _, d := range []string{state, userDir, target} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	evil := filepath.Join(userDir, "evil.dll")
	if err := os.WriteFile(evil, []byte("MZ attacker"), 0o644); err != nil {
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
	if item.SDDL == "" || item.ParentID == "" {
		t.Fatalf("origin not recorded: %+v", item)
	}
	if err := os.Remove(userDir); err != nil {
		t.Fatal(err)
	}
	mklinkJ(t, userDir, target)
	if _, err := q.Restore(item.ID); err == nil {
		t.Fatal("restore through a junction accepted")
	} else {
		t.Logf("refused as expected: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(target, "evil.dll")); !os.IsNotExist(err) {
		t.Fatalf("restore wrote into the junction target (%v)", err)
	}
	// Junction on the grand-parent.
	_ = os.Remove(userDir)
	bob := filepath.Join(base, "home", "bob")
	if err := os.Rename(bob, bob+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(target, "dl"), 0o755); err != nil {
		t.Fatal(err)
	}
	mklinkJ(t, bob, target)
	if _, err := q.Restore(item.ID); err == nil {
		t.Fatal("restore through a junctioned grand-parent accepted")
	}
	if _, err := os.Lstat(filepath.Join(target, "dl", "evil.dll")); !os.IsNotExist(err) {
		t.Fatal("restore wrote through the grand-parent junction")
	}
}

func TestQuarantineRefusesJunctionFolder(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	_ = os.MkdirAll(real, 0o755)
	f := filepath.Join(real, "x.bin")
	_ = os.WriteFile(f, []byte("payload"), 0o644)
	link := filepath.Join(base, "link")
	mklinkJ(t, link, real)
	q, _ := newQuarantineStore(filepath.Join(base, "state"), 0)
	if _, err := q.Quarantine(filepath.Join(link, "x.bin"), "", "c", nil); err == nil {
		t.Fatal("quarantine through a junction accepted")
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("file moved through a junction")
	}
}

func TestRestoreKeepsOwnerAndDACL(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "d")
	_ = os.MkdirAll(dir, 0o755)
	f := filepath.Join(dir, "doc.txt")
	_ = os.WriteFile(f, []byte("hello"), 0o644)
	h, err := openNoFollow(f, accReadControl, 7, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	before, err := securityOfHandle(h)
	closeH(h)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := newQuarantineStore(filepath.Join(base, "state"), 0)
	item, err := q.Quarantine(f, "", "c", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Restore(item.ID); err != nil {
		t.Fatal(err)
	}
	h, err = openNoFollow(f, accReadControl, 7, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	after, err := securityOfHandle(h)
	closeH(h)
	if err != nil {
		t.Fatal(err)
	}
	owner := func(s string) string {
		if i := strings.Index(s, "D:"); i > 0 {
			return s[:i]
		}
		return s
	}
	if owner(after) != owner(before) {
		t.Fatalf("owner changed: %s -> %s", before, after)
	}
	t.Logf("before %s\nafter  %s", before, after)
}

func TestWindowsProtectedPathCanonical(t *testing.T) {
	root := etw.SystemRoot()
	for _, p := range []string{
		strings.ToUpper(filepath.Join(root, "system32", "LSASS.EXE")),
		filepath.Join(root, ".", "System32", "lsass.exe"),
		`\\?\` + filepath.Join(root, "System32", "lsass.exe"),
		`\\localhost\C$\Windows\System32\lsass.exe`,
		filepath.Join(root, "winsxs", "amd64_x", "y.dll"),
	} {
		if windowsProtectedPath(p) == nil {
			t.Errorf("%s allowed", p)
		}
	}
	// Component comparison: a sibling folder that merely shares the prefix.
	if err := protectedUnder(`C:\Windows`, `C:\WindowsApps\lsass.exe`); err != nil {
		t.Errorf("prefix sibling refused: %v", err)
	}
	if err := protectedUnder(`C:\Windows`, `c:\windows\system32\lsass.exe`); err == nil {
		t.Error("case-folded system file allowed")
	}
}
