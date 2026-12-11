//go:build windows

package respond

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Automatic quarantine on Windows: the stored file gets the same protected
// DACL as QUARANTINE_FILE, a system file is refused, and a mapped-drive or
// UNC path never reaches the store (SR-04).
func TestQuarantineDetectedWindows(t *testing.T) {
	m, rt := setup(t, &fakeResponder{})
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "evil.exe")
	content := []byte("MZ pretend malware")
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatal(err)
	}
	id, err := m.QuarantineDetected(ctx, p, hexSHA(content), autoDetection())
	if err != nil {
		t.Fatal(err)
	}
	s, err := daclSDDL(m.store.binPath(id))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "D:P") || strings.Contains(s, ";;;WD)") || strings.Contains(s, ";;;BU)") {
		t.Fatalf("stored file DACL %s", s)
	}
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32", "ntdll.dll")
	if b, err := os.ReadFile(sys); err == nil {
		if _, err := m.QuarantineDetected(ctx, sys, hexSHA(b), autoDetection()); err == nil {
			t.Fatal("system file accepted")
		}
		if _, err := os.Stat(sys); err != nil {
			t.Fatal("system file moved")
		}
	}
	for _, bad := range []string{`\\server\share\evil.exe`, `\\?\C:\evil.exe`, `\??\C:\evil.exe`, `C:evil.exe`} {
		if _, err := m.QuarantineDetected(ctx, bad, hexSHA(content), autoDetection()); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	checkEvents(t, rt)
}
