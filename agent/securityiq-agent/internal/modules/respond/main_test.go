package respond

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestMain points t.TempDir at the real temp path: on macOS $TMPDIR is under
// /var, a symbolic link to /private/var, and quarantine and restore rightly
// refuse a path with a linked component. Windows does not read TMPDIR.
func TestMain(m *testing.M) {
	if runtime.GOOS != "windows" {
		if real, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
			os.Setenv("TMPDIR", real)
		}
	}
	os.Exit(m.Run())
}
