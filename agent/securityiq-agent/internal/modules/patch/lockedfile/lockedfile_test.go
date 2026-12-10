package lockedfile

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenHashAndRead(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.bin")
	body := []byte("package bytes")
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sum := sha256.Sum256(body)
	for i := 0; i < 2; i++ { // twice: the hash rewinds
		got, err := f.SHA256(1 << 20)
		if err != nil || got != hex.EncodeToString(sum[:]) {
			t.Fatalf("hash %q %v", got, err)
		}
	}
	if _, err := f.SHA256(3); err == nil {
		t.Fatal("limit not enforced")
	}
	if b, err := f.ReadAll(1 << 20); err != nil || string(b) != string(body) {
		t.Fatalf("read %q %v", b, err)
	}
	if n, err := f.Size(); err != nil || n != int64(len(body)) {
		t.Fatalf("size %d %v", n, err)
	}
	if !filepath.IsAbs(f.Path()) {
		t.Fatalf("path %q", f.Path())
	}
}

func TestOpenRefusesLinksAndDirectories(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(dir); err == nil {
		t.Fatal("directory accepted")
	}
	if runtime.GOOS == "windows" {
		return // symlinks need a privilege there; covered by the VM guide
	}
	target := filepath.Join(dir, "t")
	_ = os.WriteFile(target, []byte("x"), 0o600)
	link := filepath.Join(dir, "l")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	if _, err := Open(link); err == nil {
		t.Fatal("symlink followed")
	}
}
