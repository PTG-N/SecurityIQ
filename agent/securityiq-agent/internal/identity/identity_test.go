package identity

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLoadCreatesThenReloadsSameIdentity(t *testing.T) {
	dir := t.TempDir()
	a, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a.DeviceID != b.DeviceID || string(a.Sign([]byte("x"))) != string(b.Sign([]byte("x"))) {
		t.Fatal("identity changed across reloads")
	}
	st, _ := os.Stat(filepath.Join(dir, "identity.json"))
	// On Windows the key is sealed with DPAPI and the state root is ACL'd by
	// the installer; Unix permission bits do not apply.
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("identity file mode %v", st.Mode().Perm())
	}
	if protector != nil && (a.ProtectedKey == "" || a.PrivateKey != "") {
		t.Fatal("key not sealed on a platform with a protector")
	}
}

func TestLoadRejectsMismatchedKey(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	if _, err := Load(dirA); err != nil {
		t.Fatal(err)
	}
	b, _ := Load(dirB)
	// Splice B's key material into A's identity record.
	raw, _ := os.ReadFile(filepath.Join(dirA, "identity.json"))
	var rec map[string]interface{}
	_ = json.Unmarshal(raw, &rec)
	rec["private_key"], rec["protected_key"] = b.PrivateKey, b.ProtectedKey
	spliced, _ := json.Marshal(rec)
	_ = os.WriteFile(filepath.Join(dirA, "identity.json"), spliced, 0o600)
	if _, err := Load(dirA); err == nil {
		t.Fatal("loaded an identity whose key does not match its device id")
	}
}
