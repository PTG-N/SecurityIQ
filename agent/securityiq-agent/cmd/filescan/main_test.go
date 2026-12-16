package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/modules/prevent"
)

func write(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScanWithSignedSets(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	bad := []byte("filescan-blocklisted-sample")
	sum := sha256.Sum256(bad)
	hp, _ := json.Marshal(prevent.HashSetPayload{Block: []prevent.HashEntry{{SHA256: hex.EncodeToString(sum[:]), Name: "Test.Block"}}})
	hs, err := prevent.SignArtefact(priv, prevent.KindHashSet, "h-1", time.Now(), hp)
	if err != nil {
		t.Fatal(err)
	}
	rule := "rule SIQ_Filescan_Marker { meta: severity = \"high\" strings: $a = \"SIQ-FILESCAN-MARKER\" condition: $a }"
	ys, err := prevent.SignArtefact(priv, prevent.KindYaraSet, "y-1", time.Now(), []byte(rule))
	if err != nil {
		t.Fatal(err)
	}
	h := write(t, dir, "hash.json", hs)
	y := write(t, dir, "yara.json", ys)
	f1 := write(t, dir, "a.bin", bad)
	f2 := write(t, dir, "b.txt", []byte("xx SIQ-FILESCAN-MARKER xx"))
	f3 := write(t, dir, "c.txt", []byte("nothing here"))
	var buf bytes.Buffer
	key := base64.StdEncoding.EncodeToString(pub)
	if code := run([]string{"-hash-set", h, "-yara-set", y, "-key", key, "--", f1, f2, f3}, &buf); code != 0 {
		t.Fatalf("exit %d: %s", code, buf.String())
	}
	var out Output
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Versions) != 2 || len(out.Results) != 3 {
		t.Fatalf("out = %+v", out)
	}
	want := []prevent.Verdict{prevent.VerdictMalicious, prevent.VerdictMalicious, prevent.VerdictClean}
	for i, r := range out.Results {
		if r.Verdict != want[i] {
			t.Errorf("%s: verdict %s, want %s (%+v)", r.Path, r.Verdict, want[i], r)
		}
	}
	// A wrong publisher key refuses the whole run.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	buf.Reset()
	if code := run([]string{"-hash-set", h, "-key", base64.StdEncoding.EncodeToString(other), "--", f1}, &buf); code == 0 {
		t.Fatal("accepted a set signed by another key")
	}
}

func TestRefusesWithoutSets(t *testing.T) {
	var buf bytes.Buffer
	if code := run([]string{"--", "/etc/hostname"}, &buf); code == 0 {
		t.Fatal("scanned with no rule set")
	}
	var out Output
	_ = json.Unmarshal(buf.Bytes(), &out)
	if out.Error == "" || len(out.Results) != 0 {
		t.Fatalf("out = %+v", out)
	}
}
