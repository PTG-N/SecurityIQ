package agent

import (
	"context"
	"strconv"
	"time"

	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"github.com/securityiq/agent/internal/controlplane"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/securityiq/agent/internal/sigkey"
)

// Golden vectors shared with the control plane (docs/agent/WIRE.md,
// "Artefact signature"). If these change, every server signer must change.
func TestArtifactSigningBytesGolden(t *testing.T) {
	sum := sha256.Sum256([]byte(`{"id":"x"}`))
	cases := []struct{ kind, version, platform, arch, want string }{
		{"ARTIFACT_KIND_RULE_BUNDLE", "2026.12.09.1", "linux", "amd64",
			"22:securityiq-artifact-v1\n25:ARTIFACT_KIND_RULE_BUNDLE\n12:2026.12.09.1\n5:linux\n5:amd64\n" +
				"64:5e2b92cc57ce618dfbb54844a31775e4b95c6fb552ee6bf5a068133c12d2ad90\n"},
		{"ARTIFACT_KIND_QUERY_CATALOGUE", "7", "", "",
			"22:securityiq-artifact-v1\n29:ARTIFACT_KIND_QUERY_CATALOGUE\n1:7\n0:\n0:\n" +
				"64:5e2b92cc57ce618dfbb54844a31775e4b95c6fb552ee6bf5a068133c12d2ad90\n"},
	}
	// The control plane's own golden vector (wire/canonical.ts
	// GOLDEN_ARTIFACT, body {"rules":[]}), cross-checked byte for byte
	// against the TypeScript signer on 9 Dec 2026.
	rules := sha256.Sum256([]byte(`{"rules":[]}`))
	if got, want := string(ArtifactSigningBytes("ARTIFACT_KIND_RULE_BUNDLE", "2026.12.09.1", "linux", "amd64", rules[:])),
		"22:securityiq-artifact-v1\n25:ARTIFACT_KIND_RULE_BUNDLE\n12:2026.12.09.1\n5:linux\n5:amd64\n"+
			"64:da506c8a9c8a9f31aa00eaeef23d49764b9ace97158a1a0a7aa628e6d446b0fb\n"; got != want {
		t.Errorf("server golden vector:\n got %q\nwant %q", got, want)
	}
	for _, c := range cases {
		if got := string(ArtifactSigningBytes(c.kind, c.version, c.platform, c.arch, sum[:])); got != c.want {
			t.Errorf("signing bytes changed:\n got %q\nwant %q", got, c.want)
		}
	}
}

// A signature binds kind, version, platform, arch and digest; raw-byte
// signatures (the pre-SR-07 form) no longer verify.
func TestArtifactSignatureBinding(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := sigkey.FromEd25519(pub)
	data := []byte("bundle")
	sum := sha256.Sum256(data)
	sign := func(kind, version, platform, arch string) []byte {
		return ed25519.Sign(priv, ArtifactSigningBytes(kind, version, platform, arch, sum[:]))
	}
	other := "windows"
	if runtime.GOOS == "windows" {
		other = "linux"
	}
	ok := []([]byte){sign(kindRuleBundle, "2", "", ""), sign(kindRuleBundle, "2", runtime.GOOS, runtime.GOARCH),
		sign(kindRuleBundle, "2", runtime.GOOS, "")}
	bad := []([]byte){ed25519.Sign(priv, data), sign(kindYaraSet, "2", "", ""), sign(kindRuleBundle, "3", "", ""),
		sign(kindRuleBundle, "2", other, ""), nil}
	for i, s := range ok {
		if _, ok := verifyArtifactSignature(key, kindRuleBundle, "2", sum[:], s); !ok {
			t.Errorf("valid signature %d refused", i)
		}
	}
	for i, s := range bad {
		if _, ok := verifyArtifactSignature(key, kindRuleBundle, "2", sum[:], s); ok {
			t.Errorf("bad signature %d accepted", i)
		}
	}
	wrong := sha256.Sum256([]byte("other"))
	if _, ok := verifyArtifactSignature(key, kindRuleBundle, "2", wrong[:], ok[0]); ok {
		t.Error("signature accepted for another digest")
	}
}

func TestArtifactRollbackProtection(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	state := t.TempDir()
	kind := kindQueryCatalogue
	if err := checkNewer(state, kind, "2026.12.09.1"); err != nil {
		t.Fatalf("nothing installed: %v", err)
	}
	if err := checkNewer(state, kind, "2026-12-09"); err == nil {
		t.Fatal("accepted a version that is not dotted numeric")
	}
	data := []byte("{}")
	if err := installArtifact(state, kind, "2026.12.09.1", data, signArt(priv, kind, "2026.12.09.1", data)); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]error{"2026.12.09.2": nil, "2026.12.10": nil, "2027": nil,
		"2026.12.09.1": errSameVersion, "2026.12.9.1": errSameVersion} {
		if err := checkNewer(state, kind, v); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", v, err, want)
		}
	}
	for _, v := range []string{"2026.12.08.9", "2026.12", "1.0.0"} {
		if err := checkNewer(state, kind, v); err == nil {
			t.Errorf("%s: downgrade accepted", v)
		}
	}
	// Deleting old version files does not reset the high-water mark.
	if err := os.Remove(filepath.Join(state, "artifacts", kind, "2026.12.09.1")); err != nil {
		t.Fatal(err)
	}
	if err := checkNewer(state, kind, "2026.12.08.9"); err == nil {
		t.Error("downgrade accepted after the version file was removed")
	}
}

// SR-19: a newer not_before notice for a kind replaces the waiting one, so
// at most one goroutine waits per kind.
func TestDeferredUpdatesOnePerKind(t *testing.T) {
	a := &Agent{cfg: Config{StateDir: t.TempDir()}}
	ctx, cancel := context.WithCancel(context.Background())
	for i := 0; i < 50; i++ {
		a.deferUpdate(ctx, controlplane.UpdateNotice{Kind: kindRuleBundle, Version: strconv.Itoa(i)}, time.Hour)
		a.deferUpdate(ctx, controlplane.UpdateNotice{Kind: kindYaraSet, Version: strconv.Itoa(i)}, time.Hour)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		a.mu.Lock()
		n := len(a.pendingUpdates)
		a.mu.Unlock()
		if n == 2 && runtime.NumGoroutine() < 40 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d pending, %d goroutines", n, runtime.NumGoroutine())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	a.commandsRun.Wait()
}
