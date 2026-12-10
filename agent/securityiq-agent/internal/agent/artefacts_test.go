package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/agentrt"
	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/sigkey"
)

func TestReadVerifiedArtifact(t *testing.T) {
	state := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key, err := sigkey.Parse(pub)
	if err != nil {
		t.Fatal(err)
	}
	kind := module.ArtefactQueryCatalogue
	if _, _, err := ReadVerifiedArtifact(state, key, kind); !errors.Is(err, module.ErrNoArtefact) {
		t.Fatalf("nothing installed: got %v, want ErrNoArtefact", err)
	}
	v1, v2 := []byte(`{"version":"1"}`), []byte(`{"version":"2", "x": 1}`)
	for _, v := range []struct {
		name string
		data []byte
	}{{"2026.12.01.1", v1}, {"2026.12.09.1", v2}} {
		if err := installArtifact(state, kind, v.name, v.data, signArt(priv, kind, v.name, v.data)); err != nil {
			t.Fatal(err)
		}
	}
	data, version, err := ReadVerifiedArtifact(state, key, kind)
	if err != nil || version != "2026.12.09.1" || string(data) != string(v2) {
		t.Fatalf("got %q %q %v", data, version, err)
	}

	if _, _, err := ReadVerifiedArtifact(state, sigkey.PublicKey{}, kind); err == nil {
		t.Fatal("verified without a key")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	otherKey, _ := sigkey.Parse(other)
	if _, _, err := ReadVerifiedArtifact(state, otherKey, kind); err == nil {
		t.Fatal("verified with the wrong key")
	}
	if _, _, err := ReadVerifiedArtifact(state, key, "ARTIFACT_KIND_NOPE"); err == nil {
		t.Fatal("read an unknown kind")
	}

	dir := filepath.Join(state, "artifacts", kind)
	// A file dropped in as current with a .sig that does not verify.
	planted := []byte(`{"version":"evil"}`)
	if err := os.WriteFile(filepath.Join(dir, "evil"), planted, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "evil.sig"), make([]byte, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "current"), planted, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadVerifiedArtifact(state, key, kind); err == nil || errors.Is(err, module.ErrNoArtefact) {
		t.Fatalf("planted current with a bad signature: got %v", err)
	}
	// Bytes no version file holds.
	if err := os.WriteFile(filepath.Join(dir, "current"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadVerifiedArtifact(state, key, kind); err == nil || errors.Is(err, module.ErrNoArtefact) {
		t.Fatalf("unsigned current: got %v", err)
	}
}

// The runtime capability: readable kinds only, re-verified with the stored
// command key, refused before enrolment, and never the agent binary.
func TestModulesReadVerifiedArtefacts(t *testing.T) {
	state := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a := &Agent{cfg: Config{StateDir: state}}
	a.host = &agentrt.Host{StateDir: state, Pipeline: agentrt.NewPipeline(10)}
	a.host.Artefacts = a.readVerifiedArtefact
	rt, ok := a.host.ForModule(namedModuleImpl{"collect"}).(module.VerifiedArtefacts)
	if !ok {
		t.Fatal("runtime does not implement module.VerifiedArtefacts")
	}
	kind := module.ArtefactQueryCatalogue
	if _, _, err := rt.ReadVerifiedArtefact(kind); !errors.Is(err, module.ErrNoArtefact) {
		t.Fatalf("not enrolled, nothing installed: got %v", err)
	}
	cat := []byte(`{"format":"securityiq.query-catalogue/v1"}`)
	if err := installArtifact(state, kind, "1", cat, signArt(priv, kind, "1", cat)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rt.ReadVerifiedArtefact(kind); err == nil || errors.Is(err, module.ErrNoArtefact) {
		t.Fatalf("not enrolled, artefact present: want refusal, got %v", err)
	}
	a.creds = &credentials{CommandPublicKey: hex.EncodeToString(pub)}
	var err error
	if a.keys, err = loadCommandKeys(state, "DEV-1", a.creds, nil); err != nil {
		t.Fatal(err)
	}
	data, version, err := rt.ReadVerifiedArtefact(kind)
	if err != nil || version != "1" || string(data) != string(cat) {
		t.Fatalf("got %q %q %v", data, version, err)
	}
	bin := []byte("agent")
	if err := installArtifact(state, kindAgentBinary, "9", bin, signArt(priv, kindAgentBinary, "9", bin)); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{kindAgentBinary, kindSoftware, kindSoftwareManifest, "../x"} {
		if _, _, err := rt.ReadVerifiedArtefact(k); err == nil {
			t.Errorf("module read kind %q", k)
		}
	}
	// No source wired: fail closed.
	h := &agentrt.Host{StateDir: state, Pipeline: agentrt.NewPipeline(10)}
	if _, _, err := h.ForModule(namedModuleImpl{"collect"}).(module.VerifiedArtefacts).ReadVerifiedArtefact(kind); err == nil {
		t.Fatal("read without an artefact source")
	}
}

// Every kind the agent knows must exist in the proto ArtifactKind enum, and
// every proto kind must be known to the agent, so a pushed kind is never
// silently unknown on one side.
func TestArtifactKindsMatchProto(t *testing.T) {
	root, _ := os.Getwd()
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(root, "proto")); err == nil {
			break
		}
		root = filepath.Dir(root)
	}
	raw, err := os.ReadFile(filepath.Join(root, "proto/securityiq/agent/v1/agent.proto"))
	if err != nil {
		t.Skipf("proto not found: %v", err)
	}
	block := regexp.MustCompile(`(?s)enum ArtifactKind \{(.*?)\}`).FindSubmatch(raw)
	if block == nil {
		t.Fatal("ArtifactKind enum not found")
	}
	var inProto []string
	for _, m := range regexp.MustCompile(`(?m)^\s*([A-Z_]+)\s*=\s*\d+;`).FindAllSubmatch(block[1], -1) {
		if n := string(m[1]); n != "ARTIFACT_KIND_UNSPECIFIED" {
			inProto = append(inProto, n)
		}
	}
	inGo := []string{kindSoftware, kindSoftwareManifest}
	for k := range artifactLimits {
		inGo = append(inGo, k)
	}
	sort.Strings(inProto)
	sort.Strings(inGo)
	if strings.Join(inProto, ",") != strings.Join(inGo, ",") {
		t.Fatalf("proto kinds %v\nagent kinds %v", inProto, inGo)
	}
	for _, k := range module.ReadableArtefactKinds {
		if _, ok := artifactLimits[k]; !ok {
			t.Errorf("module-readable kind %s has no agent size limit", k)
		}
	}
}

type namedModuleImpl struct{ name string }

func (m namedModuleImpl) Name() string                                { return m.name }
func (m namedModuleImpl) Supported() error                            { return nil }
func (m namedModuleImpl) Start(context.Context, module.Runtime) error { return nil }
func (m namedModuleImpl) Stop(context.Context) error                  { return nil }
func (m namedModuleImpl) Health() module.Health                       { return module.Health{} }

// REFRESH_POLICY is the only command the agent's own control module owns
// (cmd/agent TestCommandSupportByOS relies on this).
func TestControlModuleHandlesRefreshPolicy(t *testing.T) {
	got := (&controlModule{}).Handles()
	if len(got) != 1 || got[0] != command.RefreshPolicy {
		t.Fatalf("control module handles %v", got)
	}
}

// signArt signs an artefact over ArtifactSigningBytes for any platform.
func signArt(priv ed25519.PrivateKey, kind, version string, data []byte) []byte {
	sum := sha256.Sum256(data)
	return ed25519.Sign(priv, ArtifactSigningBytes(kind, version, "", "", sum[:]))
}
