package prevent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

func newKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func sign(t testing.TB, priv ed25519.PrivateKey, kind, version string, payload []byte) []byte {
	t.Helper()
	b, err := SignArtefact(priv, kind, version, time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), payload)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestArtefactRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	data := sign(t, priv, KindYaraSet, "2026.12.08.1", []byte(`rule a { condition: true }`))
	a, err := OpenArtefact(data, []ed25519.PublicKey{pub}, KindYaraSet)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Payload) != `rule a { condition: true }` || a.Version != "2026.12.08.1" {
		t.Fatalf("artefact = %+v", a)
	}
	// Key rotation: any configured key may verify.
	other, _ := newKey(t)
	if _, err := OpenArtefact(data, []ed25519.PublicKey{other, pub}, KindYaraSet); err != nil {
		t.Fatalf("second key should verify: %v", err)
	}
}

func TestArtefactRefusals(t *testing.T) {
	pub, priv := newKey(t)
	otherPub, otherPriv := newKey(t)
	good := sign(t, priv, KindHashSet, "v1", []byte(`{"block":[],"allow":[]}`))

	mutate := func(f func(m map[string]interface{})) []byte {
		var m map[string]interface{}
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		b, _ := json.Marshal(m)
		return b
	}
	cases := []struct {
		name string
		data []byte
		keys []ed25519.PublicKey
		kind string
		want string
	}{
		{"missing key", good, nil, KindHashSet, "no signing public key"},
		{"wrong key", good, []ed25519.PublicKey{otherPub}, KindHashSet, "bad signature"},
		{"wrong kind", good, []ed25519.PublicKey{pub}, KindYaraSet, "kind"},
		{"tampered payload", mutate(func(m map[string]interface{}) {
			m["payload"] = base64.StdEncoding.EncodeToString([]byte(`{"block":[],"allow":[{"sha256":"` + strings.Repeat("a", 64) + `"}]}`))
		}), []ed25519.PublicKey{pub}, KindHashSet, "bad signature"},
		{"tampered version", mutate(func(m map[string]interface{}) { m["version"] = "v2" }), []ed25519.PublicKey{pub}, KindHashSet, "bad signature"},
		{"tampered kind", mutate(func(m map[string]interface{}) { m["kind"] = KindYaraSet }), []ed25519.PublicKey{pub}, KindYaraSet, "bad signature"},
		{"unsigned", mutate(func(m map[string]interface{}) { delete(m, "signature") }), []ed25519.PublicKey{pub}, KindHashSet, "unsigned"},
		{"bad format", mutate(func(m map[string]interface{}) { m["format"] = "x" }), []ed25519.PublicKey{pub}, KindHashSet, "format"},
		{"unknown field", mutate(func(m map[string]interface{}) { m["extra"] = 1 }), []ed25519.PublicKey{pub}, KindHashSet, "malformed"},
		{"not json", []byte("rule a {}"), []ed25519.PublicKey{pub}, KindHashSet, "malformed"},
		{"bad version", sign(t, priv, KindHashSet, "../x", nil), []ed25519.PublicKey{pub}, KindHashSet, "invalid version"},
		{"signed by other", sign(t, otherPriv, KindHashSet, "v1", nil), []ed25519.PublicKey{pub}, KindHashSet, "bad signature"},
	}
	for _, tc := range cases {
		_, err := OpenArtefact(tc.data, tc.keys, tc.kind)
		if err == nil || !errors.Is(err, ErrUnverified) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want ErrUnverified containing %q", tc.name, err, tc.want)
		}
	}
}

func TestHashSet(t *testing.T) {
	pub, priv := newKey(t)
	bad := []byte("bad file")
	good := []byte("good file")
	payload, _ := json.Marshal(HashSetPayload{
		Block: []HashEntry{{SHA256: sha(bad), Name: "Test.Bad"}, {SHA256: sha(good), Name: "both"}},
		Allow: []HashEntry{{SHA256: sha(good), Name: "known good"}},
	})
	a, err := OpenArtefact(sign(t, priv, KindHashSet, "h1", payload), []ed25519.PublicKey{pub}, KindHashSet)
	if err != nil {
		t.Fatal(err)
	}
	hs := NewHashSet()
	if err := hs.Add(a); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Hashes: hs}
	if r := e.ScanBytes("bad", bad); r.Verdict != VerdictMalicious || r.Severity != "critical" || r.Findings[0].Description != "Test.Bad" {
		t.Fatalf("bad = %+v", r)
	}
	if r := e.ScanBytes("good", good); r.Verdict != VerdictAllowed {
		t.Fatalf("allow must win over block: %+v", r)
	}
	if r := e.ScanBytes("other", []byte("other")); r.Verdict != VerdictClean {
		t.Fatalf("other = %+v", r)
	}

	for _, p := range []string{
		`{"block":[{"sha256":"ABC"}],"allow":[]}`,
		`{"block":[{"sha256":"` + strings.Repeat("a", 64) + `","severity":"low"}]}`,
		`{"block":[],"unknown":1}`,
	} {
		a, err := OpenArtefact(sign(t, priv, KindHashSet, "h2", []byte(p)), []ed25519.PublicKey{pub}, KindHashSet)
		if err != nil {
			t.Fatal(err)
		}
		if err := NewHashSet().Add(a); err == nil {
			t.Errorf("payload %s accepted", p)
		}
	}
}

func TestParsePublicKey(t *testing.T) {
	pub, _ := newKey(t)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
		k, err := ParsePublicKey(enc.EncodeToString(pub))
		if err != nil || !k.Equal(pub) {
			t.Fatalf("parse: %v", err)
		}
	}
	if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := ParsePublicKey("!!!"); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestLoadArtefactFileMissing(t *testing.T) {
	pub, _ := newKey(t)
	_, err := LoadArtefactFile(filepath.Join(t.TempDir(), "nope.json"), []sigkey.PublicKey{sigkey.FromEd25519(pub)}, KindHashSet)
	if !errors.Is(err, ErrUnverified) {
		t.Fatalf("err = %v", err)
	}
	// Sanity: a file that exists but is empty is refused too.
	p := filepath.Join(t.TempDir(), "empty.json")
	_ = os.WriteFile(p, nil, 0o600)
	if _, err := LoadArtefactFile(p, []sigkey.PublicKey{sigkey.FromEd25519(pub)}, KindHashSet); !errors.Is(err, ErrUnverified) {
		t.Fatalf("empty: %v", err)
	}
}
