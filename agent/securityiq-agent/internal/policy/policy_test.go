package policy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"github.com/securityiq/agent/internal/sigkey"
	"testing"
)

func sign(priv ed25519.PrivateKey, d Document) Document {
	d.Signature = ed25519.Sign(priv, d.SigningBytes())
	return d
}

func doc(v string) Document {
	return Document{Version: v, Sections: map[string]json.RawMessage{
		"telemetry": json.RawMessage(`{"fim":["/etc"]}`),
		"respond":   json.RawMessage(`{"allow_hosts":["10.0.0.5:443"]}`),
	}}
}

func TestSigningBytesGolden(t *testing.T) {
	d := Document{Version: "7", Sections: map[string]json.RawMessage{"b": json.RawMessage(`{}`), "a": json.RawMessage(`[1]`)}}
	want := "20:securityiq-policy-v1\n1:7\n1:2\n1:a\n3:[1]\n1:b\n2:{}\n"
	if got := string(d.SigningBytes()); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestStoreAcceptsNewerAndPersists(t *testing.T) {
	edPub, priv, _ := ed25519.GenerateKey(nil)
	pub := sigkey.FromEd25519(edPub)
	dir := t.TempDir()
	s, err := OpenStore(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(sign(priv, doc("1")), pub); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(sign(priv, doc("1")), pub); !errors.Is(err, ErrStale) {
		t.Fatalf("replayed version accepted: %v", err)
	}
	if err := s.Accept(sign(priv, doc("2")), pub); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenStore(dir, pub)
	if err != nil || s2.CurrentVersion() != "2" {
		t.Fatalf("reload: %v version=%q", err, s2.CurrentVersion())
	}
}

func TestRejectsTamperingAndBadInput(t *testing.T) {
	edPub, priv, _ := ed25519.GenerateKey(nil)
	edOther, _, _ := ed25519.GenerateKey(nil)
	pub, otherPub := sigkey.FromEd25519(edPub), sigkey.FromEd25519(edOther)
	good := sign(priv, doc("3"))

	tampered := good
	tampered.Sections = map[string]json.RawMessage{"telemetry": json.RawMessage(`{"fim":[]}`), "respond": good.Sections["respond"]}
	cases := map[string]struct {
		d   Document
		key sigkey.PublicKey
	}{
		"tampered section": {tampered, pub},
		"wrong key":        {good, otherPub},
		"no key":           {good, sigkey.PublicKey{}},
		"bad version":      {sign(priv, doc("v3")), pub},
		"invalid json":     {sign(priv, Document{Version: "4", Sections: map[string]json.RawMessage{"x": json.RawMessage(`{`)}}), pub},
	}
	for name, c := range cases {
		if err := Verify(c.d, c.key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// After a command-key rotation the same version, signed by the new key,
// replaces the stored signature without being applied again.
func TestStoreAcceptsReSignature(t *testing.T) {
	oldPub, oldPriv, _ := ed25519.GenerateKey(nil)
	newPub, newPriv, _ := ed25519.GenerateKey(nil)
	both := keys{sigkey.FromEd25519(oldPub), sigkey.FromEd25519(newPub)}
	dir := t.TempDir()
	s, _ := OpenStore(dir, both)
	if err := s.Accept(sign(oldPriv, doc("5")), both); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(sign(newPriv, doc("5")), both); !errors.Is(err, ErrStale) {
		t.Fatalf("re-signature: %v", err)
	}
	// A changed body under the same version is never a re-signature.
	changed := doc("5")
	changed.Sections["respond"] = json.RawMessage(`{}`)
	if err := s.Accept(sign(newPriv, changed), both); !errors.Is(err, ErrStale) {
		t.Fatalf("changed body under the same version: %v", err)
	}
	reopened, err := OpenStore(dir, sigkey.FromEd25519(newPub))
	if err != nil || reopened.CurrentVersion() != "5" {
		t.Fatalf("stored policy does not verify with the new key alone: %v", err)
	}
	if string(reopened.Current().Sections["respond"]) != `{"allow_hosts":["10.0.0.5:443"]}` {
		t.Fatal("changed body was stored")
	}
}

// keys accepts a signature from any of its keys (a stand-in for the
// agent's key ring).
type keys []sigkey.PublicKey

func (k keys) Valid() bool { return len(k) > 0 }
func (k keys) Verify(m, s []byte) bool {
	for _, x := range k {
		if x.Verify(m, s) {
			return true
		}
	}
	return false
}
