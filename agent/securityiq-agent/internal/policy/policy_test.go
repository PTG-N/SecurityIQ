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
