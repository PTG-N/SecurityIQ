package escrow

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"testing"
)

func testKey(t *testing.T) (*ecdh.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return priv, der
}

const pw = "123456-234567-345678-456789-567890-678901-789012-890123"

func TestSealOpenRoundTrip(t *testing.T) {
	priv, der := testKey(t)
	pub, err := ParsePublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	b := Binding{DeviceID: "DEV-1", CommandID: "cmd-1", Volume: "C:", ProtectorID: "{6F1D2C3B-0000-4000-8000-00000000000A}", KeyID: "k1"}
	s, fp, err := Seal(pub, b, []byte(pw))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(s.Ciphertext, []byte("123456")) {
		t.Fatal("ciphertext holds plain text")
	}
	got, fp2, err := Open(priv, b, s)
	if err != nil || string(got) != pw || !hmac.Equal(fp, fp2) {
		t.Fatalf("open: %q %v", got, err)
	}
	// Any change of binding, ciphertext or key refuses.
	for name, bb := range map[string]Binding{
		"device": {DeviceID: "DEV-2", CommandID: b.CommandID, Volume: b.Volume, ProtectorID: b.ProtectorID, KeyID: b.KeyID},
		"cmd":    {DeviceID: b.DeviceID, CommandID: "cmd-2", Volume: b.Volume, ProtectorID: b.ProtectorID, KeyID: b.KeyID},
		"vol":    {DeviceID: b.DeviceID, CommandID: b.CommandID, Volume: "D:", ProtectorID: b.ProtectorID, KeyID: b.KeyID},
		"key":    {DeviceID: b.DeviceID, CommandID: b.CommandID, Volume: b.Volume, ProtectorID: b.ProtectorID, KeyID: "k2"},
	} {
		if _, _, err := Open(priv, bb, s); err == nil {
			t.Errorf("%s: opened with another binding", name)
		}
	}
	bad := s
	bad.Ciphertext = append([]byte{}, s.Ciphertext...)
	bad.Ciphertext[0] ^= 1
	if _, _, err := Open(priv, b, bad); err == nil {
		t.Fatal("tampered ciphertext opened")
	}
	other, _ := testKey(t)
	if _, _, err := Open(other, b, s); err == nil {
		t.Fatal("opened with another private key")
	}
}

func TestParsePublicKeyRefusesOtherKeys(t *testing.T) {
	if _, err := ParsePublicKey([]byte("nope")); err == nil {
		t.Fatal("garbage accepted")
	}
	p384, _ := ecdh.P384().GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(p384.PublicKey())
	if _, err := ParsePublicKey(der); err == nil {
		t.Fatal("P-384 accepted")
	}
}

// A fixed vector for the TypeScript mirror (escrow-crypto.spec.ts): the
// additional data and the fingerprint construction.
func TestVectors(t *testing.T) {
	ad := AdditionalData(Binding{DeviceID: "D", CommandID: "C", Volume: "C:", ProtectorID: "P", KeyID: "K"})
	if got := hex.EncodeToString(ad); got != "001e73656375726974796971"+hex.EncodeToString([]byte("-bitlocker-escrow/v1"))+"0001440001430002433a0001500001"+"4b" {
		t.Fatalf("additional data %s", got)
	}
	fp := Fingerprint(bytes.Repeat([]byte{7}, 32), "P", []byte("pw"))
	if hex.EncodeToString(fp) != "66d3a461cd2e5f39e7869b2371c88c6cd414065e1a452750e9ed93b7dabfd28b" {
		t.Fatalf("fingerprint %x", fp)
	}
}
