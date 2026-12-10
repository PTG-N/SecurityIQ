package sigkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"
)

func TestEd25519(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	k, err := Parse(pub)
	if err != nil || k.Algorithm() != "Ed25519" {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, []byte("m"))
	if !k.Verify([]byte("m"), sig) || k.Verify([]byte("x"), sig) {
		t.Fatal("ed25519 verify wrong")
	}
}

func TestP256RawOnly(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	k, err := Parse(der)
	if err != nil || k.Algorithm() != "ES256" {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("m"))
	asn1Sig, _ := ecdsa.SignASN1(rand.Reader, priv, h[:])
	r, s, _ := ecdsa.Sign(rand.Reader, priv, h[:])
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	if !k.Verify([]byte("m"), raw) {
		t.Fatal("valid P-256 r||s signature refused")
	}
	if k.Verify([]byte("m"), asn1Sig) {
		t.Fatal("ASN.1 DER signature accepted; only r||s is allowed (SR-21)")
	}
	if k.Verify([]byte("x"), raw) || k.Verify([]byte("m"), raw[:63]) {
		t.Fatal("bad P-256 signature accepted")
	}
}

func TestRejectsOtherKeys(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if _, err := Parse(der); err == nil {
		t.Fatal("P-384 accepted")
	}
	if _, err := Parse([]byte("short")); err == nil {
		t.Fatal("garbage accepted")
	}
	var zero PublicKey
	if zero.Valid() || zero.Verify([]byte("m"), make([]byte, 64)) {
		t.Fatal("zero key verified")
	}
}
