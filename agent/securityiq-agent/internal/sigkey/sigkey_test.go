package sigkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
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

// SR-21: both S twins verify; Canonical maps them to one low-S form.
func TestP256LowSCanonical(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	k, _ := Parse(der)
	n := elliptic.P256().Params().N
	for i := 0; i < 16; i++ {
		h := sha256.Sum256([]byte("m"))
		r, s, _ := ecdsa.Sign(rand.Reader, priv, h[:])
		low, high := new(big.Int).Set(s), new(big.Int).Sub(n, s)
		if low.Cmp(high) > 0 {
			low, high = high, low
		}
		enc := func(s *big.Int) []byte {
			b := make([]byte, 64)
			r.FillBytes(b[:32])
			s.FillBytes(b[32:])
			return b
		}
		lo, hi := enc(low), enc(high)
		if !k.Verify([]byte("m"), lo) || !k.Verify([]byte("m"), hi) {
			t.Fatal("a valid S twin was refused")
		}
		if !IsLowS(lo) || IsLowS(hi) {
			t.Fatal("IsLowS wrong")
		}
		if !bytes.Equal(k.Canonical(hi), lo) || !bytes.Equal(k.Canonical(lo), lo) {
			t.Fatal("Canonical did not give the low-S form")
		}
	}
	// Ed25519 signatures are also 64 bytes: never touched.
	pub, epriv, _ := ed25519.GenerateKey(rand.Reader)
	ek, _ := Parse(pub)
	sig := ed25519.Sign(epriv, []byte("m"))
	for i := range sig[32:] {
		sig[32+i] = 0xff // a "high" looking second half
	}
	if !bytes.Equal(ek.Canonical(sig), sig) {
		t.Fatal("Canonical changed an Ed25519 signature")
	}
	var nilV Verifier
	if Usable(nilV) || Usable(PublicKey{}) || !Usable(k) {
		t.Fatal("Usable wrong")
	}
}
