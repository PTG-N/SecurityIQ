package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/controlplane"
)

// TestKeyRotationSigningBytesGolden pins the rotation signing bytes and an
// Ed25519 signature over them (deterministic). docs/agent/WIRE.md "Command
// key rotation" carries the same vector for the control plane.
func TestKeyRotationSigningBytesGolden(t *testing.T) {
	cur := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	newKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32)).Public().(ed25519.PublicKey)
	if got := base64.StdEncoding.EncodeToString(newKey); got != "E5j2LG0aRXxRumpLXz29L2n8qTIWIY3ImX5Ba9F9k8o=" {
		t.Fatalf("new key %s", got)
	}
	want := "26:securityiq-key-rotation-v1\n" +
		"20:DEV-0123456789ABCDEF\n" +
		"64:5c29b78f10a35a49a6231d08ee840a04bcc3a37a4f9d46df327dec56b8a9b7c9\n" +
		"10:1765195200\n"
	got := KeyRotationSigningBytes("DEV-0123456789ABCDEF", newKey, 1765195200)
	if string(got) != want {
		t.Fatalf("signing bytes\ngot  %q\nwant %q", got, want)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(cur, got))
	if sig != "tL+fV4bx5S8iOHHjafR6iQ7MxWxQ2huVjE/4hkU/mYx79LZT6L7m1JvyQeCJkONry9+jPDBGt5wywIYLLlTsDQ==" {
		t.Fatalf("signature %s", sig)
	}
	if KeySHA256(cur.Public().(ed25519.PublicKey)) != "fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef43fb33e252ef7ff552263889" {
		t.Fatal("command_key_sha256 of the current key changed")
	}
}

// The control plane's golden vector (services/security-api/src/modules/
// agent-control/wire/key-rotation.ts, GOLDEN_KEY_ROTATION): new key = the
// RFC 8032 test 1 Ed25519 public key. Byte-identical on both sides.
func TestKeyRotationSigningBytesServerGolden(t *testing.T) {
	key, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	want := "26:securityiq-key-rotation-v1\n20:DEV-0123456789ABCDEF\n" +
		"64:21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9\n10:1765281600\n"
	if got := string(KeyRotationSigningBytes("DEV-0123456789ABCDEF", key, 1765281600)); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	// The server sends not_before as a decimal string (proto JSON int64).
	var r controlplane.KeyRotation
	if err := json.Unmarshal([]byte(`{"new_public_key":"AA==","not_before":"1765281600","signature":"AA=="}`), &r); err != nil || r.NotBefore != 1765281600 {
		t.Fatalf("string not_before: %v %v", r.NotBefore, err)
	}
	if err := json.Unmarshal([]byte(`{"not_before":1765281600}`), &r); err != nil || r.NotBefore != 1765281600 {
		t.Fatalf("number not_before: %v %v", r.NotBefore, err)
	}
}

// fakeClock is an injectable, adjustable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// testSigner is one command key: Ed25519 or P-256 (r||s, possibly high S).
type testSigner struct {
	pub  []byte
	sign func([]byte) []byte
}

func newEdSigner() testSigner {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return testSigner{pub: pub, sign: func(m []byte) []byte { return ed25519.Sign(priv, m) }}
}

// newP256Signer signs with a HIGH S whenever highS is set, as Azure Key
// Vault does about half the time.
func newP256Signer(highS bool) testSigner {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	return testSigner{pub: der, sign: func(m []byte) []byte {
		h := sha256.Sum256(m)
		r, s, _ := ecdsa.Sign(rand.Reader, priv, h[:])
		n := elliptic.P256().Params().N
		if half := new(big.Int).Rsh(n, 1); (s.Cmp(half) > 0) != highS {
			s.Sub(n, s)
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	}}
}

func rotation(dev string, by testSigner, to []byte, nb int64) controlplane.KeyRotation {
	return controlplane.KeyRotation{NewPublicKey: to, NotBefore: controlplane.UnixTime(nb),
		Signature: by.sign(KeyRotationSigningBytes(dev, to, nb))}
}

func TestKeyRingRotation(t *testing.T) {
	for name, mk := range map[string]func() testSigner{
		"ed25519": newEdSigner, "p256-highS": func() testSigner { return newP256Signer(true) },
	} {
		t.Run(name, func(t *testing.T) { testKeyRingRotation(t, mk) })
	}
}

func testKeyRingRotation(t *testing.T, mk func() testSigner) {
	const dev = "DEV-1"
	state := t.TempDir()
	k1, k2, k3, evil := mk(), mk(), mk(), mk()
	creds := &credentials{CommandPublicKey: hex.EncodeToString(k1.pub)}
	start := time.Unix(1_800_000_000, 0)
	clock := &fakeClock{t: start}
	ring, err := loadCommandKeys(state, dev, creds, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("command")
	if ring.CurrentSHA256() != KeySHA256(k1.pub) || !ring.Verify(msg, k1.sign(msg)) || ring.Verify(msg, k2.sign(msg)) {
		t.Fatal("before any rotation only the enrolment key verifies")
	}
	nb := start.Add(time.Hour).Unix()

	// Refusals before anything is stored.
	for what, r := range map[string]controlplane.KeyRotation{
		"forged by another key":   rotation(dev, evil, k2.pub, nb),
		"signed by the new key":   rotation(dev, k2, k2.pub, nb),
		"for another device":      rotation("DEV-2", k1, k2.pub, nb),
		"to the current key":      rotation(dev, k1, k1.pub, nb),
		"zero not_before":         rotation(dev, k1, k2.pub, 0),
		"garbage key":             rotation(dev, k1, []byte("nope"), nb),
		"signature over other nb": {NewPublicKey: k2.pub, NotBefore: controlplane.UnixTime(nb), Signature: k1.sign(KeyRotationSigningBytes(dev, k2.pub, nb+1))},
	} {
		if ok, err := ring.Accept(r); ok || !errors.Is(err, ErrKeyRotationRefused) {
			t.Fatalf("%s: accepted (%v, %v)", what, ok, err)
		}
	}
	if _, err := os.Stat(rotationPath(state)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused rotation was stored")
	}

	good := rotation(dev, k1, k2.pub, nb)
	if ok, err := ring.Accept(good); !ok || err != nil {
		t.Fatalf("valid rotation refused: %v", err)
	}
	if ok, err := ring.Accept(good); ok || err != nil {
		t.Fatalf("repeat of the accepted rotation: %v %v (want silent no-op)", ok, err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(rotationPath(state)); st.Mode().Perm() != 0o600 {
			t.Fatalf("rotation record mode %v", st.Mode().Perm())
		}
	}
	// Before not_before: still the old key only.
	if ring.CurrentSHA256() != KeySHA256(k1.pub) || !ring.Verify(msg, k1.sign(msg)) || ring.Verify(msg, k2.sign(msg)) {
		t.Fatal("before not_before only the old key may verify")
	}
	// From not_before: either key, and the new one is current.
	clock.Set(time.Unix(nb, 0))
	if ring.CurrentSHA256() != KeySHA256(k2.pub) || !ring.Verify(msg, k1.sign(msg)) || !ring.Verify(msg, k2.sign(msg)) {
		t.Fatal("grace period: both keys must verify, new key current")
	}
	clock.Set(time.Unix(nb, 0).Add(KeyRotationGrace - time.Second))
	if !ring.Verify(msg, k1.sign(msg)) {
		t.Fatal("old key refused inside the grace period")
	}
	// Restart in the grace period: same state from disk.
	ring2, err := loadCommandKeys(state, dev, creds, clock.Now)
	if err != nil || ring2.CurrentSHA256() != KeySHA256(k2.pub) || !ring2.Verify(msg, k1.sign(msg)) {
		t.Fatalf("restart lost the rotation: %v", err)
	}
	// After the grace period: new key only.
	clock.Set(time.Unix(nb, 0).Add(KeyRotationGrace))
	if ring.Verify(msg, k1.sign(msg)) || !ring.Verify(msg, k2.sign(msg)) {
		t.Fatal("after the grace period only the new key may verify")
	}
	// Replay of the old rotation, and an older not_before signed by the new key.
	if ok, err := ring.Accept(rotation(dev, k2, k3.pub, nb)); ok || !errors.Is(err, ErrKeyRotationRefused) {
		t.Fatalf("rotation with an equal not_before accepted: %v", err)
	}
	if ok, err := ring.Accept(rotation(dev, k2, k3.pub, nb-10)); ok || !errors.Is(err, ErrKeyRotationRefused) {
		t.Fatalf("rotation with an older not_before accepted: %v", err)
	}
	// The old key cannot rotate any more.
	if ok, err := ring.Accept(rotation(dev, k1, k3.pub, nb+100)); ok || !errors.Is(err, ErrKeyRotationRefused) {
		t.Fatalf("rotation signed by the retired key accepted: %v", err)
	}
	// The next rotation is signed by k2.
	if ok, err := ring.Accept(rotation(dev, k2, k3.pub, nb+100)); !ok || err != nil {
		t.Fatalf("second rotation refused: %v", err)
	}

	// A tampered record is refused at load: never a silent fall-back.
	raw, _ := os.ReadFile(rotationPath(state))
	tampered := bytes.Replace(raw, []byte(hex.EncodeToString(k3.pub)), []byte(hex.EncodeToString(evil.pub)), 1)
	if err := os.WriteFile(rotationPath(state), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCommandKeys(state, dev, creds, clock.Now); err == nil {
		t.Fatal("tampered rotation record accepted")
	}
	if err := os.WriteFile(rotationPath(state), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCommandKeys(state, "DEV-OTHER", creds, clock.Now); err == nil {
		t.Fatal("rotation record of another device accepted")
	}
}

func TestKeyRingRecordTrustChecks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	state := t.TempDir()
	k1, k2 := newEdSigner(), newEdSigner()
	creds := &credentials{CommandPublicKey: hex.EncodeToString(k1.pub)}
	ring, _ := loadCommandKeys(state, "DEV-1", creds, nil)
	if _, err := ring.Accept(rotation("DEV-1", k1, k2.pub, time.Now().Unix())); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rotationPath(state), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCommandKeys(state, "DEV-1", creds, nil); err == nil {
		t.Fatal("world-writable rotation record accepted")
	}
	os.Chmod(rotationPath(state), 0o600)
	link := filepath.Join(t.TempDir(), "elsewhere.json")
	raw, _ := os.ReadFile(rotationPath(state))
	os.WriteFile(link, raw, 0o600)
	os.Remove(rotationPath(state))
	if err := os.Symlink(link, rotationPath(state)); err != nil {
		t.Skip(err)
	}
	if _, err := loadCommandKeys(state, "DEV-1", creds, nil); err == nil {
		t.Fatal("symlinked rotation record accepted")
	}
}

// A stored ES256 signature is kept in its low-S form (SR-21).
func TestKeyRingStoresCanonicalSignature(t *testing.T) {
	state := t.TempDir()
	k1, k2 := newP256Signer(true), newEdSigner()
	ring, _ := loadCommandKeys(state, "DEV-1", &credentials{CommandPublicKey: hex.EncodeToString(k1.pub)}, nil)
	if _, err := ring.Accept(rotation("DEV-1", k1, k2.pub, time.Now().Unix()+60)); err != nil {
		t.Fatal(err)
	}
	sig, _ := hex.DecodeString(ring.rec.Signature)
	if half := new(big.Int).Rsh(elliptic.P256().Params().N, 1); new(big.Int).SetBytes(sig[32:]).Cmp(half) > 0 {
		t.Fatal("high-S signature stored")
	}
}

// The proto SessionRequest, SessionResponse and KeyRotation messages list
// exactly the JSON fields of the Go wire types, and KeyBackend has every
// value keyBackend reports.
func TestSessionWireMatchesProto(t *testing.T) {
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
	for msg, v := range map[string]interface{}{
		"SessionRequest": controlplane.SessionRequest{}, "SessionResponse": controlplane.SessionResponse{},
		"KeyRotation": controlplane.KeyRotation{},
		"Heartbeat":   controlplane.Heartbeat{}, "IsolationStatus": controlplane.IsolationStatus{},
	} {
		block := regexp.MustCompile(`(?s)\nmessage ` + msg + ` \{(.*?)\n\}`).FindSubmatch(raw)
		if block == nil {
			t.Fatalf("message %s not in agent.proto", msg)
		}
		var inProto []string
		for _, m := range regexp.MustCompile(`(?m)^\s*(?:repeated\s+)?[A-Za-z0-9_.]+\s+([a-z0-9_]+)\s*=\s*\d+;`).FindAllSubmatch(block[1], -1) {
			inProto = append(inProto, string(m[1]))
		}
		var inGo []string
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			inGo = append(inGo, strings.Split(rt.Field(i).Tag.Get("json"), ",")[0])
		}
		sort.Strings(inProto)
		sort.Strings(inGo)
		if strings.Join(inProto, ",") != strings.Join(inGo, ",") {
			t.Errorf("%s: proto %v, Go %v", msg, inProto, inGo)
		}
	}
	for _, b := range []string{"tpm2", "secure_enclave", "os_keystore", "dpapi_machine", "software"} {
		if !bytes.Contains(raw, []byte(" "+keyBackend(b)+" = ")) {
			t.Errorf("KeyBackend %s (for %q) not in agent.proto", keyBackend(b), b)
		}
	}
	if keyBackend("dpapi_machine") == "KEY_BACKEND_OS_KEYSTORE" {
		t.Error("DPAPI machine scope reported as an OS keystore (SR-22)")
	}
}
