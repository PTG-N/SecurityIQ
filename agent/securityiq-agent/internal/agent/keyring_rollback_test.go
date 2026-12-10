package agent

import (
	"encoding/hex"
	"os"
	"testing"
	"time"
)

// SR2-01 (security review 2, PoC poc2/keyring_rollback_test.go): once the
// grace period has ended, moving the device clock back before not_before
// must not make the retired key valid again, in the running agent or after
// a restart, and the agent must keep reporting the new key.
func TestRetiredKeyStaysRetiredAfterClockRollback(t *testing.T) {
	const dev = "DEV-1"
	state := t.TempDir()
	k1, k2 := newEdSigner(), newEdSigner()
	creds := &credentials{CommandPublicKey: hex.EncodeToString(k1.pub)}
	start := time.Unix(1_800_000_000, 0)
	clock := &fakeClock{t: start}
	ring, err := loadCommandKeys(state, dev, creds, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	nb := start.Add(time.Hour).Unix()
	if ok, err := ring.Accept(rotation(dev, k1, k2.pub, nb)); !ok || err != nil {
		t.Fatal(err)
	}
	msg := []byte("command")
	clock.Set(time.Unix(nb, 0).Add(KeyRotationGrace + time.Hour))
	if ring.Verify(msg, k1.sign(msg)) {
		t.Fatal("precondition: old key must be retired")
	}
	newHash := KeySHA256(k2.pub)

	// Clock goes back in the running agent.
	clock.Set(start)
	if ring.Verify(msg, k1.sign(msg)) || !ring.Verify(msg, k2.sign(msg)) || ring.CurrentSHA256() != newHash {
		t.Fatal("running agent: clock rollback revived the retired key")
	}

	// Restart with the clock set back (bad RTC, spoofed NTP, VM snapshot).
	ring2, err := loadCommandKeys(state, dev, creds, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if ring2.Verify(msg, k1.sign(msg)) {
		t.Fatal("after restart with the clock set back, the retired key verifies")
	}
	if !ring2.Verify(msg, k2.sign(msg)) {
		t.Fatal("after restart with the clock set back, the new key does not verify")
	}
	if got := ring2.CurrentSHA256(); got != newHash {
		t.Fatalf("reported key %s, want the new key %s", got[:12], newHash[:12])
	}
	if ring2.rec.RetiredAt == nil || ring2.rec.ActivatedAt == nil {
		t.Fatal("retirement and activation were not persisted in the rotation record")
	}
}

// The persisted retirement alone is enough: even with the clock file gone,
// the record's retired_at keeps the old key out.
func TestPersistedRetirementWinsWithoutClockFile(t *testing.T) {
	const dev = "DEV-1"
	state := t.TempDir()
	k1, k2 := newEdSigner(), newEdSigner()
	creds := &credentials{CommandPublicKey: hex.EncodeToString(k1.pub)}
	start := time.Unix(1_800_000_000, 0)
	clock := &fakeClock{t: start}
	ring, _ := loadCommandKeys(state, dev, creds, clock.Now)
	nb := start.Add(time.Hour).Unix()
	if ok, err := ring.Accept(rotation(dev, k1, k2.pub, nb)); !ok || err != nil {
		t.Fatal(err)
	}
	clock.Set(time.Unix(nb, 0).Add(KeyRotationGrace))
	_ = ring.CurrentSHA256() // observes the end of the grace period
	if err := os.Remove(keyClockPath(state)); err != nil {
		t.Fatal(err)
	}
	clock.Set(start)
	ring2, err := loadCommandKeys(state, dev, creds, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("policy")
	if ring2.Verify(msg, k1.sign(msg)) || !ring2.Verify(msg, k2.sign(msg)) {
		t.Fatal("persisted retirement ignored")
	}
}

// A rollback during the grace period keeps both keys (the new one current);
// it never goes back to "old key only".
func TestRollbackDuringGraceKeepsNewKeyCurrent(t *testing.T) {
	const dev = "DEV-1"
	state := t.TempDir()
	k1, k2 := newEdSigner(), newEdSigner()
	creds := &credentials{CommandPublicKey: hex.EncodeToString(k1.pub)}
	start := time.Unix(1_800_000_000, 0)
	clock := &fakeClock{t: start}
	ring, _ := loadCommandKeys(state, dev, creds, clock.Now)
	nb := start.Add(time.Hour).Unix()
	if ok, err := ring.Accept(rotation(dev, k1, k2.pub, nb)); !ok || err != nil {
		t.Fatal(err)
	}
	clock.Set(time.Unix(nb, 0).Add(time.Hour))
	if ring.CurrentSHA256() != KeySHA256(k2.pub) {
		t.Fatal("precondition: new key current after not_before")
	}
	clock.Set(start)
	ring2, err := loadCommandKeys(state, dev, creds, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("m")
	if ring2.CurrentSHA256() != KeySHA256(k2.pub) || !ring2.Verify(msg, k2.sign(msg)) || !ring2.Verify(msg, k1.sign(msg)) {
		t.Fatal("rollback during the grace period: want both keys, new key current")
	}
}

// A server-signed issued_at ahead of the device clock moves the high-water
// mark: the grace period can end on server time even if the local clock is
// behind, and it is remembered across a restart.
func TestObservedServerTimeRetiresKey(t *testing.T) {
	const dev = "DEV-1"
	state := t.TempDir()
	k1, k2 := newEdSigner(), newEdSigner()
	creds := &credentials{CommandPublicKey: hex.EncodeToString(k1.pub)}
	start := time.Unix(1_800_000_000, 0)
	clock := &fakeClock{t: start}
	ring, _ := loadCommandKeys(state, dev, creds, clock.Now)
	nb := start.Add(time.Hour).Unix()
	if ok, err := ring.Accept(rotation(dev, k1, k2.pub, nb)); !ok || err != nil {
		t.Fatal(err)
	}
	ring.Observe(time.Unix(nb, 0).Add(KeyRotationGrace + time.Minute)) // e.g. a command's issued_at
	msg := []byte("m")
	if ring.Verify(msg, k1.sign(msg)) {
		t.Fatal("observed server time past the grace period did not retire the old key")
	}
	ring2, err := loadCommandKeys(state, dev, creds, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if ring2.Verify(msg, k1.sign(msg)) || ring2.highWater < nb+int64(KeyRotationGrace/time.Second) {
		t.Fatalf("high-water mark not persisted: %d", ring2.highWater)
	}
	ring2.Observe(start) // earlier times never move it back
	if ring2.highWater < nb {
		t.Fatal("high-water mark went backwards")
	}
}

// A corrupt clock file is refused, not ignored.
func TestCorruptKeyClockRefused(t *testing.T) {
	state := t.TempDir()
	k1 := newEdSigner()
	creds := &credentials{CommandPublicKey: hex.EncodeToString(k1.pub)}
	if err := os.WriteFile(keyClockPath(state), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCommandKeys(state, "DEV-1", creds, nil); err == nil {
		t.Fatal("corrupt key clock accepted")
	}
}
