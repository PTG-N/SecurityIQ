// PoC (security review 2, 11 Dec 2026, SR2-01 and SR2-02). NOT part of the build.
// Copy into internal/agent/ of a TEMPORARY copy of the agent tree (it reuses
// the helpers in keyring_test.go) and run:
//
//	go test -run TestPoC2 -v ./internal/agent/
package agent

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// SR2-01: once the grace period has ended, moving the device clock back
// before not_before makes the RETIRED key the only key the agent accepts.
func TestPoC2RetiredKeyAcceptedAfterClockRollback(t *testing.T) {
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
	// Restart with the clock set back (bad RTC, spoofed NTP, VM snapshot).
	clock.Set(start)
	ring2, err := loadCommandKeys(state, dev, creds, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if ring2.Verify(msg, k1.sign(msg)) && !ring2.Verify(msg, k2.sign(msg)) {
		t.Logf("CONFIRMED: after clock rollback the retired key verifies and the new key does not; reported key %s (old)", ring2.CurrentSHA256()[:12])
	} else {
		t.Log("not reproduced")
	}
}

// SR2-02: the stored rotation record is self-certifying. A record whose
// previous key is NOT the enrolment key (nor any key the agent ever held)
// loads, and the attacker's key then verifies commands.
func TestPoC2UnanchoredRotationRecord(t *testing.T) {
	const dev = "DEV-1"
	state := t.TempDir()
	enrolled, evilPrev, evilNext := newEdSigner(), newEdSigner(), newEdSigner()
	creds := &credentials{CommandPublicKey: hex.EncodeToString(enrolled.pub)}
	nb := time.Now().Add(-48 * time.Hour).Unix()
	rec := rotationRecord{DeviceID: dev, PreviousPublicKey: hex.EncodeToString(evilPrev.pub),
		NewPublicKey: hex.EncodeToString(evilNext.pub), NotBefore: nb,
		Signature: hex.EncodeToString(evilPrev.sign(KeyRotationSigningBytes(dev, evilNext.pub, nb)))}
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(rotationPath(state), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ring, err := loadCommandKeys(state, dev, creds, nil)
	if err != nil {
		t.Logf("not reproduced: %v", err)
		return
	}
	msg := []byte("command")
	if ring.Verify(msg, evilNext.sign(msg)) && !ring.Verify(msg, enrolled.sign(msg)) {
		t.Log("CONFIRMED: a forged, self-signed rotation record replaces the enrolment key")
	}
}
