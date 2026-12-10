package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/sigkey"
)

// Command-key rotation (security review SR-22; docs/agent/WIRE.md
// "Command key rotation").
//
// The command key learned at enrolment verifies every command, policy,
// artefact and software manifest. A session poll response may carry a
// key_rotation, signed by the agent's CURRENT command key, that names a
// new key and the Unix time (not_before) from which it applies. The agent
// then accepts signatures from either key for KeyRotationGrace from
// not_before, and only from the new key afterwards.
const (
	KeyRotationDomain = "securityiq-key-rotation-v1"
	KeyRotationGrace  = 24 * time.Hour
	keyRotationFile   = "command-key-rotation.json"
)

// KeyRotationSigningBytes is what the current command key signs for a
// rotation: length-prefixed fields, `<decimal byte length>:<bytes>\n`, in
// this order: the domain, the device id, the lowercase hex SHA-256 of the
// new key's bytes (as sent in new_public_key) and not_before as a decimal
// string. WIRE.md has a golden vector.
func KeyRotationSigningBytes(deviceID string, newKey []byte, notBefore int64) []byte {
	var b strings.Builder
	for _, f := range []string{KeyRotationDomain, deviceID, KeySHA256(newKey), strconv.FormatInt(notBefore, 10)} {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// KeySHA256 is the lowercase hex SHA-256 of a command key's bytes (the
// encoding sigkey.Parse accepts). It is what the agent reports in
// command_key_sha256.
func KeySHA256(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

// rotationRecord is <state>/command-key-rotation.json: the last accepted
// rotation. It is kept after the grace period, because its not_before is
// the replay floor for every later rotation.
type rotationRecord struct {
	DeviceID          string    `json:"device_id"`
	PreviousPublicKey string    `json:"previous_public_key"` // hex; current when the rotation arrived
	NewPublicKey      string    `json:"new_public_key"`      // hex
	NotBefore         int64     `json:"not_before"`          // Unix seconds
	Signature         string    `json:"signature"`           // hex, canonical form, by the previous key
	AcceptedAt        time.Time `json:"accepted_at"`
}

// ErrKeyRotationRefused wraps every refused rotation.
var ErrKeyRotationRefused = errors.New("command key rotation refused")

// commandKeys is the agent's command-key ring. It implements
// sigkey.Verifier, so the command verifier, the policy store and every
// artefact check go through it. The zero value and nil verify nothing.
type commandKeys struct {
	stateDir string
	deviceID string
	now      func() time.Time

	mu       sync.RWMutex
	enrolled sigkey.PublicKey
	rec      *rotationRecord
	prev     sigkey.PublicKey // rec's previous key
	next     sigkey.PublicKey // rec's new key
}

var _ sigkey.Verifier = (*commandKeys)(nil)

// loadCommandKeys builds the key ring from the enrolment credentials and
// the stored rotation record, if any. deviceID may be "" (apply-update
// does not load the identity); then the record's own device id is used.
// A record that fails its trust checks or does not verify is an error,
// never ignored: ignoring it would fall back to the old key.
func loadCommandKeys(stateDir, deviceID string, creds *credentials, now func() time.Time) (*commandKeys, error) {
	if creds == nil {
		return nil, errors.New("device is not enrolled: no command key")
	}
	enrolled, err := creds.commandKey()
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	k := &commandKeys{stateDir: stateDir, deviceID: deviceID, now: now, enrolled: enrolled}
	rec, err := readRotationRecord(stateDir)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return k, nil
	}
	if deviceID != "" && rec.DeviceID != deviceID {
		return nil, fmt.Errorf("command key rotation record is for device %q, not %q", rec.DeviceID, deviceID)
	}
	prev, next, err := rec.keys()
	if err != nil {
		return nil, err
	}
	k.deviceID = rec.DeviceID
	k.rec, k.prev, k.next = rec, prev, next
	return k, nil
}

func rotationPath(stateDir string) string { return filepath.Join(stateDir, keyRotationFile) }

func readRotationRecord(stateDir string) (*rotationRecord, error) {
	path := rotationPath(stateDir)
	if err := config.CheckPrivateFile(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("command key rotation record: %w", err)
	}
	raw, err := readLimited(path, 16<<10)
	if err != nil {
		return nil, fmt.Errorf("command key rotation record: %w", err)
	}
	var rec rotationRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("command key rotation record is corrupt: %w", err)
	}
	return &rec, nil
}

// keys parses both keys and re-verifies the stored signature, so a
// corrupted or hand-edited record is refused.
func (r *rotationRecord) keys() (prev, next sigkey.PublicKey, err error) {
	bad := func(what string) (sigkey.PublicKey, sigkey.PublicKey, error) {
		return sigkey.PublicKey{}, sigkey.PublicKey{}, fmt.Errorf("command key rotation record: %s", what)
	}
	pb, err1 := hex.DecodeString(r.PreviousPublicKey)
	nb, err2 := hex.DecodeString(r.NewPublicKey)
	sig, err3 := hex.DecodeString(r.Signature)
	if err1 != nil || err2 != nil || err3 != nil || r.DeviceID == "" || r.NotBefore <= 0 {
		return bad("malformed")
	}
	if prev, err = sigkey.Parse(pb); err != nil {
		return bad("previous key: " + err.Error())
	}
	if next, err = sigkey.Parse(nb); err != nil {
		return bad("new key: " + err.Error())
	}
	if !prev.Verify(KeyRotationSigningBytes(r.DeviceID, nb, r.NotBefore), sig) {
		return bad("signature does not verify")
	}
	return prev, next, nil
}

// keysAt returns the keys whose signatures are accepted at t.
func (c *commandKeys) keysAt(t time.Time) []sigkey.PublicKey {
	if c.rec == nil {
		return []sigkey.PublicKey{c.enrolled}
	}
	nb := time.Unix(c.rec.NotBefore, 0)
	switch {
	case t.Before(nb):
		return []sigkey.PublicKey{c.prev}
	case t.Before(nb.Add(KeyRotationGrace)):
		return []sigkey.PublicKey{c.next, c.prev}
	default:
		return []sigkey.PublicKey{c.next}
	}
}

// currentAt is the key the agent treats as current at t: the new key from
// not_before on.
func (c *commandKeys) currentAt(t time.Time) sigkey.PublicKey {
	if c.rec == nil {
		return c.enrolled
	}
	if t.Before(time.Unix(c.rec.NotBefore, 0)) {
		return c.prev
	}
	return c.next
}

// Valid reports whether the ring can verify anything.
func (c *commandKeys) Valid() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.enrolled.Valid()
}

// Verify accepts a signature from any key accepted now.
func (c *commandKeys) Verify(msg, sig []byte) bool {
	_, ok := c.verify(msg, sig)
	return ok
}

// verify also returns the signature in the canonical form of the key that
// verified it (sigkey.PublicKey.Canonical), for storing.
func (c *commandKeys) verify(msg, sig []byte) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, k := range c.keysAt(c.now()) {
		if k.Verify(msg, sig) {
			return k.Canonical(sig), true
		}
	}
	return nil, false
}

// verifyCurrent accepts a signature only from the current key.
func (c *commandKeys) verifyCurrent(msg, sig []byte) bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.currentAt(c.now()).Verify(msg, sig)
}

// CurrentSHA256 is command_key_sha256 for the session poll.
func (c *commandKeys) CurrentSHA256() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return KeySHA256(c.currentAt(c.now()).Bytes())
}

// Accept checks and stores a rotation. It returns false with a nil error
// when this exact rotation is already recorded (the control plane repeats
// it until the agent reports the new key).
func (c *commandKeys) Accept(r controlplane.KeyRotation) (bool, error) {
	if c == nil {
		return false, fmt.Errorf("%w: no command key", ErrKeyRotationRefused)
	}
	refuse := func(format string, a ...interface{}) (bool, error) {
		return false, fmt.Errorf("%w: %s", ErrKeyRotationRefused, fmt.Sprintf(format, a...))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	nb := int64(r.NotBefore)
	if nb <= 0 {
		return refuse("not_before must be a positive Unix time")
	}
	if c.deviceID == "" {
		return refuse("device id unknown")
	}
	newKey, err := sigkey.Parse(r.NewPublicKey)
	if err != nil {
		return refuse("new key: %v", err)
	}
	if c.rec != nil {
		if nb == c.rec.NotBefore && bytes.Equal(newKey.Bytes(), c.next.Bytes()) {
			return false, nil // already accepted
		}
		if nb <= c.rec.NotBefore {
			return refuse("not_before %d is not after the last accepted rotation's (%d): replayed or older", nb, c.rec.NotBefore)
		}
	}
	now := c.now()
	cur := c.currentAt(now)
	if !cur.Verify(KeyRotationSigningBytes(c.deviceID, r.NewPublicKey, nb), r.Signature) {
		return refuse("signature does not verify with the current command key")
	}
	if bytes.Equal(newKey.Bytes(), cur.Bytes()) {
		return refuse("the new key is the current key")
	}
	rec := &rotationRecord{
		DeviceID:          c.deviceID,
		PreviousPublicKey: hex.EncodeToString(cur.Bytes()),
		NewPublicKey:      hex.EncodeToString(newKey.Bytes()),
		NotBefore:         nb,
		Signature:         hex.EncodeToString(cur.Canonical(r.Signature)),
		AcceptedAt:        now.UTC(),
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return false, err
	}
	if err := writeFileAtomic(rotationPath(c.stateDir), raw); err != nil {
		return false, fmt.Errorf("storing the new command key: %w", err)
	}
	c.rec, c.prev, c.next = rec, cur, newKey
	return true, nil
}

// forgetRotation removes a rotation record left by an earlier enrolment:
// a fresh enrolment's key is the only trust anchor.
func forgetRotation(stateDir string) error {
	err := os.Remove(rotationPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
