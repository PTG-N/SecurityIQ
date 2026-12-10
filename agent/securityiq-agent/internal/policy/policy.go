// Package policy verifies and stores the signed policy document the control
// plane sends. Each module receives only its own section (module.PolicyConsumer).
//
// A policy is applied only if its signature verifies with the command key
// received at enrolment and its version is newer than the one in force. The
// last good policy is kept on disk, so a restarted agent enforces it before it
// can reach the server.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/securityiq/agent/internal/sigkey"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// SigningDomain separates policy signatures from command signatures.
const SigningDomain = "securityiq-policy-v1"

// Document is one version of the policy.
type Document struct {
	// Version is a decimal integer that increases with every change.
	Version   string                     `json:"version"`
	Sections  map[string]json.RawMessage `json:"sections"`
	Signature []byte                     `json:"signature"`
}

// SigningBytes is the length-prefixed encoding in docs/agent/WIRE.md:
// domain, version, section count, then name and raw JSON per section, sorted.
func (d Document) SigningBytes() []byte {
	var b strings.Builder
	field := func(s string) {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
		b.WriteByte('\n')
	}
	field(SigningDomain)
	field(d.Version)
	names := make([]string, 0, len(d.Sections))
	for n := range d.Sections {
		names = append(names, n)
	}
	sort.Strings(names)
	field(strconv.Itoa(len(names)))
	for _, n := range names {
		field(n)
		field(string(d.Sections[n]))
	}
	return []byte(b.String())
}

// Number returns the version as an integer.
func (d Document) Number() (uint64, error) {
	n, err := strconv.ParseUint(d.Version, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("policy version %q is not a decimal integer", d.Version)
	}
	return n, nil
}

// ErrStale means the document is not newer than the policy in force.
var ErrStale = errors.New("policy version is not newer than the one in force")

// Verify checks the signature and that each section is valid JSON.
func Verify(d Document, key sigkey.Verifier) error {
	if !sigkey.Usable(key) {
		return errors.New("no command key: refusing policy")
	}
	if _, err := d.Number(); err != nil {
		return err
	}
	if !key.Verify(d.SigningBytes(), d.Signature) {
		return errors.New("policy signature does not verify")
	}
	for name, raw := range d.Sections {
		if !json.Valid(raw) {
			return fmt.Errorf("policy section %q is not valid JSON", name)
		}
	}
	return nil
}

// Store keeps the policy in force on disk.
type Store struct {
	path string
	cur  *Document
}

// OpenStore loads the last applied policy from dir, re-verifying it.
// A file that no longer verifies is ignored (and reported), never trusted.
func OpenStore(dir string, key sigkey.Verifier) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "policy.json")}
	raw, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	var d Document
	if err := json.Unmarshal(raw, &d); err != nil {
		return s, fmt.Errorf("stored policy unreadable: %w", err)
	}
	if sigkey.Usable(key) {
		if err := Verify(d, key); err != nil {
			return s, fmt.Errorf("stored policy rejected: %w", err)
		}
		s.cur = &d
	}
	return s, nil
}

// Current returns the policy in force, or nil.
func (s *Store) Current() *Document { return s.cur }

// CurrentVersion is "" when no policy is in force.
func (s *Store) CurrentVersion() string {
	if s.cur == nil {
		return ""
	}
	return s.cur.Version
}

// Accept verifies d, checks it is newer, and persists it atomically.
//
// The same version with byte-identical sections and a different, valid
// signature is a re-signature (after a command-key rotation the control
// plane re-sends the policy in force signed with the new key): the stored
// signature is replaced so the policy still verifies once the old key's
// grace period ends, and ErrStale is returned because nothing changed.
func (s *Store) Accept(d Document, key sigkey.Verifier) error {
	if err := Verify(d, key); err != nil {
		return err
	}
	if s.cur != nil {
		next, _ := d.Number()
		cur, _ := s.cur.Number()
		if next == cur && bytes.Equal(d.SigningBytes(), s.cur.SigningBytes()) && !bytes.Equal(d.Signature, s.cur.Signature) {
			if err := s.persist(d); err != nil {
				return err
			}
			return fmt.Errorf("%w (version %d re-signed)", ErrStale, cur)
		}
		if next <= cur {
			return fmt.Errorf("%w (have %d, got %d)", ErrStale, cur, next)
		}
	}
	return s.persist(d)
}

func (s *Store) persist(d Document) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.cur = &d
	return nil
}
