package main

import (
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/sigkey"
)

// Command-key rotation (docs/agent/WIRE.md "Command key rotation").
//
// `devcp rotate-key` generates a new command key of the same type and
// records its not_before. From then on every session poll response to a
// device that does not yet report the new key's SHA-256 carries a
// key_rotation signed, for that device, by the key that was current
// (command-key.pem). From not_before devcp signs commands, policies and
// artefacts with the new key. One rotation at a time: a second rotate-key
// before not_before is refused; after it, the new key is promoted into
// command-key.pem and signs the next rotation.

// devRotation is the rotation devcp has started.
type devRotation struct {
	next       crypto.Signer
	nextPub    []byte
	nextVerify sigkey.PublicKey
	NotBefore  int64 // Unix seconds
}

type rotationFileBody struct {
	NotBefore    int64  `json:"not_before"`
	NewPublicKey []byte `json:"new_public_key"`
}

// loadRotation reads a rotation started earlier, if any.
func loadRotation(dir, alg string) (*devRotation, error) {
	raw, err := os.ReadFile(filepath.Join(dir, rotationFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var body rotationFileBody
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("%s: %w", rotationFile, err)
	}
	signer, err := readPrivateKey(filepath.Join(dir, nextKeyFile))
	if err != nil {
		return nil, fmt.Errorf("new command key: %w", err)
	}
	return newDevRotation(signer, alg, body.NotBefore)
}

func newDevRotation(signer crypto.Signer, alg string, notBefore int64) (*devRotation, error) {
	pub, err := publicKeyBytes(signer)
	if err != nil {
		return nil, err
	}
	v, err := sigkey.Parse(pub)
	if err != nil {
		return nil, err
	}
	if (alg == "ed25519") != (v.Algorithm() == "Ed25519") {
		return nil, fmt.Errorf("new command key is %s, not %s", v.Algorithm(), alg)
	}
	sig, err := signWith(signer, []byte("devcp self-check"))
	if err != nil || !v.Verify([]byte("devcp self-check"), sig) {
		return nil, errors.New("new command key self-check failed")
	}
	return &devRotation{next: signer, nextPub: pub, nextVerify: v, NotBefore: notBefore}, nil
}

// active returns the signer, public key and verifier in force now.
func (k *keyset) active() (crypto.Signer, []byte, sigkey.PublicKey) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.rot != nil && !k.now().Before(time.Unix(k.rot.NotBefore, 0)) {
		return k.rot.next, k.rot.nextPub, k.rot.nextVerify
	}
	return k.cmd, k.cmdPub, k.verifyKey
}

// activePub is the command_public_key given to a device enrolling now.
func (k *keyset) activePub() []byte {
	_, pub, _ := k.active()
	return pub
}

// verifier checks signatures with the key in force now (self-checks).
func (k *keyset) verifier() sigkey.PublicKey {
	_, _, v := k.active()
	return v
}

// rotationFor is the key_rotation to send to a device that reported
// reportedSHA as its current key, or nil.
func (k *keyset) rotationFor(deviceID, reportedSHA string) (*controlplane.KeyRotation, error) {
	k.mu.Lock()
	rot, signer := k.rot, k.cmd
	k.mu.Unlock()
	if rot == nil || reportedSHA == agent.KeySHA256(rot.nextPub) {
		return nil, nil
	}
	sig, err := signWith(signer, agent.KeyRotationSigningBytes(deviceID, rot.nextPub, rot.NotBefore))
	if err != nil {
		return nil, err
	}
	return &controlplane.KeyRotation{NewPublicKey: append([]byte(nil), rot.nextPub...),
		NotBefore: controlplane.UnixTime(rot.NotBefore), Signature: sig}, nil
}

// rotate starts a rotation to a freshly generated key from notBefore.
func (k *keyset) rotate(notBefore int64) (*devRotation, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	if k.rot != nil {
		if now.Before(time.Unix(k.rot.NotBefore, 0)) {
			return nil, fmt.Errorf("a rotation is already pending until %s; wait for it", time.Unix(k.rot.NotBefore, 0).UTC().Format(time.RFC3339))
		}
		if notBefore <= k.rot.NotBefore {
			return nil, errors.New("not_before must be later than the previous rotation's")
		}
		// Promote the previous new key: it signs this rotation.
		if err := writePEM(filepath.Join(k.dir, commandKeyFile), "PRIVATE KEY", mustPKCS8(k.rot.next)); err != nil {
			return nil, err
		}
		k.cmd, k.cmdPub, k.verifyKey = k.rot.next, k.rot.nextPub, k.rot.nextVerify
		k.rot = nil
	}
	alg := "p256"
	if _, ok := k.cmd.(ed25519.PrivateKey); ok {
		alg = "ed25519"
	}
	signer, err := newCommandKey(alg)
	if err != nil {
		return nil, err
	}
	rot, err := newDevRotation(signer, alg, notBefore)
	if err != nil {
		return nil, err
	}
	if err := writePEM(filepath.Join(k.dir, nextKeyFile), "PRIVATE KEY", mustPKCS8(signer)); err != nil {
		return nil, err
	}
	body, _ := json.MarshalIndent(rotationFileBody{NotBefore: notBefore, NewPublicKey: rot.nextPub}, "", "  ")
	if err := writeFile0600(filepath.Join(k.dir, rotationFile), body); err != nil {
		return nil, err
	}
	k.rot = rot
	return rot, nil
}

// ── Admin API and CLI ────────────────────────────────────────────────────

type rotateRequest struct {
	// NotBefore is Unix seconds; 0 means now + InSeconds.
	NotBefore int64 `json:"not_before"`
	InSeconds int64 `json:"in_seconds"`
}

type rotateResponse struct {
	NewKeySHA256 string    `json:"new_key_sha256"`
	Algorithm    string    `json:"algorithm"`
	NotBefore    time.Time `json:"not_before"`
	GraceEnds    time.Time `json:"grace_ends"`
}

func (s *server) adminRotateKey(w http.ResponseWriter, r *http.Request) {
	var req rotateRequest
	if !decodeAdmin(w, r, &req) {
		return
	}
	nb := req.NotBefore
	if nb == 0 {
		if req.InSeconds < 0 {
			adminError(w, http.StatusBadRequest, "in_seconds must not be negative")
			return
		}
		nb = s.keys.now().Unix() + req.InSeconds
	}
	rot, err := s.keys.rotate(nb)
	if err != nil {
		adminError(w, http.StatusConflict, "%v", err)
		return
	}
	at := time.Unix(rot.NotBefore, 0).UTC()
	resp := rotateResponse{NewKeySHA256: agent.KeySHA256(rot.nextPub), Algorithm: rot.nextVerify.Algorithm(),
		NotBefore: at, GraceEnds: at.Add(agent.KeyRotationGrace)}
	s.say("ROTATE new %s command key %s from %s; the old key is accepted until %s",
		resp.Algorithm, resp.NewKeySHA256[:16], at.Format(time.RFC3339), resp.GraceEnds.Format(time.RFC3339))
	// Wake every waiting poll so the rotation goes out at once.
	s.mu.Lock()
	var chans []chan struct{}
	for id := range s.devices {
		chans = append(chans, s.wakeLocked(id))
	}
	s.mu.Unlock()
	for _, ch := range chans {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	writeJSON(w, resp)
}

// cmdRotateKey is `devcp rotate-key [-not-before +1m|<unix seconds>]`.
func cmdRotateKey(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rotate-key", flag.ContinueOnError)
	dir := dirFlag(fs)
	nb := fs.String("not-before", "+1m", "when the new key takes over: +DURATION from now (e.g. +1m, +2h) or Unix seconds")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return fmt.Errorf("rotate-key takes no arguments, got %v", pos)
	}
	var req rotateRequest
	if strings.HasPrefix(*nb, "+") {
		d, err := time.ParseDuration(strings.TrimPrefix(*nb, "+"))
		if err != nil || d < 0 {
			return fmt.Errorf("-not-before %q: want +DURATION such as +1m", *nb)
		}
		req.InSeconds = int64(d / time.Second)
	} else {
		n, err := strconv.ParseInt(*nb, 10, 64)
		if err != nil || n <= 0 {
			return fmt.Errorf("-not-before %q: want +DURATION or Unix seconds", *nb)
		}
		req.NotBefore = n
	}
	c, err := newAdminClient(*dir)
	if err != nil {
		return err
	}
	var r rotateResponse
	if err := c.do(http.MethodPost, "/admin/rotate-key", req, &r); err != nil {
		return err
	}
	fmt.Fprintf(out, "new %s command key %s\n", r.Algorithm, r.NewKeySHA256)
	fmt.Fprintf(out, "takes over at  %s\n", r.NotBefore.Local().Format(time.RFC3339))
	fmt.Fprintf(out, "old key refused from %s\n", r.GraceEnds.Local().Format(time.RFC3339))
	fmt.Fprintln(out, "Every agent gets the rotation on its next poll; `devcp devices` shows the key each agent reports.")
	return nil
}
