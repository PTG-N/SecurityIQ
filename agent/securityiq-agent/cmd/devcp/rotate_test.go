package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/policy"
	"github.com/securityiq/agent/internal/sigkey"
)

// testClock is shared by devcp (which key signs) and the agent (which keys
// it accepts), so a test can jump both past not_before and the grace period.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// rotationHarness is devcp plus a real agent that can be restarted on the
// same state directory.
type rotationHarness struct {
	t       *testing.T
	s       *server
	dir     string
	state   string
	clock   *testClock
	roots   *x509.CertPool
	token   string
	agentLg *syncBuffer
	a       *agent.Agent
	stop    func()
}

func (h *rotationHarness) startAgent() {
	h.t.Helper()
	a, err := agent.New(agent.Config{ServerURL: h.s.URL(), StateDir: h.state, EnrolmentToken: h.token, RootCAs: h.roots,
		Logger: log.New(h.agentLg, "", 0), UploadInterval: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
		KeyClock: h.clock.Now})
	if err != nil {
		h.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	h.a = a
	h.stop = func() { cancel(); <-done }
}

// reportedKey is the command_key_sha256 the agent last sent.
func (h *rotationHarness) reportedKey() string {
	d, err := h.s.resolveDevice("first")
	if err != nil {
		return ""
	}
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	return d.CommandKeySHA256
}

// sendSignedBy queues REFRESH_POLICY signed by signer and returns its
// final status and detail as the agent reported them.
func (h *rotationHarness) sendSignedBy(signer crypto.Signer) (string, string) {
	h.t.Helper()
	now := time.Now()
	c := command.Command{ID: "rot-" + dummyUUID(), Type: command.RefreshPolicy, DeviceID: h.a.DeviceID(),
		IssuedAt: now.Add(-5 * time.Second).Truncate(time.Second), ExpiresAt: now.Add(5 * time.Minute).Truncate(time.Second)}
	sig, err := signWith(signer, c.SigningBytes())
	if err != nil {
		h.t.Fatal(err)
	}
	c.Signature = sig
	h.s.push(h.a.DeviceID(), controlplane.ServerMessage{Command: &c})
	var status, detail string
	waitFor(h.t, "result of "+c.ID, func() bool {
		h.s.mu.Lock()
		defer h.s.mu.Unlock()
		for _, r := range h.s.records {
			if r.Result != nil && r.Result.CommandID == c.ID {
				status, detail = r.Result.Status, r.Result.Detail
				return true
			}
		}
		return false
	})
	return status, detail
}

func (h *rotationHarness) rotationRecord() string {
	b, _ := os.ReadFile(filepath.Join(h.state, "command-key-rotation.json"))
	return string(b)
}

func TestKeyRotationAgainstDevcp(t *testing.T) {
	for _, alg := range []string{"p256", "ed25519"} {
		t.Run(alg, func(t *testing.T) { testKeyRotationAgainstDevcp(t, alg) })
	}
}

func testKeyRotationAgainstDevcp(t *testing.T, alg string) {
	clock := &testClock{t: time.Now()}
	dir := t.TempDir()
	out := &syncBuffer{}
	s, err := newServer(serveOptions{Dir: dir, Addr: "127.0.0.1:0", AdminAddr: "127.0.0.1:0", KeyAlg: alg,
		PollHold: 300 * time.Millisecond, Out: out, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	defer func() { cancel(); <-done }()

	caPEM, _ := os.ReadFile(filepath.Join(dir, caCertFile))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	h := &rotationHarness{t: t, s: s, dir: dir, state: t.TempDir(), clock: clock, roots: roots,
		token: strings.TrimSpace(readFile(t, filepath.Join(dir, "enrolment.token"))), agentLg: &syncBuffer{}}
	h.startAgent()
	defer func() { h.stop() }()

	oldKey := s.keys.cmd
	oldSHA := agent.KeySHA256(s.keys.cmdPub)
	waitFor(t, "first poll with the enrolment key", func() bool { return h.reportedKey() == oldSHA })
	if code, out := cli(t, "policy", "-dir", dir, "-wait", "10", "first", filepath.Join("examples", "test-policy.json")); code != 0 {
		t.Fatalf("policy: %s", out)
	}
	// An artefact installed under the old key.
	const catKind = "ARTIFACT_KIND_QUERY_CATALOGUE"
	if err := writeFile0600(filepath.Join(dir, "artifacts", catKind, "7"), []byte(`{"format":"x"}`)); err != nil {
		t.Fatal(err)
	}
	updateState := func(want string) {
		t.Helper()
		if code, out := cli(t, "update", "-dir", dir, "first", catKind, "7"); code != 0 {
			t.Fatalf("update: %s", out)
		}
		waitFor(t, "update status "+want, func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, r := range s.records {
				if u := r.UpdateStatus; u != nil && u.Kind == catKind && strings.Contains(u.State+": "+u.Detail, want) {
					return true
				}
			}
			return false
		})
	}
	updateState("applied: available to modules")

	// 1. rotate-key: the agent stores the rotation but keeps the old key
	//    until not_before.
	code, cliOut := cli(t, "rotate-key", "-dir", dir, "-not-before", "+1h")
	if code != 0 || !strings.Contains(cliOut, "new ") {
		t.Fatalf("rotate-key: %d %s", code, cliOut)
	}
	if code, out := cli(t, "rotate-key", "-dir", dir, "-not-before", "+2h"); code == 0 {
		t.Fatalf("second rotation accepted while one is pending: %s", out)
	}
	newKey := s.keys.rot.next
	newSHA := agent.KeySHA256(s.keys.rot.nextPub)
	nb := time.Unix(s.keys.rot.NotBefore, 0)
	waitFor(t, "rotation stored by the agent", func() bool { return strings.Contains(h.rotationRecord(), `"not_before"`) })
	firstRotation, err := s.keys.rotationFor(h.a.DeviceID(), oldSHA)
	if err != nil || firstRotation == nil {
		t.Fatal(err)
	}
	if h.reportedKey() != oldSHA {
		t.Fatal("agent switched keys before not_before")
	}
	if st, d := h.sendSignedBy(oldKey); st != "COMMAND_STATUS_SUCCEEDED" {
		t.Fatalf("old key before not_before: %s %s", st, d)
	}
	if st, _ := h.sendSignedBy(newKey); st != "COMMAND_STATUS_REJECTED" {
		t.Fatalf("new key accepted before not_before: %s", st)
	}

	// 2. After not_before: the new key is current and accepted; devcp signs
	//    with it; the policy in force is re-signed with it.
	clock.Set(nb.Add(time.Second))
	waitFor(t, "agent reports the new key", func() bool { return h.reportedKey() == newSHA })
	if code, out := cli(t, "send", "-dir", dir, "-wait", "10", "first", "REFRESH_POLICY"); code != 0 || !strings.Contains(out, "SUCCEEDED") {
		t.Fatalf("command signed by the new key: %d %s", code, out)
	}
	if st, d := h.sendSignedBy(newKey); st != "COMMAND_STATUS_SUCCEEDED" {
		t.Fatalf("new key after not_before: %s %s", st, d)
	}
	newVerify, _ := sigkey.Parse(s.keys.rot.nextPub)
	waitFor(t, "policy re-signed with the new key", func() bool {
		ps, err := policy.OpenStore(filepath.Join(h.state, "policy"), newVerify)
		return err == nil && ps.Current() != nil
	})

	// The artefact is re-signed: same version and bytes, new signature.
	updateState("signature by the current command key stored")
	if _, v, err := agent.ReadVerifiedArtifact(h.state, newVerify, catKind); err != nil || v != "7" {
		t.Fatalf("artefact does not verify with the new key alone: %v", err)
	}

	// 3. Grace period: the old key still works.
	clock.Set(nb.Add(agent.KeyRotationGrace - time.Minute))
	if st, d := h.sendSignedBy(oldKey); st != "COMMAND_STATUS_SUCCEEDED" {
		t.Fatalf("old key inside the grace period: %s %s", st, d)
	}

	// 4. A forged rotation (signed by a key the agent never trusted) is refused.
	evil, _ := newCommandKey(alg)
	evilPub, _ := publicKeyBytes(evil)
	forgedNB := nb.Add(time.Hour).Unix()
	fsig, _ := signWith(evil, agent.KeyRotationSigningBytes(h.a.DeviceID(), evilPub, forgedNB))
	before := h.rotationRecord()
	s.mu.Lock()
	s.testRotations = map[string]*controlplane.KeyRotation{h.a.DeviceID(): {NewPublicKey: evilPub,
		NotBefore: controlplane.UnixTime(forgedNB), Signature: fsig}}
	s.mu.Unlock()
	waitFor(t, "forged rotation refused", func() bool {
		return strings.Contains(h.agentLg.String(), "signature does not verify with the current command key")
	})
	if h.rotationRecord() != before || h.reportedKey() != newSHA {
		t.Fatal("forged rotation changed the agent's keys")
	}

	// 5. After the grace period: the old key is refused.
	clock.Set(nb.Add(agent.KeyRotationGrace + time.Second))
	if st, d := h.sendSignedBy(oldKey); st != "COMMAND_STATUS_REJECTED" || !strings.Contains(d, "bad signature") {
		t.Fatalf("old key after the grace period: %s %s", st, d)
	}
	if st, d := h.sendSignedBy(newKey); st != "COMMAND_STATUS_SUCCEEDED" {
		t.Fatalf("new key after the grace period: %s %s", st, d)
	}

	// 6. A second rotation, then a replay of the first one: refused.
	if code, out := cli(t, "rotate-key", "-dir", dir, "-not-before", "+1h"); code != 0 {
		t.Fatalf("second rotate-key: %s", out)
	}
	thirdSHA := agent.KeySHA256(s.keys.rot.nextPub)
	waitFor(t, "second rotation stored", func() bool { return strings.Contains(h.rotationRecord(), hexOf(s.keys.rot.nextPub)) })
	recordAfterSecond := h.rotationRecord()
	s.mu.Lock()
	s.testRotations = map[string]*controlplane.KeyRotation{h.a.DeviceID(): firstRotation}
	s.mu.Unlock()
	waitFor(t, "replayed rotation refused", func() bool {
		return strings.Contains(h.agentLg.String(), "replayed or older")
	})
	if h.rotationRecord() != recordAfterSecond {
		t.Fatal("replayed rotation changed the record")
	}

	// 7. Restart: the state survives. Before the second not_before the
	//    agent still reports the second key and refuses the first.
	h.stop()
	h.agentLg = &syncBuffer{}
	s.mu.Lock()
	for _, d := range s.devices {
		d.CommandKeySHA256 = ""
	}
	s.mu.Unlock()
	h.startAgent()
	waitFor(t, "restarted agent reports the second key", func() bool { return h.reportedKey() == newSHA })
	if st, _ := h.sendSignedBy(oldKey); st != "COMMAND_STATUS_REJECTED" {
		t.Fatal("restart brought the first key back")
	}
	if st, d := h.sendSignedBy(newKey); st != "COMMAND_STATUS_SUCCEEDED" {
		t.Fatalf("restart lost the second key: %s %s", st, d)
	}
	clock.Set(time.Unix(s.keys.rot.NotBefore, 1))
	waitFor(t, "restarted agent takes the third key at its not_before", func() bool { return h.reportedKey() == thirdSHA })
	if code, out := cli(t, "devices", "-dir", dir); code != 0 || !strings.Contains(out, "command key: "+thirdSHA[:16]) {
		t.Fatalf("devices does not show the key: %s", out)
	}
	var rec map[string]interface{}
	if err := json.Unmarshal([]byte(h.rotationRecord()), &rec); err != nil || rec["device_id"] != h.a.DeviceID() {
		t.Fatalf("rotation record: %v %v", rec, err)
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}
