//go:build linux || darwin

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/securityiq/agent/internal/agent"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fakeService records calls; on Start it optionally writes the health file
// the way a healthy new agent would.
type fakeService struct {
	stateDir string
	exe      string
	healthy  bool
	calls    []string
}

func (f *fakeService) Stop(context.Context) error { f.calls = append(f.calls, "stop"); return nil }

func (f *fakeService) Start(context.Context) error {
	f.calls = append(f.calls, "start")
	if f.healthy {
		raw, _ := json.Marshal(healthRecord{Version: "2.0.0", PID: 1, At: time.Now().UTC().Add(time.Second)})
		return os.WriteFile(healthPath(f.stateDir), raw, 0o600)
	}
	return nil
}

func script(version string) []byte {
	return []byte("#!/bin/sh\necho \"securityiq-agent " + version + " (fact schema 1.0.0, platform test)\"\n")
}

func stage(t *testing.T, state string, version string, data []byte) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	creds, _ := json.Marshal(map[string]string{
		"tenant_id": "t", "client_certificate": "x", "command_public_key": hex.EncodeToString(pub),
	})
	if err := os.WriteFile(filepath.Join(state, "controlplane.json"), creds, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(state, "artifacts", "ARTIFACT_KIND_AGENT_BINARY")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		version: data, version + ".sig": signArtifact(priv, version, data), "current": data,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func setup(t *testing.T) (state, exe string) {
	state = t.TempDir()
	exe = filepath.Join(t.TempDir(), "securityiq-agent")
	if err := os.WriteFile(exe, script("1.0.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	stage(t, state, "2.0.0", script("2.0.0"))
	return state, exe
}

func TestApplyUpdateSwapsWhenHealthy(t *testing.T) {
	state, exe := setup(t)
	sc := &fakeService{stateDir: state, exe: exe, healthy: true}
	if code := applyUpdateAt(state, exe, sc, 20*time.Second); code != 0 {
		t.Fatalf("exit %d, calls %v", code, sc.calls)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != string(script("2.0.0")) {
		t.Fatal("new binary not installed")
	}
	prev, _ := os.ReadFile(exe + ".previous")
	if string(prev) != string(script("1.0.0")) {
		t.Fatal("previous binary not kept")
	}
	// Running again is a no-op.
	sc.calls = nil
	if code := applyUpdateAt(state, exe, sc, time.Second); code != 0 || len(sc.calls) != 0 {
		t.Fatalf("second run: exit %d, calls %v", code, sc.calls)
	}
}

func TestApplyUpdateRollsBackWhenUnhealthy(t *testing.T) {
	state, exe := setup(t)
	sc := &fakeService{stateDir: state, exe: exe}
	if code := applyUpdateAt(state, exe, sc, time.Second); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != string(script("1.0.0")) {
		t.Fatal("previous binary not restored")
	}
	if want := []string{"stop", "start", "stop", "start"}; len(sc.calls) != len(want) {
		t.Fatalf("calls %v, want %v", sc.calls, want)
	}
	// The rejected build is not retried.
	sc.calls = nil
	if code := applyUpdateAt(state, exe, sc, time.Second); code != 0 || len(sc.calls) != 0 {
		t.Fatalf("retry: exit %d, calls %v", code, sc.calls)
	}
}

func TestApplyUpdateRefusesWrongVersion(t *testing.T) {
	state, exe := setup(t)
	stage(t, state, "2.0.0", script("6.6.6")) // signed, but reports another version
	sc := &fakeService{stateDir: state, exe: exe, healthy: true}
	if code := applyUpdateAt(state, exe, sc, time.Second); code != 1 || len(sc.calls) != 0 {
		t.Fatalf("exit %d, calls %v", code, sc.calls)
	}
}

func TestApplyUpdateRefusesBadSignature(t *testing.T) {
	state, exe := setup(t)
	sig := filepath.Join(state, "artifacts", "ARTIFACT_KIND_AGENT_BINARY", "2.0.0.sig")
	if err := os.WriteFile(sig, make([]byte, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	sc := &fakeService{stateDir: state, exe: exe, healthy: true}
	if code := applyUpdateAt(state, exe, sc, time.Second); code != 1 || len(sc.calls) != 0 {
		t.Fatalf("exit %d, calls %v", code, sc.calls)
	}
}

func TestVersionOrdering(t *testing.T) {
	cases := []struct {
		cand, inst  string
		older, okay bool
	}{
		{"1.4.0", "1.3.9", false, true},
		{"1.10.0", "1.9.9", false, true},
		{"1.4.0", "1.4.0", true, true},
		{"1.3.0", "1.4.0", true, true},
		{"v2.0", "1.9.9", false, true},
		{"1.4.0", "0.1.0-dev", false, false},
		{"1.4.0-rc1", "1.3.0", false, false},
	}
	for _, c := range cases {
		older, ok := versionOlderOrEqual(c.cand, c.inst)
		if older != c.older || ok != c.okay {
			t.Errorf("%s vs %s: got (%v,%v) want (%v,%v)", c.cand, c.inst, older, ok, c.older, c.okay)
		}
	}
}

// signArtifact signs an agent binary over the SR-07 artefact signing bytes.
func signArtifact(priv ed25519.PrivateKey, version string, data []byte) []byte {
	sum := sha256.Sum256(data)
	return ed25519.Sign(priv, agent.ArtifactSigningBytes("ARTIFACT_KIND_AGENT_BINARY", version, "", "", sum[:]))
}

// Lane agentctl: a rollback request restores the previous binary when the
// installed one is the named build, and rejects that build.
func TestApplyUpdateRollbackRequest(t *testing.T) {
	state, exe := setup(t)
	sc := &fakeService{stateDir: state, exe: exe, healthy: true}
	if code := applyUpdateAt(state, exe, sc, 20*time.Second); code != 0 {
		t.Fatalf("update: exit %d", code)
	}
	bad, _ := fileSHA256(exe)
	req, _ := json.Marshal(map[string]string{"version": "2.0.0", "sha256": bad, "command_id": "c-1"})
	if err := os.WriteFile(filepath.Join(state, "update", "rollback-request.json"), req, 0o600); err != nil {
		t.Fatal(err)
	}
	sc.calls = nil
	if code := applyUpdateAt(state, exe, sc, time.Second); code != 0 {
		t.Fatalf("rollback: exit %d, calls %v", code, sc.calls)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != string(script("1.0.0")) {
		t.Fatal("previous binary not restored")
	}
	if !isRejected(filepath.Join(state, "update"), bad) {
		t.Fatal("bad build not rejected")
	}
	if _, err := os.Stat(filepath.Join(state, "update", "rollback-request.json")); !os.IsNotExist(err) {
		t.Fatal("request not removed")
	}
}
