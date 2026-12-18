package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/guard"
	"github.com/securityiq/agent/internal/identity"
)

// buildAgent builds this command into a temp dir (once per test binary).
func buildAgent(t *testing.T) string { return buildAgentIn(t, t.TempDir()) }

// buildAgentIn builds into dir (a directory the test does not remove when
// running services keep the binary open).
func buildAgentIn(t *testing.T, dir string) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the agent")
	}
	out := filepath.Join(dir, "securityiq-agent")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	return out
}

// enrolledState makes a state directory that looks enrolled with a
// command key the test holds (no server involved).
func enrolledState(t *testing.T) (dir, deviceID string, priv ed25519.PrivateKey) {
	t.Helper()
	dir = t.TempDir()
	id, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	creds, _ := json.Marshal(map[string]string{"tenant_id": "ten-1", "client_certificate": "", "command_public_key": hex.EncodeToString(pub)})
	if err := os.WriteFile(filepath.Join(dir, "controlplane.json"), creds, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, id.DeviceID, priv
}

// The authorize-uninstall command, as the package hooks run it: refused
// without a token (exit 4), allowed with a signed token (exit 0), refused
// on replay and for another device.
func TestAuthorizeUninstallCLI(t *testing.T) {
	bin := buildAgent(t)
	state, dev, priv := enrolledState(t)
	run := func(args ...string) int {
		c := exec.Command(bin, append([]string{"authorize-uninstall", "--state", state}, args...)...)
		out, _ := c.CombinedOutput()
		t.Logf("authorize-uninstall %v -> %d: %s", args, c.ProcessState.ExitCode(), out)
		return c.ProcessState.ExitCode()
	}
	tok := func(id, device string) string {
		now := time.Now()
		p := guard.TokenSigningBytes(id, device, "ten-1", "uninstall", now.Add(-time.Minute).Unix(), now.Add(time.Hour).Unix())
		f := filepath.Join(t.TempDir(), "token")
		_ = os.WriteFile(f, []byte(guard.FormatToken(p, ed25519.Sign(priv, p))), 0o600)
		return f
	}
	if code := run(); code != exitRefused {
		t.Fatalf("no token: exit %d", code)
	}
	if code := run("--token-file", tok("t-other", "DEV-OTHER")); code != exitRefused {
		t.Fatalf("other device: exit %d", code)
	}
	good := tok("t-1", dev)
	if code := run("--token-file", good); code != 0 {
		t.Fatalf("valid token: exit %d", code)
	}
	if code := run("--token-file", good); code != exitRefused {
		t.Fatalf("replay: exit %d", code)
	}
	if ps := guard.ReadPlannedStop(state); !ps.Valid(time.Now()) || ps.TokenID != "t-1" {
		t.Fatalf("planned stop %+v", ps)
	}
}
