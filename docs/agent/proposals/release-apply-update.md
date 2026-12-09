# Proposal (release lane): `join`, `apply-update` and the health file

**For:** core lane (`cmd/agent`, `internal/agent`). **Status:** applied by the core lane on 9 Dec 2026 (apply-update also refuses downgrades)
applied. Lands together with `release-windows-service.md` (shared `serve.go`).

## Problem

1. **Enrolment at install time.** The v2 agent enrols only inside `serve`
   (`agent.Run`). Installers need a command that enrols once with the
   one-time token and exits, so the token never has to be stored for the
   service. Today `packaging/common/securityiq-enrol` and
   `scripts/install-agent.ps1` work around it: they start `serve` with the
   token in its environment, wait for `<state>/controlplane.json`, then stop
   it. That works but briefly runs every module outside the service sandbox
   and runs a posture sweep, which records process command lines.
2. **Applying a staged binary.** `handleUpdate` stages a verified binary at
   `<state>/artifacts/ARTIFACT_KIND_AGENT_BINARY/current` and reports
   `downloaded`; nothing applies it. Verifying Ed25519 with the stored command
   key is not possible from PowerShell 5.1 or macOS's LibreSSL, so the
   verification and swap belong in the agent binary.
3. **Health after a swap.** There is no local signal that a new version is
   working; "the process is running" is not enough (a binary that cannot
   reach the control plane must be rolled back).

## Design

- **`securityiq-agent join [--config f] [--ca pem]`** — builds an
  `agent.Agent` with no modules, calls `Enrol` once (2 min timeout), exits
  0 (enrolled or already enrolled), 1 (failed), 2 (no token). The token is
  read from `SECURITYIQ_ENROLMENT_SECRET` (already in `config.Default`).
  The installers detect `join` in the usage text and prefer it.
- **`agent.Config.OnSessionOK func()`** — called after every successful
  session poll. `serve` uses it to write `<state>/health.json`
  (`{version, pid, at}`, at most every 30 s).
- **`agent.StagedAgentBinary(stateDir)`** — reads `current`, finds the signed
  `<version>` file with the same bytes, verifies `<version>.sig` with the
  command key from `controlplane.json`, and returns the verified bytes. Fails
  closed (not enrolled, no matching version file, bad signature).
- **`securityiq-agent apply-update [--config f] [--health-timeout 5m]`** —
  started by the platform wrapper, never by the agent:
  1. lock `<state>/update/lock`; verify again with `StagedAgentBinary`;
  2. skip when the installed binary already has that SHA-256, or the SHA-256
     is in `<state>/update/rejected` (exit 0);
  3. write the verified bytes to `securityiq-agent.new[.exe]` beside the
     installed binary and require `<new> version` to report the artefact
     version (convention: artefact version = `AgentVersion` ldflag);
  4. stop the service; rename installed → `.previous`, new → installed;
  5. start the service; wait until `health.json` carries the new version and
     a time after the swap;
  6. otherwise stop, keep the bad binary as `.failed`, restore `.previous`,
     start, append the SHA-256 to `rejected` (never retried automatically),
     exit 1.
  Service control uses fixed names and argument vectors only: `systemctl
  stop|start securityiq-agent.service` (Linux), `launchctl bootout|bootstrap`
  for `com.securityiq.agent` (macOS), and `OpenSCManagerW` /
  `ControlService` / `StartServiceW` for `SecurityIQAgent` (Windows). No
  command, policy field or artefact chooses what runs (rule 1).
- Wrappers that start it (all in the release lane, already merged-ready):
  `securityiq-agent-update.path` + `.timer` → `securityiq-agent-update.service`
  (Linux, the only unit allowed to write `/usr/bin`), the
  `com.securityiq.agent.updater` LaunchDaemon with `WatchPaths` (macOS), and
  the `SecurityIQ Agent Update` scheduled task running
  `packaging/windows/apply-update.ps1` as SYSTEM (Windows). Until this lands
  they log "no apply-update command" and exit 0.

## Verified (release lane, scratch copy of `feature/endpoint-agent` at c60e9fb)

- `gofmt`, `go vet` (linux, windows, darwin), `go test -race ./...` pass.
- New tests: `internal/agent/staged_test.go` (not enrolled, good signature,
  bad signature, `current` without a signed version file) and
  `cmd/agent/applyupdate_test.go` (swap when healthy and idempotent re-run,
  rollback when unhealthy and no retry, wrong version refused, bad signature
  refused) — the service is faked, the binaries are shell scripts.
- `join` run by hand: no token → exit 2; unreachable server → exit 1. The
  interim `serve`-based enrolment in `securityiq-enrol` was run against a
  fake enrol endpoint inside a mount namespace: enrolled, token not on disk.
- **Finding for core:** a token placed on *any* command line (e.g.
  `sudo env SECURITYIQ_ENROLMENT_SECRET=… apt-get install …`, where `sudo`
  stays the parent) is captured by the posture process table and spooled.
  The installers and docs now only take the token from the environment or a
  file; consider redacting `*SECRET*=`/`*TOKEN*=` argv patterns in
  `internal/collect` as defence in depth.

## Diff `agent/securityiq-agent/internal/agent/agent.go`

```diff
--- a/agent/securityiq-agent/internal/agent/agent.go
+++ b/agent/securityiq-agent/internal/agent/agent.go
@@ -39,6 +39,10 @@
 	Insecure       bool // development only
 	Modules        []module.Module
 	Logger         *log.Logger
+	// OnSessionOK, if set, is called after every successful session poll.
+	// The service wrapper uses it to write the health file that
+	// apply-update waits for after swapping the binary.
+	OnSessionOK func()
 
 	UploadInterval  time.Duration // default 5 s
 	MaxBatch        int           // default 1000 events
@@ -287,6 +291,9 @@
 			continue
 		}
 		backoff.reset()
+		if a.cfg.OnSessionOK != nil {
+			a.cfg.OnSessionOK()
+		}
 		for _, m := range resp.Messages {
 			a.handleMessage(ctx, m)
 		}
```

## New file `agent/securityiq-agent/internal/agent/staged.go`

```go
package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrNothingStaged means no agent binary is waiting to be applied.
var ErrNothingStaged = errors.New("no agent binary is staged")

// StagedBinary is an agent binary that handleUpdate downloaded and staged,
// verified a second time by StagedAgentBinary.
type StagedBinary struct {
	Version string
	SHA256  string // lowercase hex
	Data    []byte // the exact bytes that were verified
}

// StagedAgentBinary reads <state>/artifacts/ARTIFACT_KIND_AGENT_BINARY/current,
// finds the <version> file with the same bytes, and verifies its .sig with
// the command key stored at enrolment. It fails closed: no credentials, no
// matching version, or a bad signature all return an error.
//
// The bytes are returned so the caller writes exactly what was verified
// (the agent may stage a newer binary while the caller runs).
func StagedAgentBinary(stateDir string) (*StagedBinary, error) {
	dir := filepath.Join(stateDir, "artifacts", kindAgentBinary)
	data, err := readLimited(filepath.Join(dir, "current"), artifactLimits[kindAgentBinary])
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNothingStaged
	}
	if err != nil {
		return nil, err
	}
	creds, err := loadCredentials(stateDir)
	if err != nil {
		return nil, fmt.Errorf("credentials: %w", err)
	}
	if creds == nil {
		return nil, errors.New("device is not enrolled: no command key to verify against")
	}
	key, err := creds.commandKey()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || name == "current" || strings.HasPrefix(name, ".") ||
			strings.HasSuffix(name, ".sig") || !versionRe.MatchString(name) {
			continue
		}
		candidate, err := readLimited(filepath.Join(dir, name), artifactLimits[kindAgentBinary])
		if err != nil || !bytes.Equal(candidate, data) {
			continue
		}
		sig, err := readLimited(filepath.Join(dir, name+".sig"), 1024)
		if err != nil {
			return nil, fmt.Errorf("signature for %s: %w", name, err)
		}
		if !ed25519.Verify(key, data, sig) {
			return nil, fmt.Errorf("staged agent binary %s: signature does not verify", name)
		}
		sum := sha256.Sum256(data)
		return &StagedBinary{Version: name, SHA256: hex.EncodeToString(sum[:]), Data: data}, nil
	}
	return nil, errors.New("staged agent binary matches no signed version file")
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", filepath.Base(path), limit)
	}
	return data, nil
}
```

## New file `agent/securityiq-agent/internal/agent/staged_test.go`

```go
package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStagedAgentBinary(t *testing.T) {
	state := t.TempDir()
	if _, err := StagedAgentBinary(state); !errors.Is(err, ErrNothingStaged) {
		t.Fatalf("empty state: got %v, want ErrNothingStaged", err)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	creds := &credentials{TenantID: "t", ClientCertificate: "x", CommandPublicKey: hex.EncodeToString(pub)}
	bin := []byte("new agent binary")

	// Staged but not enrolled: refuse.
	if err := installArtifact(state, kindAgentBinary, "1.2.3", bin, ed25519.Sign(priv, bin)); err != nil {
		t.Fatal(err)
	}
	if _, err := StagedAgentBinary(state); err == nil {
		t.Fatal("verified without a command key")
	}

	if err := creds.save(state); err != nil {
		t.Fatal(err)
	}
	sb, err := StagedAgentBinary(state)
	if err != nil {
		t.Fatal(err)
	}
	if sb.Version != "1.2.3" || string(sb.Data) != string(bin) || len(sb.SHA256) != 64 {
		t.Fatalf("unexpected staged binary %+v", sb)
	}

	// Tampered signature: refuse.
	sigPath := filepath.Join(state, "artifacts", kindAgentBinary, "1.2.3.sig")
	if err := os.WriteFile(sigPath, make([]byte, ed25519.SignatureSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StagedAgentBinary(state); err == nil {
		t.Fatal("accepted a bad signature")
	}

	// current replaced with bytes no version file holds: refuse.
	cur := filepath.Join(state, "artifacts", kindAgentBinary, "current")
	if err := os.WriteFile(cur, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StagedAgentBinary(state); err == nil {
		t.Fatal("accepted current without a signed version file")
	}
}
```

## Diff `agent/securityiq-agent/cmd/agent/main.go`

```diff
--- a/agent/securityiq-agent/cmd/agent/main.go
+++ b/agent/securityiq-agent/cmd/agent/main.go
@@ -19,6 +19,7 @@
 	"os"
 	"os/signal"
 	"syscall"
+	"time"
 
 	"github.com/securityiq/agent/internal/collect"
 	"github.com/securityiq/agent/internal/config"
@@ -38,7 +39,9 @@
   run         Run the legacy posture loops (add --once for a single sweep)
   collect     Collect posture facts and print them; no rules, no network
   validate    Collect facts, evaluate the rule bundle, print a report
-  enrol       Register this device with the SecurityIQ server
+  enrol       Register this device with the SecurityIQ server (v1 posture)
+  join        Enrol with the control plane (v2) using SECURITYIQ_ENROLMENT_SECRET, then exit
+  apply-update  Install the staged, signed agent binary; roll back if unhealthy
   status      Show this device's identity confidence and compliance from the server
   tables      List the fact tables this platform can collect
   version     Print version information
@@ -51,7 +54,8 @@
   --once             run: perform one sweep and exit
   --json             collect/validate: emit raw JSON
   --insecure         Skip TLS verification (development only)
-  --ca <path>        serve: PEM file pinning the control-plane CA
+  --ca <path>        serve, join: PEM file pinning the control-plane CA
+  --health-timeout <d> apply-update: wait this long for the new version (default 5m)
 `
 
 func main() {
@@ -69,7 +73,8 @@
 	once := fs.Bool("once", false, "single sweep then exit")
 	asJSON := fs.Bool("json", false, "emit raw JSON")
 	insecure := fs.Bool("insecure", false, "skip TLS verification (dev only)")
-	caFile := fs.String("ca", "", "serve: PEM file pinning the control-plane CA")
+	caFile := fs.String("ca", "", "serve, join: PEM file pinning the control-plane CA")
+	healthTimeout := fs.Duration("health-timeout", 5*time.Minute, "apply-update: wait for the new version to report healthy")
 	_ = fs.Parse(os.Args[2:])
 
 	cfg, err := config.Load(*configPath)
@@ -154,6 +159,12 @@
 	case "serve":
 		serve(cfg, *caFile)
 
+	case "join":
+		os.Exit(join(cfg, *caFile))
+
+	case "apply-update":
+		os.Exit(applyUpdate(cfg, *healthTimeout))
+
 	case "run":
 		sup, err := supervisor.New(cfg)
 		if err != nil {
```

## `serve.go`

As in `release-windows-service.md` (adds `OnSessionOK: healthWriter(...)`,
`healthRecord`, `readHealth`, `loadRoots`).

## New file `agent/securityiq-agent/cmd/agent/join.go`

```go
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/config"
)

// join enrols this device with the control plane (v2) and exits. Installers
// call it once with the one-time token in SECURITYIQ_ENROLMENT_SECRET, so the
// token lives only in the installer's and this process's environment and is
// never written to disk. Exit codes: 0 enrolled (or already enrolled),
// 1 enrolment failed, 2 usage (no token).
func join(cfg config.Config, caFile string) int {
	roots, err := loadRoots(caFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securityiq-agent: %v\n", err)
		return 1
	}
	a, err := agent.New(agent.Config{
		ServerURL:      cfg.ServerURL,
		StateDir:       cfg.StateDir,
		EnrolmentToken: cfg.EnrolmentSecret,
		RootCAs:        roots,
		Insecure:       cfg.InsecureSkipVerify,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "securityiq-agent: %v\n", err)
		return 1
	}
	if a.Enrolled() {
		fmt.Printf("device %s is already enrolled\n", a.DeviceID())
		return 0
	}
	if cfg.EnrolmentSecret == "" {
		fmt.Fprintln(os.Stderr, "securityiq-agent: no enrolment token: set SECURITYIQ_ENROLMENT_SECRET for this call")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := a.Enrol(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "securityiq-agent: enrolment: %v\n", err)
		return 1
	}
	fmt.Printf("device %s enrolled\n", a.DeviceID())
	return 0
}
```

## New file `agent/securityiq-agent/cmd/agent/applyupdate.go`

```go
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/config"
)

// apply-update swaps the running agent for the binary the agent staged at
// <state>/artifacts/ARTIFACT_KIND_AGENT_BINARY/current. It is started by the
// platform's service wrapper (systemd path unit, launchd WatchPaths job,
// Windows scheduled task), never by the agent itself, because it stops the
// agent's service.
//
//  1. verify the staged bytes again (signed version file, stored command key)
//  2. skip if already installed or previously rolled back
//  3. write the verified bytes next to the installed binary, check that the
//     new binary reports the expected version
//  4. stop the service; rename installed → .previous, new → installed
//  5. start the service and wait for <state>/health.json from the new
//     version, written after the swap (a successful control-plane session)
//  6. on timeout: stop, restore .previous, start, and record the SHA-256 as
//     rejected so the same build is never retried automatically
//
// Exit codes: 0 applied or nothing to do, 1 failed (rolled back when the
// swap had happened), 3 another apply-update is running.
//
// Convention (release lane): the artefact version equals the AgentVersion
// stamped into the binary with -ldflags, e.g. "1.4.0".
func applyUpdate(cfg config.Config, healthTimeout time.Duration) int {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "apply-update: cannot locate installed binary: %v\n", err)
		return 1
	}
	sc, err := newServiceControl()
	if err != nil {
		fmt.Fprintf(os.Stderr, "apply-update: %v\n", err)
		return 1
	}
	return applyUpdateAt(cfg.StateDir, exe, sc, healthTimeout)
}

// applyUpdateAt is applyUpdate with the installed binary and the service
// control passed in, so tests can run it against a fake service.
func applyUpdateAt(stateDir, exe string, sc serviceControl, healthTimeout time.Duration) int {
	logf := func(format string, args ...any) {
		fmt.Printf("apply-update: "+format+"\n", args...)
	}
	updDir := filepath.Join(stateDir, "update")
	if err := os.MkdirAll(updDir, 0o700); err != nil {
		logf("%v", err)
		return 1
	}
	unlock, err := lockFile(filepath.Join(updDir, "lock"))
	if err != nil {
		logf("%v", err)
		return 3
	}
	defer unlock()

	staged, err := agent.StagedAgentBinary(stateDir)
	if errors.Is(err, agent.ErrNothingStaged) {
		logf("nothing staged")
		return 0
	}
	if err != nil {
		logf("staged binary refused: %v", err)
		return 1
	}
	if isRejected(updDir, staged.SHA256) {
		logf("version %s (%s) was rolled back before; not retrying", staged.Version, staged.SHA256[:12])
		return 0
	}
	if sum, err := fileSHA256(exe); err == nil && sum == staged.SHA256 {
		logf("version %s already installed", staged.Version)
		return 0
	}

	// Keep the extension so Windows runs the version check on the new file.
	ext := filepath.Ext(exe)
	newPath, prevPath := strings.TrimSuffix(exe, ext)+".new"+ext, exe+".previous"
	_ = os.Remove(newPath)
	if err := writeExecutable(newPath, staged.Data); err != nil {
		logf("write new binary: %v", err)
		return 1
	}
	if err := checkReportsVersion(newPath, staged.Version); err != nil {
		_ = os.Remove(newPath)
		logf("new binary refused: %v", err)
		rejectSHA(updDir, staged.SHA256)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout+5*time.Minute)
	defer cancel()

	logf("stopping service to install %s", staged.Version)
	if err := sc.Stop(ctx); err != nil {
		_ = os.Remove(newPath)
		logf("stop service: %v", err)
		_ = sc.Start(ctx)
		return 1
	}
	_ = os.Remove(prevPath)
	if err := os.Rename(exe, prevPath); err != nil {
		_ = os.Remove(newPath)
		logf("keep previous binary: %v", err)
		_ = sc.Start(ctx)
		return 1
	}
	if err := os.Rename(newPath, exe); err != nil {
		_ = os.Rename(prevPath, exe)
		logf("install new binary: %v", err)
		_ = sc.Start(ctx)
		return 1
	}
	swapped := time.Now().UTC()
	if err := sc.Start(ctx); err != nil {
		logf("start service: %v", err)
	} else if waitHealthy(ctx, stateDir, staged.Version, swapped, healthTimeout) {
		writeApplied(updDir, staged.Version, staged.SHA256)
		logf("version %s applied and healthy", staged.Version)
		return 0
	}

	logf("version %s did not report healthy within %s; rolling back", staged.Version, healthTimeout)
	rejectSHA(updDir, staged.SHA256)
	_ = sc.Stop(ctx)
	_ = os.Remove(exe + ".failed")
	if err := os.Rename(exe, exe+".failed"); err != nil {
		logf("rollback: %v", err)
	}
	if err := os.Rename(prevPath, exe); err != nil {
		logf("rollback: restore previous binary: %v", err)
		return 1
	}
	if err := sc.Start(ctx); err != nil {
		logf("rollback: start service: %v", err)
	}
	return 1
}

// waitHealthy polls health.json until the new version reports a session
// newer than the swap.
func waitHealthy(ctx context.Context, stateDir, version string, since time.Time, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if h, err := readHealth(stateDir); err == nil && h.Version == version && !h.At.Before(since) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(5 * time.Second):
		}
	}
	return false
}

// checkReportsVersion runs `<bin> version` (fixed argument) and requires the
// expected version as the second field.
func checkReportsVersion(bin, version string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").Output()
	if err != nil {
		return fmt.Errorf("%s version: %v", filepath.Base(bin), err)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 || fields[1] != version {
		return fmt.Errorf("reports %q, want version %s", strings.TrimSpace(string(out)), version)
	}
	return nil
}

func writeExecutable(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// lockFile takes an exclusive lock by creating path; a lock older than an
// hour is treated as left behind by a crashed run.
func lockFile(path string) (func(), error) {
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		st, statErr := os.Stat(path)
		if statErr != nil || time.Since(st.ModTime()) < time.Hour {
			break
		}
		_ = os.Remove(path)
	}
	return nil, errors.New("another apply-update is running")
}

func isRejected(updDir, sum string) bool {
	f, err := os.Open(filepath.Join(updDir, "rejected"))
	if err != nil {
		return false
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if strings.TrimSpace(s.Text()) == sum {
			return true
		}
	}
	return false
}

func rejectSHA(updDir, sum string) {
	f, err := os.OpenFile(filepath.Join(updDir, "rejected"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintln(f, sum)
}

func writeApplied(updDir, version, sum string) {
	raw, _ := json.Marshal(map[string]string{
		"version": version, "sha256": sum, "applied_at": time.Now().UTC().Format(time.RFC3339),
	})
	_ = os.WriteFile(filepath.Join(updDir, "applied.json"), append(raw, '\n'), 0o600)
}

// serviceControl stops and starts the agent's own service. Implementations
// use fixed service names and fixed argument vectors only.
type serviceControl interface {
	Stop(ctx context.Context) error
	Start(ctx context.Context) error
}

// runFixed runs one of the absolute paths in candidates with fixed args.
func runFixed(ctx context.Context, candidates []string, args ...string) ([]byte, error) {
	for _, bin := range candidates {
		if st, err := os.Stat(bin); err != nil || !st.Mode().IsRegular() {
			continue
		}
		var out bytes.Buffer
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.Bytes(), err
	}
	return nil, fmt.Errorf("none of %s found", strings.Join(candidates, ", "))
}
```

## New file `agent/securityiq-agent/cmd/agent/applyupdate_test.go`

```go
//go:build linux || darwin

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
		version: data, version + ".sig": ed25519.Sign(priv, data), "current": data,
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
```

## New file `agent/securityiq-agent/cmd/agent/svcctl_linux.go`

```go
//go:build linux

package main

import (
	"context"
	"fmt"
	"strings"
)

const systemdUnit = "securityiq-agent.service"

var systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}

type systemdControl struct{}

func newServiceControl() (serviceControl, error) { return systemdControl{}, nil }

func (systemdControl) Stop(ctx context.Context) error {
	if out, err := runFixed(ctx, systemctlPaths, "stop", systemdUnit); err != nil {
		return fmt.Errorf("systemctl stop: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (systemdControl) Start(ctx context.Context) error {
	if out, err := runFixed(ctx, systemctlPaths, "start", systemdUnit); err != nil {
		return fmt.Errorf("systemctl start: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
```

## New file `agent/securityiq-agent/cmd/agent/svcctl_darwin.go`

```go
//go:build darwin

package main

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	launchdLabel = "com.securityiq.agent"
	launchdPlist = "/Library/LaunchDaemons/com.securityiq.agent.plist"
)

var launchctlPaths = []string{"/bin/launchctl"}

type launchdControl struct{}

func newServiceControl() (serviceControl, error) { return launchdControl{}, nil }

func (launchdControl) Stop(ctx context.Context) error {
	out, err := runFixed(ctx, launchctlPaths, "bootout", "system/"+launchdLabel)
	if err != nil && !strings.Contains(string(out), "No such process") && !strings.Contains(string(out), "Could not find service") {
		return fmt.Errorf("launchctl bootout: %v: %s", err, strings.TrimSpace(string(out)))
	}
	// bootout returns before the process has exited.
	for i := 0; i < 30; i++ {
		if _, err := runFixed(ctx, launchctlPaths, "print", "system/"+launchdLabel); err != nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("%s still loaded after bootout", launchdLabel)
}

func (launchdControl) Start(ctx context.Context) error {
	if out, err := runFixed(ctx, launchctlPaths, "bootstrap", "system", launchdPlist); err != nil {
		return fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
```

## New file `agent/securityiq-agent/cmd/agent/svcctl_windows.go`

Uses `modAdvapi32`, `serviceStatus`, `svcControlStop`, `svcStopped`,
`svcRunning` and `serviceName` from `service_windows.go`.

```go
//go:build windows

package main

import (
	"context"
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

var (
	procOpenSCManagerW     = modAdvapi32.NewProc("OpenSCManagerW")
	procOpenServiceW       = modAdvapi32.NewProc("OpenServiceW")
	procControlService     = modAdvapi32.NewProc("ControlService")
	procStartServiceW      = modAdvapi32.NewProc("StartServiceW")
	procQueryServiceStatus = modAdvapi32.NewProc("QueryServiceStatus")
	procCloseServiceHandle = modAdvapi32.NewProc("CloseServiceHandle")
)

const (
	scManagerConnect   = 0x0001
	serviceQueryStatus = 0x0004
	serviceStart       = 0x0010
	serviceStop        = 0x0020

	errServiceNotActive      = syscall.Errno(1062)
	errServiceAlreadyRunning = syscall.Errno(1056)
)

type scmControl struct{}

func newServiceControl() (serviceControl, error) { return scmControl{}, nil }

func openAgentService() (scm, svcHandle uintptr, err error) {
	scm, _, e := procOpenSCManagerW.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return 0, 0, fmt.Errorf("OpenSCManager: %w", e)
	}
	name, _ := syscall.UTF16PtrFromString(serviceName)
	svcHandle, _, e = procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(name)), serviceQueryStatus|serviceStart|serviceStop)
	if svcHandle == 0 {
		procCloseServiceHandle.Call(scm)
		return 0, 0, fmt.Errorf("OpenService %s: %w", serviceName, e)
	}
	return scm, svcHandle, nil
}

func closeAgentService(scm, h uintptr) {
	procCloseServiceHandle.Call(h)
	procCloseServiceHandle.Call(scm)
}

func waitState(ctx context.Context, h uintptr, want uint32) error {
	for {
		var st serviceStatus
		r, _, e := procQueryServiceStatus.Call(h, uintptr(unsafe.Pointer(&st)))
		if r == 0 {
			return fmt.Errorf("QueryServiceStatus: %w", e)
		}
		if st.CurrentState == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("service did not reach state %d: %w", want, ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

func (scmControl) Stop(ctx context.Context) error {
	scm, h, err := openAgentService()
	if err != nil {
		return err
	}
	defer closeAgentService(scm, h)
	var st serviceStatus
	r, _, e := procControlService.Call(h, svcControlStop, uintptr(unsafe.Pointer(&st)))
	if r == 0 && e != errServiceNotActive {
		return fmt.Errorf("ControlService STOP: %w", e)
	}
	wctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	return waitState(wctx, h, svcStopped)
}

func (scmControl) Start(ctx context.Context) error {
	scm, h, err := openAgentService()
	if err != nil {
		return err
	}
	defer closeAgentService(scm, h)
	r, _, e := procStartServiceW.Call(h, 0, 0)
	if r == 0 && e != errServiceAlreadyRunning {
		return fmt.Errorf("StartService: %w", e)
	}
	wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return waitState(wctx, h, svcRunning)
}
```

## New file `agent/securityiq-agent/cmd/agent/svcctl_other.go`

```go
//go:build !linux && !darwin && !windows

package main

import "errors"

func newServiceControl() (serviceControl, error) {
	return nil, errors.New("apply-update is not supported on this platform")
}
```

