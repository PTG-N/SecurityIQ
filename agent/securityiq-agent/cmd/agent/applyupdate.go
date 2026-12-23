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
	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/guard"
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
	if err := config.SecureStateDir(stateDir); err != nil {
		logf("%v", err)
		return 1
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

	// Lane agentctl: ROLLBACK_AGENT_UPDATE asked to leave the installed
	// binary for the one this device ran before (AGENT-CONTROL-GUARDRAILS.md B.1).
	if code, handled := applyRollbackRequest(updDir, exe, sc, logf); handled {
		return code
	}

	staged, err := agent.StagedAgentBinary(stateDir)
	if errors.Is(err, agent.ErrNothingStaged) {
		logf("nothing staged")
		return 0
	}
	if err != nil {
		logf("staged binary refused: %v", err)
		return 1
	}
	defer os.Remove(staged.Path) // the private verified copy
	if isRejected(updDir, staged.SHA256) {
		logf("version %s (%s) was rolled back before; not retrying", staged.Version, staged.SHA256[:12])
		return 0
	}
	if sum, err := fileSHA256(exe); err == nil && sum == staged.SHA256 {
		logf("version %s already installed", staged.Version)
		return 0
	}
	// Never go backwards: an older build carries a valid signature forever, so
	// a compromised or misconfigured server could otherwise push a version
	// with a known flaw. Rolling back is a reinstall decision, not an update.
	if older, ok := versionOlderOrEqual(staged.Version, collect.AgentVersion); ok && older {
		logf("version %s is not newer than installed %s; refusing downgrade", staged.Version, collect.AgentVersion)
		rejectSHA(updDir, staged.SHA256)
		return 1
	}

	// Keep the extension so Windows runs the version check on the new file.
	ext := filepath.Ext(exe)
	newPath, prevPath := strings.TrimSuffix(exe, ext)+".new"+ext, exe+".previous"
	_ = os.Remove(newPath)
	if err := writeExecutable(newPath, staged.Path); err != nil {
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
	plannedRestart(stateDir)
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

// writeExecutable copies the verified private copy at src to a new file.
func writeExecutable(path, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, in); err != nil {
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

// versionOlderOrEqual compares dotted numeric versions ("1.4.0", "1.10.2").
// ok is false when either side is not a plain release version (e.g. a
// development build "0.1.0-dev"), in which case no ordering is enforced.
func versionOlderOrEqual(candidate, installed string) (older bool, ok bool) {
	a, okA := parseVersion(candidate)
	b, okB := parseVersion(installed)
	if !okA || !okB {
		return false, false
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x < y, true
		}
	}
	return true, true // equal
}

func parseVersion(v string) ([]int, bool) {
	v = strings.TrimPrefix(v, "v")
	parts := strings.Split(v, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return nil, false
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		if p == "" || len(p) > 6 {
			return nil, false
		}
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return nil, false
			}
			n = n*10 + int(c-'0')
		}
		out[i] = n
	}
	return out, true
}

// rollbackRequest is <state>/update/rollback-request.json, written by the
// agent's guard for ROLLBACK_AGENT_UPDATE when the bad build is installed.
type rollbackRequest struct {
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	CommandID string `json:"command_id"`
}

// applyRollbackRequest restores <exe>.previous when the installed binary is
// exactly the build the request names. One step back only: the binary this
// device itself ran before the update; never an older release from the
// server (SR-07). The bad build's hash is rejected so it is never retried.
func applyRollbackRequest(updDir, exe string, sc serviceControl, logf func(string, ...any)) (int, bool) {
	reqPath := filepath.Join(updDir, "rollback-request.json")
	raw, err := os.ReadFile(reqPath)
	if err != nil {
		return 0, false
	}
	var req rollbackRequest
	if json.Unmarshal(raw, &req) != nil || len(req.SHA256) != 64 {
		logf("rollback request unreadable; removed")
		_ = os.Remove(reqPath)
		return 1, true
	}
	rejectSHA(updDir, req.SHA256)
	sum, err := fileSHA256(exe)
	prevPath := exe + ".previous"
	if err != nil || sum != req.SHA256 {
		logf("rollback of %s: the installed binary is not that build; nothing to do", req.Version)
		_ = os.Remove(reqPath)
		return 0, true
	}
	if prev, err := fileSHA256(prevPath); err != nil || prev == req.SHA256 {
		logf("rollback of %s: no previous binary to restore (%v); reinstall the previous package", req.Version, err)
		_ = os.Remove(reqPath)
		return 1, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	logf("rolling back %s (command %s): restoring the previous binary", req.Version, req.CommandID)
	plannedRestart(filepath.Dir(updDir))
	if err := sc.Stop(ctx); err != nil {
		logf("stop service: %v", err)
		return 1, true
	}
	_ = os.Remove(exe + ".failed")
	if err := os.Rename(exe, exe+".failed"); err != nil {
		logf("rollback: %v", err)
		_ = sc.Start(ctx)
		return 1, true
	}
	if err := os.Rename(prevPath, exe); err != nil {
		_ = os.Rename(exe+".failed", exe)
		logf("rollback: restore previous binary: %v", err)
		_ = sc.Start(ctx)
		return 1, true
	}
	_ = os.Remove(reqPath)
	if err := sc.Start(ctx); err != nil {
		logf("rollback: start service: %v", err)
		return 1, true
	}
	logf("rolled back %s; the previous binary is running", req.Version)
	return 0, true
}

// plannedRestart records that the coming stop is a planned restart (lane
// agentctl): the agent reports planned_stop, not service_stopped.
func plannedRestart(stateDir string) {
	now := time.Now().UTC()
	_ = guard.WritePlannedStop(stateDir, guard.PlannedStop{Purpose: "restart", Until: now.Add(15 * time.Minute), At: now})
}
