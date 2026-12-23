package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Start runs the start-up checks (unclean exit, integrity, policy
// rollback, clock), emits what the watchdog and authorize-uninstall
// queued, and starts the periodic checks.
func (g *Guard) Start(ctx context.Context, rt module.Runtime) error {
	g.mu.Lock()
	g.rt, g.ctx, g.started = rt, ctx, true
	pending := g.pending
	g.pending = nil
	g.mu.Unlock()
	for _, e := range pending {
		_ = rt.Emit(e)
	}
	g.startupChecks()
	g.drainRecords()
	g.Reconcile(true)
	g.reportStateIfChanged(true)
	go g.worker(ctx)
	go g.loop(ctx)
	return nil
}

// Stop removes the running marker (a clean exit) and says whether the stop
// was planned. An unplanned stop outside a shutdown is service_stopped.
func (g *Guard) Stop(context.Context) error {
	root := g.cfg.StateRoot
	ps := ReadPlannedStop(root)
	now := g.now()
	switch {
	case ps.Valid(now):
		g.emitHealth("planned_stop", events.SevInfo, map[string]interface{}{"purpose": ps.Purpose, "token_id": ps.TokenID,
			"until": ps.Until.UTC().Format(time.RFC3339)})
	case g.cfg.Service != nil && g.cfg.Service.SystemStopping():
		g.emitHealth("stopping", events.SevInfo, map[string]interface{}{"reason": "system shutdown"})
	case g.cfg.Service != nil:
		g.emitTamper("service_stopped", events.SevHigh, map[string]interface{}{"detail": "the agent service was stopped without an uninstall or stop token"})
	default:
		g.emitHealth("stopping", events.SevInfo, map[string]interface{}{"reason": "not running under a service manager"})
	}
	g.mu.Lock()
	g.st.LastWall = now.UTC()
	g.saveLocked()
	g.mu.Unlock()
	os.Remove(filepath.Join(Dir(root), runningFile))
	return nil
}

func (g *Guard) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case fn := <-g.work:
			fn()
		}
	}
}

func (g *Guard) loop(ctx context.Context) {
	fast := time.NewTicker(15 * time.Second)
	defer fast.Stop()
	var overSince time.Time
	lastWall, lastMono := time.Now(), time.Now()
	lastCheck := time.Time{}
	lastWatchdog := time.Time{}
	lastReport := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-fast.C:
		}
		g.budgetTick(&overSince)
		// Clock: wall time against the monotonic clock.
		nowWall := time.Now()
		elapsedMono := nowWall.Sub(lastMono)                   // monotonic
		elapsedWall := nowWall.Round(0).Sub(lastWall.Round(0)) // wall only
		if elapsedMono-elapsedWall > 2*time.Minute {
			g.emitTamper("clock_backwards", events.SevMedium, map[string]interface{}{"moved_back_seconds": int64((elapsedMono - elapsedWall).Seconds())})
		}
		lastWall, lastMono = nowWall, nowWall
		g.mu.Lock()
		every, dbg, wd := g.pol.checkInterval, g.pol.reportDebugger, g.pol.watchdogEnabled
		g.mu.Unlock()
		if dbg {
			if attached, how := debuggerAttached(); attached {
				g.emitTamper("debugger_attached", events.SevHigh, map[string]interface{}{"detail": how})
			}
		}
		if time.Since(lastWatchdog) >= 30*time.Second && wd {
			lastWatchdog = time.Now()
			g.checkWatchdog()
		}
		if time.Since(lastCheck) >= every {
			lastCheck = time.Now()
			g.periodicChecks()
			g.drainRecords()
		}
		if time.Since(lastReport) >= time.Hour {
			lastReport = time.Now()
			g.reportStateIfChanged(true)
		}
	}
}

// drainRecords emits what other processes queued.
func (g *Guard) drainRecords() {
	for _, r := range drainQueue(g.cfg.StateRoot) {
		sev := events.Severity(r.Severity)
		switch sev {
		case events.SevCritical, events.SevHigh, events.SevMedium, events.SevLow, events.SevInfo:
		default:
			sev = events.SevHigh
		}
		raw := map[string]interface{}{}
		for k, v := range r.Detail {
			raw[k] = v
		}
		raw["source"] = r.Source
		raw["recorded_at"] = r.At.UTC().Format(time.RFC3339)
		if r.Event == "agent_tamper" {
			g.emitTamper(r.Kind, sev, raw)
		} else {
			g.emitHealth(r.Kind, sev, raw)
		}
	}
}

// checkWatchdog restarts the watchdog service when it is not running.
func (g *Guard) checkWatchdog() {
	sc, unit := g.cfg.Service, g.cfg.WatchdogUnit
	if sc == nil || unit == "" || sc.SystemStopping() {
		return
	}
	if ps := ReadPlannedStop(g.cfg.StateRoot); ps.Valid(g.now()) && ps.Purpose != "restart" {
		return
	}
	active, err := sc.Active(unit)
	if err != nil || active {
		return
	}
	startErr := sc.Start(unit)
	raw := map[string]interface{}{"unit": unit, "restarted": startErr == nil}
	if startErr != nil {
		raw["error"] = startErr.Error()
	}
	g.emitTamper("watchdog_stopped", events.SevHigh, raw)
}

// ── Commands ────────────────────────────────────────────────────────────

// Execute handles the guard's four commands (already verified).
func (g *Guard) Execute(_ context.Context, c command.Command) command.Result {
	switch c.Type {
	case command.SetSafeMode:
		return g.setSafeMode(c)
	case command.ResetCircuitBreaker:
		done, err := g.reset(c.Params["module"])
		if err != nil {
			return command.Result{Status: command.Failed, Detail: err.Error()}
		}
		return command.Result{Status: command.Succeeded, Detail: "circuit breaker reset: " + strings.Join(done, ", ")}
	case command.RollbackAgentUpdate:
		return g.rollback(c)
	case command.SetUninstallCode:
		cv := codeVerifier{Verifier: c.Params["codeVerifier"], Generation: c.Params["generation"], At: g.now().UTC()}
		if err := writeJSON(filepath.Join(Dir(g.cfg.StateRoot), codeFile), cv); err != nil {
			return command.Result{Status: command.Failed, Detail: err.Error()}
		}
		g.reportStateIfChanged(false)
		return command.Result{Status: command.Succeeded, Detail: "offline code verifier stored (generation " + cv.Generation + ")"}
	}
	return command.Result{Status: command.Unsupported, Detail: "not an agentctl command"}
}

func (g *Guard) setSafeMode(c command.Command) command.Result {
	state := c.Params["state"]
	if state != "on" && state != "off" {
		return command.Result{Status: command.Failed, Detail: "state must be on or off"}
	}
	g.mu.Lock()
	if state == "on" {
		g.st.SafeModeCommand = &SafeModeRecord{CommandID: c.ID, Reason: c.Params["reason"], At: g.now().UTC()}
	} else {
		g.st.SafeModeCommand = nil
	}
	g.saveLocked()
	policyOn := g.pol.safeMode
	g.mu.Unlock()
	g.emitHealth("safe_mode", events.SevMedium, map[string]interface{}{"state": state, "command_id": c.ID, "reason": c.Params["reason"], "policy_safe_mode": policyOn})
	g.Reconcile(false)
	detail := "safe mode " + state
	if state == "off" && policyOn {
		detail += "; the device stays in safe mode because its group policy says so"
	}
	return command.Result{Status: command.Succeeded, Detail: detail, Output: map[string]interface{}{"safe_mode": state == "on" || policyOn}}
}

// rollback refuses one agent binary: the staged copy is removed and
// rejected so apply-update never installs it; when it is already the
// running binary, a rollback request makes the updater restore the binary
// this device ran before (one step back, never an older release).
func (g *Guard) rollback(c command.Command) command.Result {
	version, want := c.Params["version"], c.Params["sha256"]
	root := g.cfg.StateRoot
	updDir := filepath.Join(root, "update")
	_ = os.MkdirAll(updDir, 0o700)
	if !rejected(updDir, want) {
		if f, err := os.OpenFile(filepath.Join(updDir, "rejected"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			fmt.Fprintln(f, want)
			f.Close()
		}
	}
	out := map[string]interface{}{"version": version, "sha256": want, "rejected": true}
	staged := filepath.Join(root, "artifacts", "ARTIFACT_KIND_AGENT_BINARY", "current")
	if sum, err := fileSHA256(staged); err == nil && sum == want {
		if err := os.Remove(staged); err != nil {
			return command.Result{Status: command.Failed, Detail: "removing the staged binary: " + err.Error()}
		}
		out["unstaged"] = true
	}
	if exe, err := os.Executable(); err == nil {
		if sum, err := fileSHA256(exe); err == nil && sum == want {
			req := map[string]string{"version": version, "sha256": want, "command_id": c.ID, "at": g.now().UTC().Format(time.RFC3339)}
			if err := writeJSON(filepath.Join(updDir, "rollback-request.json"), req); err != nil {
				return command.Result{Status: command.Failed, Detail: "writing the rollback request: " + err.Error()}
			}
			out["installed"] = true
			out["rollback_requested"] = true
		}
	}
	g.emitHealth("update_rolled_back", events.SevMedium, map[string]interface{}{"version": version, "sha256": want, "command_id": c.ID,
		"unstaged": out["unstaged"] == true, "rollback_requested": out["rollback_requested"] == true})
	detail := "agent binary " + version + " rejected"
	if out["unstaged"] == true {
		detail += "; staged copy removed"
	}
	if out["rollback_requested"] == true {
		detail += "; the updater restores the previous binary"
	}
	return command.Result{Status: command.Succeeded, Detail: detail, Output: out}
}

func rejected(updDir, sum string) bool {
	raw, err := os.ReadFile(filepath.Join(updDir, "rejected"))
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(l) == sum {
			return true
		}
	}
	return false
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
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

// MarshalState is the guard state as JSON (status CLI, tests).
func (g *Guard) MarshalState() []byte {
	raw, _ := json.Marshal(g.Snapshot())
	return raw
}
