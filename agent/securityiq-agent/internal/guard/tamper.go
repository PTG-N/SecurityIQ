package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// Finding is one tamper observation from a platform check.
type Finding struct {
	Kind   string                 // service_config_changed, unit_override, state_changed, ...
	Key    string                 // stable identity, so a finding is reported once per change
	Detail map[string]interface{} // what was seen
}

const crashLoopWindow = 10 * time.Minute
const crashLoopExits = 3

func (g *Guard) startupChecks() {
	root := g.cfg.StateRoot
	now := g.now().UTC()
	marker := filepath.Join(Dir(root), runningFile)
	prevRaw, prevErr := os.ReadFile(marker)
	upgraded := false

	g.mu.Lock()
	restartPlanned := g.st.RestartRequested
	g.st.RestartRequested = false
	lastWall := g.st.LastWall
	g.mu.Unlock()

	if prevErr == nil {
		var prev map[string]interface{}
		_ = json.Unmarshal(prevRaw, &prev)
		g.emitTamper("agent_killed", events.SevHigh, map[string]interface{}{
			"detail":           "the previous run did not stop cleanly (killed, crashed or power lost)",
			"previous_started": prev["started_at"], "previous_pid": prev["pid"], "previous_version": prev["version"]})
		g.mu.Lock()
		kept := []time.Time{}
		for _, t := range append(g.st.UncleanExits, now) {
			if now.Sub(t) <= crashLoopWindow {
				kept = append(kept, t)
			}
		}
		g.st.UncleanExits = kept
		loop := len(kept) >= crashLoopExits && g.pol.breakerOn
		g.saveLocked()
		g.mu.Unlock()
		if loop {
			for _, m := range EnforcingModules() {
				g.trip(m, "crash_loop", map[string]interface{}{"unclean_exits": len(kept), "window": crashLoopWindow.String()})
			}
		}
	} else if restartPlanned {
		g.emitHealth("restarted", events.SevInfo, map[string]interface{}{"reason": "planned restart (module turned on by policy)"})
	}
	_ = writeJSON(marker, map[string]interface{}{"pid": os.Getpid(), "started_at": now.Format(time.RFC3339), "version": g.cfg.Version})
	if ps := ReadPlannedStop(root); ps != nil && (ps.Purpose == "restart" || !ps.Valid(g.now())) {
		ClearPlannedStop(root)
	}

	if !lastWall.IsZero() && now.Before(lastWall.Add(-5*time.Minute)) {
		g.emitTamper("clock_backwards", events.SevMedium, map[string]interface{}{
			"detail": "start-up time is before the last recorded run", "last_recorded": lastWall.Format(time.RFC3339), "now": now.Format(time.RFC3339)})
	}

	// Integrity of the running binary (AGENT-CONTROL-GUARDRAILS.md A.5).
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		if sum, err := fileSHA256(exe); err == nil {
			signed := filepath.Join(root, "artifacts", "ARTIFACT_KIND_AGENT_BINARY", g.cfg.Version)
			_, sigErr := os.Stat(signed + ".sig")
			g.mu.Lock()
			prevSum, prevVer := g.st.BinarySHA256, g.st.BinaryVersion
			g.st.BinarySHA256, g.st.BinaryVersion = sum, g.cfg.Version
			g.saveLocked()
			g.mu.Unlock()
			if want, err := fileSHA256(signed); err == nil && sigErr == nil && want != sum {
				g.emitTamper("binary_changed", events.SevHigh, map[string]interface{}{"path": exe, "sha256": sum, "expected_sha256": want,
					"detail": "the running binary differs from the signed release of its version"})
			} else if prevSum != "" && prevSum != sum {
				if prevVer == g.cfg.Version {
					g.emitTamper("binary_changed", events.SevHigh, map[string]interface{}{"path": exe, "sha256": sum, "previous_sha256": prevSum,
						"detail": "the binary changed without a version change"})
				} else {
					upgraded = true
					g.emitHealth("binary_updated", events.SevInfo, map[string]interface{}{"sha256": sum, "version": g.cfg.Version, "previous_version": prevVer})
				}
			}
		}
	}

	// Policy rollback: the stored document is older than one applied before.
	if v := g.cfg.PolicyVersion; v != nil {
		cur := parseUint(v())
		g.mu.Lock()
		high := g.st.PolicyHighWater
		if cur > high {
			g.st.PolicyHighWater = cur
			g.saveLocked()
		}
		g.mu.Unlock()
		if high > 0 && cur < high {
			g.emitTamper("policy_rollback", events.SevHigh, map[string]interface{}{"stored_version": cur, "highest_applied": high})
		}
	}

	g.checkFiles(true, upgraded)
	g.checkPlatform(upgraded)
}

func (g *Guard) periodicChecks() {
	g.checkFiles(false, false)
	g.checkPlatform(false)
	g.mu.Lock()
	g.st.LastWall = g.now().UTC()
	g.saveLocked()
	g.mu.Unlock()
}

// checkFiles compares configuration files with their recorded hashes.
func (g *Guard) checkFiles(startup, rebaseline bool) {
	for _, p := range g.cfg.Files {
		if p == "" {
			continue
		}
		sum, err := fileSHA256(p)
		if err != nil {
			sum = "missing"
		}
		key := "file:" + p
		g.mu.Lock()
		if g.st.FileHashes == nil {
			g.st.FileHashes = map[string]string{}
		}
		prev, known := g.st.FileHashes[key]
		g.st.FileHashes[key] = sum
		if !known || prev != sum {
			g.saveLocked()
		}
		g.mu.Unlock()
		if known && prev != sum && !rebaseline {
			detail := map[string]interface{}{"path": p, "sha256": sum, "previous_sha256": prev}
			if startup {
				detail["detail"] = "changed while the agent was not running"
			}
			g.emitTamper("config_changed", events.SevMedium, detail)
		}
	}
}

// checkPlatform runs the OS checks and reports each finding once per change.
func (g *Guard) checkPlatform(rebaseline bool) {
	findings := platformChecks(g.cfg.StateRoot)
	sort.Slice(findings, func(i, j int) bool { return findings[i].Key < findings[j].Key })
	for _, f := range findings {
		g.mu.Lock()
		if g.st.FileHashes == nil {
			g.st.FileHashes = map[string]string{}
		}
		raw, _ := json.Marshal(f.Detail)
		k := "finding:" + f.Key
		prev, known := g.st.FileHashes[k]
		g.st.FileHashes[k] = string(raw)
		changed := !known || prev != string(raw)
		if changed {
			g.saveLocked()
		}
		g.mu.Unlock()
		// A baseline value (first sight) is reported only when it is a
		// problem in itself (Detail["problem"] == true).
		problem, _ := f.Detail["problem"].(bool)
		if rebaseline || !changed || (!known && !problem) {
			continue
		}
		g.emitTamper(f.Kind, events.SevHigh, f.Detail)
	}
}
