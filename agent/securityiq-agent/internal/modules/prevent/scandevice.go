package prevent

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"time"

	"github.com/securityiq/agent/internal/command"
)

// SCAN_DEVICE (decision 15): an on-demand quick or full scan whose roots the
// device chooses from its own signed policy. The command carries only the
// scope; no path, rule or limit can be expressed in it.

// fullScanRoots are the roots of a full scan when policy names no
// schedule.paths: every local fixed drive on Windows, "/" elsewhere
// (system exclusions keep /proc, /sys and /dev out).
func fullScanRoots() []string {
	if runtime.GOOS != "windows" {
		return []string{"/"}
	}
	var out []string
	for _, f := range defaultCanaryFolders() { // `X:\$SecurityIQ-Canary` per fixed drive
		out = append(out, filepath.VolumeName(f)+`\`)
	}
	return out
}

// deviceScanRoots returns the roots and depth limit of an on-demand scan.
func deviceScanRoots(p *Policy, scope string) (roots []string, maxDepth int, err error) {
	switch scope {
	case kindQuick:
		q := p.QuickSchedule
		var paths []string
		if q != nil {
			paths, maxDepth = q.Paths, q.MaxDepth
		}
		if len(paths) == 0 {
			paths = quickScanDefaults()
		}
		if maxDepth == 0 {
			maxDepth = defaultQuickDepth
		}
		return expandRoots(paths), maxDepth, nil
	case kindFull:
		if p.Schedule != nil && len(p.Schedule.Paths) > 0 {
			return expandRoots(p.Schedule.Paths), 0, nil
		}
		return expandRoots(fullScanRoots()), 0, nil
	}
	return nil, 0, fmt.Errorf("scope %q is not one of quick, full", scope)
}

// executeScanDevice starts the scan and answers `accepted`; the totals are
// reported through Runtime.CompleteCommand when every root is done. The
// whole scan is bounded by limits.max_duration.
func (m *Module) executeScanDevice(c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type, Module: Name}
	finish := func(s command.Status, d string, out map[string]interface{}) command.Result {
		res.Status, res.Detail, res.Output, res.FinishedAt = s, d, out, m.now().UTC()
		return res
	}
	m.mu.Lock()
	rt, base := m.rt, m.ctx
	m.mu.Unlock()
	if rt == nil {
		return finish(command.Failed, "module not started", nil)
	}
	p := m.policy()
	if !p.IsEnabled() {
		return finish(command.Failed, "prevent is disabled by policy", nil)
	}
	if m.engine.Load() == nil {
		return finish(command.Failed, errNoEngine.Error(), nil)
	}
	scope := c.Params["scope"]
	roots, maxDepth, err := deviceScanRoots(p, scope)
	if err != nil {
		return finish(command.Failed, err.Error(), nil)
	}
	if len(roots) == 0 {
		return finish(command.Failed, "no existing local directory to scan for scope "+scope, nil)
	}
	limit := p.ScanLimits().MaxDuration
	if limit <= 0 {
		limit = 2 * time.Hour
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		ctx, cancel := context.WithTimeout(base, limit)
		defer cancel()
		out, status, detail := m.runDeviceScan(ctx, c.ID, scope, roots, maxDepth)
		done := command.Result{CommandID: c.ID, Type: c.Type, Module: Name, Status: status, Detail: detail,
			Output: out, FinishedAt: m.now().UTC()}
		rt.CompleteCommand(done)
	}()
	return finish(command.Accepted, fmt.Sprintf("%s scan of %d root(s) started", scope, len(roots)),
		map[string]interface{}{"scope": scope, "roots": stringsRaw(roots)})
}

// runDeviceScan scans each root in turn (each emits its own scan_result
// summary with scan_kind = scope) and totals them.
func (m *Module) runDeviceScan(ctx context.Context, commandID, scope string, roots []string, maxDepth int) (map[string]interface{}, command.Status, string) {
	var files, malicious, suspicious, incomplete, errs int
	truncated, scanned := false, 0
	stop := ""
	findings := make([]interface{}, 0)
	for _, root := range roots {
		if ctx.Err() != nil {
			truncated, stop = true, "max_duration"
			break
		}
		s, err := m.runScanOpts(ctx, root, "on_demand", commandID, scanRun{maxDepth: maxDepth, kind: scope})
		if err != nil {
			errs++
			if stop == "" {
				stop = err.Error()
			}
			continue
		}
		scanned++
		files += s.FilesScanned
		malicious += s.Malicious
		suspicious += s.Suspicious
		incomplete += s.Incomplete
		errs += s.Errors
		if s.Truncated {
			truncated = true
			if stop == "" {
				stop = s.StopReason
			}
		}
		for _, f := range s.Findings {
			if len(findings) >= 50 {
				break
			}
			top := topFinding(f)
			findings = append(findings, map[string]interface{}{
				"path": f.Path, "sha256": f.SHA256, "verdict": string(f.Verdict),
				"severity": string(f.Severity), "rule": top.Rule,
			})
		}
	}
	out := map[string]interface{}{
		"scope": scope, "roots": stringsRaw(roots), "roots_scanned": scanned,
		"files_scanned": files, "malicious": malicious, "suspicious": suspicious, "incomplete": incomplete,
		"errors": errs, "truncated": truncated, "stop_reason": stop, "findings": findings,
	}
	if scanned == 0 {
		return out, command.Failed, "no root could be scanned: " + stop
	}
	detail := fmt.Sprintf("%s scan of %d root(s): %d files, %d malicious, %d suspicious, %d incomplete", scope, scanned, files, malicious, suspicious, incomplete)
	if truncated {
		detail += "; stopped early: " + stop
	}
	return out, command.Succeeded, detail
}
