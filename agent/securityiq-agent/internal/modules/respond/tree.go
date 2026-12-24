package respond

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Decision 17 (SME EPP-04; docs/agent/BITLOCKER-RANSOMWARE.md 3.3): the
// TerminateProvider and IsolateProvider the ransomware guard reaches through
// module.LocalTerminate / module.LocalIsolate. Policy (whether to act) is
// the caller's and the guard's; respond re-checks only safety.

var (
	_ module.TerminateProvider = (*Module)(nil)
	_ module.IsolateProvider   = (*Module)(nil)
)

// maxTreeKill bounds one tree stop.
const maxTreeKill = 256

// processStartTime is the creation time of pid in platform units (0 when
// unknown). Set per OS (tree_windows.go, tree_linux.go).
var processStartTime = func(pid int64) int64 { return 0 }

// sameImage compares image paths (case-insensitively on Windows).
func sameImage(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// treeOf returns root and its descendants in stop order (root first, then
// breadth first). A child is followed only when its start time is not
// before its parent's (where both are known), so a parent pid that was
// reused by another process does not pull in an unrelated older process.
func treeOf(procs []ProcInfo, root ProcInfo, start func(int64) int64) []ProcInfo {
	children := map[int64][]ProcInfo{}
	for _, p := range procs {
		if p.PID != p.PPID {
			children[p.PPID] = append(children[p.PPID], p)
		}
	}
	out := []ProcInfo{root}
	seen := map[int64]bool{root.PID: true}
	for i := 0; i < len(out) && len(out) < maxTreeKill; i++ {
		parent := out[i]
		ps := start(parent.PID)
		for _, c := range children[parent.PID] {
			if seen[c.PID] {
				continue
			}
			if cs := start(c.PID); ps != 0 && cs != 0 && cs < ps {
				continue
			}
			seen[c.PID] = true
			out = append(out, c)
			if len(out) >= maxTreeKill {
				break
			}
		}
	}
	return out
}

// TerminateTreeDetected stops root and its descendants. The root must be
// running with the given pid and image path (and start time, when the
// caller knows it). Critical system processes and the agent are refused
// (reported, not killed). Each process gets one automatic response_action.
func (m *Module) TerminateTreeDetected(ctx context.Context, root module.ProcessRef, d module.Detection) ([]module.TreeKill, error) {
	m.mu.Lock()
	rt, resp := m.rt, m.resp
	m.mu.Unlock()
	if rt == nil || resp == nil {
		return nil, errors.New("respond module is not running")
	}
	if err := d.ValidateAction(); err != nil {
		return nil, err
	}
	procs, err := resp.Processes()
	if err != nil {
		return nil, fmt.Errorf("process snapshot: %w", err)
	}
	var live *ProcInfo
	for i := range procs {
		if procs[i].PID == root.PID {
			live = &procs[i]
			break
		}
	}
	if live == nil {
		return []module.TreeKill{{PID: root.PID, Name: root.Name, Path: root.Path, Outcome: module.KillGone, Detail: "not running"}}, nil
	}
	if live.Path != "" && !sameImage(live.Path, root.Path) {
		return nil, fmt.Errorf("refused: pid %d is %s, not %s", root.PID, live.Path, root.Path)
	}
	if live.Path == "" && !sameImage(live.Name, baseName(root.Path)) {
		return nil, fmt.Errorf("refused: pid %d is %s, not %s", root.PID, live.Name, baseName(root.Path))
	}
	if root.StartTime != 0 {
		if st := processStartTime(root.PID); st != 0 && st != root.StartTime {
			return nil, fmt.Errorf("refused: pid %d was reused (start time differs)", root.PID)
		}
	}
	tree := treeOf(procs, *live, processStartTime)
	out := make([]module.TreeKill, 0, len(tree))
	for i, p := range tree {
		if ctx.Err() != nil {
			break
		}
		k := module.TreeKill{PID: p.PID, PPID: p.PPID, Name: p.Name, Path: p.Path}
		switch err := CheckTerminate(p.PID, p.Name, m.selfPID); {
		case err != nil:
			k.Outcome, k.Detail = module.KillRefused, err.Error()
		case IsAgentImage(p.Name):
			k.Outcome, k.Detail = module.KillRefused, "the agent's own image"
		default:
			if terr := resp.Terminate(p.PID, p.Name); terr != nil {
				k.Outcome, k.Detail = module.KillFailed, terr.Error()
				if !processAlive(procsAfter(resp), p.PID) {
					k.Outcome, k.Detail = module.KillGone, "exited before the stop"
				}
			} else {
				k.Outcome = module.KillTerminated
			}
		}
		out = append(out, k)
		m.emitAutoTerminate(rt, k, d, tree[0], i == 0)
	}
	return out, nil
}

func procsAfter(resp Responder) []ProcInfo {
	ps, _ := resp.Processes()
	return ps
}

func processAlive(ps []ProcInfo, pid int64) bool {
	for _, p := range ps {
		if p.PID == pid {
			return true
		}
	}
	return false
}

func (m *Module) emitAutoTerminate(rt module.Runtime, k module.TreeKill, d module.Detection, root ProcInfo, isRoot bool) {
	var err error
	status := events.RespBlocked
	switch k.Outcome {
	case module.KillRefused, module.KillFailed:
		err = errors.New(k.Detail)
	case module.KillGone:
		status = events.RespNone
	}
	ev := m.actionEvent("", map[string]string{"action": string(command.TerminateProcess)}, status, err)
	ev.Automatic = true
	ev.CommandID = events.AutoCommandPrefix + ev.ID
	ev.Severity = d.Severity
	ev.Process = &events.Process{PID: k.PID, PPID: k.PPID, Name: k.Name, Path: k.Path}
	ev.Rule = &events.Rule{ID: d.Name}
	ev.Raw["automatic"] = true
	ev.Raw["outcome"] = k.Outcome
	ev.Raw["detection"] = d.Name
	ev.Raw["detection_severity"] = string(d.Severity)
	ev.Raw["detected_by"] = d.Module
	ev.Raw["tree_root"] = map[string]interface{}{"pid": root.PID, "name": root.Name, "path": root.Path}
	ev.Raw["tree_root_process"] = isRoot
	if d.EventKey != "" {
		ev.Raw["detection_event_key"] = d.EventKey
	}
	if eerr := rt.Emit(ev); eerr != nil {
		rt.Logger().Printf("respond: emit automatic TERMINATE_PROCESS: %v", eerr)
	}
}

// IsolateDetected isolates the device exactly as ISOLATE_ENDPOINT does
// (allow hosts, control-plane permit, re-apply record). It emits one
// automatic response_action ISOLATE_ENDPOINT.
func (m *Module) IsolateDetected(ctx context.Context, d module.Detection) error {
	m.mu.Lock()
	rt, resp := m.rt, m.resp
	m.mu.Unlock()
	if rt == nil || resp == nil {
		return errors.New("respond module is not running")
	}
	if err := d.ValidateAction(); err != nil {
		return err
	}
	id := events.AutoCommandPrefix + events.NewID(m.clock())
	ev, _, err := m.isolate(ctx, command.Command{ID: id, Type: command.IsolateEndpoint})
	ev.Automatic = true
	ev.CommandID = id
	ev.Severity = d.Severity
	ev.Rule = &events.Rule{ID: d.Name}
	ev.Raw["automatic"] = true
	ev.Raw["detection"] = d.Name
	ev.Raw["detected_by"] = d.Module
	if d.EventKey != "" {
		ev.Raw["detection_event_key"] = d.EventKey
	}
	if eerr := rt.Emit(ev); eerr != nil {
		rt.Logger().Printf("respond: emit automatic ISOLATE_ENDPOINT: %v", eerr)
	}
	return err
}
