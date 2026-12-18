package prevent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name used in events, health and policy.
const Name = "prevent"

// Rule ids for detections the module raises itself.
const (
	RuleCanary   = "prevent.ransomware.canary"
	RuleMassMod  = "prevent.ransomware.mass_modification"
	mitreT1486   = "T1486"
	tacticImpact = "impact"
)

var (
	_ module.Module         = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
)

// Module is the prevent capability: signature scanning (hash reputation and
// YARA-subset rules), on-demand, scheduled and on-access scans, and
// ransomware detection through canaries and a mass-modification heuristic.
//
// It never deletes. A malicious verdict becomes a detection event carrying
// the file hash; when prevent.auto_quarantine allows it (decision 10), the
// module also asks the respond module, through module.LocalQuarantine, to
// quarantine the file (autoquarantine.go). Otherwise the respond module
// acts on it through an approved QUARANTINE_FILE.
type Module struct {
	mu      sync.Mutex
	rt      module.Runtime
	cancel  context.CancelFunc
	ctx     context.Context
	wg      sync.WaitGroup
	pol     *Policy
	pending *Policy // policy applied before Start
	health  module.Health

	engine   atomic.Pointer[Engine]
	massmod  atomic.Pointer[MassModDetector]
	canaries *Canaries

	scanSem   chan struct{}
	reload    chan struct{}
	checkNow  chan struct{}
	pushedNow chan struct{} // module.ArtefactWatcher: poll the pushed sets now
	queue     chan string
	queued    sync.Map // path -> struct{}, dedupes the on-access queue
	dropped   atomic.Int64
	scheduled atomic.Int64 // completed scheduled scans, for tests
	resumed   atomic.Int64 // scheduled scans stopped early with a checkpoint
	// schedRunning: one scheduled scan (full or quick) at a time.
	schedRunning atomic.Bool
	cacheMu      sync.Mutex
	cache        *ScanCache

	now func() time.Time

	canaryDirs []string // agent-owned canary folders in use

	// pushed: versions of the pushed sets the current engine was built
	// from; pushedFailed: the probe of the last refused load, so a poll
	// does not retry a set that already failed. artefactPoll is how often
	// the loop asks the agent for newer pushed sets.
	pushed       pushedState
	pushedFailed pushedState
	artefactPoll time.Duration
	corr         correlation

	// firstRunDelay is the minimum wait before the first scheduled scan.
	firstRunDelay time.Duration
	// autoQ is the automatic-quarantine rate cap (decision 10).
	autoQ autoQLimiter
}

// New returns a module with default (empty) policy.
func New() *Module {
	m := &Module{
		scanSem:       make(chan struct{}, 1),
		reload:        make(chan struct{}, 1),
		checkNow:      make(chan struct{}, 1),
		pushedNow:     make(chan struct{}, 1),
		now:           time.Now,
		pol:           &Policy{},
		firstRunDelay: time.Minute,
		artefactPoll:  defaultArtefactPoll,
	}
	m.massmod.Store(NewMassModDetector(MassModConfig{}))
	m.health = module.Health{State: module.Degraded, Detail: "not started", Since: time.Now().UTC()}
	return m
}

func (m *Module) Name() string     { return Name }
func (m *Module) Supported() error { return nil }

func (m *Module) Handles() []command.Type {
	return []command.Type{command.ScanPath, command.ScanDevice}
}

// Health reports the module's state.
func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.health
	if d := m.dropped.Load(); d > 0 && h.State == module.Healthy {
		h.State = module.Degraded
		h.Detail = fmt.Sprintf("on-access queue dropped %d files", d)
	}
	if aq := m.pol.AutoQuarantine; aq.Enabled && h.State != module.Disabled {
		if limited, n := m.autoQ.degraded(m.now(), aq.perHour()); limited {
			detail := fmt.Sprintf("automatic quarantine paused: %d in the last hour reached max_per_hour %d; detections are reported only", n, aq.perHour())
			if h.State == module.Healthy {
				h.State, h.Detail = module.Degraded, detail
			} else {
				h.Detail += "; " + detail
			}
		}
	}
	return h
}

func (m *Module) setHealth(s module.HealthState, detail string) {
	if m.health.State != s || m.health.Detail != detail {
		m.health = module.Health{State: s, Detail: detail, Since: m.now().UTC()}
	}
}

// Start loads the pending policy and starts the background loops.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	if rt.StateDir() == "" {
		return errors.New("prevent needs a state directory")
	}
	if err := os.MkdirAll(rt.StateDir(), 0o700); err != nil {
		return err
	}
	c, err := LoadCanaries(rt.StateDir())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.rt, m.ctx, m.cancel, m.canaries = rt, ctx, cancel, c
	pol := m.pending
	if pol == nil {
		pol = m.pol
	}
	m.pending = nil
	m.queue = make(chan string, ceilQueue)
	m.mu.Unlock()

	if err := m.apply(pol); err != nil {
		rt.Logger().Printf("prevent: %v", err)
	}
	m.wg.Add(2)
	go m.loop(ctx)
	go m.onAccessWorker(ctx)
	return nil
}

// Stop cancels background work and waits for it (bounded by ctx).
func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	cancel := m.cancel
	m.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	// Canaries are removed when the module stops: nothing watches them
	// while the agent is down, and an uninstalled agent leaves none behind.
	if err := m.removeCanaries(); err != nil {
		m.mu.Lock()
		rt := m.rt
		m.mu.Unlock()
		rt.Logger().Printf("prevent: removing canaries: %v", err)
	}
	return nil
}

// ApplyPolicy validates the section, verifies every artefact and swaps the
// engine in. On any error the previous policy and engine stay in force.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	p, err := ParsePolicy(section)
	if err != nil {
		m.mu.Lock()
		m.setHealth(module.Degraded, "policy refused: "+err.Error())
		m.mu.Unlock()
		return err
	}
	m.mu.Lock()
	started := m.rt != nil
	if !started {
		m.pending = p
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	return m.apply(p)
}

func (m *Module) apply(p *Policy) error {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	var eng *Engine
	if p.IsEnabled() {
		var err error
		var pushed pushedState
		eng, pushed, err = p.loadEngine(rt)
		if err != nil {
			m.mu.Lock()
			m.pushedFailed = probePushed(rt)
			m.setHealth(module.Degraded, "signature sets refused, previous sets kept: "+err.Error())
			m.mu.Unlock()
			return err
		}
		m.mu.Lock()
		m.pushed, m.pushedFailed = pushed, nil
		m.mu.Unlock()
	}
	mm := p.MassModification
	m.massmod.Store(NewMassModDetector(MassModConfig{Window: time.Duration(mm.Window),
		Threshold: mm.Threshold, Cooldown: time.Duration(mm.Cooldown)}))
	m.engine.Store(eng)

	canaryErr := m.syncCanaries(p)

	m.mu.Lock()
	m.pol = p
	switch {
	case !p.IsEnabled():
		m.setHealth(module.Disabled, "disabled by policy")
	case eng == nil && canaryErr != nil:
		m.setHealth(module.Degraded, "no verified signature set loaded; scans are refused; canaries: "+canaryErr.Error())
	case eng == nil:
		m.setHealth(module.Degraded, "no verified signature set loaded; scans are refused")
	case canaryErr != nil:
		m.setHealth(module.Degraded, "canaries: "+canaryErr.Error()+"; sets: "+strings.Join(eng.Versions, ", "))
	case eng.TIErr != "":
		m.setHealth(module.Degraded, "sets: "+strings.Join(eng.Versions, ", ")+"; "+eng.TIErr)
	default:
		m.setHealth(module.Healthy, "sets: "+strings.Join(eng.Versions, ", "))
	}
	m.mu.Unlock()
	select {
	case m.reload <- struct{}{}:
	default:
	}
	return canaryErr
}

func (m *Module) policy() *Policy {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pol
}

// ---- events ---------------------------------------------------------------------

func (m *Module) emit(e events.Event) {
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	if rt == nil {
		return
	}
	now := m.now().UTC()
	if e.ID == "" {
		e.ID = events.NewID(now)
	}
	if e.OccurredAt.IsZero() {
		e.OccurredAt = now
	}
	e.DeviceID = rt.DeviceID()
	e.Hostname = rt.Hostname()
	e.Module = Name
	if err := rt.Emit(e); err != nil {
		rt.Logger().Printf("prevent: emit %s: %v", e.Type, err)
	}
}

func topFinding(r FileResult) Finding {
	best := Finding{}
	for _, f := range r.Findings {
		if best.Rule == "" || sevRank(f.Severity) > sevRank(best.Severity) {
			best = f
		}
	}
	return best
}

// emitFileResult emits a scan_result for a flagged file and, when the
// verdict is malicious, a detection the respond module can act on.
func (m *Module) emitFileResult(r FileResult, trigger, scanID, commandID string) {
	top := topFinding(r)
	rule := &events.Rule{ID: top.Rule, Description: top.Description,
		MitreTechnique: top.Technique, MitreTactic: top.Tactic}
	sev := r.Severity
	if sev == "" {
		sev = events.SevInfo
	}
	raw := map[string]interface{}{
		"verdict": string(r.Verdict), "trigger": trigger, "scan_id": scanID,
		"findings": findingsRaw(r.Findings), "content_truncated": r.ContentTruncated,
	}
	if r.RulesIncomplete {
		raw["rules_incomplete"] = true
	}
	if r.Archive != nil {
		raw["archive"] = map[string]interface{}{"format": r.Archive.Format, "members": r.Archive.Members,
			"bytes": r.Archive.Bytes, "encrypted": r.Archive.Encrypted, "skipped": r.Archive.Skipped,
			"incomplete": r.Archive.Incomplete, "reasons": stringsRaw(r.Archive.Reasons),
			"encrypted_names": stringsRaw(r.Archive.EncryptedNames)}
	}
	if r.SHA1 != "" {
		raw["sha1"] = r.SHA1
	}
	if r.MD5 != "" {
		raw["md5"] = r.MD5
	}
	if r.Suppressed > 0 {
		raw["suppressed"] = r.Suppressed
	}
	file := &events.File{Path: r.Path, SHA256: r.SHA256, Size: r.Size}
	m.emit(events.Event{Type: events.ScanResult, Severity: sev, File: file, Rule: rule,
		ResponseStatus: events.RespDetected, CommandID: commandID, Raw: raw})
	if r.Verdict == VerdictMalicious {
		// The console can raise an approved QUARANTINE_FILE with these
		// parameters; for an archive member it is the archive on disk that
		// is quarantined. When prevent.auto_quarantine allows it, the file
		// is quarantined now (decision 10) and raw_event.auto_quarantine
		// reports the outcome; respond emits the automatic response_action.
		draw := make(map[string]interface{}, len(raw)+2)
		for k, v := range raw {
			draw[k] = v
		}
		draw["recommended_action"] = map[string]interface{}{"type": "QUARANTINE_FILE",
			"params": map[string]interface{}{"path": r.Path, "sha256": r.SHA256}}
		key := events.NewID(m.now())
		if aq := m.autoQuarantine(r, top, key); aq != nil {
			draw["auto_quarantine"] = aq
		}
		f2 := *file
		r2 := *rule
		m.emit(events.Event{ID: key, Type: events.Detection, Severity: sev, File: &f2, Rule: &r2,
			ResponseStatus: events.RespDetected, CommandID: commandID, Raw: draw})
	}
}

func findingsRaw(fs []Finding) []interface{} {
	out := make([]interface{}, 0, len(fs))
	for _, f := range fs {
		item := map[string]interface{}{"source": f.Source, "rule": f.Rule, "severity": string(f.Severity)}
		if f.Description != "" {
			item["description"] = f.Description
		}
		if f.Technique != "" {
			item["mitre_technique"] = f.Technique
		}
		if f.Member != "" {
			item["member"] = f.Member
			item["member_sha256"] = f.MemberSHA256
		}
		if f.HashAlgo != "" {
			item["hash_algo"] = f.HashAlgo
		}
		if f.ThreatIntel != nil {
			item["threat_intel"] = f.ThreatIntel.raw()
		}
		if len(f.Strings) > 0 {
			ss := make([]interface{}, len(f.Strings))
			for i, s := range f.Strings {
				ss[i] = s
			}
			item["strings"] = ss
		}
		out = append(out, item)
	}
	return out
}

// stringsRaw converts a string slice for a raw event map.
func stringsRaw(ss []string) []interface{} {
	out := make([]interface{}, len(ss))
	for i, v := range ss {
		out[i] = v
	}
	return out
}

func summaryRaw(s Summary, trigger, scanID string, versions []string, kind string) map[string]interface{} {
	vs := make([]interface{}, len(versions))
	for i, v := range versions {
		vs[i] = v
	}
	return map[string]interface{}{
		"summary": true, "trigger": trigger, "scan_id": scanID, "root": s.Root,
		"files_scanned": s.FilesScanned, "files_skipped": s.FilesSkipped,
		"dirs_skipped": s.DirsSkipped, "errors": s.Errors, "bytes_scanned": s.BytesScanned,
		"malicious": s.Malicious, "suspicious": s.Suspicious, "allowlisted": s.Allowlisted,
		"incomplete": s.Incomplete,
		"truncated":  s.Truncated, "stop_reason": s.StopReason,
		"duration_ms": s.Duration.Milliseconds(), "signature_sets": vs,
		"cached": s.Cached, "scan_kind": kind, "resumed_after": s.ResumedAfter,
	}
}

func (m *Module) emitSummary(s Summary, trigger, scanID, commandID string, versions []string, kind string) {
	sev := events.SevInfo
	switch {
	case s.Malicious > 0:
		sev = events.SevHigh
	case s.Suspicious > 0 || s.Incomplete > 0:
		sev = events.SevLow
	}
	m.emit(events.Event{Type: events.ScanResult, Severity: sev, CommandID: commandID,
		Raw: summaryRaw(s, trigger, scanID, versions, kind)})
}

// ---- scans -----------------------------------------------------------------------

// errNoEngine is returned when no verified signature set is loaded.
var errNoEngine = errors.New("no verified signature set loaded; refusing to scan")

func (m *Module) runScan(ctx context.Context, root, trigger, commandID string) (Summary, error) {
	return m.runScanOpts(ctx, root, trigger, commandID, scanRun{})
}

// scanRun carries the scheduled-scan extras for runScanOpts.
type scanRun struct {
	opts     ScanOptions
	maxDepth int    // overrides limits.max_depth when > 0 (quick scans)
	kind     string // "full", "quick" or "" (on demand)
}

func (m *Module) runScanOpts(ctx context.Context, root, trigger, commandID string, run scanRun) (Summary, error) {
	p := m.policy()
	if !p.IsEnabled() {
		return Summary{Root: root}, errors.New("prevent is disabled by policy")
	}
	if err := localAbs(root); err != nil {
		return Summary{Root: root}, err // SR-04: never touch a network path
	}
	eng := m.engine.Load()
	if eng == nil {
		return Summary{Root: root}, errNoEngine
	}
	select {
	case m.scanSem <- struct{}{}:
	case <-ctx.Done():
		return Summary{Root: root}, ctx.Err()
	}
	defer func() { <-m.scanSem }()
	scanID := events.NewID(m.now())
	lim := p.ScanLimits()
	if run.maxDepth > 0 {
		lim.MaxDepth = run.maxDepth
	}
	if sd := m.rt.StateDir(); sd != "" {
		lim.Exclusions = append(lim.Exclusions, sd) // never scan our own state
	}
	s := eng.ScanTreeOpts(ctx, root, lim, m.rt.Budget(), func(r FileResult) {
		m.emitFileResult(r, trigger, scanID, commandID)
	}, run.opts)
	m.emitSummary(s, trigger, scanID, commandID, eng.Versions, run.kind)
	return s, nil
}

// Execute handles SCAN_PATH. The command has already passed
// command.Verifier, which checked that path is absolute and has no '..'.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type, Module: Name}
	defer func() { res.FinishedAt = m.now().UTC() }()
	if c.Type == command.ScanDevice {
		return m.executeScanDevice(c)
	}
	if c.Type != command.ScanPath {
		res.Status, res.Detail = command.Unsupported, "prevent handles only SCAN_PATH and SCAN_DEVICE"
		return res
	}
	m.mu.Lock()
	started := m.rt != nil
	m.mu.Unlock()
	if !started {
		res.Status, res.Detail = command.Failed, "module not started"
		return res
	}
	raw := c.Params["path"]
	if err := localAbs(raw); err != nil {
		res.Status, res.Detail = command.Failed, err.Error()
		return res
	}
	path := filepath.Clean(raw)
	s, err := m.runScan(ctx, path, "on_demand", c.ID)
	if err != nil {
		res.Status, res.Detail = command.Failed, err.Error()
		return res
	}
	findings := make([]interface{}, 0, len(s.Findings))
	for i, f := range s.Findings {
		if i >= 50 {
			break
		}
		top := topFinding(f)
		findings = append(findings, map[string]interface{}{
			"path": f.Path, "sha256": f.SHA256, "verdict": string(f.Verdict),
			"severity": string(f.Severity), "rule": top.Rule,
		})
	}
	eng := m.engine.Load()
	var versions []string
	if eng != nil {
		versions = eng.Versions
	}
	out := summaryRaw(s, "on_demand", "", versions, "")
	delete(out, "summary")
	delete(out, "scan_id")
	out["findings"] = findings
	res.Output = out
	if s.FilesScanned == 0 && s.Errors > 0 && s.StopReason != "" && !s.Truncated {
		res.Status, res.Detail = command.Failed, s.StopReason
		return res
	}
	res.Status = command.Succeeded
	res.Detail = fmt.Sprintf("scanned %d files: %d malicious, %d suspicious, %d incomplete", s.FilesScanned, s.Malicious, s.Suspicious, s.Incomplete)
	if s.Truncated {
		res.Detail += "; stopped early: " + s.StopReason
	}
	return res
}

// ScanFileNow scans one file synchronously with the current engine and
// emits events for a flagged verdict. It is the on-access entry point the
// telemetry module will call (docs/agent/proposals/prevent-on-access-hook.md).
func (m *Module) ScanFileNow(path string) (FileResult, error) {
	if err := localAbs(path); err != nil {
		return FileResult{Path: path, Verdict: VerdictSkipped, Reason: err.Error()}, err
	}
	eng := m.engine.Load()
	if eng == nil || !m.policy().IsEnabled() {
		return FileResult{Path: path, Verdict: VerdictSkipped}, errNoEngine
	}
	lim := m.policy().ScanLimits()
	if excluded(path, append(lim.Exclusions, systemExclusions()...)) {
		return FileResult{Path: path, Verdict: VerdictSkipped, Reason: "excluded"}, nil
	}
	r := eng.ScanFile(path, lim, nil)
	if r.Flagged() {
		m.emitFileResult(r, "on_access", "", "")
	}
	return r, nil
}

// OnFileEvent is the hook for file telemetry (file_create, file_modify,
// file_rename, file_delete, fim_change). It never blocks: it feeds the
// mass-modification heuristic, triggers an immediate canary check when a
// canary is touched, and queues the file for on-access scanning.
func (m *Module) OnFileEvent(ev events.Event) {
	if ev.File == nil || ev.File.Path == "" || ev.Module == Name {
		return
	}
	m.mu.Lock()
	started := m.rt != nil
	var stateDir string
	if started {
		stateDir = m.rt.StateDir()
	}
	c := m.canaries
	m.mu.Unlock()
	if !started || !m.policy().IsEnabled() {
		return
	}
	if stateDir != "" && strings.HasPrefix(filepath.Clean(ev.File.Path), filepath.Clean(stateDir)) {
		return
	}
	if c.IsCanary(ev.File.Path) || (ev.File.OldPath != "" && c.IsCanary(ev.File.OldPath)) {
		m.corr.touched(m.now(), ev.Process)
		select {
		case m.checkNow <- struct{}{}:
		default:
		}
	}
	act := FileActivity{Op: ev.Type, Path: ev.File.Path, OldPath: ev.File.OldPath, At: ev.OccurredAt}
	if ev.Process != nil {
		act.PID, act.Process = ev.Process.PID, ev.Process.Name
	}
	if al := m.massmod.Load().Observe(act); al != nil {
		m.emitMassMod(*al, ev.Process)
	}
	if !m.policy().OnAccess.Enabled {
		return
	}
	switch ev.Type {
	case events.FileCreate, events.FileModify, events.FileRename, events.FIMChange:
	default:
		return
	}
	if localAbs(ev.File.Path) != nil {
		return // a file on a share or device: never opened by the agent (SR-04)
	}
	if _, dup := m.queued.LoadOrStore(ev.File.Path, struct{}{}); dup {
		return
	}
	if len(m.queue) >= m.policy().queueSize() {
		m.queued.Delete(ev.File.Path)
		m.dropped.Add(1)
		return
	}
	select {
	case m.queue <- ev.File.Path:
	default:
		m.queued.Delete(ev.File.Path)
		m.dropped.Add(1)
	}
}

func (m *Module) onAccessWorker(ctx context.Context) {
	defer m.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-m.queue:
			m.queued.Delete(p)
			if !m.rt.Budget().Allow() {
				m.dropped.Add(1) // on-access work is optional under pressure
				continue
			}
			_, _ = m.ScanFileNow(p)
		}
	}
}

func (m *Module) emitMassMod(al MassModAlert, proc *events.Process) {
	sev := events.SevHigh
	if al.ExtChanges*4 >= al.Distinct {
		sev = events.SevCritical
	}
	var p *events.Process
	if proc != nil {
		cp := *proc
		p = &cp
	} else if al.PID > 0 || al.Process != "" {
		p = &events.Process{PID: al.PID, Name: al.Process}
	}
	sample := make([]interface{}, len(al.Sample))
	for i, s := range al.Sample {
		sample[i] = s
	}
	var file *events.File
	if len(al.Sample) > 0 {
		file = &events.File{Path: al.Sample[0]}
	}
	raw := map[string]interface{}{"distinct_files": al.Distinct, "renames": al.Renames,
		"extension_changes": al.ExtChanges, "deletes": al.Deletes,
		"window_seconds": al.Window.Seconds(), "sample": sample}
	// Pair with the canaries: a canary trip in the same period makes the
	// heuristic a near-certain ransomware signal.
	if trip, ok := m.corr.recordMass(m.now(), al, p); ok {
		sev = events.SevCritical
		raw["canary_tripped"] = true
		raw["canary"] = trip
	}
	m.emit(events.Event{Type: events.Detection, Severity: sev, Process: p, File: file,
		ResponseStatus: events.RespDetected,
		Rule: &events.Rule{ID: RuleMassMod, MitreTechnique: mitreT1486, MitreTactic: tacticImpact,
			Description: fmt.Sprintf("%d distinct files changed within %s by one process", al.Distinct, al.Window)},
		Raw: raw})
}

func (m *Module) checkCanaries() {
	m.mu.Lock()
	c := m.canaries
	m.mu.Unlock()
	if c == nil {
		return
	}
	alerts := c.Check()
	for _, a := range alerts {
		f := &events.File{Path: a.Path, SHA256: a.NewSHA256}
		if a.Kind == "renamed" {
			f = &events.File{Path: a.NewPath, OldPath: a.Path, SHA256: a.NewSHA256}
		}
		raw := map[string]interface{}{"canary": a.Path, "change": a.Kind,
			"original_sha256": a.OldSHA256, "entropy": a.Entropy}
		// Pair with the mass-modification heuristic and with the process
		// telemetry saw touching the canary.
		proc, mass := m.corr.recordTrip(m.now(), a.Path)
		if mass != nil {
			raw["mass_modification"] = mass
		}
		m.emit(events.Event{Type: events.Detection, Severity: events.SevCritical, File: f, Process: proc,
			ResponseStatus: events.RespDetected,
			Rule: &events.Rule{ID: RuleCanary, MitreTechnique: mitreT1486, MitreTactic: tacticImpact,
				Description: "ransomware canary " + a.Kind},
			Raw: raw})
	}
	if len(alerts) == 0 {
		m.refreshCanaries()
	}
}

// ---- background loop -----------------------------------------------------------

// Scan kinds for scheduled scans.
const (
	kindFull  = "full"
	kindQuick = "quick"
)

// resumeRetry is how long a scheduled scan that stopped early (resource
// budget, max_duration, shutdown) waits before it resumes.
const resumeRetry = 15 * time.Minute

// checkpointEvery bounds how much work a crash or power loss can repeat.
const checkpointEvery = 30 * time.Second

type scheduleState struct {
	LastRun   time.Time `json:"last_run"` // full scan (name kept for older state files)
	LastQuick time.Time `json:"last_quick,omitempty"`
}

// scanProgress is the checkpoint of an unfinished scheduled scan.
type scanProgress struct {
	Kind        string    `json:"kind"`
	Fingerprint string    `json:"fingerprint"` // kind, roots and engine: a change restarts the scan
	RootIndex   int       `json:"root_index"`
	After       string    `json:"after,omitempty"` // last file handled in that root
	RetryAt     time.Time `json:"retry_at"`
	StartedAt   time.Time `json:"started_at"`
}

func (m *Module) scheduleFile() string { return filepath.Join(m.rt.StateDir(), "schedule.json") }
func (m *Module) progressFile(kind string) string {
	return filepath.Join(m.rt.StateDir(), "scan-progress-"+kind+".json")
}
func (m *Module) cacheFile() string { return filepath.Join(m.rt.StateDir(), "scan-cache.bin") }

func (m *Module) loadSchedule() scheduleState {
	var s scheduleState
	if raw, err := os.ReadFile(m.scheduleFile()); err == nil {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func (m *Module) loadProgress(kind string) *scanProgress {
	raw, err := os.ReadFile(m.progressFile(kind))
	if err != nil {
		return nil
	}
	var pr scanProgress
	if json.Unmarshal(raw, &pr) != nil || pr.Kind != kind {
		return nil
	}
	return &pr
}

// scheduleOf returns interval and jitter for a kind, or ok=false.
func scheduleOf(p *Policy, kind string) (interval, jitter time.Duration, ok bool) {
	switch {
	case kind == kindFull && p.Schedule != nil:
		return time.Duration(p.Schedule.Interval), time.Duration(p.Schedule.Jitter), true
	case kind == kindQuick && p.QuickSchedule != nil:
		return time.Duration(p.QuickSchedule.Interval), time.Duration(p.QuickSchedule.Jitter), true
	}
	return 0, 0, false
}

// nextScheduled returns when the next scan of kind is due, or zero when
// none is configured. An unfinished scan resumes at its retry time.
func (m *Module) nextScheduled(p *Policy, kind string) time.Time {
	interval, jit, ok := scheduleOf(p, kind)
	if !ok || !p.IsEnabled() {
		return time.Time{}
	}
	soon := m.now().Add(m.firstRunDelay)
	if pr := m.loadProgress(kind); pr != nil {
		if pr.RetryAt.After(soon) {
			return pr.RetryAt
		}
		return soon
	}
	var j time.Duration
	if jit > 0 {
		j = time.Duration(rand.Int64N(int64(jit)))
	}
	st := m.loadSchedule()
	last := st.LastRun
	if kind == kindQuick {
		last = st.LastQuick
	}
	if last.IsZero() {
		return soon.Add(j) // first run: soon, but spread across the fleet
	}
	return last.Add(interval + j)
}

func (m *Module) loop(ctx context.Context) {
	defer m.wg.Done()
	timers := map[string]*time.Timer{}
	var canaryTimer *time.Timer
	stopT := func(t *time.Timer) {
		if t != nil {
			t.Stop()
		}
	}
	defer func() {
		for _, t := range timers {
			stopT(t)
		}
		stopT(canaryTimer)
	}()
	never := make(chan time.Time)
	reset := func() {
		for k, t := range timers {
			stopT(t)
			delete(timers, k)
		}
		stopT(canaryTimer)
		canaryTimer = nil
		p := m.policy()
		for _, kind := range []string{kindFull, kindQuick} {
			if next := m.nextScheduled(p, kind); !next.IsZero() {
				d := next.Sub(m.now())
				if d < 0 {
					d = 0
				}
				timers[kind] = time.NewTimer(d)
			}
		}
		if p.IsEnabled() && len(m.canaries.Paths()) > 0 {
			canaryTimer = time.NewTimer(p.canaryInterval())
		}
	}
	ch := func(t *time.Timer) <-chan time.Time {
		if t == nil {
			return never
		}
		return t.C
	}
	start := func(kind string) {
		delete(timers, kind)
		if !m.schedRunning.CompareAndSwap(false, true) {
			// The other kind is running: try again when it is done.
			return
		}
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.runScheduled(ctx, kind)
			m.schedRunning.Store(false)
			select {
			case m.reload <- struct{}{}:
			default:
			}
		}()
	}
	poll := time.NewTicker(m.artefactPoll)
	defer poll.Stop()
	reset()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			m.pollPushed()
		case <-m.pushedNow:
			m.pollPushed()
		case <-m.reload:
			reset()
		case <-m.checkNow:
			m.checkCanaries()
		case <-ch(canaryTimer):
			m.checkCanaries()
			canaryTimer = time.NewTimer(m.policy().canaryInterval())
		case <-ch(timers[kindFull]):
			start(kindFull)
		case <-ch(timers[kindQuick]):
			start(kindQuick)
		}
	}
}

// defaultArtefactPoll is how often the module asks the agent whether a
// newer hash or YARA set was pushed. Each probe re-verifies the installed
// sets (module.VerifiedArtefacts reads and checks them on every call).
const defaultArtefactPoll = 5 * time.Minute

// probePushed returns the version of each pushed set, "" when none is
// installed, or "!" and the error when one does not verify.
func probePushed(rt module.Runtime) pushedState {
	out := pushedState{}
	ti, _ := loadIndicators(rt, nil)
	out[module.ArtefactIndicatorSet] = ti.Version()
	va, ok := rt.(module.VerifiedArtefacts)
	for _, k := range pushedKinds {
		if !ok {
			out[k.artefact] = "!unavailable"
			continue
		}
		_, v, err := va.ReadVerifiedArtefact(k.artefact)
		switch {
		case errors.Is(err, module.ErrNoArtefact):
			out[k.artefact] = ""
		case err != nil:
			out[k.artefact] = "!" + err.Error()
		default:
			out[k.artefact] = v
		}
	}
	return out
}

func samePushed(a, b pushedState) bool {
	if a == nil || b == nil || len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// pollPushed rebuilds the engine when the agent installed, replaced or
// removed a pushed set. A set that does not verify is refused and the
// previous engine, verified when it was loaded, stays in force.
func (m *Module) pollPushed() {
	p := m.policy()
	m.mu.Lock()
	rt, cur, failed := m.rt, m.pushed, m.pushedFailed
	m.mu.Unlock()
	if rt == nil || !p.IsEnabled() {
		return
	}
	now := probePushed(rt)
	if samePushed(now, cur) || samePushed(now, failed) {
		return
	}
	rt.Logger().Printf("prevent: pushed sets changed (%v), reloading", now)
	if err := m.apply(p); err != nil {
		rt.Logger().Printf("prevent: pushed signature sets: %v", err)
	}
}

// quickScanDefaults are the drop locations a quick scan covers when policy
// names none. Globs are expanded when the scan starts.
func quickScanDefaults() []string {
	switch runtime.GOOS {
	case "windows":
		return []string{`C:\Users\*\Downloads`, `C:\Users\*\Desktop`, `C:\Users\*\AppData\Local\Temp`,
			`C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`,
			`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`, `C:\Windows\Temp`}
	case "darwin":
		return []string{"/Users/*/Downloads", "/Users/*/Desktop", "/Users/*/Library/LaunchAgents",
			"/Library/LaunchAgents", "/Library/LaunchDaemons", "/private/tmp"}
	}
	return []string{"/tmp", "/var/tmp", "/home/*/Downloads", "/home/*/Desktop", "/root/Downloads",
		"/home/*/.config/autostart", "/etc/cron.d"}
}

// expandRoots expands globs and keeps existing local directories.
func expandRoots(patterns []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, pat := range patterns {
		matches := []string{pat}
		if strings.ContainsAny(pat, "*?[") {
			matches, _ = filepath.Glob(pat)
		}
		for _, r := range matches {
			r = filepath.Clean(r)
			if seen[r] || localAbs(r) != nil {
				continue
			}
			if fi, err := os.Stat(r); err != nil || !fi.IsDir() {
				continue
			}
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// scheduledRoots returns the roots and depth limit of a scheduled scan.
func scheduledRoots(p *Policy, kind string) (roots []string, maxDepth int) {
	if kind == kindQuick {
		q := p.QuickSchedule
		paths := q.Paths
		if len(paths) == 0 {
			paths = quickScanDefaults()
		}
		maxDepth = q.MaxDepth
		if maxDepth == 0 {
			maxDepth = defaultQuickDepth
		}
		return expandRoots(paths), maxDepth
	}
	return append([]string(nil), p.Schedule.Paths...), 0
}

func progressFingerprint(kind string, roots []string, engineFP [32]byte) string {
	h := sha256.New()
	h.Write([]byte(kind))
	for _, r := range roots {
		h.Write([]byte{0})
		h.Write([]byte(r))
	}
	h.Write(engineFP[:])
	return hex.EncodeToString(h.Sum(nil))
}

// scanCache returns the cache for the current engine, loading it from the
// state directory when the engine changed. nil when caching is off.
func (m *Module) scanCache(p *Policy, eng *Engine) *ScanCache {
	cfg, on := p.cacheConfig()
	if !on || eng == nil {
		return nil
	}
	fp := p.fingerprint(eng)
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	if m.cache == nil || m.cache.fp != fp {
		m.cache = LoadScanCache(m.cacheFile(), fp, cfg)
	}
	return m.cache
}

// runScheduled runs (or resumes) one scheduled scan of kind. It returns
// true when every root was finished.
func (m *Module) runScheduled(ctx context.Context, kind string) bool {
	p := m.policy()
	if _, _, ok := scheduleOf(p, kind); !ok {
		return false
	}
	eng := m.engine.Load()
	if eng == nil {
		return false
	}
	roots, maxDepth := scheduledRoots(p, kind)
	fp := progressFingerprint(kind, roots, p.fingerprint(eng))
	pr := m.loadProgress(kind)
	if pr == nil || pr.Fingerprint != fp || pr.RootIndex >= len(roots) {
		pr = &scanProgress{Kind: kind, Fingerprint: fp, StartedAt: m.now().UTC()}
	}
	cache := m.scanCache(p, eng)
	trigger := "scheduled"
	if kind == kindQuick {
		trigger = "scheduled_quick"
	}
	saveProgress := func() {
		_ = writeFileAtomic(m.progressFile(kind), mustJSON(pr))
		if cache != nil {
			_ = cache.Save(m.cacheFile())
		}
	}
	for i := pr.RootIndex; i < len(roots); i++ {
		if ctx.Err() != nil {
			pr.RetryAt = m.now().UTC()
			saveProgress()
			return false
		}
		after := ""
		if i == pr.RootIndex {
			after = pr.After
		}
		lastSave := time.Now()
		root := i
		opts := ScanOptions{Cache: cache, ResumeAfter: after, Progress: func(s *Summary) {
			if time.Since(lastSave) >= checkpointEvery {
				pr.RootIndex, pr.After = root, s.LastPath
				saveProgress()
				lastSave = time.Now()
			}
		}}
		s, err := m.runScanOpts(ctx, roots[i], trigger, "", scanRun{opts: opts, maxDepth: maxDepth, kind: kind})
		if err != nil {
			m.rt.Logger().Printf("prevent: %s scan of %s: %v", kind, roots[i], err)
			if errors.Is(err, errNoEngine) || ctx.Err() != nil {
				pr.RootIndex, pr.After, pr.RetryAt = i, after, m.now().Add(resumeRetry).UTC()
				saveProgress()
				return false
			}
			continue
		}
		if s.Truncated && s.StopReason != "" {
			// Stopped early (budget, max_duration, max_files, shutdown):
			// remember where, and resume later instead of starting over.
			pr.RootIndex, pr.After = i, s.LastPath
			if pr.After == "" {
				pr.After = after
			}
			pr.RetryAt = m.now().Add(resumeRetry).UTC()
			saveProgress()
			m.resumed.Add(1)
			return false
		}
		pr.RootIndex, pr.After = i+1, ""
	}
	_ = os.Remove(m.progressFile(kind))
	if cache != nil {
		_ = cache.Save(m.cacheFile())
	}
	st := m.loadSchedule()
	if kind == kindQuick {
		st.LastQuick = m.now().UTC()
	} else {
		st.LastRun = m.now().UTC()
	}
	_ = writeFileAtomic(m.scheduleFile(), mustJSON(st))
	m.scheduled.Add(1)
	return true
}

// Observes implements module.EventObserver: prevent receives telemetry's file
// events without importing the telemetry module.
func (m *Module) Observes() []events.Type {
	return []events.Type{events.FileCreate, events.FileModify, events.FileRename,
		events.FileDelete, events.FIMChange}
}

// Observe implements module.EventObserver.
func (m *Module) Observe(e events.Event) { m.OnFileEvent(e) }

var _ module.EventObserver = (*Module)(nil)
