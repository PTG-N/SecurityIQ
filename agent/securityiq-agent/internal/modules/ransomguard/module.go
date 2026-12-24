// Package ransomguard is the agent's ransomware guard (decision 17, SME
// EPP-04; docs/agent/BITLOCKER-RANSOMWARE.md 3): it detects mass encryption
// or renaming by one process tree (file telemetry, content sampling, prevent's
// canaries) and shadow-copy or backup-catalogue deletion, raises a critical
// detection and, in protect mode, stops the process tree, quarantines its
// binary and optionally isolates the device, through the runtime's
// LocalTerminate, LocalQuarantine and LocalIsolate (behind the guard).
package ransomguard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/command/pathsafe"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name.
const Name = "ransomguard"

// Rule ids.
const (
	RuleMassEncryption = "ransomguard.mass_encryption"
	RuleShadowCopy     = "ransomguard.shadow_copy_deletion"
	RuleCanary         = "ransomguard.canary"
	ruleCanaryPrevent  = "prevent.ransomware.canary"
)

const (
	queueSize        = 8192
	samplesPerSecond = 100
)

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
	_ module.EventObserver  = (*Module)(nil)
)

type actKind int

const (
	actEvent actKind = iota
	actCloseWrite
)

type activity struct {
	kind   actKind
	ev     events.Event
	pid    int64
	path   string
	sample []byte
	at     time.Time
}

// platformSensor starts the Linux close-write sensor (sensor_linux.go);
// nil elsewhere (Windows uses telemetry's ETW file events).
var platformSensor func(ctx context.Context, roots []string, self int64, out func(activity)) (func(), error)

// Module is the ransomware guard.
type Module struct {
	mu      sync.Mutex
	rt      module.Runtime
	cfg     settings
	pending *settings
	health  module.Health
	cancel  context.CancelFunc
	ctx     context.Context
	wg      sync.WaitGroup
	in      chan activity

	procs *procTable
	det   *detector

	sensorStop   func()
	sensorErr    string
	sensorRoots  string
	dropped      atomic.Int64
	sampled      atomic.Int64
	observed     atomic.Int64
	stops        atomic.Int64
	sampleBucket rateBucket

	now func() time.Time
	// readSample, snapshot and lookup are replaceable in tests.
	readSample func(path string) ([]byte, error)
	snapshot   func() []proc
	lookup     func(int64) (proc, bool)
	// startSensor starts the Linux close-write sensor (nil elsewhere).
	startSensor func(ctx context.Context, roots []string, self int64, out func(activity)) (stop func(), err error)
}

// New returns the module.
func New() *Module {
	return &Module{cfg: defaults(), in: make(chan activity, queueSize), det: newDetector(), now: time.Now,
		readSample: readSampleFile, snapshot: snapshotProcs, lookup: lookupProc, startSensor: platformSensor,
		health: module.Health{State: module.Degraded, Detail: "not started", Since: time.Now().UTC()}}
}

func (m *Module) Name() string     { return Name }
func (m *Module) Supported() error { return nil }

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.health
	if d := m.dropped.Load(); d > 0 && h.State == module.Healthy {
		h.State, h.Detail = module.Degraded, h.Detail+fmt.Sprintf("; %d events dropped (queue full)", d)
	}
	return h
}

func (m *Module) setHealthLocked(s module.HealthState, d string) {
	if m.health.State != s || m.health.Detail != d {
		m.health = module.Health{State: s, Detail: d, Since: m.now().UTC()}
	}
}

func (m *Module) refreshHealthLocked() {
	c := m.cfg
	switch {
	case !c.enabled:
		m.setHealthLocked(module.Disabled, "disabled by policy")
	case m.sensorErr != "":
		m.setHealthLocked(module.Degraded, fmt.Sprintf("%s mode; Linux close-write sensor unavailable: %s", c.mode, m.sensorErr))
	default:
		m.setHealthLocked(module.Healthy, fmt.Sprintf("%s mode; %d files in %s; isolate %s", c.mode, c.minFiles, c.window, c.isolate))
	}
}

// Observes: telemetry's file and process events and prevent's detections.
func (m *Module) Observes() []events.Type {
	return []events.Type{events.FileCreate, events.FileModify, events.FileRename, events.FileDelete,
		events.ProcessStart, events.Detection}
}

// Observe never blocks: the event is queued for the worker or dropped.
func (m *Module) Observe(e events.Event) {
	if e.Module == Name {
		return
	}
	m.mu.Lock()
	on := m.rt != nil && m.cfg.enabled
	m.mu.Unlock()
	if !on {
		return
	}
	select {
	case m.in <- activity{kind: actEvent, ev: e, at: e.OccurredAt}:
	default:
		m.dropped.Add(1)
	}
}

// ApplyPolicy parses the section; a refused section keeps the previous one.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	s, err := parsePolicy(section)
	m.mu.Lock()
	if err != nil {
		m.setHealthLocked(module.Degraded, "policy refused: "+err.Error())
		m.mu.Unlock()
		return err
	}
	if m.rt == nil {
		m.pending = &s
		m.mu.Unlock()
		return nil
	}
	m.cfg = s
	m.mu.Unlock()
	m.syncSensor()
	m.mu.Lock()
	m.refreshHealthLocked()
	m.mu.Unlock()
	return nil
}

// Start seeds the process table and starts the worker.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	ctx, cancel := context.WithCancel(ctx)
	self := int64(os.Getpid())
	m.mu.Lock()
	m.rt, m.ctx, m.cancel = rt, ctx, cancel
	if m.pending != nil {
		m.cfg, m.pending = *m.pending, nil
	}
	m.procs = newProcTable(self, m.lookup)
	m.mu.Unlock()
	for _, p := range m.snapshot() {
		m.procs.add(p)
	}
	m.syncSensor()
	m.mu.Lock()
	m.refreshHealthLocked()
	m.mu.Unlock()
	m.wg.Add(1)
	go m.worker(ctx)
	return nil
}

func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	cancel, stop := m.cancel, m.sensorStop
	m.sensorStop = nil
	m.mu.Unlock()
	if stop != nil {
		stop()
	}
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// syncSensor starts, restarts or stops the Linux close-write sensor.
func (m *Module) syncSensor() {
	m.mu.Lock()
	c, ctx, cur, curRoots := m.cfg, m.ctx, m.sensorStop, m.sensorRoots
	m.mu.Unlock()
	want := c.enabled && m.startSensor != nil
	roots := strings.Join(c.watchRoots, "\x00")
	if cur != nil && (!want || roots != curRoots) {
		cur()
		m.mu.Lock()
		m.sensorStop, m.sensorRoots = nil, ""
		m.mu.Unlock()
		cur = nil
	}
	if !want || cur != nil || ctx == nil {
		if !want {
			m.mu.Lock()
			m.sensorErr = ""
			m.mu.Unlock()
		}
		return
	}
	stop, err := m.startSensor(ctx, c.watchRoots, int64(os.Getpid()), func(a activity) {
		select {
		case m.in <- a:
		default:
			m.dropped.Add(1)
		}
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.sensorErr = err.Error()
		return
	}
	m.sensorErr, m.sensorStop, m.sensorRoots = "", stop, roots
}

func (m *Module) worker(ctx context.Context) {
	defer m.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-m.in:
			m.handle(ctx, a)
		}
	}
}

func (m *Module) settings() settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// ── handling ──────────────────────────────────────────────────────────

func (m *Module) handle(ctx context.Context, a activity) {
	c := m.settings()
	if !c.enabled {
		return
	}
	if a.at.IsZero() {
		a.at = m.now()
	}
	if a.kind == actCloseWrite {
		m.observed.Add(1)
		m.onWrite(ctx, c, a.pid, nil, a.path, a.sample, a.at)
		return
	}
	e := a.ev
	switch e.Type {
	case events.ProcessStart:
		if e.Process == nil {
			return
		}
		p := e.Process
		m.procs.add(proc{PID: p.PID, PPID: p.PPID, Name: p.Name, Path: p.Path, Start: p.StartTime})
		if c.shadowCopy {
			if id := matchShadow(p.Name, p.Path, p.CmdLine); id != "" {
				m.onShadow(ctx, c, e, id)
			}
		}
	case events.Detection:
		if e.Rule != nil && e.Rule.ID == ruleCanaryPrevent && e.Process != nil && e.Process.PID > 0 {
			m.onCanary(ctx, c, e)
		}
	case events.FileRename, events.FileModify, events.FileDelete, events.FileCreate:
		if e.File == nil || e.Process == nil || e.Process.PID <= 0 {
			return // unattributed (Linux inotify): the close-write sensor covers Linux
		}
		m.observed.Add(1)
		switch e.Type {
		case events.FileRename:
			m.onRename(ctx, c, e.Process, e.File.OldPath, e.File.Path, a.at)
		case events.FileModify:
			m.onWrite(ctx, c, e.Process.PID, e.Process, e.File.Path, nil, a.at)
		case events.FileDelete:
			m.onDelete(ctx, c, e.Process, e.File.Path, a.at)
		}
	}
}

// treeFor resolves the acting process and its tree; ok false when the
// activity must not count (agent, unknown, allow-listed).
func (m *Module) treeFor(c settings, pid int64, ep *events.Process, now time.Time) (*treeState, proc, bool) {
	if pid <= 4 || pid == m.procs.self {
		return nil, proc{}, false
	}
	p, ok := m.procs.get(pid)
	if !ok && ep != nil {
		p, ok = proc{PID: pid, PPID: ep.PPID, Name: ep.Name, Path: ep.Path}, true
		m.procs.add(p)
	}
	if !ok {
		return nil, proc{}, false
	}
	if p.Path == "" && ep != nil && ep.Path != "" {
		p.Path = ep.Path
	}
	root, _ := m.procs.root(pid, false)
	if root.PID == 0 {
		root = p
	}
	if c.allowed(p.Path) || c.allowed(root.Path) {
		return nil, proc{}, false
	}
	t := m.det.tree(root, now)
	if !t.fired.IsZero() && now.Sub(t.fired) < cooldown {
		return nil, proc{}, false
	}
	t.evict(now, c.window)
	return t, p, true
}

// sample reads a file's first bytes within the tree's and the agent's budget.
func (m *Module) sample(c settings, t *treeState, path string, now time.Time) []byte {
	if c.maxSamples == 0 || !t.canSample(now, c.maxSamples) || !m.sampleBucket.take(now, samplesPerSecond) {
		return nil
	}
	if m.rt != nil && !m.rt.Budget().Allow() {
		return nil
	}
	b, err := m.readSample(path)
	if err != nil {
		return nil
	}
	m.sampled.Add(1)
	return b
}

func (m *Module) onRename(ctx context.Context, c settings, ep *events.Process, oldPath, newPath string, at time.Time) {
	if oldPath == "" || !suspiciousRename(oldPath, newPath) {
		return
	}
	t, _, ok := m.treeFor(c, ep.PID, ep, at)
	if !ok {
		return
	}
	if s := m.sample(c, t, newPath, at); s != nil {
		if v, _ := judge(newPath, s, c.entropy); v == vNormal {
			return // renamed, but the content is intact
		}
	}
	t.add(hit{at: at, key: strings.ToLower(oldPath), path: newPath, kind: kRename, ext: ext(newPath)}, c.minFiles)
	m.check(ctx, c, t)
}

func (m *Module) onWrite(ctx context.Context, c settings, pid int64, ep *events.Process, path string, sample []byte, at time.Time) {
	t, _, ok := m.treeFor(c, pid, ep, at)
	if !ok {
		return
	}
	x := ext(path)
	if sample == nil {
		if !knownType(x) && x != "" && len(t.created) > 64 {
			return
		}
		sample = m.sample(c, t, path, at)
	}
	v, _ := judge(path, sample, c.entropy)
	if v != vEncrypted {
		return
	}
	if knownType(x) {
		t.add(hit{at: at, key: strings.ToLower(path), path: path, kind: kEncrypted, ext: x}, c.minFiles)
		m.check(ctx, c, t)
		return
	}
	// An encrypted-looking file of unknown type: remember it for the
	// encrypt-copy-delete pattern.
	if len(t.created) < 4096 {
		t.created[dirStem(path)] = at
	}
}

func (m *Module) onDelete(ctx context.Context, c settings, ep *events.Process, path string, at time.Time) {
	t, _, ok := m.treeFor(c, ep.PID, ep, at)
	if !ok {
		return
	}
	_, a := t.created[dirName(path)]
	_, b := t.created[dirStem(path)]
	if !a && !b {
		return
	}
	t.add(hit{at: at, key: strings.ToLower(path), path: path, kind: kCreateDelete, ext: ext(path)}, c.minFiles)
	m.check(ctx, c, t)
}

func (m *Module) check(ctx context.Context, c settings, t *treeState) {
	if len(t.distinct) < c.minFiles {
		return
	}
	s := t.summarise()
	raw := map[string]interface{}{
		"suspicious_files": s.files, "renames": s.renames, "encrypted_writes": s.encrypted, "create_delete_pairs": s.pairs,
		"extensions": strs(s.exts), "sample": strs(s.sample), "window_seconds": c.window.Seconds(), "min_files": c.minFiles,
	}
	m.respond(ctx, c, t, RuleMassEncryption, "T1486", fmt.Sprintf("%d files encrypted or renamed by one process tree within %s", s.files, c.window), s.first, raw)
}

func (m *Module) onShadow(ctx context.Context, c settings, e events.Event, pattern string) {
	p := e.Process
	if p.PID <= 4 || p.PID == m.procs.self {
		return
	}
	for _, a := range m.procs.chain(p.PID) {
		if c.shadowAllowed(a.Path) {
			return
		}
	}
	root, ok := m.procs.root(p.PID, true)
	if !ok {
		root = proc{PID: p.PID, PPID: p.PPID, Name: p.Name, Path: p.Path}
	}
	now := m.now()
	t := m.det.tree(root, now)
	if !t.fired.IsZero() && now.Sub(t.fired) < cooldown {
		return
	}
	at := e.OccurredAt
	if at.IsZero() {
		at = now
	}
	raw := map[string]interface{}{"pattern": pattern, "tool": map[string]interface{}{"pid": p.PID, "name": p.Name, "path": p.Path},
		"command_line": p.CmdLine}
	m.respond(ctx, c, t, RuleShadowCopy, "T1490", "shadow copies or backup catalogue deleted ("+pattern+")", at, raw)
}

func (m *Module) onCanary(ctx context.Context, c settings, e events.Event) {
	p := e.Process
	if p.PID <= 4 || p.PID == m.procs.self {
		return
	}
	if _, ok := m.procs.get(p.PID); !ok {
		m.procs.add(proc{PID: p.PID, PPID: p.PPID, Name: p.Name, Path: p.Path})
	}
	root, _ := m.procs.root(p.PID, false)
	if root.PID == 0 {
		root = proc{PID: p.PID, PPID: p.PPID, Name: p.Name, Path: p.Path}
	}
	now := m.now()
	t := m.det.tree(root, now)
	if !t.fired.IsZero() && now.Sub(t.fired) < cooldown {
		return
	}
	at := e.OccurredAt
	if at.IsZero() {
		at = now
	}
	raw := map[string]interface{}{"canary_event_key": e.ID}
	if e.File != nil {
		raw["canary"] = e.File.Path
	}
	m.respond(ctx, c, t, RuleCanary, "T1486", "a ransomware canary was changed", at, raw)
}

func strs(ss []string) []interface{} {
	out := make([]interface{}, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// ── response ──────────────────────────────────────────────────────────

// respond raises the critical detection and, in protect mode, stops the
// tree, quarantines its binary and isolates per policy.
func (m *Module) respond(ctx context.Context, c settings, t *treeState, rule, technique, desc string, first time.Time, raw map[string]interface{}) {
	detected := m.now()
	t.fired = detected
	root := t.root
	m.mu.Lock()
	rt := m.rt
	m.mu.Unlock()
	if rt == nil {
		return
	}
	if root.Path == "" {
		if p, ok := m.lookup(root.PID); ok {
			root.Path = p.Path
		}
	}
	key := events.NewID(detected)
	d := module.Detection{Name: rule, Severity: events.SevCritical, EventKey: key}
	raw["mode"] = c.mode
	raw["tree_root"] = map[string]interface{}{"pid": root.PID, "name": root.Name, "path": root.Path}
	raw["first_suspicious_at"] = first.UTC().Format(time.RFC3339Nano)
	raw["detected_at"] = detected.UTC().Format(time.RFC3339Nano)
	raw["detect_ms"] = detected.Sub(first).Milliseconds()
	status := events.RespDetected
	action := "detect_only"
	isolation := c.isolate
	if c.mode == ModeProtect {
		action = "stopped"
		kills, err := m.terminate(ctx, rt, root, d)
		stopped := m.now()
		raw["stopped_at"] = stopped.UTC().Format(time.RFC3339Nano)
		raw["stop_ms"] = stopped.Sub(first).Milliseconds()
		raw["files_changed_before_stop"] = len(t.distinct)
		var killed []interface{}
		for _, k := range kills {
			killed = append(killed, map[string]interface{}{"pid": k.PID, "name": k.Name, "outcome": k.Outcome})
		}
		raw["killed"] = killed
		switch {
		case err != nil:
			action, raw["refusal"] = "refused", err.Error()
		case len(kills) > 0 && kills[0].Outcome == module.KillGone:
			action = "gone"
		case len(kills) > 0 && kills[0].Outcome != module.KillTerminated:
			action, raw["refusal"] = "refused", kills[0].Detail
		default:
			status = events.RespBlocked
			m.stops.Add(1)
		}
		if action == "stopped" || action == "gone" {
			if c.quarantineBinary {
				raw["quarantine"] = m.quarantine(ctx, rt, root.Path, d)
			}
		}
		switch c.isolate {
		case IsolateAuto:
			if action == "refused" {
				isolation = "refused: tree not stopped"
			} else if li, ok := rt.(module.LocalIsolate); !ok {
				isolation = "refused: " + module.ErrNoIsolate.Error()
			} else if err := li.IsolateDetected(ctx, d); err != nil {
				isolation = "refused: " + err.Error()
			} else {
				isolation = "isolated"
			}
		case IsolateRecommend:
			isolation = "recommended"
		}
	} else if c.isolate == IsolateAuto {
		isolation = "recommended" // detect mode never isolates
	} else if c.isolate == IsolateRecommend {
		isolation = "recommended"
	}
	raw["action"] = action
	raw["isolation"] = isolation
	if isolation == "recommended" {
		raw["recommended_action"] = map[string]interface{}{"type": string(command.IsolateEndpoint), "params": map[string]interface{}{}}
	}
	ev := events.Event{ID: key, Type: events.Detection, Severity: events.SevCritical, OccurredAt: m.now().UTC(),
		DeviceID: rt.DeviceID(), Hostname: rt.Hostname(), Module: Name, ResponseStatus: status,
		Process: &events.Process{PID: root.PID, PPID: root.PPID, Name: root.Name, Path: root.Path},
		Rule:    &events.Rule{ID: rule, Description: desc, MitreTechnique: technique, MitreTactic: "impact"}, Raw: raw}
	if smp, ok := raw["sample"].([]interface{}); ok && len(smp) > 0 {
		if s, ok := smp[0].(string); ok {
			ev.File = &events.File{Path: s}
		}
	}
	if err := rt.Emit(ev); err != nil {
		rt.Logger().Printf("ransomguard: emit detection: %v", err)
	}
	rt.Logger().Printf("ransomguard: %s by %s (pid %d): %s, action %s", rule, root.Name, root.PID, desc, action)
}

func (m *Module) terminate(ctx context.Context, rt module.Runtime, root proc, d module.Detection) ([]module.TreeKill, error) {
	lt, ok := rt.(module.LocalTerminate)
	if !ok {
		return nil, module.ErrNoTerminate
	}
	if root.Path == "" {
		return nil, errors.New("tree root image path unknown")
	}
	return lt.TerminateTreeDetected(ctx, module.ProcessRef{PID: root.PID, Name: root.Name, Path: root.Path}, d)
}

// systemDir: binaries the guard never moves (stopping them is enough).
func systemDir(p string) bool {
	if runtime.GOOS == "windows" {
		lp := strings.ToLower(p)
		for _, v := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)"} {
			if d := os.Getenv(v); d != "" && strings.HasPrefix(lp, strings.ToLower(d)+`\`) {
				return true
			}
		}
		return false
	}
	for _, d := range []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/securityiq/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

func (m *Module) quarantine(ctx context.Context, rt module.Runtime, path string, d module.Detection) map[string]interface{} {
	if path == "" {
		return map[string]interface{}{"status": "skipped", "reason": "image path unknown"}
	}
	if systemDir(path) {
		return map[string]interface{}{"status": "skipped", "reason": "system or program folder"}
	}
	lq, ok := rt.(module.LocalQuarantine)
	if !ok {
		return map[string]interface{}{"status": "failed", "reason": module.ErrNoQuarantine.Error()}
	}
	sum, err := hashFile(path)
	if err != nil {
		return map[string]interface{}{"status": "failed", "reason": "hash: " + err.Error()}
	}
	id, err := lq.QuarantineDetected(ctx, path, sum, d)
	if err != nil {
		return map[string]interface{}{"status": "failed", "reason": err.Error(), "sha256": sum}
	}
	return map[string]interface{}{"status": "quarantined", "quarantine_id": id, "sha256": sum}
}

func hashFile(path string) (string, error) {
	if err := pathsafe.Local(path); err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 512<<20)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// readSampleFile reads the first sampleBytes of a regular local file.
func readSampleFile(path string) ([]byte, error) {
	if err := pathsafe.Local(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	buf := make([]byte, sampleBytes)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// rateBucket is a per-second cap.
type rateBucket struct {
	mu  sync.Mutex
	sec int64
	n   int
}

func (b *rateBucket) take(now time.Time, max int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := now.Unix(); s != b.sec {
		b.sec, b.n = s, 0
	}
	if b.n >= max {
		return false
	}
	b.n++
	return true
}
