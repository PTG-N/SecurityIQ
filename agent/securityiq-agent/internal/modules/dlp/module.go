package dlp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/command/pathsafe"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module and policy section name.
const Name = "dlp"

// Channels.
const (
	ChannelRemovable = "removable"
	ChannelWatched   = "watched_folder"
)

const (
	tick             = 5 * time.Second
	removableSweep   = 10 * time.Second
	pendingApplyWait = 2 * time.Minute
	maxQueue         = 5000
	maxMemo          = 100000
	maxMounts        = 32
	maxReleased      = 1000
	enforcementFile  = "dlp-enforcement.json"
)

type stamp struct {
	size int64
	mod  time.Time
}

type job struct {
	path    string
	channel string
	root    string
}

type notice struct {
	mountAdd    string
	mountRemove string
	instance    string
	file        string
	// restored: RESTORE_FILE put this file (path, SHA-256) back; an
	// operator decided it may stay, so it is not blocked again.
	restored    string
	restoredSHA string
}

// enforcement is the record APPLY_DLP_POLICY writes under StateDir.
type enforcement struct {
	CommandID    string    `json:"command_id"`
	PolicySHA256 string    `json:"policy_sha256"`
	AppliedAt    time.Time `json:"applied_at"`
}

type pendingApply struct {
	cmd      command.Command
	sha      string
	deadline time.Time
}

type stats struct {
	scanned, matched, blocked, blockFailed, skipped, dropped int
}

// Module is the dlp capability.
type Module struct {
	mu      sync.Mutex
	rt      module.Runtime
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	cfg     *compiled
	refused map[string]string
	enf     *enforcement
	corrupt string
	pending *pendingApply
	started bool
	st      stats
	now     func() time.Time
	notices chan notice

	// Loop-owned (only the scan goroutine touches these).
	mounts     map[string]string // mount point -> instance id
	instances  map[string]string // instance id -> mount point
	baselined  map[string]bool
	memo       map[string]stamp
	queue      []job
	queued     map[string]bool
	lastSweep  map[string]time.Time
	released   map[string]string // path -> SHA-256 restored by RESTORE_FILE
	winStart   time.Time
	winCount   int
	activeMnts int
	// suspended: audit-only by the agent's guard (lane agentctl; suspend.go).
	suspended string
}

// New returns the module.
func New() *Module {
	return &Module{now: time.Now, refused: map[string]string{}, notices: make(chan notice, 1024)}
}

func (m *Module) Name() string     { return Name }
func (m *Module) Supported() error { return nil }

// Handles: arming and disarming the removable-media block.
func (m *Module) Handles() []command.Type {
	return []command.Type{command.ApplyDLPPolicy, command.RemoveDLPPolicy}
}

// Observes: devicecontrol's mounts, telemetry's file events, and respond's
// RESTORE_FILE results (a restored copy is not blocked again).
func (m *Module) Observes() []events.Type {
	return []events.Type{events.DeviceConnect, events.DeviceDisconnect, events.FileCreate, events.FileModify, events.FileRename,
		events.ResponseAction}
}

func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return nil
	}
	m.initLocked(ctx, rt)
	go m.loop(m.ctx, m.done)
	return nil
}

// initLocked prepares the module without starting the scan goroutine
// (tests drive handleNotice and round directly).
func (m *Module) initLocked(ctx context.Context, rt module.Runtime) {
	m.rt = rt
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.done = make(chan struct{})
	m.mounts, m.instances, m.baselined = map[string]string{}, map[string]string{}, map[string]bool{}
	m.memo, m.queued, m.lastSweep = map[string]stamp{}, map[string]bool{}, map[string]time.Time{}
	m.released = map[string]string{}
	m.loadEnforcementLocked()
	m.started = true
}

func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return nil
	}
	m.started = false
	m.cancel()
	done := m.done
	m.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}

func (m *Module) loadEnforcementLocked() {
	m.enf, m.corrupt = nil, ""
	raw, err := os.ReadFile(filepath.Join(m.rt.StateDir(), enforcementFile))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var e enforcement
	if err != nil || json.Unmarshal(raw, &e) != nil || len(e.PolicySHA256) != 64 {
		m.corrupt = "enforcement record unreadable: blocking is off until APPLY_DLP_POLICY or REMOVE_DLP_POLICY"
		return
	}
	m.enf = &e
}

// ApplyPolicy takes the `dlp` section. It never changes the device; it
// completes a pending APPLY_DLP_POLICY whose hash it matches.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	c, err := parseConfig(section)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		if !emptySection(section) {
			sha := sectionSHA256(section)
			if len(m.refused) >= 16 {
				m.refused = map[string]string{}
			}
			m.refused[sha] = err.Error()
			if p := m.pending; p != nil && p.sha == sha {
				m.pending = nil
				m.complete(command.Result{CommandID: p.cmd.ID, Type: p.cmd.Type, Status: command.Failed,
					Detail: "the dlp section this command names was refused: " + err.Error()})
			}
		}
		return err
	}
	m.cfg = c
	if p := m.pending; p != nil && c.sha256 == p.sha {
		m.pending = nil
		res := m.applyLocked(p.cmd)
		res.CommandID, res.Type = p.cmd.ID, p.cmd.Type
		m.complete(res)
	}
	return nil
}

func (m *Module) complete(r command.Result) {
	if m.rt != nil {
		r.FinishedAt = m.now().UTC()
		m.rt.CompleteCommand(r)
	}
}

// armedLocked: blocking happens only for the exact section APPLY_DLP_POLICY
// named, and only when that section asks for it.
func (m *Module) armedLocked() bool {
	return m.suspended == "" && m.cfg != nil && m.cfg.cfg.Enabled && m.enf != nil && m.cfg.sha256 != "" && m.enf.PolicySHA256 == m.cfg.sha256 &&
		m.cfg.cfg.RemovableMedia.Enabled && m.cfg.cfg.RemovableMedia.Action == ActionBlock
}

// Execute runs APPLY_DLP_POLICY and REMOVE_DLP_POLICY (already verified).
func (m *Module) Execute(_ context.Context, c command.Command) command.Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started || m.rt == nil {
		return command.Result{Status: command.Failed, Detail: "dlp is not running"}
	}
	switch c.Type {
	case command.ApplyDLPPolicy:
		sha := c.Params["policySha256"]
		if why, ok := m.refused[sha]; ok {
			return command.Result{Status: command.Failed, Detail: "the dlp section this command names was refused: " + why}
		}
		if m.cfg != nil && m.cfg.sha256 == sha {
			return m.applyLocked(c)
		}
		if p := m.pending; p != nil {
			m.complete(command.Result{CommandID: p.cmd.ID, Type: p.cmd.Type, Status: command.Failed, Detail: "superseded by APPLY_DLP_POLICY " + c.ID})
		}
		m.pending = &pendingApply{cmd: c, sha: sha, deadline: m.now().Add(pendingApplyWait)}
		return command.Result{Status: command.Accepted, Detail: "waiting for the signed dlp section " + sha[:12]}
	case command.RemoveDLPPolicy:
		if p := m.pending; p != nil {
			m.pending = nil
			m.complete(command.Result{CommandID: p.cmd.ID, Type: p.cmd.Type, Status: command.Failed, Detail: "superseded by REMOVE_DLP_POLICY " + c.ID})
		}
		err := os.Remove(filepath.Join(m.rt.StateDir(), enforcementFile))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return command.Result{Status: command.Failed, Detail: "removing the enforcement record: " + err.Error()}
		}
		m.enf, m.corrupt = nil, ""
		return command.Result{Status: command.Succeeded, Detail: "dlp blocking disarmed: audit only"}
	}
	return command.Result{Status: command.Rejected, Detail: "not a dlp command"}
}

func (m *Module) applyLocked(c command.Command) command.Result {
	e := &enforcement{CommandID: c.ID, PolicySHA256: m.cfg.sha256, AppliedAt: m.now().UTC()}
	raw, _ := json.Marshal(e)
	tmp := filepath.Join(m.rt.StateDir(), enforcementFile+".tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return command.Result{Status: command.Failed, Detail: "persisting the enforcement record: " + err.Error()}
	}
	if err := os.Rename(tmp, filepath.Join(m.rt.StateDir(), enforcementFile)); err != nil {
		return command.Result{Status: command.Failed, Detail: "persisting the enforcement record: " + err.Error()}
	}
	m.enf, m.corrupt = e, ""
	if m.armedLocked() {
		return command.Result{Status: command.Succeeded, Detail: fmt.Sprintf("dlp section %s applied: removable-media blocking armed", m.cfg.sha256[:12])}
	}
	return command.Result{Status: command.Succeeded,
		Detail: fmt.Sprintf("dlp section %s applied: it does not ask for blocking (audit only)", m.cfg.sha256[:12])}
}

func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg == nil || !m.cfg.cfg.Enabled {
		return module.Health{State: module.Disabled, Detail: "dlp off by policy"}
	}
	mode := "audit only"
	if m.armedLocked() {
		mode = "removable-media blocking armed"
	} else if m.cfg.cfg.RemovableMedia.Action == ActionBlock {
		mode = "audit only (block requested; awaits APPLY_DLP_POLICY for this section)"
	}
	detail := fmt.Sprintf("%d detectors, %d watched folders, %d removable mounts; %s; scanned %d, matched %d, blocked %d, block failed %d, skipped %d, dropped %d",
		len(m.cfg.detectors), len(m.cfg.cfg.WatchedFolders), m.activeMnts, mode, m.st.scanned, m.st.matched, m.st.blocked,
		m.st.blockFailed, m.st.skipped, m.st.dropped)
	switch {
	case m.corrupt != "":
		return module.Health{State: module.Degraded, Detail: m.corrupt + "; " + detail}
	case len(m.cfg.detectors) == 0:
		return module.Health{State: module.Degraded, Detail: "no detectors in the policy; " + detail}
	}
	return module.Health{State: module.Healthy, Detail: detail}
}

// Observe takes mounts from devicecontrol and file events from telemetry.
// It never blocks: a full notice channel drops the notice (counted).
func (m *Module) Observe(e events.Event) {
	var n notice
	switch e.Type {
	case events.DeviceConnect:
		if e.Device == nil || e.Device.Class != "mass_storage" || e.Device.MountPoint == "" || e.ResponseStatus == events.RespBlocked {
			return
		}
		n = notice{mountAdd: e.Device.MountPoint, instance: e.Device.InstanceID}
	case events.DeviceDisconnect:
		if e.Device == nil {
			return
		}
		n = notice{mountRemove: e.Device.MountPoint, instance: e.Device.InstanceID}
	case events.ResponseAction:
		if e.Raw == nil || e.Raw["action"] != string(command.RestoreFile) || e.ResponseStatus != events.RespAllowed ||
			e.File == nil || e.File.Path == "" || e.File.SHA256 == "" {
			return
		}
		n = notice{restored: e.File.Path, restoredSHA: e.File.SHA256}
	default:
		if e.File == nil || e.File.Path == "" {
			return
		}
		n = notice{file: e.File.Path}
	}
	select {
	case m.notices <- n:
	default:
		m.mu.Lock()
		m.st.dropped++
		m.mu.Unlock()
	}
}

// ── scan loop ──────────────────────────────────────────────────────────────

func (m *Module) loop(ctx context.Context, done chan struct{}) {
	defer close(done)
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case n := <-m.notices:
			m.handleNotice(n)
		case <-t.C:
			m.round(ctx)
		}
	}
}

// snapshot reads what one round needs under the lock.
func (m *Module) snapshot() (*compiled, module.Runtime) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.pending; p != nil && m.now().After(p.deadline) {
		m.pending = nil
		m.complete(command.Result{CommandID: p.cmd.ID, Type: p.cmd.Type, Status: command.Failed,
			Detail: fmt.Sprintf("the dlp section %s did not arrive within %s", p.sha[:12], pendingApplyWait)})
	}
	m.activeMnts = len(m.mounts)
	return m.cfg, m.rt
}

func (m *Module) handleNotice(n notice) {
	switch {
	case n.restored != "":
		if len(m.released) >= maxReleased {
			m.released = map[string]string{}
		}
		m.released[filepath.Clean(n.restored)] = n.restoredSHA
	case n.mountAdd != "":
		if pathsafe.LocalAbs(n.mountAdd) != nil || len(m.mounts) >= maxMounts {
			return
		}
		root := filepath.Clean(n.mountAdd)
		if _, ok := m.mounts[root]; !ok {
			m.mounts[root] = n.instance
			if n.instance != "" {
				m.instances[n.instance] = root
			}
			m.baselined[root] = false
		}
	case n.mountRemove != "" || n.instance != "":
		root := filepath.Clean(n.mountRemove)
		if n.mountRemove == "" {
			root = m.instances[n.instance]
		}
		if root == "" || root == "." {
			return
		}
		delete(m.instances, m.mounts[root])
		delete(m.mounts, root)
		delete(m.baselined, root)
		delete(m.lastSweep, root)
		for p := range m.memo {
			if under(p, root) {
				delete(m.memo, p)
			}
		}
	case n.file != "":
		cfg, _ := m.snapshot()
		if cfg == nil || !cfg.cfg.Enabled {
			return
		}
		if root, ch := m.classify(cfg, n.file); ch != "" {
			m.enqueue(job{path: filepath.Clean(n.file), channel: ch, root: root})
		}
	}
}

func under(p, root string) bool {
	if p == root {
		return true
	}
	sep := string(filepath.Separator)
	return strings.HasPrefix(p, strings.TrimSuffix(root, sep)+sep)
}

func (m *Module) classify(cfg *compiled, p string) (string, string) {
	p = filepath.Clean(p)
	if cfg.cfg.RemovableMedia.Enabled {
		for root, done := range m.baselined {
			if done && under(p, root) {
				return root, ChannelRemovable
			}
		}
	}
	for _, w := range cfg.cfg.WatchedFolders {
		if under(p, filepath.Clean(w)) {
			return filepath.Clean(w), ChannelWatched
		}
	}
	return "", ""
}

func (m *Module) enqueue(j job) {
	if m.queued[j.path] {
		return
	}
	if len(m.queue) >= maxQueue {
		m.mu.Lock()
		m.st.dropped++
		m.mu.Unlock()
		return
	}
	m.queued[j.path] = true
	m.queue = append(m.queue, j)
}

// round sweeps what is due and scans queued files within the rate and
// the resource budget.
func (m *Module) round(ctx context.Context) {
	cfg, rt := m.snapshot()
	if cfg == nil || !cfg.cfg.Enabled || rt == nil {
		m.queue, m.queued = nil, map[string]bool{}
		return
	}
	now := m.now()
	if cfg.cfg.RemovableMedia.Enabled {
		roots := make([]string, 0, len(m.mounts))
		for r := range m.mounts {
			roots = append(roots, r)
		}
		sort.Strings(roots)
		for _, r := range roots {
			if now.Sub(m.lastSweep[r]) >= removableSweep && rt.Budget().Allow() {
				m.lastSweep[r] = now
				m.sweep(ctx, cfg, r, ChannelRemovable, !m.baselined[r])
				m.baselined[r] = true
			}
		}
	}
	for _, w := range cfg.cfg.WatchedFolders {
		w = filepath.Clean(w)
		if now.Sub(m.lastSweep[w]) >= cfg.interval && rt.Budget().Allow() {
			m.lastSweep[w] = now
			m.sweep(ctx, cfg, w, ChannelWatched, false)
		}
	}
	if now.Sub(m.winStart) >= time.Minute {
		m.winStart, m.winCount = now, 0
	}
	for len(m.queue) > 0 && m.winCount < cfg.cfg.MaxFilesPerMinute && ctx.Err() == nil {
		if !rt.Budget().Allow() {
			return
		}
		j := m.queue[0]
		m.queue = m.queue[1:]
		delete(m.queued, j.path)
		m.winCount++
		m.scan(ctx, cfg, rt, j)
	}
}

// sweep walks root (no links, depth and count capped). A baseline sweep
// only records what is already there: on removable media, what was on the
// device before it was seen is not a copy.
func (m *Module) sweep(ctx context.Context, cfg *compiled, root, channel string, baseline bool) {
	if pathsafe.Local(root) != nil {
		return
	}
	depth0 := strings.Count(root, string(filepath.Separator))
	files := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			if d != nil && d.IsDir() && p != root {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if strings.Count(p, string(filepath.Separator))-depth0 >= cfg.cfg.MaxDepth {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !cfg.exts[strings.TrimPrefix(strings.ToLower(filepath.Ext(p)), ".")] {
			return nil
		}
		files++
		if files > cfg.cfg.MaxFilesPerSweep {
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		s := stamp{size: info.Size(), mod: info.ModTime()}
		if old, ok := m.memo[p]; ok && old == s {
			return nil
		}
		if baseline {
			m.remember(p, s)
			return nil
		}
		m.enqueue(job{path: p, channel: channel, root: root})
		return nil
	})
}

func (m *Module) remember(p string, s stamp) {
	if len(m.memo) >= maxMemo {
		m.memo = map[string]stamp{} // bounded: files are scanned again rather than held without limit
	}
	m.memo[p] = s
}

var severities = map[string]events.Severity{"low": events.SevLow, "medium": events.SevMedium, "high": events.SevHigh, "critical": events.SevCritical}

func (m *Module) scan(ctx context.Context, cfg *compiled, rt module.Runtime, j job) {
	if !cfg.exts[strings.TrimPrefix(strings.ToLower(filepath.Ext(j.path)), ".")] || pathsafe.Local(j.path) != nil {
		return
	}
	fi, err := os.Lstat(j.path)
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	s := stamp{size: fi.Size(), mod: fi.ModTime()}
	if old, ok := m.memo[j.path]; ok && old == s {
		return
	}
	m.remember(j.path, s)
	x, err := extract(j.path, cfg.cfg.MaxFileBytes)
	m.mu.Lock()
	if err != nil {
		m.st.skipped++
		m.mu.Unlock()
		return
	}
	m.st.scanned++
	m.mu.Unlock()
	r := Evaluate(cfg.detectors, x.text)
	x.text = nil
	if r.Total == 0 {
		return
	}
	ids := make([]string, 0, len(r.Counts))
	for id := range r.Counts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	raw := map[string]interface{}{
		"channel": j.channel, "detectors": r.Counts, "total_matches": r.Total, "bytes_scanned": x.scanned,
		"truncated": x.truncated, "extractor": x.extractor, "action": ActionAudit, "policy_sha256": cfg.sha256,
	}
	if j.channel == ChannelRemovable {
		raw["mount_point"] = j.root
	}
	ev := events.Event{ID: events.NewID(m.now()), Type: events.DLPMatch, Severity: severities[r.Severity], OccurredAt: m.now().UTC(),
		File: &events.File{Path: j.path, Size: x.size}, ResponseStatus: events.RespDetected,
		Rule: &events.Rule{ID: "dlp." + ids[0], Description: "Sensitive data: " + strings.Join(ids, ", ")}, Raw: raw}
	m.mu.Lock()
	m.st.matched++
	armed := j.channel == ChannelRemovable && m.armedLocked() && m.cfg.sha256 == cfg.sha256
	m.mu.Unlock()
	if armed {
		m.block(ctx, rt, j, ids[0], &ev)
	}
	_ = rt.Emit(ev)
}

// block moves the copy into the agent quarantine (module.LocalQuarantine:
// respond's QUARANTINE_FILE path, restorable with RESTORE_FILE).
func (m *Module) block(ctx context.Context, rt module.Runtime, j job, detector string, ev *events.Event) {
	fail := func(why string) {
		ev.Raw["action"], ev.Raw["error"], ev.ResponseStatus = "block_failed", why, events.RespFailed
		m.mu.Lock()
		m.st.blockFailed++
		m.mu.Unlock()
	}
	lq, ok := rt.(module.LocalQuarantine)
	if !ok {
		fail(module.ErrNoQuarantine.Error())
		return
	}
	sum, err := hashFile(j.path)
	if err != nil {
		fail("hashing the file: " + err.Error())
		return
	}
	ev.File.SHA256 = sum
	if m.released[j.path] == sum {
		// An operator restored exactly this file here with RESTORE_FILE.
		ev.Raw["action"], ev.Raw["released_by_restore"] = ActionAudit, true
		return
	}
	id, err := lq.QuarantineDetected(ctx, j.path, sum, module.Detection{Name: "dlp." + detector, Severity: events.SevHigh, EventKey: ev.ID})
	if err != nil {
		fail(err.Error())
		return
	}
	ev.Raw["action"], ev.Raw["quarantine_id"], ev.ResponseStatus = "blocked", id, events.RespQuarantined
	// The copy is gone: forget its stamp, so a new copy with the same size
	// and modification time (cp -p, or a restore) is examined again.
	delete(m.memo, j.path)
	m.mu.Lock()
	m.st.blocked++
	m.mu.Unlock()
}

func hashFile(p string) (string, error) {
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
