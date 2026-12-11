package respond

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

var (
	_ module.Module         = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
)

// Module is the respond module.
type Module struct {
	factory ResponderFactory
	lookup  resolver
	selfPID int64
	// protectedPath is an optional OS-specific refusal for quarantine
	// targets (set by platform files through platformProtectedPath).
	protectedPath func(path string) error

	mu       sync.Mutex
	cfg      Config
	rt       module.Runtime
	resp     Responder
	store    *quarantineStore
	blocks   *blockList
	blockErr error
	hashes   hashCache
	watch    *watcher
	watchErr error
	isoErr   error // last isolation re-apply / record failure
	// isoMethod is the mechanism that applied the isolation since start
	// (module.IsolationWFP, ...); "" until an Isolate succeeds.
	isoMethod string
	since     time.Time
	state     module.HealthState
	baseCtx   context.Context
	expiry    *watcher // block-entry expiry loop
	expErr    error    // last failure to persist lifted entries

	// now is the clock for block expiry (tests inject a fake one).
	now func() time.Time
	// expiryTick is how often expired block entries are lifted.
	expiryTick time.Duration
	// isoRefresh is how often the agent permit's endpoints are re-checked
	// while isolated (refreshIsolation); lastEndpoints is what was applied.
	isoRefresh    time.Duration
	lastEndpoints []netip.AddrPort
	// selfHash is the SHA-256 of the agent executable, computed once.
	selfHashOnce sync.Once
	selfHash     string
}

// platformProtectedPath may be set by an OS file in init() to refuse
// quarantining OS files whose loss would make the device unbootable.
var platformProtectedPath func(path string) error

type watcher struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// New returns the respond module using the platform responder.
func New() *Module { return newWith(platformResponder) }

func newWith(f ResponderFactory) *Module {
	return &Module{
		factory: f, lookup: defaultResolver, selfPID: int64(os.Getpid()),
		protectedPath: platformProtectedPath,
		cfg:           DefaultConfig(), since: time.Now().UTC(),
		now: time.Now, expiryTick: 15 * time.Second, isoRefresh: isoRefreshEvery,
	}
}

func (m *Module) clock() time.Time {
	if m.now == nil {
		return time.Now()
	}
	return m.now()
}

func (m *Module) Name() string { return Name }

func (m *Module) Supported() error {
	if m.factory == nil {
		return errors.New("no response actions for this operating system")
	}
	return nil
}

// Handles lists the response commands this module owns.
func (m *Module) Handles() []command.Type {
	return []command.Type{
		command.TerminateProcess,
		command.BlockProcess, command.UnblockProcess,
		command.QuarantineFile, command.RestoreFile,
		command.BlockHash, command.UnblockHash,
		command.IsolateEndpoint, command.ReleaseIsolation,
	}
}

// Start builds the responder, opens the quarantine store and block lists,
// starts block-list enforcement (only when policy enables it) and, if the
// device was isolated by an earlier ISOLATE_ENDPOINT, re-asserts that
// isolation (see isolation_state.go). It changes no other device state.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	if err := m.Supported(); err != nil {
		return err
	}
	if rt == nil || rt.StateDir() == "" {
		return errors.New("respond needs a state directory")
	}
	resp, err := m.factory(rt)
	if err != nil {
		return fmt.Errorf("responder: %w", err)
	}
	m.mu.Lock()
	if m.rt != nil {
		m.mu.Unlock()
		return errors.New("already started")
	}
	store, err := newQuarantineStore(rt.StateDir(), m.cfg.QuarantineMaxBytes)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("quarantine store: %w", err)
	}
	store.protected = m.protectedQuarantinePath
	m.rt, m.resp, m.store, m.baseCtx = rt, resp, store, ctx
	m.blocks, m.blockErr = loadBlockList(rt.StateDir(), m.clock)
	if m.blockErr != nil {
		rt.Logger().Printf("respond: %v; block-list commands are refused until it is repaired", m.blockErr)
	}
	m.restartWatchLocked()
	m.mu.Unlock()
	// Entries that expired while the agent was down lift now, before any
	// enforcement decision could use them (Match ignores them anyway).
	m.expireBlocks()
	m.startExpiryLoop(ctx)
	m.reapplyIsolation(ctx)
	return nil
}

// Stop ends block-list enforcement and the expiry loop. Blocks, quarantine
// and isolation persist.
func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	w, e := m.watch, m.expiry
	m.watch, m.expiry = nil, nil
	m.mu.Unlock()
	err := w.stop(ctx)
	if eerr := e.stop(ctx); err == nil {
		err = eerr
	}
	return err
}

// startExpiryLoop lifts expired block entries every expiryTick.
func (m *Module) startExpiryLoop(ctx context.Context) {
	tick := m.expiryTick
	if tick <= 0 {
		tick = 15 * time.Second
	}
	ectx, cancel := context.WithCancel(ctx)
	w := &watcher{cancel: cancel, done: make(chan struct{})}
	m.mu.Lock()
	m.expiry = w
	m.mu.Unlock()
	go func() {
		defer close(w.done)
		t := time.NewTicker(tick)
		defer t.Stop()
		lastRefresh := time.Now()
		for {
			select {
			case <-ectx.Done():
				return
			case <-t.C:
				m.expireBlocks()
				if m.isoRefresh > 0 && time.Since(lastRefresh) >= m.isoRefresh {
					lastRefresh = time.Now()
					m.refreshIsolation(ectx)
				}
			}
		}
	}()
}

// expireBlocks removes expired entries from the list and its state file and
// emits one response_action event per lifted entry, attributed to the BLOCK
// command that created it.
func (m *Module) expireBlocks() {
	m.mu.Lock()
	bl, rt := m.blocks, m.rt
	m.mu.Unlock()
	if bl == nil || rt == nil {
		return
	}
	lifted, err := bl.Expire()
	m.mu.Lock()
	m.expErr = err
	m.mu.Unlock()
	if err != nil {
		rt.Logger().Printf("respond: persist expired block entries: %v (retrying)", err)
		return
	}
	for _, l := range lifted {
		action := string(command.UnblockProcess)
		if l.Kind == blockHash {
			action = string(command.UnblockHash)
		}
		ev := m.actionEvent(l.Entry.CommandID, map[string]string{
			"action": action, "trigger": "block_expired",
			"expires_at": time.Unix(l.Entry.ExpiresAt, 0).UTC().Format(time.RFC3339),
		}, events.RespAllowed, nil)
		if l.Kind == blockName {
			ev.Process = &events.Process{Name: l.Entry.Value}
		} else {
			ev.Process = &events.Process{SHA256: l.Entry.Value}
		}
		if err := rt.Emit(ev); err != nil {
			rt.Logger().Printf("respond: emit block expiry for %s: %v", l.Entry.CommandID, err)
		}
	}
}

func (w *watcher) stop(ctx context.Context) error {
	if w == nil {
		return nil
	}
	w.cancel()
	select {
	case <-w.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ApplyPolicy swaps the configuration and starts or stops enforcement.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	cfg, err := ParseConfig(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	old := m.cfg
	m.cfg = cfg
	if m.store != nil {
		m.store.maxBytes = cfg.QuarantineMaxBytes
	}
	toggled := m.rt != nil && old.EnforceBlocklist != cfg.EnforceBlocklist
	var w *watcher
	if toggled {
		w = m.watch
		m.watch = nil
	}
	m.mu.Unlock()
	if !toggled {
		return nil
	}
	// Stop the old watch (if any), then start one only if now enabled.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = w.stop(ctx)
	m.mu.Lock()
	m.restartWatchLocked()
	m.mu.Unlock()
	return nil
}

func (m *Module) restartWatchLocked() {
	m.watchErr = nil
	if !m.cfg.EnforceBlocklist || m.blocks == nil || m.resp == nil {
		return
	}
	ctx, cancel := context.WithCancel(m.baseCtx)
	w := &watcher{cancel: cancel, done: make(chan struct{})}
	m.watch = w
	resp := m.resp
	go func() {
		defer close(w.done)
		backoff := time.Second
		for ctx.Err() == nil {
			err := m.guardWatch(ctx, resp)
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				err = errors.New("process watch stopped")
			}
			m.mu.Lock()
			m.watchErr = err
			m.mu.Unlock()
			m.rt.Logger().Printf("respond: enforcement: %v (retry in %s)", err, backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff *= 2; backoff > time.Minute {
				backoff = time.Minute
			}
		}
	}()
}

func (m *Module) guardWatch(ctx context.Context, resp Responder) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic in process watch: %v", p)
		}
	}()
	return resp.Watch(ctx, m.enforce)
}

// enforce kills a new process that matches a block entry. Name matches are
// checked first (free); hashes only when the hash list is not empty.
// Enforcement is not optional work, so it does not consult the budget, but
// hashing is bounded by HashMaxBytes and cached per path/size/mtime.
func (m *Module) enforce(p ProcInfo) {
	m.mu.Lock()
	blocks, resp, rt, cfg := m.blocks, m.resp, m.rt, m.cfg
	m.mu.Unlock()
	if blocks == nil || resp == nil || !cfg.EnforceBlocklist {
		return
	}
	name := p.Name
	if name == "" {
		name = baseName(p.Path)
	}
	entry, hit := blocks.Match(blockName, name)
	how, sum := "process_name", ""
	if !hit {
		if _, nHashes := blocks.Counts(); nHashes == 0 || p.Path == "" {
			return
		}
		s, err := m.hashes.sum(p.Path, cfg.HashMaxBytes)
		if err != nil {
			return
		}
		sum = s
		if entry, hit = blocks.Match(blockHash, s); !hit {
			return
		}
		how = "sha256"
	}
	err := CheckTerminate(p.PID, name, m.selfPID)
	if err == nil {
		err = resp.Terminate(p.PID, name)
	}
	status := events.RespBlocked
	if err != nil {
		status = events.RespFailed
	}
	ev := m.actionEvent(entry.CommandID, map[string]string{"blocklist_match": how}, status, err)
	ev.Process = &events.Process{PID: p.PID, PPID: p.PPID, Name: name, Path: p.Path, SHA256: sum}
	ev.Raw["trigger"] = "blocklist_enforcement"
	_ = rt.Emit(ev)
}

// Execute runs one verified command.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	res := command.Result{CommandID: c.ID, Type: c.Type, Module: Name}
	m.mu.Lock()
	started := m.rt != nil
	m.mu.Unlock()
	if !started {
		res.Status, res.Detail, res.FinishedAt = command.Failed, "respond module is not running", time.Now().UTC()
		return res
	}
	var (
		ev     events.Event
		output map[string]interface{}
		err    error
	)
	switch c.Type {
	case command.TerminateProcess:
		ev, output, err = m.terminate(c)
	case command.BlockProcess:
		ev, output, err = m.block(ctx, c, blockName, c.Params["processName"])
	case command.UnblockProcess:
		ev, output, err = m.unblock(c, blockName, c.Params["processName"])
	case command.BlockHash:
		ev, output, err = m.block(ctx, c, blockHash, c.Params["sha256"])
	case command.UnblockHash:
		ev, output, err = m.unblock(c, blockHash, c.Params["sha256"])
	case command.QuarantineFile:
		ev, output, err = m.quarantine(c)
	case command.RestoreFile:
		ev, output, err = m.restore(c)
	case command.IsolateEndpoint:
		ev, output, err = m.isolate(ctx, c)
	case command.ReleaseIsolation:
		ev, output, err = m.release(ctx, c)
	default:
		res.Status, res.Detail, res.FinishedAt = command.Unsupported, "respond does not handle "+string(c.Type), time.Now().UTC()
		return res
	}
	if err != nil {
		res.Status, res.Detail = command.Failed, err.Error()
	} else {
		res.Status = command.Succeeded
		if d, ok := output["detail"].(string); ok {
			res.Detail = d
		}
	}
	res.Output = output
	if emitErr := m.rt.Emit(ev); emitErr != nil {
		m.rt.Logger().Printf("respond: emit response_action for %s: %v", c.ID, emitErr)
	}
	res.FinishedAt = time.Now().UTC()
	return res
}

// actionEvent builds the response_action event for one action.
func (m *Module) actionEvent(commandID string, raw map[string]string, status events.ResponseStatus, err error) events.Event {
	now := time.Now().UTC()
	sev := events.SevHigh
	if status == events.RespAllowed {
		sev = events.SevMedium
	}
	if err != nil {
		status = events.RespFailed
	}
	e := events.Event{
		ID: events.NewID(now), Type: events.ResponseAction, Severity: sev, OccurredAt: now,
		DeviceID: m.rt.DeviceID(), Hostname: m.rt.Hostname(), Module: Name,
		ResponseStatus: status, CommandID: commandID,
		Raw: map[string]interface{}{},
	}
	for k, v := range raw {
		e.Raw[k] = v
	}
	if err != nil {
		e.Raw["error"] = err.Error()
	}
	return e
}

func (m *Module) terminate(c command.Command) (events.Event, map[string]interface{}, error) {
	name := c.Params["processName"]
	pid, perr := strconv.ParseInt(c.Params["pid"], 10, 64)
	err := perr
	if err == nil {
		err = CheckTerminate(pid, name, m.selfPID)
	}
	if err == nil {
		err = m.resp.Terminate(pid, name)
	}
	ev := m.actionEvent(c.ID, map[string]string{"action": string(c.Type)}, events.RespBlocked, err)
	ev.Process = &events.Process{PID: pid, Name: name}
	return ev, map[string]interface{}{"pid": pid, "processName": name}, err
}

func (m *Module) blockListReady() (*blockList, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blockErr != nil {
		return nil, fmt.Errorf("block list unavailable: %w", m.blockErr)
	}
	return m.blocks, nil
}

func (m *Module) block(ctx context.Context, c command.Command, kind blockKind, value string) (events.Event, map[string]interface{}, error) {
	raw := map[string]string{"action": string(c.Type)}
	out := map[string]interface{}{}
	ev := func(err error) events.Event {
		e := m.actionEvent(c.ID, raw, events.RespBlocked, err)
		if kind == blockName {
			e.Process = &events.Process{Name: value}
		} else {
			e.Process = &events.Process{SHA256: value}
		}
		return e
	}
	if kind == blockName && (IsCritical(value) || IsAgentImage(value)) {
		err := fmt.Errorf("refused: %s is a protected process and cannot be blocked", value)
		return ev(err), out, err
	}
	if kind == blockHash && value == m.agentHash() {
		err := errors.New("refused: the hash is the agent's own executable and cannot be blocked")
		return ev(err), out, err
	}
	var expiresAt int64
	if s := c.Params["expiresAt"]; s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n <= 0 {
			err = fmt.Errorf("invalid expiresAt %q", s)
			return ev(err), out, err
		}
		if n <= m.clock().Unix() {
			err := fmt.Errorf("refused: expiresAt %s is already in the past", time.Unix(n, 0).UTC().Format(time.RFC3339))
			return ev(err), out, err
		}
		expiresAt = n
		out["expiresAt"] = time.Unix(n, 0).UTC().Format(time.RFC3339)
		raw["expires_at"] = out["expiresAt"].(string)
	}
	bl, err := m.blockListReady()
	if err != nil {
		return ev(err), out, err
	}
	result, err := bl.Add(kind, value, c.ID, expiresAt)
	if err != nil {
		return ev(err), out, fmt.Errorf("persist block list: %w", err)
	}
	out["added"] = result == Added
	switch result {
	case Unchanged:
		out["detail"] = "already blocked"
	case Updated:
		out["updated"] = true
		out["detail"] = "already blocked; expiry replaced by this command"
	}
	// Sweep processes already running: they started before the block.
	killed, failed := m.sweep(ctx, kind, value)
	out["terminated"], out["terminateFailed"] = killed, failed
	raw["terminated"] = strconv.Itoa(killed)
	m.mu.Lock()
	enforcing := m.cfg.EnforceBlocklist
	m.mu.Unlock()
	if !enforcing {
		note := "recorded; enforcement is disabled by policy respond.enforce_blocklist"
		if d, ok := out["detail"].(string); ok {
			note = d + "; " + note
		}
		out["detail"] = note
	}
	return ev(nil), out, nil
}

// sweep terminates running processes matching a new block entry.
func (m *Module) sweep(ctx context.Context, kind blockKind, value string) (killed, failed int) {
	m.mu.Lock()
	enforcing, maxHash := m.cfg.EnforceBlocklist, m.cfg.HashMaxBytes
	m.mu.Unlock()
	if !enforcing {
		return 0, 0
	}
	procs, err := m.resp.Processes()
	if err != nil {
		m.rt.Logger().Printf("respond: list processes for sweep: %v", err)
		return 0, 0
	}
	key := normalize(kind, value)
	for _, p := range procs {
		if ctx.Err() != nil {
			return
		}
		name := p.Name
		if name == "" {
			name = baseName(p.Path)
		}
		match := false
		if kind == blockName {
			match = strings.ToLower(name) == key
		} else if p.Path != "" {
			if s, err := m.hashes.sum(p.Path, maxHash); err == nil && s == key {
				match = true
			}
		}
		if !match {
			continue
		}
		err := CheckTerminate(p.PID, name, m.selfPID)
		if err == nil {
			err = m.resp.Terminate(p.PID, name)
		}
		if err != nil {
			failed++
			m.rt.Logger().Printf("respond: sweep %s pid %d: %v", name, p.PID, err)
		} else {
			killed++
		}
	}
	return killed, failed
}

func (m *Module) unblock(c command.Command, kind blockKind, value string) (events.Event, map[string]interface{}, error) {
	out := map[string]interface{}{}
	bl, err := m.blockListReady()
	if err == nil {
		var removed bool
		removed, err = bl.Remove(kind, value)
		out["removed"] = removed
		if err == nil && !removed {
			out["detail"] = "was not blocked"
		}
	}
	ev := m.actionEvent(c.ID, map[string]string{"action": string(c.Type)}, events.RespAllowed, err)
	if kind == blockName {
		ev.Process = &events.Process{Name: value}
	} else {
		ev.Process = &events.Process{SHA256: value}
	}
	return ev, out, err
}

func (m *Module) protectedQuarantinePath(p string) error {
	m.mu.Lock()
	stateDir := m.rt.StateDir()
	m.mu.Unlock()
	if within(filepath.Clean(stateDir), p) {
		return errors.New("refused: path is inside the agent's state directory")
	}
	if exe, err := os.Executable(); err == nil {
		if strings.EqualFold(filepath.Clean(exe), p) {
			return errors.New("refused: path is the agent executable")
		}
	}
	if m.protectedPath != nil {
		return m.protectedPath(p)
	}
	return nil
}

func (m *Module) quarantine(c command.Command) (events.Event, map[string]interface{}, error) {
	path, want := c.Params["path"], c.Params["sha256"]
	item, err := m.store.Quarantine(path, want, c.ID, m.protectedQuarantinePath)
	out := map[string]interface{}{}
	raw := map[string]string{"action": string(c.Type)}
	if err == nil {
		out["quarantineId"], out["sha256"], out["originalPath"] = item.ID, item.SHA256, item.OriginalPath
		raw["quarantine_id"] = item.ID
	}
	ev := m.actionEvent(c.ID, raw, events.RespQuarantined, err)
	ev.File = &events.File{Path: path, SHA256: item.SHA256, Size: item.Size}
	return ev, out, err
}

func (m *Module) restore(c command.Command) (events.Event, map[string]interface{}, error) {
	id := c.Params["quarantineId"]
	item, err := m.store.Restore(id)
	out := map[string]interface{}{"quarantineId": id}
	ev := m.actionEvent(c.ID, map[string]string{"action": string(c.Type), "quarantine_id": id}, events.RespAllowed, err)
	if err == nil {
		out["restoredPath"] = item.OriginalPath
		ev.File = &events.File{Path: item.OriginalPath, SHA256: item.SHA256, Size: item.Size}
		if item.Warning != "" {
			out["detail"], out["warning"] = item.Warning, item.Warning
			ev.Raw["warning"] = item.Warning
		}
	}
	return ev, out, err
}

func (m *Module) isolate(ctx context.Context, c command.Command) (events.Event, map[string]interface{}, error) {
	m.mu.Lock()
	hosts := append([]string(nil), m.cfg.AllowHosts...)
	opts := m.cfg.Isolation
	m.mu.Unlock()
	out := map[string]interface{}{}
	allow, err := resolveAllowHosts(ctx, hosts, m.lookup)
	agentPermit := ""
	if err == nil {
		agentPermit = m.prepareIsolation(ctx, opts)
		err = m.resp.Isolate(ctx, allow)
		if err == nil {
			m.noteIsolated()
		}
	}
	var list []string
	for _, p := range allow {
		list = append(list, p.String())
	}
	out["allow"] = list
	if err == nil {
		// Record the intent so the isolation is re-asserted at start-up.
		// The isolation itself is in effect, so a record failure is
		// reported, not turned into a command failure.
		if werr := writeIntentOpts(m.rt.StateDir(), c.ID, allow, &opts); werr != nil {
			out["detail"] = "isolated, but the re-apply record could not be written: " + werr.Error()
			m.mu.Lock()
			m.isoErr = werr
			m.mu.Unlock()
		} else {
			m.mu.Lock()
			m.isoErr = nil
			m.mu.Unlock()
		}
	}
	raw := map[string]string{"action": string(c.Type), "allow": strings.Join(list, ",")}
	if agentPermit != "" {
		raw["agent_permit"] = agentPermit
		out["agentPermit"] = agentPermit
	}
	ev := m.actionEvent(c.ID, raw, events.RespIsolated, err)
	return ev, out, err
}

func (m *Module) release(ctx context.Context, c command.Command) (events.Event, map[string]interface{}, error) {
	err := m.resp.ReleaseIsolation(ctx)
	if err == nil {
		err = removeIntent(m.rt.StateDir())
		if err == nil {
			m.mu.Lock()
			m.isoErr, m.isoMethod = nil, ""
			m.mu.Unlock()
		}
	}
	ev := m.actionEvent(c.ID, map[string]string{"action": string(c.Type)}, events.RespAllowed, err)
	return ev, map[string]interface{}{}, err
}

// agentHash returns the SHA-256 of the agent executable ("" if unknown).
func (m *Module) agentHash() string {
	m.selfHashOnce.Do(func() {
		if exe, err := os.Executable(); err == nil {
			if s, err := sha256File(exe, 0); err == nil {
				m.selfHash = s
			}
		}
	})
	return m.selfHash
}

// Health is Degraded when the block list cannot be read or enforcement's
// process watch is failing; Healthy otherwise.
func (m *Module) Health() module.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, detail := module.Healthy, ""
	switch {
	case m.rt == nil:
		detail = "not started"
	case m.blockErr != nil:
		state, detail = module.Degraded, "block list: "+m.blockErr.Error()
	case m.expErr != nil:
		state, detail = module.Degraded, "block expiry: "+m.expErr.Error()
	case m.watchErr != nil:
		state, detail = module.Degraded, "block-list enforcement: "+m.watchErr.Error()
	case m.store != nil && m.store.protectErr != nil:
		state, detail = module.Degraded, m.store.protectErr.Error()
	case m.isoErr != nil:
		state, detail = module.Degraded, "isolation: "+m.isoErr.Error()
	case !m.cfg.EnforceBlocklist:
		detail = "block-list enforcement disabled by policy"
	}
	if h, ok := m.resp.(isolationHealther); ok && state == module.Healthy {
		deg, why := h.IsolationHealth()
		switch {
		case deg:
			state, detail = module.Degraded, why
		case why != "" && detail == "":
			detail = why
		case why != "":
			detail += "; " + why
		}
	}
	if state != m.state {
		m.state, m.since = state, time.Now().UTC()
	}
	return module.Health{State: state, Detail: detail, Since: m.since}
}
