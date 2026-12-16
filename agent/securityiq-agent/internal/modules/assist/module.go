// Package assist is the agent's view-only remote-assistance module
// (decision 14, batch D2, replacing ManageEngine Endpoint Central Remote
// Control on managed devices; docs/agent/REMOTE-ASSISTANCE.md).
//
// START_ASSIST_SESSION (verified by command.Verifier: signature, device,
// expiry, replay) asks the logged-in user, through a helper in their own
// session, whether a named technician may VIEW their screen. Nothing is
// captured unless they accept. While sharing, the helper shows an
// always-on-top bar with a Stop button, and the module streams the changed
// screen tiles outbound to a relay named in the signed `assist` section,
// over TLS 1.3 HTTP/2 with the relay's pinned certificate. The session
// ends when the user stops, on END_ASSIST_SESSION, at the signed endsAt,
// when the relay closes the stream, when policy disables assistance, or
// when the agent stops.
//
// There is no input, file, clipboard or command path (CLAUDE.md rule 1).
// Remote control is designed in REMOTE-ASSISTANCE.md section 9 and is not
// built.
package assist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/assistwire"
	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Name is the module name.
const Name = "assist"

const (
	usedFile    = "used-sessions.json"
	maxUsed     = 2000
	usedMaxAge  = 7 * 24 * time.Hour
	endsAtSlack = 2 * time.Minute
)

var (
	_ module.Module         = (*Module)(nil)
	_ module.PolicyConsumer = (*Module)(nil)
	_ module.CommandHandler = (*Module)(nil)
)

// Module is the assist module.
type Module struct {
	mu     sync.Mutex
	rt     module.Runtime
	desk   Desktop
	now    func() time.Time
	cfg    *Config
	used   map[string]time.Time
	active *session
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	hmu    sync.Mutex
	health module.Health
}

// session is the one running session.
type session struct {
	id         string
	commandID  string
	technician string
	relayID    string
	endsAt     time.Time
	end        chan string // END command, policy disabled
	// captures counts capture requests: zero until the user accepted.
	captures int
}

// New returns the module with this platform's desktop (or the fixture
// desktop in assistfixture builds when SECURITYIQ_ASSIST_FIXTURE is set).
func New() *Module { return newWith(selectDesktop(), time.Now) }

func newWith(d Desktop, now func() time.Time) *Module {
	c, _ := parseConfig(nil)
	return &Module{desk: d, now: now, cfg: c, used: map[string]time.Time{},
		health: module.Health{State: module.Disabled, Detail: "disabled by policy", Since: now()}}
}

func (m *Module) Name() string { return Name }

// Supported: Windows, or the fixture desktop. macOS and Linux desktops
// are documented gaps (REMOTE-ASSISTANCE.md 8.2, 8.3).
func (m *Module) Supported() error {
	if m.desk == nil {
		return errors.New("remote assistance is not supported on this operating system (REMOTE-ASSISTANCE.md section 8)")
	}
	return nil
}

func (m *Module) Handles() []command.Type {
	return []command.Type{command.StartAssistSession, command.EndAssistSession}
}

func (m *Module) Health() module.Health {
	m.hmu.Lock()
	defer m.hmu.Unlock()
	return m.health
}

func (m *Module) setHealth(s module.HealthState, detail string) {
	m.hmu.Lock()
	defer m.hmu.Unlock()
	if m.health.State != s || m.health.Detail != detail {
		m.health = module.Health{State: s, Detail: detail, Since: m.now()}
	}
}

func (m *Module) refreshHealth() {
	m.mu.Lock()
	enabled, active := m.cfg.Enabled, m.active
	m.mu.Unlock()
	switch {
	case !enabled:
		m.setHealth(module.Disabled, "disabled by policy")
	case active != nil:
		m.setHealth(module.Healthy, "session "+active.id+" with "+active.technician)
	default:
		m.setHealth(module.Healthy, "idle (desktop "+m.desk.Name()+")")
	}
}

// Start loads the used-session store.
func (m *Module) Start(ctx context.Context, rt module.Runtime) error {
	m.mu.Lock()
	m.rt = rt
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.loadUsed()
	m.mu.Unlock()
	m.refreshHealth()
	return nil
}

// Stop ends a running session (agent_stop) and waits for it.
func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(9 * time.Second):
	}
	return nil
}

// ApplyPolicy takes a verified section. Disabling ends a running session.
func (m *Module) ApplyPolicy(section json.RawMessage) error {
	c, err := parseConfig(section)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = c
	a := m.active
	m.mu.Unlock()
	if a != nil && !c.Enabled {
		select {
		case a.end <- assistwire.EndPolicyDisabled:
		default:
		}
	}
	m.refreshHealth()
	return nil
}

// ── used sessions (single use) ─────────────────────────────────────────────

func (m *Module) usedPath() string {
	if m.rt == nil || m.rt.StateDir() == "" {
		return ""
	}
	return filepath.Join(m.rt.StateDir(), usedFile)
}

func (m *Module) loadUsed() {
	p := m.usedPath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var stored map[string]time.Time
	if json.Unmarshal(raw, &stored) == nil {
		for k, v := range stored {
			m.used[k] = v
		}
	}
}

// markUsed records id (m.mu held) and persists the store. A failure to
// persist refuses the session (fail closed: it could be replayed later).
func (m *Module) markUsed(id string) error {
	now := m.now()
	m.used[id] = now
	if len(m.used) > maxUsed {
		type kv struct {
			k string
			t time.Time
		}
		all := make([]kv, 0, len(m.used))
		for k, t := range m.used {
			if now.Sub(t) < usedMaxAge {
				all = append(all, kv{k, t})
			}
		}
		sort.Slice(all, func(i, j int) bool { return all[i].t.After(all[j].t) })
		if len(all) > maxUsed {
			all = all[:maxUsed]
		}
		m.used = map[string]time.Time{}
		for _, e := range all {
			m.used[e.k] = e.t
		}
		m.used[id] = now
	}
	p := m.usedPath()
	if p == "" {
		return errors.New("no state directory to record the session in")
	}
	raw, _ := json.Marshal(m.used)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ── commands ───────────────────────────────────────────────────────────────

func (m *Module) result(c command.Command, st command.Status, detail string, out map[string]interface{}) command.Result {
	return command.Result{CommandID: c.ID, Type: c.Type, Status: st, Detail: detail, Module: Name, FinishedAt: m.now(), Output: out}
}

// Execute handles a verified START or END.
func (m *Module) Execute(ctx context.Context, c command.Command) command.Result {
	switch c.Type {
	case command.StartAssistSession:
		return m.start(c)
	case command.EndAssistSession:
		return m.endCmd(c)
	}
	return m.result(c, command.Failed, "not an assist command", nil)
}

func (m *Module) start(c command.Command) command.Result {
	id := c.Params["sessionId"]
	fail := func(detail string) command.Result {
		return m.result(c, command.Failed, detail, map[string]interface{}{"session_id": id})
	}
	if err := m.Supported(); err != nil {
		return m.result(c, command.Unsupported, err.Error(), nil)
	}
	endsUnix, err := strconv.ParseInt(c.Params["endsAt"], 10, 64)
	if err != nil {
		return fail("bad endsAt")
	}
	endsAt := time.Unix(endsUnix, 0)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rt == nil || m.ctx == nil {
		return fail("module not started")
	}
	cfg := m.cfg
	now := m.now()
	switch {
	case !cfg.Enabled:
		return fail("remote assistance is disabled by policy")
	case m.active != nil:
		return fail("another remote-assistance session (" + m.active.id + ") is running on this device")
	case !endsAt.After(now):
		return fail("endsAt is in the past")
	case endsAt.Sub(now) > time.Duration(cfg.MaxSessionMinutes)*time.Minute+endsAtSlack:
		return fail(fmt.Sprintf("endsAt is more than max_session_minutes (%d) ahead", cfg.MaxSessionMinutes))
	}
	if _, seen := m.used[id]; seen {
		return fail("session " + id + " was already used on this device (single use)")
	}
	relay, ok := cfg.relay(c.Params["relayId"])
	if !ok {
		return fail("relay " + c.Params["relayId"] + " is not in the signed assist policy")
	}
	dialer, ok := m.rt.(module.GatewayDialer)
	if !ok {
		return fail("no gateway dialer in this runtime")
	}
	if err := m.markUsed(id); err != nil {
		return fail("cannot record the session as used: " + err.Error())
	}
	s := &session{id: id, commandID: c.ID, technician: c.Params["technician"], relayID: relay.ID, endsAt: endsAt,
		end: make(chan string, 1)}
	m.active = s
	prompt := assistwire.Prompt{SessionID: id, Technician: s.technician, Reason: c.Params["reason"], Ticket: c.Params["ticket"],
		Hostname: m.rt.Hostname(), EndsAt: endsUnix, ConsentSeconds: cfg.ConsentTimeoutSeconds}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.run(m.ctx, c, s, prompt, relay, dialer, cfg.MaxFPS)
	}()
	go m.refreshHealth()
	return m.result(c, command.Accepted, "asking the logged-in user for consent", map[string]interface{}{"session_id": id})
}

func (m *Module) endCmd(c command.Command) command.Result {
	id := c.Params["sessionId"]
	m.mu.Lock()
	a := m.active
	if a == nil || a.id != id {
		// Not running here: make sure it can never start later.
		_, seen := m.used[id]
		var err error
		if !seen && m.rt != nil {
			err = m.markUsed(id)
		}
		m.mu.Unlock()
		if err != nil {
			return m.result(c, command.Failed, "cannot record the session as ended: "+err.Error(), nil)
		}
		return m.result(c, command.Succeeded, "no running session "+id+"; it cannot start any more", map[string]interface{}{"session_id": id})
	}
	m.mu.Unlock()
	select {
	case a.end <- assistwire.EndTechnician:
	default:
	}
	return m.result(c, command.Succeeded, "session "+id+" is ending", map[string]interface{}{"session_id": id})
}

// ── the session ────────────────────────────────────────────────────────────

func (m *Module) emit(s *session, typ events.Type, status events.ResponseStatus, raw map[string]interface{}) {
	raw["session_id"], raw["technician"], raw["relay_id"] = s.id, s.technician, s.relayID
	_ = m.rt.Emit(events.Event{Type: typ, Severity: events.SevInfo, OccurredAt: m.now().UTC(), CommandID: s.commandID,
		ResponseStatus: status, Raw: raw})
}

func (m *Module) run(ctx context.Context, c command.Command, s *session, prompt assistwire.Prompt, relay Relay,
	dialer module.GatewayDialer, fps int) {
	began := m.now()
	frames, outcome, reason, errText := 0, "", "", ""
	var bytes int64
	defer func() {
		m.mu.Lock()
		m.active = nil
		m.mu.Unlock()
		m.refreshHealth()
		out := map[string]interface{}{"session_id": s.id, "consent": outcome, "end_reason": reason,
			"duration_ms": m.now().Sub(began).Milliseconds(), "frames": frames, "bytes": bytes}
		if errText != "" {
			out["error"] = errText
		}
		st, detail := command.Succeeded, fmt.Sprintf("session ended: %s after %d frames", reason, frames)
		if outcome != assistwire.ConsentAccepted {
			st, detail = command.Failed, "nothing was shared: consent "+outcome
			if outcome == "" {
				detail = "nothing was shared: ended before the user answered (" + reason + ")"
			}
		} else if reason == assistwire.EndError {
			st, detail = command.Failed, "session failed: "+errText
		}
		m.rt.CompleteCommand(command.Result{CommandID: c.ID, Type: c.Type, Status: st, Detail: detail, Output: out})
	}()

	expiry := time.NewTimer(time.Until(s.endsAt))
	defer expiry.Stop()
	abort := make(chan string, 1)
	go func() {
		select {
		case r := <-s.end:
			abort <- r
		case <-expiry.C:
			abort <- assistwire.EndExpired
		case <-ctx.Done():
		}
	}()

	conn, err := m.desk.Open(ctx)
	if err != nil {
		outcome, reason = assistwire.ConsentError, assistwire.EndError
		if errors.Is(err, ErrNoUser) {
			outcome, reason = assistwire.ConsentNoUser, assistwire.ConsentNoUser
		}
		errText = err.Error()
		m.emit(s, events.AssistSessionConsent, events.RespBlocked, map[string]interface{}{"outcome": outcome, "error": errText})
		return
	}
	ps := newPipeSession(conn)
	defer ps.Close()

	var r string
	outcome, r = ps.Ask(ctx, prompt, abort)
	if outcome == "" {
		reason = r
		m.emit(s, events.AssistSessionEnd, events.RespAllowed, map[string]interface{}{"reason": reason, "duration_ms": m.now().Sub(began).Milliseconds(),
			"frames": 0, "bytes": 0, "consent": "none"})
		return
	}
	status := events.RespBlocked
	if outcome == assistwire.ConsentAccepted {
		status = events.RespAllowed
	}
	m.emit(s, events.AssistSessionConsent, status, map[string]interface{}{"outcome": outcome})
	if outcome != assistwire.ConsentAccepted {
		reason = outcome
		return
	}

	// The relay learns the session from its next signed document (every
	// few seconds), so a quick Yes may reach it first: retry briefly.
	var rs *relayStream
	for deadline := m.now().Add(20 * time.Second); ; {
		rs, err = openStream(ctx, dialer, relay, s.id)
		if err == nil || !m.now().Before(deadline) {
			break
		}
		select {
		case <-time.After(2 * time.Second):
			continue
		case <-ctx.Done():
		case <-ps.Stopped():
		}
		break
	}
	if err != nil {
		reason, errText = assistwire.EndError, err.Error()
		m.emit(s, events.AssistSessionEnd, events.RespFailed, map[string]interface{}{"reason": reason, "error": errText,
			"duration_ms": m.now().Sub(began).Milliseconds(), "frames": 0, "bytes": 0})
		return
	}
	if err := ps.Show(); err != nil {
		rs.end(assistwire.EndHelperExited)
		reason = assistwire.EndHelperExited
		m.emit(s, events.AssistSessionEnd, events.RespAllowed, map[string]interface{}{"reason": reason,
			"duration_ms": m.now().Sub(began).Milliseconds(), "frames": 0, "bytes": 0})
		return
	}
	started := m.now()
	m.emit(s, events.AssistSessionStart, events.RespAllowed, map[string]interface{}{"ends_at": s.endsAt.UTC().Format(time.RFC3339), "max_fps": fps})

	tick := time.NewTicker(time.Second / time.Duration(fps))
	defer tick.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			reason = assistwire.EndAgentStop
			break loop
		case r := <-abort:
			reason = r
			break loop
		case <-ps.Stopped():
			reason = ps.Reason()
			break loop
		case <-rs.Closed():
			reason = assistwire.EndRelayClosed
			break loop
		case <-tick.C:
			if !m.rt.Budget().Allow() {
				continue
			}
			m.mu.Lock()
			s.captures++
			m.mu.Unlock()
			msgs, err := ps.Capture(ctx)
			if err != nil {
				select {
				case <-ps.Stopped():
					reason = ps.Reason()
				default:
					reason, errText = assistwire.EndError, err.Error()
				}
				break loop
			}
			for _, f := range msgs {
				if err := rs.send(f.typ, f.payload); err != nil {
					reason = assistwire.EndRelayClosed
					break loop
				}
			}
			frames++
		}
	}
	rs.end(reason)
	bytes = rs.bytes.Load()
	raw := map[string]interface{}{"reason": reason, "duration_ms": m.now().Sub(started).Milliseconds(), "frames": frames, "bytes": bytes}
	if errText != "" {
		raw["error"] = errText
	}
	m.emit(s, events.AssistSessionEnd, events.RespAllowed, raw)
}
