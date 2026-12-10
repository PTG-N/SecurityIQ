package esf

// Adapter from decoded ES helper messages to the agent's contract: NotifyEvent
// turns a NOTIFY message into an events.Event, Decide turns an AUTH_EXEC
// request into an allow/deny verdict, and AuthEvent reports a verdict that
// matched the block list. All three are pure functions; nothing here talks to
// the helper, the kernel or the block-list file.
//
// Everything is behind ESConfig, whose zero value is "off". Nothing in the
// agent reads ES messages until a policy turns ESConfig.Enabled on, and
// nothing is denied until AuthExec is also on, which needs the architect's
// rule-5 approval (docs/agent/proposals/macos-endpoint-security.md §9).

import (
	"net/netip"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/securityiq/agent/internal/events"
)

// ESConfig is the feature flag. The zero value changes nothing.
type ESConfig struct {
	// Enabled: accept the helper's connection and turn NOTIFY messages into
	// events. Off by default.
	Enabled bool
	// AuthExec: ask the helper to subscribe to AUTH_EXEC and answer with
	// Decide. Off by default; needs Enabled and the rule-5 decision.
	AuthExec bool
	// Enforce mirrors respond.enforce_blocklist: without it a match is
	// reported (would_block) and allowed.
	Enforce bool
	// DeadlineMargin: answer allow when less than this is left before the
	// ES deadline (the helper has its own, earlier timer as well).
	// Zero means DefaultDeadlineMargin.
	DeadlineMargin time.Duration
}

// DefaultDeadlineMargin is the agent-side safety margin before an AUTH
// deadline.
const DefaultDeadlineMargin = 2 * time.Second

// MaxAuthBudget bounds the time the agent spends on one AUTH request
// (hashing included), however far away the deadline is.
const MaxAuthBudget = 500 * time.Millisecond

func (c ESConfig) margin() time.Duration {
	if c.DeadlineMargin > 0 {
		return c.DeadlineMargin
	}
	return DefaultDeadlineMargin
}

// AuthBudget is how long the agent may work (hash the image) on req before it
// must answer: the time left before deadline minus margin, at most
// MaxAuthBudget, zero when already too late.
func (c ESConfig) AuthBudget(req *Message, now time.Time) time.Duration {
	if req == nil || req.Kind != KindAuthExec {
		return 0
	}
	left := time.Unix(0, req.Deadline).Sub(now) - c.margin()
	if left <= 0 {
		return 0
	}
	if left > MaxAuthBudget {
		return MaxAuthBudget
	}
	return left
}

// ---- NOTIFY -> events.Event ----

// NotifyOptions are the lookups NotifyEvent cannot do itself.
type NotifyOptions struct {
	// UserName resolves a uid; nil leaves user_name empty (raw keeps euid).
	UserName func(uid uint32) string
}

func clean(s string) (string, bool) {
	if utf8.ValidString(s) {
		return s, false
	}
	return strings.ToValidUTF8(s, "�"), true
}

func signer(p *ESProcess) string {
	switch {
	case p.TeamID != "":
		return p.TeamID
	case p.Platform():
		return "apple"
	}
	return ""
}

func procRaw(raw map[string]interface{}, prefix string, p *ESProcess) {
	if p.SigningID != "" {
		raw[prefix+"signing_id"] = p.SigningID
	}
	if p.TeamID != "" {
		raw[prefix+"team_id"] = p.TeamID
	}
	if p.CDHash != "" {
		raw[prefix+"cdhash"] = p.CDHash
	}
	if p.Platform() {
		raw[prefix+"platform_binary"] = true
	}
	if p.Flags&ProcPathTruncated != 0 {
		raw[prefix+"path_truncated"] = true
	}
	raw[prefix+"euid"] = p.EUID
	raw[prefix+"pid_version"] = p.PIDVersion
}

// actor is the acting process in the events.Process shape.
func actor(p *ESProcess, raw map[string]interface{}) *events.Process {
	pth, bad := clean(p.Path)
	if bad {
		raw["invalid_utf8"] = true
	}
	return &events.Process{
		PID: int64(p.PID), PPID: int64(p.PPID), Name: path.Base(pth), Path: pth,
		StartTime: time.Unix(0, p.StartTime).UTC(), Signer: signer(p),
	}
}

func filePath(s string, raw map[string]interface{}) string {
	c, bad := clean(s)
	if bad {
		raw["invalid_utf8"] = true
	}
	return c
}

// NotifyEvent maps one NOTIFY message to an event. ok is false for a
// message that is not a NOTIFY. The event has no ID, device or module: the
// caller's emitter sets them, as for every other sensor.
func NotifyEvent(m *Message, o NotifyOptions) (ev events.Event, ok bool) {
	if m == nil || m.Kind != KindNotify || m.Proc == nil {
		return events.Event{}, false
	}
	raw := map[string]interface{}{"sensor": "endpoint-security", "es_event": m.Event.String(), "es_seq": m.Seq}
	ev = events.Event{Severity: events.SevInfo, OccurredAt: time.Unix(0, m.Time).UTC(), Raw: raw}
	user := func(uid uint32) {
		if o.UserName != nil {
			ev.User = o.UserName(uid)
		}
	}
	switch m.Event {
	case EvExec:
		if m.Target == nil {
			return events.Event{}, false
		}
		ev.Type = events.ProcessStart
		p := actor(m.Target, raw)
		inst, bad := clean(m.Proc.Path)
		if bad {
			raw["invalid_utf8"] = true
		}
		// For fork+exec the image that called exec is the parent's image.
		p.ParentName, p.ParentPath = path.Base(inst), inst
		raw["instigator_path"] = inst
		if len(m.Args) > 0 {
			cl, bad := clean(strings.Join(m.Args, " "))
			if bad {
				raw["invalid_utf8"] = true
			}
			if len(cl) > MaxCmdLine {
				cl = cl[:MaxCmdLine]
			}
			p.CmdLine = events.RedactCommandLine(cl)
		}
		if m.Target.Flags&ProcArgsTruncated != 0 {
			raw["args_truncated"] = true
		}
		procRaw(raw, "", m.Target)
		ev.Process = p
		user(m.Target.EUID)
	case EvExit:
		ev.Type = events.ProcessExit
		ev.Process = actor(m.Proc, raw)
		procRaw(raw, "", m.Proc)
		st := m.ExitStatus
		raw["exit_status"] = st
		if sig := st & 0x7f; sig == 0 {
			raw["exit_code"] = (st >> 8) & 0xff
		} else if sig != 0x7f {
			raw["signal"] = sig
		}
		user(m.Proc.EUID)
	case EvCreate, EvWrite, EvUnlink, EvRename:
		if m.File == nil {
			return events.Event{}, false
		}
		ev.Process = actor(m.Proc, raw)
		procRaw(raw, "actor_", m.Proc)
		f := &events.File{Path: filePath(m.File.Path, raw)}
		switch m.Event {
		case EvCreate:
			ev.Type = events.FileCreate
		case EvWrite:
			ev.Type = events.FileModify
		case EvUnlink:
			ev.Type = events.FileDelete
		case EvRename:
			ev.Type = events.FileRename
			f.OldPath, f.Path = f.Path, filePath(m.File.NewPath, raw)
		}
		if m.File.Flags&(FilePathTruncated|FileNewPathTruncated) != 0 {
			raw["path_truncated"] = true
		}
		ev.File = f
		user(m.Proc.EUID)
	case EvMount:
		if m.Mount == nil {
			return events.Event{}, false
		}
		ev.Type = events.DeviceConnect
		ev.Process = actor(m.Proc, raw)
		raw["action"] = "mount"
		raw["mount_point"] = filePath(m.Mount.MountPoint, raw)
		raw["fs_type"] = m.Mount.FSType
		if m.Mount.Source != "" {
			raw["source"] = filePath(m.Mount.Source, raw)
		}
		user(m.Proc.EUID)
	case EvSessionLogin, EvSessionLogout, EvSessionLock, EvSessionUnlock:
		if m.Session == nil {
			return events.Event{}, false
		}
		ev.User = m.Session.User
		ev.Process = &events.Process{PID: int64(m.Proc.PID)}
		raw["graphical_session_id"] = m.Session.GraphicalID
		raw["outcome"] = "success"
		raw["console"] = true
		switch m.Event {
		case EvSessionLogin:
			ev.Type, raw["logon_type"] = events.Logon, "interactive"
		case EvSessionLogout:
			ev.Type, raw["logon_type"] = events.Logoff, "interactive"
		case EvSessionUnlock:
			// As Windows reports an unlock: a logon of type "unlock".
			ev.Type, raw["logon_type"] = events.Logon, "unlock"
		case EvSessionLock:
			// The pair of the unlock; see the design doc §6 on why lock is
			// a logoff of type "lock" until the contract has its own type.
			ev.Type, raw["logon_type"] = events.Logoff, "lock"
		}
	case EvAuthenticate:
		if m.Session == nil {
			return events.Event{}, false
		}
		ev.Type = events.Logon
		ev.User = m.Session.User
		ev.Process = actor(m.Proc, raw)
		raw["logon_type"] = "authentication"
		raw["auth_method"] = m.Session.AuthType.String()
		raw["outcome"] = outcome(m.Session.Success)
		if !m.Session.Success {
			ev.Severity = events.SevLow
		}
	case EvSSHLogin, EvSSHLogout:
		if m.Session == nil {
			return events.Event{}, false
		}
		ev.Type = events.Logon
		if m.Event == EvSSHLogout {
			ev.Type = events.Logoff
		}
		ev.User = m.Session.User
		ev.Process = &events.Process{PID: int64(m.Proc.PID)}
		raw["logon_type"] = "remote"
		raw["remote_host"] = m.Session.Remote
		if m.Event == EvSSHLogin {
			raw["outcome"] = outcome(m.Session.Success)
			if !m.Session.Success {
				ev.Severity = events.SevLow
			}
		}
		if a, err := netip.ParseAddr(m.Session.Remote); err == nil {
			ev.Network = &events.Network{SrcIP: a.Unmap().String(), Direction: "inbound", Protocol: "tcp"}
		}
	default:
		return events.Event{}, false
	}
	return ev, true
}

func outcome(ok bool) string {
	if ok {
		return "success"
	}
	return "failure"
}

// ---- AUTH_EXEC -> verdict ----

// BlockLookup is the respond module's block list as Decide needs it. The
// respond blockList already has these semantics (names lower-cased, expired
// entries never match); the darwin wiring wraps it.
type BlockLookup interface {
	MatchName(name string) (commandID string, ok bool)
	MatchHash(sha256 string) (commandID string, ok bool)
	Counts() (names, hashes int)
}

// AuthInput is everything Decide looks at.
type AuthInput struct {
	Req *Message
	// SHA256 of the target image, computed by the caller within AuthBudget;
	// empty when not computed (no hash rules, over budget, too large).
	SHA256 string
	Now    time.Time
	// Protected reports a process that must never be blocked (respond's
	// protect list, the agent and the helper). Nil means none.
	Protected func(name, path string) bool
}

// Reasons in a Decision.
const (
	ReasonNoMatch     = "no_match"
	ReasonBlockedName = "blocked_name"
	ReasonBlockedHash = "blocked_hash"
	ReasonDisabled    = "disabled"
	ReasonDeadline    = "deadline"
	ReasonInvalid     = "invalid_request"
	ReasonProtected   = "protected"
	ReasonPlatform    = "platform_binary"
	ReasonEnforceOff  = "enforce_off"
	ReasonHashUnknown = "hash_unknown"
)

// Decision is Decide's answer.
type Decision struct {
	Seq   uint64
	Allow bool
	// Cache asks ES to cache the allow for this executable until the file
	// changes or the agent sends ClearCache. Never set for a deny.
	Cache bool
	// Match is the block-list match ("process_name" or "sha256"), even
	// when the exec was allowed (WouldBlock).
	Match      string
	CommandID  string
	WouldBlock bool
	Reason     string
}

// Verdict is the frame for d.
func (d Decision) Verdict() *Message {
	r := ResultAllow
	if !d.Allow {
		r = ResultDeny
	}
	return &Message{Kind: KindVerdict, Seq: d.Seq, Verdict: &ESVerdict{Result: r, Cache: d.Allow && d.Cache}}
}

// Decide answers an AUTH_EXEC request. Fail-open by design: anything other
// than a live block-list match on a non-protected, non-platform program is
// an allow. The order is: request sanity, feature flag, deadline, block-list
// match (name first, then hash, as the respond module's post-exec
// enforcement), exemptions, enforcement switch.
//
// Caching: an allow is cached only when the answer cannot change for the
// same file content without a block-list change (which sends ClearCache):
// no name entries (ES caches per file, and a name rule follows the path, so
// a hard link under a blocked name could hit a cached allow) and, when hash
// entries exist, the hash was actually computed. Denies are never cached,
// so every attempt is seen and an expiring entry lifts without a cache
// flush.
func Decide(c ESConfig, in AuthInput, bl BlockLookup) Decision {
	req := in.Req
	if req == nil || req.Kind != KindAuthExec || req.Event != EvExec || req.Target == nil {
		var seq uint64
		if req != nil {
			seq = req.Seq
		}
		return Decision{Seq: seq, Allow: true, Reason: ReasonInvalid}
	}
	d := Decision{Seq: req.Seq, Allow: true}
	if !c.Enabled || !c.AuthExec || bl == nil {
		d.Reason = ReasonDisabled
		return d
	}
	if !in.Now.Before(time.Unix(0, req.Deadline).Add(-c.margin())) {
		d.Reason = ReasonDeadline
		return d
	}
	t := req.Target
	name := strings.ToLower(path.Base(t.Path))
	nNames, nHashes := bl.Counts()
	if id, ok := bl.MatchName(name); ok {
		d.Match, d.CommandID = "process_name", id
	} else if in.SHA256 != "" {
		if id, ok := bl.MatchHash(in.SHA256); ok {
			d.Match, d.CommandID = "sha256", id
		}
	}
	if d.Match == "" {
		d.Reason = ReasonNoMatch
		switch {
		case nHashes > 0 && in.SHA256 == "":
			d.Reason = ReasonHashUnknown
		case nNames == 0:
			d.Cache = true
		}
		return d
	}
	d.WouldBlock = true
	switch {
	case t.Platform():
		d.Reason = ReasonPlatform
	case in.Protected != nil && in.Protected(name, t.Path):
		d.Reason = ReasonProtected
	case !c.Enforce:
		d.Reason = ReasonEnforceOff
	default:
		d.Allow, d.WouldBlock = false, false
		d.Reason = ReasonBlockedName
		if d.Match == "sha256" {
			d.Reason = ReasonBlockedHash
		}
	}
	return d
}

// AuthEvent reports a decision that matched the block list, in the shape of
// the respond module's post-exec enforcement (trigger
// "blocklist_enforcement"), with raw stage "pre_exec". A deny is
// response_status "blocked"; a match that was allowed (protected, platform
// binary, enforcement off) is "detected" with would_block. Other decisions
// (no match, deadline, disabled) are counted in health, not reported one by
// one. The caller sets ID, device and module.
func AuthEvent(req *Message, d Decision, sha256 string) (events.Event, bool) {
	if req == nil || req.Target == nil || d.Match == "" || d.CommandID == "" {
		return events.Event{}, false
	}
	raw := map[string]interface{}{
		"trigger": "blocklist_enforcement", "stage": "pre_exec",
		"blocklist_match": d.Match, "reason": d.Reason, "sensor": "endpoint-security", "es_seq": req.Seq,
	}
	ev := events.Event{
		Type: events.ResponseAction, Severity: events.SevHigh,
		OccurredAt: time.Unix(0, req.Time).UTC(), CommandID: d.CommandID,
		ResponseStatus: events.RespBlocked, Raw: raw,
	}
	if d.Allow {
		ev.ResponseStatus, ev.Severity = events.RespDetected, events.SevMedium
		raw["would_block"] = true
	}
	p := actor(req.Target, raw)
	if req.Proc != nil {
		inst, _ := clean(req.Proc.Path)
		p.ParentName, p.ParentPath = path.Base(inst), inst
	}
	if sha256 != "" {
		p.SHA256 = sha256
	}
	procRaw(raw, "", req.Target)
	ev.Process = p
	return ev, true
}
