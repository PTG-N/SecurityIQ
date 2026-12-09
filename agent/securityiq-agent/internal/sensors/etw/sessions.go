package etw

// Interactive sessions for logon / logoff events (OS-neutral half).
//
// Source choice (documented in docs/agent/proposals/windows-telemetry-policy.md):
// the Security event log (4624/4634, Microsoft-Windows-Security-Auditing)
// needs the "Audit Logon" policy, cannot be enabled in a private ETW
// session, and reports every network/service logon (very high volume).
// WTSRegisterSessionNotification needs a window or service control handler
// the agent does not own (the release lane's service wrapper). So the
// sensor polls WTSEnumerateSessionsW + WTSQuerySessionInformationW in
// wtsapi32.dll (wts_windows.go) and diffs here. That works without audit
// policy, sees console, RDP and fast-user-switching sessions, and costs
// one cheap call per poll. Limitation: logons shorter than the poll
// interval, and non-interactive logons (network shares, services, runas
// without a session) are not reported.

import "sort"

// WTSSession is one terminal-services session with a signed-in user.
type WTSSession struct {
	ID      uint32
	Station string // "Console", "RDP-Tcp#3", ...
	State   uint32 // WTS_CONNECTSTATE_CLASS
	User    string
	Domain  string
	Client  string // client IP for remote sessions, when known
}

// WTS_CONNECTSTATE_CLASS values used in raw_event.
var wtsStateNames = map[uint32]string{
	0: "active", 1: "connected", 2: "connect_query", 3: "shadow", 4: "disconnected",
	5: "idle", 6: "listen", 7: "reset", 8: "down", 9: "init",
}

// StateName names a WTS_CONNECTSTATE_CLASS value.
func StateName(s uint32) string {
	if n, ok := wtsStateNames[s]; ok {
		return n
	}
	return "unknown"
}

// Account returns DOMAIN\user, or user when there is no domain.
func (s WTSSession) Account() string {
	if s.Domain == "" {
		return s.User
	}
	return s.Domain + `\` + s.User
}

// SessionTracker diffs session snapshots. Only sessions with a user count.
// The first snapshot is the baseline (no events for users already signed
// in when the sensor started). A disconnect (RDP window closed, user
// switched) is not a logoff; the user is still signed in.
type SessionTracker struct {
	prev     map[uint32]WTSSession
	baseline bool
}

// Update returns the logons and logoffs since the last snapshot, ordered by
// session id.
func (t *SessionTracker) Update(cur []WTSSession) (logons, logoffs []WTSSession) {
	now := map[uint32]WTSSession{}
	for _, s := range cur {
		if s.User != "" {
			now[s.ID] = s
		}
	}
	if !t.baseline {
		t.baseline, t.prev = true, now
		return nil, nil
	}
	for id, s := range now {
		p, ok := t.prev[id]
		if !ok || !sameAccount(p, s) {
			logons = append(logons, s)
		}
	}
	for id, p := range t.prev {
		s, ok := now[id]
		if !ok || !sameAccount(p, s) {
			logoffs = append(logoffs, p)
		}
	}
	t.prev = now
	byID := func(s []WTSSession) {
		sort.Slice(s, func(i, j int) bool { return s[i].ID < s[j].ID })
	}
	byID(logons)
	byID(logoffs)
	return logons, logoffs
}

func sameAccount(a, b WTSSession) bool {
	return equalFold(a.User, b.User) && equalFold(a.Domain, b.Domain)
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
