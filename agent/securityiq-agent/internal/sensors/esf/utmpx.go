package esf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// UtmpxPath is _PATH_UTMPX: the active-session file libc's pututxline(3)
// maintains (login, sshd, loginwindow, Terminal). It is world-readable.
const UtmpxPath = "/var/run/utmpx"

// On-disk records are struct utmpx32, not struct utmpx: Apple Libc
// (gen/utmpx-darwin.h, gen/NetBSD/utmpx.c) writes the 32-bit layout on LP64
// so the file is the same for every architecture. ut_tv is a struct
// timeval32 (two int32), every member is naturally aligned and the record
// is 628 bytes on darwin/amd64 and darwin/arm64 alike. utmpx_layout_test.go
// re-derives the offsets from a mirror of the header.
const (
	UtmpxRecordSize = 628

	offUtUser = 0   // char ut_user[256]
	offUtID   = 256 // char ut_id[4]
	offUtLine = 260 // char ut_line[32]
	offUtPID  = 292 // pid_t ut_pid
	offUtType = 296 // short ut_type
	offUtSec  = 300 // ut_tv.tv_sec (int32)
	offUtUsec = 304 // ut_tv.tv_usec (int32)
	offUtHost = 308 // char ut_host[256]

	utUserLen = 256
	utIDLen   = 4
	utLineLen = 32
	utHostLen = 256
)

// ut_type values (<utmpx.h>).
const (
	UtBootTime    = 2
	UtUserProcess = 7
	UtDeadProcess = 8
	UtSignature   = 10
)

// utmpxVersion is the signature in the first record (Libc _utmpx_vers).
const utmpxVersion = "utmpx-1.00"

// UtmpxRecord is one decoded entry.
type UtmpxRecord struct {
	User, ID, Line, Host string
	PID                  int32
	Type                 int16
	Time                 time.Time
}

// ParseUtmpx decodes /var/run/utmpx. The first record must be the
// signature Libc writes; anything else means the format is not the one this
// parser knows. A trailing partial record (a write in progress) is ignored.
func ParseUtmpx(b []byte) ([]UtmpxRecord, error) {
	if len(b) < UtmpxRecordSize {
		return nil, nil // empty or new file: no sessions
	}
	sig := parseUtmpx(b[:UtmpxRecordSize])
	if sig.Type != UtSignature || sig.User != utmpxVersion {
		return nil, fmt.Errorf("utmpx: no %q signature (type %d, %q): unknown file format", utmpxVersion, sig.Type, sig.User)
	}
	n := len(b) / UtmpxRecordSize
	out := make([]UtmpxRecord, 0, n-1)
	for i := 1; i < n && i <= 65536; i++ {
		out = append(out, parseUtmpx(b[i*UtmpxRecordSize:(i+1)*UtmpxRecordSize]))
	}
	return out, nil
}

func parseUtmpx(r []byte) UtmpxRecord {
	le := binary.LittleEndian
	u := UtmpxRecord{
		User: cString(r[offUtUser : offUtUser+utUserLen]),
		ID:   string(bytes.TrimRight(r[offUtID:offUtID+utIDLen], "\x00")),
		Line: cString(r[offUtLine : offUtLine+utLineLen]),
		Host: cString(r[offUtHost : offUtHost+utHostLen]),
		PID:  int32(le.Uint32(r[offUtPID:])),
		Type: int16(le.Uint16(r[offUtType:])),
	}
	sec, usec := int64(int32(le.Uint32(r[offUtSec:]))), int64(int32(le.Uint32(r[offUtUsec:])))
	if sec > 0 {
		u.Time = time.Unix(sec, usec*1000).UTC()
	}
	return u
}

// LogonChange is a session that appeared (Logon) or disappeared.
type LogonChange struct {
	Logon bool
	UtmpxRecord
	// At is when it happened: ut_tv of the USER_PROCESS entry for a logon,
	// of the DEAD_PROCESS entry that replaced it for a logoff, or the poll
	// time when neither is known.
	At time.Time
}

type sessionKey struct {
	line, id, user string
	pid            int32
	at             int64
}

// LogonTracker diffs the USER_PROCESS entries of successive utmpx reads.
// The first read only takes the baseline: sessions open when the agent
// starts are not reported as new logons.
type LogonTracker struct {
	open   map[sessionKey]UtmpxRecord
	primed bool
}

// Update returns logoffs then logons, each in time order.
func (t *LogonTracker) Update(recs []UtmpxRecord, now time.Time) []LogonChange {
	cur := map[sessionKey]UtmpxRecord{}
	dead := map[string]UtmpxRecord{}
	for _, r := range recs {
		switch r.Type {
		case UtUserProcess:
			cur[sessionKey{r.Line, r.ID, r.User, r.PID, r.Time.UnixNano()}] = r
		case UtDeadProcess:
			dead[r.Line+"\x00"+r.ID] = r
		}
	}
	var offs, ons []LogonChange
	if t.primed {
		for k, r := range t.open {
			if _, ok := cur[k]; ok {
				continue
			}
			c := LogonChange{UtmpxRecord: r, At: now.UTC()}
			if d, ok := dead[r.Line+"\x00"+r.ID]; ok && !d.Time.IsZero() && !d.Time.Before(r.Time) {
				c.At = d.Time
			}
			offs = append(offs, c)
		}
		for k, r := range cur {
			if _, ok := t.open[k]; ok {
				continue
			}
			c := LogonChange{Logon: true, UtmpxRecord: r, At: r.Time}
			if c.At.IsZero() {
				c.At = now.UTC()
			}
			ons = append(ons, c)
		}
	}
	t.open, t.primed = cur, true
	byTime := func(s []LogonChange) {
		sort.Slice(s, func(i, j int) bool {
			if !s[i].At.Equal(s[j].At) {
				return s[i].At.Before(s[j].At)
			}
			return s[i].Line < s[j].Line
		})
	}
	byTime(offs)
	byTime(ons)
	return append(offs, ons...)
}

// LogonEvent builds logon / logoff in the shape the Linux wtmp sensor uses.
// logon_type is "remote" when utmpx names a remote host (sshd), else
// "local"; the GUI session (line "console") is also marked console.
func LogonEvent(c LogonChange) events.Event {
	ev := events.Event{Type: events.Logoff, Severity: events.SevInfo, OccurredAt: c.At.UTC()}
	if c.Logon {
		ev.Type = events.Logon
	}
	ev.User = c.User
	kind := "local"
	if c.Host != "" && !strings.HasPrefix(c.Host, ":") {
		kind = "remote"
	}
	raw := map[string]interface{}{"sensor": "utmpx", "tty": c.Line, "logon_type": kind}
	if c.Line == "console" {
		raw["console"] = true
	}
	if c.Host != "" {
		raw["remote_host"] = c.Host
	}
	if c.PID > 0 {
		ev.Process = &events.Process{PID: int64(c.PID)}
	}
	if a, err := netip.ParseAddr(c.Host); err == nil && kind == "remote" {
		ev.Network = &events.Network{SrcIP: a.Unmap().String(), Direction: "inbound"}
	}
	ev.Raw = raw
	return ev
}
