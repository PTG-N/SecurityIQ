package esf

import (
	"bytes"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/securityiq/agent/internal/events"
)

// cUtmpx32 mirrors struct utmpx32 from Apple Libc gen/utmpx-darwin.h: the
// on-disk record of /var/run/utmpx on LP64 Macs (amd64 and arm64), with
// ut_tv as struct timeval32 (two int32). Natural alignment, no pointers:
// Go lays it out as C does.
type cUtmpx32 struct {
	User [256]byte // _UTX_USERSIZE
	ID   [4]byte   // _UTX_IDSIZE
	Line [32]byte  // _UTX_LINESIZE
	PID  int32
	Type int16
	Sec  int32
	Usec int32
	Host [256]byte // _UTX_HOSTSIZE
	Pad  [16]uint32
}

func TestUtmpxOffsetsMatchCLayout(t *testing.T) {
	var u cUtmpx32
	if s := unsafe.Sizeof(u); s != UtmpxRecordSize {
		t.Fatalf("sizeof(utmpx32) = %d, want %d", s, UtmpxRecordSize)
	}
	for _, c := range []struct {
		name string
		got  uintptr
		want int
	}{
		{"ut_user", unsafe.Offsetof(u.User), offUtUser},
		{"ut_id", unsafe.Offsetof(u.ID), offUtID},
		{"ut_line", unsafe.Offsetof(u.Line), offUtLine},
		{"ut_pid", unsafe.Offsetof(u.PID), offUtPID},
		{"ut_type", unsafe.Offsetof(u.Type), offUtType},
		{"ut_tv.tv_sec", unsafe.Offsetof(u.Sec), offUtSec},
		{"ut_tv.tv_usec", unsafe.Offsetof(u.Usec), offUtUsec},
		{"ut_host", unsafe.Offsetof(u.Host), offUtHost},
	} {
		if int(c.got) != c.want {
			t.Errorf("%s at %d, constant says %d", c.name, c.got, c.want)
		}
	}
}

type fixtureUtx struct {
	user, id, line, host string
	pid                  int32
	typ                  int16
	at                   time.Time
}

func utmpxRecord(f fixtureUtx) []byte {
	var u cUtmpx32
	copy(u.User[:], f.user)
	copy(u.ID[:], f.id)
	copy(u.Line[:], f.line)
	copy(u.Host[:], f.host)
	u.PID, u.Type = f.pid, f.typ
	if !f.at.IsZero() {
		u.Sec, u.Usec = int32(f.at.Unix()), int32(f.at.Nanosecond()/1000)
	}
	u.Pad[0] = 0xffffffff // noise
	return structBytes(&u)
}

var (
	tBoot  = time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	tGUI   = time.Date(2026, 12, 9, 8, 1, 5, 250000000, time.UTC)
	tTerm  = time.Date(2026, 12, 9, 9, 15, 0, 0, time.UTC)
	tSSH   = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	tSSHUp = time.Date(2026, 12, 9, 10, 45, 30, 0, time.UTC)
)

// utmpxFixture: signature, boot, the GUI session, a Terminal tab, an ssh
// session from 192.0.2.7, and an old ssh slot already marked dead.
var utmpxFixture = []fixtureUtx{
	{user: utmpxVersion, typ: UtSignature},
	{typ: UtBootTime, line: "~", user: "reboot", at: tBoot},
	{user: "alice", id: "/", line: "console", pid: 140, typ: UtUserProcess, at: tGUI},
	{user: "alice", id: "s000", line: "ttys000", pid: 2210, typ: UtUserProcess, at: tTerm},
	{user: "bob", id: "s001", line: "ttys001", host: "192.0.2.7", pid: 3300, typ: UtUserProcess, at: tSSH},
	{id: "s002", line: "ttys002", pid: 1999, typ: UtDeadProcess, at: tBoot.Add(time.Hour)},
}

func buildUtmpx(recs []fixtureUtx) []byte {
	var b []byte
	for _, r := range recs {
		b = append(b, utmpxRecord(r)...)
	}
	return b
}

// TestWriteUtmpxFixture regenerates testdata/utmpx.hex:
// ESF_UPDATE_FIXTURE=1 go test -run WriteUtmpx
func TestWriteUtmpxFixture(t *testing.T) {
	if os.Getenv("ESF_UPDATE_FIXTURE") == "" {
		t.Skip("set ESF_UPDATE_FIXTURE=1 to regenerate testdata/utmpx.hex")
	}
	writeHexFixture(t, "testdata/utmpx.hex", buildUtmpx(utmpxFixture))
}

// The same 628-byte record is used on darwin/amd64 and darwin/arm64 (Libc
// writes utmpx32 on every LP64 Mac), so one fixture covers both.
func TestParseUtmpxFixture(t *testing.T) {
	b := readHexFixture(t, "testdata/utmpx.hex")
	if !bytes.Equal(b, buildUtmpx(utmpxFixture)) {
		t.Fatal("fixture differs from the header mirror")
	}
	recs, err := ParseUtmpx(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != len(utmpxFixture)-1 {
		t.Fatalf("%d records", len(recs))
	}
	for i, w := range utmpxFixture[1:] {
		g := recs[i]
		if g.User != w.user || g.ID != w.id || g.Line != w.line || g.Host != w.host || g.PID != w.pid || g.Type != w.typ || !g.Time.Equal(w.at) {
			t.Errorf("record %d = %+v, want %+v", i, g, w)
		}
	}
	// A trailing partial record (write in progress) is ignored.
	if recs, err := ParseUtmpx(append(b, make([]byte, 100)...)); err != nil || len(recs) != len(utmpxFixture)-1 {
		t.Errorf("partial tail: %d %v", len(recs), err)
	}
}

func TestParseUtmpxRejectsUnknownFormat(t *testing.T) {
	b := buildUtmpx(utmpxFixture[1:]) // no signature
	if _, err := ParseUtmpx(b); err == nil {
		t.Fatal("file without signature accepted")
	}
	if recs, err := ParseUtmpx(nil); err != nil || recs != nil {
		t.Fatalf("empty file: %v %v", recs, err)
	}
}

func TestLogonTrackerDiff(t *testing.T) {
	var tr LogonTracker
	now := tSSHUp
	base, _ := ParseUtmpx(buildUtmpx(utmpxFixture))
	if got := tr.Update(base, now); len(got) != 0 {
		t.Fatalf("baseline reported %d", len(got))
	}
	// bob logs out (slot becomes DEAD_PROCESS with the logout time), alice
	// opens a second Terminal tab, and carol logs in over ssh from IPv6.
	next := append([]fixtureUtx(nil), utmpxFixture...)
	next[4] = fixtureUtx{id: "s001", line: "ttys001", pid: 3300, typ: UtDeadProcess, at: tSSHUp}
	tNew := tSSHUp.Add(10 * time.Second)
	next = append(next,
		fixtureUtx{user: "alice", id: "s003", line: "ttys003", pid: 4100, typ: UtUserProcess, at: tNew},
		fixtureUtx{user: "carol", id: "s004", line: "ttys004", host: "2001:db8::9", pid: 4200, typ: UtUserProcess, at: tNew.Add(time.Second)},
	)
	recs, _ := ParseUtmpx(buildUtmpx(next))
	got := tr.Update(recs, now.Add(time.Minute))
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	off, on1, on2 := got[0], got[1], got[2]
	if off.Logon || off.User != "bob" || off.Host != "192.0.2.7" || !off.At.Equal(tSSHUp) {
		t.Errorf("logoff: %+v", off)
	}
	if !on1.Logon || on1.Line != "ttys003" || !on1.At.Equal(tNew) || !on2.Logon || on2.User != "carol" {
		t.Errorf("logons: %+v %+v", on1, on2)
	}
	for _, c := range got {
		validate(t, LogonEvent(c))
	}
	ev := LogonEvent(off)
	if ev.Type != events.Logoff || ev.User != "bob" || ev.Raw["logon_type"] != "remote" || ev.Network == nil || ev.Network.SrcIP != "192.0.2.7" || ev.Process.PID != 3300 {
		t.Errorf("logoff event: %+v %v", ev, ev.Raw)
	}
	if ev := LogonEvent(on1); ev.Type != events.Logon || ev.Raw["logon_type"] != "local" || ev.Network != nil || !ev.OccurredAt.Equal(tNew) {
		t.Errorf("local logon event: %+v", ev)
	}
	if ev := LogonEvent(on2); ev.Network == nil || ev.Network.SrcIP != "2001:db8::9" {
		t.Errorf("ipv6 ssh: %+v", ev.Network)
	}
	// After a reboot the file starts over: every open session is a logoff
	// (time unknown, so the poll time).
	reboot := now.Add(time.Hour)
	recs, _ = ParseUtmpx(buildUtmpx(utmpxFixture[:2]))
	got = tr.Update(recs, reboot)
	if len(got) != 4 {
		t.Fatalf("after reboot: %+v", got)
	}
	for _, c := range got {
		if c.Logon || !c.At.Equal(reboot) {
			t.Errorf("reboot change %+v", c)
		}
	}
	if ev := LogonEvent(got[0]); ev.Raw["console"] != true || ev.Raw["tty"] != "console" {
		t.Errorf("console marker: %v", ev.Raw)
	}
}
