//go:build linux

package linux

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func utmpRec(typ int16, pid int32, line, user, host string, ip [4]byte, at time.Time) []byte {
	b := make([]byte, utmpSize)
	ne := binary.NativeEndian
	ne.PutUint16(b[offType:], uint16(typ))
	ne.PutUint32(b[offPID:], uint32(pid))
	copy(b[offLine:offLine+lineLen], line)
	copy(b[offUser:offUser+userLen], user)
	copy(b[offHost:offHost+hostLen], host)
	ne.PutUint32(b[offTvSec:], uint32(at.Unix()))
	copy(b[offAddrV6:], ip[:])
	return b
}

func appendFile(t *testing.T, p string, recs ...[]byte) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, r := range recs {
		f.Write(r)
	}
}

func TestLogonSensorTailsWtmp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "wtmp")
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	// History before start: alice is on pts/0, an old session closed.
	appendFile(t, p,
		utmpRec(utUserProcess, 50, "pts/9", "old", "", [4]byte{}, at),
		utmpRec(utDeadProcess, 50, "pts/9", "", "", [4]byte{}, at),
		utmpRec(utUserProcess, 100, "pts/0", "alice", "10.1.2.3", [4]byte{10, 1, 2, 3}, at))

	// btmp and utmp live in the temp dir too: the host's /var/log/btmp is
	// root-only (a non-root runner would see EACCES) and the host's
	// /run/utmp would name its own sessions.
	appendFile(t, filepath.Join(dir, "btmp"))
	rt := &moduletest.Runtime{}
	s := NewLogonSensor(rt, "telemetry", LogonConfig{WtmpPath: p,
		BtmpPath: filepath.Join(dir, "btmp"), UtmpPath: filepath.Join(dir, "utmp")})
	s.Poll()
	if len(rt.Events()) != 0 {
		t.Fatalf("history replayed: %+v", rt.Events())
	}
	if m := s.Mode(); m != "wtmp+btmp" {
		t.Errorf("mode %q, want wtmp+btmp", m)
	}
	appendFile(t, p,
		utmpRec(utUserProcess, 200, "tty1", "bob", "", [4]byte{}, at.Add(time.Minute)),
		utmpRec(utDeadProcess, 100, "pts/0", "", "", [4]byte{}, at.Add(2*time.Minute)),
		utmpRec(utDeadProcess, 300, "tty5", "", "", [4]byte{}, at.Add(2*time.Minute)), // getty noise
	)
	s.Poll()
	evs := rt.Events()
	if len(evs) != 2 {
		t.Fatalf("want 2 events, got %d: %+v", len(evs), evs)
	}
	if evs[0].Type != events.Logon || evs[0].User != "bob" || evs[0].Raw["logon_type"] != "local" || !evs[0].OccurredAt.Equal(at.Add(time.Minute)) {
		t.Errorf("logon %+v", evs[0])
	}
	if evs[1].Type != events.Logoff || evs[1].User != "alice" || evs[1].Raw["logon_type"] != "remote" ||
		evs[1].Network == nil || evs[1].Network.SrcIP != "10.1.2.3" {
		t.Errorf("logoff %+v %+v", evs[1], evs[1].Network)
	}
	if h := s.Health(); h.State != module.Healthy {
		t.Errorf("health %+v", h)
	}

	// Rotation: a new, shorter file is read from the start.
	os.Remove(p)
	appendFile(t, p, utmpRec(utUserProcess, 400, "pts/1", "carol", "", [4]byte{}, at))
	s.Poll()
	if n := len(rt.Events()); n != 3 || rt.Events()[2].User != "carol" {
		t.Fatalf("after rotation: %+v", rt.Events())
	}
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatal(bad)
	}
}

// TestLogonSensorUnreadableBtmp: btmp the agent cannot read (EACCES) is a
// partial source: health is degraded and says so, wtmp keeps reporting.
func TestLogonSensorUnreadableBtmp(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0000 file; EACCES cannot be produced as root")
	}
	dir := t.TempDir()
	p, b := filepath.Join(dir, "wtmp"), filepath.Join(dir, "btmp")
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	appendFile(t, p)
	appendFile(t, b)
	if err := os.Chmod(b, 0); err != nil {
		t.Fatal(err)
	}
	rt := &moduletest.Runtime{}
	s := NewLogonSensor(rt, "telemetry", LogonConfig{WtmpPath: p, BtmpPath: b, UtmpPath: filepath.Join(dir, "utmp")})
	s.Poll()
	appendFile(t, p, utmpRec(utUserProcess, 200, "tty1", "bob", "", [4]byte{}, at))
	s.Poll()
	if evs := rt.Events(); len(evs) != 1 || evs[0].User != "bob" {
		t.Fatalf("wtmp not reported with btmp unreadable: %+v", evs)
	}
	if h := s.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "btmp") {
		t.Errorf("health %+v, want degraded naming btmp", h)
	}
	if m := s.Mode(); m != "wtmp" {
		t.Errorf("mode %q, want wtmp", m)
	}
}

func TestLogonSensorMissingWtmpDegraded(t *testing.T) {
	s := NewLogonSensor(&moduletest.Runtime{}, "telemetry", LogonConfig{WtmpPath: "/nonexistent/wtmp", UtmpPath: "/nonexistent/utmp"})
	s.Poll()
	if h := s.Health(); h.State != module.Degraded {
		t.Fatalf("health %+v", h)
	}
}

func TestParseRealWtmp(t *testing.T) {
	raw, err := os.ReadFile("/var/log/wtmp")
	if err != nil || len(raw) == 0 {
		t.Skip("no wtmp on this host")
	}
	if len(raw)%utmpSize != 0 {
		t.Fatalf("wtmp size %d is not a multiple of %d: record layout differs", len(raw), utmpSize)
	}
	for off := 0; off < len(raw); off += utmpSize {
		r, ok := parseUtmp(raw[off : off+utmpSize])
		if !ok || r.Type < 0 || r.Type > 9 {
			t.Fatalf("record %d: %+v", off/utmpSize, r)
		}
	}
}

// glibcUtmpLE builds one struct utmp exactly as glibc lays it out on x86_64
// and aarch64 (both little-endian, both with a 32-bit ut_tv for wtmp
// compatibility): offsets are written as literals from <bits/utmp.h>, not
// from the parser's constants, so a wrong constant fails the test.
func glibcUtmpLE(typ uint16, pid uint32, line, id, user, host string, session, sec, usec uint32, addr [16]byte) []byte {
	b := make([]byte, 384)
	le := binary.LittleEndian
	le.PutUint16(b[0:], typ) // short ut_type (+2 bytes padding)
	le.PutUint32(b[4:], pid) // pid_t ut_pid
	copy(b[8:40], line)      // char ut_line[32]
	copy(b[40:44], id)       // char ut_id[4]
	copy(b[44:76], user)     // char ut_user[32]
	copy(b[76:332], host)    // char ut_host[256]
	le.PutUint16(b[332:], 0) // ut_exit.e_termination
	le.PutUint16(b[334:], 0) // ut_exit.e_exit
	le.PutUint32(b[336:], session)
	le.PutUint32(b[340:], sec)  // ut_tv.tv_sec (int32)
	le.PutUint32(b[344:], usec) // ut_tv.tv_usec (int32)
	copy(b[348:364], addr[:])   // int32 ut_addr_v6[4], network order
	return b                    // char __glibc_reserved[20] at 364
}

func TestUtmpFixtureX8664AndAarch64(t *testing.T) {
	if !hostLittleEndian() {
		t.Skip("fixtures are little-endian (x86_64, aarch64)")
	}
	if utmpSize != 384 || offUser != 44 || offHost != 76 || offTvSec != 340 || offAddrV6 != 348 {
		t.Fatal("struct utmp offsets differ from glibc x86_64/aarch64")
	}
	at := uint32(time.Date(2026, 12, 9, 8, 30, 0, 0, time.UTC).Unix())
	var v4 [16]byte
	copy(v4[:], []byte{203, 0, 113, 9})
	r, ok := parseUtmp(glibcUtmpLE(7, 4321, "pts/3", "ts/3", "alice", "203.0.113.9", 4321, at, 123456, v4))
	if !ok || r.Type != utUserProcess || r.PID != 4321 || r.Line != "pts/3" || r.User != "alice" ||
		r.Host != "203.0.113.9" || r.Addr.String() != "203.0.113.9" || r.Session != 4321 || r.Time.Unix() != int64(at) {
		t.Fatalf("v4 record %+v", r)
	}
	v6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 0x42}
	r, ok = parseUtmp(glibcUtmpLE(6, 99, "ssh:notty", "", "root", "2001:db8::42", 0, at, 0, v6))
	if !ok || r.Type != 6 || r.Line != "ssh:notty" || r.Addr.String() != "2001:db8::42" {
		t.Fatalf("v6 record %+v", r)
	}
	// A full 32-byte user name has no NUL terminator.
	long := strings.Repeat("u", 32)
	r, _ = parseUtmp(glibcUtmpLE(7, 1, "tty1", "1", long, "", 0, at, 0, [16]byte{}))
	if r.User != long || r.Addr.IsValid() {
		t.Fatalf("long user %+v", r)
	}
	if _, ok := parseUtmp(make([]byte, 383)); ok {
		t.Fatal("short record accepted")
	}
}

func TestLogonSensorBtmpFailures(t *testing.T) {
	dir := t.TempDir()
	wtmp, btmp := filepath.Join(dir, "wtmp"), filepath.Join(dir, "btmp")
	appendFile(t, wtmp)
	at := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	appendFile(t, btmp, utmpRec(6, 10, "ssh:notty", "old", "198.51.100.1", [4]byte{198, 51, 100, 1}, at))
	rt := &moduletest.Runtime{}
	s := NewLogonSensor(rt, "telemetry", LogonConfig{WtmpPath: wtmp, BtmpPath: btmp, UtmpPath: filepath.Join(dir, "utmp")})
	s.Poll()
	if len(rt.Events()) != 0 {
		t.Fatalf("btmp history replayed: %+v", rt.Events())
	}
	appendFile(t, btmp,
		utmpRec(6, 11, "ssh:notty", "admin", "198.51.100.7", [4]byte{198, 51, 100, 7}, at.Add(time.Second)),
		utmpRec(6, 12, "tty2", "bob", "", [4]byte{}, at.Add(2*time.Second)))
	s.Poll()
	evs := rt.Events()
	if len(evs) != 2 {
		t.Fatalf("want 2 failures, got %+v", evs)
	}
	f := evs[0]
	if f.Type != events.Logon || f.Severity != events.SevLow || f.User != "admin" || f.Raw["outcome"] != "failure" ||
		f.Raw["sensor"] != "btmp" || f.Raw["logon_type"] != "remote" || f.Network == nil || f.Network.SrcIP != "198.51.100.7" {
		t.Errorf("failure %+v raw=%v", f, f.Raw)
	}
	if evs[1].Raw["logon_type"] != "local" || evs[1].User != "bob" {
		t.Errorf("local failure %+v", evs[1].Raw)
	}
	if s.Mode() != "wtmp+btmp" || s.Health().State != module.Healthy {
		t.Errorf("mode %q health %+v", s.Mode(), s.Health())
	}
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatal(bad)
	}
}

func TestLogonSensorUtmpFallbackWithoutWtmp(t *testing.T) {
	dir := t.TempDir()
	utmp := filepath.Join(dir, "utmp")
	at := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	write := func(recs ...[]byte) {
		os.Remove(utmp)
		appendFile(t, utmp, recs...)
	}
	alice := utmpRec(utUserProcess, 100, "pts/0", "alice", "10.0.0.5", [4]byte{10, 0, 0, 5}, at)
	write(alice, utmpRec(1, 0, "~", "runlevel", "", [4]byte{}, at))
	rt := &moduletest.Runtime{}
	s := NewLogonSensor(rt, "telemetry", LogonConfig{WtmpPath: filepath.Join(dir, "wtmp"), UtmpPath: utmp, NoFailures: true})
	s.Poll()
	if len(rt.Events()) != 0 || s.Mode() != "utmp" {
		t.Fatalf("first snapshot: %d events, mode %q", len(rt.Events()), s.Mode())
	}
	write(utmpRec(utUserProcess, 200, "pts/1", "bob", "", [4]byte{}, at.Add(time.Minute)))
	s.Poll()
	evs := rt.Events()
	if len(evs) != 2 || evs[0].Type != events.Logon || evs[0].User != "bob" || evs[1].Type != events.Logoff || evs[1].User != "alice" {
		t.Fatalf("utmp diff: %+v", evs)
	}
	if evs[0].Raw["sensor"] != "utmp" || !evs[0].OccurredAt.Equal(at.Add(time.Minute)) {
		t.Errorf("logon %+v", evs[0])
	}
	if h := s.Health(); h.State != module.Healthy {
		t.Errorf("health %+v", h)
	}
	// Neither file: degraded, named.
	s2 := NewLogonSensor(&moduletest.Runtime{}, "telemetry", LogonConfig{WtmpPath: "/nonexistent/wtmp", UtmpPath: "/nonexistent/utmp", NoFailures: true})
	s2.Poll()
	if h := s2.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "wtmpdb") {
		t.Errorf("no sources: %+v", h)
	}
}

func TestLogonSensorPrimesFromUtmp(t *testing.T) {
	dir := t.TempDir()
	wtmp, utmp := filepath.Join(dir, "wtmp"), filepath.Join(dir, "utmp")
	appendFile(t, wtmp) // empty: no history to learn from
	at := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	appendFile(t, utmp, utmpRec(utUserProcess, 300, "pts/4", "carol", "192.0.2.4", [4]byte{192, 0, 2, 4}, at))
	rt := &moduletest.Runtime{}
	s := NewLogonSensor(rt, "telemetry", LogonConfig{WtmpPath: wtmp, UtmpPath: utmp, NoFailures: true})
	s.Poll()
	appendFile(t, wtmp, utmpRec(utDeadProcess, 300, "pts/4", "", "", [4]byte{}, at.Add(time.Hour)))
	s.Poll()
	evs := rt.Events()
	if len(evs) != 1 || evs[0].Type != events.Logoff || evs[0].User != "carol" || evs[0].Network == nil {
		t.Fatalf("logoff not attributed from utmp: %+v", evs)
	}
}

func TestParseRealBtmpAndUtmp(t *testing.T) {
	for _, p := range []string{"/var/log/btmp", "/run/utmp"} {
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) == 0 {
			t.Logf("%s: absent or empty here", p)
			continue
		}
		if len(raw)%utmpSize != 0 {
			t.Fatalf("%s size %d is not a multiple of %d", p, len(raw), utmpSize)
		}
		t.Logf("%s: %d records parsed", p, len(parseUtmpRecords(raw)))
	}
}
