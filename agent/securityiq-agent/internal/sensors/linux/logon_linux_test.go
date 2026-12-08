//go:build linux

package linux

import (
	"encoding/binary"
	"os"
	"path/filepath"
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
	p := filepath.Join(t.TempDir(), "wtmp")
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	// History before start: alice is on pts/0, an old session closed.
	appendFile(t, p,
		utmpRec(utUserProcess, 50, "pts/9", "old", "", [4]byte{}, at),
		utmpRec(utDeadProcess, 50, "pts/9", "", "", [4]byte{}, at),
		utmpRec(utUserProcess, 100, "pts/0", "alice", "10.1.2.3", [4]byte{10, 1, 2, 3}, at))

	rt := &moduletest.Runtime{}
	s := NewLogonSensor(rt, "telemetry", LogonConfig{WtmpPath: p})
	s.Poll()
	if len(rt.Events()) != 0 {
		t.Fatalf("history replayed: %+v", rt.Events())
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

func TestLogonSensorMissingWtmpDegraded(t *testing.T) {
	s := NewLogonSensor(&moduletest.Runtime{}, "telemetry", LogonConfig{WtmpPath: "/nonexistent/wtmp"})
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
