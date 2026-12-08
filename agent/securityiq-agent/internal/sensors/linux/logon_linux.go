//go:build linux

package linux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// glibc struct utmp on x86_64 and aarch64 (and every 64-bit glibc target
// with __WORDSIZE_TIME64_COMPAT32): 384 bytes, 32-bit ut_tv.
const (
	utmpSize        = 384
	utUserProcess   = 7
	utDeadProcess   = 8
	utBootTime      = 2
	offType         = 0
	offPID          = 4
	offLine         = 8
	offUser         = 44
	offHost         = 76
	offSession      = 336
	offTvSec        = 340
	offAddrV6       = 348
	lineLen         = 32
	userLen         = 32
	hostLen         = 256
	maxWtmpReadSize = 4 << 20 // one poll never reads more than this
)

// UtmpRecord is one decoded login record.
type UtmpRecord struct {
	Type    int16
	PID     int32
	Line    string // tty, e.g. "pts/0"
	User    string
	Host    string
	Addr    netip.Addr
	Session int32
	Time    time.Time
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.ToValidUTF8(string(b), "?")
}

// parseUtmp decodes one 384-byte record.
func parseUtmp(b []byte) (UtmpRecord, bool) {
	if len(b) < utmpSize {
		return UtmpRecord{}, false
	}
	ne := binary.NativeEndian
	r := UtmpRecord{
		Type:    int16(ne.Uint16(b[offType:])),
		PID:     int32(ne.Uint32(b[offPID:])),
		Line:    cstr(b[offLine : offLine+lineLen]),
		User:    cstr(b[offUser : offUser+userLen]),
		Host:    cstr(b[offHost : offHost+hostLen]),
		Session: int32(ne.Uint32(b[offSession:])),
		Time:    time.Unix(int64(int32(ne.Uint32(b[offTvSec:]))), 0).UTC(),
	}
	// ut_addr_v6 is in network byte order; IPv4 uses only the first word.
	a := b[offAddrV6 : offAddrV6+16]
	if bytes.Equal(a[4:], make([]byte, 12)) {
		if !bytes.Equal(a[:4], []byte{0, 0, 0, 0}) {
			r.Addr = netip.AddrFrom4([4]byte(a[:4]))
		}
	} else {
		r.Addr = netip.AddrFrom16([16]byte(a))
	}
	return r, true
}

// LogonConfig tunes the logon sensor.
type LogonConfig struct {
	// WtmpPath defaults to /var/log/wtmp.
	WtmpPath     string
	PollInterval time.Duration // default 5s
}

// LogonSensor tails wtmp and reports logon/logoff. It starts at the current
// end of the file, so history is not replayed on every agent start.
type LogonSensor struct {
	cfg LogonConfig
	em  *emitter
	st  status

	mu     sync.Mutex
	offset int64
	ino    uint64
	byLine map[string]UtmpRecord // open sessions by tty, to name logoffs
}

// NewLogonSensor builds a logon sensor.
func NewLogonSensor(sink Sink, moduleName string, cfg LogonConfig) *LogonSensor {
	if cfg.WtmpPath == "" {
		cfg.WtmpPath = "/var/log/wtmp"
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Second
	}
	return &LogonSensor{cfg: cfg, em: newEmitter(sink, moduleName), offset: -1, byLine: map[string]UtmpRecord{}}
}

// Health reports the sensor's state.
func (s *LogonSensor) Health() module.Health { return s.st.get() }

// Run blocks until ctx is cancelled.
func (s *LogonSensor) Run(ctx context.Context) error {
	s.Poll()
	t := time.NewTicker(s.cfg.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if s.em.allow() {
				s.Poll()
			}
		}
	}
}

// Poll reads records appended since the last call.
func (s *LogonSensor) Poll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.Open(s.cfg.WtmpPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Distributions moving to wtmpdb (Y2038) no longer write wtmp.
			s.st.set(module.Degraded, s.cfg.WtmpPath+" not present; logon events unavailable (wtmpdb/journald sources not yet supported)")
		} else {
			s.st.set(module.Degraded, "open wtmp: "+err.Error())
		}
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		s.st.set(module.Degraded, "stat wtmp: "+err.Error())
		return
	}
	ino := inodeOf(fi)
	size := fi.Size() - fi.Size()%utmpSize
	switch {
	case s.offset < 0: // first look: start at the end, remember open sessions
		s.offset = size
		s.ino = ino
		s.primeSessions(f, size)
		s.st.set(module.Healthy, "tailing "+s.cfg.WtmpPath)
		return
	case ino != s.ino || size < s.offset: // rotated or truncated
		s.offset, s.ino = 0, ino
	}
	if size == s.offset {
		return
	}
	n := size - s.offset
	if n > maxWtmpReadSize {
		n = maxWtmpReadSize - maxWtmpReadSize%utmpSize
	}
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, s.offset); err != nil && !errors.Is(err, io.EOF) {
		s.st.set(module.Degraded, "read wtmp: "+err.Error())
		return
	}
	s.offset += n
	for off := 0; off+utmpSize <= len(buf); off += utmpSize {
		if r, ok := parseUtmp(buf[off : off+utmpSize]); ok {
			s.record(r)
		}
	}
	s.st.set(module.Healthy, "tailing "+s.cfg.WtmpPath)
}

// primeSessions reads the tail of wtmp to learn who is logged in on which
// tty, so a later logoff can be attributed. Nothing is emitted.
func (s *LogonSensor) primeSessions(f *os.File, size int64) {
	start := size - 1000*utmpSize
	if start < 0 {
		start = 0
	}
	buf := make([]byte, size-start)
	if _, err := f.ReadAt(buf, start); err != nil && !errors.Is(err, io.EOF) {
		return
	}
	for off := 0; off+utmpSize <= len(buf); off += utmpSize {
		r, ok := parseUtmp(buf[off : off+utmpSize])
		if !ok {
			continue
		}
		switch r.Type {
		case utUserProcess:
			s.byLine[r.Line] = r
		case utDeadProcess:
			delete(s.byLine, r.Line)
		case utBootTime:
			s.byLine = map[string]UtmpRecord{}
		}
	}
}

func (s *LogonSensor) record(r UtmpRecord) {
	switch r.Type {
	case utUserProcess:
		s.byLine[r.Line] = r
		if len(s.byLine) > 4096 {
			s.byLine = map[string]UtmpRecord{r.Line: r}
		}
		s.emitRecord(events.Logon, r)
	case utDeadProcess:
		open, ok := s.byLine[r.Line]
		delete(s.byLine, r.Line)
		if r.User == "" && ok {
			r.User, r.Host, r.Addr = open.User, open.Host, open.Addr
		}
		if r.User == "" && !ok {
			return // getty/init housekeeping record, not a user session
		}
		s.emitRecord(events.Logoff, r)
	case utBootTime:
		s.byLine = map[string]UtmpRecord{}
	}
}

func (s *LogonSensor) emitRecord(t events.Type, r UtmpRecord) {
	ev := s.em.base(t, events.SevInfo)
	if !r.Time.IsZero() && r.Time.Unix() > 0 {
		ev.OccurredAt = r.Time
	}
	ev.User = r.User
	kind := "local"
	if r.Host != "" && !strings.HasPrefix(r.Host, ":") { // ":0" is a local X display
		kind = "remote"
	}
	raw := map[string]interface{}{"sensor": "wtmp", "tty": r.Line, "logon_type": kind}
	if r.Host != "" {
		raw["remote_host"] = r.Host
	}
	if r.PID > 0 {
		ev.Process = &events.Process{PID: int64(r.PID)}
	}
	if r.Addr.IsValid() && kind == "remote" {
		ev.Network = &events.Network{SrcIP: r.Addr.String(), Direction: "inbound"}
	}
	ev.Raw = raw
	s.em.emit(ev)
}
