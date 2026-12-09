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
	"sort"
	"strconv"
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
	WtmpPath string
	// UtmpPath defaults to /run/utmp (/var/run/utmp is a symlink to it).
	UtmpPath string
	// BtmpPath defaults to /var/log/btmp. Failed logons are read from it.
	BtmpPath string
	// NoFailures skips btmp.
	NoFailures   bool
	PollInterval time.Duration // default 5s
}

// LogonSensor reports logon and logoff from wtmp, and failed logons from
// btmp. Both are append-only logs of struct utmp; the sensor starts at their
// current end, so history is not replayed on every agent start. utmp (the
// table of sessions open now) names the sessions that were already open
// when the agent started, so their logoff can be attributed. Where wtmp does
// not exist (distributions moving to wtmpdb) the sensor diffs utmp snapshots
// instead, which misses sessions shorter than a poll.
//
// Failed logons come from btmp, which sshd and login(1) write. Failures
// that only reach syslog or the journal (su, sudo, polkit, other PAM
// services) are not reported: the journal is a binary, often compressed
// format the standard library cannot read, and the agent does not parse
// free-text auth logs.
type LogonSensor struct {
	cfg LogonConfig
	em  *emitter
	st  status

	mu     sync.Mutex
	wtmp   utmpTail
	btmp   utmpTail
	byLine map[string]UtmpRecord // open sessions by tty, to name logoffs
	// utmpMode is true when wtmp is absent and utmp snapshots are diffed.
	utmpMode bool
	utmpLast map[string]UtmpRecord
	primed   bool
	source   string
}

// utmpTail follows one append-only utmp-format file.
type utmpTail struct {
	path   string
	offset int64 // -1 before the first look
	ino    uint64
}

// NewLogonSensor builds a logon sensor.
func NewLogonSensor(sink Sink, moduleName string, cfg LogonConfig) *LogonSensor {
	if cfg.WtmpPath == "" {
		cfg.WtmpPath = "/var/log/wtmp"
	}
	if cfg.UtmpPath == "" {
		cfg.UtmpPath = "/run/utmp"
	}
	if cfg.BtmpPath == "" {
		cfg.BtmpPath = "/var/log/btmp"
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Second
	}
	return &LogonSensor{cfg: cfg, em: newEmitter(sink, moduleName),
		wtmp:   utmpTail{path: cfg.WtmpPath, offset: -1},
		btmp:   utmpTail{path: cfg.BtmpPath, offset: -1},
		byLine: map[string]UtmpRecord{}}
}

// Health reports the sensor's state.
func (s *LogonSensor) Health() module.Health { return s.st.get() }

// Mode names the sources in use, e.g. "wtmp+btmp".
func (s *LogonSensor) Mode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.source
}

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
	var problems, sources []string

	if !s.primed {
		s.primed = true
		// Sessions open now, so their logoff can be attributed: the tail of
		// wtmp first, then utmp, which is authoritative where it exists.
		s.primeFromWtmp()
		if recs, err := readUtmpFile(s.cfg.UtmpPath); err == nil {
			for _, r := range recs {
				if r.Type == utUserProcess {
					s.byLine[r.Line] = r
				}
			}
		}
	}

	recs, err := s.wtmp.read()
	switch {
	case err == nil:
		s.utmpMode = false
		sources = append(sources, "wtmp")
		for _, r := range recs {
			s.record(r)
		}
	case errors.Is(err, os.ErrNotExist):
		// Distributions moving to wtmpdb (Y2038) no longer write wtmp.
		if snap, uerr := readUtmpFile(s.cfg.UtmpPath); uerr == nil {
			sources = append(sources, "utmp")
			s.diffUtmp(snap)
		} else {
			problems = append(problems, s.cfg.WtmpPath+" and "+s.cfg.UtmpPath+" not readable; logon events unavailable (wtmpdb is not supported)")
		}
	default:
		problems = append(problems, "wtmp: "+err.Error())
	}

	if !s.cfg.NoFailures {
		recs, err := s.btmp.read()
		switch {
		case err == nil:
			sources = append(sources, "btmp")
			for _, r := range recs {
				s.failure(r)
			}
		case errors.Is(err, os.ErrNotExist):
			// No btmp: failed logons are not recorded on this host. Not a
			// fault of the agent; the mode string shows it.
		default:
			problems = append(problems, "btmp: "+err.Error())
		}
	}
	s.source = strings.Join(sources, "+")
	if len(problems) > 0 {
		s.st.set(module.Degraded, strings.Join(problems, "; "))
	} else {
		s.st.set(module.Healthy, "reading "+s.source)
	}
}

// read returns the whole records appended since the last call. The first
// call only records the current end. A rotated or truncated file is read
// from its start.
func (t *utmpTail) read() ([]UtmpRecord, error) {
	f, err := os.Open(t.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	ino := inodeOf(fi)
	size := fi.Size() - fi.Size()%utmpSize
	switch {
	case t.offset < 0:
		t.offset, t.ino = size, ino
		return nil, nil
	case ino != t.ino || size < t.offset:
		t.offset, t.ino = 0, ino
	}
	if size == t.offset {
		return nil, nil
	}
	n := size - t.offset
	if n > maxWtmpReadSize {
		n = maxWtmpReadSize - maxWtmpReadSize%utmpSize
	}
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, t.offset); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	t.offset += n
	return parseUtmpRecords(buf), nil
}

func parseUtmpRecords(buf []byte) []UtmpRecord {
	var out []UtmpRecord
	for off := 0; off+utmpSize <= len(buf); off += utmpSize {
		if r, ok := parseUtmp(buf[off : off+utmpSize]); ok {
			out = append(out, r)
		}
	}
	return out
}

// primeFromWtmp replays the last 1000 wtmp records into byLine without
// emitting anything.
func (s *LogonSensor) primeFromWtmp() {
	f, err := os.Open(s.cfg.WtmpPath)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return
	}
	size := fi.Size() - fi.Size()%utmpSize
	start := max(size-1000*utmpSize, 0)
	buf := make([]byte, size-start)
	if _, err := f.ReadAt(buf, start); err != nil && !errors.Is(err, io.EOF) {
		return
	}
	for _, r := range parseUtmpRecords(buf) {
		switch r.Type {
		case utUserProcess:
			s.byLine[r.Line] = r
		case utDeadProcess:
			delete(s.byLine, r.Line)
		case utBootTime:
			clear(s.byLine)
		}
	}
}

// maxUtmpBytes bounds the utmp table read (it holds one record per tty).
const maxUtmpBytes = 4096 * utmpSize

func readUtmpFile(p string) ([]UtmpRecord, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, maxUtmpBytes))
	if err != nil {
		return nil, err
	}
	return parseUtmpRecords(buf), nil
}

// diffUtmp turns two utmp snapshots into logon/logoff (wtmp-less hosts).
func (s *LogonSensor) diffUtmp(snap []UtmpRecord) {
	cur := map[string]UtmpRecord{}
	for _, r := range snap {
		if r.Type == utUserProcess && r.User != "" {
			cur[r.Line+"/"+strconv.Itoa(int(r.PID))] = r
		}
	}
	if s.utmpLast == nil { // first look: nothing to report
		s.utmpLast = cur
		return
	}
	keys := make([]string, 0, len(cur))
	for k := range cur {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, ok := s.utmpLast[k]; !ok {
			s.emitRecord(events.Logon, cur[k], "utmp")
		}
	}
	keys = keys[:0]
	for k := range s.utmpLast {
		if _, ok := cur[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		r := s.utmpLast[k]
		r.Time = time.Time{} // the logoff time is unknown: use now
		s.emitRecord(events.Logoff, r, "utmp")
	}
	s.utmpLast = cur
}

func (s *LogonSensor) record(r UtmpRecord) {
	switch r.Type {
	case utUserProcess:
		s.byLine[r.Line] = r
		if len(s.byLine) > 4096 {
			s.byLine = map[string]UtmpRecord{r.Line: r}
		}
		s.emitRecord(events.Logon, r, "wtmp")
	case utDeadProcess:
		open, ok := s.byLine[r.Line]
		delete(s.byLine, r.Line)
		if r.User == "" && ok {
			r.User, r.Host, r.Addr = open.User, open.Host, open.Addr
		}
		if r.User == "" && !ok {
			return // getty/init housekeeping record, not a user session
		}
		s.emitRecord(events.Logoff, r, "wtmp")
	case utBootTime:
		s.byLine = map[string]UtmpRecord{}
	}
}

// failure reports one btmp record: a logon that was refused. sshd writes
// the user name it was offered (which may not exist), the tty "ssh:notty"
// and the client address.
func (s *LogonSensor) failure(r UtmpRecord) {
	if r.User == "" && r.Host == "" {
		return
	}
	s.emitRecord(events.Logon, r, "btmp")
}

func (s *LogonSensor) emitRecord(t events.Type, r UtmpRecord, source string) {
	sev := events.SevInfo
	if source == "btmp" {
		sev = events.SevLow
	}
	ev := s.em.base(t, sev)
	if !r.Time.IsZero() && r.Time.Unix() > 0 {
		ev.OccurredAt = r.Time
	}
	ev.User = r.User
	kind := "local"
	if r.Host != "" && !strings.HasPrefix(r.Host, ":") { // ":0" is a local X display
		kind = "remote"
	}
	raw := map[string]interface{}{"sensor": source, "tty": r.Line, "logon_type": kind}
	if source == "btmp" {
		raw["outcome"] = "failure"
	} else if t == events.Logon {
		raw["outcome"] = "success"
	}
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
