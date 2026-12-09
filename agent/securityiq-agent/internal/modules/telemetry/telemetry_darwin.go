//go:build darwin

package telemetry

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/sensors/esf"
	"github.com/securityiq/agent/internal/sensors/etw"
)

// The macOS sensor (macos lane), user mode, standard library only, without
// cgo or the Endpoint Security entitlement:
//
//	process_start/exit  kern.proc.all polled every poll_interval_seconds and
//	                    diffed; path and arguments from kern.procargs2
//	file_create/modify/delete/rename  kqueue EVFILT_VNODE on fim.paths
//	network_connect/listen  net.inet.{tcp,udp}.pcblist_n polled and diffed;
//	                    owning pid from xsocket_n.so_last_pid
//	logon/logoff        /var/run/utmpx (struct utmpx32) diffed
//
// fim_change stays with the module's portable baseline scanner, as on Linux.
// Not available: dns_query (needs a Network Extension) and image_load
// (needs Endpoint Security). The sensor reports Degraded only when the
// policy wants one of those or a source is failing, and names each.
func init() { platformSensor = newDarwinSensor }

func newDarwinSensor(rt module.Runtime, cfg Config) (Sensor, error) {
	return &darwinSensor{rt: rt, cfg: cfg}, nil
}

type darwinSensor struct {
	rt  module.Runtime
	cfg Config

	mu    sync.Mutex
	parts map[string]esf.Part
	procs *esf.Poller // set when process polling runs; used to name socket owners
	users *userCache
}

// addPart registers a source under its name with its mode.
func (s *darwinSensor) addPart(name, mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parts == nil {
		s.parts = map[string]esf.Part{}
	}
	s.parts[name] = esf.Part{Name: name, Mode: mode}
}

// note sets (or, with why == "", clears) the problem of a source.
func (s *darwinSensor) note(name, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parts == nil {
		s.parts = map[string]esf.Part{}
	}
	p := s.parts[name]
	p.Name, p.Problem = name, why
	s.parts[name] = p
}

func (s *darwinSensor) wantsAny(ts ...events.Type) bool {
	for _, t := range ts {
		if s.cfg.Wants(t) {
			return true
		}
	}
	return false
}

func (s *darwinSensor) allow() bool {
	b := s.rt.Budget()
	return b == nil || b.Allow()
}

func (s *darwinSensor) userNames() *userCache {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users == nil {
		s.users = &userCache{names: map[int64]string{}}
	}
	return s.users
}

// Run starts the wanted sources and blocks until ctx ends.
func (s *darwinSensor) Run(ctx context.Context, emit Emitter) error {
	var wg sync.WaitGroup
	if s.wantsAny(events.ProcessStart, events.ProcessExit) {
		poller := esf.NewSystemPoller()
		ps := newDarwinProcs(s, poller, emit)
		s.addPart("process", "sysctl-poll")
		s.mu.Lock()
		s.procs = poller
		s.mu.Unlock()
		release := etw.Processes.AddPublisher()
		defer release()
		wg.Add(1)
		go func() { defer wg.Done(); ps.run(ctx) }()
	}
	if s.wantsAny(events.FileCreate, events.FileModify, events.FileDelete, events.FileRename) {
		if paths := cleanPaths(s.cfg.FIM.Paths); len(paths) > 0 {
			fs := newDarwinFiles(s, paths, emit)
			s.addPart("files", "kqueue")
			wg.Add(1)
			go func() { defer wg.Done(); fs.run(ctx) }()
		}
	}
	if s.wantsAny(events.NetConnect, events.NetListen) {
		s.addPart("network", "pcblist")
		ns := &darwinNet{s: s, emit: emit, read: esf.ReadSockets,
			every: networkInterval(time.Duration(s.cfg.PollIntervalSeconds) * time.Second)}
		wg.Add(1)
		go func() { defer wg.Done(); ns.run(ctx) }()
	}
	if s.wantsAny(events.Logon, events.Logoff) {
		s.addPart("logon", "utmpx")
		ls := &darwinLogon{s: s, emit: emit, path: esf.UtmpxPath,
			every: logonInterval(time.Duration(s.cfg.PollIntervalSeconds) * time.Second)}
		wg.Add(1)
		go func() { defer wg.Done(); ls.run(ctx) }()
	}
	<-ctx.Done()
	wg.Wait()
	return nil
}

// Status is Degraded only for what is missing: a wanted event type no
// user-mode source can provide, or a source that is failing.
func (s *darwinSensor) Status() SensorStatus {
	s.mu.Lock()
	parts := make([]esf.Part, 0, len(s.parts))
	for _, p := range s.parts {
		parts = append(parts, p)
	}
	s.mu.Unlock()
	mode, degraded, detail := esf.Summarize(parts, func(t string) bool { return s.cfg.Wants(events.Type(t)) })
	return SensorStatus{Mode: mode, Degraded: degraded, Detail: detail}
}

// networkInterval: a socket-table read costs one sysctl of ~600 bytes per
// socket, so it runs no faster than every 5 s. TCP sockets stay listed in
// TIME_WAIT for about 30 s after close, so short connections are still seen.
func networkInterval(poll time.Duration) time.Duration {
	switch {
	case poll < 5*time.Second:
		return 5 * time.Second
	case poll > time.Minute:
		return time.Minute
	}
	return poll
}

// logonInterval: utmpx is checked with one stat per tick and read only when
// it changed, so 2 s is cheap.
func logonInterval(poll time.Duration) time.Duration {
	switch {
	case poll < 2*time.Second:
		return 2 * time.Second
	case poll > time.Minute:
		return time.Minute
	}
	return poll
}

// cleanPaths keeps absolute POSIX paths (a shared policy may carry Windows
// paths); ParseConfig already rejected "..".
func cleanPaths(in []string) []string {
	var out []string
	for _, p := range in {
		if strings.HasPrefix(p, "/") {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}

// ---- processes ----

type darwinProcs struct {
	s      *darwinSensor
	poll   *esf.Poller
	emit   Emitter
	hashes *HashCache
	users  *userCache
	every  time.Duration
}

func newDarwinProcs(s *darwinSensor, p *esf.Poller, emit Emitter) *darwinProcs {
	return &darwinProcs{
		s: s, poll: p, emit: emit,
		hashes: NewHashCache(4096, 64<<20),
		users:  s.userNames(),
		every:  esf.PollInterval(time.Duration(s.cfg.PollIntervalSeconds) * time.Second),
	}
}

func (d *darwinProcs) run(ctx context.Context) {
	if _, _, err := d.poll.Poll(); err != nil { // baseline
		d.s.note("process", "process list: "+err.Error())
	}
	t := time.NewTicker(d.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// Skipping a tick under budget pressure loses nothing that stays
		// alive: the next poll still diffs against the last one.
		if !d.s.allow() {
			continue
		}
		started, exited, err := d.poll.Poll()
		if err != nil {
			d.s.note("process", "process list: "+err.Error())
			continue
		}
		d.s.note("process", "")
		for _, p := range started {
			etw.Processes.Publish(etw.ProcessStart{PID: p.PID, PPID: p.PPID, Name: p.Name, Path: p.Exe, At: time.Now().UTC()})
			d.emit(d.event(events.ProcessStart, p))
		}
		for _, p := range exited {
			d.emit(d.event(events.ProcessExit, p))
		}
	}
}

func (d *darwinProcs) event(t events.Type, p esf.ProcInfo) events.Event {
	return processEvent(t, p, d.poll, d.users, func(path string) (string, string) {
		if t != events.ProcessStart || !d.s.cfg.HashProcesses || path == "" {
			return "", ""
		}
		if !d.s.allow() {
			return "", "over budget"
		}
		sum, err := d.hashes.Sum(path)
		if err != nil {
			return "", err.Error()
		}
		return sum, ""
	})
}

// processEvent builds a process_start / process_exit event in the shape the
// Linux polling sensor uses. The runtime redacts secrets in the command line
// when the event is emitted; it is redacted here as well so nothing
// unredacted is ever held in an event value.
func processEvent(t events.Type, p esf.ProcInfo, parents interface {
	Lookup(int64) (esf.ProcInfo, bool)
}, users *userCache, hash func(string) (string, string)) events.Event {
	ev := events.Event{Type: t, Severity: events.SevInfo, OccurredAt: time.Now().UTC()}
	proc := &events.Process{
		PID: p.PID, PPID: p.PPID, Name: p.Name, Path: p.Exe,
		CmdLine:   events.RedactCommandLine(p.CmdLine()),
		StartTime: p.Start,
	}
	if proc.Name == "" {
		proc.Name = p.Comm
	}
	if p.PPID > 0 {
		if parent, ok := parents.Lookup(p.PPID); ok {
			proc.ParentName, proc.ParentPath = parent.Name, parent.Exe
		}
	}
	raw := map[string]interface{}{"sensor": "sysctl-poll", "uid": p.UID}
	if t == events.ProcessStart {
		if sum, skipped := hash(p.Exe); sum != "" {
			proc.SHA256 = sum
		} else if skipped != "" {
			raw["hash_skipped"] = skipped
		}
		if p.Exe == "" {
			raw["enrichment"] = "partial: executable path unreadable (process exited, or agent not root)"
		}
	}
	ev.Process = proc
	ev.User = users.name(p.UID)
	ev.Raw = raw
	return ev
}

// userCache maps uids to names. os/user resolves through libSystem on macOS
// even with CGO_ENABLED=0, so directory-service users are found too.
type userCache struct {
	mu    sync.Mutex
	names map[int64]string
}

func (c *userCache) name(uid int64) string {
	if uid < 0 {
		return ""
	}
	c.mu.Lock()
	n, ok := c.names[uid]
	c.mu.Unlock()
	if ok {
		return n
	}
	n = strconv.FormatInt(uid, 10)
	if u, err := user.LookupId(n); err == nil && u.Username != "" {
		n = u.Username
	}
	c.mu.Lock()
	if len(c.names) > 4096 {
		c.names = map[int64]string{}
	}
	c.names[uid] = n
	c.mu.Unlock()
	return n
}

// ---- files ----

type darwinFiles struct {
	s      *darwinSensor
	paths  []string
	emit   Emitter
	hashes *HashCache
}

func newDarwinFiles(s *darwinSensor, paths []string, emit Emitter) *darwinFiles {
	max := s.cfg.FIM.HashMaxBytes
	if max <= 0 {
		max = 32 << 20
	}
	return &darwinFiles{s: s, paths: paths, emit: emit, hashes: NewHashCache(4096, max)}
}

func (f *darwinFiles) run(ctx context.Context) {
	w := esf.NewFileWatcher(esf.FileWatchConfig{Paths: f.paths, Allow: f.s.allow}, func(c esf.Change) {
		f.emit(f.event(c))
	})
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				f.s.note("files", w.Status())
			}
		}
	}()
	err := w.Run(ctx)
	close(done)
	if err != nil {
		f.s.note("files", err.Error())
	}
}

func (f *darwinFiles) event(c esf.Change) events.Event {
	return fileEvent(c, func(p string) string {
		if !f.s.allow() {
			return ""
		}
		sum, _ := f.hashes.Sum(p)
		return sum
	})
}

func fileEventType(k esf.ChangeKind) events.Type {
	switch k {
	case esf.Created:
		return events.FileCreate
	case esf.Deleted:
		return events.FileDelete
	case esf.Renamed:
		return events.FileRename
	}
	return events.FileModify
}

func fileEvent(c esf.Change, hash func(string) string) events.Event {
	ev := events.Event{Type: fileEventType(c.Kind), Severity: events.SevInfo, OccurredAt: time.Now().UTC()}
	fl := &events.File{Path: c.Path, OldPath: c.OldPath}
	if !c.Entry.Dir && c.Kind != esf.Deleted {
		fl.Size = c.Entry.Size
		if c.Kind == esf.Created || c.Kind == esf.Modified {
			fl.SHA256 = hash(c.Path)
		}
	}
	ev.File = fl
	ev.Raw = map[string]interface{}{"sensor": "kqueue", "action": string(c.Kind)}
	if c.Entry.Dir {
		ev.Raw["directory"] = true
	}
	return ev
}

// ---- network ----

type darwinNet struct {
	s     *darwinSensor
	emit  Emitter
	read  func(proto string) ([]esf.Socket, error)
	every time.Duration
	track esf.NetTracker
}

func (n *darwinNet) run(ctx context.Context) {
	n.poll() // first pass reports what is already open, as on Linux
	t := time.NewTicker(n.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if n.s.allow() {
			n.poll()
		}
	}
}

func (n *darwinNet) poll() {
	tcp, err := n.read("tcp")
	if err != nil {
		n.s.note("network", err.Error())
		return
	}
	udp, err := n.read("udp")
	if err != nil {
		n.s.note("network", err.Error())
		return
	}
	n.s.note("network", "")
	obs := n.track.Update(tcp, udp)
	if len(obs) == 0 {
		return
	}
	n.s.mu.Lock()
	procs := n.s.procs
	n.s.mu.Unlock()
	users := n.s.userNames()
	cache := map[int64]*esf.ProcInfo{}
	now := time.Now()
	for _, o := range obs {
		var proc *esf.ProcInfo
		if o.PID > 0 {
			p, seen := cache[o.PID]
			if !seen {
				if procs != nil {
					if info, ok := procs.Lookup(o.PID); ok {
						p = &info
					}
				}
				if p == nil && n.s.allow() {
					if info, err := esf.ReadProc(o.PID); err == nil {
						p = &info
					}
				}
				cache[o.PID] = p
			}
			proc = p
		}
		n.emit(esf.NetEvent(o, proc, users.name(o.UID), now))
	}
}

// ---- logon / logoff ----

type darwinLogon struct {
	s     *darwinSensor
	emit  Emitter
	path  string
	every time.Duration
	track esf.LogonTracker

	lastMod  time.Time
	lastSize int64
	primed   bool
}

func (l *darwinLogon) run(ctx context.Context) {
	l.poll() // baseline: open sessions are not reported as new logons
	t := time.NewTicker(l.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if l.s.allow() {
			l.poll()
		}
	}
}

func (l *darwinLogon) poll() {
	st, err := os.Stat(l.path)
	if err != nil {
		l.s.note("logon", "utmpx: "+err.Error())
		return
	}
	if l.primed && st.ModTime().Equal(l.lastMod) && st.Size() == l.lastSize {
		return
	}
	if st.Size() > 64<<20 {
		l.s.note("logon", "utmpx: file larger than 64 MiB, not read")
		return
	}
	b, err := os.ReadFile(l.path)
	if err != nil {
		l.s.note("logon", "utmpx: "+err.Error())
		return
	}
	recs, err := esf.ParseUtmpx(b)
	if err != nil {
		l.s.note("logon", err.Error())
		return
	}
	l.s.note("logon", "")
	l.lastMod, l.lastSize, l.primed = st.ModTime(), st.Size(), true
	for _, c := range l.track.Update(recs, time.Now()) {
		l.emit(esf.LogonEvent(c))
	}
}
