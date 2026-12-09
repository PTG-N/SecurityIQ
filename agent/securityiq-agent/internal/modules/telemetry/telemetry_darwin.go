//go:build darwin

package telemetry

import (
	"context"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/sensors/esf"
	"github.com/securityiq/agent/internal/sensors/etw"
)

// The macOS sensor (macos lane), user mode, without the Endpoint Security
// entitlement:
//
//	process_start/exit  kern.proc.all polled every poll_interval_seconds and
//	                    diffed; path and arguments from kern.procargs2
//	file_create/modify/delete/rename  kqueue EVFILT_VNODE on fim.paths
//
// fim_change stays with the module's portable baseline scanner, as on Linux.
// Not available on macOS in user mode without cgo: network_connect,
// network_listen, dns_query, image_load, logon/logoff. The sensor always
// reports Degraded so the console shows the gap instead of a false
// "healthy".
func init() { platformSensor = newDarwinSensor }

func newDarwinSensor(rt module.Runtime, cfg Config) (Sensor, error) {
	return &darwinSensor{rt: rt, cfg: cfg}, nil
}

type darwinSensor struct {
	rt  module.Runtime
	cfg Config

	mu    sync.Mutex
	modes []string
	notes map[string]string
}

func (s *darwinSensor) note(part, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notes == nil {
		s.notes = map[string]string{}
	}
	if why == "" {
		delete(s.notes, part)
	} else {
		s.notes[part] = why
	}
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

// Run starts the wanted sources and blocks until ctx ends.
func (s *darwinSensor) Run(ctx context.Context, emit Emitter) error {
	var wg sync.WaitGroup
	if s.wantsAny(events.ProcessStart, events.ProcessExit) {
		ps := newDarwinProcs(s, esf.NewSystemPoller(), emit)
		s.mu.Lock()
		s.modes = append(s.modes, "sysctl-poll")
		s.mu.Unlock()
		release := etw.Processes.AddPublisher()
		defer release()
		wg.Add(1)
		go func() { defer wg.Done(); ps.run(ctx) }()
	}
	if s.wantsAny(events.FileCreate, events.FileModify, events.FileDelete, events.FileRename) {
		if paths := cleanPaths(s.cfg.FIM.Paths); len(paths) > 0 {
			fs := newDarwinFiles(s, paths, emit)
			s.mu.Lock()
			s.modes = append(s.modes, "kqueue")
			s.mu.Unlock()
			wg.Add(1)
			go func() { defer wg.Done(); fs.run(ctx) }()
		}
	}
	var missing []string
	for _, t := range []events.Type{events.NetConnect, events.NetListen, events.DNSQuery, events.ImageLoad, events.Logon, events.Logoff} {
		if s.cfg.Wants(t) {
			missing = append(missing, string(t))
		}
	}
	if len(missing) > 0 {
		s.note("unsupported", "not collected on macOS without Endpoint Security: "+strings.Join(missing, ", "))
	}
	<-ctx.Done()
	wg.Wait()
	return nil
}

// Status is always Degraded on macOS: process events come from polling.
func (s *darwinSensor) Status() SensorStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	parts := []string{"user-mode polling (no Endpoint Security entitlement): processes that start and exit between polls are missed"}
	keys := make([]string, 0, len(s.notes))
	for k := range s.notes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, s.notes[k])
	}
	mode := strings.Join(s.modes, "+")
	if mode == "" {
		mode = "idle"
	}
	return SensorStatus{Mode: mode, Degraded: true, Detail: strings.Join(parts, "; ")}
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
		users:  &userCache{names: map[int64]string{}},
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
