//go:build linux

package linux

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// ProcessConfig tunes the process sensor.
type ProcessConfig struct {
	// PollInterval is used only in the /proc polling fallback. Default 2s.
	PollInterval time.Duration
	// HashExecutables adds process_sha256 to process_start. Default on.
	HashExecutables bool
	// MaxHashBytes skips hashing larger binaries. Default 64 MiB.
	MaxHashBytes int64
	// ForcePoll skips the netlink connector (tests, locked-down hosts).
	ForcePoll bool
	// OnStart, when set, is called for every new process that could be read
	// from /proc, before its event is emitted (block-list enforcement).
	OnStart func(ProcInfo)
	// NoEvents suppresses events; only OnStart is called.
	NoEvents bool
}

// maxTracked bounds the pid → info table. Linux pid_max is 4M; a host with
// more live processes than this is not one we can enrich exits on anyway.
const maxTracked = 65536

// ProcessSensor reports process start and exit.
type ProcessSensor struct {
	cfg    ProcessConfig
	em     *emitter
	hashes *hashCache
	st     status
	self   int64

	mu      sync.Mutex
	live    map[int64]ProcInfo
	mode    string
	losses  uint64    // ENOBUFS resyncs
	lostAt  time.Time // last ENOBUFS
	foreign uint64    // connector datagrams not from the kernel

	readErr   string
	readErrAt time.Time
}

// NewProcessSensor builds a sensor that emits into sink.
func NewProcessSensor(sink Sink, moduleName string, cfg ProcessConfig) *ProcessSensor {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.MaxHashBytes <= 0 {
		cfg.MaxHashBytes = 64 << 20
	}
	return &ProcessSensor{
		cfg:    cfg,
		em:     newEmitter(sink, moduleName),
		hashes: newHashCache(cfg.MaxHashBytes),
		live:   map[int64]ProcInfo{},
		self:   int64(os.Getpid()),
	}
}

// Mode is "netlink" or "poll" once Run has started.
func (s *ProcessSensor) Mode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mode
}

func (s *ProcessSensor) setMode(m string) {
	s.mu.Lock()
	s.mode = m
	s.mu.Unlock()
}

// Health reports the sensor's state. A loss of events or a read error
// degrades the sensor for lossWindow; after that it is healthy again, with
// the loss count kept in the detail. Datagrams forged by a local process
// keep it degraded: someone is trying to feed us fake process events.
func (s *ProcessSensor) Health() module.Health {
	s.mu.Lock()
	mode, losses, lostAt, foreign, readErr, readErrAt := s.mode, s.losses, s.lostAt, s.foreign, s.readErr, s.readErrAt
	s.mu.Unlock()
	if mode != "netlink" {
		return s.st.get()
	}
	detail := "netlink proc connector"
	if losses > 0 {
		detail += ", " + strconv.FormatUint(losses, 10) + " resync(s) after ENOBUFS"
	}
	if foreign > 0 {
		detail += ", " + strconv.FormatUint(foreign, 10) + " non-kernel datagram(s) dropped"
	}
	switch {
	case readErr != "" && time.Since(readErrAt) < lossWindow:
		s.st.set(module.Degraded, "netlink read: "+readErr)
	case losses > 0 && time.Since(lostAt) < lossWindow:
		s.st.set(module.Degraded, "kernel dropped process events (ENOBUFS, "+strconv.FormatUint(losses, 10)+
			" times); resynchronised from /proc, processes that started and ended in the gap are missed")
	case foreign > 0:
		s.st.set(module.Degraded, detail)
	default:
		s.st.set(module.Healthy, detail)
	}
	return s.st.get()
}

// Run blocks until ctx is cancelled.
func (s *ProcessSensor) Run(ctx context.Context) error {
	if !s.cfg.ForcePoll {
		pc, err := openProcConnector()
		if err == nil {
			s.setMode("netlink")
			s.st.set(module.Healthy, "netlink proc connector")
			s.snapshot(false)
			return s.runNetlink(ctx, pc)
		}
		s.st.set(module.Degraded, "netlink proc connector unavailable ("+err.Error()+"); polling /proc, short-lived processes may be missed")
	} else {
		s.st.set(module.Degraded, "polling /proc by configuration; short-lived processes may be missed")
	}
	s.setMode("poll")
	s.snapshot(false)
	return s.runPoll(ctx)
}

// netlinkItem is one decoded connector event, enriched by the reader as
// soon as it arrived so that short-lived processes are still readable.
type netlinkItem struct {
	ev   ProcEvent
	info ProcInfo
	err  error // ReadProc error for exec items
}

// errExited marks a process that had already exited (a zombie) when its
// exec was read: name and parent are known, path and command line are not.
var errExited = errors.New("process exited before /proc could be read")

// lossWindow is how long one ENOBUFS keeps the sensor reported as degraded.
const lossWindow = 5 * time.Minute

// maxForkParents bounds the child → parent table used for processes that
// exit before /proc can be read.
const maxForkParents = 16384

// runNetlink splits the work in two: a reader that drains the socket as
// fast as it can and reads /proc/<pid> the moment an exec arrives (the
// process may be gone a millisecond later), and this goroutine, which
// hashes, enriches and emits. Draining fast keeps the kernel's buffer from
// overflowing during exec storms; if it overflows anyway (ENOBUFS) the
// sensor rescans /proc so its process table is right again.
func (s *ProcessSensor) runNetlink(ctx context.Context, pc *procConnector) error {
	q := make(chan netlinkItem, 4096)
	readErr := make(chan error, 1)
	go func() {
		defer close(q)
		readErr <- s.readNetlink(ctx, pc, q)
	}()
	go func() {
		<-ctx.Done()
		pc.Close()
	}()
	for it := range q {
		switch it.ev.Kind {
		case ProcExec:
			s.onExecInfo(it.ev.TGID, it.info, it.err)
		case ProcExit:
			s.onExit(it.ev.TGID, &it.ev)
		case ProcLost:
			s.noteLoss()
			s.snapshot(true)
		}
	}
	return <-readErr
}

// readNetlink is the reader half of runNetlink. It owns the fork table.
func (s *ProcessSensor) readNetlink(ctx context.Context, pc *procConnector, q chan<- netlinkItem) error {
	buf := make([]byte, 64<<10)
	parents := map[int64]int64{}
	var evs []ProcEvent
	var foreign uint64
	for {
		var err error
		evs, err = pc.Read(buf, evs[:0])
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, os.ErrClosed) {
				return nil
			}
			s.mu.Lock()
			s.readErr, s.readErrAt = err.Error(), time.Now()
			s.mu.Unlock()
			// Do not spin on a persistent error.
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
			continue
		}
		if f := pc.Foreign(); f != foreign {
			foreign = f
			s.mu.Lock()
			s.foreign = f
			s.mu.Unlock()
		}
		for _, ev := range evs {
			it := netlinkItem{ev: ev}
			switch ev.Kind {
			case ProcFork:
				if len(parents) >= maxForkParents {
					clear(parents)
				}
				parents[ev.TGID] = ev.ParentTGID
				continue
			case ProcExec:
				it.info, it.err = ReadProc(ev.TGID)
				switch {
				case it.err != nil:
					// Gone already: keep what the connector told us.
					it.info = ProcInfo{PID: ev.TGID, PPID: parents[ev.TGID], UID: -1}
				case it.info.Exe == "" && !it.info.KernelThread():
					// A zombie: stat is still there, exe and cmdline are not.
					it.err = errExited
					if it.info.PPID <= 0 {
						// Being reaped: the kernel reports ppid 0 once the
						// task is no longer alive. The fork event knows it.
						it.info.PPID = parents[ev.TGID]
					}
				}
				delete(parents, ev.TGID)
			case ProcExit:
				if ev.PID != ev.TGID { // thread exits are not process exits
					continue
				}
				delete(parents, ev.TGID)
			}
			select {
			case q <- it:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

// noteLoss records an ENOBUFS; Health reports it for lossWindow.
func (s *ProcessSensor) noteLoss() {
	s.mu.Lock()
	s.losses++
	s.lostAt = time.Now()
	s.mu.Unlock()
}

// Losses is the number of ENOBUFS resynchronisations since Run started.
func (s *ProcessSensor) Losses() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.losses
}

func (s *ProcessSensor) runPoll(ctx context.Context) error {
	t := time.NewTicker(s.cfg.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if !s.em.allow() {
				continue
			}
			s.snapshot(true)
		}
	}
}

// snapshot reconciles the live table with /proc. With emit it reports
// processes that appeared or vanished since the last look.
func (s *ProcessSensor) snapshot(emit bool) {
	pids, err := ListPIDs()
	if err != nil {
		s.st.set(module.Failed, "read /proc: "+err.Error())
		return
	}
	seen := make(map[int64]bool, len(pids))
	for _, pid := range pids {
		_, _, _, start, err := readStat(pid)
		if err != nil {
			continue
		}
		seen[pid] = true
		s.mu.Lock()
		old, known := s.live[pid]
		s.mu.Unlock()
		if known && old.StartTick == start {
			continue
		}
		if known && emit { // pid reused while we were not looking
			s.onExit(pid, nil)
		}
		if emit {
			s.onExec(pid)
		} else {
			info, err := ReadProc(pid)
			if err == nil {
				s.track(info)
			}
		}
	}
	s.mu.Lock()
	var gone []int64
	for pid := range s.live {
		if !seen[pid] {
			gone = append(gone, pid)
		}
	}
	s.mu.Unlock()
	for _, pid := range gone {
		if emit {
			s.onExit(pid, nil)
		} else {
			s.mu.Lock()
			delete(s.live, pid)
			s.mu.Unlock()
		}
	}
}

func (s *ProcessSensor) track(info ProcInfo) {
	s.mu.Lock()
	if len(s.live) < maxTracked {
		s.live[info.PID] = info
	}
	s.mu.Unlock()
}

func (s *ProcessSensor) lookup(pid int64) (ProcInfo, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.live[pid]
	return p, ok
}

func (s *ProcessSensor) onExec(pid int64) {
	info, err := ReadProc(pid)
	if err != nil {
		info = ProcInfo{PID: pid, UID: -1}
	}
	s.onExecInfo(pid, info, err)
}

// onExecInfo reports a process whose /proc entry was read (or failed to be
// read, readErr) when its exec was seen.
func (s *ProcessSensor) onExecInfo(pid int64, info ProcInfo, readErr error) {
	partial := readErr != nil
	if info.KernelThread() {
		return
	}
	s.track(info)
	if s.cfg.OnStart != nil && !partial {
		s.cfg.OnStart(info)
	}
	if s.cfg.NoEvents {
		return
	}
	ev := s.em.base(events.ProcessStart, events.SevInfo)
	p := &events.Process{
		PID: info.PID, PPID: info.PPID, Name: info.Name, Path: info.Exe,
		CmdLine: info.CmdLine, StartTime: info.StartTime(),
	}
	if p.Name == "" && info.Exe != "" {
		p.Name = filepath.Base(info.Exe)
	}
	if info.PPID > 0 {
		parent, ok := s.lookup(info.PPID)
		if !ok {
			parent, _ = ReadProc(info.PPID)
		}
		p.ParentName, p.ParentPath = parent.Name, parent.Exe
	}
	raw := map[string]interface{}{"sensor": s.Mode(), "uid": info.UID}
	if s.cfg.HashExecutables && info.Exe != "" && pid != s.self && !partial {
		if s.em.allow() {
			// Hash through /proc/<pid>/exe: it is the exact inode that was
			// executed, even if the path has since been replaced.
			if sum, err := s.hashes.HashFile(procPath(pid, "exe")); err == nil {
				p.SHA256 = sum
			} else {
				raw["hash_skipped"] = err.Error()
			}
		} else {
			raw["hash_skipped"] = "over budget"
		}
	}
	if partial {
		raw["enrichment"] = "partial: process exited before /proc could be read"
	}
	ev.Process = p
	ev.User = passwd.Name(info.UID)
	ev.Raw = raw
	s.em.emit(ev)
}

func (s *ProcessSensor) onExit(pid int64, pe *ProcEvent) {
	s.mu.Lock()
	info, known := s.live[pid]
	delete(s.live, pid)
	s.mu.Unlock()
	if !known || info.KernelThread() || s.cfg.NoEvents {
		// Forked-but-never-exec'd children carry nothing worth reporting; a
		// bare pid would only add noise.
		return
	}
	ev := s.em.base(events.ProcessExit, events.SevInfo)
	ev.Process = &events.Process{PID: info.PID, PPID: info.PPID, Name: info.Name, Path: info.Exe,
		CmdLine: info.CmdLine, StartTime: info.StartTime()}
	raw := map[string]interface{}{"sensor": s.Mode()}
	if pe != nil {
		// exit_code is the wait(2) status word.
		raw["exit_status"] = strconv.FormatUint(uint64(pe.ExitCode>>8&0xff), 10)
		if sig := pe.ExitCode & 0x7f; sig != 0 {
			raw["exit_signal"] = strconv.FormatUint(uint64(sig), 10)
		}
	}
	ev.User = passwd.Name(info.UID)
	ev.Raw = raw
	s.em.emit(ev)
}
