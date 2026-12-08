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

	mu   sync.Mutex
	live map[int64]ProcInfo
	mode string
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

// Health reports the sensor's state.
func (s *ProcessSensor) Health() module.Health { return s.st.get() }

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

func (s *ProcessSensor) runNetlink(ctx context.Context, pc *procConnector) error {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-done:
		}
		pc.Close()
	}()
	defer close(done)
	buf := make([]byte, 64<<10)
	var evs []ProcEvent
	for {
		var err error
		evs, err = pc.Read(buf, evs[:0])
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			s.st.set(module.Degraded, "netlink read: "+err.Error())
			// Do not spin on a persistent error.
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
			continue
		}
		for _, ev := range evs {
			switch ev.Kind {
			case ProcExec:
				s.onExec(ev.TGID)
			case ProcExit:
				if ev.PID == ev.TGID { // thread exits are not process exits
					s.onExit(ev.TGID, &ev)
				}
			case ProcLost:
				s.st.set(module.Degraded, "kernel dropped process events (ENOBUFS); resynchronised from /proc")
				s.snapshot(true)
			}
		}
	}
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
	partial := err != nil
	if partial {
		info = ProcInfo{PID: pid, UID: -1}
	}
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
	if s.cfg.HashExecutables && info.Exe != "" && pid != s.self {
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
