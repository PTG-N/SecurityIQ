//go:build linux

package telemetry

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/sensors/etw"
	lx "github.com/securityiq/agent/internal/sensors/linux"
)

// The Linux sensor (linux lane) combines the user-mode sources in
// internal/sensors/linux:
//
//	process_start/exit   netlink proc connector, /proc polling fallback
//	network_connect/listen  NETLINK_SOCK_DIAG snapshot diff (TCP/UDP, v4/v6),
//	                     /proc/net fallback per table; pid via /proc/*/fd
//	dns_query            systemd-resolved query monitor (varlink), where
//	                     resolved runs; none otherwise (no packet capture)
//	file_create/modify/delete/rename  inotify on fim.paths (real time),
//	                     rescan after queue overflow; local filesystems only
//	logon/logoff         wtmp (utmp snapshots without wtmp); failed logons
//	                     from btmp as logon with raw_event.outcome=failure
//
// fim_change is left to the module's portable baseline scanner; the inotify
// watcher emits typed file events so the two never duplicate each other.
func init() { platformSensor = newLinuxSensor }

func newLinuxSensor(rt module.Runtime, cfg Config) (Sensor, error) {
	return &linuxSensor{rt: rt, cfg: cfg}, nil
}

type linuxSensor struct {
	rt  module.Runtime
	cfg Config

	mu    sync.Mutex
	parts map[string]part
}

type part struct {
	health func() module.Health
	mode   func() string
}

// emitSink adapts the module's Emitter to the sensors' Sink.
type emitSink struct {
	rt   module.Runtime
	emit Emitter
}

func (s emitSink) DeviceID() string { return s.rt.DeviceID() }
func (s emitSink) Hostname() string { return s.rt.Hostname() }
func (s emitSink) Emit(e events.Event) error {
	s.emit(e)
	return nil
}
func (s emitSink) Budget() module.Budget { return s.rt.Budget() }

func (s *linuxSensor) wantsAny(ts ...events.Type) bool {
	for _, t := range ts {
		if s.cfg.Wants(t) {
			return true
		}
	}
	return false
}

func (s *linuxSensor) addPart(name string, mode func() string, h func() module.Health) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parts == nil {
		s.parts = map[string]part{}
	}
	s.parts[name] = part{health: h, mode: mode}
}

func fixed(m string) func() string { return func() string { return m } }

// Run starts every source the policy wants and blocks until ctx ends. A
// source that fails is reported through Status; the others keep running.
func (s *linuxSensor) Run(ctx context.Context, emit Emitter) error {
	sink := emitSink{rt: s.rt, emit: emit}
	poll := time.Duration(s.cfg.PollIntervalSeconds) * time.Second
	var wg sync.WaitGroup
	start := func(fn func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = fn(ctx)
		}()
	}

	if s.wantsAny(events.ProcessStart, events.ProcessExit) {
		release := etw.Processes.AddPublisher()
		defer release()
		ps := lx.NewProcessSensor(sink, Name, lx.ProcessConfig{
			PollInterval:    poll,
			HashExecutables: s.cfg.HashProcesses && s.cfg.Wants(events.ProcessStart),
			OnStart: func(p lx.ProcInfo) {
				name := p.Name
				if p.Exe != "" {
					name = filepath.Base(p.Exe)
				}
				etw.Processes.Publish(etw.ProcessStart{PID: p.PID, PPID: p.PPID, Name: name, Path: p.Exe, At: time.Now().UTC()})
			},
		})
		s.addPart("process", func() string {
			switch ps.Mode() {
			case "poll":
				return "proc-poll"
			case "netlink":
				return "netlink-proc"
			}
			return ""
		}, ps.Health)
		start(ps.Run)
	}
	if s.wantsAny(events.NetConnect, events.NetListen) {
		ns := lx.NewNetworkSensor(sink, Name, lx.NetworkConfig{PollInterval: networkInterval(poll)})
		s.addPart("network", func() string {
			switch ns.Source() {
			case "sock_diag":
				return "sock-diag"
			case "proc_net":
				return "proc-net"
			}
			return ""
		}, ns.Health)
		start(ns.Run)
	}
	if s.cfg.Wants(events.DNSQuery) {
		ds := lx.NewDNSSensor(sink, Name, lx.DNSConfig{})
		s.addPart("dns", ds.Mode, ds.Health)
		start(ds.Run)
	}
	if s.wantsAny(events.FileCreate, events.FileModify, events.FileDelete, events.FileRename) && len(s.cfg.FIM.Paths) > 0 {
		fs, err := lx.NewFIMSensor(sink, Name, lx.FIMConfig{
			Paths: cleanPaths(s.cfg.FIM.Paths), Recursive: true,
			MaxHashBytes: s.cfg.FIM.HashMaxBytes, FileEvents: true,
		})
		if err != nil {
			s.addPart("files", fixed("inotify"), func() module.Health {
				return module.Health{State: module.Failed, Detail: err.Error()}
			})
		} else {
			s.addPart("files", fixed("inotify"), fs.Health)
			start(fs.Run)
		}
	}
	if s.wantsAny(events.Logon, events.Logoff) {
		ls := lx.NewLogonSensor(sink, Name, lx.LogonConfig{})
		s.addPart("logon", ls.Mode, ls.Health)
		start(ls.Run)
	}
	<-ctx.Done()
	wg.Wait()
	return nil
}

// networkInterval polls sockets no faster than every 5s: /proc/net scans are
// O(sockets) and the pid walk is O(fds).
func networkInterval(poll time.Duration) time.Duration {
	if poll < 5*time.Second {
		return 10 * time.Second
	}
	return poll
}

// cleanPaths drops entries the inotify watcher cannot take (Windows paths in
// a shared policy) and cleans the rest; ParseConfig already rejected "..".
func cleanPaths(in []string) []string {
	var out []string
	for _, p := range in {
		if strings.HasPrefix(p, "/") {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}

// Status summarises every source. Any degraded or failed source makes the
// sensor degraded, with each problem named in Detail.
func (s *linuxSensor) Status() SensorStatus {
	s.mu.Lock()
	names := make([]string, 0, len(s.parts))
	for n := range s.parts {
		names = append(names, n)
	}
	sort.Strings(names)
	var modes, problems []string
	for _, n := range names {
		if m := s.parts[n].mode(); m != "" {
			modes = append(modes, m)
		}
		h := s.parts[n].health()
		if h.State != module.Healthy && h.State != module.Disabled {
			problems = append(problems, n+": "+h.Detail)
		}
	}
	s.mu.Unlock()
	return SensorStatus{
		Mode:     strings.Join(modes, "+"),
		Degraded: len(problems) > 0,
		Detail:   strings.Join(problems, "; "),
	}
}
