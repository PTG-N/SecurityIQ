//go:build windows

package telemetry

// Windows sensor: ETW real-time session over the manifest-based kernel
// providers, with a Toolhelp32 polling fallback when the session cannot be
// created (agent not elevated, session limit). See internal/sensors/etw.
//
// Not yet covered (TODO, documented in the telemetry policy proposal):
//   - logon / logoff: the Security-Auditing provider cannot be enabled in a
//     private session; needs the Security event log (EvtSubscribe).
//   - network_listen: no listen event in Kernel-Network; a periodic
//     GetExtendedTcpTable diff would provide it.
//   - file_modify: Kernel-File write events are too frequent for the
//     budget without a path filter; FIM covers integrity of chosen paths.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/sensors/etw"
)

func init() { platformSensor = newWindowsSensor }

// etwSessionName names the agent's real-time session. Tests use another
// name: starting a session takes over (stops) a stale one of the same name,
// which must never be a running agent's on a developer's PC.
var etwSessionName = "SecurityIQ-Telemetry"

const (
	recordQueue  = 4096
	maxCmdLine   = 8192
	maxProcTable = 32768
)

type procInfo struct {
	name, path string
	start      time.Time
}

type winSensor struct {
	rt     module.Runtime
	cfg    Config
	hashes *HashCache
	dev    etw.DevicePaths
	self   uint32

	mu     sync.Mutex
	procs  map[uint32]procInfo
	status SensorStatus
}

func newWindowsSensor(rt module.Runtime, cfg Config) (Sensor, error) {
	return &winSensor{
		rt: rt, cfg: cfg, self: uint32(os.Getpid()),
		hashes: NewHashCache(4096, 128<<20),
		procs:  map[uint32]procInfo{},
		status: SensorStatus{Mode: "starting"},
	}, nil
}

func (s *winSensor) Status() SensorStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *winSensor) setStatus(st SensorStatus) {
	s.mu.Lock()
	s.status = st
	s.mu.Unlock()
}

// providers selects ETW providers from the policy. Kernel-Process is always
// enabled: process starts also feed respond's block-list enforcement.
func providers(cfg Config) []etw.Provider {
	kw := uint64(etw.KeywordProcess)
	ids := []uint16{etw.EvProcessStart, etw.EvProcessStop}
	if cfg.Wants(events.ImageLoad) {
		kw |= etw.KeywordImage
		ids = append(ids, etw.EvImageLoad)
	}
	out := []etw.Provider{{Name: "Kernel-Process", GUID: etw.KernelProcessGUID, Level: etw.LevelInformation,
		Keywords: kw, EventIDs: ids, Required: true}}
	if cfg.Wants(events.NetConnect) {
		out = append(out, etw.Provider{Name: "Kernel-Network", GUID: etw.KernelNetworkGUID, Level: etw.LevelInformation,
			Keywords: etw.KeywordIPv4 | etw.KeywordIPv6,
			EventIDs: []uint16{etw.EvTCPConnectV4, etw.EvTCPAcceptV4, etw.EvTCPConnectV6, etw.EvTCPAcceptV6}})
	}
	var fkw uint64
	var fids []uint16
	if cfg.Wants(events.FileCreate) {
		fkw |= etw.KeywordFileCreateNew
		fids = append(fids, etw.EvFileCreateNewFile)
	}
	if cfg.Wants(events.FileDelete) {
		fkw |= etw.KeywordFileDeletePath
		fids = append(fids, etw.EvFileDeletePath)
	}
	if cfg.Wants(events.FileRename) {
		fkw |= etw.KeywordFileRenamePath
		fids = append(fids, etw.EvFileRenamePath)
	}
	if fkw != 0 {
		out = append(out, etw.Provider{Name: "Kernel-File", GUID: etw.KernelFileGUID, Level: etw.LevelVerbose,
			Keywords: fkw, EventIDs: fids})
	}
	if cfg.Wants(events.RegistrySet) || cfg.Wants(events.RegistryDelete) {
		out = append(out, etw.Provider{Name: "Kernel-Registry", GUID: etw.KernelRegistryGUID, Level: etw.LevelVerbose,
			Keywords: etw.KeywordRegistry,
			EventIDs: []uint16{etw.EvRegDeleteKey, etw.EvRegSetValueKey, etw.EvRegDeleteValueKey}})
	}
	if cfg.Wants(events.DNSQuery) {
		out = append(out, etw.Provider{Name: "DNS-Client", GUID: etw.DNSClientGUID, Level: etw.LevelVerbose,
			EventIDs: []uint16{etw.EvDNSQueryCompleted}})
	}
	return out
}

func (s *winSensor) Run(ctx context.Context, emit Emitter) error {
	records := make(chan *etw.Record, recordQueue)
	var sess *etw.Session
	sess, err := etw.NewSession(etwSessionName, providers(s.cfg), func(r *etw.Record) {
		select {
		case records <- r:
		default:
			sess.MarkLost()
		}
	})
	if err != nil {
		s.rt.Logger().Printf("telemetry: ETW unavailable, falling back to process polling: %v", err)
		return s.runPoll(ctx, emit, fmt.Sprintf("ETW unavailable (%v); polling the process list, no network/file/registry events", err))
	}
	s.seed()
	unpublish := etw.Processes.AddPublisher()
	defer unpublish()

	done := make(chan error, 1)
	go func() { done <- sess.Process() }()

	base := SensorStatus{Mode: "etw"}
	if pe := sess.ProviderErrors(); len(pe) > 0 {
		var names []string
		for n, e := range pe {
			names = append(names, n+": "+e.Error())
		}
		sort.Strings(names)
		base.Degraded, base.Detail = true, "providers not enabled: "+strings.Join(names, "; ")
	}
	s.setStatus(base)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	var lastLost uint64
	var lastKernel uint32
	for {
		select {
		case <-ctx.Done():
			_ = sess.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
			return nil
		case err := <-done:
			_ = sess.Close()
			if err == nil {
				err = errors.New("ETW session ended")
			}
			return err
		case r := <-records:
			s.handle(r, emit)
		case <-tick.C:
			st := base
			lost, kl := sess.Lost(), sess.KernelLost()
			if lost != lastLost || kl != lastKernel {
				st.Degraded = true
				msg := fmt.Sprintf("events lost (consumer %d, ETW buffers %d)", lost-lastLost, kl-lastKernel)
				if st.Detail != "" {
					msg = st.Detail + "; " + msg
				}
				st.Detail = msg
			}
			lastLost, lastKernel = lost, kl
			s.setStatus(st)
		}
	}
}

// seed fills the process table so the first events have parent names.
func (s *winSensor) seed() {
	snap, err := etw.Snapshot()
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range snap {
		s.procs[p.PID] = procInfo{name: p.Name}
	}
}

func (s *winSensor) remember(pid uint32, p procInfo) {
	s.mu.Lock()
	if len(s.procs) >= maxProcTable {
		s.procs = map[uint32]procInfo{}
	}
	s.procs[pid] = p
	s.mu.Unlock()
}

func (s *winSensor) lookup(pid uint32) procInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.procs[pid]
}

func (s *winSensor) forget(pid uint32) procInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.procs[pid]
	delete(s.procs, pid)
	return p
}

func (s *winSensor) actor(pid uint32) *events.Process {
	p := s.lookup(pid)
	return &events.Process{PID: int64(pid), Name: p.name, Path: p.path}
}

// handle maps one ETW record to zero or one event.
func (s *winSensor) handle(r *etw.Record, emit Emitter) {
	switch r.Provider {
	case etw.KernelProcessGUID:
		s.handleProcess(r, emit)
	case etw.KernelNetworkGUID:
		if e, ok := mapNetwork(r); ok && uint32(e.Process.PID) != s.self {
			p := s.lookup(uint32(e.Process.PID))
			e.Process.Name, e.Process.Path = p.name, p.path
			emit(e)
		}
	case etw.KernelFileGUID:
		if r.PID == s.self {
			return // the agent's own state and FIM files
		}
		if e, ok := mapFile(r, s.dev.ToDOS); ok {
			e.Process = s.actor(r.PID)
			emit(e)
		}
	case etw.KernelRegistryGUID:
		if r.PID == s.self {
			return
		}
		if e, ok := mapRegistry(r); ok {
			e.Process = s.actor(r.PID)
			emit(e)
		}
	case etw.DNSClientGUID:
		if e, ok := mapDNS(r); ok {
			e.Process = s.actor(r.PID)
			emit(e)
		}
	}
}

func (s *winSensor) handleProcess(r *etw.Record, emit Emitter) {
	pid := propU32(r.Props, "ProcessID")
	switch r.EventID {
	case etw.EvProcessStart:
		path := s.dev.ToDOS(propStr(r.Props, "ImageName"))
		name := baseName(path)
		ppid := propU32(r.Props, "ParentProcessID")
		start := propTime(r.Props, "CreateTime")
		if start.IsZero() {
			start = r.Time
		}
		s.remember(pid, procInfo{name: name, path: path, start: start})
		etw.Processes.Publish(etw.ProcessStart{PID: int64(pid), PPID: int64(ppid), Name: name, Path: path, At: start})
		if !s.cfg.Wants(events.ProcessStart) {
			return
		}
		parent := s.lookup(ppid)
		e := events.Event{Type: events.ProcessStart, OccurredAt: r.Time,
			Process: &events.Process{PID: int64(pid), PPID: int64(ppid), Name: name, Path: path,
				StartTime: start, ParentName: parent.name, ParentPath: parent.path},
			Raw: map[string]interface{}{"sensor": "etw", "session_id": r.Props["SessionID"]}}
		// Enrichment opens the process and reads the image: optional work.
		if s.rt.Budget().Allow() {
			if cl, err := etw.CommandLine(pid); err == nil {
				e.Process.CmdLine = truncate(cl, maxCmdLine)
			}
			if u, err := etw.ProcessUser(pid); err == nil {
				e.User = u
			}
			if s.cfg.HashProcesses && path != "" {
				if h, err := s.hashes.Sum(path); err == nil {
					e.Process.SHA256 = h
				}
			}
		}
		emit(e)
	case etw.EvProcessStop:
		p := s.forget(pid)
		if !s.cfg.Wants(events.ProcessExit) {
			return
		}
		name := p.name
		if name == "" {
			name = propStr(r.Props, "ImageName") // 15-character short name
		}
		emit(events.Event{Type: events.ProcessExit, OccurredAt: r.Time,
			Process: &events.Process{PID: int64(pid), Name: name, Path: p.path, StartTime: p.start},
			Raw:     map[string]interface{}{"sensor": "etw", "exit_code": r.Props["ExitCode"]}})
	case etw.EvImageLoad:
		img := s.dev.ToDOS(propStr(r.Props, "ImageName"))
		if img == "" || pid == s.self {
			return
		}
		e := events.Event{Type: events.ImageLoad, OccurredAt: r.Time, Process: s.actor(pid),
			File: &events.File{Path: img, Size: int64(propU64(r.Props, "ImageSize"))},
			Raw:  map[string]interface{}{"sensor": "etw"}}
		emit(e)
	}
}

// mapNetwork maps Kernel-Network TCP connect/accept. saddr/sport are the
// local end and daddr/dport the remote end in both directions.
func mapNetwork(r *etw.Record) (events.Event, bool) {
	var dir string
	switch r.EventID {
	case etw.EvTCPConnectV4, etw.EvTCPConnectV6:
		dir = "outbound"
	case etw.EvTCPAcceptV4, etw.EvTCPAcceptV6:
		dir = "inbound"
	default:
		return events.Event{}, false
	}
	local, remote := propAddr(r.Props, "saddr"), propAddr(r.Props, "daddr")
	lport, rport := propInt(r.Props, "sport"), propInt(r.Props, "dport")
	n := &events.Network{Protocol: "tcp", Direction: dir}
	if dir == "outbound" {
		n.SrcIP, n.SrcPort, n.DstIP, n.DstPort = local, lport, remote, rport
	} else {
		n.SrcIP, n.SrcPort, n.DstIP, n.DstPort = remote, rport, local, lport
	}
	return events.Event{Type: events.NetConnect, OccurredAt: r.Time, Network: n,
		Process: &events.Process{PID: int64(propU32(r.Props, "PID"))},
		Raw:     map[string]interface{}{"sensor": "etw", "etw_event_id": r.EventID}}, true
}

func mapFile(r *etw.Record, toDOS func(string) string) (events.Event, bool) {
	var t events.Type
	var path string
	switch r.EventID {
	case etw.EvFileCreateNewFile:
		t, path = events.FileCreate, propStr(r.Props, "FileName")
	case etw.EvFileDeletePath:
		t, path = events.FileDelete, propStr(r.Props, "FilePath")
	case etw.EvFileRenamePath:
		t, path = events.FileRename, propStr(r.Props, "FilePath")
	default:
		return events.Event{}, false
	}
	if path == "" {
		return events.Event{}, false
	}
	return events.Event{Type: t, OccurredAt: r.Time, File: &events.File{Path: toDOS(path)},
		Raw: map[string]interface{}{"sensor": "etw"}}, true
}

func mapRegistry(r *etw.Record) (events.Event, bool) {
	key := propStr(r.Props, "KeyName")
	if key == "" {
		key = propStr(r.Props, "RelativeName")
	}
	key = registryHive(key)
	if key == "" {
		return events.Event{}, false
	}
	var t events.Type
	reg := &events.Registry{Key: key}
	switch r.EventID {
	case etw.EvRegSetValueKey:
		t, reg.Value = events.RegistrySet, propStr(r.Props, "ValueName")
	case etw.EvRegDeleteValueKey:
		t, reg.Value = events.RegistryDelete, propStr(r.Props, "ValueName")
	case etw.EvRegDeleteKey:
		t = events.RegistryDelete
	default:
		return events.Event{}, false
	}
	return events.Event{Type: t, OccurredAt: r.Time, Registry: reg,
		Raw: map[string]interface{}{"sensor": "etw", "etw_event_id": r.EventID, "status": r.Props["Status"]}}, true
}

func mapDNS(r *etw.Record) (events.Event, bool) {
	if r.EventID != etw.EvDNSQueryCompleted {
		return events.Event{}, false
	}
	name := propStr(r.Props, "QueryName")
	if name == "" {
		return events.Event{}, false
	}
	return events.Event{Type: events.DNSQuery, OccurredAt: r.Time,
		Network: &events.Network{Protocol: "dns", Direction: "outbound", Domain: name},
		Raw: map[string]interface{}{"sensor": "etw", "query_type": r.Props["QueryType"],
			"query_status": r.Props["QueryStatus"], "query_results": r.Props["QueryResults"]}}, true
}

// runPoll is the fallback: diff Toolhelp32 snapshots every poll interval.
func (s *winSensor) runPoll(ctx context.Context, emit Emitter, why string) error {
	s.setStatus(SensorStatus{Mode: "toolhelp-poll", Degraded: true, Detail: why})
	unpublish := etw.Processes.AddPublisher()
	defer unpublish()
	var p etw.Poller
	if _, err := p.Poll(); err != nil {
		return fmt.Errorf("process snapshot: %w", err)
	}
	interval := time.Duration(s.cfg.PollIntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 2 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if !s.rt.Budget().Allow() {
			continue // skip a cycle; the next diff still catches survivors
		}
		diff, err := p.Poll()
		if err != nil {
			return fmt.Errorf("process snapshot: %w", err)
		}
		for _, d := range diff {
			e := d.Entry
			if !d.Started {
				if s.cfg.Wants(events.ProcessExit) {
					emit(events.Event{Type: events.ProcessExit, OccurredAt: d.At,
						Process: &events.Process{PID: int64(e.PID), PPID: int64(e.PPID), Name: e.Name},
						Raw:     map[string]interface{}{"sensor": "toolhelp-poll"}})
				}
				continue
			}
			path, _ := etw.ImagePath(e.PID)
			etw.Processes.Publish(etw.ProcessStart{PID: int64(e.PID), PPID: int64(e.PPID), Name: e.Name, Path: path, At: d.At})
			if !s.cfg.Wants(events.ProcessStart) {
				continue
			}
			ev := events.Event{Type: events.ProcessStart, OccurredAt: d.At,
				Process: &events.Process{PID: int64(e.PID), PPID: int64(e.PPID), Name: e.Name, Path: path},
				Raw:     map[string]interface{}{"sensor": "toolhelp-poll"}}
			if st, err := etw.CreateTime(e.PID); err == nil {
				ev.Process.StartTime = st
			}
			if cl, err := etw.CommandLine(e.PID); err == nil {
				ev.Process.CmdLine = truncate(cl, maxCmdLine)
			}
			if u, err := etw.ProcessUser(e.PID); err == nil {
				ev.User = u
			}
			if s.cfg.HashProcesses && path != "" {
				if h, err := s.hashes.Sum(path); err == nil {
					ev.Process.SHA256 = h
				}
			}
			emit(ev)
		}
	}
}

// --- property helpers ---

func propStr(p map[string]interface{}, k string) string {
	if s, ok := p[k].(string); ok {
		return s
	}
	return ""
}

func propU64(p map[string]interface{}, k string) uint64 {
	switch v := p[k].(type) {
	case uint64:
		return v
	case int64:
		if v >= 0 {
			return uint64(v)
		}
	case int:
		if v >= 0 {
			return uint64(v)
		}
	}
	return 0
}

func propU32(p map[string]interface{}, k string) uint32 { return uint32(propU64(p, k)) }

func propInt(p map[string]interface{}, k string) int { return int(propU64(p, k)) }

func propTime(p map[string]interface{}, k string) time.Time {
	if t, ok := p[k].(time.Time); ok {
		return t
	}
	return time.Time{}
}

func propAddr(p map[string]interface{}, k string) string {
	if a, ok := p[k].(netip.Addr); ok && a.IsValid() {
		return a.Unmap().String()
	}
	return ""
}
