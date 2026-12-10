//go:build windows

package telemetry

// Windows sensor: ETW real-time session over the manifest-based kernel
// providers, with a Toolhelp32 polling fallback when the session cannot be
// created (agent not elevated, session limit). See internal/sensors/etw.
//
// Sources besides ETW (they also run in the polling fallback):
//   - logon / logoff: the Security event log (4624/4625/4634/4647 through
//     wevtapi.dll, sensors/etw/seclog*.go, mapped by seclogons.go) when the
//     agent can read it AND the "Audit Logon" success policy is on;
//     otherwise the WTSEnumerateSessionsW diff (sensors/etw/sessions.go),
//     with failed logons (4625) still read from the Security log when it
//     is readable.
//   - network_listen: GetExtendedTcpTable / GetExtendedUdpTable diff with
//     the owning PID (sensors/etw/nettable.go).
//
// file_modify comes from Kernel-File Write events resolved through FileKey
// name tracking, de-duplicated per file per minute, with the decode rate
// capped before TDH (writeGate). Registry key paths are resolved through
// KeyObject tracking of CreateKey/OpenKey/CloseKey (trackers.go), which
// tolerates the cross-CPU reordering of a real-time session: a change whose
// key is not known yet is held up to keyHold and emitted from Run.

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

// Decode caps for high-volume ETW events (per second, before TDH). Above
// them events are dropped unseen and counted (status detail "sampled", and
// as shed before decode in the module's health and shed summary). While
// the governor reports the agent over budget every cap drops to a tenth
// (decodeGate). Process start and stop are never gated.
const (
	maxFileWriteDecodes = 2000
	maxFileNameDecodes  = 4000
	maxFilePathDecodes  = 2000 // create, delete and rename, shared
	maxRegOpenDecodes   = 4000 // create/open/close key: path tracking
	maxRegChangeDecodes = 2000 // set value, delete value, delete key
	maxImageLoadDecodes = 2000
	maxNetDecodes       = 2000
	maxDNSDecodes       = 1000
	minAuxPoll          = 5 * time.Second
	// netDedupWindow / dnsDedupWindow: one network_connect per process,
	// direction and peer, one dns_query per process, name and type, per
	// window; repeats are counted into raw_event.repeat_count.
	netDedupWindow = 60 * time.Second
	dnsDedupWindow = 60 * time.Second
	maxDedupKeys   = 16384
	// dedupFlushEvery is how often closed de-duplication windows are
	// flushed as summaries.
	dedupFlushEvery = 10 * time.Second
)

type winSensor struct {
	rt     module.Runtime
	cfg    Config
	hashes *HashCache
	dev    etw.DevicePaths
	self   uint32

	// Only touched on the Run goroutine (handle).
	files    *fileTracker
	keys     *keyTracker
	netDedup *dedup
	dnsDedup *dedup

	mu     sync.Mutex
	procs  map[uint32]procInfo
	status SensorStatus
	logons string // logon source, for the status detail

	shed *shedCounter // events shed before decoding, by the provider gates
}

func newWindowsSensor(rt module.Runtime, cfg Config) (Sensor, error) {
	return &winSensor{
		rt: rt, cfg: cfg, self: uint32(os.Getpid()),
		hashes:   NewHashCache(4096, 128<<20),
		procs:    map[uint32]procInfo{},
		files:    newFileTracker(),
		keys:     newKeyTracker(),
		netDedup: newDedup(netDedupWindow, maxDedupKeys),
		dnsDedup: newDedup(dnsDedupWindow, maxDedupKeys),
		status:   SensorStatus{Mode: "starting"},
		shed:     newShedCounter(),
	}, nil
}

// DecodeShed implements decodeShedReporter.
func (s *winSensor) DecodeShed() map[events.Type]ShedCount { return s.shed.snapshot() }

// budgetOK is the governor check the decode gates make before TDH.
func (s *winSensor) budgetOK() bool { return s.rt.Budget().Allow() }

func (s *winSensor) Status() SensorStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	if s.logons != "" {
		if st.Detail != "" {
			st.Detail += "; "
		}
		st.Detail += "logons: " + s.logons
	}
	return st
}

func (s *winSensor) setLogonSource(src string) {
	s.mu.Lock()
	s.logons = src
	s.mu.Unlock()
}

func (s *winSensor) setStatus(st SensorStatus) {
	s.mu.Lock()
	s.status = st
	s.mu.Unlock()
}

// providers selects ETW providers from the policy. Kernel-Process is always
// enabled: process starts also feed respond's block-list enforcement.
//
// Every provider but Kernel-Process start/stop has a decode gate
// (decodeGate): it runs on the consumer thread before TDH, caps the decode
// rate, drops to a tenth of the cap when budget() is false, and counts what
// it sheds into shed by the event type it would have fed.
func providers(cfg Config, budget func() bool, shed *shedCounter) []etw.Provider {
	kw := uint64(etw.KeywordProcess)
	ids := []uint16{etw.EvProcessStart, etw.EvProcessStop}
	var procGate func(uint16) bool
	if cfg.Wants(events.ImageLoad) {
		kw |= etw.KeywordImage
		ids = append(ids, etw.EvImageLoad)
		images := newDecodeGate(maxImageLoadDecodes, budget, shed)
		procGate = func(id uint16) bool {
			if id == etw.EvImageLoad {
				return images.allow(events.ImageLoad)
			}
			return true // process start and stop are essential
		}
	}
	out := []etw.Provider{{Name: "Kernel-Process", GUID: etw.KernelProcessGUID, Level: etw.LevelInformation,
		Keywords: kw, EventIDs: ids, Required: true, Gate: procGate}}
	if cfg.Wants(events.NetConnect) {
		nets := newDecodeGate(maxNetDecodes, budget, shed)
		out = append(out, etw.Provider{Name: "Kernel-Network", GUID: etw.KernelNetworkGUID, Level: etw.LevelInformation,
			Keywords: etw.KeywordIPv4 | etw.KeywordIPv6,
			EventIDs: []uint16{etw.EvTCPConnectV4, etw.EvTCPAcceptV4, etw.EvTCPConnectV6, etw.EvTCPAcceptV6},
			Gate:     func(uint16) bool { return nets.allow(events.NetConnect) }})
	}
	var fkw uint64
	var fids []uint16
	// Name tracking feeds file_modify paths and rename old paths; its shed
	// count goes to the first of those the policy wants.
	nameType := events.FileRename
	if cfg.Wants(events.FileModify) {
		nameType = events.FileModify
	}
	if cfg.Wants(events.FileModify) || cfg.Wants(events.FileRename) {
		// FileKey → name tracking for the write path and the rename old path.
		fkw |= etw.KeywordFileName
		fids = append(fids, etw.EvFileNameCreate, etw.EvFileNameDelete)
	}
	if cfg.Wants(events.FileModify) {
		fkw |= etw.KeywordFileWrite
		fids = append(fids, etw.EvFileWrite)
	}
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
		writes := newDecodeGate(maxFileWriteDecodes, budget, shed)
		names := newDecodeGate(maxFileNameDecodes, budget, shed)
		paths := newDecodeGate(maxFilePathDecodes, budget, shed)
		fileGate := func(id uint16) bool {
			switch id {
			case etw.EvFileWrite:
				return writes.allow(events.FileModify)
			case etw.EvFileNameCreate, etw.EvFileNameDelete:
				return names.allow(nameType)
			case etw.EvFileCreateNewFile:
				return paths.allow(events.FileCreate)
			case etw.EvFileDeletePath:
				return paths.allow(events.FileDelete)
			case etw.EvFileRenamePath:
				return paths.allow(events.FileRename)
			}
			return true
		}
		out = append(out, etw.Provider{Name: "Kernel-File", GUID: etw.KernelFileGUID, Level: etw.LevelVerbose,
			Keywords: fkw, EventIDs: fids, Gate: fileGate})
	}
	if cfg.Wants(events.RegistrySet) || cfg.Wants(events.RegistryDelete) {
		opens := newDecodeGate(maxRegOpenDecodes, budget, shed)
		changes := newDecodeGate(maxRegChangeDecodes, budget, shed)
		trackType := events.RegistrySet
		if !cfg.Wants(events.RegistrySet) {
			trackType = events.RegistryDelete
		}
		out = append(out, etw.Provider{Name: "Kernel-Registry", GUID: etw.KernelRegistryGUID, Level: etw.LevelVerbose,
			Keywords: etw.KeywordRegistry,
			EventIDs: []uint16{etw.EvRegCreateKey, etw.EvRegOpenKey, etw.EvRegCloseKey,
				etw.EvRegDeleteKey, etw.EvRegSetValueKey, etw.EvRegDeleteValueKey},
			Gate: func(id uint16) bool {
				switch id {
				case etw.EvRegCreateKey, etw.EvRegOpenKey, etw.EvRegCloseKey:
					return opens.allow(trackType)
				case etw.EvRegSetValueKey:
					return changes.allow(events.RegistrySet)
				case etw.EvRegDeleteKey, etw.EvRegDeleteValueKey:
					return changes.allow(events.RegistryDelete)
				}
				return true
			}})
	}
	if cfg.Wants(events.DNSQuery) {
		dns := newDecodeGate(maxDNSDecodes, budget, shed)
		out = append(out, etw.Provider{Name: "DNS-Client", GUID: etw.DNSClientGUID, Level: etw.LevelVerbose,
			EventIDs: []uint16{etw.EvDNSQueryCompleted}, Gate: func(uint16) bool { return dns.allow(events.DNSQuery) }})
	}
	return out
}

func (s *winSensor) Run(ctx context.Context, emit Emitter) error {
	auxCtx, stopAux := context.WithCancel(ctx)
	var aux sync.WaitGroup
	defer func() { stopAux(); aux.Wait() }()
	s.startAux(auxCtx, &aux, emit)

	records := make(chan *etw.Record, recordQueue)
	var sess *etw.Session
	sess, err := etw.NewSession(etwSessionName, providers(s.cfg, s.budgetOK, s.shed), func(r *etw.Record) {
		select {
		case records <- r:
		default:
			sess.MarkLost()
		}
	})
	if err != nil {
		s.rt.Logger().Printf("telemetry: ETW unavailable, falling back to process polling: %v", err)
		return s.runPoll(ctx, emit, fmt.Sprintf("ETW unavailable (%v); polling the process list, no connect/DNS/file/registry events", err))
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
	regTick := time.NewTicker(500 * time.Millisecond)
	defer regTick.Stop()
	// Summaries of de-duplicated connects and lookups whose window closed
	// (SR2-06: counts are emitted, never held until the key recurs).
	flushTick := time.NewTicker(dedupFlushEvery)
	defer flushTick.Stop()
	flushDedup := func() {
		now := time.Now()
		for _, d := range []*dedup{s.netDedup, s.dnsDedup} {
			for _, e := range d.flush(now) {
				emit(e)
			}
		}
	}
	releaseKeys := func(all bool) {
		for _, e := range s.keys.release(all) {
			emit(e)
		}
	}
	var lastLost, lastGated uint64
	var lastKernel uint32
	for {
		select {
		case <-ctx.Done():
			_ = sess.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
			releaseKeys(true)
			flushDedup()
			return nil
		case err := <-done:
			_ = sess.Close()
			releaseKeys(true)
			if err == nil {
				err = errors.New("ETW session ended")
			}
			return err
		case r := <-records:
			s.handle(r, emit)
		case <-regTick.C:
			releaseKeys(false)
		case <-flushTick.C:
			flushDedup()
		case <-tick.C:
			st := base
			lost, kl, gated := sess.Lost(), sess.KernelLost(), sess.Gated()
			if lost != lastLost || kl != lastKernel {
				st.Degraded = true
				msg := fmt.Sprintf("events lost (consumer %d, ETW buffers %d)", lost-lastLost, kl-lastKernel)
				if st.Detail != "" {
					msg = st.Detail + "; " + msg
				}
				st.Detail = msg
			}
			if gated != lastGated {
				// Sampling of writes/registry opens is by design; it is
				// reported but does not make the sensor degraded.
				msg := fmt.Sprintf("high-volume file/registry events sampled (%d skipped)", gated-lastGated)
				if st.Detail != "" {
					msg = st.Detail + "; " + msg
				}
				st.Detail = msg
			}
			lastLost, lastKernel, lastGated = lost, kl, gated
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
			if out, ok := s.netDedup.observe(netDedupKey(e), r.Time, e); ok {
				emit(out)
			}
		}
	case etw.KernelFileGUID:
		s.handleFile(r, emit)
	case etw.KernelRegistryGUID:
		s.handleRegistry(r, emit)
	case etw.DNSClientGUID:
		if e, ok := mapDNS(r); ok {
			e.Process = s.actor(r.PID)
			if out, ok := s.dnsDedup.observe(dnsDedupKey(r.PID, e), r.Time, e); ok {
				emit(out)
			}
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

// mapRegistry maps a registry change. resolve turns the event's KeyObject
// and KeyName into the full path (keyTracker.resolve); nil uses KeyName.
// With resolve set, a record with an empty KeyName and an unknown
// KeyObject is still mapped, with an empty Registry.Key: keyTracker.route
// holds it until the key's open arrives (records are reordered across CPU
// buffers) and names it then, or by its KeyObject after keyHold. Without
// resolve, or without a KeyObject, such a record is not mapped.
func mapRegistry(r *etw.Record, resolve func(obj uint64, name string) (string, bool)) (events.Event, bool) {
	name := propStr(r.Props, "KeyName")
	if name == "" {
		name = propStr(r.Props, "RelativeName")
	}
	key, resolved := name, isAbsRegistry(name)
	if resolve != nil {
		key, resolved = resolve(propU64(r.Props, "KeyObject"), name)
	}
	key = registryHive(key)
	if key == "" && (resolve == nil || propU64(r.Props, "KeyObject") == 0) {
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
		Raw: map[string]interface{}{"sensor": "etw", "etw_event_id": r.EventID, "status": r.Props["Status"],
			"key_resolved": resolved}}, true
}

// handleFile maps Kernel-File events: name tracking (10/11), writes (16)
// and create/delete/rename (30/26/27).
func (s *winSensor) handleFile(r *etw.Record, emit Emitter) {
	key := propU64(r.Props, "FileKey")
	switch r.EventID {
	case etw.EvFileNameCreate:
		s.files.named(key, s.dev.ToDOS(propStr(r.Props, "FileName")))
		return
	case etw.EvFileNameDelete:
		s.files.deleted(key)
		return
	case etw.EvFileWrite:
		if r.PID == s.self || !s.cfg.Wants(events.FileModify) {
			return
		}
		path, ok := s.files.modified(key, r.Time)
		if !ok {
			return
		}
		emit(events.Event{Type: events.FileModify, OccurredAt: r.Time, File: &events.File{Path: path},
			Process: s.actor(r.PID), Raw: map[string]interface{}{"sensor": "etw", "dedup_window_s": 60}})
		return
	}
	var oldPath string
	if r.EventID == etw.EvFileRenamePath {
		// Track the rename even for the agent's own files.
		oldPath = s.files.renamed(key, s.dev.ToDOS(propStr(r.Props, "FilePath")))
	}
	if r.PID == s.self {
		return // the agent's own state and FIM files
	}
	if e, ok := mapFile(r, s.dev.ToDOS); ok {
		e.Process = s.actor(r.PID)
		if oldPath != "" {
			e.File.OldPath = oldPath
		}
		emit(e)
	}
}

// handleRegistry tracks key handles (1/2/13) and maps changes (3/5/6).
func (s *winSensor) handleRegistry(r *etw.Record, emit Emitter) {
	switch r.EventID {
	case etw.EvRegCreateKey, etw.EvRegOpenKey:
		if propU64(r.Props, "Status") == 0 {
			s.keys.opened(propU64(r.Props, "KeyObject"), propU64(r.Props, "BaseObject"),
				propStr(r.Props, "BaseName"), propStr(r.Props, "RelativeName"))
		}
		return
	case etw.EvRegCloseKey:
		s.keys.closed(propU64(r.Props, "KeyObject"))
		return
	}
	if r.PID == s.self {
		return
	}
	if e, ok := mapRegistry(r, s.keys.resolve); ok {
		e.Process = s.actor(r.PID)
		// Not resolved yet: the open that names the key may still be in
		// another CPU's ETW buffer (trackers.go). Held events are emitted
		// from Run's registry tick, resolved or as they are.
		if e, now := s.keys.route(propU64(r.Props, "KeyObject"), e); now {
			emit(e)
		}
	}
	if r.EventID == etw.EvRegDeleteKey {
		s.keys.closed(propU64(r.Props, "KeyObject"))
	}
}

// startAux starts the non-ETW pollers (listeners, sessions) when wanted.
func (s *winSensor) startAux(ctx context.Context, wg *sync.WaitGroup, emit Emitter) {
	every := time.Duration(s.cfg.PollIntervalSeconds) * time.Second
	if every < minAuxPoll {
		every = minAuxPoll
	}
	if s.cfg.Wants(events.NetListen) {
		wg.Add(1)
		go func() { defer wg.Done(); s.pollListeners(ctx, every, emit) }()
	}
	if s.cfg.Wants(events.Logon) || s.cfg.Wants(events.Logoff) {
		wg.Add(1)
		go func() { defer wg.Done(); s.runLogons(ctx, wg, every, emit) }()
	}
}

// runLogons picks the logon source (see the file comment) and runs it.
// The WTS poller is started on wg when the Security log cannot carry
// successful logons, and also if the subscription fails later.
func (s *winSensor) runLogons(ctx context.Context, wg *sync.WaitGroup, every time.Duration, emit Emitter) {
	var wtsOnce sync.Once
	startWTS := func() {
		wtsOnce.Do(func() {
			wg.Add(1)
			go func() { defer wg.Done(); s.pollSessions(ctx, every, emit) }()
		})
	}
	sub, err := etw.SubscribeSecurityLogons()
	if err != nil {
		s.setLogonSource("wts (Security log unreadable: " + err.Error() + ")")
		startWTS()
		return
	}
	defer sub.Close()
	audit, aerr := etw.QueryLogonAudit()
	full := aerr == nil && audit.LogonSuccess
	switch {
	case full:
		s.setLogonSource("security-log")
	case aerr != nil:
		s.setLogonSource("wts, failed logons from the Security log (audit policy unreadable: " + aerr.Error() + ")")
		startWTS()
	default:
		s.setLogonSource("wts, failed logons from the Security log (\"Audit Logon\" success auditing is off)")
		startWTS()
	}
	m := newSecLogonMapper(full)
	// Failed-logon and network-logon summaries (SR2-06) are flushed on
	// their own ticker: a burst that stops is still counted.
	flushCtx, stopFlush := context.WithCancel(ctx)
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		t := time.NewTicker(dedupFlushEvery)
		defer t.Stop()
		for {
			select {
			case <-flushCtx.Done():
				return
			case <-t.C:
				for _, e := range m.Flush(time.Now().UTC()) {
					if s.cfg.Wants(e.Type) {
						emit(e)
					}
				}
			}
		}
	}()
	defer func() { stopFlush(); <-flushed }()
	err = sub.Run(ctx, func(x string) {
		se, perr := etw.ParseSecEvent(x)
		if perr != nil {
			return
		}
		e, ok := m.Map(se, time.Now().UTC())
		if !ok || !s.cfg.Wants(e.Type) {
			return
		}
		emit(e)
	})
	if err != nil && ctx.Err() == nil {
		s.rt.Logger().Printf("telemetry: Security log subscription ended: %v; falling back to WTS sessions", err)
		s.setLogonSource("wts (Security log subscription failed: " + err.Error() + ")")
		startWTS()
	}
}

func (s *winSensor) pollListeners(ctx context.Context, every time.Duration, emit Emitter) {
	var tr etw.ListenerTracker
	t := time.NewTicker(every)
	defer t.Stop()
	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if !s.rt.Budget().Allow() {
				continue
			}
		}
		ls, err := etw.Listeners()
		if err != nil {
			s.rt.Logger().Printf("telemetry: listener tables: %v", err)
			continue
		}
		now := time.Now().UTC()
		for _, l := range tr.Update(ls) {
			if l.PID == s.self {
				continue
			}
			p := s.lookup(l.PID)
			if p.path == "" {
				p.path, _ = etw.ImagePath(l.PID)
				if p.name == "" {
					p.name = baseName(p.path)
				}
			}
			emit(events.Event{Type: events.NetListen, OccurredAt: now,
				Network: &events.Network{Protocol: l.Proto, Direction: "inbound", SrcIP: l.Addr.String(), SrcPort: int(l.Port)},
				Process: &events.Process{PID: int64(l.PID), Name: p.name, Path: p.path},
				Raw:     map[string]interface{}{"sensor": "iphlpapi"}})
		}
	}
}

func (s *winSensor) pollSessions(ctx context.Context, every time.Duration, emit Emitter) {
	var tr etw.SessionTracker
	t := time.NewTicker(every)
	defer t.Stop()
	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
		ss, err := etw.Sessions()
		if err != nil {
			s.rt.Logger().Printf("telemetry: sessions: %v", err)
			continue
		}
		now := time.Now().UTC()
		on, off := tr.Update(ss)
		for _, x := range on {
			emit(sessionEvent(events.Logon, x, now))
		}
		for _, x := range off {
			emit(sessionEvent(events.Logoff, x, now))
		}
	}
}

// sessionEvent builds a logon/logoff event from a WTS session.
func sessionEvent(t events.Type, x etw.WTSSession, now time.Time) events.Event {
	kind := "local"
	if x.Client != "" || strings.HasPrefix(strings.ToUpper(x.Station), "RDP-") {
		kind = "remote"
	}
	e := events.Event{Type: t, OccurredAt: now, User: x.Account(),
		Raw: map[string]interface{}{"sensor": "wts", "session_id": x.ID, "station": x.Station,
			"state": etw.StateName(x.State), "logon_type": kind}}
	if x.Client != "" {
		e.Network = &events.Network{SrcIP: x.Client, Direction: "inbound"}
		e.Raw["remote_host"] = x.Client
	}
	return e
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
	if s.cfg.Wants(events.NetListen) || s.cfg.Wants(events.Logon) || s.cfg.Wants(events.Logoff) {
		why += "; logon and listen events still reported"
	}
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
