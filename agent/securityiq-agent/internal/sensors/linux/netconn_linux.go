//go:build linux

package linux

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Socket is one row of /proc/net/{tcp,tcp6,udp,udp6}.
type Socket struct {
	Proto  string // tcp | udp
	Local  netip.AddrPort
	Remote netip.AddrPort
	State  uint8
	UID    int64
	Inode  uint64

	// From inet_diag only: the kernel's socket id, for SOCK_DESTROY.
	family uint8
	diagID [48]byte
}

const (
	tcpEstablished = 0x01
	tcpListen      = 0x0A
	udpUnconnected = 0x07 // TCP_CLOSE: a bound, unconnected UDP socket
)

// parseProcNet reads one /proc/net table. Malformed lines are skipped.
func parseProcNet(r io.Reader, proto string) ([]Socket, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 512), 4096)
	var out []Socket
	first := true
	for sc.Scan() {
		if first { // header
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		local, err1 := parseHexAddrPort(f[1])
		remote, err2 := parseHexAddrPort(f[2])
		state, err3 := strconv.ParseUint(f[3], 16, 8)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		uid, _ := strconv.ParseInt(f[7], 10, 64)
		inode, _ := strconv.ParseUint(f[9], 10, 64)
		out = append(out, Socket{Proto: proto, Local: local, Remote: remote, State: uint8(state), UID: uid, Inode: inode})
	}
	return out, sc.Err()
}

// parseHexAddrPort decodes "0100007F:0016" or the 32-hex-digit IPv6 form.
// The kernel prints the address as host-order 32-bit words.
func parseHexAddrPort(s string) (netip.AddrPort, error) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, errors.New("no port")
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, errors.New("bad address")
	}
	if hostLittleEndian() {
		for i := 0; i < len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}

func hostLittleEndian() bool {
	return binary.NativeEndian.Uint16([]byte{1, 0}) == 1
}

// listening reports whether a socket accepts traffic rather than being one
// end of a flow: a TCP listener, or a bound UDP socket with no peer.
func (sk Socket) listening() bool {
	if sk.Proto == "tcp" {
		return sk.State == tcpListen
	}
	return !sk.Remote.Addr().IsValid() || (sk.Remote.Addr().IsUnspecified() && sk.Remote.Port() == 0)
}

// ReadSockets reads all four tables. A missing table (IPv6 disabled) is not
// an error.
func ReadSockets() ([]Socket, error) {
	var all []Socket
	var firstErr error
	for _, t := range []struct{ file, proto string }{
		{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"},
	} {
		f, err := os.Open(procRoot + "/net/" + t.file)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		socks, err := parseProcNet(f, t.proto)
		f.Close()
		if err != nil && firstErr == nil {
			firstErr = err
		}
		all = append(all, socks...)
	}
	return all, firstErr
}

// socketOwners maps socket inodes to pids by walking /proc/<pid>/fd. Only
// inodes in want are resolved; the walk stops once all are found, or when
// allow (checked every 32 processes) says the budget is spent. complete is
// false when the walk stopped early.
func socketOwners(want map[uint64]bool, allow func() bool) (out map[uint64]int64, complete bool) {
	out = map[uint64]int64{}
	if len(want) == 0 {
		return out, true
	}
	pids, err := ListPIDs()
	if err != nil {
		return out, false
	}
	for i, pid := range pids {
		if allow != nil && i > 0 && i%32 == 0 && !allow() {
			return out, false
		}
		dir := procPath(pid, "fd")
		d, err := os.Open(dir)
		if err != nil {
			continue
		}
		names, _ := d.Readdirnames(-1)
		d.Close()
		for _, n := range names {
			link, err := os.Readlink(dir + "/" + n)
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(link[len("socket:["):], "]"), 10, 64)
			if err == nil && want[ino] {
				if _, done := out[ino]; !done {
					out[ino] = pid
					if len(out) == len(want) {
						return out, true
					}
				}
			}
		}
	}
	return out, true
}

// NetworkConfig tunes the network sensor.
type NetworkConfig struct {
	PollInterval time.Duration // default 10s
	// IncludeLoopback reports connections between loopback addresses.
	IncludeLoopback bool
	// ProcNetOnly skips NETLINK_SOCK_DIAG (tests, locked-down hosts).
	ProcNetOnly bool
}

// NetworkSensor reports new listening sockets and new established
// connections, each once for its lifetime.
type NetworkSensor struct {
	cfg  NetworkConfig
	em   *emitter
	st   status
	seen map[sockKey]bool
	// unowned holds flows seen with inode 0: an accepted connection still
	// in the listen queue has no file yet. They are reported once they get
	// one, or on their second sighting.
	unowned map[sockKey]bool

	mu     sync.Mutex
	source string // sourceSockDiag or sourceProcNet, after the first poll
}

type sockKey struct {
	proto         string
	local, remote netip.AddrPort
}

// NewNetworkSensor builds a network sensor.
func NewNetworkSensor(sink Sink, moduleName string, cfg NetworkConfig) *NetworkSensor {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 10 * time.Second
	}
	return &NetworkSensor{cfg: cfg, em: newEmitter(sink, moduleName), seen: map[sockKey]bool{}, unowned: map[sockKey]bool{}}
}

// Health reports the sensor's state.
func (s *NetworkSensor) Health() module.Health { return s.st.get() }

// Source is "sock_diag" or "proc_net" (the last poll's main source).
func (s *NetworkSensor) Source() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.source
}

// snapshot reads every socket table, preferring inet_diag.
func (s *NetworkSensor) snapshot() ([]Socket, error) {
	if s.cfg.ProcNetOnly {
		s.setSource(sourceProcNet, "polling /proc/net by configuration every "+s.cfg.PollInterval.String())
		return ReadSockets()
	}
	socks, fallbacks, err := ReadSocketsDiag()
	switch {
	case len(fallbacks) == 0:
		s.setSource(sourceSockDiag, "NETLINK_SOCK_DIAG snapshot every "+s.cfg.PollInterval.String())
	case len(fallbacks) == 4:
		s.setSource(sourceProcNet, "NETLINK_SOCK_DIAG unavailable; polling /proc/net every "+s.cfg.PollInterval.String())
	default:
		s.setSource(sourceSockDiag, "NETLINK_SOCK_DIAG snapshot every "+s.cfg.PollInterval.String()+
			"; /proc/net for "+strings.Join(fallbacks, ", "))
	}
	return socks, err
}

func (s *NetworkSensor) setSource(src, detail string) {
	s.mu.Lock()
	s.source = src
	s.mu.Unlock()
	s.st.set(module.Healthy, detail)
}

// Run blocks until ctx is cancelled. The first pass reports what is already
// open, so the server sees the starting state.
func (s *NetworkSensor) Run(ctx context.Context) error {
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

// Poll does one pass; exported for tests and on-demand refresh.
func (s *NetworkSensor) Poll() {
	socks, err := s.snapshot()
	if err != nil && len(socks) == 0 {
		s.st.set(module.Failed, "read sockets: "+err.Error())
		return
	}
	listenPorts := map[string]bool{}
	for _, sk := range socks {
		if sk.Proto == "tcp" && sk.State == tcpListen {
			listenPorts["tcp/"+strconv.Itoa(int(sk.Local.Port()))] = true
		}
	}
	current := make(map[sockKey]bool, len(socks))
	unowned := map[sockKey]bool{}
	var fresh []Socket
	for _, sk := range socks {
		if !s.interesting(sk) {
			continue
		}
		k := sockKey{sk.Proto, sk.Local, sk.Remote}
		if s.seen[k] {
			current[k] = true
			continue
		}
		if sk.Inode == 0 && !s.unowned[k] {
			unowned[k] = true
			continue
		}
		current[k] = true
		fresh = append(fresh, sk)
	}
	s.unowned = unowned
	s.seen = current
	if len(fresh) == 0 {
		return
	}
	want := map[uint64]bool{}
	for _, sk := range fresh {
		if sk.Inode != 0 {
			want[sk.Inode] = true
		}
	}
	owners, complete := socketOwners(want, s.em.allow)
	infos := map[int64]ProcInfo{}
	for _, sk := range fresh {
		ev := s.em.base(events.NetConnect, events.SevInfo)
		n := &events.Network{
			Protocol: sk.Proto,
			SrcIP:    sk.Local.Addr().String(), SrcPort: int(sk.Local.Port()),
		}
		if sk.listening() {
			ev.Type = events.NetListen
			n.Direction = "inbound"
		} else {
			n.DstIP, n.DstPort = sk.Remote.Addr().String(), int(sk.Remote.Port())
			n.Direction = "outbound"
			if listenPorts[sk.Proto+"/"+strconv.Itoa(int(sk.Local.Port()))] {
				n.Direction = "inbound"
				// For inbound flows the remote end is the source.
				n.SrcIP, n.SrcPort, n.DstIP, n.DstPort = n.DstIP, n.DstPort, n.SrcIP, n.SrcPort
			}
		}
		ev.Network = n
		raw := map[string]interface{}{"sensor": s.Source(), "state": strconv.FormatUint(uint64(sk.State), 16), "inode": sk.Inode}
		if pid, ok := owners[sk.Inode]; ok {
			info, cached := infos[pid]
			if !cached {
				info, _ = ReadProc(pid)
				infos[pid] = info
			}
			ev.Process = &events.Process{PID: pid, PPID: info.PPID, Name: info.Name, Path: info.Exe, CmdLine: info.CmdLine}
		} else if !complete {
			raw["owner_skipped"] = "over budget"
		}
		ev.User = passwd.Name(sk.UID)
		ev.Raw = raw
		s.em.emit(ev)
	}
}

func (s *NetworkSensor) interesting(sk Socket) bool {
	switch {
	case sk.Proto == "tcp" && sk.State != tcpEstablished && sk.State != tcpListen:
		return false
	case sk.Proto == "udp" && sk.State != udpUnconnected && sk.State != tcpEstablished:
		return false
	}
	if !s.cfg.IncludeLoopback && !sk.listening() && sk.Local.Addr().IsLoopback() && sk.Remote.Addr().IsLoopback() {
		return false
	}
	return true
}
