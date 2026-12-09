package etw

// Listening sockets for network_listen events (OS-neutral half).
//
// Windows has no ETW event for "socket started listening" in the
// manifest-based Kernel-Network provider, so the sensor polls the owner
// tables of iphlpapi.dll (GetExtendedTcpTable with
// TCP_TABLE_OWNER_PID_LISTENER, GetExtendedUdpTable with
// UDP_TABLE_OWNER_PID; nettable_windows.go) and diffs them here. Both work
// without administrator rights. The parsers below take the raw table bytes,
// so they are unit-tested on every OS.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
)

// Listener is one listening TCP socket or bound UDP socket.
type Listener struct {
	Proto string // "tcp" | "udp"
	Addr  netip.Addr
	Port  uint16
	PID   uint32
}

// Row sizes of the owner-PID tables (iprtrmib.h / tcpmib.h / udpmib.h).
// All fields are DWORDs or byte arrays, so the sizes are the same on
// 32- and 64-bit Windows.
const (
	tcp4RowSize = 24 // MIB_TCPROW_OWNER_PID: state, laddr, lport, raddr, rport, pid
	tcp6RowSize = 56 // MIB_TCP6ROW_OWNER_PID: laddr[16], lscope, lport, raddr[16], rscope, rport, state, pid
	udp4RowSize = 12 // MIB_UDPROW_OWNER_PID: laddr, lport, pid
	udp6RowSize = 28 // MIB_UDP6ROW_OWNER_PID: laddr[16], lscope, lport, pid

	mibTCPStateListen = 2
)

// portOf reads a port stored in network byte order in the low 16 bits of a
// DWORD (dwLocalPort).
func portOf(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }

func rows(b []byte, rowSize int) (int, error) {
	if len(b) < 4 {
		return 0, fmt.Errorf("table too short (%d bytes)", len(b))
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n < 0 || n > (len(b)-4)/rowSize {
		return 0, fmt.Errorf("table claims %d rows of %d bytes in %d bytes", n, rowSize, len(b))
	}
	return n, nil
}

// ParseTCP4Listeners parses a MIB_TCPTABLE_OWNER_PID buffer, keeping rows in
// the LISTEN state.
func ParseTCP4Listeners(b []byte) ([]Listener, error) {
	n, err := rows(b, tcp4RowSize)
	if err != nil {
		return nil, err
	}
	var out []Listener
	for i := 0; i < n; i++ {
		r := b[4+i*tcp4RowSize:]
		if binary.LittleEndian.Uint32(r) != mibTCPStateListen {
			continue
		}
		out = append(out, Listener{Proto: "tcp", Addr: netip.AddrFrom4([4]byte(r[4:8])), Port: portOf(r[8:]),
			PID: binary.LittleEndian.Uint32(r[20:])})
	}
	return out, nil
}

// ParseTCP6Listeners parses a MIB_TCP6TABLE_OWNER_PID buffer.
func ParseTCP6Listeners(b []byte) ([]Listener, error) {
	n, err := rows(b, tcp6RowSize)
	if err != nil {
		return nil, err
	}
	var out []Listener
	for i := 0; i < n; i++ {
		r := b[4+i*tcp6RowSize:]
		if binary.LittleEndian.Uint32(r[48:]) != mibTCPStateListen {
			continue
		}
		out = append(out, Listener{Proto: "tcp", Addr: netip.AddrFrom16([16]byte(r[0:16])).Unmap(), Port: portOf(r[20:]),
			PID: binary.LittleEndian.Uint32(r[52:])})
	}
	return out, nil
}

// ParseUDP4 parses a MIB_UDPTABLE_OWNER_PID buffer (every bound socket).
func ParseUDP4(b []byte) ([]Listener, error) {
	n, err := rows(b, udp4RowSize)
	if err != nil {
		return nil, err
	}
	out := make([]Listener, 0, n)
	for i := 0; i < n; i++ {
		r := b[4+i*udp4RowSize:]
		out = append(out, Listener{Proto: "udp", Addr: netip.AddrFrom4([4]byte(r[0:4])), Port: portOf(r[4:]),
			PID: binary.LittleEndian.Uint32(r[8:])})
	}
	return out, nil
}

// ParseUDP6 parses a MIB_UDP6TABLE_OWNER_PID buffer.
func ParseUDP6(b []byte) ([]Listener, error) {
	n, err := rows(b, udp6RowSize)
	if err != nil {
		return nil, err
	}
	out := make([]Listener, 0, n)
	for i := 0; i < n; i++ {
		r := b[4+i*udp6RowSize:]
		out = append(out, Listener{Proto: "udp", Addr: netip.AddrFrom16([16]byte(r[0:16])).Unmap(), Port: portOf(r[20:]),
			PID: binary.LittleEndian.Uint32(r[24:])})
	}
	return out, nil
}

// ListenerTracker diffs successive listener snapshots.
//
//   - The first snapshot is the baseline: nothing is reported for sockets
//     that were already open when the sensor started.
//   - A new TCP listener is reported at once.
//   - A UDP socket is reported only once it has survived one full poll
//     interval: clients bind short-lived UDP sockets (DNS lookups, QUIC)
//     all the time, and reporting each as a "listen" would drown the
//     events that matter.
//   - A socket that closes and reopens is reported again.
type ListenerTracker struct {
	seen     map[Listener]bool // reported, or baseline
	pending  map[Listener]bool // UDP seen once, not yet reported
	baseline bool
}

// Update takes the current snapshot and returns the listeners to report,
// sorted for stable output.
func (t *ListenerTracker) Update(cur []Listener) []Listener {
	now := make(map[Listener]bool, len(cur))
	for _, l := range cur {
		now[l] = true
	}
	if !t.baseline {
		t.baseline = true
		t.seen, t.pending = now, map[Listener]bool{}
		return nil
	}
	var out []Listener
	nextSeen := make(map[Listener]bool, len(now))
	nextPending := map[Listener]bool{}
	for l := range now {
		switch {
		case t.seen[l]:
			nextSeen[l] = true
		case l.Proto == "udp" && !t.pending[l]:
			nextPending[l] = true
		default:
			nextSeen[l] = true
			out = append(out, l)
		}
	}
	t.seen, t.pending = nextSeen, nextPending
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Addr != b.Addr {
			return a.Addr.Less(b.Addr)
		}
		return a.PID < b.PID
	})
	return out
}
