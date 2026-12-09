package esf

import (
	"strconv"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// NetObservation is one socket reported for the first time.
type NetObservation struct {
	Socket
	Listen  bool // a listening TCP socket or an unconnected bound UDP socket
	Inbound bool // a connection accepted on a local listening port
	// Snapshot marks sockets that were already open at the first read, so
	// the server sees the starting state.
	Snapshot bool
}

type netKey struct {
	proto         string
	local, remote string
	gen           uint64
}

// NetTracker diffs successive socket lists and reports each listener and
// each connection once for its lifetime. inp_gencnt is unique per kernel
// socket, so a socket closed and a new one on the same ports are told apart.
type NetTracker struct {
	// IncludeLoopback reports connections whose both ends are loopback.
	// Loopback listeners are always reported.
	IncludeLoopback bool

	seen   map[netKey]struct{}
	primed bool
}

// Update takes complete TCP and UDP lists and returns what is new.
func (t *NetTracker) Update(tcp, udp []Socket) []NetObservation {
	listening := map[string]bool{}
	for _, list := range [][]Socket{tcp, udp} {
		for _, s := range list {
			if isListener(s) {
				listening[s.Proto+"/"+strconv.Itoa(int(s.Local.Port()))] = true
			}
		}
	}
	cur := make(map[netKey]struct{}, len(t.seen))
	var out []NetObservation
	for _, list := range [][]Socket{tcp, udp} {
		for _, s := range list {
			if !t.interesting(s) {
				continue
			}
			k := netKey{s.Proto, s.Local.String(), s.Remote.String(), s.Gen}
			if _, dup := cur[k]; dup {
				continue
			}
			if len(cur) >= MaxSockets {
				break
			}
			cur[k] = struct{}{}
			if _, old := t.seen[k]; old {
				continue
			}
			o := NetObservation{Socket: s, Listen: isListener(s), Snapshot: !t.primed}
			if !o.Listen {
				o.Inbound = listening[s.Proto+"/"+strconv.Itoa(int(s.Local.Port()))]
			}
			out = append(out, o)
		}
	}
	t.seen, t.primed = cur, true
	return out
}

func isListener(s Socket) bool {
	if s.Local.Port() == 0 {
		return false
	}
	if s.Proto == "tcp" {
		return s.State == TCPListen
	}
	return s.Remote.Port() == 0
}

// interesting keeps listeners and connections. A TCP connection counts from
// SYN_SENT (an attempt, which matters even when it fails) through
// TIME_WAIT, so a short connection such as one curl request is still seen
// for about 30 s after it closed.
func (t *NetTracker) interesting(s Socket) bool {
	if isListener(s) {
		return true
	}
	if s.Local.Port() == 0 || s.Remote.Port() == 0 {
		return false
	}
	if s.Proto == "tcp" && (s.State < TCPSynSent || s.State > TCPTimeWait) {
		return false
	}
	if !t.IncludeLoopback && s.Local.Addr().IsLoopback() && s.Remote.Addr().IsLoopback() {
		return false
	}
	return true
}

// NetEvent builds network_listen / network_connect in the shape the Linux
// sensor uses: for a listener the local end is the source; for an inbound
// connection the remote end is the source. proc is the owning process when
// it could be read (nil otherwise); its command line is redacted here.
func NetEvent(o NetObservation, proc *ProcInfo, user string, now time.Time) events.Event {
	ev := events.Event{Type: events.NetConnect, Severity: events.SevInfo, OccurredAt: now.UTC()}
	n := &events.Network{
		Protocol: o.Proto,
		SrcIP:    o.Local.Addr().String(), SrcPort: int(o.Local.Port()),
	}
	if o.Listen {
		ev.Type = events.NetListen
		n.Direction = "inbound"
	} else {
		n.DstIP, n.DstPort = o.Remote.Addr().String(), int(o.Remote.Port())
		n.Direction = "outbound"
		if o.Inbound {
			n.Direction = "inbound"
			n.SrcIP, n.SrcPort, n.DstIP, n.DstPort = n.DstIP, n.DstPort, n.SrcIP, n.SrcPort
		}
	}
	ev.Network = n
	raw := map[string]interface{}{"sensor": "pcblist_n", "family": o.Family}
	if st := TCPStateName(o.State); st != "" {
		raw["state"] = st
	}
	if o.Gen == 0 {
		raw["stack"] = "userland" // Skywalk user-space flow, no kernel socket
	}
	if o.Snapshot {
		raw["snapshot"] = true
	}
	if o.PID > 0 {
		raw["last_pid"] = o.PID
		p := &events.Process{PID: o.PID}
		if proc != nil && proc.PID == o.PID {
			p.PPID, p.Name, p.Path = proc.PPID, proc.Name, proc.Exe
			p.CmdLine = events.RedactCommandLine(proc.CmdLine())
			p.StartTime = proc.Start
		}
		ev.Process = p
	}
	if o.EPID > 0 && o.EPID != o.PID {
		raw["effective_pid"] = o.EPID // the app a delegating daemon works for
	}
	raw["uid"] = o.UID
	ev.User = user
	ev.Raw = raw
	return ev
}
