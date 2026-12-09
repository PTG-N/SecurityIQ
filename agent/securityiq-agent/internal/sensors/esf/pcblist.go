package esf

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// The net.inet.tcp.pcblist_n and net.inet.udp.pcblist_n sysctls (what
// netstat(1) reads) return one record stream per protocol. The format comes
// from XNU bsd/netinet/in_pcblist.c get_pcblist_n() and, for the Skywalk
// user-space stack, bsd/net/ntstat.c nstat_userland_list_snapshot():
//
//	struct xinpgen                 (header, xig_len = 24)
//	per socket, each part padded to 8 bytes (ROUNDUP64):
//	    struct xinpcb_n     XSO_INPCB   addresses, ports, inp_gencnt
//	    struct xsocket_n    XSO_SOCKET  so_uid, so_last_pid, so_e_pid
//	    struct xsockbuf_n   XSO_RCVBUF
//	    struct xsockbuf_n   XSO_SNDBUF
//	    struct xsockstat_n  XSO_STATS
//	    struct xtcpcb_n     XSO_TCPCB   t_state (TCP only)
//	struct xinpgen                 (trailer)
//
// Every part starts with { u_int32_t len; u_int32_t kind; }, so the parser
// walks the stream by those two words, exactly as netstat does, and reads
// only the parts it needs. The structures are declared between
// "#pragma pack(4)" and "#pragma pack()" in in_pcb.h, socketvar.h and
// tcp_var.h: 64-bit members are 4-byte aligned, there are no pointers or
// longs, so the layout is the same on darwin/amd64 and darwin/arm64.
// pcblist_layout_test.go re-derives every offset from a field-by-field
// mirror of those headers.
const (
	xinpgenSize   = 24  // sizeof(struct xinpgen)
	xinpcbNSize   = 104 // sizeof(struct xinpcb_n)
	xsocketNSize  = 104 // sizeof(struct xsocket_n)
	xtcpcbNMinLen = 40  // xtcpcb_n up to and including t_state

	xsoSocket = 0x001 // XSO_SOCKET
	xsoInpcb  = 0x010 // XSO_INPCB
	xsoTcpcb  = 0x020 // XSO_TCPCB

	// struct xinpcb_n
	offInpFport   = 16 // inp_fport, network byte order
	offInpLport   = 18 // inp_lport, network byte order
	offInpGencnt  = 28 // inp_gencnt (u_int64_t)
	offInpVflag   = 44 // inp_vflag
	offInpFaddr   = 48 // inp_dependfaddr: in6_addr, or in_addr_4in6 (IPv4 in the last 4 bytes)
	offInpLaddr   = 64 // inp_dependladdr
	inAddr4in6Pad = 12 // in_addr_4in6.ia46_pad32[3]

	// struct xsocket_n
	offSoUID     = 64 // so_uid
	offSoLastPID = 68 // so_last_pid
	offSoEPID    = 72 // so_e_pid

	// struct xtcpcb_n
	offTState = 36 // t_state

	inpIPv4 = 0x1 // INP_IPV4
	inpIPv6 = 0x2 // INP_IPV6

	// MaxSockets bounds what one read contributes (memory budget).
	MaxSockets = 65536
)

// TCP states (<netinet/tcp_fsm.h>).
const (
	TCPClosed      = 0
	TCPListen      = 1
	TCPSynSent     = 2
	TCPEstablished = 4
	TCPTimeWait    = 10
)

var tcpStateNames = [...]string{"CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED",
	"CLOSE_WAIT", "FIN_WAIT_1", "CLOSING", "LAST_ACK", "FIN_WAIT_2", "TIME_WAIT"}

// TCPStateName names a TCP state; UDP sockets (state -1) have none.
func TCPStateName(s int) string {
	if s >= 0 && s < len(tcpStateNames) {
		return tcpStateNames[s]
	}
	if s < 0 {
		return ""
	}
	return fmt.Sprintf("STATE_%d", s)
}

// Socket is one Internet socket from a pcblist_n stream.
type Socket struct {
	Proto  string // "tcp" or "udp"
	Family string // "ipv4", "ipv6" or "ipv4+ipv6" (dual-stack IPv6 socket)
	Local  netip.AddrPort
	Remote netip.AddrPort
	State  int // TCP state; -1 for UDP
	// PID is so_last_pid: the last process that did a socket operation.
	// EPID is so_e_pid: the process the socket works for when another
	// process (nsurlsessiond, a Network Extension) opened it on its behalf.
	PID, EPID int64
	UID       int64
	// Gen is inp_gencnt, unique per kernel socket for the boot. It is 0 for
	// flows of the Skywalk user-space stack.
	Gen uint64
}

// ParsePcblistN decodes a net.inet.{tcp,udp}.pcblist_n buffer. proto is
// "tcp" or "udp" and says whether an xtcpcb_n completes each socket. A part
// whose length differs from the layout this parser knows is an error, not
// a guess: a new macOS that changed the structures must be noticed.
func ParsePcblistN(b []byte, proto string) ([]Socket, error) {
	if proto != "tcp" && proto != "udp" {
		return nil, fmt.Errorf("pcblist_n: unknown protocol %q", proto)
	}
	if len(b) == 0 {
		return nil, nil
	}
	le := binary.LittleEndian
	if len(b) < xinpgenSize {
		return nil, fmt.Errorf("pcblist_n: %d bytes, shorter than xinpgen", len(b))
	}
	if l := le.Uint32(b); l != xinpgenSize {
		return nil, fmt.Errorf("pcblist_n: xinpgen is %d bytes, parser knows %d", l, xinpgenSize)
	}
	need := xsoInpcb | xsoSocket
	if proto == "tcp" {
		need |= xsoTcpcb
	}
	var (
		out  []Socket
		cur  Socket
		have int
	)
	off := roundup8(xinpgenSize)
	for off+8 <= len(b) {
		l, kind := int(le.Uint32(b[off:])), le.Uint32(b[off+4:])
		if l <= xinpgenSize {
			break // the trailing xinpgen: end of the list
		}
		if off+l > len(b) {
			return out, fmt.Errorf("pcblist_n: part of kind %#x at offset %d runs past the end (%d+%d > %d)", kind, off, off, l, len(b))
		}
		r := b[off : off+l]
		switch kind {
		case xsoInpcb:
			if l != xinpcbNSize {
				return out, fmt.Errorf("pcblist_n: xinpcb_n is %d bytes, parser knows %d", l, xinpcbNSize)
			}
			cur, have = Socket{Proto: proto, State: -1}, xsoInpcb // a new socket starts here
			parseInpcbN(r, &cur)
		case xsoSocket:
			if l != xsocketNSize {
				return out, fmt.Errorf("pcblist_n: xsocket_n is %d bytes, parser knows %d", l, xsocketNSize)
			}
			if have&xsoInpcb != 0 {
				cur.UID = int64(le.Uint32(r[offSoUID:]))
				cur.PID = int64(int32(le.Uint32(r[offSoLastPID:])))
				cur.EPID = int64(int32(le.Uint32(r[offSoEPID:])))
				have |= xsoSocket
			}
		case xsoTcpcb:
			if l < xtcpcbNMinLen {
				return out, fmt.Errorf("pcblist_n: xtcpcb_n is %d bytes, need at least %d", l, xtcpcbNMinLen)
			}
			if have&xsoInpcb != 0 {
				cur.State = int(int32(le.Uint32(r[offTState:])))
				have |= xsoTcpcb
			}
		}
		if have == need {
			if cur.Local.IsValid() {
				out = append(out, cur)
				if len(out) >= MaxSockets {
					return out, nil
				}
			}
			have = 0
		}
		off += roundup8(l)
	}
	return out, nil
}

func parseInpcbN(r []byte, s *Socket) {
	le := binary.LittleEndian
	be := binary.BigEndian
	fport, lport := be.Uint16(r[offInpFport:]), be.Uint16(r[offInpLport:])
	s.Gen = le.Uint64(r[offInpGencnt:])
	v := r[offInpVflag]
	var la, fa netip.Addr
	switch {
	case v&inpIPv6 != 0:
		la = netip.AddrFrom16([16]byte(r[offInpLaddr : offInpLaddr+16])).Unmap()
		fa = netip.AddrFrom16([16]byte(r[offInpFaddr : offInpFaddr+16])).Unmap()
		s.Family = "ipv6"
		if v&inpIPv4 != 0 {
			s.Family = "ipv4+ipv6"
		}
	case v&inpIPv4 != 0:
		la = netip.AddrFrom4([4]byte(r[offInpLaddr+inAddr4in6Pad : offInpLaddr+16]))
		fa = netip.AddrFrom4([4]byte(r[offInpFaddr+inAddr4in6Pad : offInpFaddr+16]))
		s.Family = "ipv4"
	default:
		return // no address family: Local stays invalid and the socket is skipped
	}
	s.Local = netip.AddrPortFrom(la, lport)
	s.Remote = netip.AddrPortFrom(fa, fport)
}

func roundup8(n int) int { return (n + 7) &^ 7 }
