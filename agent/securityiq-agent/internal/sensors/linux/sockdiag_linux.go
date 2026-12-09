//go:build linux

package linux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"syscall"
)

// NETLINK_SOCK_DIAG (inet_diag) socket dumps, the interface ss(8) uses. One
// dump per (family, protocol) returns every socket in the requested states
// with its owner uid and inode, without the text formatting and parsing of
// /proc/net/*. It needs no privileges.
const (
	netlinkSockDiag  = 4  // NETLINK_SOCK_DIAG (formerly NETLINK_INET_DIAG)
	sockDiagByFamily = 20 // SOCK_DIAG_BY_FAMILY

	inetDiagReqV2Len = 56 // family, protocol, ext, pad, states, inet_diag_sockid(48)
	inetDiagMsgLen   = 72 // family, state, timer, retrans, sockid(48), expires, rqueue, wqueue, uid, inode
	inetDiagSockID   = 4  // offset of inet_diag_sockid in inet_diag_msg
	reqSockID        = 8  // offset of inet_diag_sockid in inet_diag_req_v2
)

// errDiagUnsupported means the kernel has no inet_diag handler for this
// family/protocol (for example udp_diag not built). The caller falls back to
// /proc/net for that table.
var errDiagUnsupported = errors.New("inet_diag: not supported for this protocol")

// diagStates are the socket states each dump asks for: TCP listeners and
// established flows; UDP sockets that are bound (TCP_CLOSE, 7) or connected
// (TCP_ESTABLISHED, 1).
func diagStates(proto uint8) uint32 {
	if proto == syscall.IPPROTO_UDP {
		return 1<<tcpEstablished | 1<<udpUnconnected
	}
	return 1<<tcpEstablished | 1<<tcpListen
}

// inetDiagRequest builds the SOCK_DIAG_BY_FAMILY dump request.
func inetDiagRequest(family, proto uint8, seq uint32) []byte {
	ne := binary.NativeEndian
	b := make([]byte, nlmsgHdrLen+inetDiagReqV2Len)
	ne.PutUint32(b[0:], uint32(len(b)))
	ne.PutUint16(b[4:], sockDiagByFamily)
	ne.PutUint16(b[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	ne.PutUint32(b[8:], seq)
	r := b[nlmsgHdrLen:]
	r[0], r[1] = family, proto
	ne.PutUint32(r[4:], diagStates(proto))
	// The socket id is zero: dump everything; cookie "no cookie" is ~0.
	ne.PutUint32(r[reqSockID+40:], ^uint32(0))
	ne.PutUint32(r[reqSockID+44:], ^uint32(0))
	return b
}

// parseInetDiag decodes the netlink messages of one dump datagram. done is
// true at NLMSG_DONE. It is pure, so it is tested with fixture bytes.
func parseInetDiag(b []byte, proto string, seq uint32, out []Socket) (socks []Socket, done bool, err error) {
	ne := binary.NativeEndian
	for len(b) >= nlmsgHdrLen {
		l := int(ne.Uint32(b[0:]))
		typ := ne.Uint16(b[4:])
		if l < nlmsgHdrLen || l > len(b) {
			return out, false, errors.New("inet_diag: truncated message")
		}
		if s := ne.Uint32(b[8:]); s != seq {
			// A reply to an earlier request on this socket; skip it.
			b = b[min((l+3)&^3, len(b)):]
			continue
		}
		msg := b[nlmsgHdrLen:l]
		switch typ {
		case syscall.NLMSG_DONE:
			return out, true, nil
		case syscall.NLMSG_ERROR:
			if len(msg) >= 4 {
				errno := syscall.Errno(-int32(ne.Uint32(msg[0:])))
				if errno == 0 {
					return out, true, nil
				}
				if errno == syscall.ENOENT || errno == syscall.EOPNOTSUPP || errno == syscall.EPROTONOSUPPORT || errno == syscall.EINVAL {
					return out, true, errDiagUnsupported
				}
				return out, true, fmt.Errorf("inet_diag: %w", errno)
			}
			return out, true, errors.New("inet_diag: short error message")
		case sockDiagByFamily:
			if sk, ok := decodeInetDiagMsg(msg, proto); ok {
				out = append(out, sk)
			}
		}
		adv := (l + 3) &^ 3
		if adv > len(b) {
			break
		}
		b = b[adv:]
	}
	return out, false, nil
}

func decodeInetDiagMsg(m []byte, proto string) (Socket, bool) {
	if len(m) < inetDiagMsgLen {
		return Socket{}, false
	}
	ne := binary.NativeEndian
	family, state := m[0], m[1]
	id := m[inetDiagSockID:]
	sport := binary.BigEndian.Uint16(id[0:])
	dport := binary.BigEndian.Uint16(id[2:])
	var src, dst netip.Addr
	switch family {
	case syscall.AF_INET:
		src = netip.AddrFrom4([4]byte(id[4:8]))
		dst = netip.AddrFrom4([4]byte(id[20:24]))
	case syscall.AF_INET6:
		src = netip.AddrFrom16([16]byte(id[4:20])).Unmap()
		dst = netip.AddrFrom16([16]byte(id[20:36])).Unmap()
	default:
		return Socket{}, false
	}
	sk := Socket{
		Proto:  proto,
		Local:  netip.AddrPortFrom(src, sport),
		Remote: netip.AddrPortFrom(dst, dport),
		State:  state,
		UID:    int64(ne.Uint32(m[64:])),
		Inode:  uint64(ne.Uint32(m[68:])),
		family: family,
	}
	copy(sk.diagID[:], id[:48])
	return sk, true
}

// diagDump runs one dump on a fresh socket. A socket per dump keeps the
// state trivial; the cost is four socket() calls per poll.
func diagDump(family, proto uint8, seq uint32) ([]Socket, error) {
	return diagDumpStates(family, proto, seq, diagStates(proto))
}

func diagDumpStates(family, proto uint8, seq uint32, states uint32) ([]Socket, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return nil, fmt.Errorf("sock_diag socket: %w", err)
	}
	defer syscall.Close(fd)
	// A stuck kernel reply must not hang the sensor.
	tv := syscall.Timeval{Sec: 5}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	req := inetDiagRequest(family, proto, seq)
	binary.NativeEndian.PutUint32(req[nlmsgHdrLen+4:], states)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("sock_diag send: %w", err)
	}
	name := "tcp"
	if proto == syscall.IPPROTO_UDP {
		name = "udp"
	}
	buf := make([]byte, 64<<10)
	var out []Socket
	for {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return out, fmt.Errorf("sock_diag recv: %w", err)
		}
		if !fromKernel(from) {
			continue
		}
		var done bool
		out, done, err = parseInetDiag(buf[:n], name, seq, out)
		if err != nil {
			return out, err
		}
		if done {
			return out, nil
		}
		if len(out) > maxDiagSockets {
			return out, fmt.Errorf("more than %d sockets; snapshot truncated", maxDiagSockets)
		}
	}
}

// maxDiagSockets bounds one snapshot's memory (about 100 bytes a socket).
const maxDiagSockets = 200000

// sockSource names where a snapshot came from, for health and raw_event.
const (
	sourceSockDiag = "sock_diag"
	sourceProcNet  = "proc_net"
)

// ReadSocketsDiag snapshots TCP and UDP, v4 and v6, through inet_diag. A
// table the kernel cannot dump (no udp_diag, IPv6 disabled) is read from
// /proc/net instead; fallbacks lists those tables.
func ReadSocketsDiag() (socks []Socket, fallbacks []string, err error) {
	var firstErr error
	seq := uint32(os.Getpid())
	for _, t := range []struct {
		family uint8
		proto  uint8
		file   string
		name   string
	}{
		{syscall.AF_INET, syscall.IPPROTO_TCP, "tcp", "tcp"},
		{syscall.AF_INET6, syscall.IPPROTO_TCP, "tcp6", "tcp"},
		{syscall.AF_INET, syscall.IPPROTO_UDP, "udp", "udp"},
		{syscall.AF_INET6, syscall.IPPROTO_UDP, "udp6", "udp"},
	} {
		seq++
		got, err := diagDump(t.family, t.proto, seq)
		if err == nil {
			socks = append(socks, got...)
			continue
		}
		fallbacks = append(fallbacks, t.file)
		got, perr := readProcNetTable(t.file, t.name)
		if perr != nil && !errors.Is(perr, os.ErrNotExist) && firstErr == nil {
			firstErr = fmt.Errorf("%v; /proc/net/%s: %v", err, t.file, perr)
		}
		socks = append(socks, got...)
	}
	return socks, fallbacks, firstErr
}

func readProcNetTable(file, proto string) ([]Socket, error) {
	f, err := os.Open(procRoot + "/net/" + file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseProcNet(f, proto)
}

// sockDestroy is SOCK_DESTROY: close one socket by its inet_diag id
// (CONFIG_INET_DIAG_DESTROY, CAP_NET_ADMIN).
const sockDestroy = 21

// ErrDestroyUnsupported means the kernel was built without
// CONFIG_INET_DIAG_DESTROY or the agent lacks CAP_NET_ADMIN.
var ErrDestroyUnsupported = errors.New("SOCK_DESTROY not supported (kernel without CONFIG_INET_DIAG_DESTROY, or no CAP_NET_ADMIN)")

// tcpActiveStates is every TCP state with a live peer: not LISTEN, CLOSE or
// TIME_WAIT (no socket left to close).
const tcpActiveStates = (1<<12 - 1) &^ (1<<tcpListen | 1<<udpUnconnected | 1<<6 | 1)

// DestroyTCP closes every open TCP connection (v4 and v6) for which keep
// returns false. The local program sees ECONNABORTED; no packet is sent.
// Isolation uses it so that a connection opened before ISOLATE_ENDPOINT
// fails at once instead of stalling until TCP gives up.
func DestroyTCP(keep func(local, remote netip.AddrPort) bool) (destroyed int, err error) {
	seq := uint32(os.Getpid()) << 8
	var firstErr error
	for _, fam := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		seq++
		socks, err := diagDumpStates(fam, syscall.IPPROTO_TCP, seq, tcpActiveStates)
		if err != nil {
			if !errors.Is(err, errDiagUnsupported) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, sk := range socks {
			if keep(sk.Local, sk.Remote) {
				continue
			}
			seq++
			switch err := destroyOne(sk, seq); {
			case err == nil:
				destroyed++
			case errors.Is(err, ErrDestroyUnsupported):
				return destroyed, err
			case errors.Is(err, syscall.ENOENT):
				// Closed meanwhile.
			default:
				if firstErr == nil {
					firstErr = err
				}
			}
		}
	}
	return destroyed, firstErr
}

func destroyOne(sk Socket, seq uint32) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	tv := syscall.Timeval{Sec: 5}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	ne := binary.NativeEndian
	b := make([]byte, nlmsgHdrLen+inetDiagReqV2Len)
	ne.PutUint32(b[0:], uint32(len(b)))
	ne.PutUint16(b[4:], sockDestroy)
	ne.PutUint16(b[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	ne.PutUint32(b[8:], seq)
	r := b[nlmsgHdrLen:]
	r[0], r[1] = sk.family, syscall.IPPROTO_TCP
	ne.PutUint32(r[4:], ^uint32(0))
	copy(r[reqSockID:], sk.diagID[:])
	if err := syscall.Sendto(fd, b, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		if !fromKernel(from) || n < nlmsgHdrLen+4 || ne.Uint32(buf[8:]) != seq {
			continue
		}
		if ne.Uint16(buf[4:]) != syscall.NLMSG_ERROR {
			return errors.New("sock_destroy: unexpected reply")
		}
		switch errno := syscall.Errno(-int32(ne.Uint32(buf[nlmsgHdrLen:]))); errno {
		case 0:
			return nil
		case syscall.EOPNOTSUPP, syscall.EPERM, syscall.EINVAL:
			return fmt.Errorf("%w: %v", ErrDestroyUnsupported, errno)
		default:
			return fmt.Errorf("sock_destroy: %w", errno)
		}
	}
}
