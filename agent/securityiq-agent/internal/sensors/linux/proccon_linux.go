//go:build linux

package linux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"
)

// Netlink proc connector constants (linux/connector.h, linux/cn_proc.h).
const (
	netlinkConnector  = 11 // NETLINK_CONNECTOR
	cnIdxProc         = 1  // CN_IDX_PROC
	cnValProc         = 1  // CN_VAL_PROC
	procCnMcastListen = 1  // PROC_CN_MCAST_LISTEN
	procCnMcastIgnore = 2  // PROC_CN_MCAST_IGNORE

	procEventFork = 0x00000001
	procEventExec = 0x00000002
	procEventExit = 0x80000000

	nlmsgHdrLen = 16
	cnMsgLen    = 20 // cb_id(8) + seq(4) + ack(4) + len(2) + flags(2)
	procEvHdr   = 16 // what(4) + cpu(4) + timestamp_ns(8)
)

// ProcEventKind is what the connector reported.
type ProcEventKind int

const (
	ProcExec ProcEventKind = iota + 1
	ProcExit
	// ProcLost means the kernel dropped messages (ENOBUFS); the caller should
	// rescan /proc to resynchronise.
	ProcLost
	// ProcFork is a new process (not a new thread): PID/TGID are the child,
	// ParentTGID the parent. It lets a short-lived child that is gone before
	// /proc can be read still carry its parent.
	ProcFork
)

// ProcEvent is one decoded connector message.
type ProcEvent struct {
	Kind       ProcEventKind
	PID        int64 // thread id
	TGID       int64 // process id
	ExitCode   uint32
	ExitSignal uint32
	ParentTGID int64 // ProcFork only
}

// procConnRcvBuf is the requested receive buffer; tests shrink it to
// provoke ENOBUFS. The kernel caps it at net.core.rmem_max.
var procConnRcvBuf = 4 << 20

// procConnector is an open, subscribed proc connector socket.
type procConnector struct {
	f  *os.File
	rc syscall.RawConn
	// foreign counts datagrams not sent by the kernel (nl_pid != 0). They
	// are dropped: only the kernel may describe processes to us.
	foreign uint64
}

// openProcConnector subscribes to process events. It needs CAP_NET_ADMIN and
// the initial network namespace; any failure is returned so the caller can
// fall back to polling.
func openProcConnector() (*procConnector, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, netlinkConnector)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	// A larger receive buffer rides out exec storms (package builds, CI).
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, procConnRcvBuf)
	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: cnIdxProc}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	if err := syscall.Sendto(fd, subscribeMsg(procCnMcastListen), 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("netlink subscribe: %w", err)
	}
	// os.NewFile registers a non-blocking fd with the runtime poller, so a
	// blocked Read returns as soon as Close is called.
	f := os.NewFile(uintptr(fd), "proc-connector")
	rc, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("netlink raw conn: %w", err)
	}
	return &procConnector{f: f, rc: rc}, nil
}

func subscribeMsg(op uint32) []byte {
	ne := binary.NativeEndian
	b := make([]byte, nlmsgHdrLen+cnMsgLen+4)
	ne.PutUint32(b[0:], uint32(len(b)))       // nlmsg_len
	ne.PutUint16(b[4:], syscall.NLMSG_DONE)   // nlmsg_type
	ne.PutUint16(b[6:], 0)                    // nlmsg_flags
	ne.PutUint32(b[8:], 0)                    // nlmsg_seq
	ne.PutUint32(b[12:], uint32(os.Getpid())) // nlmsg_pid
	c := b[nlmsgHdrLen:]
	ne.PutUint32(c[0:], cnIdxProc)
	ne.PutUint32(c[4:], cnValProc)
	ne.PutUint16(c[16:], 4) // len of payload
	ne.PutUint32(c[cnMsgLen:], op)
	return b
}

// Read blocks for the next datagram and decodes every event in it. A
// datagram from anyone but the kernel is dropped and counted. ENOBUFS (the
// kernel dropped messages because our receive buffer was full) becomes a
// ProcLost event so the caller resynchronises from /proc.
func (p *procConnector) Read(buf []byte, out []ProcEvent) ([]ProcEvent, error) {
	for {
		var (
			n    int
			from syscall.Sockaddr
			rerr error
		)
		err := p.rc.Read(func(fd uintptr) bool {
			n, from, rerr = syscall.Recvfrom(int(fd), buf, 0)
			return rerr != syscall.EAGAIN && rerr != syscall.EWOULDBLOCK
		})
		if err == nil {
			err = rerr
		}
		if err != nil {
			if errors.Is(err, syscall.ENOBUFS) {
				return append(out, ProcEvent{Kind: ProcLost}), nil
			}
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return out, err
		}
		if !fromKernel(from) {
			p.foreign++
			continue
		}
		return decodeProcEvents(buf[:n], out), nil
	}
}

// Foreign is the number of datagrams dropped because the kernel did not
// send them. Only the reading goroutine may call it.
func (p *procConnector) Foreign() uint64 { return p.foreign }

func fromKernel(sa syscall.Sockaddr) bool {
	nl, ok := sa.(*syscall.SockaddrNetlink)
	return ok && nl.Pid == 0
}

func (p *procConnector) Close() error {
	return p.f.Close()
}

// decodeProcEvents parses netlink messages carrying cn_msg/proc_event. It is
// pure, so it is unit-tested with synthetic datagrams.
func decodeProcEvents(b []byte, out []ProcEvent) []ProcEvent {
	ne := binary.NativeEndian
	for len(b) >= nlmsgHdrLen {
		l := int(ne.Uint32(b[0:]))
		typ := ne.Uint16(b[4:])
		if l < nlmsgHdrLen || l > len(b) {
			return out
		}
		msg := b[nlmsgHdrLen:l]
		if typ == syscall.NLMSG_OVERRUN {
			out = append(out, ProcEvent{Kind: ProcLost})
		}
		if typ == syscall.NLMSG_DONE && len(msg) >= cnMsgLen+procEvHdr &&
			ne.Uint32(msg[0:]) == cnIdxProc && ne.Uint32(msg[4:]) == cnValProc {
			ev := msg[cnMsgLen:]
			what := ne.Uint32(ev[0:])
			data := ev[procEvHdr:]
			switch what {
			case procEventExec:
				if len(data) >= 8 {
					out = append(out, ProcEvent{Kind: ProcExec,
						PID: int64(int32(ne.Uint32(data[0:]))), TGID: int64(int32(ne.Uint32(data[4:])))})
				}
			case procEventFork:
				// parent_pid, parent_tgid, child_pid, child_tgid
				if len(data) >= 16 {
					child, childTGID := int64(int32(ne.Uint32(data[8:]))), int64(int32(ne.Uint32(data[12:])))
					if child == childTGID { // a new thread is not a new process
						out = append(out, ProcEvent{Kind: ProcFork, PID: child, TGID: childTGID,
							ParentTGID: int64(int32(ne.Uint32(data[4:])))})
					}
				}
			case procEventExit:
				if len(data) >= 16 {
					out = append(out, ProcEvent{Kind: ProcExit,
						PID: int64(int32(ne.Uint32(data[0:]))), TGID: int64(int32(ne.Uint32(data[4:]))),
						ExitCode: ne.Uint32(data[8:]), ExitSignal: ne.Uint32(data[12:])})
				}
			}
		}
		// Messages are NLMSG_ALIGN'ed to 4 bytes.
		adv := (l + 3) &^ 3
		if adv > len(b) {
			return out
		}
		b = b[adv:]
	}
	return out
}
