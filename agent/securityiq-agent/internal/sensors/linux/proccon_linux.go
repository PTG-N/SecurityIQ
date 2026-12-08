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
)

// ProcEvent is one decoded connector message.
type ProcEvent struct {
	Kind       ProcEventKind
	PID        int64 // thread id
	TGID       int64 // process id
	ExitCode   uint32
	ExitSignal uint32
}

// procConnector is an open, subscribed proc connector socket.
type procConnector struct {
	f *os.File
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
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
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
	return &procConnector{f: os.NewFile(uintptr(fd), "proc-connector")}, nil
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

// Read blocks for the next datagram and decodes every event in it.
func (p *procConnector) Read(buf []byte, out []ProcEvent) ([]ProcEvent, error) {
	n, err := p.f.Read(buf)
	if err != nil {
		if errors.Is(err, syscall.ENOBUFS) {
			return append(out, ProcEvent{Kind: ProcLost}), nil
		}
		return out, err
	}
	return decodeProcEvents(buf[:n], out), nil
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
