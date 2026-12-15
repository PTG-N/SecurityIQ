//go:build linux

package firewall

import (
	"context"
	"encoding/binary"
	"fmt"
	"syscall"
	"time"
)

const netlinkNetfilter = 12 // NETLINK_NETFILTER

// runNflog binds NFLOG group and calls fn for every logged packet of ours
// until ctx ends. 128 bytes of each packet are copied (headers only); the
// kernel's per-rule rate limit bounds the volume.
func runNflog(ctx context.Context, group uint16, fn func(blockEvent)) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return fmt.Errorf("nflog socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("nflog bind: %w", err)
	}
	tv := syscall.Timeval{Sec: 1}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("nflog timeout: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 256<<10)
	buf := make([]byte, 64<<10)
	request := func(seq uint32, attrs []byte) error {
		msg := nflogConfigMsg(seq, syscall.AF_UNSPEC, group, attrs)
		if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
			return err
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				if err == syscall.EAGAIN || err == syscall.EINTR {
					continue
				}
				return err
			}
			if code, ok := nlAckError(buf[:n], seq); ok {
				if code != 0 {
					return syscall.Errno(-code)
				}
				return nil
			}
		}
		return fmt.Errorf("no acknowledgement")
	}
	if err := request(1, nlAttr(nil, nfulaCfgCmd, []byte{nfulnlCfgCmdBind})); err != nil {
		return fmt.Errorf("nflog bind group %d: %w", group, err)
	}
	defer func() { _ = request(3, nlAttr(nil, nfulaCfgCmd, []byte{nfulnlCfgCmdUnbind})) }()
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode[0:4], 128)
	mode[4] = nfulnlCopyPacket
	if err := request(2, nlAttr(nil, nfulaCfgMode, mode)); err != nil {
		return fmt.Errorf("nflog copy mode: %w", err)
	}
	for ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				continue
			}
			if err == syscall.ENOBUFS {
				continue // the kernel dropped messages; keep reading
			}
			return fmt.Errorf("nflog read: %w", err)
		}
		for _, ev := range parseNflog(buf[:n]) {
			fn(ev)
		}
	}
	return nil
}
