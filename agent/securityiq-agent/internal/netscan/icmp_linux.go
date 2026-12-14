//go:build linux

package netscan

import (
	"net/netip"
	"syscall"
	"time"
)

// Unprivileged ICMP echo through a Linux "ping socket" (SOCK_DGRAM,
// IPPROTO_ICMP). It needs no raw socket and no capability, only the
// scanner's group inside net.ipv4.ping_group_range. Without it the scanner
// discovers hosts with TCP only.

func icmpAvailable() bool {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err != nil {
		return false
	}
	syscall.Close(fd)
	return true
}

// icmpEcho sends one echo request and waits for the reply.
func icmpEcho(addr netip.Addr, timeout time.Duration) bool {
	if !addr.Is4() {
		return false
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	tv := syscall.NsecToTimeval(int64(timeout))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return false
	}
	// Type 8 (echo), code 0, checksum, id (the kernel sets it), seq 1, payload.
	pkt := []byte{8, 0, 0, 0, 0, 0, 0, 1, 's', 'i', 'q', '-', 's', 'c', 'a', 'n'}
	sum := icmpChecksum(pkt)
	pkt[2], pkt[3] = byte(sum>>8), byte(sum)
	if err := syscall.Sendto(fd, pkt, 0, &syscall.SockaddrInet4{Addr: addr.As4()}); err != nil {
		return false
	}
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 512)
	for time.Now().Before(deadline) {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return false
		}
		sa, ok := from.(*syscall.SockaddrInet4)
		if ok && netip.AddrFrom4(sa.Addr) == addr && n >= 8 && buf[0] == 0 {
			return true
		}
	}
	return false
}
