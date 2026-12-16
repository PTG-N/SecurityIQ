//go:build linux || darwin

package experience

import (
	"context"
	"net"
	"os"
	"time"
)

// ping sends count ICMP echoes to ip over a raw socket (the agent runs as
// root on Linux and macOS), one at a time, each waiting up to timeout. ok
// is false when no raw socket could be opened (not measured, not "lost").
func ping(ctx context.Context, ip net.IP, count int, timeout time.Duration) (pingStats, bool) {
	var st pingStats
	c, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return st, false
	}
	defer c.Close()
	id := uint16(os.Getpid() & 0xffff)
	dst := &net.IPAddr{IP: ip}
	buf := make([]byte, 1500)
	for seq := 1; seq <= count && ctx.Err() == nil; seq++ {
		st.Sent++
		start := time.Now()
		if _, err := c.WriteTo(icmpEcho(id, uint16(seq)), dst); err != nil {
			continue
		}
		deadline := start.Add(timeout)
		_ = c.SetReadDeadline(deadline)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				break
			}
			if a, ok := from.(*net.IPAddr); ok && a.IP.Equal(ip) && isEchoReply(buf[:n], id, uint16(seq)) {
				st.Received++
				st.SumMs += ms(time.Since(start))
				break
			}
		}
	}
	return st, true
}
