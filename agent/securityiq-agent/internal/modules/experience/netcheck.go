package experience

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// netInfo is what the collector knows about the device's network. It never
// carries an SSID, BSSID or MAC address (EXPERIENCE.md section 1.4).
type netInfo struct {
	Kind        string // wifi | wired | none | unknown
	Gateway     net.IP // IPv4 default gateway, nil when none
	WifiSignal  float64
	HasSignal   bool
	WifiRSSI    float64
	HasRSSI     bool
	LinkMbps    float64
	HasLink     bool
	DNSServers  []string // host:port
	Unavailable []string
}

// gatewaySubnet is the gateway's IPv4 /24, the network key of fleet views.
func gatewaySubnet(gw net.IP) string {
	v4 := gw.To4()
	if v4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
}

// dnsQuery builds one recursive A query for name (RFC 1035), in code.
func dnsQuery(id uint16, name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return nil, errors.New("bad name")
	}
	b := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)      // QDCOUNT
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, errors.New("bad label")
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, 0, 1, 0, 1) // root, type A, class IN
	return b, nil
}

// dnsAnswered reports whether resp answers query id (NOERROR or NXDOMAIN:
// both mean the server answered).
func dnsAnswered(resp []byte, id uint16) bool {
	if len(resp) < 12 || binary.BigEndian.Uint16(resp) != id || resp[2]&0x80 == 0 {
		return false
	}
	rcode := resp[3] & 0x0f
	return rcode == 0 || rcode == 3
}

// dnsTime sends one A query for name to server (host:port) and returns the
// round trip. ok is false when no answer came within timeout.
func dnsTime(ctx context.Context, server, name string, timeout time.Duration) (float64, bool) {
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	q, err := dnsQuery(id, name)
	if err != nil {
		return 0, false
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := c.Write(q); err != nil {
		return 0, false
	}
	buf := make([]byte, 1500)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return 0, false
		}
		if dnsAnswered(buf[:n], id) {
			return ms(time.Since(start)), true
		}
	}
}

// icmpEcho is an ICMP echo request (type 8) with id, seq and a fixed
// payload, checksum filled in.
func icmpEcho(id, seq uint16) []byte {
	b := []byte{8, 0, 0, 0, 0, 0, 0, 0, 'S', 'I', 'Q', 'D', 'E', 'M', '0', '1'}
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	binary.BigEndian.PutUint16(b[2:], icmpChecksum(b))
	return b
}

func icmpChecksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// isEchoReply reports whether b (an ICMP message without IP header) is the
// echo reply for id and seq.
func isEchoReply(b []byte, id, seq uint16) bool {
	return len(b) >= 8 && b[0] == 0 && b[1] == 0 &&
		binary.BigEndian.Uint16(b[4:]) == id && binary.BigEndian.Uint16(b[6:]) == seq
}

// pingStats is the outcome of a few echoes.
type pingStats struct {
	Sent, Received int
	SumMs          float64
}

func (p pingStats) avg() float64 {
	if p.Received == 0 {
		return 0
	}
	return p.SumMs / float64(p.Received)
}

func (p pingStats) lossPct() float64 {
	if p.Sent == 0 {
		return 0
	}
	return 100 * float64(p.Sent-p.Received) / float64(p.Sent)
}
