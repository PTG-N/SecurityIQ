package accessbroker

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Limits are the broker's internet-edge limits (docs/agent/ZTA-BROKER.md 4.4).
// Zero values take the defaults.
type Limits struct {
	// Per source IP, before the TLS handshake.
	PerIPConns         int     // concurrent connections (128)
	PerIPHandshakeRate float64 // new connections per second (20)
	PerIPBurst         int     // burst (60)
	// Global caps per listener.
	MaxDeviceConns    int // 10,000
	MaxConnectorConns int // 1,000
	// Per authenticated device.
	PerDeviceConns       int     // concurrent TLS connections (4)
	PerDeviceStreams     int     // HTTP/2 MAX_CONCURRENT_STREAMS per connection (256)
	PerDeviceStreamRate  float64 // new streams per second (50)
	PerDeviceStreamBurst int     // burst (200)
	// Per connector link: open streams before the next link is preferred (900).
	PerLinkStreams int
	// Timeouts.
	HandshakeTimeout       time.Duration // TLS handshake and request headers (10 s)
	IdleTimeout            time.Duration // idle device connection (5 min)
	ConnectorAnswerTimeout time.Duration // connector's answer to a stream (10 s)
}

func (l Limits) withDefaults() Limits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	deff := func(v *float64, d float64) {
		if *v <= 0 {
			*v = d
		}
	}
	defd := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.PerIPConns, 128)
	deff(&l.PerIPHandshakeRate, 20)
	def(&l.PerIPBurst, 60)
	def(&l.MaxDeviceConns, 10000)
	def(&l.MaxConnectorConns, 1000)
	def(&l.PerDeviceConns, 4)
	def(&l.PerDeviceStreams, 256)
	deff(&l.PerDeviceStreamRate, 50)
	def(&l.PerDeviceStreamBurst, 200)
	def(&l.PerLinkStreams, 900)
	defd(&l.HandshakeTimeout, 10*time.Second)
	defd(&l.IdleTimeout, 5*time.Minute)
	defd(&l.ConnectorAnswerTimeout, 10*time.Second)
	return l
}

// bucket is a token bucket.
type bucket struct {
	tokens float64
	last   time.Time
}

// buckets is a set of token buckets by key, pruned when idle.
type buckets struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	m     map[string]*bucket
	prune time.Time
}

func newBuckets(rate float64, burst int) *buckets {
	return &buckets{rate: rate, burst: float64(burst), m: map[string]*bucket{}}
}

func (b *buckets) allow(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Sub(b.prune) > time.Minute {
		for k, x := range b.m {
			if now.Sub(x.last) > 2*time.Minute {
				delete(b.m, k)
			}
		}
		b.prune = now
	}
	x := b.m[key]
	if x == nil {
		x = &bucket{tokens: b.burst, last: now}
		b.m[key] = x
	}
	x.tokens = min(b.burst, x.tokens+now.Sub(x.last).Seconds()*b.rate)
	x.last = now
	if x.tokens < 1 {
		return false
	}
	x.tokens--
	return true
}

// counter counts open things by key.
type counter struct {
	mu sync.Mutex
	m  map[string]int
}

func (c *counter) inc(key string, limit int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]int{}
	}
	if c.m[key] >= limit {
		return false
	}
	c.m[key]++
	return true
}

func (c *counter) dec(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[key] <= 1 {
		delete(c.m, key)
	} else {
		c.m[key]--
	}
}

// edgeListener applies the per-IP and global limits before any TLS work:
// over a limit, the TCP connection is closed at once.
type edgeListener struct {
	net.Listener
	max     int
	perIP   int
	rate    *buckets
	open    atomic.Int64
	ips     counter
	refused atomic.Int64
	now     func() time.Time
}

func newEdgeListener(l net.Listener, max, perIP int, rate float64, burst int, now func() time.Time) *edgeListener {
	return &edgeListener{Listener: l, max: max, perIP: perIP, rate: newBuckets(rate, burst), now: now}
}

func remoteIP(c net.Conn) string {
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return ap.Addr().Unmap().String()
	}
	h, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	return h
}

func (l *edgeListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := remoteIP(c)
		if l.open.Load() >= int64(l.max) || !l.rate.allow(ip, l.now()) || !l.ips.inc(ip, l.perIP) {
			l.refused.Add(1)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			c.Close()
			continue
		}
		l.open.Add(1)
		return &edgeConn{Conn: c, l: l, ip: ip}, nil
	}
}

// edgeConn releases its slots on Close and carries the authenticated
// device id once the handshake verified it (per-device connection cap).
type edgeConn struct {
	net.Conn
	l      *edgeListener
	ip     string
	once   sync.Once
	mu     sync.Mutex
	device string
	devCtr *counter
}

func (c *edgeConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.l.open.Add(-1)
		c.l.ips.dec(c.ip)
		c.mu.Lock()
		if c.device != "" && c.devCtr != nil {
			c.devCtr.dec(c.device)
		}
		c.mu.Unlock()
	})
	return err
}

// bindDevice counts this connection against the device's cap.
func (c *edgeConn) bindDevice(id string, ctr *counter, limit int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.device != "" {
		return c.device == id
	}
	if !ctr.inc(id, limit) {
		return false
	}
	c.device, c.devCtr = id, ctr
	return true
}
