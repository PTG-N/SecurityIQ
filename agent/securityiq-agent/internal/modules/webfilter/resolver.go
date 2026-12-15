package webfilter

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// maxInFlight bounds concurrent queries (UDP and TCP together).
const maxInFlight = 256

// outcome describes one answered query, for events and health.
type outcome struct {
	name     string
	qtype    uint16
	rcode    int
	blocked  bool
	verdict  verdict
	safe     string // safe-search target, when rewritten
	upstream error  // every upstream failed
	client   netip.AddrPort
	tcp      bool
}

// resolver serves DNS on loopback and forwards to the upstreams.
type resolver struct {
	cfg     atomic.Pointer[compiled]
	eng     atomic.Pointer[engine]
	report  func(outcome)
	sem     chan struct{}
	mu      sync.Mutex
	udp     net.PacketConn
	tcp     net.Listener
	closing atomic.Bool
}

func newResolver(report func(outcome)) *resolver {
	return &resolver{report: report, sem: make(chan struct{}, maxInFlight)}
}

func (r *resolver) start(addr string) error {
	var pc net.PacketConn
	var tl net.Listener
	var err error
	// The same port for UDP and TCP. With port 0 (tests) the UDP port is
	// chosen first and its TCP twin may be taken: try another.
	for attempt := 0; attempt < 20; attempt++ {
		if pc, err = net.ListenPacket("udp", addr); err != nil {
			return err
		}
		if tl, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
		if !strings.HasSuffix(addr, ":0") {
			return err
		}
	}
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.udp, r.tcp = pc, tl
	r.mu.Unlock()
	r.closing.Store(false)
	go r.serveUDP(pc)
	go r.serveTCP(tl)
	return nil
}

func (r *resolver) addr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.udp == nil {
		return ""
	}
	return r.udp.LocalAddr().String()
}

func (r *resolver) stop() {
	r.closing.Store(true)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.udp != nil {
		r.udp.Close()
		r.tcp.Close()
		r.udp, r.tcp = nil, nil
	}
}

func (r *resolver) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if r.closing.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		select {
		case r.sem <- struct{}{}:
		default:
			continue // overloaded: drop; the client retries
		}
		go func() {
			defer func() { <-r.sem }()
			if out := r.handle(msg, false, addrPort(from)); out != nil {
				_, _ = pc.WriteTo(out, from)
			}
		}()
	}
}

func addrPort(a net.Addr) netip.AddrPort {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap
	}
	return netip.AddrPort{}
}

func (r *resolver) serveTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			for {
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				msg, err := readTCPMsg(c)
				if err != nil {
					return
				}
				r.sem <- struct{}{}
				out := r.handle(msg, true, addrPort(c.RemoteAddr()))
				<-r.sem
				if out == nil || writeTCPMsg(c, out) != nil {
					return
				}
			}
		}(c)
	}
}

func readTCPMsg(c io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	m := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, m)
	return m, err
}

func writeTCPMsg(c io.Writer, m []byte) error {
	if len(m) > 65535 {
		return errors.New("DNS message too large for TCP")
	}
	_, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...))
	return err
}

// handle answers one query.
func (r *resolver) handle(m []byte, tcp bool, client netip.AddrPort) []byte {
	cfg, eng := r.cfg.Load(), r.eng.Load()
	if cfg == nil || eng == nil {
		return nil
	}
	h, err := readHeader(m)
	if err != nil || h.isResponse() {
		return nil
	}
	q, err := readQuestion(m)
	if err != nil {
		return formErr(m)
	}
	o := outcome{name: q.name, qtype: q.qtype, client: client, tcp: tcp}
	defer func() { r.report(o) }()
	v := verdict{}
	if q.name != "" {
		v = eng.decide(q.name)
	}
	o.verdict = v
	if v.block {
		o.blocked = true
		return blockAnswer(m, q, cfg.v4, cfg.v6, cfg.ttl)
	}
	if !v.allow && eng.safe && q.class == classIN {
		if target := safeSearchTarget(q.name); target != "" {
			o.safe = target
			out, err := r.safeSearch(cfg, m, q, target, tcp)
			if err != nil {
				o.upstream, o.rcode = err, rcodeServFail
				return errorAnswer(m, q, rcodeServFail)
			}
			return out
		}
	}
	resp, err := r.exchange(cfg, m, q, tcp)
	if err != nil {
		o.upstream, o.rcode = err, rcodeServFail
		return errorAnswer(m, q, rcodeServFail)
	}
	rh, _ := readHeader(resp)
	o.rcode = rh.rcode()
	if !v.allow {
		// CNAME cloaking: an allowed name whose chain reaches a blocked one.
		if rrs, err := readAnswers(resp); err == nil {
			for _, rr := range rrs {
				if rr.rtype != typeCNAME || rr.cname == "" {
					continue
				}
				if cv := eng.decide(rr.cname); cv.block {
					cv.reason = ReasonCNAME
					cv.match = rr.cname
					o.verdict, o.blocked = cv, true
					return blockAnswer(m, q, cfg.v4, cfg.v6, cfg.ttl)
				}
			}
		}
	}
	return resp
}

// safeSearch answers name with a CNAME to target plus the target's
// addresses from the upstream (A and AAAA; other types get the CNAME only).
func (r *resolver) safeSearch(cfg *compiled, m []byte, q question, target string, tcp bool) ([]byte, error) {
	cname := writeName(nil, target)
	if q.qtype != typeA && q.qtype != typeAAAA {
		return appendRR(reply(m, q, rcodeOK, 1), typeCNAME, 300, cname), nil
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	sub := buildQuery(binary.BigEndian.Uint16(idb[:]), target, q.qtype)
	sq, _ := readQuestion(sub)
	resp, err := r.exchange(cfg, sub, sq, tcp)
	if err != nil {
		return nil, err
	}
	rrs, err := readAnswers(resp)
	if err != nil {
		return nil, err
	}
	var addrs []record
	for _, rr := range rrs {
		if rr.rtype == q.qtype {
			addrs = append(addrs, rr)
		}
	}
	out := appendRR(reply(m, q, rcodeOK, uint16(1+len(addrs))), typeCNAME, 300, cname)
	for _, rr := range addrs {
		out = appendNamedRR(out, target, rr.rtype, rr.ttl, rr.data)
	}
	return out, nil
}

// exchange sends m to each upstream in turn and returns the first answer
// that matches the query (id and question). A truncated UDP answer is
// returned as is: the client retries over TCP.
func (r *resolver) exchange(cfg *compiled, m []byte, q question, tcp bool) ([]byte, error) {
	var errs []error
	for _, up := range cfg.upstreams {
		resp, err := exchangeOne(hostPort(up), m, tcp, cfg.timeout)
		if err == nil {
			if rq, qerr := readQuestion(resp); qerr != nil || rq.name != q.name || rq.qtype != q.qtype ||
				binary.BigEndian.Uint16(resp) != binary.BigEndian.Uint16(m) {
				err = errors.New("answer does not match the query")
			}
		}
		if err == nil {
			return resp, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", up, err))
	}
	if len(errs) == 0 {
		return nil, errors.New("no upstream resolvers")
	}
	return nil, errors.Join(errs...)
}

func exchangeOne(addr string, m []byte, tcp bool, timeout time.Duration) ([]byte, error) {
	network := "udp"
	if tcp {
		network = "tcp"
	}
	c, err := net.DialTimeout(network, addr, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if tcp {
		if err := writeTCPMsg(c, m); err != nil {
			return nil, err
		}
		return readTCPMsg(c)
	}
	if _, err := c.Write(m); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= headerLen && binary.BigEndian.Uint16(buf) == binary.BigEndian.Uint16(m) {
			return append([]byte(nil), buf[:n]...), nil
		}
		// A stray datagram with another id: keep waiting until the deadline.
	}
}
