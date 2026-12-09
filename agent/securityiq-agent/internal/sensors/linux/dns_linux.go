//go:build linux

package linux

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// DNS without packet capture. systemd-resolved (systemd 252 and later)
// publishes every query it completes on a root-only varlink socket, the one
// `resolvectl monitor` reads. Hosts that resolve through it (Ubuntu 22.10+,
// Fedora; Ubuntu 24.04 among our targets) get dns_query events from it.
// Hosts that do not (RHEL 9 by default, Ubuntu 22.04's systemd 249, static
// resolv.conf) get none: the agent opens no raw socket and loads no packet
// filter to see port 53, by design. Queries that bypass resolved (a program
// with its own resolver talking to a server directly, DoH) are not seen
// either, and the monitor does not say which process asked.

// DefaultResolvedMonitor is systemd-resolved's monitor socket.
const DefaultResolvedMonitor = "/run/systemd/resolve/io.systemd.Resolve.Monitor"

const (
	varlinkSubscribe = `{"method":"io.systemd.Resolve.Monitor.SubscribeQueryResults","more":true}`
	maxVarlinkMsg    = 1 << 20 // one reply; larger is a protocol error
	maxDNSAnswers    = 16
)

// DNSConfig tunes the DNS sensor.
type DNSConfig struct {
	// SocketPath defaults to DefaultResolvedMonitor.
	SocketPath string
	// RetryInterval reconnects after the socket vanished or failed. Default
	// 60s.
	RetryInterval time.Duration
}

// DNSSensor turns systemd-resolved query results into dns_query events.
type DNSSensor struct {
	cfg DNSConfig
	em  *emitter
	st  status

	mu        sync.Mutex
	connected bool
	overflow  uint64 // results dropped over budget
}

// NewDNSSensor builds a DNS sensor.
func NewDNSSensor(sink Sink, moduleName string, cfg DNSConfig) *DNSSensor {
	if cfg.SocketPath == "" {
		cfg.SocketPath = DefaultResolvedMonitor
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = time.Minute
	}
	return &DNSSensor{cfg: cfg, em: newEmitter(sink, moduleName)}
}

// Health reports the sensor's state. A host without the resolved monitor is
// Disabled, not Degraded: DNS telemetry is not available there, and nothing
// is failing.
func (s *DNSSensor) Health() module.Health { return s.st.get() }

// Mode is "resolved-varlink" while subscribed, "" otherwise.
func (s *DNSSensor) Mode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connected {
		return "resolved-varlink"
	}
	return ""
}

func (s *DNSSensor) setConnected(c bool) {
	s.mu.Lock()
	s.connected = c
	s.mu.Unlock()
}

// Run subscribes, and resubscribes after failures, until ctx ends.
func (s *DNSSensor) Run(ctx context.Context) error {
	for {
		err := s.session(ctx)
		s.setConnected(false)
		if ctx.Err() != nil {
			return nil
		}
		switch {
		case errors.Is(err, os.ErrNotExist) || errors.Is(err, errNoSocket):
			s.st.set(module.Disabled, "systemd-resolved monitor ("+s.cfg.SocketPath+") not present; no dns_query events on this host (no packet capture by design)")
		case err != nil:
			s.st.set(module.Degraded, "resolved monitor: "+err.Error()+"; retrying every "+s.cfg.RetryInterval.String())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(s.cfg.RetryInterval):
		}
	}
}

var errNoSocket = errors.New("no such socket")

func (s *DNSSensor) session(ctx context.Context) error {
	if fi, err := os.Stat(s.cfg.SocketPath); err != nil {
		return err
	} else if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a socket", s.cfg.SocketPath)
	}
	var d net.Dialer
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	c, err := d.DialContext(dctx, "unix", s.cfg.SocketPath)
	cancel()
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return errNoSocket // stale socket file: resolved is not running
		}
		return err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	defer c.Close()
	if _, err := c.Write(append([]byte(varlinkSubscribe), 0)); err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	r := bufio.NewReaderSize(c, 64<<10)
	for {
		msg, err := readVarlink(r)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, io.EOF) {
				return errors.New("resolved closed the subscription")
			}
			return err
		}
		reply, err := parseVarlinkReply(msg)
		if err != nil {
			return err
		}
		if reply.Error != "" {
			return fmt.Errorf("varlink error %s", reply.Error)
		}
		s.setConnected(true)
		s.st.set(module.Healthy, "systemd-resolved query monitor")
		if ev, ok := s.event(reply.Parameters); ok {
			if s.em.allow() {
				s.em.emit(ev)
			} else {
				s.mu.Lock()
				s.overflow++
				s.mu.Unlock()
			}
		}
		if !reply.Continues {
			return errors.New("resolved ended the subscription")
		}
	}
}

// readVarlink reads one NUL-terminated message, refusing oversized ones.
func readVarlink(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice(0)
		buf = append(buf, chunk...)
		if len(buf) > maxVarlinkMsg {
			return nil, fmt.Errorf("varlink message larger than %d bytes", maxVarlinkMsg)
		}
		if err == nil {
			return buf[:len(buf)-1], nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

type varlinkReply struct {
	Parameters resolvedResult `json:"parameters"`
	Continues  bool           `json:"continues"`
	Error      string         `json:"error"`
}

type resolvedKey struct {
	Class int    `json:"class"`
	Type  int    `json:"type"`
	Name  string `json:"name"`
}

type resolvedResult struct {
	Ready              bool          `json:"ready"`
	State              string        `json:"state"`
	Rcode              *int          `json:"rcode"`
	Errno              *int          `json:"errno"`
	Question           []resolvedKey `json:"question"`
	CollectedQuestions []resolvedKey `json:"collectedQuestions"`
	Answer             []struct {
		RR *struct {
			Key     resolvedKey `json:"key"`
			Address []int       `json:"address"`
			Name    string      `json:"name"` // CNAME/PTR target
		} `json:"rr"`
		IfIndex *int `json:"ifindex"`
	} `json:"answer"`
}

func parseVarlinkReply(msg []byte) (varlinkReply, error) {
	var r varlinkReply
	dec := json.NewDecoder(bytes.NewReader(msg))
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("varlink reply: %w", err)
	}
	return r, nil
}

// rrTypes names the record types worth naming; others are numeric.
var rrTypes = map[int]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
	28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}

func rrTypeName(t int) string {
	if n, ok := rrTypes[t]; ok {
		return n
	}
	return strconv.Itoa(t)
}

// event maps one query result; the "ready" handshake and results without a
// question are skipped.
func (s *DNSSensor) event(p resolvedResult) (events.Event, bool) {
	if p.Ready || len(p.Question) == 0 {
		return events.Event{}, false
	}
	q := p.Question[0]
	name := strings.TrimSuffix(q.Name, ".")
	if name == "" {
		return events.Event{}, false
	}
	ev := s.em.base(events.DNSQuery, events.SevInfo)
	ev.Network = &events.Network{Protocol: "dns", Direction: "outbound", Domain: name}
	raw := map[string]interface{}{"sensor": "resolved_monitor", "query_type": rrTypeName(q.Type), "query_status": p.State}
	if p.Rcode != nil {
		raw["rcode"] = *p.Rcode
	}
	if p.Errno != nil {
		raw["errno"] = *p.Errno
	}
	var results, cnames []string
	for _, a := range p.Answer {
		if a.RR == nil || len(results) >= maxDNSAnswers {
			continue
		}
		switch len(a.RR.Address) {
		case 4, 16:
			b := make([]byte, len(a.RR.Address))
			ok := true
			for i, v := range a.RR.Address {
				if v < 0 || v > 255 {
					ok = false
				}
				b[i] = byte(v)
			}
			if addr, valid := netip.AddrFromSlice(b); ok && valid {
				results = append(results, addr.String())
			}
		}
		if a.RR.Key.Type == 5 && a.RR.Name != "" && len(cnames) < maxDNSAnswers {
			cnames = append(cnames, strings.TrimSuffix(a.RR.Name, "."))
		}
	}
	if len(results) > 0 {
		raw["query_results"] = strings.Join(results, ";")
	}
	if len(cnames) > 0 {
		raw["cnames"] = strings.Join(cnames, ";")
	}
	ev.Raw = raw
	return ev, true
}
