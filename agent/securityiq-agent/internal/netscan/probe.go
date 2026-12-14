package netscan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ProbeRecord is one line of the probe audit log (JSON lines).
type ProbeRecord struct {
	Time   time.Time `json:"ts"`
	Job    string    `json:"job"`
	Host   string    `json:"host"`
	Port   int       `json:"port,omitempty"`
	Proto  string    `json:"proto"`
	Check  string    `json:"check"`
	Result string    `json:"result"`
}

// ProbeLog appends every probe to a JSON-lines file and keeps a running
// SHA-256, so the uploaded result can name exactly the log it came from.
type ProbeLog struct {
	mu      sync.Mutex
	f       io.WriteCloser
	w       *bufio.Writer
	h       hash.Hash
	count   int
	refused int
	path    string
}

// OpenProbeLog creates (0600) the log for one job. An empty path keeps the
// digest and counts only (tests).
func OpenProbeLog(path string) (*ProbeLog, error) {
	l := &ProbeLog{h: sha256.New(), path: path}
	if path != "" {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("probe log: %w", err)
		}
		l.f, l.w = f, bufio.NewWriter(f)
	}
	return l, nil
}

// Record writes one probe. A log that cannot be written stops the scan: a
// probe that is not audited is not sent.
func (l *ProbeLog) Record(r ProbeRecord) error {
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.w != nil {
		if _, err := l.w.Write(line); err != nil {
			return fmt.Errorf("probe log: %w", err)
		}
	}
	l.h.Write(line)
	l.count++
	if r.Result == "refused-scope" {
		l.refused++
	}
	return nil
}

// Summary is what the result carries about the log.
type ProbeSummary struct {
	Count         int    `json:"count"`
	RefusedScope  int    `json:"refused_scope"`
	SHA256        string `json:"sha256"`
	LocalFileName string `json:"local_file,omitempty"`
}

// Close flushes the file and returns the summary.
func (l *ProbeLog) Close() (ProbeSummary, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var err error
	if l.w != nil {
		if e := l.w.Flush(); e != nil {
			err = e
		}
		if e := l.f.Close(); e != nil && err == nil {
			err = e
		}
		l.w = nil
	}
	s := ProbeSummary{Count: l.count, RefusedScope: l.refused, SHA256: hex.EncodeToString(l.h.Sum(nil))}
	if l.path != "" {
		s.LocalFileName = l.path
	}
	return s, err
}

// ErrOutOfScope is returned for any dial outside the verified scope.
var ErrOutOfScope = errors.New("address outside the approved scope")

// ErrWindowClosed is returned once the job's window has ended.
var ErrWindowClosed = errors.New("the scan window has closed")

// maxRead caps what any check reads from one connection.
const maxRead = 64 << 10

// Prober is the only way a check reaches the network. Every dial is
// scope-checked, rate-limited, bounded by the job window and audited.
type Prober struct {
	JobID       string
	Scope       *Scope
	Limiter     *Limiter
	Log         *ProbeLog
	NotAfter    time.Time
	DialTimeout time.Duration
	IOTimeout   time.Duration
	// dial is replaceable in tests; nil uses net.Dialer.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	now  func() time.Time
	// sem bounds open connections (the job's max_concurrency); nil = none.
	sem chan struct{}
}

func (p *Prober) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// admit runs the checks every probe passes before anything is sent.
func (p *Prober) admit(ctx context.Context, host netip.Addr, port int, proto, check string) error {
	rec := ProbeRecord{Time: p.clock().UTC(), Job: p.JobID, Host: host.String(), Port: port, Proto: proto, Check: check}
	if !p.Scope.Contains(host) {
		rec.Result = "refused-scope"
		_ = p.Log.Record(rec)
		return ErrOutOfScope
	}
	if !p.clock().Before(p.NotAfter) {
		return ErrWindowClosed
	}
	if err := p.Limiter.Wait(ctx, host); err != nil {
		return err
	}
	if !p.clock().Before(p.NotAfter) {
		return ErrWindowClosed
	}
	rec.Time = p.clock().UTC()
	rec.Result = "sent"
	return p.Log.Record(rec)
}

// DialTCP opens one TCP connection for a check. The returned conn has an
// I/O deadline and reads at most maxRead bytes.
func (p *Prober) DialTCP(ctx context.Context, host netip.Addr, port int, check string) (net.Conn, error) {
	if err := p.admit(ctx, host, port, "tcp", check); err != nil {
		return nil, err
	}
	timeout := p.DialTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	release := func() {}
	if p.sem != nil {
		select {
		case p.sem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		var once sync.Once
		release = func() { once.Do(func() { <-p.sem }) }
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addr := net.JoinHostPort(host.String(), strconv.Itoa(port))
	var c net.Conn
	var err error
	if p.dial != nil {
		c, err = p.dial(dctx, "tcp", addr)
	} else {
		var d net.Dialer
		c, err = d.DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		release()
		return nil, err
	}
	io := p.IOTimeout
	if io <= 0 {
		io = 5 * time.Second
	}
	deadline := p.clock().Add(io)
	if deadline.After(p.NotAfter) {
		deadline = p.NotAfter
	}
	_ = c.SetDeadline(deadline)
	return &boundedConn{Conn: c, left: maxRead, release: release}, nil
}

// AdmitICMP admits one ICMP echo (audited, rate-limited, scope-checked).
func (p *Prober) AdmitICMP(ctx context.Context, host netip.Addr) error {
	return p.admit(ctx, host, 0, "icmp", "discovery.icmp")
}

// boundedConn stops reading after maxRead bytes.
type boundedConn struct {
	net.Conn
	left    int
	release func()
}

func (b *boundedConn) Close() error {
	err := b.Conn.Close()
	b.release()
	return err
}

func (b *boundedConn) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, io.EOF
	}
	if len(p) > b.left {
		p = p[:b.left]
	}
	n, err := b.Conn.Read(p)
	b.left -= n
	return n, err
}

// isRefused reports a TCP reset: the host is up, the port is closed.
func isRefused(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) {
		return isConnRefused(op.Err)
	}
	return false
}

func isConnRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	// Windows reports WSAECONNREFUSED (10061), which is not syscall.ECONNREFUSED.
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "refused")
}
