// Package natsjs is a small NATS client with the JetStream calls the ingest
// service needs: publish with an acknowledgement, stream and consumer
// management, pull fetch and acknowledgements.
//
// Standard library only. The official client (github.com/nats-io/nats.go)
// could not be fetched where this was built (module proxy unreachable), and
// the service needs only a small, well-documented part of the protocol:
// https://docs.nats.io/reference/reference-protocols/nats-protocol and
// https://docs.nats.io/reference/reference-protocols/nats_api_reference.
// Replacing this package with nats.go is a drop-in change behind the
// Publisher / Consumer interfaces of package ingest (docs/agent/EVENT-PIPELINE.md).
package natsjs

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrNoResponders: nobody (no stream) listens on the subject.
var ErrNoResponders = errors.New("nats: no responders")

// ErrDisconnected: the connection is down; the caller retries later.
var ErrDisconnected = errors.New("nats: not connected")

// ErrTimeout: no reply in time.
var ErrTimeout = errors.New("nats: timeout")

// Msg is one delivered message.
type Msg struct {
	Subject string
	Reply   string
	Header  map[string]string
	Status  int // from a status header line ("NATS/1.0 404 No Messages"), else 0
	Data    []byte
}

// Options for Connect.
type Options struct {
	URL   string // nats://host:4222
	Token string // auth token; required (fail closed)
	Name  string
	// DialTimeout for each connection attempt.
	DialTimeout time.Duration
	// Logf receives connection state changes.
	Logf func(format string, args ...any)
}

type sub struct {
	subject string
	ch      chan *Msg
}

// Conn is a reconnecting NATS connection.
type Conn struct {
	opts Options

	mu        sync.Mutex
	nc        net.Conn
	bw        *bufio.Writer
	connected bool
	maxPay    int64
	subs      map[string]*sub // sid -> sub
	nextSID   int64
	inboxPfx  string
	pending   map[string]chan *Msg // reply token -> waiter
	pongs     []chan struct{}

	readerFor *bufio.Reader // the current connection's reader (run goroutine only)

	closed chan struct{}
	once   sync.Once
}

// Connect dials and keeps the connection up in the background until Close.
// It returns after the first successful connection or ctx's end.
func Connect(ctx context.Context, o Options) (*Conn, error) {
	if o.Token == "" {
		return nil, errors.New("nats: a token is required")
	}
	if _, err := url.Parse(o.URL); err != nil || !strings.HasPrefix(o.URL, "nats://") {
		return nil, fmt.Errorf("nats: URL must look like nats://host:port")
	}
	if o.DialTimeout == 0 {
		o.DialTimeout = 5 * time.Second
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	c := &Conn{opts: o, subs: map[string]*sub{}, pending: map[string]chan *Msg{}, closed: make(chan struct{}), inboxPfx: "_INBOX." + nuid()}
	first := make(chan error, 1)
	go c.run(first)
	select {
	case err := <-first:
		if err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	}
}

// Close stops the connection for good.
func (c *Conn) Close() {
	c.once.Do(func() {
		close(c.closed)
		c.mu.Lock()
		if c.nc != nil {
			_ = c.nc.Close()
		}
		c.mu.Unlock()
	})
}

// Connected reports whether the connection is up.
func (c *Conn) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

func (c *Conn) run(first chan error) {
	backoff := 250 * time.Millisecond
	reported := false
	for {
		select {
		case <-c.closed:
			return
		default:
		}
		err := c.connectOnce()
		if err == nil {
			if !reported {
				first <- nil
				reported = true
			}
			c.opts.Logf("nats: connected to %s", c.opts.URL)
			backoff = 250 * time.Millisecond
			err = c.readLoop()
			c.dropConnection()
			select {
			case <-c.closed:
				return
			default:
			}
			c.opts.Logf("nats: connection lost: %v", err)
		} else {
			c.opts.Logf("nats: connect failed: %v", err)
			if !reported && strings.Contains(err.Error(), "Authorization") {
				first <- err
				return
			}
		}
		select {
		case <-c.closed:
			return
		case <-time.After(backoff):
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}

func (c *Conn) connectOnce() error {
	u, _ := url.Parse(c.opts.URL)
	nc, err := net.DialTimeout("tcp", u.Host, c.opts.DialTimeout)
	if err != nil {
		return err
	}
	_ = nc.SetDeadline(time.Now().Add(c.opts.DialTimeout))
	br := bufio.NewReaderSize(nc, 64*1024)
	line, err := br.ReadString('\n')
	if err != nil {
		nc.Close()
		return err
	}
	if !strings.HasPrefix(line, "INFO ") {
		nc.Close()
		return fmt.Errorf("nats: expected INFO, got %q", strings.TrimSpace(line))
	}
	var info struct {
		MaxPayload int64 `json:"max_payload"`
		Headers    bool  `json:"headers"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(line[5:])), &info); err != nil {
		nc.Close()
		return err
	}
	if !info.Headers {
		nc.Close()
		return errors.New("nats: server without header support (need NATS 2.2+)")
	}
	connect, _ := json.Marshal(map[string]any{
		"verbose": false, "pedantic": false, "auth_token": c.opts.Token, "name": c.opts.Name,
		"lang": "go-siq", "version": "1", "protocol": 1, "headers": true, "no_responders": true,
	})
	bw := bufio.NewWriterSize(nc, 64*1024)
	fmt.Fprintf(bw, "CONNECT %s\r\nPING\r\n", connect)
	if err := bw.Flush(); err != nil {
		nc.Close()
		return err
	}
	for {
		line, err = br.ReadString('\n')
		if err != nil {
			nc.Close()
			return err
		}
		line = strings.TrimSpace(line)
		if line == "PONG" {
			break
		}
		if strings.HasPrefix(line, "-ERR") {
			nc.Close()
			return fmt.Errorf("nats: %s", line)
		}
		// +OK or INFO updates: ignore
	}
	_ = nc.SetDeadline(time.Time{})

	c.mu.Lock()
	c.nc, c.bw, c.connected, c.maxPay = nc, bw, true, info.MaxPayload
	// Re-subscribe everything (the inbox and any fetch subscriptions).
	for sid, s := range c.subs {
		fmt.Fprintf(bw, "SUB %s %s\r\n", s.subject, sid)
	}
	if _, ok := c.subs["0"]; !ok {
		c.subs["0"] = &sub{subject: c.inboxPfx + ".*"}
		fmt.Fprintf(bw, "SUB %s.* 0\r\n", c.inboxPfx)
	}
	err = bw.Flush()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	go c.pinger(nc)
	c.readerFor = br
	return nil
}

func (c *Conn) pinger(nc net.Conn) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-t.C:
		}
		c.mu.Lock()
		if c.nc != nc {
			c.mu.Unlock()
			return
		}
		ch := make(chan struct{})
		c.pongs = append(c.pongs, ch)
		_, err := c.bw.WriteString("PING\r\n")
		if err == nil {
			err = c.bw.Flush()
		}
		c.mu.Unlock()
		if err != nil {
			_ = nc.Close()
			return
		}
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			c.opts.Logf("nats: no PONG in 10s; reconnecting")
			_ = nc.Close()
			return
		case <-c.closed:
			return
		}
	}
}

func (c *Conn) dropConnection() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nc != nil {
		_ = c.nc.Close()
	}
	c.nc, c.bw, c.connected = nil, nil, false
	for k, ch := range c.pending {
		close(ch)
		delete(c.pending, k)
	}
	for _, p := range c.pongs {
		close(p)
	}
	c.pongs = nil
}

func (c *Conn) readLoop() error {
	br := c.readerFor
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "PING":
			c.write("PONG\r\n", nil)
		case line == "PONG":
			c.mu.Lock()
			if len(c.pongs) > 0 {
				close(c.pongs[0])
				c.pongs = c.pongs[1:]
			}
			c.mu.Unlock()
		case strings.HasPrefix(line, "MSG "):
			f := strings.Fields(line[4:])
			if len(f) < 3 || len(f) > 4 {
				return fmt.Errorf("nats: bad MSG line %q", line)
			}
			n, err := strconv.Atoi(f[len(f)-1])
			if err != nil || n < 0 {
				return fmt.Errorf("nats: bad MSG size")
			}
			data := make([]byte, n+2)
			if _, err := io.ReadFull(br, data); err != nil {
				return err
			}
			m := &Msg{Subject: f[0], Data: data[:n]}
			if len(f) == 4 {
				m.Reply = f[2]
			}
			c.deliver(f[1], m)
		case strings.HasPrefix(line, "HMSG "):
			f := strings.Fields(line[5:])
			if len(f) < 4 || len(f) > 5 {
				return fmt.Errorf("nats: bad HMSG line %q", line)
			}
			hn, err1 := strconv.Atoi(f[len(f)-2])
			tn, err2 := strconv.Atoi(f[len(f)-1])
			if err1 != nil || err2 != nil || hn < 0 || tn < hn {
				return fmt.Errorf("nats: bad HMSG sizes")
			}
			data := make([]byte, tn+2)
			if _, err := io.ReadFull(br, data); err != nil {
				return err
			}
			m := &Msg{Subject: f[0], Data: data[hn:tn]}
			if len(f) == 5 {
				m.Reply = f[2]
			}
			m.Header, m.Status = parseHeader(data[:hn])
			c.deliver(f[1], m)
		case strings.HasPrefix(line, "-ERR"):
			c.opts.Logf("nats: server error: %s", line)
			if strings.Contains(line, "Authorization") || strings.Contains(line, "Stale Connection") {
				return errors.New(line)
			}
		case strings.HasPrefix(line, "INFO "), line == "+OK", line == "":
		default:
			return fmt.Errorf("nats: unexpected line %q", line)
		}
	}
}

func parseHeader(b []byte) (map[string]string, int) {
	lines := strings.Split(string(b), "\r\n")
	h := map[string]string{}
	status := 0
	if len(lines) > 0 {
		f := strings.Fields(lines[0]) // NATS/1.0 [code [description]]
		if len(f) >= 2 {
			status, _ = strconv.Atoi(f[1])
		}
	}
	for _, l := range lines[1:] {
		if i := strings.IndexByte(l, ':'); i > 0 {
			h[strings.TrimSpace(l[:i])] = strings.TrimSpace(l[i+1:])
		}
	}
	return h, status
}

func (c *Conn) deliver(sid string, m *Msg) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sid == "0" {
		tok := m.Subject[strings.LastIndexByte(m.Subject, '.')+1:]
		if ch, ok := c.pending[tok]; ok {
			delete(c.pending, tok)
			ch <- m
		}
		return
	}
	if s, ok := c.subs[sid]; ok && s.ch != nil {
		select {
		case s.ch <- m:
		default:
			// Fetch buffers are sized to the batch; overflow cannot happen
			// with a well-behaved server. Dropping here is safe: the
			// message is not acked and JetStream redelivers it.
		}
	}
}

func (c *Conn) write(s string, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeLocked(s, payload)
}

func (c *Conn) writeLocked(s string, payload []byte) error {
	if !c.connected {
		return ErrDisconnected
	}
	if _, err := c.bw.WriteString(s); err != nil {
		return err
	}
	if payload != nil {
		if _, err := c.bw.Write(payload); err != nil {
			return err
		}
		if _, err := c.bw.WriteString("\r\n"); err != nil {
			return err
		}
	}
	return c.bw.Flush()
}

// MaxPayload is the server's limit for one message.
func (c *Conn) MaxPayload() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maxPay
}

func validSubject(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t\r\n")
}

// Publish sends a message without waiting for anything.
func (c *Conn) Publish(subject string, data []byte) error {
	if !validSubject(subject) {
		return errors.New("nats: invalid subject")
	}
	if data == nil {
		data = []byte{}
	}
	return c.write(fmt.Sprintf("PUB %s %d\r\n", subject, len(data)), data)
}

// Request sends data with optional headers and waits for one reply.
func (c *Conn) Request(ctx context.Context, subject string, header map[string]string, data []byte) (*Msg, error) {
	if !validSubject(subject) {
		return nil, errors.New("nats: invalid subject")
	}
	if data == nil {
		data = []byte{}
	}
	tok := nuid()
	ch := make(chan *Msg, 1)
	reply := c.inboxPfx + "." + tok
	var hdr []byte
	if len(header) > 0 {
		var b bytes.Buffer
		b.WriteString("NATS/1.0\r\n")
		for k, v := range header {
			if k == "" || strings.ContainsAny(k, ":\r\n ") || strings.ContainsAny(v, "\r\n") {
				return nil, errors.New("nats: invalid header")
			}
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
		b.WriteString("\r\n")
		hdr = b.Bytes()
	}
	c.mu.Lock()
	if max := c.maxPay; max > 0 && int64(len(hdr)+len(data)) > max {
		c.mu.Unlock()
		return nil, fmt.Errorf("nats: message of %d bytes is over the server's %d", len(hdr)+len(data), max)
	}
	c.pending[tok] = ch
	var err error
	if hdr != nil {
		err = c.writeLocked(fmt.Sprintf("HPUB %s %s %d %d\r\n", subject, reply, len(hdr), len(hdr)+len(data)), append(hdr, data...))
	} else {
		err = c.writeLocked(fmt.Sprintf("PUB %s %s %d\r\n", subject, reply, len(data)), data)
	}
	if err != nil {
		delete(c.pending, tok)
		c.mu.Unlock()
		return nil, err
	}
	c.mu.Unlock()
	select {
	case m, ok := <-ch:
		if !ok {
			return nil, ErrDisconnected
		}
		if m.Status == 503 {
			return nil, ErrNoResponders
		}
		return m, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, tok)
		c.mu.Unlock()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, ErrTimeout
		}
		return nil, ctx.Err()
	}
}

// subscribe a channel to a subject; returns the sid.
func (c *Conn) subscribe(subject string, buf int) (string, chan *Msg, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextSID++
	sid := strconv.FormatInt(c.nextSID, 10)
	ch := make(chan *Msg, buf)
	if err := c.writeLocked(fmt.Sprintf("SUB %s %s\r\n", subject, sid), nil); err != nil {
		return "", nil, err
	}
	c.subs[sid] = &sub{subject: subject, ch: ch}
	return sid, ch, nil
}

func (c *Conn) unsubscribe(sid string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.subs, sid)
	_ = c.writeLocked(fmt.Sprintf("UNSUB %s\r\n", sid), nil)
}

func nuid() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
