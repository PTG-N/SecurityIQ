package accessbroker

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/ztawire"
)

// link is one connector's outbound connection to this broker, on which the
// broker is the HTTP/2 client (docs/agent/ZTA-BROKER.md 3.2).
type link struct {
	connectorID string
	certSHA     string
	conn        *tls.Conn
	tr          *http.Transport
	client      *http.Client
	since       time.Time
	inflight    atomic.Int64
	dead        atomic.Bool
	closeOnce   sync.Once
	why         atomic.Value
}

func (l *link) close(why string) {
	l.closeOnce.Do(func() {
		l.why.Store(why)
		l.dead.Store(true)
		l.conn.Close()
		l.tr.CloseIdleConnections()
	})
}

// gatedBody holds the device's bytes back until the connector answered 200
// (so a failed attempt never consumes them) and counts them. Close before
// that is ignored (the transport closes a request body on failure, and the
// device's body must survive for the next link); after it, Close closes
// the device's body, which unblocks the transport's body writer when the
// stream ends.
type gatedBody struct {
	r    io.Reader
	open chan struct{}
	ctx  context.Context
	n    *atomic.Int64
}

func (b *gatedBody) Close() error {
	select {
	case <-b.open:
		if c, ok := b.r.(io.Closer); ok {
			return c.Close()
		}
	default:
	}
	return nil
}

func (b *gatedBody) Read(p []byte) (int, error) {
	select {
	case <-b.open:
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	}
	n, err := b.r.Read(p)
	if b.n != nil {
		b.n.Add(int64(n))
	}
	return n, err
}

// open asks the connector for a stream. answered reports whether the
// connector produced an HTTP answer (no failover after that).
func (l *link) open(ctx context.Context, app, target, connID string, body io.Reader, timeout time.Duration) (*http.Response, bool, error) {
	var counter *atomic.Int64
	if ev, ok := ctx.Value(upCounterKey{}).(*atomic.Int64); ok {
		counter = ev
	}
	attempt, cancel := context.WithCancel(ctx)
	gb := &gatedBody{r: body, open: make(chan struct{}), ctx: attempt, n: counter}
	req, err := http.NewRequestWithContext(attempt, http.MethodPost, "https://connector"+ztawire.ConnectPath, gb)
	if err != nil {
		cancel()
		return nil, false, err
	}
	req.ContentLength = -1
	req.Header.Set(accesspolicy.HeaderApp, app)
	req.Header.Set(accesspolicy.HeaderTarget, target)
	req.Header.Set(accesspolicy.HeaderConnID, connID)
	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := l.client.Do(req)
		done <- result{resp, err}
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case r := <-done:
		if r.err != nil {
			cancel()
			if !errors.Is(r.err, context.Canceled) {
				l.close("stream failed: " + r.err.Error())
			}
			return nil, false, r.err
		}
		if r.resp.StatusCode == http.StatusOK {
			close(gb.open)
			// The attempt context now is the stream's: it ends with ctx.
			// The transport's body writer may sit in a read of the
			// device's body; closing that body is what aborts the stream.
			context.AfterFunc(ctx, cancel)
			context.AfterFunc(attempt, func() { _ = gb.Close() })
		} else {
			cancel()
		}
		return r.resp, true, nil
	case <-t.C:
		cancel()
		return nil, true, errors.New("connector did not answer in time")
	case <-ctx.Done():
		cancel()
		return nil, true, ctx.Err()
	}
}

type upCounterKey struct{}

// ServeConnectors accepts connector links on l until ctx ends.
func (s *Server) ServeConnectors(ctx context.Context, l net.Listener) error {
	s.init()
	cfg, err := s.tlsConfig(s.verifyConnector)
	if err != nil {
		return err
	}
	edge := newEdgeListener(l, s.lim.MaxConnectorConns, s.lim.PerIPConns, s.lim.PerIPHandshakeRate, s.lim.PerIPBurst, s.now)
	s.edgeConn.Store(edge)
	go func() {
		<-ctx.Done()
		l.Close()
		s.mu.Lock()
		for _, ls := range s.links {
			for _, k := range ls {
				k.close("broker stopping")
			}
		}
		s.mu.Unlock()
	}()
	for {
		c, err := edge.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go s.acceptLink(ctx, c, cfg)
	}
}

// acceptLink finishes the handshake, checks the connector against the
// document and makes the broker the HTTP/2 client on the connection.
func (s *Server) acceptLink(ctx context.Context, c net.Conn, cfg *tls.Config) {
	tc := tls.Server(c, cfg)
	hctx, cancel := context.WithTimeout(ctx, s.lim.HandshakeTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		tc.Close()
		return
	}
	cs := tc.ConnectionState()
	sha := certSHA(cs.PeerCertificates[0].Raw)
	entry := s.doc.Load().ConnectorByCert(sha)
	if entry == nil {
		tc.Close()
		return
	}
	lk := &link{connectorID: entry.ID, certSHA: sha, conn: tc, since: s.now()}
	var used atomic.Bool
	lk.tr = &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			if used.Swap(true) {
				return nil, errors.New("connector link closed")
			}
			return tc, nil
		},
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
		Proxy:               nil,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: 15 * time.Second,
			PingTimeout:     15 * time.Second,
		},
	}
	lk.client = &http.Client{Transport: lk.tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Bring the HTTP/2 connection up before the link is used (one probe;
	// the connector answers 404 to anything but /v1/connect).
	if !lk.probe(ctx, s.lim.HandshakeTimeout) {
		lk.close("probe failed")
		return
	}
	s.mu.Lock()
	s.links[entry.ID] = append(s.links[entry.ID], lk)
	s.mu.Unlock()
	s.log().Info("connector link up", "connector", entry.ID, "remote", c.RemoteAddr().String())
	// Keep probing; a dead link is removed within one interval (3 s) or at
	// the first stream that fails on it.
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for !lk.dead.Load() {
		select {
		case <-ctx.Done():
			lk.close("broker stopping")
		case <-t.C:
			if !lk.probe(ctx, 10*time.Second) {
				lk.close("probe failed")
			}
		}
	}
	s.mu.Lock()
	ls := s.links[entry.ID]
	for i, x := range ls {
		if x == lk {
			ls = append(ls[:i], ls[i+1:]...)
			break
		}
	}
	if len(ls) == 0 {
		delete(s.links, entry.ID)
	} else {
		s.links[entry.ID] = ls
	}
	s.mu.Unlock()
	why, _ := lk.why.Load().(string)
	s.log().Info("connector link down", "connector", entry.ID, "reason", why)
}

func (l *link) probe(ctx context.Context, timeout time.Duration) bool {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(pctx, http.MethodGet, "https://connector/v1/ping", nil)
	resp, err := l.client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.ProtoMajor == 2
}

// LiveLinks returns the number of live links per connector (tests, health).
func (s *Server) LiveLinks() map[string]int {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for id, ls := range s.links {
		for _, l := range ls {
			if !l.dead.Load() {
				out[id]++
			}
		}
	}
	return out
}
