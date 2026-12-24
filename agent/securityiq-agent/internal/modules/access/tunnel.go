package access

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/module"
)

// gatewayClient carries tunnels to one gateway over one HTTP/2 connection
// (http.Transport keeps it and multiplexes streams on it).
type gatewayClient struct {
	gw     Gateway
	client *http.Client
	tr     *http.Transport
}

func newGatewayClient(gw Gateway, dialer module.GatewayDialer) *gatewayClient {
	target := module.GatewayTarget{Address: gw.Address, ServerName: gw.ServerName, CertificatePEM: []byte(gw.CertificatePEM)}
	tr := &http.Transport{
		// The runtime does the TLS: device certificate, pinned gateway.
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialGateway(ctx, target)
		},
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		Proxy:               nil,
		MaxIdleConns:        2,
		IdleConnTimeout:     5 * time.Minute,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	return &gatewayClient{gw: gw, tr: tr, client: &http.Client{Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (g *gatewayClient) close() { g.tr.CloseIdleConnections() }

// denyError is a refusal by the gateway (403/503) or by the module itself.
type denyError struct {
	reason string
	rule   string
	by     string // "agent", "gateway" or "broker"
}

func (e *denyError) Error() string { return "access denied by " + e.by + ": " + e.reason }

// dialError is a failure to reach the gateway or, at the gateway, the target.
type dialError struct {
	reason string
	err    error
}

func (e *dialError) Error() string { return e.reason + ": " + e.err.Error() }

// open asks the gateway for a tunnel to host:port of app. On success the
// returned conn carries the application bytes.
func (g *gatewayClient) open(ctx context.Context, app, host string, port uint16, timeout time.Duration, ticket string) (*tunnelConn, string, error) {
	pr, pw := io.Pipe()
	// The stream lives as long as the connection, not the dial: the
	// request context must outlive this call.
	sctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(sctx, http.MethodPost, "https://"+g.gw.ServerName+accesspolicy.TunnelPath, pr)
	if err != nil {
		cancel()
		return nil, "", err
	}
	req.Header.Set(accesspolicy.HeaderApp, app)
	req.Header.Set(accesspolicy.HeaderTarget, net.JoinHostPort(host, strconv.Itoa(int(port))))
	if ticket != "" {
		req.Header.Set(accesspolicy.HeaderTicket, ticket) // lane idp: the IdP user (IDENTITY.md 8.4)
	}
	req.ContentLength = -1
	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := g.client.Do(req)
		done <- result{resp, err}
	}()
	var r result
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case r = <-done:
	case <-ctx.Done():
		cancel()
		pw.Close()
		return nil, "", ctx.Err()
	case <-t.C:
		cancel()
		pw.Close()
		return nil, "", &dialError{accesspolicy.ReasonGatewayDown, errors.New("no answer from the gateway in time")}
	}
	if r.err != nil {
		cancel()
		pw.Close()
		return nil, "", &dialError{accesspolicy.ReasonGatewayDown, r.err}
	}
	rule := r.resp.Header.Get(accesspolicy.HeaderRule)
	switch r.resp.StatusCode {
	case http.StatusOK:
		if r.resp.ProtoMajor != 2 {
			r.resp.Body.Close()
			cancel()
			pw.Close()
			return nil, "", &dialError{accesspolicy.ReasonGatewayDown, errors.New("gateway answered without HTTP/2")}
		}
		return &tunnelConn{body: r.resp.Body, pw: pw, cancel: cancel}, rule, nil
	case http.StatusForbidden, http.StatusServiceUnavailable, http.StatusTooManyRequests:
		reason := r.resp.Header.Get(accesspolicy.HeaderDeny)
		r.resp.Body.Close()
		cancel()
		pw.Close()
		if reason == "" {
			reason = "denied"
		}
		return nil, rule, &denyError{reason: reason, rule: rule, by: "gateway"}
	default:
		reason := r.resp.Header.Get(accesspolicy.HeaderError)
		if reason == "" {
			reason = fmt.Sprintf("http_%d", r.resp.StatusCode)
		}
		r.resp.Body.Close()
		cancel()
		pw.Close()
		return nil, rule, &dialError{reason, fmt.Errorf("gateway answered %s", r.resp.Status)}
	}
}

// tunnelConn is one application connection inside an HTTP/2 stream.
// Write sends DATA; CloseWrite ends the request body (END_STREAM, the
// client's half-close); Read returns the server's DATA.
type tunnelConn struct {
	body   io.ReadCloser
	pw     *io.PipeWriter
	cancel context.CancelFunc
	once   sync.Once
	up     atomic.Int64
	down   atomic.Int64
}

func (c *tunnelConn) Read(p []byte) (int, error) {
	n, err := c.body.Read(p)
	c.down.Add(int64(n))
	return n, err
}

func (c *tunnelConn) Write(p []byte) (int, error) {
	n, err := c.pw.Write(p)
	c.up.Add(int64(n))
	return n, err
}

// CloseWrite half-closes the stream towards the app.
func (c *tunnelConn) CloseWrite() error { return c.pw.Close() }

// Close resets the stream.
func (c *tunnelConn) Close() error {
	c.once.Do(func() {
		c.pw.CloseWithError(net.ErrClosed)
		c.body.Close()
		c.cancel()
	})
	return nil
}

// netConn adapts a tunnelConn to net.Conn for http.Transport (plain HTTP
// forwarding through the proxy).
type netConn struct {
	*tunnelConn
	local, remote net.Addr
}

func (c netConn) LocalAddr() net.Addr              { return c.local }
func (c netConn) RemoteAddr() net.Addr             { return c.remote }
func (c netConn) SetDeadline(time.Time) error      { return nil }
func (c netConn) SetReadDeadline(time.Time) error  { return nil }
func (c netConn) SetWriteDeadline(time.Time) error { return nil }
