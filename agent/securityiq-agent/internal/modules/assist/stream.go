package assist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/assistwire"
	"github.com/securityiq/agent/internal/module"
)

// relayStream is the session's one outbound HTTP/2 stream to the relay:
// TLS 1.3 with the device certificate and the relay's certificate from
// signed policy as the only root (module.GatewayDialer). The request body
// carries the frames; the relay ends the stream to end the session.
type relayStream struct {
	pr     *io.PipeReader
	pw     *io.PipeWriter
	body   io.ReadCloser
	cancel context.CancelFunc
	tr     *http.Transport
	closed chan struct{}
	bytes  atomic.Int64
	once   sync.Once
}

func openStream(ctx context.Context, dialer module.GatewayDialer, r Relay, sessionID string) (*relayStream, error) {
	target := module.GatewayTarget{Address: r.Address, ServerName: r.ServerName, CertificatePEM: []byte(r.CertificatePEM)}
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialGateway(ctx, target)
		},
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		Proxy:               nil,
		MaxIdleConns:        1,
		IdleConnTimeout:     time.Minute,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	pr, pw := io.Pipe()
	sctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(sctx, http.MethodPost, "https://"+r.ServerName+assistwire.StreamPath, pr)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set(assistwire.HeaderSession, sessionID)
	req.ContentLength = -1
	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := client.Do(req)
		done <- result{resp, err}
	}()
	fail := func(err error) (*relayStream, error) {
		cancel()
		pw.CloseWithError(err)
		tr.CloseIdleConnections()
		return nil, err
	}
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		return fail(ctx.Err())
	case <-time.After(30 * time.Second):
		return fail(errors.New("no answer from the relay in time"))
	}
	if res.err != nil {
		return fail(fmt.Errorf("relay %s: %w", r.ID, res.err))
	}
	if res.resp.StatusCode != http.StatusOK || res.resp.ProtoMajor != 2 {
		res.resp.Body.Close()
		return fail(fmt.Errorf("relay %s refused the stream: %s (HTTP/%d)", r.ID, res.resp.Status, res.resp.ProtoMajor))
	}
	s := &relayStream{pr: pr, pw: pw, body: res.resp.Body, cancel: cancel, tr: tr, closed: make(chan struct{})}
	go func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(s.body, 1<<20))
		close(s.closed)
	}()
	return s, nil
}

// Closed is closed when the relay ended the stream.
func (s *relayStream) Closed() <-chan struct{} { return s.closed }

func (s *relayStream) send(typ byte, p []byte) error {
	select {
	case <-s.closed:
		return errors.New("relay closed the stream")
	default:
	}
	if err := assistwire.WriteMsg(s.pw, typ, p); err != nil {
		return err
	}
	s.bytes.Add(int64(len(p) + 5))
	return nil
}

// end tells the relay why the session ended and closes the stream.
func (s *relayStream) end(reason string) {
	s.once.Do(func() {
		done := make(chan struct{})
		go func() {
			_ = assistwire.WriteMsg(s.pw, assistwire.MsgEnd, []byte(reason))
			_ = s.pw.Close()
			close(done)
		}()
		select {
		case <-done:
			// The end message and END_STREAM are on their way; the
			// relay finishes the response.
		case <-time.After(3 * time.Second):
			// A stuck write (relay not reading): unblock it and reset
			// the stream.
			s.pr.CloseWithError(errors.New("session ended"))
		}
		select {
		case <-s.closed:
		case <-time.After(3 * time.Second):
		}
		s.cancel()
		_ = s.body.Close()
		s.tr.CloseIdleConnections()
	})
}
