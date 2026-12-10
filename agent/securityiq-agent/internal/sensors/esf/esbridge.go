package esf

// Bridge is the agent's end of one helper connection: it checks the opening
// Hello, tells the helper which optional subscriptions to hold (Mode), and
// then reads frames, hands NOTIFY messages to the handler and answers every
// AUTH_EXEC with a Verdict. It works on any io.ReadWriteCloser, so it is
// tested with net.Pipe on every OS. Creating the Unix socket and checking
// the peer (uid 0, code-signing requirement) is the darwin wiring's job; see
// the design doc §5.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// ErrESDisabled: the feature flag is off; the bridge did not read anything.
var ErrESDisabled = errors.New("endpoint security bridge disabled by policy")

// BridgeHandler receives what the helper sends. Notify and Status run on the
// reader goroutine and must not block; Auth runs on a worker and must return
// within ESConfig.AuthBudget.
type BridgeHandler interface {
	Hello(h *ESHello)
	Notify(m *Message)
	Auth(m *Message) Decision
	Status(s *ESStatus)
}

// BridgeStats are cumulative counters for health.
type BridgeStats struct {
	Notify       uint64
	AuthAnswered uint64
	AuthDenied   uint64
	AuthBusy     uint64 // answered allow at once because every worker was busy
	AuthOff      uint64 // AUTH received while AuthExec is off (helper bug)
}

// Bridge serves one helper connection at a time.
type Bridge struct {
	Config       ESConfig
	Handler      BridgeHandler
	Workers      int           // concurrent AUTH decisions; 0 means 4
	HelloTimeout time.Duration // 0 means 5 s

	wmu     sync.Mutex
	w       io.Writer
	ownSeq  uint64
	notify  atomic.Uint64
	answer  atomic.Uint64
	denied  atomic.Uint64
	busy    atomic.Uint64
	authOff atomic.Uint64
}

// Stats returns the counters.
func (b *Bridge) Stats() BridgeStats {
	return BridgeStats{
		Notify: b.notify.Load(), AuthAnswered: b.answer.Load(), AuthDenied: b.denied.Load(),
		AuthBusy: b.busy.Load(), AuthOff: b.authOff.Load(),
	}
}

type readDeadliner interface{ SetReadDeadline(time.Time) error }

// send writes one frame; agent-originated frames take the next own seq.
func (b *Bridge) send(m *Message, own bool) error {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	if b.w == nil {
		return errors.New("helper not connected")
	}
	if own {
		b.ownSeq++
		m.Seq = b.ownSeq
	}
	f, err := EncodeFrame(m)
	if err != nil {
		return err
	}
	_, err = b.w.Write(f)
	return err
}

// ClearCache asks the helper to call es_clear_cache. The respond wiring
// calls it after every block-list change. Not connected is not an error:
// Serve clears the cache on every new connection.
func (b *Bridge) ClearCache() error {
	b.wmu.Lock()
	connected := b.w != nil
	b.wmu.Unlock()
	if !connected {
		return nil
	}
	return b.send(&Message{Kind: KindClearCache}, true)
}

// Serve runs until the connection fails, the helper breaks the protocol or
// ctx ends. It closes conn.
func (b *Bridge) Serve(ctx context.Context, conn io.ReadWriteCloser) error {
	defer conn.Close()
	if !b.Config.Enabled || b.Handler == nil {
		return ErrESDisabled
	}
	workers := b.Workers
	if workers <= 0 {
		workers = 4
	}
	helloTO := b.HelloTimeout
	if helloTO <= 0 {
		helloTO = 5 * time.Second
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-stop:
		}
	}()

	rd, canDeadline := conn.(readDeadliner)
	if canDeadline {
		_ = rd.SetReadDeadline(time.Now().Add(helloTO))
	}
	hello, err := ReadFrame(conn, FromHelper)
	if err != nil {
		return fmt.Errorf("reading hello: %w", err)
	}
	if hello.Kind != KindHello {
		return fmt.Errorf("%w: first frame is kind %d, not hello", ErrProtocol, hello.Kind)
	}
	if canDeadline {
		_ = rd.SetReadDeadline(time.Time{})
	}
	b.Handler.Hello(hello.Hello)
	lastSeq := hello.Seq

	b.wmu.Lock()
	b.w = conn
	b.wmu.Unlock()
	defer func() {
		b.wmu.Lock()
		b.w = nil
		b.wmu.Unlock()
	}()
	// Mode first, then a cache flush: the ES cache outlives a reconnect,
	// and the block list may have changed while the agent was away.
	if err := b.send(&Message{Kind: KindMode, Mode: &ESMode{AuthExec: b.Config.AuthExec}}, true); err != nil {
		return err
	}
	if err := b.send(&Message{Kind: KindClearCache}, true); err != nil {
		return err
	}

	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	defer func() {
		conn.Close() // unblocks a worker stuck writing to a dead peer
		wg.Wait()
	}()
	answer := func(d Decision) {
		if !d.Allow {
			b.denied.Add(1)
		}
		b.answer.Add(1)
		_ = b.send(d.Verdict(), false) // a write error ends the read loop too
	}
	for {
		m, err := ReadFrame(conn, FromHelper)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if m.Seq <= lastSeq {
			return fmt.Errorf("%w: seq %d after %d", ErrProtocol, m.Seq, lastSeq)
		}
		lastSeq = m.Seq
		switch m.Kind {
		case KindNotify:
			b.notify.Add(1)
			b.Handler.Notify(m)
		case KindStatus:
			b.Handler.Status(m.Status)
		case KindAuthExec:
			if !b.Config.AuthExec {
				b.authOff.Add(1)
				answer(Decision{Seq: m.Seq, Allow: true, Reason: ReasonDisabled})
				continue
			}
			select {
			case sem <- struct{}{}:
				wg.Add(1)
				go func(m *Message) {
					defer wg.Done()
					defer func() { <-sem }()
					d := b.Handler.Auth(m)
					d.Seq = m.Seq
					answer(d)
				}(m)
			default:
				b.busy.Add(1)
				answer(Decision{Seq: m.Seq, Allow: true, Reason: "busy"})
			}
		default:
			return fmt.Errorf("%w: unexpected kind %d after hello", ErrProtocol, m.Kind)
		}
	}
}
