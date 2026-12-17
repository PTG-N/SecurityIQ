package assist

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/assistwire"
)

// Desktop starts the user-session helper. Windows starts the agent's own
// executable as `assist-helper` in the active user's session
// (desktop_windows.go); the assistfixture build starts helper.Serve in
// process with a file-driven fake UI (fixture.go).
type Desktop interface {
	Name() string
	// Open starts a helper and returns its pipes. ErrNoUser: nobody is
	// logged on interactively (unattended sessions are not allowed).
	Open(ctx context.Context) (HelperConn, error)
}

// HelperConn is a running helper: Read is its stdout, Write its stdin,
// Close ends it (and kills it if it does not exit).
type HelperConn interface {
	io.ReadWriteCloser
}

// ErrNoUser: no interactive user session to ask.
var ErrNoUser = errors.New("no interactive user is logged on")

// FixtureEnv names the fixture directory in assistfixture builds.
const FixtureEnv = "SECURITYIQ_ASSIST_FIXTURE"

// fixtureDesktop is set only in builds with the assistfixture tag
// (fixture_tag.go); release builds cannot select the fake desktop.
var fixtureDesktop func(dir string) Desktop

func selectDesktop() Desktop {
	if fixtureDesktop != nil {
		if dir := os.Getenv(FixtureEnv); dir != "" {
			return fixtureDesktop(dir)
		}
	}
	return platformDesktop()
}

// pipeSession speaks the helper protocol (helper.Serve's other side).
type pipeSession struct {
	conn    HelperConn
	wmu     sync.Mutex
	consent chan string
	frames  chan frameMsg
	stopped chan struct{}
	// exited is closed when the helper's output ends: the helper has
	// returned (and removed its bar) or was closed.
	exited chan struct{}
	once   sync.Once
	reason string
	rmu    sync.Mutex
}

type frameMsg struct {
	typ     byte
	payload []byte
}

func newPipeSession(conn HelperConn) *pipeSession {
	s := &pipeSession{conn: conn, consent: make(chan string, 1), frames: make(chan frameMsg, 512), stopped: make(chan struct{}), exited: make(chan struct{})}
	go s.readLoop()
	return s
}

func (s *pipeSession) write(typ byte, p []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return assistwire.WriteMsg(s.conn, typ, p)
}

func (s *pipeSession) stop(reason string) {
	s.once.Do(func() {
		s.rmu.Lock()
		s.reason = reason
		s.rmu.Unlock()
		close(s.stopped)
	})
}

// Stopped is closed when the user stopped sharing or the helper went away.
func (s *pipeSession) Stopped() <-chan struct{} { return s.stopped }

// Reason says why Stopped closed.
func (s *pipeSession) Reason() string {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	return s.reason
}

// readLoop checks every message from the helper before it goes further:
// an unexpected type or a malformed tile ends the session.
func (s *pipeSession) readLoop() {
	defer close(s.exited)
	for {
		typ, p, err := assistwire.ReadMsg(s.conn, assistwire.MaxTilePNG+64)
		if err != nil {
			s.stop(assistwire.EndHelperExited)
			return
		}
		switch typ {
		case assistwire.MsgConsent:
			select {
			case s.consent <- string(p):
			default:
			}
		case assistwire.MsgTile:
			if _, _, err := assistwire.DecodeTile(p); err != nil {
				s.stop(assistwire.EndError)
				return
			}
			s.push(frameMsg{typ, p})
		case assistwire.MsgFrameEnd:
			if _, err := assistwire.DecodeFrameEnd(p); err != nil {
				s.stop(assistwire.EndError)
				return
			}
			s.push(frameMsg{typ, p})
		case assistwire.MsgStopped:
			r := string(p)
			if r != assistwire.EndUserStop {
				r = assistwire.EndHelperExited
			}
			s.stop(r)
			// Keep draining: the helper may still be writing a frame and
			// must not block before it reads MsgEnd.
		default:
			s.stop(assistwire.EndError)
			return
		}
	}
}

func (s *pipeSession) push(f frameMsg) bool {
	select {
	case s.frames <- f:
		return true
	case <-s.stopped:
		return false
	}
}

// Ask sends the prompt and waits for the answer. The helper enforces the
// timeout; this side allows it 15 s more, then calls it a timeout.
func (s *pipeSession) Ask(ctx context.Context, p assistwire.Prompt, abort <-chan string) (string, string) {
	raw, _ := json.Marshal(p)
	if err := s.write(assistwire.MsgPrompt, raw); err != nil {
		return assistwire.ConsentError, ""
	}
	t := time.NewTimer(time.Duration(p.ConsentSeconds)*time.Second + 15*time.Second)
	defer t.Stop()
	select {
	case a := <-s.consent:
		switch a {
		case assistwire.ConsentAccepted, assistwire.ConsentDeclined, assistwire.ConsentTimeout:
			return a, ""
		}
		return assistwire.ConsentError, ""
	case <-s.stopped:
		return assistwire.ConsentError, ""
	case <-t.C:
		return assistwire.ConsentTimeout, ""
	case r := <-abort:
		return "", r
	case <-ctx.Done():
		return "", assistwire.EndAgentStop
	}
}

// Show asks the helper for the indicator.
func (s *pipeSession) Show() error { return s.write(assistwire.MsgShow, nil) }

// Capture asks for one frame and returns its tile payloads and the frame
// end payload, in order.
func (s *pipeSession) Capture(ctx context.Context) ([]frameMsg, error) {
	if err := s.write(assistwire.MsgCapture, nil); err != nil {
		return nil, err
	}
	t := time.NewTimer(15 * time.Second)
	defer t.Stop()
	var out []frameMsg
	for {
		select {
		case f := <-s.frames:
			out = append(out, f)
			if f.typ == assistwire.MsgFrameEnd {
				return out, nil
			}
		case <-s.stopped:
			return nil, errors.New("helper stopped")
		case <-t.C:
			return nil, errors.New("helper did not answer a capture in time")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Close ends the helper (it removes the indicator and exits).
func (s *pipeSession) Close() {
	done := make(chan struct{})
	go func() {
		_ = s.write(assistwire.MsgEnd, nil)
		close(done)
	}()
	select {
	case <-done:
		// The session is over only once the helper has removed the
		// sharing bar and exited: wait for its output to end.
		select {
		case <-s.exited:
		case <-time.After(5 * time.Second):
		}
	case <-time.After(3 * time.Second):
	}
	_ = s.conn.Close()
	s.stop(assistwire.EndHelperExited)
}
