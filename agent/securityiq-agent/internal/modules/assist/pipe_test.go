package assist

import (
	"context"
	"image"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/assistwire"
	"github.com/securityiq/agent/internal/modules/assist/helper"
)

// slowUI's capture takes a while, so the user's Stop lands while the
// helper is still writing a frame.
type slowUI struct {
	mu     sync.Mutex
	onStop func()
	hidden atomic.Bool
}

func (u *slowUI) Consent(assistwire.Prompt, time.Duration) string { return assistwire.ConsentAccepted }
func (u *slowUI) ShowIndicator(_ assistwire.Prompt, onStop func()) (func(), error) {
	u.mu.Lock()
	u.onStop = onStop
	u.mu.Unlock()
	return func() { u.hidden.Store(true) }, nil
}
func (u *slowUI) Capture() (*image.RGBA, error) {
	u.mu.Lock()
	stop := u.onStop
	u.mu.Unlock()
	go stop() // the user presses Stop mid-capture
	time.Sleep(200 * time.Millisecond)
	return image.NewRGBA(image.Rect(0, 0, 600, 400)), nil
}

type pipeConn struct {
	io.Reader
	io.Writer
	close func()
}

func (c pipeConn) Close() error { c.close(); return nil }

// Regression (local pilot): after Stop the service stopped reading, the
// helper blocked writing the rest of the frame and never removed the bar.
func TestStopDuringCaptureStillRemovesTheBar(t *testing.T) {
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	ui := &slowUI{}
	exited := make(chan int, 1)
	go func() { exited <- helper.Serve(toR, fromW, ui); fromW.Close() }()
	ps := newPipeSession(pipeConn{Reader: fromR, Writer: toW, close: func() { toW.Close(); fromR.Close() }})
	p := assistwire.Prompt{SessionID: "s", Technician: "t@x.example", Reason: "r", ConsentSeconds: 30}
	if out, _ := ps.Ask(context.Background(), p, nil); out != assistwire.ConsentAccepted {
		t.Fatal(out)
	}
	if err := ps.Show(); err != nil {
		t.Fatal(err)
	}
	_, _ = ps.Capture(context.Background()) // may end with "helper stopped"
	select {
	case <-ps.Stopped():
	case <-time.After(5 * time.Second):
		t.Fatal("Stop not seen")
	}
	done := make(chan struct{})
	go func() { ps.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked")
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the helper did not exit")
	}
	if !ui.hidden.Load() {
		t.Fatal("the sharing bar was not removed")
	}
}
