package helper

import (
	"encoding/json"
	"errors"
	"image"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/assistwire"
)

type fakeUI struct {
	answer   string
	captures atomic.Int32
	shown    atomic.Bool
	hidden   atomic.Bool
	onStop   func()
	mu       sync.Mutex
}

func (f *fakeUI) Consent(assistwire.Prompt, time.Duration) string { return f.answer }
func (f *fakeUI) ShowIndicator(_ assistwire.Prompt, onStop func()) (func(), error) {
	f.mu.Lock()
	f.onStop = onStop
	f.mu.Unlock()
	f.shown.Store(true)
	return func() { f.hidden.Store(true) }, nil
}
func (f *fakeUI) Capture() (*image.RGBA, error) {
	f.captures.Add(1)
	return image.NewRGBA(image.Rect(0, 0, 200, 100)), nil
}

type pipes struct {
	toHelper   *io.PipeWriter
	fromHelper *io.PipeReader
	done       chan int
}

func start(ui UI) *pipes {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &pipes{toHelper: inW, fromHelper: outR, done: make(chan int, 1)}
	go func() {
		code := Serve(inR, outW, ui)
		outW.Close()
		p.done <- code
	}()
	return p
}

func (p *pipes) send(t *testing.T, typ byte, payload []byte) {
	t.Helper()
	if err := assistwire.WriteMsg(p.toHelper, typ, payload); err != nil {
		t.Fatal(err)
	}
}

func (p *pipes) read(t *testing.T) (byte, []byte) {
	t.Helper()
	typ, b, err := assistwire.ReadMsg(p.fromHelper, 0)
	if err != nil {
		t.Fatal(err)
	}
	return typ, b
}

func prompt() []byte {
	b, _ := json.Marshal(assistwire.Prompt{SessionID: "s1", Technician: "t@x.example", Reason: "help", ConsentSeconds: 30})
	return b
}

func TestDeclinedNeverCaptures(t *testing.T) {
	for _, answer := range []string{assistwire.ConsentDeclined, assistwire.ConsentTimeout, "weird"} {
		ui := &fakeUI{answer: answer}
		p := start(ui)
		p.send(t, assistwire.MsgPrompt, prompt())
		typ, b := p.read(t)
		want := answer
		if answer == "weird" {
			want = assistwire.ConsentError
		}
		if typ != assistwire.MsgConsent || string(b) != want {
			t.Fatalf("%s: got %c %q", answer, typ, b)
		}
		// The helper exits; a capture request goes nowhere.
		if code := <-p.done; code != ExitDeclined {
			t.Fatalf("%s: exit %d", answer, code)
		}
		if ui.captures.Load() != 0 || ui.shown.Load() {
			t.Fatalf("%s: captured %d, shown %v", answer, ui.captures.Load(), ui.shown.Load())
		}
	}
}

func TestNoCaptureBeforeIndicator(t *testing.T) {
	ui := &fakeUI{answer: assistwire.ConsentAccepted}
	p := start(ui)
	p.send(t, assistwire.MsgPrompt, prompt())
	if typ, b := p.read(t); typ != assistwire.MsgConsent || string(b) != assistwire.ConsentAccepted {
		t.Fatalf("%c %q", typ, b)
	}
	p.send(t, assistwire.MsgCapture, nil)
	if code := <-p.done; code != ExitProtocol || ui.captures.Load() != 0 {
		t.Fatalf("capture before the indicator: exit %d, %d captures", code, ui.captures.Load())
	}
}

func TestAcceptedStreamsThenStop(t *testing.T) {
	ui := &fakeUI{answer: assistwire.ConsentAccepted}
	p := start(ui)
	p.send(t, assistwire.MsgPrompt, prompt())
	p.read(t)
	p.send(t, assistwire.MsgShow, nil)
	p.send(t, assistwire.MsgCapture, nil)
	tiles := 0
	for {
		typ, b := p.read(t)
		if typ == assistwire.MsgTile {
			if _, _, err := assistwire.DecodeTile(b); err != nil {
				t.Fatal(err)
			}
			tiles++
			continue
		}
		if typ != assistwire.MsgFrameEnd {
			t.Fatalf("unexpected %c", typ)
		}
		break
	}
	if tiles != 2 || !ui.shown.Load() {
		t.Fatalf("tiles %d shown %v", tiles, ui.shown.Load())
	}
	// The user presses Stop.
	ui.mu.Lock()
	stop := ui.onStop
	ui.mu.Unlock()
	go stop()
	typ, b := p.read(t)
	stop() // once only: no second message
	if typ != assistwire.MsgStopped || string(b) != assistwire.EndUserStop {
		t.Fatalf("%c %q", typ, b)
	}
	p.send(t, assistwire.MsgEnd, nil)
	if code := <-p.done; code != ExitOK || !ui.hidden.Load() {
		t.Fatalf("exit %d hidden %v", code, ui.hidden.Load())
	}
}

func TestServiceGoneRemovesBar(t *testing.T) {
	ui := &fakeUI{answer: assistwire.ConsentAccepted}
	p := start(ui)
	p.send(t, assistwire.MsgPrompt, prompt())
	p.read(t)
	p.send(t, assistwire.MsgShow, nil)
	time.Sleep(50 * time.Millisecond)
	p.toHelper.Close()
	if code := <-p.done; code != ExitOK || !ui.hidden.Load() {
		t.Fatalf("exit %d hidden %v", code, ui.hidden.Load())
	}
}

func TestBadPrompt(t *testing.T) {
	p := start(&fakeUI{answer: assistwire.ConsentAccepted})
	p.send(t, assistwire.MsgPrompt, []byte(`{"technician":""}`))
	if typ, b := p.read(t); typ != assistwire.MsgConsent || string(b) != assistwire.ConsentError {
		t.Fatalf("%c %q", typ, b)
	}
	if code := <-p.done; code != ExitProtocol {
		t.Fatal(code)
	}
	if !errors.Is(io.EOF, io.EOF) {
		t.Fatal()
	}
}
