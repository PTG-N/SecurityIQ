// Package helper is the user-session half of view-only remote assistance
// (docs/agent/REMOTE-ASSISTANCE.md section 8.1). The agent service starts
// its own executable as `securityiq-agent assist-helper` in the logged-in
// user's session; Serve then speaks the assistwire protocol on the
// process's stdin and stdout:
//
//	service -> helper   MsgPrompt (JSON assistwire.Prompt), MsgShow,
//	                    MsgCapture (one frame), MsgEnd
//	helper  -> service  MsgConsent, MsgTile..., MsgFrameEnd, MsgStopped
//
// The helper captures only after the user accepted and the service asked
// for the indicator; a capture request before that is refused. It has no
// way to receive input events, files or commands.
package helper

import (
	"encoding/json"
	"errors"
	"image"
	"io"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/assistwire"
)

// UI is what the platform provides in the user's session.
type UI interface {
	// Consent shows the prompt (default No) and returns an
	// assistwire.Consent* outcome; no answer within timeout is
	// ConsentTimeout.
	Consent(p assistwire.Prompt, timeout time.Duration) string
	// ShowIndicator shows the always-on-top "sharing" bar with a Stop
	// button; onStop is called (once) when the user presses it or closes
	// the bar. The returned function removes the bar.
	ShowIndicator(p assistwire.Prompt, onStop func()) (hide func(), err error)
	// Capture returns the whole virtual screen.
	Capture() (*image.RGBA, error)
}

// Exit codes of Serve.
const (
	ExitOK          = 0
	ExitDeclined    = 3
	ExitProtocol    = 4
	ExitUnsupported = 5
)

// Serve runs one session on in/out with ui and returns the exit code.
func Serve(in io.Reader, out io.Writer, ui UI) int {
	var wmu sync.Mutex
	write := func(typ byte, p []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return assistwire.WriteMsg(out, typ, p)
	}
	typ, raw, err := assistwire.ReadMsg(in, 64<<10)
	if err != nil || typ != assistwire.MsgPrompt {
		return ExitProtocol
	}
	var p assistwire.Prompt
	if err := json.Unmarshal(raw, &p); err != nil || p.Technician == "" || p.Reason == "" {
		_ = write(assistwire.MsgConsent, []byte(assistwire.ConsentError))
		return ExitProtocol
	}
	timeout := time.Duration(p.ConsentSeconds) * time.Second
	if timeout < 15*time.Second || timeout > 5*time.Minute {
		timeout = time.Minute
	}
	outcome := ui.Consent(p, timeout)
	switch outcome {
	case assistwire.ConsentAccepted, assistwire.ConsentDeclined, assistwire.ConsentTimeout:
	default:
		outcome = assistwire.ConsentError
	}
	if err := write(assistwire.MsgConsent, []byte(outcome)); err != nil || outcome != assistwire.ConsentAccepted {
		return ExitDeclined
	}

	shown := false
	var hide func()
	defer func() {
		if hide != nil {
			hide()
		}
	}()
	var stopOnce sync.Once
	onStop := func() {
		stopOnce.Do(func() { _ = write(assistwire.MsgStopped, []byte(assistwire.EndUserStop)) })
	}
	tiler := assistwire.NewTiler()
	for {
		typ, _, err := assistwire.ReadMsg(in, 4<<10)
		if err != nil {
			// The service went away: end, removing the bar.
			if errors.Is(err, io.EOF) {
				return ExitOK
			}
			return ExitProtocol
		}
		switch typ {
		case assistwire.MsgShow:
			if !shown {
				h, err := ui.ShowIndicator(p, onStop)
				if err != nil {
					// No indicator, no sharing.
					_ = write(assistwire.MsgStopped, []byte(assistwire.EndError))
					return ExitProtocol
				}
				hide, shown = h, true
			}
		case assistwire.MsgCapture:
			if !shown {
				// Never capture before the indicator is up.
				return ExitProtocol
			}
			img, err := ui.Capture()
			if err != nil {
				// A transient failure (secure desktop, display change):
				// an empty frame, the session goes on.
				if werr := write(assistwire.MsgFrameEnd, assistwire.EncodeFrameEnd(tiler.Seq())); werr != nil {
					return ExitProtocol
				}
				continue
			}
			tiles, seq, err := tiler.Frame(img)
			if err != nil {
				_ = write(assistwire.MsgFrameEnd, assistwire.EncodeFrameEnd(tiler.Seq()))
				continue
			}
			for _, t := range tiles {
				if err := write(assistwire.MsgTile, t.Payload()); err != nil {
					return ExitProtocol
				}
			}
			if err := write(assistwire.MsgFrameEnd, assistwire.EncodeFrameEnd(seq)); err != nil {
				return ExitProtocol
			}
		case assistwire.MsgEnd:
			return ExitOK
		default:
			return ExitProtocol
		}
	}
}
