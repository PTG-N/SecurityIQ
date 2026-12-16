package assist

import (
	"context"
	"encoding/json"
	"image"
	"image/color"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/assistwire"
	"github.com/securityiq/agent/internal/modules/assist/helper"
)

// fixture is a fake desktop for the local-pilot e2e and unit tests. It runs
// the real helper protocol (helper.Serve) in process with a UI driven by
// files in dir:
//
//	prompt.json     written when the consent prompt is "shown"
//	consent         written by the test: "accept" or "decline" (consumed)
//	indicator.json  {"visible": true|false, ...}
//	stop            written by the test: the user pressed Stop (consumed)
//	captures.txt    how many frames were captured so far
//	nouser          present: nobody is logged on
//
// It is reachable from New only in builds with the assistfixture tag
// (fixture_tag.go); release builds cannot select it.
type fixture struct {
	dir      string
	captures atomic.Int64
	frame    atomic.Int64
}

func newFixture(dir string) *fixture {
	f := &fixture{dir: dir}
	if raw, err := os.ReadFile(filepath.Join(dir, "captures.txt")); err == nil {
		n, _ := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		f.captures.Store(n)
	}
	return f
}

func (f *fixture) Name() string { return "fixture" }

func (f *fixture) path(n string) string { return filepath.Join(f.dir, n) }

func (f *fixture) writeJSON(name string, v interface{}) {
	raw, _ := json.MarshalIndent(v, "", "  ")
	tmp := f.path(name + ".tmp")
	if os.WriteFile(tmp, raw, 0o644) != nil {
		return
	}
	// On Windows a rename over a file that a reader has open fails for a
	// moment; retry so the state the test reads is never lost.
	for i := 0; i < 50; i++ {
		if os.Rename(tmp, f.path(name)) == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type fixtureConn struct {
	io.Reader
	io.Writer
	closeFn func()
	once    sync.Once
}

func (c *fixtureConn) Close() error { c.once.Do(c.closeFn); return nil }

// Open starts helper.Serve in process, as the Windows service starts the
// helper process.
func (f *fixture) Open(ctx context.Context) (HelperConn, error) {
	if _, err := os.Stat(f.path("nouser")); err == nil {
		return nil, ErrNoUser
	}
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	go func() {
		helper.Serve(toR, fromW, &fixtureUI{f: f})
		fromW.Close()
		toR.Close()
	}()
	return &fixtureConn{Reader: fromR, Writer: toW, closeFn: func() { toW.Close(); fromR.Close() }}, nil
}

type fixtureUI struct{ f *fixture }

func (u *fixtureUI) Consent(p assistwire.Prompt, timeout time.Duration) string {
	u.f.writeJSON("prompt.json", map[string]interface{}{"shown_at": time.Now().UTC(), "text": p.Text(), "prompt": p})
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(u.f.path("consent")); err == nil {
			_ = os.Remove(u.f.path("consent"))
			switch strings.TrimSpace(string(raw)) {
			case "accept":
				return assistwire.ConsentAccepted
			case "decline":
				return assistwire.ConsentDeclined
			default:
				return assistwire.ConsentError
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return assistwire.ConsentTimeout
}

func (u *fixtureUI) ShowIndicator(p assistwire.Prompt, onStop func()) (func(), error) {
	u.f.writeJSON("indicator.json", map[string]interface{}{"visible": true, "session_id": p.SessionID, "technician": p.Technician,
		"text": "Your screen is being shared with " + p.Technician + " (view only). [Stop sharing]"})
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if _, err := os.Stat(u.f.path("stop")); err == nil {
					_ = os.Remove(u.f.path("stop"))
					onStop()
					return
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			u.f.writeJSON("indicator.json", map[string]interface{}{"visible": false, "session_id": p.SessionID})
		})
	}, nil
}

// Capture draws a 320x192 test card whose moving bar changes a few tiles
// per frame.
func (u *fixtureUI) Capture() (*image.RGBA, error) {
	n := u.f.captures.Add(1)
	_ = os.WriteFile(u.f.path("captures.txt"), []byte(strconv.FormatInt(n, 10)), 0o644)
	fr := int(u.f.frame.Add(1))
	img := image.NewRGBA(image.Rect(0, 0, 320, 192))
	for y := 0; y < 192; y++ {
		for x := 0; x < 320; x++ {
			c := color.RGBA{uint8(x * 255 / 320), uint8(y * 255 / 192), 0x40, 255}
			if (x/40+fr)%8 == 0 {
				c = color.RGBA{0xff, 0xc8, 0x00, 255}
			}
			img.SetRGBA(x, y, c)
		}
	}
	return img, nil
}
