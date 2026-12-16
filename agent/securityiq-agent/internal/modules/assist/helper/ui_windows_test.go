//go:build windows

package helper

import (
	"os"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/assistwire"
)

// These run the real user32/gdi32 code on the GitHub Windows runner, which
// has an interactive desktop. SIQ_REQUIRE_DESKTOP=1 (set in agent.yml)
// turns "no desktop" into a failure instead of a skip.
func needDesktop(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if os.Getenv("SIQ_REQUIRE_DESKTOP") == "1" {
		t.Fatalf("no usable desktop: %v", err)
	}
	t.Skipf("no usable desktop: %v", err)
}

func TestWindowsDesktopCapture(t *testing.T) {
	ui, _ := NewPlatformUI()
	img, err := ui.Capture()
	needDesktop(t, err)
	b := img.Bounds()
	if b.Dx() < 320 || b.Dy() < 200 {
		t.Fatalf("virtual screen %v", b)
	}
	tl := assistwire.NewTiler()
	tiles, seq, err := tl.Frame(img)
	if err != nil || seq != 1 || len(tiles) == 0 {
		t.Fatalf("first frame: %d tiles, %v", len(tiles), err)
	}
	for _, tile := range tiles[:min(5, len(tiles))] {
		if _, _, err := assistwire.DecodeTile(tile.Payload()); err != nil {
			t.Fatalf("tile: %v", err)
		}
	}
	bytes := 0
	for _, tile := range tiles {
		bytes += len(tile.PNG)
	}
	start := time.Now()
	img2, err := ui.Capture()
	if err != nil {
		t.Fatal(err)
	}
	again, _, _ := tl.Frame(img2)
	t.Logf("screen %dx%d: first frame %d tiles, %d PNG bytes; second capture+diff %v, %d changed tiles",
		b.Dx(), b.Dy(), len(tiles), bytes, time.Since(start), len(again))
}

func TestWindowsDesktopIndicatorStop(t *testing.T) {
	stopped := make(chan struct{})
	ind, err := NewIndicator(assistwire.Prompt{Technician: "ci@securityiq.invalid", Reason: "CI"}, func() { close(stopped) })
	needDesktop(t, err)
	defer ind.Hide()
	time.Sleep(300 * time.Millisecond)
	ind.ClickStop()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("pressing Stop sharing did not stop the session")
	}
	ind.Hide()
}

func TestWindowsDesktopConsentTimeout(t *testing.T) {
	if procMessageBoxTimeoutW.Find() != nil {
		t.Skip("MessageBoxTimeoutW not exported here")
	}
	ui, _ := NewPlatformUI()
	start := time.Now()
	got := ui.Consent(assistwire.Prompt{Technician: "ci@securityiq.invalid", Reason: "CI timeout test"}, time.Second)
	if got == assistwire.ConsentError {
		needDesktop(t, os.ErrInvalid)
	}
	if got != assistwire.ConsentTimeout {
		t.Fatalf("no answer gave %q, want timeout (declined)", got)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("timeout took %v", d)
	}
}
