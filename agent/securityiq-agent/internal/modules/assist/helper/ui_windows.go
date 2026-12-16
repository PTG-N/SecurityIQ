//go:build windows

package helper

import (
	"errors"
	"fmt"
	"image"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/securityiq/agent/internal/assistwire"
)

// The Windows UI runs in the logged-in user's session (the service starts
// this process there, REMOTE-ASSISTANCE.md 8.1): a system-modal Yes/No
// prompt with No as the default, an always-on-top bar with a Stop button,
// and GDI capture of the virtual screen. Plain user32/gdi32 calls, no cgo.

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procMessageBoxW           = user32.NewProc("MessageBoxW")
	procMessageBoxTimeoutW    = user32.NewProc("MessageBoxTimeoutW")
	procSetProcessDPIAware    = user32.NewProc("SetProcessDPIAware")
	procGetSystemMetrics      = user32.NewProc("GetSystemMetrics")
	procGetDC                 = user32.NewProc("GetDC")
	procReleaseDC             = user32.NewProc("ReleaseDC")
	procRegisterClassExW      = user32.NewProc("RegisterClassExW")
	procCreateWindowExW       = user32.NewProc("CreateWindowExW")
	procDefWindowProcW        = user32.NewProc("DefWindowProcW")
	procDestroyWindow         = user32.NewProc("DestroyWindow")
	procGetMessageW           = user32.NewProc("GetMessageW")
	procTranslateMessage      = user32.NewProc("TranslateMessage")
	procDispatchMessageW      = user32.NewProc("DispatchMessageW")
	procPostMessageW          = user32.NewProc("PostMessageW")
	procSendMessageW          = user32.NewProc("SendMessageW")
	procPostQuitMessage       = user32.NewProc("PostQuitMessage")
	procSetWindowPos          = user32.NewProc("SetWindowPos")
	procSetTimer              = user32.NewProc("SetTimer")
	procLoadCursorW           = user32.NewProc("LoadCursorW")
	procSetWindowDisplayAffin = user32.NewProc("SetWindowDisplayAffinity")
	procGetModuleHandleW      = kernel32.NewProc("GetModuleHandleW")
	procCreateCompatibleDC    = gdi32.NewProc("CreateCompatibleDC")
	procCreateDIBSection      = gdi32.NewProc("CreateDIBSection")
	procSelectObject          = gdi32.NewProc("SelectObject")
	procBitBlt                = gdi32.NewProc("BitBlt")
	procDeleteObject          = gdi32.NewProc("DeleteObject")
	procDeleteDC              = gdi32.NewProc("DeleteDC")
	procCreateSolidBrush      = gdi32.NewProc("CreateSolidBrush")
	procGetStockObject        = gdi32.NewProc("GetStockObject")
)

const (
	mbYesNo         = 0x00000004
	mbIconQuestion  = 0x00000020
	mbDefButton2    = 0x00000100
	mbSystemModal   = 0x00001000
	mbSetForeground = 0x00010000
	mbTopmost       = 0x00040000
	idYes           = 6
	idNo            = 7
	mbTimedOut      = 32000

	smCXScreen        = 0
	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79

	srcCopy    = 0x00CC0020
	captureBlt = 0x40000000

	wsExTopmost    = 0x00000008
	wsExToolWindow = 0x00000080
	wsPopup        = 0x80000000
	wsVisible      = 0x10000000
	wsBorder       = 0x00800000
	wsChild        = 0x40000000
	wsTabStop      = 0x00010000
	ssCenterImage  = 0x00000200
	bsPushButton   = 0x00000000

	wmDestroy  = 0x0002
	wmClose    = 0x0010
	wmSetFont  = 0x0030
	wmCommand  = 0x0111
	wmTimer    = 0x0113
	wmHide     = 0x8000 + 1 // WM_APP + 1: remove the bar
	bmClick    = 0x00F5
	idcArrow   = 32512
	stopButton = 100

	hwndTopmost    = ^uintptr(0) // (HWND)-1
	swpNoSize      = 0x0001
	swpNoMove      = 0x0002
	swpNoActivate  = 0x0010
	swpShowWindow  = 0x0040
	wdaExcludeCapt = 0x00000011
	defaultGUIFont = 17

	barWidth  = 640
	barHeight = 44
)

type winUI struct{}

var dpiOnce sync.Once

// NewPlatformUI returns the Windows UI. The process is made DPI-aware so
// capture sees physical pixels.
func NewPlatformUI() (UI, error) {
	dpiOnce.Do(func() { _, _, _ = procSetProcessDPIAware.Call() })
	return &winUI{}, nil
}

func utf16(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("?")
	}
	return p
}

// Consent: system-modal, top-most, Yes/No with No as the default button.
// MessageBoxTimeoutW (exported by user32 since Windows XP) closes the box
// at the timeout; without it, MessageBoxW and a timer that reports a
// timeout (the box is closed when this process exits).
func (u *winUI) Consent(p assistwire.Prompt, timeout time.Duration) string {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	text, title := utf16(p.Text()), utf16("SecurityIQ remote assistance")
	flags := uintptr(mbYesNo | mbIconQuestion | mbDefButton2 | mbSystemModal | mbSetForeground | mbTopmost)
	var ret uintptr
	if procMessageBoxTimeoutW.Find() == nil {
		ret, _, _ = procMessageBoxTimeoutW.Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), flags, 0,
			uintptr(timeout/time.Millisecond))
	} else {
		ch := make(chan uintptr, 1)
		go func() {
			runtime.LockOSThread()
			r, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), flags)
			ch <- r
		}()
		select {
		case ret = <-ch:
		case <-time.After(timeout):
			return assistwire.ConsentTimeout
		}
	}
	switch ret {
	case idYes:
		return assistwire.ConsentAccepted
	case idNo:
		return assistwire.ConsentDeclined
	case mbTimedOut:
		return assistwire.ConsentTimeout
	default:
		return assistwire.ConsentError
	}
}

// ── indicator ──────────────────────────────────────────────────────────────

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type msg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	PtX     int32
	PtY     int32
	Private uint32
}

var (
	classOnce sync.Once
	classErr  error
	className = utf16("SecurityIQAssistIndicator")
	barsMu    sync.Mutex
	bars      = map[uintptr]*bar{} // top-level window -> its state
)

type bar struct {
	once   sync.Once
	onStop func()
	button uintptr
}

func (b *bar) stop() { b.once.Do(func() { go b.onStop() }) }

func wndProc(hwnd, m, wParam, lParam uintptr) uintptr {
	barsMu.Lock()
	b := bars[hwnd]
	barsMu.Unlock()
	switch m {
	case wmCommand:
		if b != nil && wParam&0xffff == stopButton {
			b.stop()
			return 0
		}
	case wmClose:
		// Closing the bar (Alt+F4) also stops sharing; the service then
		// ends the session and removes the bar.
		if b != nil {
			b.stop()
		}
		return 0
	case wmTimer:
		_, _, _ = procSetWindowPos.Call(hwnd, hwndTopmost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoActivate|swpShowWindow)
		return 0
	case wmHide:
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		barsMu.Lock()
		delete(bars, hwnd)
		barsMu.Unlock()
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, m, wParam, lParam)
	return r
}

func registerClass() error {
	classOnce.Do(func() {
		inst, _, _ := procGetModuleHandleW.Call(0)
		cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
		brush, _, _ := procCreateSolidBrush.Call(0x0000C8FF) // amber, COLORREF 0x00BBGGRR
		wc := wndClassEx{WndProc: syscall.NewCallback(wndProc), Instance: inst, Cursor: cursor, Background: brush, ClassName: className}
		wc.Size = uint32(unsafe.Sizeof(wc))
		if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
			classErr = fmt.Errorf("RegisterClassExW: %v", err)
		}
	})
	return classErr
}

// Indicator is one shown bar (exported for the Windows tests).
type Indicator struct {
	hwnd, button uintptr
	done         chan struct{}
}

// ClickStop presses the Stop button as a user would (tests).
func (i *Indicator) ClickStop() { _, _, _ = procSendMessageW.Call(i.button, bmClick, 0, 0) }

// Hide removes the bar and waits for its thread.
func (i *Indicator) Hide() {
	_, _, _ = procPostMessageW.Call(i.hwnd, wmHide, 0, 0)
	select {
	case <-i.done:
	case <-time.After(5 * time.Second):
	}
}

// NewIndicator creates the bar on its own locked OS thread with a message
// loop until Hide.
func NewIndicator(p assistwire.Prompt, onStop func()) (*Indicator, error) {
	if err := registerClass(); err != nil {
		return nil, err
	}
	ready := make(chan error, 1)
	ind := &Indicator{done: make(chan struct{})}
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(ind.done)
		inst, _, _ := procGetModuleHandleW.Call(0)
		cx, _, _ := procGetSystemMetrics.Call(smCXScreen)
		x := (int32(cx) - barWidth) / 2
		if x < 0 {
			x = 0
		}
		title := utf16("SecurityIQ: screen sharing")
		hwnd, _, err := procCreateWindowExW.Call(wsExTopmost|wsExToolWindow, uintptr(unsafe.Pointer(className)),
			uintptr(unsafe.Pointer(title)), wsPopup|wsVisible|wsBorder, uintptr(x), 0, barWidth, barHeight, 0, 0, inst, 0)
		if hwnd == 0 {
			ready <- fmt.Errorf("CreateWindowExW: %v", err)
			return
		}
		font, _, _ := procGetStockObject.Call(defaultGUIFont)
		label := utf16(fmt.Sprintf("Your screen is being shared with %s (view only).", p.Technician))
		st, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(utf16("STATIC"))), uintptr(unsafe.Pointer(label)),
			wsChild|wsVisible|ssCenterImage, 12, 4, barWidth-160, barHeight-10, hwnd, 0, inst, 0)
		btn, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(utf16("BUTTON"))), uintptr(unsafe.Pointer(utf16("Stop sharing"))),
			wsChild|wsVisible|wsTabStop|bsPushButton, barWidth-140, 6, 128, barHeight-14, hwnd, stopButton, inst, 0)
		if btn == 0 {
			_, _, _ = procDestroyWindow.Call(hwnd)
			ready <- errors.New("CreateWindowExW: no Stop button")
			return
		}
		for _, h := range []uintptr{st, btn} {
			_, _, _ = procSendMessageW.Call(h, wmSetFont, font, 1)
		}
		barsMu.Lock()
		bars[hwnd] = &bar{onStop: onStop, button: btn}
		barsMu.Unlock()
		// Keep the bar out of the shared picture (Windows 10 2004+); it
		// stays visible to the user. Failure is harmless.
		_, _, _ = procSetWindowDisplayAffin.Call(hwnd, wdaExcludeCapt)
		_, _, _ = procSetTimer.Call(hwnd, 1, 1000, 0)
		ind.hwnd, ind.button = hwnd, btn
		ready <- nil
		var m msg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				return
			}
			_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
	if err := <-ready; err != nil {
		return nil, err
	}
	return ind, nil
}

func (u *winUI) ShowIndicator(p assistwire.Prompt, onStop func()) (func(), error) {
	ind, err := NewIndicator(p, onStop)
	if err != nil {
		return nil, err
	}
	return ind.Hide, nil
}

// ── capture ────────────────────────────────────────────────────────────────

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type bitmapInfo struct {
	Header bitmapInfoHeader
	Colors [1]uint32
}

func metric(i uintptr) int32 {
	r, _, _ := procGetSystemMetrics.Call(i)
	return int32(r)
}

// Capture copies the whole virtual screen (every monitor) with GDI BitBlt
// into a top-down 32-bit DIB and converts BGRA to RGBA. The secure
// desktop (UAC, lock screen) is not readable from here: the copy fails or
// is black, and the caller sends an empty frame.
func (u *winUI) Capture() (*image.RGBA, error) { return CaptureScreen() }

// CaptureScreen is Capture, exported for the Windows tests.
func CaptureScreen() (*image.RGBA, error) {
	x, y := metric(smXVirtualScreen), metric(smYVirtualScreen)
	w, h := metric(smCXVirtualScreen), metric(smCYVirtualScreen)
	if w <= 0 || h <= 0 || w > assistwire.MaxScreen || h > assistwire.MaxScreen {
		return nil, fmt.Errorf("virtual screen %dx%d", w, h)
	}
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return nil, errors.New("GetDC failed (no desktop in this session)")
	}
	defer procReleaseDC.Call(0, screenDC)
	memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	if memDC == 0 {
		return nil, errors.New("CreateCompatibleDC failed")
	}
	defer procDeleteDC.Call(memDC)
	bmi := bitmapInfo{Header: bitmapInfoHeader{Width: w, Height: -h, Planes: 1, BitCount: 32}}
	bmi.Header.Size = uint32(unsafe.Sizeof(bmi.Header))
	var bits unsafe.Pointer
	hbmp, _, _ := procCreateDIBSection.Call(screenDC, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hbmp == 0 || bits == nil {
		return nil, errors.New("CreateDIBSection failed")
	}
	defer procDeleteObject.Call(hbmp)
	old, _, _ := procSelectObject.Call(memDC, hbmp)
	defer procSelectObject.Call(memDC, old)
	if r, _, err := procBitBlt.Call(memDC, 0, 0, uintptr(w), uintptr(h), screenDC, uintptr(x), uintptr(y), srcCopy|captureBlt); r == 0 {
		return nil, fmt.Errorf("BitBlt: %v", err)
	}
	n := int(w) * int(h) * 4
	src := unsafe.Slice((*byte)(bits), n)
	img := image.NewRGBA(image.Rect(0, 0, int(w), int(h)))
	for i := 0; i < n; i += 4 {
		img.Pix[i] = src[i+2]
		img.Pix[i+1] = src[i+1]
		img.Pix[i+2] = src[i]
		img.Pix[i+3] = 255
	}
	return img, nil
}
