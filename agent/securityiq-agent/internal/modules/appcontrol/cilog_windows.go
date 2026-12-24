//go:build windows

package appcontrol

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Windows half of the CodeIntegrity reader: EvtQuery over the operational
// channel, from a record id, oldest first. Read-only; no process is started.

func sysDLL(name string) *syscall.LazyDLL {
	dir := os.Getenv("SystemRoot")
	if dir == "" {
		dir = `C:\Windows`
	}
	return syscall.NewLazyDLL(dir + `\System32\` + name)
}

var (
	wevtapi             = sysDLL("wevtapi.dll")
	kernel32            = sysDLL("kernel32.dll")
	procEvtQuery        = wevtapi.NewProc("EvtQuery")
	procEvtNext         = wevtapi.NewProc("EvtNext")
	procEvtRender       = wevtapi.NewProc("EvtRender")
	procEvtClose        = wevtapi.NewProc("EvtClose")
	procQueryDosDevice  = kernel32.NewProc("QueryDosDeviceW")
	evtQueryChannelPath = uintptr(0x1)
	evtQueryReverse     = uintptr(0x200)
	evtRenderEventXML   = uintptr(1)
	errInsufficientBuf  = syscall.Errno(122)
)

type winEvents struct {
	mu      sync.Mutex
	volumes map[string]string // lower-case \device\harddiskvolumeN → C:
	at      time.Time
}

func newWinEvents() *winEvents { return &winEvents{} }

func (w *winEvents) query(xpath string, flags uintptr, max int) ([]string, error) {
	if err := procEvtQuery.Find(); err != nil {
		return nil, err
	}
	ch, _ := syscall.UTF16PtrFromString(ciChannel)
	q, _ := syscall.UTF16PtrFromString(xpath)
	h, _, e := procEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|flags)
	if h == 0 {
		return nil, fmt.Errorf("EvtQuery(%s): %v", ciChannel, e)
	}
	defer procEvtClose.Call(h)
	var out []string
	buf := make([]uint16, 16384)
	var hs [32]uintptr
	for len(out) < max {
		var got uint32
		r, _, _ := procEvtNext.Call(h, uintptr(len(hs)), uintptr(unsafe.Pointer(&hs[0])), 1000, 0, uintptr(unsafe.Pointer(&got)))
		if r == 0 || got == 0 {
			break
		}
		for i := uint32(0); i < got && int(i) < len(hs); i++ {
			if x, ok := renderXML(hs[i], &buf); ok && len(out) < max {
				out = append(out, x)
			}
			procEvtClose.Call(hs[i])
		}
	}
	return out, nil
}

func renderXML(h uintptr, buf *[]uint16) (string, bool) {
	for tries := 0; tries < 3; tries++ {
		var used, props uint32
		r, _, e := procEvtRender.Call(0, h, evtRenderEventXML, uintptr(len(*buf)*2), uintptr(unsafe.Pointer(&(*buf)[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if r != 0 {
			n := int(used / 2)
			if n > len(*buf) {
				n = len(*buf)
			}
			return syscall.UTF16ToString((*buf)[:n]), true
		}
		if e != errInsufficientBuf || used/2 > 1<<20 {
			return "", false
		}
		*buf = make([]uint16, used/2+16)
	}
	return "", false
}

func (w *winEvents) Latest(ctx context.Context) (uint64, error) {
	xs, err := w.query("*", evtQueryReverse, 1)
	if err != nil {
		return 0, err
	}
	for _, x := range xs {
		if n, ok := recordOf(x); ok {
			return n, nil
		}
	}
	return 0, nil
}

func (w *winEvents) Read(ctx context.Context, after uint64, max int) ([]string, error) {
	return w.query(ciQuery(after), 0, max)
}

// LocalPath maps \Device\HarddiskVolumeN\... to a drive letter path.
func (w *winEvents) LocalPath(nt string) string {
	low := strings.ToLower(nt)
	if !strings.HasPrefix(low, `\device\`) {
		return nt
	}
	w.mu.Lock()
	if w.volumes == nil || time.Since(w.at) > 10*time.Minute {
		w.volumes = dosDevices()
		w.at = time.Now()
	}
	vols := w.volumes
	w.mu.Unlock()
	for dev, drive := range vols {
		if strings.HasPrefix(low, dev+`\`) {
			return drive + nt[len(dev):]
		}
	}
	return nt
}

func dosDevices() map[string]string {
	out := map[string]string{}
	if procQueryDosDevice.Find() != nil {
		return out
	}
	buf := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		name, _ := syscall.UTF16PtrFromString(string(c) + ":")
		n, _, _ := procQueryDosDevice.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n == 0 {
			continue
		}
		target := syscall.UTF16ToString(buf[:n])
		if target != "" {
			out[strings.ToLower(target)] = string(c) + ":"
		}
	}
	return out
}
