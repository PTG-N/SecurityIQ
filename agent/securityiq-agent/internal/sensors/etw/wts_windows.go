//go:build windows

package etw

import (
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"
)

var (
	wtsapi32                        = syscall.NewLazyDLL(systemDirectory() + `\wtsapi32.dll`)
	procWTSEnumerateSessionsW       = wtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSQuerySessionInformationW = wtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory               = wtsapi32.NewProc("WTSFreeMemory")
)

// WTS_INFO_CLASS values.
const (
	wtsUserName      = 5
	wtsDomainName    = 7
	wtsClientAddress = 14
)

// wtsSessionInfoW is WTS_SESSION_INFOW: DWORD, LPWSTR, enum. Go's layout
// matches C on both 32- and 64-bit Windows.
type wtsSessionInfoW struct {
	SessionID   uint32
	StationName *uint16
	State       uint32
}

// utf16PtrString reads a NUL-terminated UTF-16 string (bounded).
func utf16PtrString(p *uint16) string {
	if p == nil {
		return ""
	}
	n := 0
	for ptr := unsafe.Pointer(p); n < 1024 && *(*uint16)(ptr) != 0; n++ {
		ptr = unsafe.Add(ptr, 2)
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}

func querySession(id uint32, class uintptr) ([]byte, error) {
	var buf *byte
	var n uint32
	r, _, e := procWTSQuerySessionInformationW.Call(0, uintptr(id), class,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return nil, e
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	if buf == nil || n == 0 || n > 4096 {
		return nil, nil
	}
	return append([]byte(nil), unsafe.Slice(buf, n)...), nil
}

func querySessionString(id uint32, class uintptr) string {
	b, err := querySession(id, class)
	if err != nil || len(b) < 2 {
		return ""
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return syscall.UTF16ToString(u)
}

// clientAddress decodes WTS_CLIENT_ADDRESS {DWORD AddressFamily; BYTE
// Address[20]}: for AF_INET the IPv4 address is at Address[2:6].
func clientAddress(id uint32) string {
	b, err := querySession(id, wtsClientAddress)
	if err != nil || len(b) < 24 {
		return ""
	}
	if b[0] == afInet {
		a := netip.AddrFrom4([4]byte(b[4+2 : 4+6]))
		if !a.IsUnspecified() {
			return a.String()
		}
	}
	return ""
}

// Sessions lists the local terminal-services sessions with their user.
// Querying other sessions' user names needs SYSTEM or administrator
// rights; unelevated, only the caller's own session has a user.
func Sessions() ([]WTSSession, error) {
	var info *wtsSessionInfoW
	var count uint32
	r, _, e := procWTSEnumerateSessionsW.Call(0, 0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&count)))
	if r == 0 {
		return nil, fmt.Errorf("WTSEnumerateSessionsW: %w", e)
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(info)))
	if count > 4096 {
		count = 4096
	}
	out := make([]WTSSession, 0, count)
	for _, si := range unsafe.Slice(info, count) {
		s := WTSSession{ID: si.SessionID, Station: utf16PtrString(si.StationName), State: si.State}
		s.User = querySessionString(s.ID, wtsUserName)
		if s.User != "" {
			s.Domain = querySessionString(s.ID, wtsDomainName)
			if s.ID != 0 && s.Station != "Console" {
				s.Client = clientAddress(s.ID)
			}
		}
		out = append(out, s)
	}
	return out, nil
}
