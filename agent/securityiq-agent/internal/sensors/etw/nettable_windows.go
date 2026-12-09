//go:build windows

package etw

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	// iphlpapi.dll and wtsapi32.dll are not KnownDLLs: load them from the
	// system directory by absolute path (no DLL planting).
	iphlpapi                 = syscall.NewLazyDLL(systemDirectory() + `\iphlpapi.dll`)
	procGetExtendedTCPTable  = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUDPTable  = iphlpapi.NewProc("GetExtendedUdpTable")
	tcpTableOwnerPIDListener = uintptr(3) // TCP_TABLE_OWNER_PID_LISTENER
	udpTableOwnerPID         = uintptr(1) // UDP_TABLE_OWNER_PID
)

const (
	afInet  = 2
	afInet6 = 23
)

// ownerTable calls GetExtendedTcpTable / GetExtendedUdpTable, growing the
// buffer as asked. Works without administrator rights.
func ownerTable(proc *syscall.LazyProc, af, class uintptr) ([]byte, error) {
	size := uint32(16 << 10)
	for attempt := 0; attempt < 5; attempt++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, af, class, 0)
		switch r {
		case errorSuccess:
			return buf[:min(int(size), len(buf))], nil
		case errorInsufficientBuffer:
			if size > 64<<20 {
				return nil, fmt.Errorf("%s: table too large (%d bytes)", proc.Name, size)
			}
			size += 4096 // the table may grow between the two calls
			continue
		default:
			return nil, fmt.Errorf("%s: %w", proc.Name, syscall.Errno(r))
		}
	}
	return nil, fmt.Errorf("%s: table keeps growing", proc.Name)
}

// Listeners returns every listening TCP socket and bound UDP socket with its
// owning PID, IPv4 and IPv6. A family that fails is skipped; the error is
// returned only when every table failed.
func Listeners() ([]Listener, error) {
	type src struct {
		proc  *syscall.LazyProc
		af    uintptr
		class uintptr
		parse func([]byte) ([]Listener, error)
	}
	var out []Listener
	var errs []error
	for _, s := range []src{
		{procGetExtendedTCPTable, afInet, tcpTableOwnerPIDListener, ParseTCP4Listeners},
		{procGetExtendedTCPTable, afInet6, tcpTableOwnerPIDListener, ParseTCP6Listeners},
		{procGetExtendedUDPTable, afInet, udpTableOwnerPID, ParseUDP4},
		{procGetExtendedUDPTable, afInet6, udpTableOwnerPID, ParseUDP6},
	} {
		b, err := ownerTable(s.proc, s.af, s.class)
		if err == nil {
			var ls []Listener
			if ls, err = s.parse(b); err == nil {
				out = append(out, ls...)
				continue
			}
		}
		errs = append(errs, err)
	}
	if len(errs) == 4 {
		return nil, errs[0]
	}
	return out, nil
}
