//go:build windows

package etw

// Security event log subscription (wevtapi.dll, pull mode) and the audit
// policy check that decides whether it can replace the WTS session poller
// as the logon source. See seclog.go for the design.

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"syscall"
	"unsafe"
)

var (
	// wevtapi.dll is not a KnownDLL: load it from the system directory.
	wevtapi = syscall.NewLazyDLL(systemDirectory() + `\wevtapi.dll`)

	procEvtSubscribe = wevtapi.NewProc("EvtSubscribe")
	procEvtNext      = wevtapi.NewProc("EvtNext")
	procEvtRender    = wevtapi.NewProc("EvtRender")
	procEvtClose     = wevtapi.NewProc("EvtClose")

	procCreateEventW        = kernel32.NewProc("CreateEventW")
	procResetEvent          = kernel32.NewProc("ResetEvent")
	procWaitForSingleObject = kernel32.NewProc("WaitForSingleObject")

	procAuditQuerySystemPolicy = advapi32.NewProc("AuditQuerySystemPolicy")
	procAuditFree              = advapi32.NewProc("AuditFree")
	procLookupPrivilegeValueW  = advapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTokenPrivileges  = advapi32.NewProc("AdjustTokenPrivileges")
)

const (
	evtSubscribeToFutureEvents = 1
	evtRenderEventXML          = 1
	errorNoMoreItems           = 259
	waitTimeout                = 0x102

	// secBatch events are fetched per EvtNext; secPerWake bounds the work
	// per wake-up (about one second): beyond it the rest stays queued in
	// the subscription and is read on the next wake (back-pressure, no
	// loss, until the Security log itself wraps).
	secBatch   = 32
	secPerWake = 400
)

// SecLogSubscription is a pull subscription to logon events of the
// Security channel, from now on (no history).
type SecLogSubscription struct {
	sub, signal uintptr
	// Lagging is set while wake-ups hit secPerWake (events are queued).
	Lagging atomic.Bool
}

// SubscribeSecurityLogons subscribes to 4624/4625/4634/4647. It fails
// without read access to the Security log (the agent must run as SYSTEM).
func SubscribeSecurityLogons() (*SecLogSubscription, error) {
	if err := procEvtSubscribe.Find(); err != nil {
		return nil, err
	}
	sig, _, e := procCreateEventW.Call(0, 1, 1, 0) // manual reset, initially signalled
	if sig == 0 {
		return nil, fmt.Errorf("CreateEventW: %v", e)
	}
	ch, _ := syscall.UTF16PtrFromString("Security")
	q, _ := syscall.UTF16PtrFromString(SecLogonQuery)
	h, _, e := procEvtSubscribe.Call(0, sig, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), 0, 0, 0, evtSubscribeToFutureEvents)
	if h == 0 {
		syscall.CloseHandle(syscall.Handle(sig))
		return nil, fmt.Errorf("EvtSubscribe(Security): %v", e)
	}
	return &SecLogSubscription{sub: h, signal: sig}, nil
}

// Close ends the subscription.
func (s *SecLogSubscription) Close() {
	if s.sub != 0 {
		procEvtClose.Call(s.sub)
		s.sub = 0
	}
	if s.signal != 0 {
		syscall.CloseHandle(syscall.Handle(s.signal))
		s.signal = 0
	}
}

// Run delivers each rendered event (XML) to fn until ctx ends. It wakes on
// the subscription's signal or every second.
func (s *SecLogSubscription) Run(ctx context.Context, fn func(xml string)) error {
	buf := make([]uint16, 4096)
	for ctx.Err() == nil {
		r, _, e := procWaitForSingleObject.Call(s.signal, 1000)
		if r != 0 && r != waitTimeout {
			return fmt.Errorf("WaitForSingleObject: %v", e)
		}
		n, err := s.drain(fn, &buf)
		if err != nil {
			return err
		}
		s.Lagging.Store(n >= secPerWake)
		if n < secPerWake {
			procResetEvent.Call(s.signal)
		}
	}
	return nil
}

func (s *SecLogSubscription) drain(fn func(string), buf *[]uint16) (int, error) {
	total := 0
	var hs [secBatch]uintptr
	for total < secPerWake {
		var got uint32
		ok, _, e := procEvtNext.Call(s.sub, secBatch, uintptr(unsafe.Pointer(&hs[0])), 0, 0, uintptr(unsafe.Pointer(&got)))
		if ok == 0 {
			if errno, _ := e.(syscall.Errno); errno == errorNoMoreItems {
				return total, nil
			}
			return total, fmt.Errorf("EvtNext: %v", e)
		}
		for i := uint32(0); i < got && int(i) < len(hs); i++ {
			if x, err := render(hs[i], buf); err == nil {
				fn(x)
			}
			procEvtClose.Call(hs[i])
		}
		total += int(got)
		if got == 0 {
			return total, nil
		}
	}
	return total, nil
}

// render returns the event as XML, growing buf as needed (bounded).
func render(h uintptr, buf *[]uint16) (string, error) {
	for attempt := 0; attempt < 2; attempt++ {
		var used, props uint32
		b := *buf
		ok, _, e := procEvtRender.Call(0, h, evtRenderEventXML, uintptr(len(b)*2), uintptr(unsafe.Pointer(&b[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if ok != 0 {
			n := int(used / 2)
			if n > len(b) {
				n = len(b)
			}
			return syscall.UTF16ToString(b[:n]), nil
		}
		if errno, _ := e.(syscall.Errno); errno != errorInsufficientBuffer || used > maxSecXML*2 {
			return "", fmt.Errorf("EvtRender: %v", e)
		}
		*buf = make([]uint16, used/2+1)
	}
	return "", errors.New("EvtRender: buffer keeps growing")
}

// AuditState is the system audit policy for logon events.
type AuditState struct {
	LogonSuccess, LogonFailure, Logoff bool
}

var (
	auditLogonGUID  = MustGUID("{0CCE9215-69AE-11D9-BED3-505054503030}") // Logon/Logoff: Logon
	auditLogoffGUID = MustGUID("{0CCE9216-69AE-11D9-BED3-505054503030}") // Logon/Logoff: Logoff
)

const (
	policyAuditEventSuccess = 0x1
	policyAuditEventFailure = 0x2
)

// QueryLogonAudit reads the effective system audit policy for the Logon
// and Logoff subcategories (AuditQuerySystemPolicy). It enables
// SeSecurityPrivilege in the agent's own token first (held by SYSTEM).
func QueryLogonAudit() (AuditState, error) {
	if err := procAuditQuerySystemPolicy.Find(); err != nil {
		return AuditState{}, err
	}
	_ = EnablePrivilege("SeSecurityPrivilege")
	guids := [2]GUID{auditLogonGUID, auditLogoffGUID}
	var out *AuditPolicyInformation
	ok, _, e := procAuditQuerySystemPolicy.Call(uintptr(unsafe.Pointer(&guids[0])), 2, uintptr(unsafe.Pointer(&out)))
	if ok == 0 || out == nil {
		return AuditState{}, fmt.Errorf("AuditQuerySystemPolicy: %v", e)
	}
	defer procAuditFree.Call(uintptr(unsafe.Pointer(out)))
	infos := unsafe.Slice(out, 2)
	var st AuditState
	st.LogonSuccess = infos[0].AuditingInformation&policyAuditEventSuccess != 0
	st.LogonFailure = infos[0].AuditingInformation&policyAuditEventFailure != 0
	st.Logoff = infos[1].AuditingInformation&policyAuditEventSuccess != 0
	return st, nil
}

// EnablePrivilege enables a privilege the process token already holds.
func EnablePrivilege(name string) error {
	var tok syscall.Token
	p, _ := syscall.GetCurrentProcess()
	if err := syscall.OpenProcessToken(p, syscall.TOKEN_ADJUST_PRIVILEGES|syscall.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	n, _ := syscall.UTF16PtrFromString(name)
	var tp struct {
		count uint32
		luid  [2]uint32
		attrs uint32
	}
	if r, _, e := procLookupPrivilegeValueW.Call(0, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&tp.luid))); r == 0 {
		return e
	}
	tp.count, tp.attrs = 1, 0x2 // SE_PRIVILEGE_ENABLED
	r, _, e := procAdjustTokenPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	if r == 0 {
		return e
	}
	if errno, _ := e.(syscall.Errno); errno == 1300 { // ERROR_NOT_ALL_ASSIGNED
		return errno
	}
	return nil
}
