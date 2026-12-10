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
	procSetEvent            = kernel32.NewProc("SetEvent")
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
	errorTimeout               = 1460
	errorInvalidOperation      = 4317
	rpcSInvalidBound           = 1734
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

	wakes, signalled, fetched, delivered, renderErrs atomic.Uint64
	lastRenderErr                                    atomic.Value // string
}

// SecLogStats counts what a subscription did, for diagnostics: wake-ups,
// wake-ups by the subscription's signal, event handles returned by
// EvtNext, events rendered and handed to the callback, and render
// failures (with the last one).
type SecLogStats struct {
	Wakes, Signalled, Fetched, Delivered, RenderErrors uint64
	LastRenderError                                    string
}

// Stats returns the subscription's counters so far.
func (s *SecLogSubscription) Stats() SecLogStats {
	st := SecLogStats{Wakes: s.wakes.Load(), Signalled: s.signalled.Load(), Fetched: s.fetched.Load(),
		Delivered: s.delivered.Load(), RenderErrors: s.renderErrs.Load()}
	st.LastRenderError, _ = s.lastRenderErr.Load().(string)
	return st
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
// the subscription's signal or every second, and drains on every wake
// (the signal is only a hint: the 1 s poll covers a missed one).
//
// The signal is reset BEFORE draining, so an event that arrives during
// the drain sets it again and is read on the next wake at once.
func (s *SecLogSubscription) Run(ctx context.Context, fn func(xml string)) error {
	buf := make([]uint16, 4096)
	batch := secBatch
	for ctx.Err() == nil {
		r, _, e := procWaitForSingleObject.Call(s.signal, 1000)
		if r != 0 && r != waitTimeout {
			return fmt.Errorf("WaitForSingleObject: %v", e)
		}
		s.wakes.Add(1)
		if r == 0 {
			s.signalled.Add(1)
		}
		procResetEvent.Call(s.signal)
		n, err := s.drain(fn, &buf, &batch)
		if err != nil {
			return err
		}
		lag := n >= secPerWake
		s.Lagging.Store(lag)
		if lag {
			procSetEvent.Call(s.signal) // more is queued: do not wait
		}
	}
	return nil
}

// evtNextEmpty reports EvtNext errors that mean "nothing to read now" on a
// pull subscription. ERROR_NO_MORE_ITEMS is the documented one; with a
// zero timeout, wevtsvc also answers ERROR_INVALID_OPERATION (and on some
// builds ERROR_TIMEOUT) when no event is queued. Treating those as fatal
// ended the subscription on its first, empty, drain (run 2 of 10 Dec).
func evtNextEmpty(errno syscall.Errno, got uint32) bool {
	switch errno {
	case errorNoMoreItems:
		return true
	case errorInvalidOperation, errorTimeout:
		return got == 0
	}
	return false
}

func (s *SecLogSubscription) drain(fn func(string), buf *[]uint16, batch *int) (int, error) {
	total := 0
	var hs [secBatch]uintptr
	for total < secPerWake {
		var got uint32
		ok, _, e := procEvtNext.Call(s.sub, uintptr(*batch), uintptr(unsafe.Pointer(&hs[0])), 0, 0, uintptr(unsafe.Pointer(&got)))
		if ok == 0 {
			errno, _ := e.(syscall.Errno)
			if evtNextEmpty(errno, got) {
				return total, nil
			}
			if errno == rpcSInvalidBound && *batch > 1 {
				// The batch's rendered size exceeded the RPC limit: ask
				// for fewer events at a time.
				*batch /= 2
				continue
			}
			return total, fmt.Errorf("EvtNext: %v (errno %d)", e, uint32(errno))
		}
		s.fetched.Add(uint64(got))
		for i := uint32(0); i < got && int(i) < len(hs); i++ {
			if x, err := render(hs[i], buf); err == nil {
				s.delivered.Add(1)
				fn(x)
			} else {
				s.renderErrs.Add(1)
				s.lastRenderErr.Store(err.Error())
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
