//go:build windows && (amd64 || arm64)

package respond

// fwpuclnt.dll engine for the WFP isolation plan (wfp_plan.go,
// wfp_firewall.go), on raw syscalls. 64-bit only: the structures below are
// laid out for 8-byte pointers and FWP_VALUE0's pointer-sized union; on
// 386 wfp_other_windows.go reports WFP unavailable and the responder uses
// the netsh fallback.
//
// Struct layouts follow fwptypes.h / fwpmtypes.h and live in the
// OS-neutral package internal/sensors/etw/wfp, tested on every runner.
//
// Memory: every pointer handed to fwpuclnt points into Go memory that is
// kept alive (runtime.KeepAlive) until the call returns; fwpuclnt copies
// what it needs. Values that the API stores in a pointer-sized union are
// carried as uintptr and their backing objects are pinned the same way.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/securityiq/agent/internal/sensors/etw"
	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

var (
	// fwpuclnt.dll and iphlpapi.dll are not KnownDLLs: load them by
	// absolute path from the system directory so a planted DLL next to the
	// agent is never used.
	fwpuclnt = syscall.NewLazyDLL(filepath.Join(etw.SystemRoot(), "System32", "fwpuclnt.dll"))
	iphlpapi = syscall.NewLazyDLL(filepath.Join(etw.SystemRoot(), "System32", "iphlpapi.dll"))

	procFwpmEngineOpen0           = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0          = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0     = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0    = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0     = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0          = fwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderDeleteByKey0  = fwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd0          = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey0  = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0            = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteByKey0    = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmFilterGetByKey0       = fwpuclnt.NewProc("FwpmFilterGetByKey0")
	procFwpmFreeMemory0           = fwpuclnt.NewProc("FwpmFreeMemory0")
	procFwpmGetAppIdFromFileName0 = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procGetAdaptersAddresses      = iphlpapi.NewProc("GetAdaptersAddresses")
)

// The structures and constants come from internal/sensors/etw/wfp, where
// their layouts are unit-tested on every runner (TestGoLayout, TestCLayout64)
// and checked at compile time for amd64 and arm64 (layout64.go).

// wfpErr wraps a fwpuclnt return code.
type wfpErr struct {
	op   string
	code uint32
}

func (e *wfpErr) Error() string { return fmt.Sprintf("%s: 0x%08X", e.op, e.code) }

func (e *wfpErr) Is(target error) bool {
	if target == errWFPNotFound {
		switch e.code {
		case wfp.ErrFilterNotFound, wfp.ErrNotFound, wfp.ErrProviderNotFound, wfp.ErrSubLayerNotFound:
			return true
		}
	}
	return false
}

func wfpCall(op string, p *syscall.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	r, _, _ := p.Call(args...)
	if r != 0 {
		return &wfpErr{op: op, code: uint32(r)}
	}
	return nil
}

func wfpCode(err error) uint32 {
	var e *wfpErr
	if errors.As(err, &e) {
		return e.code
	}
	return 0
}

type winWFPEngine struct {
	h uintptr
}

// openWFPEngine opens a NON-dynamic session (session = NULL): objects added
// with the persistent flag outlive this handle, the agent process and a
// reboot. Requires administrator rights for any change.
func openWFPEngine() (wfpEngine, error) {
	var h uintptr
	if err := wfpCall("FwpmEngineOpen0", procFwpmEngineOpen0, 0, wfp.RPCCAuthnWinNT, 0, 0, uintptr(unsafe.Pointer(&h))); err != nil {
		return nil, err
	}
	return &winWFPEngine{h: h}, nil
}

func (e *winWFPEngine) Begin() error {
	return wfpCall("FwpmTransactionBegin0", procFwpmTransactionBegin0, e.h, 0)
}

func (e *winWFPEngine) Commit() error {
	return wfpCall("FwpmTransactionCommit0", procFwpmTransactionCommit0, e.h)
}

func (e *winWFPEngine) Abort() error {
	return wfpCall("FwpmTransactionAbort0", procFwpmTransactionAbort0, e.h)
}

func (e *winWFPEngine) Close() error {
	if e.h == 0 {
		return nil
	}
	err := wfpCall("FwpmEngineClose0", procFwpmEngineClose0, e.h)
	e.h = 0
	return err
}

func utf16(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("SecurityIQ")
	}
	return p
}

func (e *winWFPEngine) EnsureProviderAndSubLayer() error {
	provKey := wfp.GUID(wfpProviderKey)
	prov := wfp.Provider0{
		ProviderKey: provKey,
		DisplayData: wfp.DisplayData0{Name: utf16(wfpProviderName), Description: utf16("Network isolation by the SecurityIQ agent")},
		Flags:       wfp.ProviderFlagPersistent,
	}
	err := wfpCall("FwpmProviderAdd0", procFwpmProviderAdd0, e.h, uintptr(unsafe.Pointer(&prov)), 0)
	runtime.KeepAlive(&prov)
	if err != nil && wfpCode(err) != wfp.ErrAlreadyExists {
		return err
	}
	sub := wfp.SubLayer0{
		SubLayerKey: wfp.GUID(wfpSubLayerKey),
		DisplayData: wfp.DisplayData0{Name: utf16(wfpSubLayerName), Description: utf16("Block-all with permits for the control plane, the agent, DHCP and DNS")},
		Flags:       wfp.SubLayerFlagPersistent,
		ProviderKey: &provKey,
		Weight:      wfpSubLayerWeight,
	}
	err = wfpCall("FwpmSubLayerAdd0", procFwpmSubLayerAdd0, e.h, uintptr(unsafe.Pointer(&sub)), 0)
	runtime.KeepAlive(&sub)
	runtime.KeepAlive(&provKey)
	if err != nil && wfpCode(err) != wfp.ErrAlreadyExists {
		return err
	}
	return nil
}

// condition converts one plan condition; pins collects objects whose
// address is stored as uintptr and must stay alive until the call returns.
func condition(c wfpCondition, pins *[]interface{}) (wfp.FilterCondition0, error) {
	out := wfp.FilterCondition0{FieldKey: wfp.GUID(c.Field.key()), MatchType: uint32(c.Match)}
	if out.FieldKey.IsZero() {
		return out, fmt.Errorf("unknown condition field %q", c.Field)
	}
	switch c.Field {
	case fieldRemoteAddr:
		if m, ok := wfp.V4Mask(c.Prefix); ok {
			*pins = append(*pins, &m)
			out.ConditionValue = wfp.Value0{Type: wfp.DataV4AddrMask, Value: uintptr(unsafe.Pointer(&m))}
		} else if m, ok := wfp.V6Mask(c.Prefix); ok {
			*pins = append(*pins, &m)
			out.ConditionValue = wfp.Value0{Type: wfp.DataV6AddrMask, Value: uintptr(unsafe.Pointer(&m))}
		} else {
			return out, errors.New("invalid address condition")
		}
	case fieldAppID:
		if !wfp.ValidAppID(c.Blob) {
			return out, errors.New("invalid application id condition")
		}
		data := append([]byte(nil), c.Blob...)
		blob := &wfp.ByteBlob{Size: uint32(len(data)), Data: &data[0]}
		*pins = append(*pins, blob, data)
		out.ConditionValue = wfp.Value0{Type: wfp.DataByteBlob, Value: uintptr(unsafe.Pointer(blob))}
	case fieldUserID:
		sd, err := wfp.MatchSecurityDescriptor(c.SIDs)
		if err != nil {
			return out, fmt.Errorf("user condition: %w", err)
		}
		blob := &wfp.ByteBlob{Size: uint32(len(sd)), Data: &sd[0]}
		*pins = append(*pins, blob, sd)
		out.ConditionValue = wfp.Value0{Type: wfp.DataSecurityDescriptor, Value: uintptr(unsafe.Pointer(blob))}
	case fieldProtocol:
		out.ConditionValue = wfp.Value0{Type: wfp.DataUint8, Value: uintptr(c.U8)}
	case fieldLocalPort, fieldRemotePort:
		out.ConditionValue = wfp.Value0{Type: wfp.DataUint16, Value: uintptr(c.U16)}
	case fieldFlags:
		out.ConditionValue = wfp.Value0{Type: wfp.DataUint32, Value: uintptr(c.U32)}
	default:
		return out, fmt.Errorf("unsupported condition field %q", c.Field)
	}
	return out, nil
}

func (e *winWFPEngine) AddFilter(f wfpFilterSpec) error {
	var pins []interface{}
	conds := make([]wfp.FilterCondition0, 0, len(f.Conditions))
	for _, c := range f.Conditions {
		fc, err := condition(c, &pins)
		if err != nil {
			return err
		}
		conds = append(conds, fc)
	}
	provKey := wfp.GUID(wfpProviderKey)
	flt := wfp.Filter0{
		FilterKey:   wfp.GUID(f.Key),
		DisplayData: wfp.DisplayData0{Name: utf16("SecurityIQ isolation: " + f.Name), Description: utf16("Removed only by RELEASE_ISOLATION")},
		Flags:       wfp.FilterFlagPersistent,
		ProviderKey: &provKey,
		LayerKey:    wfp.GUID(f.Layer.key()),
		SubLayerKey: wfp.GUID(wfpSubLayerKey),
		Weight:      wfp.Value0{Type: wfp.DataUint8, Value: uintptr(f.Weight)},
		Action:      wfp.Action0{Type: f.Action.code()},
	}
	if flt.LayerKey.IsZero() {
		return fmt.Errorf("unknown layer %q", f.Layer)
	}
	if len(conds) > 0 {
		flt.NumFilterConditions = uint32(len(conds))
		flt.FilterCondition = &conds[0]
	}
	var id uint64
	err := wfpCall("FwpmFilterAdd0", procFwpmFilterAdd0, e.h, uintptr(unsafe.Pointer(&flt)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(&flt)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(pins)
	runtime.KeepAlive(&provKey)
	return err
}

func (e *winWFPEngine) DeleteFilter(key wfpGUID) error {
	k := key
	err := wfpCall("FwpmFilterDeleteByKey0", procFwpmFilterDeleteByKey0, e.h, uintptr(unsafe.Pointer(&k)))
	runtime.KeepAlive(&k)
	return err
}

func (e *winWFPEngine) FilterExists(key wfpGUID) (bool, error) {
	k := key
	var out uintptr
	err := wfpCall("FwpmFilterGetByKey0", procFwpmFilterGetByKey0, e.h, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(&k)
	if out != 0 {
		procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&out)))
	}
	if err == nil {
		return true, nil
	}
	if errors.Is(err, errWFPNotFound) {
		return false, nil
	}
	return false, err
}

func (e *winWFPEngine) RemoveProviderAndSubLayer() error {
	sk, pk := wfpSubLayerKey, wfpProviderKey
	ignorable := func(err error) bool {
		c := wfpCode(err)
		return err == nil || c == wfp.ErrInUse || errors.Is(err, errWFPNotFound)
	}
	err1 := wfpCall("FwpmSubLayerDeleteByKey0", procFwpmSubLayerDeleteByKey0, e.h, uintptr(unsafe.Pointer(&sk)))
	err2 := wfpCall("FwpmProviderDeleteByKey0", procFwpmProviderDeleteByKey0, e.h, uintptr(unsafe.Pointer(&pk)))
	runtime.KeepAlive(&sk)
	runtime.KeepAlive(&pk)
	var errs []error
	if !ignorable(err1) {
		errs = append(errs, err1)
	}
	if !ignorable(err2) {
		errs = append(errs, err2)
	}
	return errors.Join(errs...)
}

// systemDNSResolvers lists the DNS servers configured on every adapter
// (GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH.FirstDnsServerAddress).
func systemDNSResolvers() ([]netip.Addr, error) {
	const (
		afUnspec          = 0
		gaaSkipUnicast    = 0x1
		gaaSkipAnycast    = 0x2
		gaaSkipMulticast  = 0x4
		gaaSkipFriendly   = 0x20
		errBufferOverflow = 111
		// Offsets in IP_ADAPTER_ADDRESSES_LH (64-bit): Next at 8,
		// FirstDnsServerAddress at 48. In IP_ADAPTER_DNS_SERVER_ADDRESS:
		// Next at 8, Address.lpSockaddr at 16.
		offNext      = 8
		offFirstDNS  = 48
		offDNSNext   = 8
		offDNSSocket = 16
	)
	size := uint32(16 << 10)
	var buf []uint64
	for attempt := 0; attempt < 4; attempt++ {
		buf = make([]uint64, (size+7)/8)
		r, _, _ := procGetAdaptersAddresses.Call(afUnspec, gaaSkipUnicast|gaaSkipAnycast|gaaSkipMulticast|gaaSkipFriendly,
			0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
		if r == errBufferOverflow && size < 4<<20 {
			continue
		}
		if r != 0 {
			return nil, fmt.Errorf("GetAdaptersAddresses: %w", syscall.Errno(r))
		}
		var out []netip.Addr
		read := func(p unsafe.Pointer, off uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Add(p, off)) }
		for ad, n := unsafe.Pointer(&buf[0]), 0; ad != nil && n < 256; ad, n = read(ad, offNext), n+1 {
			for dns, m := read(ad, offFirstDNS), 0; dns != nil && m < 32; dns, m = read(dns, offDNSNext), m+1 {
				sa := read(dns, offDNSSocket)
				if sa == nil {
					continue
				}
				switch *(*uint16)(sa) {
				case syscall.AF_INET:
					out = append(out, netip.AddrFrom4(*(*[4]byte)(unsafe.Add(sa, 4))))
				case 23: // AF_INET6
					a := *(*[16]byte)(unsafe.Add(sa, 8))
					// fec0:0:0:ffff::1-3 are the "not configured" site-local
					// placeholders Windows reports; skip them.
					if !(a[0] == 0xfe && a[1] == 0xc0) {
						out = append(out, netip.AddrFrom16(a))
					}
				}
			}
		}
		runtime.KeepAlive(buf)
		return out, nil
	}
	return nil, errors.New("GetAdaptersAddresses: buffer keeps growing")
}

// agentAppID returns the WFP application id of the running agent
// executable (FwpmGetAppIdFromFileName0: its NT device path, lower case,
// UTF-16LE with a terminating NUL). The ALE_APP_ID permit matches it.
func agentAppID() ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return nil, err
	}
	name, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	var blob *wfp.ByteBlob
	if err := wfpCall("FwpmGetAppIdFromFileName0", procFwpmGetAppIdFromFileName0,
		uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&blob))); err != nil {
		return nil, err
	}
	runtime.KeepAlive(name)
	if blob == nil {
		return nil, errors.New("FwpmGetAppIdFromFileName0 returned no id")
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&blob)))
	if blob.Data == nil || blob.Size == 0 || blob.Size > wfp.MaxAppIDBytes {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0 returned %d bytes", blob.Size)
	}
	id := append([]byte(nil), unsafe.Slice(blob.Data, blob.Size)...)
	if !wfp.ValidAppID(id) {
		return nil, errors.New("FwpmGetAppIdFromFileName0 returned a malformed id")
	}
	return id, nil
}

// wfpSupported is true where the engine above is built.
const wfpSupported = true
