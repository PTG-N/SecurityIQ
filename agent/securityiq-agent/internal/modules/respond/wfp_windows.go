//go:build windows && (amd64 || arm64)

package respond

// fwpuclnt.dll engine for the WFP isolation plan (wfp_plan.go,
// wfp_firewall.go), on raw syscalls. 64-bit only: the structures below are
// laid out for 8-byte pointers and FWP_VALUE0's pointer-sized union; on
// 386 wfp_other_windows.go reports WFP unavailable and the responder uses
// the netsh fallback.
//
// Struct layouts follow fwptypes.h / fwpmtypes.h; TestWFPStructLayout and
// the compile-time checks below pin their sizes and offsets.
//
// Memory: every pointer handed to fwpuclnt points into Go memory that is
// kept alive (runtime.KeepAlive) until the call returns; fwpuclnt copies
// what it needs. Values that the API stores in a pointer-sized union are
// carried as uintptr and their backing objects are pinned the same way.

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/securityiq/agent/internal/sensors/etw"
)

var (
	// fwpuclnt.dll and iphlpapi.dll are not KnownDLLs: load them by
	// absolute path from the system directory so a planted DLL next to the
	// agent is never used.
	fwpuclnt = syscall.NewLazyDLL(filepath.Join(etw.SystemRoot(), "System32", "fwpuclnt.dll"))
	iphlpapi = syscall.NewLazyDLL(filepath.Join(etw.SystemRoot(), "System32", "iphlpapi.dll"))

	procFwpmEngineOpen0                 = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0                = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0           = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0          = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0           = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0                = fwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderDeleteByKey0        = fwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd0                = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey0        = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0                  = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteByKey0          = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmFilterGetByKey0             = fwpuclnt.NewProc("FwpmFilterGetByKey0")
	procFwpmFreeMemory0                 = fwpuclnt.NewProc("FwpmFreeMemory0")
	procGetAdaptersAddresses            = iphlpapi.NewProc("GetAdaptersAddresses")
	errWFPAlreadyExists          uint32 = 0x80320009 // FWP_E_ALREADY_EXISTS
	errWFPFilterNotFound         uint32 = 0x80320003 // FWP_E_FILTER_NOT_FOUND
	errWFPProviderNotFound       uint32 = 0x80320005 // FWP_E_PROVIDER_NOT_FOUND
	errWFPSubLayerNotFound       uint32 = 0x80320007 // FWP_E_SUBLAYER_NOT_FOUND
	errWFPNotFoundGeneric        uint32 = 0x80320008 // FWP_E_NOT_FOUND
	errWFPInUse                  uint32 = 0x8032000A // FWP_E_IN_USE
)

const (
	rpcCAuthnWinNT = 10 // RPC_C_AUTHN_WINNT

	fwpmProviderFlagPersistent = 0x1 // FWPM_PROVIDER_FLAG_PERSISTENT
	fwpmSubLayerFlagPersistent = 0x1 // FWPM_SUBLAYER_FLAG_PERSISTENT
	fwpmFilterFlagPersistent   = 0x1 // FWPM_FILTER_FLAG_PERSISTENT

	// FWP_DATA_TYPE
	fwpUint8     = 1
	fwpUint16    = 2
	fwpUint32    = 3
	fwpV4AddrMsk = 0x100
	fwpV6AddrMsk = 0x101
)

type fwpByteBlob struct {
	size uint32
	data *byte
}

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpmProvider0 struct {
	providerKey  wfpGUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerData fwpByteBlob
	serviceName  *uint16
}

type fwpmSubLayer0 struct {
	subLayerKey  wfpGUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerKey  *wfpGUID
	providerData fwpByteBlob
	weight       uint16
}

// fwpValue0 is FWP_VALUE0 / FWP_CONDITION_VALUE0: a type tag and a
// pointer-sized union (small integers in the low bits, else a pointer).
type fwpValue0 struct {
	typ   uint32
	value uintptr
}

type fwpmFilterCondition0 struct {
	fieldKey       wfpGUID
	matchType      uint32
	conditionValue fwpValue0
}

type fwpmAction0 struct {
	typ        uint32
	filterType wfpGUID // union with calloutKey
}

type fwpmFilter0 struct {
	filterKey           wfpGUID
	displayData         fwpmDisplayData0
	flags               uint32
	providerKey         *wfpGUID
	providerData        fwpByteBlob
	layerKey            wfpGUID
	subLayerKey         wfpGUID
	weight              fwpValue0
	numFilterConditions uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	providerContext     [2]uint64 // union { UINT64 rawContext; GUID providerContextKey; }
	reserved            *wfpGUID
	filterID            uint64
	effectiveWeight     fwpValue0
}

type fwpV4AddrAndMask struct {
	addr uint32 // host byte order
	mask uint32
}

type fwpV6AddrAndMask struct {
	addr         [16]byte
	prefixLength uint8
}

// Compile-time layout checks (64-bit SDK sizes).
var (
	_ [unsafe.Sizeof(fwpmProvider0{}) - 64]byte
	_ [64 - unsafe.Sizeof(fwpmProvider0{})]byte
	_ [unsafe.Sizeof(fwpmSubLayer0{}) - 72]byte
	_ [72 - unsafe.Sizeof(fwpmSubLayer0{})]byte
	_ [unsafe.Sizeof(fwpmFilterCondition0{}) - 40]byte
	_ [40 - unsafe.Sizeof(fwpmFilterCondition0{})]byte
	_ [unsafe.Sizeof(fwpmFilter0{}) - 200]byte
	_ [200 - unsafe.Sizeof(fwpmFilter0{})]byte
	_ [unsafe.Offsetof(fwpmFilter0{}.action) - 128]byte
	_ [128 - unsafe.Offsetof(fwpmFilter0{}.action)]byte
	_ [unsafe.Offsetof(fwpmFilter0{}.providerContext) - 152]byte
	_ [152 - unsafe.Offsetof(fwpmFilter0{}.providerContext)]byte
)

// wfpErr wraps a fwpuclnt return code.
type wfpErr struct {
	op   string
	code uint32
}

func (e *wfpErr) Error() string { return fmt.Sprintf("%s: 0x%08X", e.op, e.code) }

func (e *wfpErr) Is(target error) bool {
	if target == errWFPNotFound {
		switch e.code {
		case errWFPFilterNotFound, errWFPNotFoundGeneric, errWFPProviderNotFound, errWFPSubLayerNotFound:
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
	if err := wfpCall("FwpmEngineOpen0", procFwpmEngineOpen0, 0, rpcCAuthnWinNT, 0, 0, uintptr(unsafe.Pointer(&h))); err != nil {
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
	provKey := wfpProviderKey
	prov := fwpmProvider0{
		providerKey: provKey,
		displayData: fwpmDisplayData0{name: utf16(wfpProviderName), description: utf16("Network isolation by the SecurityIQ agent")},
		flags:       fwpmProviderFlagPersistent,
	}
	err := wfpCall("FwpmProviderAdd0", procFwpmProviderAdd0, e.h, uintptr(unsafe.Pointer(&prov)), 0)
	runtime.KeepAlive(&prov)
	if err != nil && wfpCode(err) != errWFPAlreadyExists {
		return err
	}
	sub := fwpmSubLayer0{
		subLayerKey: wfpSubLayerKey,
		displayData: fwpmDisplayData0{name: utf16(wfpSubLayerName), description: utf16("Block-all with permits for the control plane, DHCP and DNS")},
		flags:       fwpmSubLayerFlagPersistent,
		providerKey: &provKey,
		weight:      wfpSubLayerWeight,
	}
	err = wfpCall("FwpmSubLayerAdd0", procFwpmSubLayerAdd0, e.h, uintptr(unsafe.Pointer(&sub)), 0)
	runtime.KeepAlive(&sub)
	runtime.KeepAlive(&provKey)
	if err != nil && wfpCode(err) != errWFPAlreadyExists {
		return err
	}
	return nil
}

// condition converts one plan condition; pins collects objects whose
// address is stored as uintptr and must stay alive until the call returns.
func condition(c wfpCondition, pins *[]interface{}) (fwpmFilterCondition0, error) {
	out := fwpmFilterCondition0{fieldKey: c.Field.key(), matchType: uint32(c.Match)}
	if out.fieldKey.IsZero() {
		return out, fmt.Errorf("unknown condition field %q", c.Field)
	}
	switch c.Field {
	case fieldRemoteAddr:
		p := c.Prefix.Masked()
		if !p.IsValid() {
			return out, errors.New("invalid address condition")
		}
		if p.Addr().Is4() {
			a := p.Addr().As4()
			m := &fwpV4AddrAndMask{
				addr: uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3]),
				mask: ^uint32(0) << (32 - p.Bits()),
			}
			if p.Bits() == 0 {
				m.mask = 0
			}
			*pins = append(*pins, m)
			out.conditionValue = fwpValue0{typ: fwpV4AddrMsk, value: uintptr(unsafe.Pointer(m))}
		} else {
			m := &fwpV6AddrAndMask{addr: p.Addr().As16(), prefixLength: uint8(p.Bits())}
			*pins = append(*pins, m)
			out.conditionValue = fwpValue0{typ: fwpV6AddrMsk, value: uintptr(unsafe.Pointer(m))}
		}
	case fieldProtocol:
		out.conditionValue = fwpValue0{typ: fwpUint8, value: uintptr(c.U8)}
	case fieldLocalPort, fieldRemotePort:
		out.conditionValue = fwpValue0{typ: fwpUint16, value: uintptr(c.U16)}
	case fieldFlags:
		out.conditionValue = fwpValue0{typ: fwpUint32, value: uintptr(c.U32)}
	}
	return out, nil
}

func (e *winWFPEngine) AddFilter(f wfpFilterSpec) error {
	var pins []interface{}
	conds := make([]fwpmFilterCondition0, 0, len(f.Conditions))
	for _, c := range f.Conditions {
		fc, err := condition(c, &pins)
		if err != nil {
			return err
		}
		conds = append(conds, fc)
	}
	provKey := wfpProviderKey
	flt := fwpmFilter0{
		filterKey:   f.Key,
		displayData: fwpmDisplayData0{name: utf16("SecurityIQ isolation: " + f.Name), description: utf16("Removed only by RELEASE_ISOLATION")},
		flags:       fwpmFilterFlagPersistent,
		providerKey: &provKey,
		layerKey:    f.Layer.key(),
		subLayerKey: wfpSubLayerKey,
		weight:      fwpValue0{typ: fwpUint8, value: uintptr(f.Weight)},
		action:      fwpmAction0{typ: f.Action.code()},
	}
	if flt.layerKey.IsZero() {
		return fmt.Errorf("unknown layer %q", f.Layer)
	}
	if len(conds) > 0 {
		flt.numFilterConditions = uint32(len(conds))
		flt.filterCondition = &conds[0]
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
		return err == nil || c == errWFPInUse || errors.Is(err, errWFPNotFound)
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

// wfpSupported is true where the engine above is built.
const wfpSupported = true
