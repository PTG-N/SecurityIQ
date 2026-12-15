//go:build windows && (amd64 || arm64)

package firewall

// fwpuclnt.dll engine for the firewall plan (wfpplan.go), on raw syscalls,
// standard library only. 64-bit only: the structures in
// internal/sensors/etw/wfp are laid out for 8-byte pointers. Every pointer
// handed to fwpuclnt points into Go memory kept alive until the call
// returns; fwpuclnt copies what it needs.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/securityiq/agent/internal/sensors/etw"
	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

var (
	// Loaded by absolute path from System32 (fwpuclnt.dll is no KnownDLL).
	fwpuclnt = syscall.NewLazyDLL(filepath.Join(etw.SystemRoot(), "System32", "fwpuclnt.dll"))

	procEngineOpen0           = fwpuclnt.NewProc("FwpmEngineOpen0")
	procEngineClose0          = fwpuclnt.NewProc("FwpmEngineClose0")
	procTransactionBegin0     = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procTransactionCommit0    = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procTransactionAbort0     = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procProviderAdd0          = fwpuclnt.NewProc("FwpmProviderAdd0")
	procProviderDeleteByKey0  = fwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procSubLayerAdd0          = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procSubLayerDeleteByKey0  = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFilterAdd0            = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFilterDeleteByKey0    = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFilterGetByKey0       = fwpuclnt.NewProc("FwpmFilterGetByKey0")
	procFreeMemory0           = fwpuclnt.NewProc("FwpmFreeMemory0")
	procGetAppIdFromFileName0 = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
)

// fwpRange0 is FWP_RANGE0: two FWP_VALUE0 (32 bytes on 64-bit).
type fwpRange0 struct {
	Low  wfp.Value0
	High wfp.Value0
}

var _ [32 - unsafe.Sizeof(fwpRange0{})]byte
var _ [unsafe.Sizeof(fwpRange0{}) - 32]byte

type wfpCallErr struct {
	op   string
	code uint32
}

func (e *wfpCallErr) Error() string { return fmt.Sprintf("%s: 0x%08X", e.op, e.code) }

func (e *wfpCallErr) Is(target error) bool {
	if target != errWFPNotFound {
		return false
	}
	switch e.code {
	case wfp.ErrFilterNotFound, wfp.ErrNotFound, wfp.ErrProviderNotFound, wfp.ErrSubLayerNotFound:
		return true
	}
	return false
}

func call(op string, p *syscall.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if r, _, _ := p.Call(args...); r != 0 {
		return &wfpCallErr{op: op, code: uint32(r)}
	}
	return nil
}

func code(err error) uint32 {
	var e *wfpCallErr
	if errors.As(err, &e) {
		return e.code
	}
	return 0
}

func utf16p(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("SecurityIQ")
	}
	return p
}

type winEngine struct{ h uintptr }

// openEngine opens a non-dynamic session: persistent objects outlive the
// handle, the agent and a reboot.
func openEngine() (wfpEngine, error) {
	var h uintptr
	if err := call("FwpmEngineOpen0", procEngineOpen0, 0, wfp.RPCCAuthnWinNT, 0, 0, uintptr(unsafe.Pointer(&h))); err != nil {
		return nil, err
	}
	return &winEngine{h: h}, nil
}

func (e *winEngine) Begin() error {
	return call("FwpmTransactionBegin0", procTransactionBegin0, e.h, 0)
}
func (e *winEngine) Commit() error {
	return call("FwpmTransactionCommit0", procTransactionCommit0, e.h)
}
func (e *winEngine) Abort() error { return call("FwpmTransactionAbort0", procTransactionAbort0, e.h) }

func (e *winEngine) Close() error {
	if e.h == 0 {
		return nil
	}
	err := call("FwpmEngineClose0", procEngineClose0, e.h)
	e.h = 0
	return err
}

func (e *winEngine) EnsureProviderAndSubLayer() error {
	pk := fwProviderKey
	prov := wfp.Provider0{
		ProviderKey: pk,
		DisplayData: wfp.DisplayData0{Name: utf16p(fwProviderName), Description: utf16p("Managed host firewall by the SecurityIQ agent")},
		Flags:       wfp.ProviderFlagPersistent,
	}
	err := call("FwpmProviderAdd0", procProviderAdd0, e.h, uintptr(unsafe.Pointer(&prov)), 0)
	runtime.KeepAlive(&prov)
	if err != nil && code(err) != wfp.ErrAlreadyExists {
		return err
	}
	sub := wfp.SubLayer0{
		SubLayerKey: fwSubLayerKey,
		DisplayData: wfp.DisplayData0{Name: utf16p(fwSubLayerName), Description: utf16p("Managed rules from the SecurityIQ firewall policy")},
		Flags:       wfp.SubLayerFlagPersistent,
		ProviderKey: &pk,
		Weight:      fwSubLayerWeight,
	}
	err = call("FwpmSubLayerAdd0", procSubLayerAdd0, e.h, uintptr(unsafe.Pointer(&sub)), 0)
	runtime.KeepAlive(&sub)
	runtime.KeepAlive(&pk)
	if err != nil && code(err) != wfp.ErrAlreadyExists {
		return err
	}
	return nil
}

func condition(c fwCond, appIDs map[string][]byte, pins *[]interface{}) (wfp.FilterCondition0, error) {
	out := wfp.FilterCondition0{FieldKey: c.Field.key(), MatchType: c.Match}
	if out.FieldKey.IsZero() {
		return out, fmt.Errorf("unknown condition field %q", c.Field)
	}
	switch c.Field {
	case fRemoteAddr:
		if m, ok := wfp.V4Mask(c.Prefix); ok {
			*pins = append(*pins, &m)
			out.ConditionValue = wfp.Value0{Type: wfp.DataV4AddrMask, Value: uintptr(unsafe.Pointer(&m))}
		} else if m, ok := wfp.V6Mask(c.Prefix); ok {
			*pins = append(*pins, &m)
			out.ConditionValue = wfp.Value0{Type: wfp.DataV6AddrMask, Value: uintptr(unsafe.Pointer(&m))}
		} else {
			return out, errors.New("invalid address condition")
		}
	case fAppID:
		id := appIDs[c.AppPath]
		if !wfp.ValidAppID(id) {
			return out, errors.New("invalid application id")
		}
		data := append([]byte(nil), id...)
		blob := &wfp.ByteBlob{Size: uint32(len(data)), Data: &data[0]}
		*pins = append(*pins, blob, data)
		out.ConditionValue = wfp.Value0{Type: wfp.DataByteBlob, Value: uintptr(unsafe.Pointer(blob))}
	case fProtocol:
		out.ConditionValue = wfp.Value0{Type: wfp.DataUint8, Value: uintptr(c.U8)}
	case fLocalPort, fRemotePort:
		if c.Match == matchRange {
			r := &fwpRange0{Low: wfp.Value0{Type: wfp.DataUint16, Value: uintptr(c.Lo)}, High: wfp.Value0{Type: wfp.DataUint16, Value: uintptr(c.Hi)}}
			*pins = append(*pins, r)
			out.ConditionValue = wfp.Value0{Type: dataRangeType, Value: uintptr(unsafe.Pointer(r))}
		} else {
			out.ConditionValue = wfp.Value0{Type: wfp.DataUint16, Value: uintptr(c.U16)}
		}
	case fFlags, fProfile:
		out.ConditionValue = wfp.Value0{Type: wfp.DataUint32, Value: uintptr(c.U32)}
	default:
		return out, fmt.Errorf("unsupported condition field %q", c.Field)
	}
	return out, nil
}

func (e *winEngine) AddFilter(key wfp.GUID, f fwFilter, appIDs map[string][]byte) error {
	var pins []interface{}
	conds := make([]wfp.FilterCondition0, 0, len(f.Conds))
	for _, c := range f.Conds {
		fc, err := condition(c, appIDs, &pins)
		if err != nil {
			return err
		}
		conds = append(conds, fc)
	}
	pk := fwProviderKey
	weight := f.Weight
	action := wfp.ActionPermit
	if f.Action == actBlock {
		action = wfp.ActionBlock
	}
	flt := wfp.Filter0{
		FilterKey:   key,
		DisplayData: wfp.DisplayData0{Name: utf16p("SecurityIQ firewall: " + f.Name), Description: utf16p("Removed by REMOVE_FIREWALL_POLICY")},
		Flags:       wfp.FilterFlagPersistent,
		ProviderKey: &pk,
		LayerKey:    f.Layer.key(),
		SubLayerKey: fwSubLayerKey,
		Weight:      wfp.Value0{Type: wfp.DataUint64, Value: uintptr(unsafe.Pointer(&weight))},
		Action:      wfp.Action0{Type: action},
	}
	if flt.LayerKey.IsZero() {
		return fmt.Errorf("unknown layer %q", f.Layer)
	}
	if len(conds) > 0 {
		flt.NumFilterConditions = uint32(len(conds))
		flt.FilterCondition = &conds[0]
	}
	var id uint64
	err := call("FwpmFilterAdd0", procFilterAdd0, e.h, uintptr(unsafe.Pointer(&flt)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(&flt)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(pins)
	runtime.KeepAlive(&pk)
	runtime.KeepAlive(&weight)
	return err
}

func (e *winEngine) DeleteFilter(key wfp.GUID) error {
	k := key
	err := call("FwpmFilterDeleteByKey0", procFilterDeleteByKey0, e.h, uintptr(unsafe.Pointer(&k)))
	runtime.KeepAlive(&k)
	return err
}

func (e *winEngine) FilterExists(key wfp.GUID) (bool, error) {
	k := key
	var out uintptr
	err := call("FwpmFilterGetByKey0", procFilterGetByKey0, e.h, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(&k)
	if out != 0 {
		procFreeMemory0.Call(uintptr(unsafe.Pointer(&out)))
	}
	if err == nil {
		return true, nil
	}
	if errors.Is(err, errWFPNotFound) {
		return false, nil
	}
	return false, err
}

func (e *winEngine) RemoveProviderAndSubLayer() error {
	sk, pk := fwSubLayerKey, fwProviderKey
	ok := func(err error) bool { return err == nil || code(err) == wfp.ErrInUse || errors.Is(err, errWFPNotFound) }
	e1 := call("FwpmSubLayerDeleteByKey0", procSubLayerDeleteByKey0, e.h, uintptr(unsafe.Pointer(&sk)))
	e2 := call("FwpmProviderDeleteByKey0", procProviderDeleteByKey0, e.h, uintptr(unsafe.Pointer(&pk)))
	runtime.KeepAlive(&sk)
	runtime.KeepAlive(&pk)
	var errs []error
	if !ok(e1) {
		errs = append(errs, e1)
	}
	if !ok(e2) {
		errs = append(errs, e2)
	}
	return errors.Join(errs...)
}

// AppID returns the WFP application id of an existing executable.
func (e *winEngine) AppID(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not an existing file", path)
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var blob *wfp.ByteBlob
	if err := call("FwpmGetAppIdFromFileName0", procGetAppIdFromFileName0,
		uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&blob))); err != nil {
		return nil, err
	}
	runtime.KeepAlive(name)
	if blob == nil {
		return nil, errors.New("FwpmGetAppIdFromFileName0 returned no id")
	}
	defer procFreeMemory0.Call(uintptr(unsafe.Pointer(&blob)))
	if blob.Data == nil || blob.Size == 0 || blob.Size > wfp.MaxAppIDBytes {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0 returned %d bytes", blob.Size)
	}
	return append([]byte(nil), unsafe.Slice(blob.Data, blob.Size)...), nil
}
