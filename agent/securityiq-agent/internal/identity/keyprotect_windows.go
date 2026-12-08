//go:build windows

package identity

import (
	"errors"
	"syscall"
	"unsafe"
)

// DPAPI with CRYPTPROTECT_LOCAL_MACHINE: the agent runs as a LocalSystem
// service, and the sealed key opens only on this machine. A copied state
// directory is useless elsewhere. It does not stop a local administrator on
// this machine; a TPM-backed key will (see docs/agent/CONTRACTS.md).
func init() { protector = dpapi{} }

type dpapi struct{}

const (
	cryptprotectUIForbidden  = 0x1
	cryptprotectLocalMachine = 0x4
)

var (
	crypt32           = syscall.NewLazyDLL("crypt32.dll")
	kernel32          = syscall.NewLazyDLL("kernel32.dll")
	procProtectData   = crypt32.NewProc("CryptProtectData")
	procUnprotectData = crypt32.NewProc("CryptUnprotectData")
	procLocalFree     = kernel32.NewProc("LocalFree")
	dpapiEntropy      = []byte("securityiq-agent-device-key-v1")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func blob(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

func (b *dataBlob) bytes() []byte {
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

func (dpapi) Name() string { return "dpapi_machine" }

func (dpapi) Protect(plain []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := procProtectData.Call(
		uintptr(unsafe.Pointer(blob(plain))), 0, uintptr(unsafe.Pointer(blob(dpapiEntropy))),
		0, 0, cryptprotectUIForbidden|cryptprotectLocalMachine, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return out.bytes(), nil
}

func (dpapi) Unprotect(sealed []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, errors.New("empty sealed key")
	}
	var out dataBlob
	r, _, err := procUnprotectData.Call(
		uintptr(unsafe.Pointer(blob(sealed))), 0, uintptr(unsafe.Pointer(blob(dpapiEntropy))),
		0, 0, cryptprotectUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return out.bytes(), nil
}
