//go:build windows

package webfilter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"
)

// The NRPT rule APPLY_DNS_FILTER writes (Name Resolution Policy Table,
// the policy store the DNS Client reads). Namespace "." covers every name,
// whatever the adapters' DNS servers are.
const (
	nrptParent = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
	nrptKey    = nrptParent + `\SecurityIQ-WebFilter`
)

var (
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	userenv           = syscall.NewLazyDLL("userenv.dll")
	procRegCreateKey  = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValue   = advapi32.NewProc("RegSetValueExW")
	procRegDeleteTree = advapi32.NewProc("RegDeleteTreeW")
	procRegCloseKey   = advapi32.NewProc("RegCloseKey")
	procRefreshPolicy = userenv.NewProc("RefreshPolicyEx")
)

const (
	hkeyLocalMachine = 0x80000002
	keySetValue      = 0x0002
	keyCreateSubKey  = 0x0004
	keyWow64_64      = 0x0100
	regSZ            = 1
	regDWORD         = 4
	regMultiSZ       = 7
	errFileNotFound  = 2
)

func setValue(h syscall.Handle, name string, typ uint32, data []byte) error {
	n, _ := syscall.UTF16PtrFromString(name)
	var p *byte
	if len(data) > 0 {
		p = &data[0]
	}
	if r, _, _ := procRegSetValue.Call(uintptr(h), uintptr(unsafe.Pointer(n)), 0, uintptr(typ), uintptr(unsafe.Pointer(p)), uintptr(len(data))); r != 0 {
		return fmt.Errorf("RegSetValueEx %s: %w", name, syscall.Errno(r))
	}
	return nil
}

func utf16Bytes(s string, multi bool) []byte {
	u := syscall.StringToUTF16(s) // NUL-terminated
	if multi {
		u = append(u, 0)
	}
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return b
}

func dword(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }

// nrptValues are the registry values of the rule (Add-DnsClientNrptRule
// writes the same set).
func nrptValues(server string) []struct {
	name string
	typ  uint32
	data []byte
} {
	return []struct {
		name string
		typ  uint32
		data []byte
	}{
		{"Version", regDWORD, dword(2)},
		{"Name", regMultiSZ, utf16Bytes(".", true)},
		{"GenericDNSServers", regSZ, utf16Bytes(server, false)},
		{"ConfigOptions", regDWORD, dword(8)},
		{"IPSECCARestriction", regSZ, utf16Bytes("", false)},
		{"Comment", regSZ, utf16Bytes("SecurityIQ web filter (APPLY_DNS_FILTER); REMOVE_DNS_FILTER deletes it", false)},
	}
}

func refreshPolicy() {
	if procRefreshPolicy.Find() == nil {
		_, _, _ = procRefreshPolicy.Call(1, 1) // machine policy, RP_FORCE
	}
}

func applySystemDNS(_ context.Context, listen netip.AddrPort, _ string) (string, error) {
	if listen.Port() != 53 {
		return "", errors.New("NRPT rules take no DNS port: the webfilter must listen on port 53")
	}
	key, _ := syscall.UTF16PtrFromString(nrptKey)
	var h syscall.Handle
	var disp uint32
	if r, _, _ := procRegCreateKey.Call(hkeyLocalMachine, uintptr(unsafe.Pointer(key)), 0, 0, 0,
		keySetValue|keyCreateSubKey|keyWow64_64, 0, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disp))); r != 0 {
		return "", fmt.Errorf("RegCreateKeyEx HKLM\\%s: %w", nrptKey, syscall.Errno(r))
	}
	defer procRegCloseKey.Call(uintptr(h))
	for _, v := range nrptValues(listen.Addr().String()) {
		if err := setValue(h, v.name, v.typ, v.data); err != nil {
			return "", err
		}
	}
	refreshPolicy()
	return "NRPT rule HKLM\\" + nrptKey + " sends every name (.) to " + listen.Addr().String(), nil
}

func removeSystemDNS(context.Context, string) (string, error) {
	parent, _ := syscall.UTF16PtrFromString(nrptParent)
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(hkeyLocalMachine, parent, 0, 0xF003F|keyWow64_64, &h); err != nil {
		if err == syscall.Errno(errFileNotFound) {
			return "no SecurityIQ DNS setting was in place", nil
		}
		return "", fmt.Errorf("RegOpenKeyEx HKLM\\%s: %w", nrptParent, err)
	}
	defer syscall.RegCloseKey(h)
	sub, _ := syscall.UTF16PtrFromString("SecurityIQ-WebFilter")
	r, _, _ := procRegDeleteTree.Call(uintptr(h), uintptr(unsafe.Pointer(sub)))
	if r == errFileNotFound {
		return "no SecurityIQ DNS setting was in place", nil
	}
	if r != 0 {
		return "", fmt.Errorf("RegDeleteTree %s: %w", nrptKey, syscall.Errno(r))
	}
	refreshPolicy()
	return "NRPT rule HKLM\\" + nrptKey + " removed", nil
}
