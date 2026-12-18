//go:build windows

package guard

import (
	"errors"
	"sync"
	"syscall"
	"unsafe"

	"github.com/securityiq/agent/internal/selfprotect"
)

var (
	modKernel32                    = syscall.NewLazyDLL("kernel32.dll")
	modNtdll                       = syscall.NewLazyDLL("ntdll.dll")
	procIsDebuggerPresent          = modKernel32.NewProc("IsDebuggerPresent")
	procCheckRemoteDebuggerPresent = modKernel32.NewProc("CheckRemoteDebuggerPresent")
	procGetCurrentProcess          = modKernel32.NewProc("GetCurrentProcess")
	procRtlGetVersion              = modNtdll.NewProc("RtlGetVersion")
)

// platformChecks: the DACL of both SecurityIQ services.
func platformChecks(string) []Finding {
	var out []Finding
	for _, svc := range []string{selfprotect.AgentService, selfprotect.WatchdogService} {
		ok, got, err := selfprotect.CheckService(svc)
		if errors.Is(err, selfprotect.ErrNoService) || (err != nil && got == "") {
			continue
		}
		out = append(out, Finding{Kind: "service_config_changed", Key: "service_dacl:" + svc,
			Detail: map[string]interface{}{"service": svc, "sddl": got, "problem": !ok}})
	}
	return out
}

func debuggerAttached() (bool, string) {
	if r, _, _ := procIsDebuggerPresent.Call(); r != 0 {
		return true, "IsDebuggerPresent"
	}
	h, _, _ := procGetCurrentProcess.Call()
	var present int32
	if r, _, _ := procCheckRemoteDebuggerPresent.Call(h, uintptr(unsafe.Pointer(&present))); r != 0 && present != 0 {
		return true, "CheckRemoteDebuggerPresent"
	}
	return false, ""
}

type osVersionInfoEx struct {
	Size             uint32
	Major, Minor     uint32
	Build, Platform  uint32
	CSDVersion       [128]uint16
	SPMajor, SPMinor uint16
	SuiteMask        uint16
	ProductType      byte
	Reserved         byte
}

var (
	dcOnce sync.Once
	dcIs   bool
)

// isDomainController: wProductType == VER_NT_DOMAIN_CONTROLLER (2).
func isDomainController() bool {
	dcOnce.Do(func() {
		var v osVersionInfoEx
		v.Size = uint32(unsafe.Sizeof(v))
		if r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&v))); r == 0 {
			dcIs = v.ProductType == 2
		}
	})
	return dcIs
}
