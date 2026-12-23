//go:build windows

package selfprotect

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procOpenSCManagerW            = advapi32.NewProc("OpenSCManagerW")
	procOpenServiceW              = advapi32.NewProc("OpenServiceW")
	procCloseServiceHandle        = advapi32.NewProc("CloseServiceHandle")
	procSetServiceObjectSecurity  = advapi32.NewProc("SetServiceObjectSecurity")
	procQueryServiceObjectSec     = advapi32.NewProc("QueryServiceObjectSecurity")
	procChangeServiceConfig2W     = advapi32.NewProc("ChangeServiceConfig2W")
	procQueryServiceConfig2W      = advapi32.NewProc("QueryServiceConfig2W")
	procConvertSDDLToSD           = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procConvertSDToSDDL           = advapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	procGetSecurityDescriptorDacl = advapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW     = advapi32.NewProc("SetNamedSecurityInfoW")
	procGetNamedSecurityInfoW     = advapi32.NewProc("GetNamedSecurityInfoW")
	procLocalFree                 = kernel32.NewProc("LocalFree")
)

const (
	scManagerConnect             = 0x0001
	serviceQueryConfig           = 0x0001
	serviceChangeConfig          = 0x0002
	serviceStart                 = 0x0010
	readControl                  = 0x00020000
	writeDAC                     = 0x00040000
	daclSecurityInformation      = 0x4
	protectedDaclSecurityInfo    = 0x80000000
	sddlRevision1                = 1
	seFileObject                 = 1
	serviceConfigFailureActions  = 2
	serviceConfigFailureFlag     = 4
	serviceConfigServiceSidInfo  = 5
	serviceSidTypeUnrestricted   = 1
	scActionRestart              = 1
	errorServiceDoesNotExist     = syscall.Errno(1060)
	errorInsufficientBuffer      = syscall.Errno(122)
	resetPeriodSeconds           = 86400
	firstRestartMs, laterRestart = 5000, 10000
)

// ServiceSDDL is the DACL every SecurityIQ service gets: SYSTEM full
// control; Administrators may query, start and interrogate; interactive
// and service users may query and interrogate. Only SYSTEM can stop,
// pause, change the configuration, change the DACL or delete the service.
const ServiceSDDL = "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLORC;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)"

// InstallDirSDDL: SYSTEM full, Administrators and Users read and execute.
const InstallDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)(A;OICI;0x1200a9;;;BU)"

// ConfigFileSDDL: SYSTEM full, Administrators read.
const ConfigFileSDDL = "D:P(A;;FA;;;SY)(A;;0x120089;;;BA)"

// ErrNoService means the named service is not installed.
var ErrNoService = errors.New("service is not installed")

type scAction struct {
	Type  uint32
	Delay uint32
}

type serviceFailureActions struct {
	ResetPeriod uint32
	RebootMsg   *uint16
	Command     *uint16
	Actions     uint32
	ActionsPtr  *scAction
}

func localFree(h uintptr) {
	if h != 0 {
		procLocalFree.Call(h)
	}
}

func openService(name string, access uint32) (scm, h uintptr, err error) {
	scm, _, e := procOpenSCManagerW.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return 0, 0, fmt.Errorf("OpenSCManager: %w", e)
	}
	n, _ := syscall.UTF16PtrFromString(name)
	h, _, e = procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(n)), uintptr(access))
	if h == 0 {
		procCloseServiceHandle.Call(scm)
		if e == errorServiceDoesNotExist {
			return 0, 0, ErrNoService
		}
		return 0, 0, fmt.Errorf("OpenService %s: %w", name, e)
	}
	return scm, h, nil
}

func closeService(scm, h uintptr) {
	procCloseServiceHandle.Call(h)
	procCloseServiceHandle.Call(scm)
}

func sddlToSD(sddl string) (uintptr, error) {
	s, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, err
	}
	var sd uintptr
	if r, _, e := procConvertSDDLToSD.Call(uintptr(unsafe.Pointer(s)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return 0, fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptor: %w", e)
	}
	return sd, nil
}

func sdToSDDL(sd uintptr) (string, error) {
	var out *uint16
	if r, _, e := procConvertSDToSDDL.Call(sd, sddlRevision1, daclSecurityInformation, uintptr(unsafe.Pointer(&out)), 0); r == 0 {
		return "", fmt.Errorf("ConvertSecurityDescriptorToStringSecurityDescriptor: %w", e)
	}
	defer localFree(uintptr(unsafe.Pointer(out)))
	return syscall.UTF16ToString((*[1 << 16]uint16)(unsafe.Pointer(out))[:]), nil
}

// Canonical returns sddl as Windows prints it back (for comparisons).
func Canonical(sddl string) (string, error) {
	sd, err := sddlToSD(sddl)
	if err != nil {
		return "", err
	}
	defer localFree(sd)
	return sdToSDDL(sd)
}

// HardenService applies ServiceSDDL, the recovery actions (restart after
// 5 s, then 10 s; reset after a day; also on a non-crash failure such as
// exit code 75) and an unrestricted service SID to the named service.
func HardenService(name string) error {
	// SC_ACTION_RESTART needs SERVICE_START on the handle. The DACL is set
	// last: after it, only SYSTEM may change the configuration.
	scm, h, err := openService(name, readControl|writeDAC|serviceChangeConfig|serviceQueryConfig|serviceStart)
	if err != nil {
		return err
	}
	defer closeService(scm, h)
	acts := []scAction{{scActionRestart, firstRestartMs}, {scActionRestart, laterRestart}, {scActionRestart, laterRestart}}
	fa := serviceFailureActions{ResetPeriod: resetPeriodSeconds, Actions: uint32(len(acts)), ActionsPtr: &acts[0]}
	if r, _, e := procChangeServiceConfig2W.Call(h, serviceConfigFailureActions, uintptr(unsafe.Pointer(&fa))); r == 0 {
		return fmt.Errorf("ChangeServiceConfig2 failure actions: %w", e)
	}
	flag := uint32(1)
	if r, _, e := procChangeServiceConfig2W.Call(h, serviceConfigFailureFlag, uintptr(unsafe.Pointer(&flag))); r == 0 {
		return fmt.Errorf("ChangeServiceConfig2 failure actions flag: %w", e)
	}
	sidType := uint32(serviceSidTypeUnrestricted)
	if r, _, e := procChangeServiceConfig2W.Call(h, serviceConfigServiceSidInfo, uintptr(unsafe.Pointer(&sidType))); r == 0 {
		return fmt.Errorf("ChangeServiceConfig2 service SID: %w", e)
	}
	sd, err := sddlToSD(ServiceSDDL)
	if err != nil {
		return err
	}
	defer localFree(sd)
	if r, _, e := procSetServiceObjectSecurity.Call(h, daclSecurityInformation, sd); r == 0 {
		return fmt.Errorf("SetServiceObjectSecurity: %w", e)
	}
	return nil
}

// ServiceSDDLOf returns the service's DACL as SDDL.
func ServiceSDDLOf(name string) (string, error) {
	scm, h, err := openService(name, readControl)
	if err != nil {
		return "", err
	}
	defer closeService(scm, h)
	var need uint32
	procQueryServiceObjectSec.Call(h, daclSecurityInformation, 0, 0, uintptr(unsafe.Pointer(&need)))
	if need == 0 || need > 1<<16 {
		return "", errors.New("QueryServiceObjectSecurity: no size")
	}
	buf := make([]byte, need)
	if r, _, e := procQueryServiceObjectSec.Call(h, daclSecurityInformation, uintptr(unsafe.Pointer(&buf[0])), uintptr(need), uintptr(unsafe.Pointer(&need))); r == 0 {
		return "", fmt.Errorf("QueryServiceObjectSecurity: %w", e)
	}
	return sdToSDDL(uintptr(unsafe.Pointer(&buf[0])))
}

// RecoveryRestarts returns the number of restart actions configured.
func RecoveryRestarts(name string) (int, error) {
	scm, h, err := openService(name, serviceQueryConfig)
	if err != nil {
		return 0, err
	}
	defer closeService(scm, h)
	var need uint32
	procQueryServiceConfig2W.Call(h, serviceConfigFailureActions, 0, 0, uintptr(unsafe.Pointer(&need)))
	if need == 0 || need > 1<<16 {
		return 0, errors.New("QueryServiceConfig2: no size")
	}
	buf := make([]byte, need)
	if r, _, e := procQueryServiceConfig2W.Call(h, serviceConfigFailureActions, uintptr(unsafe.Pointer(&buf[0])), uintptr(need), uintptr(unsafe.Pointer(&need))); r == 0 {
		return 0, fmt.Errorf("QueryServiceConfig2: %w", e)
	}
	fa := (*serviceFailureActions)(unsafe.Pointer(&buf[0]))
	n := 0
	acts := unsafe.Slice(fa.ActionsPtr, fa.Actions)
	for _, a := range acts {
		if a.Type == scActionRestart {
			n++
		}
	}
	return n, nil
}

// CheckService reports whether the service's DACL is ServiceSDDL.
func CheckService(name string) (ok bool, got string, err error) {
	got, err = ServiceSDDLOf(name)
	if err != nil {
		return false, "", err
	}
	want, err := Canonical(ServiceSDDL)
	if err != nil {
		return false, got, err
	}
	return strings.EqualFold(got, want), got, nil
}

// SetPathDACL applies a protected DACL from SDDL to a file or folder.
func SetPathDACL(path, sddl string) error {
	sd, err := sddlToSD(sddl)
	if err != nil {
		return err
	}
	defer localFree(sd)
	var present, defaulted int32
	var dacl uintptr
	if r, _, e := procGetSecurityDescriptorDacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl: %w", e)
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if r, _, _ := procSetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(p)), seFileObject,
		daclSecurityInformation|protectedDaclSecurityInfo, 0, 0, dacl, 0); r != 0 {
		return fmt.Errorf("SetNamedSecurityInfo %s: %w", path, syscall.Errno(r))
	}
	return nil
}

// PathSDDL returns the DACL of a file or folder as SDDL.
func PathSDDL(path string) (string, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	var sd, dacl uintptr
	if r, _, _ := procGetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(p)), seFileObject, daclSecurityInformation,
		0, 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd))); r != 0 {
		return "", fmt.Errorf("GetNamedSecurityInfo %s: %w", path, syscall.Errno(r))
	}
	defer localFree(sd)
	return sdToSDDL(sd)
}

// Harden applies the Windows controls of AGENT-CONTROL-GUARDRAILS.md A.1.
// A missing service or path is skipped and reported; anything else fails.
func Harden(o Options) (Report, error) {
	var rep Report
	for _, svc := range o.Services {
		err := HardenService(svc)
		if errors.Is(err, ErrNoService) {
			rep.Skipped = append(rep.Skipped, "service "+svc+": not installed")
			continue
		}
		if err != nil {
			return rep, err
		}
		rep.Done = append(rep.Done, "service "+svc+": DACL, recovery actions, service SID")
	}
	apply := func(path, sddl, what string) error {
		if path == "" {
			return nil
		}
		if _, err := os.Stat(path); err != nil {
			rep.Skipped = append(rep.Skipped, what+" "+path+": "+err.Error())
			return nil
		}
		if err := SetPathDACL(path, sddl); err != nil {
			return err
		}
		rep.Done = append(rep.Done, what+" "+path+": protected DACL")
		return nil
	}
	if err := apply(o.InstallDir, InstallDirSDDL, "install folder"); err != nil {
		return rep, err
	}
	for _, f := range o.ConfigFiles {
		if err := apply(f, ConfigFileSDDL, "config file"); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// Undo is a no-op on Windows: the uninstaller (SYSTEM) removes the
// services and folders, and an upgrade keeps the hardening.
func Undo(o Options) (Report, error) {
	return Report{Skipped: []string{"nothing to undo on Windows"}}, nil
}

// IsImmutable is not used on Windows.
func IsImmutable(string) (bool, error) { return false, errors.New("not supported on windows") }
