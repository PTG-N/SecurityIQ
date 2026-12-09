//go:build windows

package prevent

import (
	"fmt"
	"syscall"
	"unsafe"
)

// Canary folder ownership and ACL on Windows (security review SR-14).
// Standard users can create folders at the root of C:, so a folder that
// already exists may be theirs. The agent only uses a folder owned by
// SYSTEM or BUILTIN\Administrators (or by the account the agent runs as,
// for unelevated development runs), and then gives it a protected DACL:
// SYSTEM and Administrators full control, Users read only, inherited by
// the canaries.

var (
	advapi32                = syscall.NewLazyDLL("advapi32.dll")
	procGetNamedSecInfo     = advapi32.NewProc("GetNamedSecurityInfoW")
	procSetNamedSecInfo     = advapi32.NewProc("SetNamedSecurityInfoW")
	procConvertStringSDToSD = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSDDacl           = advapi32.NewProc("GetSecurityDescriptorDacl")
	procLocalFree           = kernel32.NewProc("LocalFree")
)

const (
	seFileObject              = 1
	ownerSecurityInformation  = 0x00000001
	daclSecurityInformation   = 0x00000004
	protectedDaclSecurityInfo = 0x80000000
	sddlRevision1             = 1
	sidLocalSystem            = "S-1-5-18"
	sidAdministrators         = "S-1-5-32-544"
	canarySDDLBase            = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GR;;;BU)"
)

func processUserSID() string {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	s, err := u.User.Sid.String()
	if err != nil {
		return ""
	}
	return s
}

func folderOwnerSID(dir string) (string, error) {
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	var owner *syscall.SID
	var sd uintptr
	r, _, _ := procGetNamedSecInfo.Call(uintptr(unsafe.Pointer(p)), seFileObject, ownerSecurityInformation,
		uintptr(unsafe.Pointer(&owner)), 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		return "", fmt.Errorf("GetNamedSecurityInfoW %s: %w", dir, syscall.Errno(r))
	}
	defer procLocalFree.Call(sd)
	if owner == nil {
		return "", fmt.Errorf("%s has no owner", dir)
	}
	return owner.String()
}

// checkCanaryFolderOwner refuses a folder not owned by SYSTEM,
// Administrators or the agent's own account.
func checkCanaryFolderOwner(dir string) error {
	sid, err := folderOwnerSID(dir)
	if err != nil {
		return err
	}
	switch sid {
	case sidLocalSystem, sidAdministrators:
		return nil
	}
	if me := processUserSID(); me != "" && sid == me {
		return nil
	}
	return fmt.Errorf("%s is owned by %s, not SYSTEM or Administrators; not using it", dir, sid)
}

// protectCanaryFolder applies the protected canary DACL to the folder; the
// change propagates to the canaries inside it.
func protectCanaryFolder(dir string) error {
	sddl := canarySDDLBase
	if me := processUserSID(); me != "" && me != sidLocalSystem && me != sidAdministrators {
		sddl += "(A;OICI;FA;;;" + me + ")" // never lock out an unelevated developer run
	}
	s16, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	p16, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	var sd uintptr
	r, _, e := procConvertStringSDToSD.Call(uintptr(unsafe.Pointer(s16)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", e)
	}
	defer procLocalFree.Call(sd)
	var present, defaulted int32
	var acl uintptr
	r, _, e = procGetSDDacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&acl)), uintptr(unsafe.Pointer(&defaulted)))
	if r == 0 || present == 0 || acl == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl: %v", e)
	}
	r, _, _ = procSetNamedSecInfo.Call(uintptr(unsafe.Pointer(p16)), seFileObject,
		daclSecurityInformation|protectedDaclSecurityInfo, 0, 0, acl, 0)
	if r != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW %s: %w", dir, syscall.Errno(r))
	}
	return nil
}
