//go:build windows

package respond

// Windows ACLs for the quarantine store. Unix mode bits mean nothing on
// Windows (os.Chmod only toggles the read-only attribute), so the store
// directory and every stored file get an explicit, PROTECTED DACL (no
// inheritance from the state directory):
//
//	SYSTEM and BUILTIN\Administrators: full control
//	plus the account the agent runs as, when that is not SYSTEM (a
//	developer running the tests unelevated), so the agent never locks
//	itself out.
//
// A stored file is re-protected after the move, because a same-volume
// rename keeps the file's own security descriptor. On restore the file's
// DACL is reset to inherit from its destination folder (the original ACL
// is not recorded; documented in the respond policy proposal).

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	advapi32ACL = syscall.NewLazyDLL("advapi32.dll")
	kernel32ACL = syscall.NewLazyDLL("kernel32.dll")

	procConvertStringSDToSD = advapi32ACL.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procConvertSDToStringSD = advapi32ACL.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	procGetSDDacl           = advapi32ACL.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecInfo     = advapi32ACL.NewProc("SetNamedSecurityInfoW")
	procGetNamedSecInfo     = advapi32ACL.NewProc("GetNamedSecurityInfoW")
	procLocalFree           = kernel32ACL.NewProc("LocalFree")
)

const (
	seFileObject                        = 1
	daclSecurityInformation             = 0x00000004
	protectedDaclSecurityInfo           = 0x80000000
	unprotectedDaclSecurityInfo         = 0x20000000
	sddlRevision1                       = 1
	quarantineSDDLBase                  = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	localSystemSID                      = "S-1-5-18"
	builtinAdministratorsSID            = "S-1-5-32-544"
	errorSuccessACL             uintptr = 0
)

func init() {
	platformProtectStore = protectQuarantinePath
	platformResetACL = resetInheritedACL
}

// quarantineSDDL is the fixed SDDL, plus the current account when the
// process does not run as SYSTEM or as an Administrators-group SID.
func quarantineSDDL() string {
	sid, err := currentUserSID()
	if err != nil || sid == localSystemSID || sid == builtinAdministratorsSID {
		return quarantineSDDLBase
	}
	return quarantineSDDLBase + "(A;OICI;FA;;;" + sid + ")"
}

func currentUserSID() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String()
}

// setDACLFromSDDL applies the DACL of sddl to path with the given flags.
func setDACLFromSDDL(path, sddl string, flags uint32) error {
	s16, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	p16, err := syscall.UTF16PtrFromString(path)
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
	if r == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl: %w", e)
	}
	if present == 0 || acl == 0 {
		return fmt.Errorf("SDDL %q has no DACL", sddl)
	}
	r, _, _ = procSetNamedSecInfo.Call(uintptr(unsafe.Pointer(p16)), seFileObject,
		uintptr(daclSecurityInformation|flags), 0, 0, acl, 0)
	if r != errorSuccessACL {
		return fmt.Errorf("SetNamedSecurityInfoW %s: %w", path, syscall.Errno(r))
	}
	return nil
}

// protectQuarantinePath gives path the protected quarantine DACL.
func protectQuarantinePath(path string) error {
	return setDACLFromSDDL(path, quarantineSDDL(), protectedDaclSecurityInfo)
}

// resetInheritedACL replaces path's explicit DACL with an empty one and
// turns inheritance back on, so it gets its new folder's permissions.
func resetInheritedACL(path string) error {
	return setDACLFromSDDL(path, "D:", unprotectedDaclSecurityInfo)
}

// daclSDDL reads path's DACL as an SDDL string (tests and diagnostics).
func daclSDDL(path string) (string, error) {
	p16, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	var sd uintptr
	r, _, _ := procGetNamedSecInfo.Call(uintptr(unsafe.Pointer(p16)), seFileObject, daclSecurityInformation,
		0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != errorSuccessACL {
		return "", fmt.Errorf("GetNamedSecurityInfoW: %w", syscall.Errno(r))
	}
	defer procLocalFree.Call(sd)
	var str *uint16
	var n uint32
	r, _, e := procConvertSDToStringSD.Call(sd, sddlRevision1, daclSecurityInformation,
		uintptr(unsafe.Pointer(&str)), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return "", fmt.Errorf("ConvertSecurityDescriptorToStringSecurityDescriptorW: %w", e)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(str)))
	return syscall.UTF16ToString(unsafe.Slice(str, n)), nil
}
