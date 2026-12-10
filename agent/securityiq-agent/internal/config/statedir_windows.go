//go:build windows

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	advapi32                      = syscall.NewLazyDLL("advapi32.dll")
	kernel32                      = syscall.NewLazyDLL("kernel32.dll")
	procGetNamedSecurityInfoW     = advapi32.NewProc("GetNamedSecurityInfoW")
	procSetNamedSecurityInfoW     = advapi32.NewProc("SetNamedSecurityInfoW")
	procGetSecurityDescriptorCtrl = advapi32.NewProc("GetSecurityDescriptorControl")
	procGetSecurityDescriptorDacl = advapi32.NewProc("GetSecurityDescriptorDacl")
	procGetAce                    = advapi32.NewProc("GetAce")
	procConvertSDDLToSD           = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procLocalFree                 = kernel32.NewProc("LocalFree")
)

const (
	seFileObject                     = 1
	ownerSecurityInformation         = 0x1
	daclSecurityInformation          = 0x4
	protectedDaclSecurityInfo        = 0x80000000
	seDaclProtected                  = 0x1000
	accessAllowedAceType             = 0
	inheritOnlyAce                   = 0x8
	sidSystem                        = "S-1-5-18"
	sidAdministrators                = "S-1-5-32-544"
	sidCreatorOwner                  = "S-1-3-0"
	sidTrustedInstaller              = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	writeMask                 uint32 = 0x10000000 | 0x40000000 | 0x40000 | 0x80000 | 0x10000 | // GENERIC_ALL, GENERIC_WRITE, WRITE_DAC, WRITE_OWNER, DELETE
		0x2 | 0x4 | 0x10 | 0x40 | 0x100 // write/add file, append/add subdir, write EA, delete child, write attributes
)

type aclHeader struct {
	AclRevision byte
	Sbz1        byte
	AclSize     uint16
	AceCount    uint16
	Sbz2        uint16
}

type accessAllowedAce struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
	Mask     uint32
	SidStart uint32
}

// securityInfo reads the owner and DACL of path. Free sd with LocalFree.
func securityInfo(path string, info uint32) (owner *syscall.SID, dacl *aclHeader, sd uintptr, err error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, nil, 0, err
	}
	r, _, _ := procGetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(p)), seFileObject, uintptr(info),
		uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		return nil, nil, 0, fmt.Errorf("GetNamedSecurityInfo %s: %v", path, syscall.Errno(r))
	}
	return owner, dacl, sd, nil
}

func localFree(h uintptr) {
	if h != 0 {
		procLocalFree.Call(h)
	}
}

func selfSID() (string, error) {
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

func secureStateDir(dir string) error {
	if err := procGetNamedSecurityInfoW.Find(); err != nil {
		return fmt.Errorf("%w: cannot read security information: %v", ErrUnsafeStateDir, err)
	}
	self, err := selfSID()
	if err != nil {
		return fmt.Errorf("%w: cannot read the agent's account: %v", ErrUnsafeStateDir, err)
	}
	trusted := func(sid string) bool {
		return sid == sidSystem || sid == sidAdministrators || sid == sidTrustedInstaller || sid == self
	}
	ownerOf := func(path string) (string, error) {
		owner, _, sd, err := securityInfo(path, ownerSecurityInformation)
		if err != nil {
			return "", err
		}
		defer localFree(sd)
		return owner.String()
	}

	owner, err := ownerOf(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeStateDir, err)
	}
	if !trusted(owner) {
		return fmt.Errorf("%w: %s is owned by %s, not SYSTEM, Administrators or this agent", ErrUnsafeStateDir, dir, owner)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		o, err := ownerOf(p)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUnsafeStateDir, err)
		}
		if !trusted(o) {
			return fmt.Errorf("%w: %s is owned by %s", ErrUnsafeStateDir, p, o)
		}
	}
	ok, err := daclIsSafe(dir, trusted)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeStateDir, err)
	}
	if ok {
		return nil
	}
	if err := setProtectedDACL(dir, self); err != nil {
		return fmt.Errorf("%w: cannot apply a protected DACL to %s: %v", ErrUnsafeStateDir, dir, err)
	}
	if ok, err := daclIsSafe(dir, trusted); err != nil || !ok {
		return fmt.Errorf("%w: %s still has an unsafe DACL after repair", ErrUnsafeStateDir, dir)
	}
	return nil
}

// daclIsSafe: the DACL is protected (no inheritance from the parent) and no
// allow entry grants write access to anyone but the trusted accounts.
func daclIsSafe(path string, trusted func(string) bool) (bool, error) {
	return daclAllowsOnly(path, trusted, true)
}

// daclIsSafeFile: like daclIsSafe, but the DACL may be inherited (a file
// inside the protected state directory).
func daclIsSafeFile(path string, trusted func(string) bool) (bool, error) {
	return daclAllowsOnly(path, trusted, false)
}

func daclAllowsOnly(path string, trusted func(string) bool, mustBeProtected bool) (bool, error) {
	_, dacl, sd, err := securityInfo(path, daclSecurityInformation)
	if err != nil {
		return false, err
	}
	defer localFree(sd)
	var control uint16
	var rev uint32
	if r, _, e := procGetSecurityDescriptorCtrl.Call(sd, uintptr(unsafe.Pointer(&control)), uintptr(unsafe.Pointer(&rev))); r == 0 {
		return false, fmt.Errorf("GetSecurityDescriptorControl: %v", e)
	}
	if (mustBeProtected && control&seDaclProtected == 0) || dacl == nil {
		return false, nil // inherits, or a NULL DACL (everyone has full access)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *accessAllowedAce
		if r, _, e := procGetAce.Call(uintptr(unsafe.Pointer(dacl)), uintptr(i), uintptr(unsafe.Pointer(&ace))); r == 0 {
			return false, fmt.Errorf("GetAce: %v", e)
		}
		if ace.AceType != accessAllowedAceType || ace.AceFlags&inheritOnlyAce != 0 || ace.Mask&writeMask == 0 {
			continue
		}
		sid := (*syscall.SID)(unsafe.Pointer(&ace.SidStart))
		s, err := sid.String()
		if err != nil {
			return false, err
		}
		if !trusted(s) && s != sidCreatorOwner {
			return false, nil
		}
	}
	return true, nil
}

// setProtectedDACL gives SYSTEM, Administrators and the agent's account full
// control, inherited by children, and nobody else any access.
func setProtectedDACL(path, self string) error {
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if self != sidSystem && self != sidAdministrators {
		sddl += "(A;OICI;FA;;;" + self + ")"
	}
	s, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd uintptr
	if r, _, e := procConvertSDDLToSD.Call(uintptr(unsafe.Pointer(s)), 1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptor: %v", e)
	}
	defer localFree(sd)
	var present, defaulted int32
	var dacl uintptr
	if r, _, e := procGetSecurityDescriptorDacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl: %v", e)
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if r, _, _ := procSetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(p)), seFileObject,
		daclSecurityInformation|protectedDaclSecurityInfo, 0, 0, dacl, 0); r != 0 {
		return fmt.Errorf("SetNamedSecurityInfo: %v", syscall.Errno(r))
	}
	return nil
}

func checkPrivateFile(path string, fi os.FileInfo) error {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok && d.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%w: %s is a reparse point", ErrUnsafeStateDir, path)
	}
	self, err := selfSID()
	if err != nil {
		return fmt.Errorf("%w: cannot read the agent's account: %v", ErrUnsafeStateDir, err)
	}
	owner, _, sd, err := securityInfo(path, ownerSecurityInformation)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeStateDir, err)
	}
	defer localFree(sd)
	o, err := owner.String()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeStateDir, err)
	}
	trusted := func(sid string) bool {
		return sid == sidSystem || sid == sidAdministrators || sid == sidTrustedInstaller || sid == self
	}
	if !trusted(o) {
		return fmt.Errorf("%w: %s is owned by %s", ErrUnsafeStateDir, path, o)
	}
	// The file inherits the state directory's protected DACL; refuse one
	// that grants write access to anybody else.
	ok, err := daclIsSafeFile(path, trusted)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeStateDir, err)
	}
	if !ok {
		return fmt.Errorf("%w: %s grants write access to an untrusted account", ErrUnsafeStateDir, path)
	}
	return nil
}
