//go:build windows

package prevent

import (
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"
)

var procConvertSDToStringSD = advapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")

func folderSDDL(t *testing.T, dir string) string {
	t.Helper()
	p, _ := syscall.UTF16PtrFromString(dir)
	var sd uintptr
	r, _, _ := procGetNamedSecInfo.Call(uintptr(unsafe.Pointer(p)), seFileObject, daclSecurityInformation,
		0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		t.Fatalf("GetNamedSecurityInfoW: %v", syscall.Errno(r))
	}
	defer procLocalFree.Call(sd)
	var str *uint16
	r, _, e := procConvertSDToStringSD.Call(sd, sddlRevision1, daclSecurityInformation, uintptr(unsafe.Pointer(&str)), 0)
	if r == 0 {
		t.Fatalf("ConvertSecurityDescriptorToStringSecurityDescriptorW: %v", e)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(str)))
	return syscall.UTF16ToString((*[1 << 16]uint16)(unsafe.Pointer(str))[:])
}

// SR-14: the agent's canary folder gets a protected DACL with Users read
// only, and its owner is checked.
func TestCanaryFolderProtectedDACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), CanaryFolderName)
	if err := ensureCanaryFolder(dir); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	sddl := folderSDDL(t, dir)
	if len(sddl) < 3 || sddl[:3] != "D:P" {
		t.Fatalf("DACL not protected: %s", sddl)
	}
	if err := checkCanaryFolderOwner(dir); err != nil {
		t.Fatal(err)
	}
}
