//go:build windows

package respond

// Quarantine and restore on Windows without following junctions, symbolic
// links or other reparse points (security review SR-03).
//
//   - Every handle on the user-side path is opened with
//     FILE_FLAG_OPEN_REPARSE_POINT, and a handle whose object IS a reparse
//     point is refused.
//   - The folder is opened first and held without FILE_SHARE_DELETE, so it
//     cannot be renamed away or deleted (and replaced by a junction) while
//     the agent works in it; Windows also refuses to rename an ancestor of
//     an open file.
//   - Each handle's real location is read back with
//     GetFinalPathNameByHandleW and must equal the canonical path that was
//     checked. A junction anywhere in the path makes the two differ. On
//     restore this check runs on the newly created, still empty file,
//     BEFORE any content is written; on a mismatch the file is deleted
//     through its handle.
//   - Quarantine moves the verified file by handle
//     (SetFileInformationByHandle FileRenameInfo), so exactly the checked
//     object is moved; across volumes it is copied from the handle and
//     deleted through the same handle.
//   - The file's owner and DACL are recorded (SDDL) and restored, with
//     SeRestorePrivilege, so a restored file is owned by its original
//     owner, never by SYSTEM.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/securityiq/agent/internal/sensors/etw"
)

func init() {
	takeOutFile = winTakeOut
	putBackFile = winPutBack
}

var (
	procSetFileInformationByHandle = kernel32ACL.NewProc("SetFileInformationByHandle")
	procGetSecurityInfo            = advapi32ACL.NewProc("GetSecurityInfo")
	procSetSecurityInfo            = advapi32ACL.NewProc("SetSecurityInfo")
	procGetSDOwner                 = advapi32ACL.NewProc("GetSecurityDescriptorOwner")
	procGetSDControl               = advapi32ACL.NewProc("GetSecurityDescriptorControl")
)

const (
	accFileReadData   = 0x0001
	accFileReadAttrs  = 0x0080
	accDelete         = 0x00010000
	accReadControl    = 0x00020000
	accWriteDAC       = 0x00040000
	accWriteOwner     = 0x00080000
	accSynchronize    = 0x00100000
	accGenericWrite   = 0x40000000
	flagOpenReparse   = 0x00200000
	flagBackupSem     = 0x02000000
	fileRenameInfo    = 3
	fileDispositionIn = 4
	// FileDispositionInfoEx and its flags (winbase.h).
	fileDispositionInfoEx = 21
	dispositionDelete     = 0x1
	dispositionPosix      = 0x2
	errInvalidFunction    = 1
	errNotSupported       = 50
	errInvalidParameter   = 87
	errSharingViolation   = 32
	errNotSameDevice      = 17
	errFileExists         = 80
	errAlreadyExists      = 183

	ownerSecurityInformation = 0x00000001
	seDACLProtected          = 0x1000
)

// openNoFollow opens p without following a reparse point at its last
// component. dir selects FILE_FLAG_BACKUP_SEMANTICS (needed for folders).
func openNoFollow(p string, access, share, disposition uint32, dir bool) (syscall.Handle, error) {
	p16, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	flags := uint32(flagOpenReparse)
	if dir {
		flags |= flagBackupSem
	}
	return syscall.CreateFile(p16, access, share, nil, disposition, flags, 0)
}

func handleInfo(h syscall.Handle) (syscall.ByHandleFileInformation, error) {
	var fi syscall.ByHandleFileInformation
	err := syscall.GetFileInformationByHandle(h, &fi)
	return fi, err
}

func fileIdentity(fi syscall.ByHandleFileInformation) string {
	return fmt.Sprintf("%08x:%08x%08x", fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow)
}

// verifyFinal checks that h really is at want (case-insensitive).
func verifyFinal(h syscall.Handle, want string) error {
	got, err := etw.FinalPathOfHandle(h)
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(got), filepath.Clean(want)) {
		return fmt.Errorf("refused: %s is reached through a junction or link (it is really %s)", want, got)
	}
	return nil
}

// openParent opens and verifies the folder of the canonical path p.
func openParent(p string) (syscall.Handle, syscall.ByHandleFileInformation, error) {
	dir := filepath.Dir(p)
	h, err := openNoFollow(dir, accFileReadAttrs|accSynchronize, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, syscall.OPEN_EXISTING, true)
	if err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return h, syscall.ByHandleFileInformation{}, fmt.Errorf("refused: folder %s does not exist; not re-creating it", dir)
		}
		return h, syscall.ByHandleFileInformation{}, fmt.Errorf("open folder %s: %w", dir, err)
	}
	fi, err := handleInfo(h)
	if err == nil && fi.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		err = fmt.Errorf("refused: folder %s is a junction or link", dir)
	}
	if err == nil && fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
		err = fmt.Errorf("refused: %s is not a folder", dir)
	}
	if err == nil {
		err = verifyFinal(h, dir)
	}
	if err != nil {
		syscall.CloseHandle(h)
		return syscall.InvalidHandle, fi, err
	}
	return h, fi, nil
}

func winTakeOut(path, dst string, maxBytes int64, protected func(string) error) (fileOrigin, error) {
	canon, err := etw.CanonicalPath(path)
	if err != nil {
		return fileOrigin{}, err
	}
	if err := checkLocalPath(canon); err != nil {
		return fileOrigin{}, err
	}
	ph, pfi, err := openParent(canon)
	if err != nil {
		return fileOrigin{}, err
	}
	defer syscall.CloseHandle(ph)
	h, err := openNoFollow(canon, accDelete|accFileReadData|accFileReadAttrs|accReadControl|accSynchronize,
		syscall.FILE_SHARE_READ, syscall.OPEN_EXISTING, false)
	if err != nil {
		return fileOrigin{}, err
	}
	f := os.NewFile(uintptr(h), canon) // owns h
	defer f.Close()
	fi, err := handleInfo(h)
	if err != nil {
		return fileOrigin{}, err
	}
	if fi.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return fileOrigin{}, fmt.Errorf("refused: %s is not a regular file", path)
	}
	size := int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow)
	if maxBytes > 0 && size > maxBytes {
		return fileOrigin{}, fmt.Errorf("refused: file is %d bytes, quarantine limit is %d", size, maxBytes)
	}
	if err := verifyFinal(h, canon); err != nil {
		return fileOrigin{}, err
	}
	if protected != nil {
		// Again on the real, long-name path (8.3 names, \\?\ forms).
		if err := protected(canon); err != nil {
			return fileOrigin{}, err
		}
	}
	sddl, err := securityOfHandle(h)
	if err != nil {
		return fileOrigin{}, fmt.Errorf("record owner and permissions: %w", err)
	}
	o := fileOrigin{Size: size, Mode: 0o600, SDDL: sddl, ParentID: fileIdentity(pfi)}
	err = renameByHandle(h, dst)
	if err == nil {
		return o, nil
	}
	if !errors.Is(err, syscall.Errno(errNotSameDevice)) {
		return fileOrigin{}, fmt.Errorf("move into quarantine: %w", err)
	}
	// Different volume: copy from the verified handle, then delete it
	// through the same handle.
	if err := copyToNew(f, dst); err != nil {
		return fileOrigin{}, fmt.Errorf("copy into quarantine: %w", err)
	}
	if err := deleteByHandle(h); err != nil {
		_ = os.Remove(dst)
		return fileOrigin{}, fmt.Errorf("remove original: %w", err)
	}
	return o, nil
}

func copyToNew(src io.Reader, dst string) error {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, cpErr := io.Copy(out, src)
	syncErr := out.Sync()
	closeErr := out.Close()
	if err := errors.Join(cpErr, syncErr, closeErr); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

func winPutBack(src, path string, o fileOrigin) error {
	canon, err := etw.CanonicalPath(path)
	if err != nil {
		return err
	}
	if err := checkLocalPath(canon); err != nil {
		return err
	}
	ph, pfi, err := openParent(canon)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(ph)
	if o.ParentID != "" && fileIdentity(pfi) != o.ParentID {
		return fmt.Errorf("refused: folder %s was replaced since the file was quarantined", filepath.Dir(canon))
	}
	// The stored copy is opened with DELETE access and removed through this
	// same handle once the restore is complete: os.Remove(src) would fail
	// with a sharing violation while this handle is open (os.Open does not
	// share delete), and deleting by handle removes exactly the object that
	// was copied. Sharing is read-only, so nobody can change it meanwhile.
	// A scanner (Defender) that opened the new store file without sharing
	// delete makes this open fail for a moment: retry briefly. Nothing
	// has been written yet, so a final failure restores nothing.
	var sh syscall.Handle
	err = retrySharing(func() error {
		var e error
		sh, e = openNoFollow(src, accFileReadData|accFileReadAttrs|accDelete|accSynchronize,
			syscall.FILE_SHARE_READ, syscall.OPEN_EXISTING, false)
		return e
	})
	if err != nil {
		return &os.PathError{Op: "open", Path: src, Err: err}
	}
	in := os.NewFile(uintptr(sh), src) // owns sh
	defer in.Close()
	h, err := openNoFollow(canon, accGenericWrite|accDelete|accReadControl|accWriteDAC|accWriteOwner|accSynchronize,
		0, syscall.CREATE_NEW, false)
	if err != nil {
		if errors.Is(err, syscall.Errno(errFileExists)) || errors.Is(err, syscall.Errno(errAlreadyExists)) {
			return fmt.Errorf("refused: %s already exists; not overwriting", path)
		}
		return err
	}
	out := os.NewFile(uintptr(h), canon) // owns h
	fail := func(err error) error {
		_ = deleteByHandle(h)
		out.Close()
		return err
	}
	// Before a single byte is written: is the new file where we meant?
	if err := verifyFinal(h, canon); err != nil {
		return fail(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		return fail(err)
	}
	if err := out.Sync(); err != nil {
		return fail(err)
	}
	if o.SDDL != "" {
		if err := applySDDL(h, o.SDDL); err != nil {
			return fail(fmt.Errorf("restore owner and permissions: %w", err))
		}
	} else if err := applySDDL(h, "D:"); err != nil { // older record: inherit the folder's permissions
		return fail(fmt.Errorf("reset permissions: %w", err))
	}
	if err := out.Close(); err != nil {
		return err
	}
	// From here on the file is restored: a failure to remove the stored
	// copy is reported as such (storedCopyLeftError), never as a failed
	// restore.
	if err := retrySharing(func() error { return deleteByHandle(sh) }); err != nil {
		return &storedCopyLeftError{Err: &os.PathError{Op: "remove", Path: src, Err: err}}
	}
	// A legacy (non-POSIX) delete takes effect when the last handle
	// closes; close ours now so the stored copy is gone when Restore
	// returns.
	if err := in.Close(); err != nil {
		return &storedCopyLeftError{Err: &os.PathError{Op: "close", Path: src, Err: err}}
	}
	return nil
}

// retrySharing runs op again while it fails with a sharing violation, for
// at most about 0.3 s (10, 20, 40, 80, 160 ms): long enough for an
// on-access scanner to finish with a small file, short enough to hold the
// store lock.
func retrySharing(op func() error) error {
	err := op()
	for d := 10 * time.Millisecond; err != nil && errors.Is(err, syscall.Errno(errSharingViolation)) && d <= 160*time.Millisecond; d *= 2 {
		time.Sleep(d)
		err = op()
	}
	return err
}

// renameByHandle moves the open file h to dst (FileRenameInfo, never
// replacing an existing dst).
func renameByHandle(h syscall.Handle, dst string) error {
	name, err := syscall.UTF16FromString(dst)
	if err != nil {
		return err
	}
	ptr := unsafe.Sizeof(uintptr(0))
	// FILE_RENAME_INFO: { DWORD Flags (BOOLEAN ReplaceIfExists); HANDLE
	// RootDirectory; DWORD FileNameLength; WCHAR FileName[] }.
	rootOff, lenOff := ptr, 2*ptr
	nameOff := lenOff + 4
	size := nameOff + uintptr(len(name))*2
	buf := make([]uint64, (size+7)/8)
	base := unsafe.Pointer(&buf[0])
	*(*uint32)(base) = 0
	*(*uintptr)(unsafe.Add(base, rootOff)) = 0
	*(*uint32)(unsafe.Add(base, lenOff)) = uint32((len(name) - 1) * 2)
	copy(unsafe.Slice((*uint16)(unsafe.Add(base, nameOff)), len(name)), name)
	r, _, e := procSetFileInformationByHandle.Call(uintptr(h), fileRenameInfo, uintptr(base), size)
	if r == 0 {
		return e
	}
	return nil
}

// deleteByHandle deletes the open file h. It asks for POSIX semantics
// first (FileDispositionInfoEx, Windows 10 1709 / Server 2019 and later,
// NTFS): the name goes away when this handle closes even if another
// process, such as an AV scanner, still has the file open with delete
// sharing. Where that class or flag is not supported (older Windows,
// FAT/exFAT, some filters), it falls back to FileDispositionInfo, which
// deletes when the last handle closes.
func deleteByHandle(h syscall.Handle) error {
	flags := uint32(dispositionDelete | dispositionPosix) // FILE_DISPOSITION_INFO_EX { DWORD Flags }
	r, _, e := procSetFileInformationByHandle.Call(uintptr(h), fileDispositionInfoEx, uintptr(unsafe.Pointer(&flags)), 4)
	if r != 0 {
		return nil
	}
	switch errno, _ := e.(syscall.Errno); errno {
	case errInvalidFunction, errNotSupported, errInvalidParameter:
	default:
		return e
	}
	var del uint32 = 1 // FILE_DISPOSITION_INFO { BOOLEAN DeleteFile }
	r, _, e = procSetFileInformationByHandle.Call(uintptr(h), fileDispositionIn, uintptr(unsafe.Pointer(&del)), 4)
	if r == 0 {
		return e
	}
	return nil
}

// securityOfHandle returns h's owner and DACL as SDDL.
func securityOfHandle(h syscall.Handle) (string, error) {
	var sd uintptr
	r, _, _ := procGetSecurityInfo.Call(uintptr(h), seFileObject, ownerSecurityInformation|daclSecurityInformation,
		0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		return "", fmt.Errorf("GetSecurityInfo: %w", syscall.Errno(r))
	}
	defer procLocalFree.Call(sd)
	var str *uint16
	var n uint32
	ok, _, e := procConvertSDToStringSD.Call(sd, sddlRevision1, ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&str)), uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return "", fmt.Errorf("ConvertSecurityDescriptorToStringSecurityDescriptorW: %w", e)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(str)))
	return syscall.UTF16ToString(unsafe.Slice(str, n)), nil
}

// applySDDL sets the owner (when sddl has one) and the DACL of h. Setting
// another account as owner needs SeRestorePrivilege, which SYSTEM holds.
func applySDDL(h syscall.Handle, sddl string) error {
	s16, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd uintptr
	r, _, e := procConvertStringSDToSD.Call(uintptr(unsafe.Pointer(s16)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", e)
	}
	defer procLocalFree.Call(sd)
	var owner, dacl uintptr
	var present, defaulted int32
	if r, _, e := procGetSDOwner.Call(sd, uintptr(unsafe.Pointer(&owner)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		return fmt.Errorf("GetSecurityDescriptorOwner: %w", e)
	}
	if r, _, e := procGetSDDacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl: %w", e)
	}
	if present == 0 || dacl == 0 {
		return errors.New("security descriptor has no DACL")
	}
	var control uint16
	var rev uint32
	procGetSDControl.Call(sd, uintptr(unsafe.Pointer(&control)), uintptr(unsafe.Pointer(&rev)))
	info := uint32(daclSecurityInformation)
	if control&seDACLProtected != 0 {
		info |= protectedDaclSecurityInfo
	} else {
		info |= unprotectedDaclSecurityInfo
	}
	if owner != 0 {
		info |= ownerSecurityInformation
		_ = etw.EnablePrivilege("SeRestorePrivilege")
	}
	if r, _, _ := procSetSecurityInfo.Call(uintptr(h), seFileObject, uintptr(info), owner, 0, dacl, 0); r != 0 {
		return fmt.Errorf("SetSecurityInfo: %w", syscall.Errno(r))
	}
	return nil
}

func closeH(h syscall.Handle) { syscall.CloseHandle(h) }
