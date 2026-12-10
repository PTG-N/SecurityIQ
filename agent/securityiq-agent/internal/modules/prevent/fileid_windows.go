//go:build windows

package prevent

import (
	"os"
	"syscall"
	"unsafe"
)

var procGetFileInformationByHandleEx = kernel32.NewProc("GetFileInformationByHandleEx")

// fileBasicInfo is FILE_BASIC_INFO.
type fileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
	_                                                       uint32
}

// fileIdentity returns volume serial, file index, size, last-write time
// and change time (FILE_BASIC_INFO.ChangeTime, which ordinary writes and
// SetFileTime update). A process that rewrites a file and forges every
// timestamp through NtSetInformationFile can still match an old entry,
// which is why entries expire (cache.max_age) and on-access scans never
// use the cache.
func fileIdentity(f *os.File, fi os.FileInfo) (fileID, bool) {
	var d syscall.ByHandleFileInformation
	h := syscall.Handle(f.Fd())
	if err := syscall.GetFileInformationByHandle(h, &d); err != nil {
		return fileID{}, false
	}
	id := fileID{dev: uint64(d.VolumeSerialNumber),
		ino:  uint64(d.FileIndexHigh)<<32 | uint64(d.FileIndexLow),
		size: fi.Size(), mtime: fi.ModTime().UnixNano()}
	var b fileBasicInfo
	r, _, _ := procGetFileInformationByHandleEx.Call(uintptr(h), 0 /* FileBasicInfo */, uintptr(unsafe.Pointer(&b)), unsafe.Sizeof(b))
	if r == 0 {
		return fileID{}, false // no change time: do not cache
	}
	id.ctime = b.ChangeTime
	return id, true
}
