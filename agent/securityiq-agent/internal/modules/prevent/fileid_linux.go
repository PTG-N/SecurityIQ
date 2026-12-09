//go:build linux

package prevent

import (
	"os"
	"syscall"
)

// fileIdentity returns the identity of an open file for the scan cache:
// device, inode, size, mtime and ctime. ctime cannot be set by the file's
// owner, so a rewrite that restores mtime and size still misses the cache.
func fileIdentity(_ *os.File, fi os.FileInfo) (fileID, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{dev: uint64(st.Dev), ino: st.Ino, size: st.Size,
		mtime: st.Mtim.Nano(), ctime: st.Ctim.Nano()}, true
}
