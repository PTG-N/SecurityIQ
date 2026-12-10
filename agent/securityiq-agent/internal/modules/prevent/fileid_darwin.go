//go:build darwin

package prevent

import (
	"os"
	"syscall"
)

// fileIdentity: see fileid_linux.go.
func fileIdentity(_ *os.File, fi os.FileInfo) (fileID, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{dev: uint64(st.Dev), ino: st.Ino, size: st.Size,
		mtime: st.Mtimespec.Nano(), ctime: st.Ctimespec.Nano()}, true
}
