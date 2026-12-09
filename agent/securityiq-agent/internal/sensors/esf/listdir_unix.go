//go:build unix

package esf

import (
	"os"
	"path/filepath"
	"syscall"
)

// MaxDirEntries bounds one directory listing (memory budget).
const MaxDirEntries = 20000

// ListDir reads dir with lstat (symlinks are not followed). It returns at
// most MaxDirEntries entries and reports whether it truncated.
func ListDir(dir string) (map[string]Entry, bool, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	names, err := f.Readdirnames(MaxDirEntries + 1)
	if err != nil && len(names) == 0 {
		// An empty directory returns io.EOF with no names.
		if fi, serr := f.Stat(); serr == nil && fi.IsDir() {
			return map[string]Entry{}, false, nil
		}
		return nil, false, err
	}
	truncated := len(names) > MaxDirEntries
	if truncated {
		names = names[:MaxDirEntries]
	}
	out := make(map[string]Entry, len(names))
	for _, n := range names {
		fi, err := os.Lstat(filepath.Join(dir, n))
		if err != nil {
			continue // raced with a delete
		}
		e := Entry{Size: fi.Size(), Mtime: fi.ModTime(), Dir: fi.IsDir()}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			e.Ino = uint64(st.Ino)
		}
		out[n] = e
	}
	return out, truncated, nil
}
