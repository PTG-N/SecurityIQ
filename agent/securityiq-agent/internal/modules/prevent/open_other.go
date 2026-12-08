//go:build !unix

package prevent

import (
	"errors"
	"os"
)

var errNotRegular = errors.New("not a regular file")

// openRegular opens path read-only and refuses anything but a regular file.
// Windows has no FIFO-on-open hazard for regular paths, so a plain open is safe.
func openRegular(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 {
		return nil, errNotRegular
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, errNotRegular
	}
	return f, nil
}
