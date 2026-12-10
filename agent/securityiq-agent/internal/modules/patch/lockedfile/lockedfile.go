// Package lockedfile opens a file that a child process will read by path and
// keeps it from changing until the caller closes it (security review SR-06
// and SR-08: hash, verify, then run, with no window in between).
//
// On Windows the file is opened with FILE_SHARE_READ only, so while the
// handle is open nobody can open it for writing, delete it or rename it, and
// its parent directories cannot be renamed. Readers such as msiexec and
// powershell.exe still open it. The path handed to the child is the final
// path of the open handle, and a path that resolves through a link or to a
// network share is refused.
//
// Unix has no mandatory share modes: the file is opened with O_NOFOLLOW and
// the caller re-hashes through the handle. Only Windows runs installers.
package lockedfile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

// File is an open, read-only, write-locked file.
type File struct {
	f    *os.File
	path string
}

// Open opens path read-only and locks it against writers (see the package
// comment). It fails if path is not a regular local file.
func Open(path string) (*File, error) {
	f, final, err := open(path)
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
		return nil, errors.New("not a regular file")
	}
	return &File{f: f, path: final}, nil
}

// Path is the path a child process should be given: on Windows the final
// path of the open handle, elsewhere the path that was opened.
func (l *File) Path() string { return l.path }

// File returns the open handle.
func (l *File) File() *os.File { return l.f }

// Size returns the current size of the open file.
func (l *File) Size() (int64, error) {
	fi, err := l.f.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// SHA256 hashes the whole file through the open handle, reading at most max
// bytes (more is an error), and returns the lower-case hex digest.
func (l *File) SHA256(max int64) (string, error) {
	if _, err := l.f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(l.f, max+1))
	if err != nil {
		return "", err
	}
	if n > max {
		return "", errors.New("file is larger than the limit")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ReadAll reads the whole file through the open handle, at most max bytes.
func (l *File) ReadAll(max int64) ([]byte, error) {
	if _, err := l.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(l.f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("file is larger than the limit")
	}
	return b, nil
}

// Close releases the handle and with it the lock.
func (l *File) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	return l.f.Close()
}
