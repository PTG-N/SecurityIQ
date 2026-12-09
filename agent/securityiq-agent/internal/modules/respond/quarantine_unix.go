//go:build unix

package respond

// Quarantine and restore on Unix without following links (security review
// SR-03). Every component of the user-side path is opened with openat and
// O_NOFOLLOW starting from "/", so a symlink anywhere in the path — also
// one swapped in after the quarantine — is refused (ELOOP / ENOTDIR). The
// file is then read, created and unlinked only relative to the held
// folder descriptor, which a later rename or swap cannot redirect.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func init() {
	takeOutFile = unixTakeOut
	putBackFile = unixPutBack
}

// openDirNoFollow opens dir (absolute, clean) component by component.
func openDirNoFollow(dir string) (int, error) {
	fd, err := sysOpenat(atFDCWD, "/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, c := range strings.Split(strings.Trim(dir, "/"), "/") {
		if c == "" || c == "." {
			continue
		}
		if c == ".." {
			syscall.Close(fd)
			return -1, errors.New("refused: '..' in path")
		}
		nfd, err := sysOpenat(fd, c, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return -1, fmt.Errorf("refused: %s: a component of the folder path is a symbolic link or not a folder", dir)
			}
			return -1, fmt.Errorf("open %s: %w", dir, err)
		}
		fd = nfd
	}
	return fd, nil
}

func dirIdentity(fd int) (string, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d", uint64(st.Dev), uint64(st.Ino)), nil
}

func unixTakeOut(path, dst string, maxBytes int64, protected func(string) error) (fileOrigin, error) {
	dir, name := filepath.Dir(path), filepath.Base(path)
	dfd, err := openDirNoFollow(dir)
	if err != nil {
		return fileOrigin{}, err
	}
	defer syscall.Close(dfd)
	ffd, err := sysOpenat(dfd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fileOrigin{}, fmt.Errorf("refused: %s is a symbolic link", path)
		}
		return fileOrigin{}, err
	}
	src := os.NewFile(uintptr(ffd), path)
	defer src.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(ffd, &st); err != nil {
		return fileOrigin{}, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fileOrigin{}, fmt.Errorf("refused: %s is not a regular file", path)
	}
	if maxBytes > 0 && st.Size > maxBytes {
		return fileOrigin{}, fmt.Errorf("refused: file is %d bytes, quarantine limit is %d", st.Size, maxBytes)
	}
	pid, err := dirIdentity(dfd)
	if err != nil {
		return fileOrigin{}, err
	}
	uid, gid := int(st.Uid), int(st.Gid)
	o := fileOrigin{Size: st.Size, Mode: uint32(st.Mode) & 0o7777, UID: &uid, GID: &gid, ParentID: pid}
	if err := copyFdToNew(src, dst); err != nil {
		return fileOrigin{}, fmt.Errorf("move into quarantine: %w", err)
	}
	// Remove the name only if it still names the file we copied (the
	// folder fd cannot be redirected; the name inside it could be swapped).
	if err := unlinkIfSame(dfd, name, &st); err != nil {
		_ = os.Remove(dst)
		return fileOrigin{}, fmt.Errorf("remove original: %w", err)
	}
	return o, nil
}

func unlinkIfSame(dfd int, name string, want *syscall.Stat_t) error {
	fd, err := sysOpenat(dfd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	var st syscall.Stat_t
	err = syscall.Fstat(fd, &st)
	syscall.Close(fd)
	if err != nil {
		return err
	}
	if st.Dev != want.Dev || st.Ino != want.Ino {
		return errors.New("the file was replaced during quarantine")
	}
	return sysUnlinkat(dfd, name)
}

// copyFdToNew copies src into a new file dst (O_EXCL, 0600).
func copyFdToNew(src *os.File, dst string) error {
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

func unixPutBack(src, path string, o fileOrigin) error {
	dir, name := filepath.Dir(path), filepath.Base(path)
	dfd, err := openDirNoFollow(dir)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("refused: folder %s no longer exists; not re-creating it", dir)
		}
		return err
	}
	defer syscall.Close(dfd)
	if o.ParentID != "" {
		id, err := dirIdentity(dfd)
		if err != nil {
			return err
		}
		if id != o.ParentID {
			return fmt.Errorf("refused: folder %s was replaced since the file was quarantined", dir)
		}
	}
	// Owner: the agent (root) gives the file back to its recorded owner.
	// Not root (tests, developer runs): only a file that was ours anyway.
	euid := os.Geteuid()
	chown := o.UID != nil && o.GID != nil && euid == 0
	if o.UID != nil && euid != 0 && *o.UID != euid {
		return fmt.Errorf("refused: cannot restore the owner (uid %d) without root", *o.UID)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	fd, err := sysOpenat(dfd, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return fmt.Errorf("refused: %s already exists; not overwriting", path)
		}
		return err
	}
	out := os.NewFile(uintptr(fd), path)
	fail := func(err error) error {
		out.Close()
		_ = sysUnlinkat(dfd, name)
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		return fail(err)
	}
	if chown {
		if err := syscall.Fchown(fd, *o.UID, *o.GID); err != nil {
			return fail(fmt.Errorf("restore owner: %w", err))
		}
	}
	// Recorded permission bits only: never set-uid, set-gid or sticky.
	mode := o.Mode & 0o777
	if mode == 0 {
		mode = 0o600
	}
	if err := syscall.Fchmod(fd, mode); err != nil {
		return fail(fmt.Errorf("restore mode: %w", err))
	}
	if err := out.Sync(); err != nil {
		return fail(err)
	}
	if err := out.Close(); err != nil {
		_ = sysUnlinkat(dfd, name)
		return err
	}
	if err := os.Remove(src); err != nil {
		return fmt.Errorf("restored, but removing the stored copy failed: %w", err)
	}
	return nil
}
