//go:build linux && (amd64 || arm64)

package ransomguard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// The Linux close-write sensor (BITLOCKER-RANSOMWARE.md 3.1): fanotify in
// the NOTIFICATION class only (FAN_CLASS_NOTIF): the kernel reports each
// close of a file opened for writing on the marked mounts, with the
// writer's pid and an open read-only descriptor. Nothing is ever held or
// blocked (no permission events). Needs CAP_SYS_ADMIN; without it the
// module reports degraded and relies on shadow-copy patterns and canaries.

const (
	fanClassNotif    = 0x0
	fanCloexec       = 0x1
	fanNonblock      = 0x2
	fanMarkAdd       = 0x1
	fanMarkMount     = 0x10
	fanCloseWrite    = 0x8
	fanQOverflow     = 0x4000
	fanMetadataVer   = 3
	fanMetadataLen   = 24
	atFdcwd          = -100
	maxSensorRecords = 4096
)

func init() { platformSensor = startFanotify }

func startFanotify(ctx context.Context, roots []string, self int64, out func(activity)) (func(), error) {
	if len(roots) == 0 {
		return nil, errors.New("no linux_watch_roots")
	}
	fd, _, errno := syscall.Syscall(syscall.SYS_FANOTIFY_INIT, fanClassNotif|fanCloexec|fanNonblock,
		uintptr(syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOATIME), 0)
	if errno == syscall.EPERM {
		// O_NOATIME needs the file owner or CAP_FOWNER; retry without.
		fd, _, errno = syscall.Syscall(syscall.SYS_FANOTIFY_INIT, fanClassNotif|fanCloexec|fanNonblock,
			uintptr(syscall.O_RDONLY|syscall.O_CLOEXEC), 0)
	}
	if errno != 0 {
		return nil, fmt.Errorf("fanotify_init: %v", errno)
	}
	dirfd := atFdcwd
	var clean []string
	for _, r := range roots {
		r = filepath.Clean(r)
		if !filepath.IsAbs(r) {
			continue
		}
		p, err := syscall.BytePtrFromString(r)
		if err != nil {
			continue
		}
		_, _, e := syscall.Syscall6(syscall.SYS_FANOTIFY_MARK, fd, fanMarkAdd|fanMarkMount, fanCloseWrite,
			uintptr(dirfd), uintptr(unsafe.Pointer(p)), 0)
		if e != 0 {
			if e == syscall.ENOENT {
				continue // a root that does not exist on this device
			}
			syscall.Close(int(fd))
			return nil, fmt.Errorf("fanotify_mark %s: %v", r, e)
		}
		clean = append(clean, r+"/")
	}
	if len(clean) == 0 {
		syscall.Close(int(fd))
		return nil, errors.New("none of linux_watch_roots exists")
	}
	f := os.NewFile(fd, "fanotify")
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		readFanotify(ctx, f, clean, self, out)
	}()
	return func() {
		cancel()
		f.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}, nil
}

func readFanotify(ctx context.Context, f *os.File, roots []string, self int64, out func(activity)) {
	buf := make([]byte, maxSensorRecords*fanMetadataLen)
	sample := make([]byte, sampleBytes)
	link := make([]byte, 4096)
	for ctx.Err() == nil {
		n, err := f.Read(buf)
		if err != nil {
			return // closed, or the descriptor failed
		}
		now := time.Now()
		for off := 0; off+fanMetadataLen <= n; {
			evLen := int(binary.LittleEndian.Uint32(buf[off:]))
			vers := buf[off+4]
			mask := binary.LittleEndian.Uint64(buf[off+8:])
			efd := int32(binary.LittleEndian.Uint32(buf[off+16:]))
			pid := int64(int32(binary.LittleEndian.Uint32(buf[off+20:])))
			if evLen < fanMetadataLen || vers != fanMetadataVer {
				return
			}
			off += evLen
			if efd < 0 {
				continue
			}
			if mask&fanQOverflow != 0 || pid == self || pid <= 0 {
				syscall.Close(int(efd))
				continue
			}
			k, err := syscall.Readlink("/proc/self/fd/"+strconv.Itoa(int(efd)), link)
			path := ""
			if err == nil {
				path = string(link[:k])
			}
			if path == "" || !underRoots(path, roots) {
				syscall.Close(int(efd))
				continue
			}
			var st syscall.Stat_t
			var data []byte
			if syscall.Fstat(int(efd), &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG {
				if r, err := syscall.Pread(int(efd), sample, 0); err == nil && r > 0 {
					data = append([]byte(nil), sample[:r]...)
				}
			}
			syscall.Close(int(efd))
			out(activity{kind: actCloseWrite, pid: pid, path: path, sample: data, at: now})
		}
	}
}

func underRoots(p string, roots []string) bool {
	for _, r := range roots {
		if strings.HasPrefix(p, r) {
			return true
		}
	}
	return false
}
