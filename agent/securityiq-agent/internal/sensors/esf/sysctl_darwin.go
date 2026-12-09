//go:build darwin

package esf

import (
	"errors"
	"sync"
	"syscall"
	"unsafe"
)

// sysctl MIB numbers (<sys/sysctl.h>).
const (
	ctlKern       = 1
	kernProc      = 14
	kernProcAll   = 0
	kernProcPID   = 1
	kernProcargs2 = 49
)

// rawSysctl calls __sysctl(2) with a numeric MIB. syscall.Sysctl only takes
// names, and kern.proc.* / kern.procargs2 have no names, so the MIB is
// passed directly. syscall.Syscall6 on darwin traps straight into the
// kernel; __sysctl's number (202) has never changed.
func rawSysctl(mib []int32, old *byte, oldlen *uintptr) error {
	return rawSysctlNew(mib, old, oldlen, nil, 0)
}

// rawSysctlNew is rawSysctl with a "new value" buffer, used only for the
// read-only name-to-MIB lookup below (it changes no kernel state).
func rawSysctlNew(mib []int32, old *byte, oldlen *uintptr, newp *byte, newlen uintptr) error {
	_, _, e := syscall.Syscall6(syscall.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
		uintptr(unsafe.Pointer(old)), uintptr(unsafe.Pointer(oldlen)),
		uintptr(unsafe.Pointer(newp)), newlen)
	if e != 0 {
		return e
	}
	return nil
}

// sysctlBytes reads a variable-size sysctl, retrying when the value grew
// between the size probe and the read (new processes).
func sysctlBytes(mib []int32) ([]byte, error) {
	for attempt := 0; attempt < 8; attempt++ {
		var n uintptr
		if err := rawSysctl(mib, nil, &n); err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, nil
		}
		n += n / 8 // headroom for processes started meanwhile
		buf := make([]byte, n)
		if err := rawSysctl(mib, &buf[0], &n); err != nil {
			if errors.Is(err, syscall.ENOMEM) {
				continue
			}
			return nil, err
		}
		return buf[:n], nil
	}
	return nil, errors.New("sysctl: value kept growing between size probe and read")
}

// ListKinfo returns every process (kern.proc.all).
func ListKinfo() ([]Kinfo, error) {
	b, err := sysctlBytes([]int32{ctlKern, kernProc, kernProcAll, 0})
	if err != nil {
		return nil, err
	}
	return ParseKinfoProcs(b)
}

// ErrNoProcess is returned for a pid that does not exist.
var ErrNoProcess = errors.New("no such process")

// KinfoPID returns one process (kern.proc.pid.<pid>).
func KinfoPID(pid int64) (Kinfo, error) {
	buf := make([]byte, KinfoProcSize)
	n := uintptr(len(buf))
	if err := rawSysctl([]int32{ctlKern, kernProc, kernProcPID, int32(pid)}, &buf[0], &n); err != nil {
		return Kinfo{}, err
	}
	if n == 0 {
		return Kinfo{}, ErrNoProcess
	}
	ks, err := ParseKinfoProcs(buf[:n])
	if err != nil {
		return Kinfo{}, err
	}
	if len(ks) != 1 || ks[0].PID != pid {
		return Kinfo{}, ErrNoProcess
	}
	return ks[0], nil
}

// The kern.procargs2 buffer is kern.argmax bytes (1 MiB on current macOS).
// One buffer is reused under a lock so a burst of new processes does not
// allocate a megabyte each.
var (
	argsMu  sync.Mutex
	argsBuf []byte
)

func argMax() int {
	if v, err := syscall.SysctlUint32("kern.argmax"); err == nil && v >= 4096 && v <= 16<<20 {
		return int(v)
	}
	return 1 << 20
}

// ProcArgs returns the executable path and arguments of pid. Without root
// it fails (EINVAL) for other users' processes; it always fails for zombies
// and the kernel task.
func ProcArgs(pid int64) (string, []string, error) {
	argsMu.Lock()
	defer argsMu.Unlock()
	if argsBuf == nil {
		argsBuf = make([]byte, argMax())
	}
	n := uintptr(len(argsBuf))
	if err := rawSysctl([]int32{ctlKern, kernProcargs2, int32(pid)}, &argsBuf[0], &n); err != nil {
		return "", nil, err
	}
	return ParseProcArgs2(argsBuf[:n])
}

// ReadProc returns pid's kinfo merged with its procargs2 data. The process
// must exist; its arguments are best effort.
func ReadProc(pid int64) (ProcInfo, error) {
	k, err := KinfoPID(pid)
	if err != nil {
		return ProcInfo{}, err
	}
	exe, argv, _ := ProcArgs(pid)
	return newProcInfo(k, exe, argv), nil
}

// NewSystemPoller returns a Poller over the live process table.
func NewSystemPoller() *Poller {
	return &Poller{List: ListKinfo, Args: ProcArgs}
}
