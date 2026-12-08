//go:build windows

package etw

import (
	"errors"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ProcessEntry is one row of a Toolhelp32 process snapshot.
type ProcessEntry struct {
	PID  uint32
	PPID uint32
	Name string // executable file name
}

// Snapshot lists running processes with CreateToolhelp32Snapshot. It needs
// no privileges.
func Snapshot() ([]ProcessEntry, error) {
	h, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(h)
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := syscall.Process32First(h, &pe); err != nil {
		return nil, err
	}
	var out []ProcessEntry
	for {
		out = append(out, ProcessEntry{
			PID: pe.ProcessID, PPID: pe.ParentProcessID,
			Name: syscall.UTF16ToString(pe.ExeFile[:]),
		})
		if err := syscall.Process32Next(h, &pe); err != nil {
			if errors.Is(err, syscall.ERROR_NO_MORE_FILES) {
				return out, nil
			}
			return out, err
		}
	}
}

// OpenProcess opens pid with access rights (caller closes the handle).
func OpenProcess(pid uint32, access uint32) (syscall.Handle, error) {
	return syscall.OpenProcess(access, false, pid)
}

// OpenForQuery opens pid with PROCESS_QUERY_LIMITED_INFORMATION.
func OpenForQuery(pid uint32) (syscall.Handle, error) {
	return OpenProcess(pid, processQueryLimitedInformation)
}

// OpenForTerminate opens pid with PROCESS_TERMINATE and
// PROCESS_QUERY_LIMITED_INFORMATION, so the image can be verified and the
// process terminated through the same handle.
func OpenForTerminate(pid uint32) (syscall.Handle, error) {
	return OpenProcess(pid, processTerminate|processQueryLimitedInformation)
}

// ImagePathOf returns the full Win32 path of the process image behind h.
func ImagePathOf(h syscall.Handle) (string, error) {
	buf := make([]uint16, syscall.MAX_LONG_PATH)
	n := uint32(len(buf))
	r, _, err := procQueryFullProcessImageNameW.Call(uintptr(h), 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return "", err
	}
	return syscall.UTF16ToString(buf[:n]), nil
}

// ImagePath opens pid and returns its image path.
func ImagePath(pid uint32) (string, error) {
	h, err := OpenForQuery(pid)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	return ImagePathOf(h)
}

// CreateTime returns the process creation time, used with the PID as a
// process identity that survives PID reuse.
func CreateTime(pid uint32) (time.Time, error) {
	h, err := OpenForQuery(pid)
	if err != nil {
		return time.Time{}, err
	}
	defer syscall.CloseHandle(h)
	var c, e, k, u syscall.Filetime
	if err := syscall.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		return time.Time{}, err
	}
	return time.Unix(0, c.Nanoseconds()).UTC(), nil
}

// processCommandLineInformation is PROCESSINFOCLASS 60 (Windows 8.1+).
const processCommandLineInformation = 60

// CommandLine reads the command line of pid through
// NtQueryInformationProcess(ProcessCommandLineInformation), which needs only
// PROCESS_QUERY_LIMITED_INFORMATION. It fails for protected processes.
func CommandLine(pid uint32) (string, error) {
	h, err := OpenForQuery(pid)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	buf := make([]byte, 4096)
	for attempt := 0; attempt < 3; attempt++ {
		var need uint32
		st, _, _ := procNtQueryInformationProcess.Call(uintptr(h), processCommandLineInformation,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&need)))
		const statusInfoLengthMismatch = 0xC0000004
		const statusBufferTooSmall = 0xC0000023
		if (st == statusInfoLengthMismatch || st == statusBufferTooSmall) && need > uint32(len(buf)) && need < 1<<20 {
			buf = make([]byte, need)
			continue
		}
		if st != 0 {
			return "", errors.New("NtQueryInformationProcess failed")
		}
		// UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; }
		length := int(*(*uint16)(unsafe.Pointer(&buf[0])))
		ptrOff := int(unsafe.Sizeof(uintptr(0))) // Buffer is pointer-aligned
		bufPtr := *(*uintptr)(unsafe.Pointer(&buf[ptrOff]))
		start := bufPtr - uintptr(unsafe.Pointer(&buf[0]))
		if length == 0 || start > uintptr(len(buf)) || int(start)+length > len(buf) {
			return "", nil
		}
		u := make([]uint16, length/2)
		for i := range u {
			u[i] = uint16(buf[int(start)+2*i]) | uint16(buf[int(start)+2*i+1])<<8
		}
		return syscall.UTF16ToString(u), nil
	}
	return "", errors.New("command line too long")
}

// userCache maps SID strings to DOMAIN\user so LookupAccountSid runs once.
var userCache sync.Map

// ProcessUser returns DOMAIN\user for the token of pid.
func ProcessUser(pid uint32) (string, error) {
	h, err := OpenForQuery(pid)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	var tok syscall.Token
	if err := syscall.OpenProcessToken(h, syscall.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	sid, err := tu.User.Sid.String()
	if err != nil {
		return "", err
	}
	if v, ok := userCache.Load(sid); ok {
		return v.(string), nil
	}
	acct, dom, _, err := tu.User.Sid.LookupAccount("")
	name := sid
	if err == nil {
		name = dom + `\` + acct
	}
	userCache.Store(sid, name)
	return name, nil
}

// DevicePaths converts NT device paths (\Device\HarddiskVolume3\x) that
// kernel providers report into DOS paths (C:\x).
type DevicePaths struct {
	mu      sync.RWMutex
	m       map[string]string // \Device\HarddiskVolume3 -> C:
	refresh time.Time
}

// Refresh rebuilds the map from QueryDosDeviceW for A: to Z:.
func (d *DevicePaths) Refresh() {
	m := map[string]string{}
	buf := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		d16, _ := syscall.UTF16PtrFromString(drive)
		n, _, _ := procQueryDosDeviceW.Call(uintptr(unsafe.Pointer(d16)),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n == 0 {
			continue
		}
		target := syscall.UTF16ToString(buf[:n])
		if target != "" {
			m[strings.ToLower(target)] = drive
		}
	}
	d.mu.Lock()
	d.m, d.refresh = m, time.Now()
	d.mu.Unlock()
}

// ToDOS returns the DOS form of p, or p unchanged when no mapping applies.
func (d *DevicePaths) ToDOS(p string) string {
	switch {
	case strings.HasPrefix(p, `\??\`):
		return p[4:]
	case strings.HasPrefix(strings.ToLower(p), `\systemroot\`):
		return systemRoot() + p[len(`\SystemRoot`):]
	case !strings.HasPrefix(strings.ToLower(p), `\device\`):
		return p
	}
	d.mu.RLock()
	m, stale := d.m, time.Since(d.refresh) > 5*time.Minute
	d.mu.RUnlock()
	if m == nil || stale {
		d.Refresh()
		d.mu.RLock()
		m = d.m
		d.mu.RUnlock()
	}
	return mapDevicePath(m, p)
}

// mapDevicePath is the pure part of ToDOS (tested in devpath_test.go).
func mapDevicePath(m map[string]string, p string) string {
	lp := strings.ToLower(p)
	for dev, drive := range m {
		if strings.HasPrefix(lp, dev) && (len(lp) == len(dev) || lp[len(dev)] == '\\') {
			return drive + p[len(dev):]
		}
	}
	return p
}

func systemRoot() string {
	dir := systemDirectory() // C:\Windows\System32
	if i := strings.LastIndex(dir, `\`); i > 0 {
		return dir[:i]
	}
	return `C:\Windows`
}

// SystemRoot returns the Windows directory, e.g. C:\Windows.
func SystemRoot() string { return systemRoot() }
