//go:build linux

package linux

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// procRoot is the procfs mount; tests point it elsewhere.
var procRoot = "/proc"

// clockTicks is USER_HZ. It is 100 on every Linux ABI we ship (x86_64,
// arm64); the kernel exports it to userspace as a constant.
const clockTicks = 100

// pfKthread is PF_KTHREAD in /proc/<pid>/stat field 9 (flags).
const pfKthread = 0x00200000

// maxCmdLine caps command lines carried in events.
const maxCmdLine = 4096

// ProcInfo is what /proc tells us about one process.
type ProcInfo struct {
	PID       int64
	PPID      int64
	Name      string // comm, at most 15 bytes
	Exe       string // resolved /proc/<pid>/exe, "" for kernel threads or on EACCES
	CmdLine   string
	UID       int64
	StartTick uint64 // field 22 of stat: start time in clock ticks since boot
	Flags     uint64
}

// StartTime converts StartTick to wall time.
func (p ProcInfo) StartTime() time.Time {
	bt := bootTime()
	if bt.IsZero() || p.StartTick == 0 {
		return time.Time{}
	}
	return bt.Add(time.Duration(p.StartTick) * time.Second / clockTicks).UTC()
}

// KernelThread reports whether the process is a kernel thread.
func (p ProcInfo) KernelThread() bool { return p.Flags&pfKthread != 0 || p.PID == 2 || p.PPID == 2 }

func procPath(pid int64, leaf string) string {
	return procRoot + "/" + strconv.FormatInt(pid, 10) + "/" + leaf
}

// readStat parses /proc/<pid>/stat. The comm field may contain spaces and
// parentheses, so we split on the last ')'.
func readStat(pid int64) (comm string, ppid int64, flags, startTick uint64, err error) {
	raw, err := os.ReadFile(procPath(pid, "stat"))
	if err != nil {
		return "", 0, 0, 0, err
	}
	return parseStat(raw)
}

func parseStat(raw []byte) (comm string, ppid int64, flags, startTick uint64, err error) {
	open := bytes.IndexByte(raw, '(')
	closeIdx := bytes.LastIndexByte(raw, ')')
	if open < 0 || closeIdx < open {
		return "", 0, 0, 0, errors.New("malformed stat")
	}
	comm = string(raw[open+1 : closeIdx])
	f := strings.Fields(string(raw[closeIdx+1:]))
	// f[0] is field 3 (state); field N is f[N-3].
	if len(f) < 20 {
		return "", 0, 0, 0, errors.New("short stat")
	}
	ppid, _ = strconv.ParseInt(f[1], 10, 64)
	flags, _ = strconv.ParseUint(f[6], 10, 64)
	startTick, _ = strconv.ParseUint(f[19], 10, 64)
	return comm, ppid, flags, startTick, nil
}

// ReadProc reads everything we enrich events with. A process that exits
// mid-read yields whatever was read before it vanished plus the error.
func ReadProc(pid int64) (ProcInfo, error) {
	p := ProcInfo{PID: pid}
	comm, ppid, flags, start, err := readStat(pid)
	if err != nil {
		return p, err
	}
	p.Name, p.PPID, p.Flags, p.StartTick = comm, ppid, flags, start
	if p.KernelThread() {
		return p, nil
	}
	p.Exe, _ = os.Readlink(procPath(pid, "exe"))
	p.Exe = strings.TrimSuffix(p.Exe, " (deleted)")
	if raw, err := os.ReadFile(procPath(pid, "cmdline")); err == nil {
		raw = bytes.TrimRight(raw, "\x00")
		cl := strings.ReplaceAll(string(raw), "\x00", " ")
		if len(cl) > maxCmdLine {
			cl = cl[:maxCmdLine] + "…[truncated]"
		}
		p.CmdLine = cl
	}
	p.UID = -1
	if raw, err := os.ReadFile(procPath(pid, "status")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				if f := strings.Fields(line); len(f) > 1 {
					p.UID, _ = strconv.ParseInt(f[1], 10, 64)
				}
				break
			}
		}
	}
	return p, nil
}

// ListPIDs returns the numeric entries of /proc (thread-group leaders only).
func ListPIDs() ([]int64, error) {
	d, err := os.Open(procRoot)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	out := make([]int64, 0, len(names))
	for _, n := range names {
		if n == "" || n[0] < '0' || n[0] > '9' {
			continue
		}
		if pid, err := strconv.ParseInt(n, 10, 64); err == nil {
			out = append(out, pid)
		}
	}
	return out, nil
}

var (
	bootOnce sync.Once
	bootAt   time.Time
)

func bootTime() time.Time {
	bootOnce.Do(func() {
		f, err := os.Open(procRoot + "/stat")
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "btime "); ok {
				if s, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
					bootAt = time.Unix(s, 0)
				}
				return
			}
		}
	})
	return bootAt
}

// userNames maps uids to names from /etc/passwd, reloading when it changes.
type userNames struct {
	mu    sync.Mutex
	path  string
	mtime time.Time
	byUID map[int64]string
}

var passwd = &userNames{path: "/etc/passwd"}

func (u *userNames) Name(uid int64) string {
	if uid < 0 {
		return ""
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if fi, err := os.Stat(u.path); err == nil && !fi.ModTime().Equal(u.mtime) {
		u.mtime = fi.ModTime()
		u.byUID = map[int64]string{}
		if raw, err := os.ReadFile(u.path); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				f := strings.Split(line, ":")
				if len(f) >= 3 {
					if id, err := strconv.ParseInt(f[2], 10, 64); err == nil {
						if _, dup := u.byUID[id]; !dup {
							u.byUID[id] = f[0]
						}
					}
				}
			}
		}
	}
	if n, ok := u.byUID[uid]; ok {
		return n
	}
	return strconv.FormatInt(uid, 10)
}

// hashCache memoises executable hashes by file identity, so a binary that
// runs a thousand times is read once.
type hashCache struct {
	mu      sync.Mutex
	maxSize int64
	entries map[fileKey]string
}

type fileKey struct {
	dev, ino uint64
	size     int64
	mtimeNs  int64
}

const hashCacheCap = 4096

func newHashCache(maxSize int64) *hashCache {
	return &hashCache{maxSize: maxSize, entries: map[fileKey]string{}}
}

// HashFile returns the lowercase hex SHA-256 of path, or "" with a reason
// when the file is too large, not regular, or unreadable.
func (h *hashCache) HashFile(path string) (string, error) {
	return h.hashFile(path, 0)
}

// HashFileNoFollow hashes path only if it is itself a regular file: a
// symlink swapped in after the event is not followed, and a FIFO or device
// cannot block the open (O_NONBLOCK) before the regular-file check refuses
// it. FIM uses it on paths that users can change.
func (h *hashCache) HashFileNoFollow(path string) (string, error) {
	return h.hashFile(path, syscall.O_NOFOLLOW|syscall.O_NONBLOCK)
}

func (h *hashCache) hashFile(path string, flags int) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|flags, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	if h.maxSize > 0 && fi.Size() > h.maxSize {
		return "", fmt.Errorf("file larger than %d bytes", h.maxSize)
	}
	var key fileKey
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		key = fileKey{dev: uint64(st.Dev), ino: uint64(st.Ino), size: fi.Size(), mtimeNs: fi.ModTime().UnixNano()}
		h.mu.Lock()
		sum, hit := h.entries[key]
		h.mu.Unlock()
		if hit {
			return sum, nil
		}
	}
	d := sha256.New()
	if _, err := io.Copy(d, io.LimitReader(f, fi.Size()+1)); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(d.Sum(nil))
	if key != (fileKey{}) {
		h.mu.Lock()
		if len(h.entries) >= hashCacheCap {
			h.entries = map[fileKey]string{}
		}
		h.entries[key] = sum
		h.mu.Unlock()
	}
	return sum, nil
}
