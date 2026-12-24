//go:build linux

package ransomguard

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func snapshotProcs() []proc {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []proc
	for _, e := range ents {
		pid, err := strconv.ParseInt(e.Name(), 10, 64)
		if err != nil {
			continue
		}
		if p, ok := lookupProc(pid); ok {
			out = append(out, p)
		}
		if len(out) >= maxProcs {
			break
		}
	}
	return out
}

// lookupProc reads /proc/<pid>/stat (comm, ppid) and /proc/<pid>/exe.
func lookupProc(pid int64) (proc, bool) {
	dir := "/proc/" + strconv.FormatInt(pid, 10)
	b, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return proc{}, false
	}
	s := string(b)
	l, r := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if l < 0 || r < l {
		return proc{}, false
	}
	f := strings.Fields(s[r+1:])
	if len(f) < 2 {
		return proc{}, false
	}
	ppid, _ := strconv.ParseInt(f[1], 10, 64)
	p := proc{PID: pid, PPID: ppid, Name: s[l+1 : r]}
	if exe, err := os.Readlink(dir + "/exe"); err == nil {
		p.Path = strings.TrimSuffix(exe, " (deleted)")
		p.Name = filepath.Base(p.Path)
	}
	return p, true
}
