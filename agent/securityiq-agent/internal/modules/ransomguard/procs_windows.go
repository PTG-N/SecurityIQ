//go:build windows

package ransomguard

import (
	"github.com/securityiq/agent/internal/sensors/etw"
)

func snapshotProcs() []proc {
	snap, err := etw.Snapshot()
	if err != nil {
		return nil
	}
	out := make([]proc, 0, len(snap))
	for _, p := range snap {
		path, _ := etw.ImagePath(p.PID)
		pr := proc{PID: int64(p.PID), PPID: int64(p.PPID), Name: p.Name, Path: path}
		if t, err := etw.CreateTime(p.PID); err == nil {
			pr.Start = t
		}
		out = append(out, pr)
	}
	return out
}

func lookupProc(pid int64) (proc, bool) {
	if pid <= 4 || pid > 0xFFFFFFFF {
		return proc{}, false
	}
	path, err := etw.ImagePath(uint32(pid))
	if err != nil {
		return proc{}, false
	}
	snap, _ := etw.Snapshot()
	for _, p := range snap {
		if int64(p.PID) == pid {
			pr := proc{PID: pid, PPID: int64(p.PPID), Name: p.Name, Path: path}
			if t, err := etw.CreateTime(p.PID); err == nil {
				pr.Start = t
			}
			return pr, true
		}
	}
	return proc{}, false
}
