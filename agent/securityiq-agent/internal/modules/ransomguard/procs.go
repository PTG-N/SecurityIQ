package ransomguard

import (
	"runtime"
	"strings"
	"sync"
	"time"
)

// proc is one live process the guard knows.
type proc struct {
	PID, PPID int64
	Name      string
	Path      string
	Start     time.Time
}

const maxProcs = 8192

// procTable is the bounded table of live processes, from process_start /
// process_exit and a snapshot at start.
type procTable struct {
	mu    sync.Mutex
	procs map[int64]proc
	self  int64
	// lookup fills a process the table does not know (OS query).
	lookup func(pid int64) (proc, bool)
}

func newProcTable(self int64, lookup func(int64) (proc, bool)) *procTable {
	return &procTable{procs: map[int64]proc{}, self: self, lookup: lookup}
}

func (t *procTable) add(p proc) {
	if p.PID <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.procs) >= maxProcs {
		// Drop an arbitrary eighth: exits are usually seen, so this is rare.
		n := 0
		for k := range t.procs {
			delete(t.procs, k)
			if n++; n >= maxProcs/8 {
				break
			}
		}
	}
	t.procs[p.PID] = p
}

func (t *procTable) remove(pid int64) {
	t.mu.Lock()
	delete(t.procs, pid)
	t.mu.Unlock()
}

func (t *procTable) get(pid int64) (proc, bool) {
	t.mu.Lock()
	p, ok := t.procs[pid]
	t.mu.Unlock()
	if ok {
		return p, true
	}
	if t.lookup != nil && pid > 0 {
		if p, ok := t.lookup(pid); ok {
			t.add(p)
			return p, true
		}
	}
	return proc{}, false
}

// stopImages are ancestors the guard never climbs past (and never kills):
// the session and service hosts.
var stopImages = map[string]bool{
	"explorer": true, "services": true, "svchost": true, "winlogon": true, "userinit": true, "wininit": true,
	"lsass": true, "csrss": true, "smss": true, "system": true, "taskhostw": true, "sihost": true,
	"systemd": true, "init": true, "sshd": true, "login": true, "gdm-session-worker": true, "containerd-shim": true,
	"securityiq-agent": true, "dockerd": true, "containerd": true,
}

// interpreters are climbed on Windows: the script host that launched the
// program belongs to its tree.
var interpreters = map[string]bool{
	"cmd": true, "powershell": true, "pwsh": true, "wscript": true, "cscript": true, "mshta": true, "rundll32": true,
}

func samePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (t *procTable) stopAncestor(p proc) bool {
	return p.PID <= 4 || p.PID == t.self || stopImages[imageBase(p.Name)] || stopImages[imageBase(p.Path)]
}

// root finds the tree root for an acting process (BITLOCKER-RANSOMWARE.md
// 3.2): climb while the parent runs the same image or is a Windows script
// host, never past a stop ancestor. fromParent starts at the acting
// process's parent (a shadow-copy tool launched by the real culprit).
func (t *procTable) root(pid int64, fromParent bool) (proc, bool) {
	cur, ok := t.get(pid)
	if !ok {
		return proc{}, false
	}
	if fromParent {
		if par, ok := t.get(cur.PPID); ok && !t.stopAncestor(par) && par.PID != cur.PID {
			cur = par
		}
	}
	for i := 0; i < 32; i++ {
		par, ok := t.get(cur.PPID)
		if !ok || par.PID == cur.PID || t.stopAncestor(par) {
			break
		}
		if !par.Start.IsZero() && !cur.Start.IsZero() && par.Start.After(cur.Start) {
			break // a reused parent pid
		}
		if samePath(par.Path, cur.Path) || (runtime.GOOS == "windows" && interpreters[imageBase(par.Name)]) {
			cur = par
			continue
		}
		break
	}
	return cur, true
}

// ancestors returns pid and its ancestors, nearest first (for allow-list
// checks on the tree).
func (t *procTable) chain(pid int64) []proc {
	var out []proc
	seen := map[int64]bool{}
	for i := 0; i < 32; i++ {
		p, ok := t.get(pid)
		if !ok || seen[p.PID] {
			break
		}
		seen[p.PID] = true
		out = append(out, p)
		pid = p.PPID
	}
	return out
}
