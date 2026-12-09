package esf

import (
	"sort"
	"sync"
	"time"
)

// MaxTracked bounds the pid table. macOS pids stay below 99999 (PID_MAX).
const MaxTracked = 100000

// Poller turns successive process lists into start and exit reports. A pid
// whose start time changed between two polls was reused: it is reported as
// an exit of the old process and a start of the new one.
//
// Polling sees only processes alive at a poll. One that starts and exits
// between two polls is never seen; that gap closes only with ESF.
type Poller struct {
	// List returns every process (kern.proc.all on darwin).
	List func() ([]Kinfo, error)
	// Args returns the executable path and arguments of pid
	// (kern.procargs2). An error leaves both empty: the process may have
	// exited, or belong to another user while the agent is not root.
	Args func(pid int64) (exe string, argv []string, err error)

	mu     sync.Mutex
	live   map[int64]ProcInfo
	primed bool
}

// Poll reconciles the live table with a fresh list. The first call only
// takes the baseline and reports nothing, so processes that were already
// running when the agent started are not reported as new.
func (p *Poller) Poll() (started, exited []ProcInfo, err error) {
	list, err := p.List()
	if err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	old, primed := p.live, p.primed
	p.mu.Unlock()
	cur := make(map[int64]ProcInfo, len(list))
	for _, k := range list {
		if k.System() || k.Zombie() || k.PID <= 0 {
			continue
		}
		if len(cur) >= MaxTracked {
			break
		}
		if o, ok := old[k.PID]; ok && o.Start.Equal(k.Start) {
			o.PPID = k.PPID // reparenting to launchd is normal
			cur[k.PID] = o
			continue
		} else if ok {
			exited = append(exited, o)
		}
		exe, argv, aerr := p.Args(k.PID)
		if aerr != nil {
			exe, argv = "", nil
		}
		info := newProcInfo(k, exe, argv)
		cur[k.PID] = info
		if primed {
			started = append(started, info)
		}
	}
	for pid, o := range old {
		if _, ok := cur[pid]; !ok {
			exited = append(exited, o)
		}
	}
	p.mu.Lock()
	p.live, p.primed = cur, true
	p.mu.Unlock()
	if !primed {
		return nil, nil, nil
	}
	// Report in pid order (parents usually before children) so output is
	// stable for tests and readable for analysts.
	sort.Slice(started, func(i, j int) bool { return started[i].PID < started[j].PID })
	sort.Slice(exited, func(i, j int) bool { return exited[i].PID < exited[j].PID })
	return started, exited, nil
}

// Lookup returns the tracked process with this pid.
func (p *Poller) Lookup(pid int64) (ProcInfo, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	i, ok := p.live[pid]
	return i, ok
}

// Snapshot returns every tracked process.
func (p *Poller) Snapshot() []ProcInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]ProcInfo, 0, len(p.live))
	for _, i := range p.live {
		out = append(out, i)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// PollInterval clamps a policy interval to what the budget allows: never
// faster than 500 ms (one sysctl of ~650 bytes per process each time),
// never slower than 60 s.
func PollInterval(d time.Duration) time.Duration {
	switch {
	case d <= 0:
		return 2 * time.Second
	case d < 500*time.Millisecond:
		return 500 * time.Millisecond
	case d > time.Minute:
		return time.Minute
	}
	return d
}
