//go:build darwin

package respond

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/sensors/esf"
	"github.com/securityiq/agent/internal/sensors/etw"
)

// The macOS responder (macos lane), user mode, no Endpoint Security
// entitlement:
//
//	Terminate         kill(2) after a name + start-time identity check
//	Processes, Watch  kern.proc.all / kern.procargs2 (sysctl), or the shared
//	                  process feed while the telemetry sensor publishes
//	Isolate/Release   pf anchor com.apple/000.com.securityiq.isolation via
//	                  /sbin/pfctl, enable token kept under the state dir
//
// Block-list enforcement is post-execution, as on the other OSes: a blocked
// program is killed after it started, within one poll interval (1 s).
// Blocking the exec itself needs an ES AUTH_EXEC client.
func init() {
	platformResponder = newDarwinResponder
	platformProtectedPath = darwinProtectedPath
	for _, n := range []string{
		"launchd", "kernel_task", "windowserver", "loginwindow", "logd",
		"opendirectoryd", "securityd", "configd", "notifyd", "syslogd",
		"diskarbitrationd", "coreservicesd", "fseventsd", "trustd",
		"powerd", "userEventAgent", "distnoted", "cfprefsd", "mds",
		"kextd", "kernelmanagerd", "endpointsecurityd", "syspolicyd",
		"amfid", "watchdogd", "runningboardd", "mDNSResponder",
	} {
		criticalProcessNames[strings.ToLower(n)] = true
	}
}

// watchPoll is how often Watch lists processes when no sensor publishes.
const watchPoll = time.Second

func newDarwinResponder(rt module.Runtime) (Responder, error) {
	return &darwinResponder{fw: esf.Firewall{Dir: rt.StateDir()}}, nil
}

type darwinResponder struct {
	fw esf.Firewall
}

// Terminate kills pid only if its executable base name (or p_comm) is name.
func (r *darwinResponder) Terminate(pid int64, name string) error {
	return esf.Kill(pid, name)
}

func toProcInfo(p esf.ProcInfo) ProcInfo {
	return ProcInfo{PID: p.PID, PPID: p.PPID, Name: p.Name, Path: p.Exe}
}

// Processes lists every process except the kernel task and zombies.
func (r *darwinResponder) Processes() ([]ProcInfo, error) {
	ks, err := esf.ListKinfo()
	if err != nil {
		return nil, err
	}
	out := make([]ProcInfo, 0, len(ks))
	for _, k := range ks {
		if k.System() || k.Zombie() || k.PID <= 0 {
			continue
		}
		exe, _, _ := esf.ProcArgs(k.PID)
		name := k.Comm
		if exe != "" {
			name = filepath.Base(exe)
		}
		out = append(out, ProcInfo{PID: k.PID, PPID: k.PPID, Name: name, Path: exe})
	}
	return out, nil
}

// Watch reports new processes from the shared feed while the telemetry
// sensor publishes to it, and polls the process table itself otherwise.
// The polling baseline is taken at once, so a process started before the
// first tick still counts as new.
func (r *darwinResponder) Watch(ctx context.Context, fn func(ProcInfo)) error {
	ch, cancel := etw.Processes.Subscribe(1024)
	defer cancel()
	var poller *esf.Poller
	newPoller := func() error {
		p := esf.NewSystemPoller()
		if _, _, err := p.Poll(); err != nil {
			return fmt.Errorf("process snapshot: %w", err)
		}
		poller = p
		return nil
	}
	if !etw.Processes.HasPublisher() {
		if err := newPoller(); err != nil {
			return err
		}
	}
	t := time.NewTicker(watchPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case p, ok := <-ch:
			if !ok {
				return fmt.Errorf("process feed closed")
			}
			fn(ProcInfo{PID: p.PID, PPID: p.PPID, Name: p.Name, Path: p.Path})
		case <-t.C:
			if etw.Processes.HasPublisher() {
				poller = nil
				continue
			}
			if poller == nil {
				if err := newPoller(); err != nil {
					return err
				}
				continue
			}
			started, _, err := poller.Poll()
			if err != nil {
				return fmt.Errorf("process snapshot: %w", err)
			}
			for _, s := range started {
				fn(toProcInfo(s))
			}
		}
	}
}

// Isolate loads the pf isolation anchor and enables pf with a reference
// token. Idempotent; see esf.Firewall.
func (r *darwinResponder) Isolate(ctx context.Context, allow []netip.Prefix) error {
	return r.fw.Isolate(ctx, allow)
}

// IsolationMethod: macOS isolation is the pf anchor.
func (r *darwinResponder) IsolationMethod() string { return module.IsolationPF }

// ReleaseIsolation flushes the anchor and drops the agent's pf reference.
func (r *darwinResponder) ReleaseIsolation(ctx context.Context) error {
	return r.fw.Release(ctx)
}

// darwinProtectedPath refuses quarantining OS files. Most are on the sealed
// system volume or under SIP anyway; refusing here gives a clear error
// instead of a half-done move.
func darwinProtectedPath(p string) error {
	clean := filepath.Clean(p)
	for _, root := range []string{
		"/System", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/lib",
		"/usr/libexec", "/usr/share", "/Library/Apple", "/private/var/db",
	} {
		if strings.EqualFold(clean, root) || strings.HasPrefix(strings.ToLower(clean), strings.ToLower(root)+"/") {
			return fmt.Errorf("refused: %s is an operating-system file", p)
		}
	}
	return nil
}
