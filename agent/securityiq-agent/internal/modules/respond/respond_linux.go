//go:build linux

package respond

import (
	"context"
	"net/netip"
	"path/filepath"

	"github.com/securityiq/agent/internal/module"
	lx "github.com/securityiq/agent/internal/sensors/linux"
)

// The Linux responder (linux lane):
//
//	Terminate         pidfd_open + identity check + pidfd_send_signal(SIGKILL)
//	Processes, Watch  /proc and the netlink proc connector (polling fallback)
//	Isolate/Release   nftables table "inet securityiq_isolation" via nft -f
func init() {
	platformResponder = newLinuxResponder
	for _, n := range []string{
		"systemd", "init", "kthreadd", "systemd-journald", "systemd-logind",
		"systemd-udevd", "dbus-daemon", "dbus-broker",
	} {
		criticalProcessNames[n] = true
	}
}

func newLinuxResponder(rt module.Runtime) (Responder, error) {
	return &linuxResponder{rt: rt, fw: lx.Firewall{Dir: rt.StateDir()}}, nil
}

type linuxResponder struct {
	rt module.Runtime
	fw lx.Firewall
}

// Terminate kills pid only if its comm or executable base name is name.
func (r *linuxResponder) Terminate(pid int64, name string) error {
	_, err := lx.Kill(pid, name)
	return err
}

func toProcInfo(p lx.ProcInfo) ProcInfo {
	name := p.Name
	if p.Exe != "" {
		name = filepath.Base(p.Exe)
	}
	return ProcInfo{PID: p.PID, PPID: p.PPID, Name: name, Path: p.Exe}
}

// Processes lists user-space processes (kernel threads are omitted).
func (r *linuxResponder) Processes() ([]ProcInfo, error) {
	pids, err := lx.ListPIDs()
	if err != nil {
		return nil, err
	}
	out := make([]ProcInfo, 0, len(pids))
	for _, pid := range pids {
		p, err := lx.ReadProc(pid)
		if err != nil || p.KernelThread() {
			continue
		}
		out = append(out, toProcInfo(p))
	}
	return out, nil
}

// Watch reports every new process until ctx is cancelled.
func (r *linuxResponder) Watch(ctx context.Context, fn func(ProcInfo)) error {
	ps := lx.NewProcessSensor(r.rt, Name, lx.ProcessConfig{
		NoEvents: true,
		OnStart:  func(p lx.ProcInfo) { fn(toProcInfo(p)) },
	})
	return ps.Run(ctx)
}

// Isolate loads the isolation table in one nft transaction.
func (r *linuxResponder) Isolate(ctx context.Context, allow []netip.Prefix) error {
	return r.fw.Isolate(ctx, allow)
}

// ReleaseIsolation deletes the isolation table and nothing else.
func (r *linuxResponder) ReleaseIsolation(ctx context.Context) error {
	return r.fw.Release(ctx)
}
