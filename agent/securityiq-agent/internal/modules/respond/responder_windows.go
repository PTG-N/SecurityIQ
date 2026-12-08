//go:build windows

package respond

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/sensors/etw"
)

func init() {
	platformResponder = newWindowsResponder
	platformProtectedPath = windowsProtectedPath
}

type winResponder struct {
	fw      *netshFirewall
	pollGap time.Duration
}

func newWindowsResponder(rt module.Runtime) (Responder, error) {
	return &winResponder{
		fw:      newNetshFirewall(rt.StateDir(), runNetsh),
		pollGap: 2 * time.Second,
	}, nil
}

// Terminate opens pid once with PROCESS_TERMINATE |
// PROCESS_QUERY_LIMITED_INFORMATION, verifies the image name through that
// handle (so a reused PID cannot redirect the kill), then terminates it.
func (w *winResponder) Terminate(pid int64, name string) error {
	if pid <= 0 || pid > 0xFFFFFFFF {
		return fmt.Errorf("invalid pid %d", pid)
	}
	h, err := etw.OpenForTerminate(uint32(pid))
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer syscall.CloseHandle(h)
	img, err := etw.ImagePathOf(h)
	if err != nil {
		return fmt.Errorf("query image of %d: %w", pid, err)
	}
	if got := baseName(img); !strings.EqualFold(got, name) {
		return fmt.Errorf("refused: pid %d is %s, not %s", pid, got, name)
	}
	if IsCritical(baseName(img)) {
		return fmt.Errorf("refused: %s is a protected system process", img)
	}
	if err := syscall.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("terminate %d: %w", pid, err)
	}
	return nil
}

// Processes lists running processes with their image paths where readable.
func (w *winResponder) Processes() ([]ProcInfo, error) {
	snap, err := etw.Snapshot()
	if err != nil {
		return nil, err
	}
	out := make([]ProcInfo, 0, len(snap))
	for _, p := range snap {
		path, _ := etw.ImagePath(p.PID)
		out = append(out, ProcInfo{PID: int64(p.PID), PPID: int64(p.PPID), Name: p.Name, Path: path})
	}
	return out, nil
}

// Watch reports new processes from the shared feed that the telemetry
// sensor publishes to (ETW, low latency). While no sensor publishes (the
// telemetry module disabled or restarting), it polls Toolhelp32 itself.
func (w *winResponder) Watch(ctx context.Context, fn func(ProcInfo)) error {
	ch, cancel := etw.Processes.Subscribe(1024)
	defer cancel()
	var poller *etw.Poller
	t := time.NewTicker(w.pollGap)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case p, ok := <-ch:
			if !ok {
				return errors.New("process feed closed")
			}
			fn(ProcInfo{PID: p.PID, PPID: p.PPID, Name: p.Name, Path: p.Path})
		case <-t.C:
			if etw.Processes.HasPublisher() {
				poller = nil // a sensor is publishing; drop our baseline
				continue
			}
			if poller == nil {
				poller = &etw.Poller{}
			}
			diff, err := poller.Poll()
			if err != nil {
				return fmt.Errorf("process snapshot: %w", err)
			}
			for _, d := range diff {
				if !d.Started {
					continue
				}
				path, _ := etw.ImagePath(d.Entry.PID)
				fn(ProcInfo{PID: int64(d.Entry.PID), PPID: int64(d.Entry.PPID), Name: d.Entry.Name, Path: path})
			}
		}
	}
}

func (w *winResponder) Isolate(ctx context.Context, allow []netip.Prefix) error {
	return w.fw.Isolate(ctx, allow)
}

func (w *winResponder) ReleaseIsolation(ctx context.Context) error {
	return w.fw.ReleaseIsolation(ctx)
}

// netshPath is the absolute path of netsh.exe in the system directory, so
// a netsh.exe earlier on PATH is never run.
func netshPath() string { return filepath.Join(etw.SystemRoot(), "System32", "netsh.exe") }

// runNetsh starts netsh.exe directly (no shell) with a fixed argument list
// built by firewall_netsh.go, hidden and with a 30 second limit.
func runNetsh(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, netshPath(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("netsh %s: %w: %s", strings.Join(args[:min(4, len(args))], " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// bootCritical are image names whose quarantine would leave Windows
// unbootable, refused anywhere under the Windows directory.
var bootCritical = map[string]bool{
	"ntoskrnl.exe": true, "hal.dll": true, "winload.exe": true, "winload.efi": true,
	"ci.dll": true, "ntdll.dll": true, "kernel32.dll": true, "kernelbase.dll": true,
	"bootmgr": true, "winresume.exe": true,
}

// windowsProtectedPath refuses quarantining OS files whose loss bricks the
// device: protected process images and boot-critical binaries under the
// Windows directory, and anything in the component store (WinSxS).
func windowsProtectedPath(p string) error {
	root := strings.ToLower(etw.SystemRoot())
	lp := strings.ToLower(filepath.Clean(p))
	if !strings.HasPrefix(lp, root+`\`) {
		return nil
	}
	if strings.HasPrefix(lp, root+`\winsxs\`) {
		return errors.New("refused: file is in the Windows component store")
	}
	name := baseName(lp)
	if IsCritical(name) || bootCritical[name] {
		return fmt.Errorf("refused: %s is a protected Windows system file", p)
	}
	return nil
}
