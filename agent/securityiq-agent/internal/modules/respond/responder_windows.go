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
	"sync"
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
	fw      *netshFirewall // fallback when WFP calls fail
	wfp     *wfpFirewall
	pollGap time.Duration
	logf    func(string, ...interface{})

	mu        sync.Mutex
	opts      IsolationOptions
	endpoints []netip.AddrPort // control plane, for the agent permit
	degraded  string           // why isolation runs on the netsh fallback, if it does
	active    string           // which mechanism enforces the isolation, for health
}

func newWindowsResponder(rt module.Runtime) (Responder, error) {
	w := &winResponder{
		fw:      newNetshFirewall(rt.StateDir(), runNetsh),
		wfp:     newWFPFirewall(rt.StateDir(), openWFPEngine, systemDNSResolvers),
		pollGap: 2 * time.Second,
		logf:    rt.Logger().Printf,
		opts:    DefaultIsolationOptions(),
	}
	w.wfp.appID = agentAppID
	switch {
	case w.fw.Isolated():
		w.degraded = "isolation: netsh fallback active (pre-existing firewall allow rules stay effective)"
	case w.wfp.Isolated():
		w.active = fmt.Sprintf("isolation: WFP active, %d persistent filters", w.wfp.FilterCount())
	}
	return w, nil
}

// SetIsolationOptions takes respond.isolation before each Isolate.
func (w *winResponder) SetIsolationOptions(o IsolationOptions) {
	w.mu.Lock()
	w.opts = o
	w.mu.Unlock()
}

// SetAgentEndpoints takes the control plane's current addresses before
// each Isolate; the WFP agent permit is limited to them.
func (w *winResponder) SetAgentEndpoints(eps []netip.AddrPort) {
	w.mu.Lock()
	w.endpoints = append([]netip.AddrPort(nil), eps...)
	w.mu.Unlock()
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
	// The polling baseline is taken NOW, not at the first tick: a baseline
	// taken later silently absorbs every process started in between, which
	// then never counts as "new" (the bug behind a blocked process
	// surviving on an unelevated PC, where no ETW sensor publishes).
	var poller *etw.Poller
	newPoller := func() error {
		p := &etw.Poller{}
		if _, err := p.Poll(); err != nil {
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
				// The sensor stopped publishing: start polling from here.
				if err := newPoller(); err != nil {
					return err
				}
				continue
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

// Isolate applies the WFP isolation (persistent filters, survives crash and
// reboot). Only when WFP fails does it fall back to netsh, and the module
// then reports degraded: netsh cannot override existing allow rules.
// Repeating Isolate re-asserts it: missing WFP filters are re-added.
func (w *winResponder) Isolate(ctx context.Context, allow []netip.Prefix) error {
	w.mu.Lock()
	opts, eps := w.opts, w.endpoints
	w.mu.Unlock()
	w.fw.opts = opts
	w.wfp.endpoints = eps
	added, werr := w.wfp.Isolate(ctx, allow, opts)
	if werr == nil {
		if added > 0 && w.logf != nil {
			w.logf("respond: WFP isolation: %d filters added", added)
		}
		if w.fw.Isolated() {
			// An earlier isolation ran on the fallback: WFP now covers it.
			if err := w.fw.ReleaseIsolation(ctx); err != nil && w.logf != nil {
				w.logf("respond: removing netsh fallback isolation: %v", err)
			}
		}
		w.setState("", fmt.Sprintf("isolation: WFP active, %d persistent filters", w.wfp.FilterCount()))
		return nil
	}
	if w.logf != nil {
		w.logf("respond: WFP isolation failed, using netsh fallback: %v", werr)
	}
	if err := w.fw.Isolate(ctx, allow); err != nil {
		return fmt.Errorf("WFP isolation: %v; netsh fallback: %w", werr, err)
	}
	w.setState("isolation: netsh fallback active because WFP failed ("+werr.Error()+"); pre-existing firewall allow rules stay effective", "")
	return nil
}

// ReleaseIsolation removes the WFP filters by their recorded keys and any
// netsh fallback rules; both are no-ops when not present.
func (w *winResponder) ReleaseIsolation(ctx context.Context) error {
	err := errors.Join(w.wfp.Release(ctx), w.fw.ReleaseIsolation(ctx))
	if err == nil {
		w.setState("", "")
	}
	return err
}

func (w *winResponder) setState(degraded, active string) {
	w.mu.Lock()
	w.degraded, w.active = degraded, active
	w.mu.Unlock()
}

// IsolationHealth reports which mechanism enforces an isolation: WFP
// (healthy) or the netsh fallback (degraded). Empty when not isolated.
func (w *winResponder) IsolationHealth() (bool, string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.degraded != "" {
		return true, w.degraded
	}
	return false, w.active
}

// IsolationMethod reports the mechanism enforcing the isolation: netsh
// when the fallback is active, WFP otherwise; "" when neither is.
func (w *winResponder) IsolationMethod() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case w.degraded != "":
		return module.IsolationNetsh
	case w.active != "":
		return module.IsolationWFP
	}
	return ""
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
//
// SR-18: the path is first refused if it is not a plain local path
// (\\?\, \\localhost\C$ and other UNC/device forms), then canonicalised
// (GetFullPathNameW, 8.3 names expanded) and compared by whole path
// components, case-insensitively, against the canonical Windows
// directory. Junctions are handled by the quarantine itself, which calls
// this again with the handle's verified final path.
func windowsProtectedPath(p string) error {
	if err := etw.CheckLocalAbs(p); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	cp, err := etw.CanonicalPath(p)
	if err != nil {
		return fmt.Errorf("refused: cannot canonicalise %s: %w", p, err)
	}
	return protectedUnder(windowsRoot(), cp)
}

// windowsRoot is the canonical Windows directory.
func windowsRoot() string {
	root := etw.SystemRoot()
	if c, err := etw.CanonicalPath(root); err == nil {
		return c
	}
	return root
}

// protectedUnder applies the rules to a canonical path.
func protectedUnder(root, cp string) error {
	if !etw.PathWithin(root, cp, true) {
		return nil
	}
	if etw.PathWithin(filepath.Join(root, "WinSxS"), cp, true) {
		return errors.New("refused: file is in the Windows component store")
	}
	name := strings.ToLower(baseName(cp))
	if IsCritical(name) || bootCritical[name] {
		return fmt.Errorf("refused: %s is a protected Windows system file", cp)
	}
	return nil
}
