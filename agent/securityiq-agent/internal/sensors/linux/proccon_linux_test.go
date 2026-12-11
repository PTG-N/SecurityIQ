//go:build linux

package linux

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func TestFromKernelOnly(t *testing.T) {
	if !fromKernel(&syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Pid: 0}) {
		t.Error("kernel sender rejected")
	}
	if fromKernel(&syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Pid: 4242}) {
		t.Error("user-space sender accepted")
	}
	if fromKernel(&syscall.SockaddrInet4{}) || fromKernel(nil) {
		t.Error("non-netlink sender accepted")
	}
}

// TestProcConnectorENOBUFS runs for real: a tiny receive buffer, an exec
// storm while nobody reads, then a read must report ProcLost.
func TestProcConnectorENOBUFS(t *testing.T) {
	old := procConnRcvBuf
	procConnRcvBuf = 1024 // the kernel rounds up to its minimum
	pc, err := openProcConnector()
	procConnRcvBuf = old
	if err != nil {
		t.Skip("netlink proc connector not permitted here: ", err)
	}
	defer pc.Close()
	for i := 0; i < 200; i++ {
		if err := exec.Command("/bin/true").Run(); err != nil {
			t.Skip("cannot run /bin/true: ", err)
		}
	}
	buf := make([]byte, 64<<10)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_ = pc.f.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		evs, err := pc.Read(buf, nil)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		for _, ev := range evs {
			if ev.Kind == ProcLost {
				return
			}
		}
	}
	t.Fatal("no ProcLost after an exec storm into a tiny buffer")
}

// TestProcessSensorShortLivedProcesses runs for real: a burst of processes
// that exit at once. Every one must be reported, with its parent, even when
// it was gone before /proc could be read.
func TestProcessSensorShortLivedProcesses(t *testing.T) {
	rt := &moduletest.Runtime{}
	s := NewProcessSensor(rt, "telemetry", ProcessConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() { cancel(); <-done }()
	for s.Mode() == "" {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Mode() != "netlink" {
		t.Skip("netlink proc connector not permitted here")
	}
	// Run true by its real path: /proc/<pid>/exe resolves links, and some
	// distributions ship true under another name (Ubuntu 26.04 links
	// /usr/bin/true to gnutrue or the uutils multi-call binary).
	bin, err := exec.LookPath("true")
	if err == nil {
		bin, err = filepath.EvalSymlinks(bin)
	}
	if err != nil {
		t.Skip("no true binary: ", err)
	}
	comm := filepath.Base(bin)
	if len(comm) > 15 { // TASK_COMM_LEN - 1
		comm = comm[:15]
	}
	time.Sleep(100 * time.Millisecond)
	pids := map[int64]bool{}
	for i := 0; i < 50; i++ {
		cmd := exec.Command(bin)
		if err := cmd.Run(); err != nil {
			t.Skip(err)
		}
		pids[int64(cmd.Process.Pid)] = true
	}
	// Generous: on a loaded CI runner the reader and emitter goroutines can
	// lag the burst by seconds. The loop ends as soon as all are seen.
	deadline := time.Now().Add(30 * time.Second)
	var starts, exits map[int64]events.Event
	for time.Now().Before(deadline) {
		starts, exits = map[int64]events.Event{}, map[int64]events.Event{}
		for _, e := range rt.Events() {
			if e.Process == nil || !pids[e.Process.PID] {
				continue
			}
			switch e.Type {
			case events.ProcessStart:
				starts[e.Process.PID] = e
			case events.ProcessExit:
				exits[e.Process.PID] = e
			}
		}
		if len(starts) == len(pids) && len(exits) == len(pids) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(starts) != len(pids) || len(exits) != len(pids) {
		t.Fatalf("saw %d starts and %d exits of %d processes", len(starts), len(exits), len(pids))
	}
	partial := 0
	for pid, e := range starts {
		if e.Process.PPID != int64(os.Getpid()) {
			t.Errorf("pid %d: ppid %d, want %d (raw %v)", pid, e.Process.PPID, os.Getpid(), e.Raw)
		}
		if _, ok := e.Raw["enrichment"]; ok {
			partial++
			if e.Process.Name != "" && e.Process.Name != comm {
				t.Errorf("pid %d: partial name %q, want %q", pid, e.Process.Name, comm)
			}
		} else if e.Process.Path != bin {
			t.Errorf("pid %d: path %q, want %q", pid, e.Process.Path, bin)
		}
	}
	t.Logf("%d of %d short-lived processes were gone before /proc could be read", partial, len(pids))
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatal(bad)
	}
}

// TestProcessSensorLossResyncAndRecovery: an ENOBUFS resync reports the
// processes started in the gap, degrades health for lossWindow, then
// health recovers with the count kept.
func TestProcessSensorLossResyncAndRecovery(t *testing.T) {
	rt := &moduletest.Runtime{}
	s := NewProcessSensor(rt, "telemetry", ProcessConfig{})
	s.setMode("netlink")
	s.snapshot(false)
	cmd := exec.Command("sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(50 * time.Millisecond)

	s.noteLoss() // as runNetlink does on ProcLost
	s.snapshot(true)
	found := false
	for _, e := range rt.Events() {
		if e.Type == events.ProcessStart && e.Process.PID == int64(cmd.Process.Pid) {
			found = true
		}
	}
	if !found {
		t.Fatal("resync did not report the process started during the gap")
	}
	if h := s.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "ENOBUFS") {
		t.Fatalf("after loss: %+v", h)
	}
	s.mu.Lock()
	s.lostAt = time.Now().Add(-lossWindow - time.Second)
	s.mu.Unlock()
	if h := s.Health(); h.State != module.Healthy || !strings.Contains(h.Detail, "1 resync") {
		t.Fatalf("after window: %+v", h)
	}
	s.mu.Lock()
	s.foreign = 3
	s.mu.Unlock()
	if h := s.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "non-kernel") {
		t.Fatalf("forged datagrams: %+v", h)
	}
}
