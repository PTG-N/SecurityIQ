//go:build linux

package linux

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

func TestParseStatHandlesParensInComm(t *testing.T) {
	raw := []byte("1234 (a (weird) name) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 10 18446744073709551615")
	comm, ppid, flags, start, err := parseStat(raw)
	if err != nil {
		t.Fatal(err)
	}
	if comm != "a (weird) name" || ppid != 1 || flags != 4194560 || start != 98765 {
		t.Fatalf("got %q %d %d %d", comm, ppid, flags, start)
	}
}

func TestReadProcSelf(t *testing.T) {
	p, err := ReadProc(int64(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	if p.Exe != exe {
		t.Errorf("exe %q, want %q", p.Exe, exe)
	}
	if p.PPID != int64(os.Getppid()) || p.KernelThread() || p.StartTime().IsZero() {
		t.Errorf("unexpected %+v", p)
	}
	if d := time.Since(p.StartTime()); d < 0 || d > time.Hour {
		t.Errorf("start time %v is implausible", p.StartTime())
	}
}

func TestKernelThreadDetected(t *testing.T) {
	p, err := ReadProc(2)
	if err != nil {
		t.Skip("no pid 2 visible:", err)
	}
	if p.Name != "kthreadd" {
		t.Skip("pid 2 is not kthreadd here (container pid namespace)")
	}
	if !p.KernelThread() {
		t.Fatal("kthreadd not detected as kernel thread")
	}
}

func cnDatagram(what uint32, data ...uint32) []byte {
	ne := binary.NativeEndian
	l := nlmsgHdrLen + cnMsgLen + procEvHdr + 4*len(data)
	b := make([]byte, l)
	ne.PutUint32(b[0:], uint32(l))
	ne.PutUint16(b[4:], syscall.NLMSG_DONE)
	c := b[nlmsgHdrLen:]
	ne.PutUint32(c[0:], cnIdxProc)
	ne.PutUint32(c[4:], cnValProc)
	ev := c[cnMsgLen:]
	ne.PutUint32(ev[0:], what)
	for i, d := range data {
		ne.PutUint32(ev[procEvHdr+4*i:], d)
	}
	return b
}

func TestDecodeProcEvents(t *testing.T) {
	var dg []byte
	dg = append(dg, cnDatagram(procEventExec, 100, 100)...)
	dg = append(dg, cnDatagram(procEventFork, 1, 1, 101, 101)...)
	dg = append(dg, cnDatagram(procEventExit, 100, 100, 9, 17, 1, 1)...)
	dg = append(dg, cnDatagram(procEventFork, 101, 101, 102, 101)...) // new thread: ignored
	got := decodeProcEvents(dg, nil)
	if len(got) != 3 {
		t.Fatalf("got %d events: %+v", len(got), got)
	}
	if got[0].Kind != ProcExec || got[0].TGID != 100 {
		t.Errorf("exec: %+v", got[0])
	}
	if got[1].Kind != ProcFork || got[1].TGID != 101 || got[1].ParentTGID != 1 {
		t.Errorf("fork: %+v", got[1])
	}
	if got[2].Kind != ProcExit || got[2].PID != 100 || got[2].ExitCode != 9 {
		t.Errorf("exit: %+v", got[2])
	}
	// Truncated and garbage input must not panic.
	for i := range dg {
		decodeProcEvents(dg[:i], nil)
	}
	decodeProcEvents([]byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, nil)
}

func waitFor(t *testing.T, rt *moduletest.Runtime, d time.Duration, match func(events.Event) bool) events.Event {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		for _, e := range rt.Events() {
			if match(e) {
				return e
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no matching event within %s; %d events seen", d, len(rt.Events()))
	return events.Event{}
}

func runSleepAndExpect(t *testing.T, cfg ProcessConfig, wantMode string) {
	rt := &moduletest.Runtime{}
	s := NewProcessSensor(rt, "telemetry", cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("sensor did not stop within 10s")
		}
	}()
	for s.Mode() == "" {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Mode() != wantMode {
		if wantMode == "netlink" {
			t.Skip("netlink proc connector not permitted here: " + s.Health().Detail)
		}
		t.Fatalf("mode %q, want %q", s.Mode(), wantMode)
	}
	time.Sleep(100 * time.Millisecond) // let the initial snapshot finish
	cmd := exec.Command("sleep", "0.7")
	if err := cmd.Start(); err != nil {
		t.Skip("cannot run sleep:", err)
	}
	pid := int64(cmd.Process.Pid)
	_ = cmd.Wait()

	start := waitFor(t, rt, 5*time.Second, func(e events.Event) bool {
		return e.Type == events.ProcessStart && e.Process.PID == pid
	})
	if start.Process.Name != "sleep" || !strings.HasSuffix(start.Process.Path, "/sleep") {
		t.Errorf("start not enriched: %+v", start.Process)
	}
	if start.Process.CmdLine != "sleep 0.7" {
		t.Errorf("cmdline %q", start.Process.CmdLine)
	}
	if len(start.Process.SHA256) != 64 {
		t.Errorf("no sha256 on start: %+v raw=%v", start.Process, start.Raw)
	}
	if start.Process.PPID != int64(os.Getpid()) {
		t.Errorf("ppid %d, want %d", start.Process.PPID, os.Getpid())
	}
	exit := waitFor(t, rt, 5*time.Second, func(e events.Event) bool {
		return e.Type == events.ProcessExit && e.Process.PID == pid
	})
	if exit.Process.Name != "sleep" {
		t.Errorf("exit not enriched from start: %+v", exit.Process)
	}
	if wantMode == "netlink" && exit.Raw["exit_status"] != "0" {
		t.Errorf("exit raw %v", exit.Raw)
	}
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatalf("invalid events: %v", bad)
	}
	if h := s.Health(); wantMode == "netlink" && h.State != module.Healthy {
		t.Errorf("health %+v", h)
	}
}

func TestProcessSensorNetlinkSeesSleep(t *testing.T) {
	runSleepAndExpect(t, ProcessConfig{HashExecutables: true}, "netlink")
}

func TestProcessSensorPollFallbackSeesSleep(t *testing.T) {
	cfg := ProcessConfig{HashExecutables: true, ForcePoll: true, PollInterval: 100 * time.Millisecond}
	runSleepAndExpect(t, cfg, "poll")
}

func TestProcessSensorPollReportsDegraded(t *testing.T) {
	rt := &moduletest.Runtime{}
	s := NewProcessSensor(rt, "telemetry", ProcessConfig{ForcePoll: true})
	ctx, cancel := context.WithCancel(context.Background())
	go s.Run(ctx)
	defer cancel()
	for s.Mode() == "" {
		time.Sleep(10 * time.Millisecond)
	}
	if h := s.Health(); h.State != module.Degraded {
		t.Fatalf("poll mode should be degraded, got %+v", h)
	}
}
