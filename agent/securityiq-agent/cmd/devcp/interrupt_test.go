//go:build !windows

package main

import (
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestInterruptStopsProcess(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skip("no sleep binary:", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if code, out := cli(t, "interrupt", strconv.Itoa(cmd.Process.Pid)); code != 0 || !strings.Contains(out, "interrupt sent") {
		t.Fatalf("interrupt: %d %s", code, out)
	}
	select {
	case <-done:
		ws, _ := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if !ws.Signaled() || ws.Signal() != syscall.SIGINT {
			t.Fatalf("process ended with %v, want SIGINT", cmd.ProcessState)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("process still running 10 s after interrupt")
	}
	if code, _ := cli(t, "interrupt", "not-a-pid"); code == 0 {
		t.Fatal("bad pid accepted")
	}
}
