//go:build linux

package telemetry

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// TestLinuxSensorSoak measures the sensor's own CPU and memory against the
// CLAUDE.md budget (<2% CPU, <150 MB). It is opt-in:
//
//	SECURITYIQ_SOAK=60s go test -run Soak -v ./internal/modules/telemetry/
//
// A child shell generates load (about 20 execs/s plus file writes in a
// watched directory); its CPU is not counted, only this process's.
func TestLinuxSensorSoak(t *testing.T) {
	d, err := time.ParseDuration(os.Getenv("SECURITYIQ_SOAK"))
	if err != nil || d <= 0 {
		t.Skip("set SECURITYIQ_SOAK=60s to run")
	}
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.EventTypes = append(cfg.EventTypes, events.FileModify, events.NetListen, events.Logon, events.Logoff)
	cfg.FIM.Paths = []string{dir, "/etc"}
	s, err := platformSensor(&moduletest.Runtime{}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Uint64
	counts := map[events.Type]*atomic.Uint64{}
	for _, ty := range []events.Type{events.ProcessStart, events.ProcessExit, events.NetConnect, events.NetListen, events.FileCreate, events.FileModify, events.FileDelete} {
		counts[ty] = &atomic.Uint64{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Run(ctx, func(e events.Event) {
			n.Add(1)
			if c := counts[e.Type]; c != nil {
				c.Add(1)
			}
		})
		close(done)
	}()
	time.Sleep(time.Second) // initial snapshots are not the steady state

	load := exec.Command("/bin/sh", "-c",
		`i=0; while :; do /bin/true; echo $i > "$1/f$((i%50))"; rm -f "$1/f$(((i+25)%50))"; i=$((i+1)); sleep 0.1; done`, "sh", dir)
	if err := load.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { load.Process.Kill(); load.Wait() }()

	var r0, r1 syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &r0)
	t0 := time.Now()
	var peakHeap uint64
	tick := time.NewTicker(time.Second)
	for end := time.After(d); ; {
		select {
		case <-tick.C:
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > peakHeap {
				peakHeap = ms.HeapInuse
			}
			continue
		case <-end:
		}
		break
	}
	tick.Stop()
	syscall.Getrusage(syscall.RUSAGE_SELF, &r1)
	wall := time.Since(t0)
	cancel()
	<-done

	cpu := time.Duration(r1.Utime.Nano()-r0.Utime.Nano()) + time.Duration(r1.Stime.Nano()-r0.Stime.Nano())
	pctCore := 100 * cpu.Seconds() / wall.Seconds()
	t.Logf("wall %s, sensor CPU %s = %.2f%% of one core (%.2f%% of %d CPUs)",
		wall.Round(time.Millisecond), cpu.Round(time.Millisecond), pctCore, pctCore/float64(runtime.NumCPU()), runtime.NumCPU())
	t.Logf("max RSS %d MiB (whole test binary), peak Go heap in use %.1f MiB",
		r1.Maxrss/1024, float64(peakHeap)/(1<<20))
	line := "events " + strconv.FormatUint(n.Load(), 10) + ":"
	for ty, c := range counts {
		line += " " + string(ty) + "=" + strconv.FormatUint(c.Load(), 10)
	}
	t.Log(line)
	t.Logf("status %+v", s.Status())
	if pctCore > 2 {
		t.Errorf("CPU %.2f%% of one core exceeds the 2%% budget", pctCore)
	}
	if r1.Maxrss/1024 > 150 {
		t.Errorf("RSS %d MiB exceeds the 150 MB budget", r1.Maxrss/1024)
	}
}
