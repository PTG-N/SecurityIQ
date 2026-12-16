//go:build linux

package experience

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/module/moduletest"
)

func cpuTime() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func perOp(n int, fn func()) time.Duration {
	runtime.GC()
	before := cpuTime()
	for i := 0; i < n; i++ {
		fn()
	}
	return (cpuTime() - before) / time.Duration(n)
}

// TestOverhead measures the module's own CPU time per sample, per network
// check, per report and per probe target with the real Linux collector,
// and extrapolates to the default intervals (60 s samples and network
// checks, 5 min reports and probe rounds). Process CPU includes the test's
// own TLS server, so the probe figure is an upper bound. Set
// SIQ_OVERHEAD_OUT to write the figures as JSON.
func TestOverhead(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: "experience"}
	m := New()
	m.rt = rt
	s := defaults()
	s.enabled = true
	sp := &sampler{c: newCollector(), w: newWindow(time.Now()), lastCrash: time.Now().Add(-time.Hour)}
	ctx := context.Background()

	noNet := s
	noNet.collectNetwork = false
	sample := perOp(400, func() { m.sampleOnce(ctx, sp, noNet) })
	netCheck := perOp(5, func() { m.networkCheck(ctx, sp, s) })
	report := perOp(20, func() {
		sp.lastBootTr = time.Time{}
		m.report(sp, s)
		sp.w = newWindow(time.Now())
	})

	srv, p := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, strings.Repeat("x", 4096)) })
	tg := mustTarget(t, Target{ID: "a", URL: srv.URL})
	ps := probeSettings()
	probe := perOp(20, func() { p.probe(ctx, tg, ps) })

	// Heap: run the module at test speed for a while; what it keeps after
	// a GC is its steady-state memory.
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	m2 := New()
	m2.testProber = p
	rt2 := &moduletest.Runtime{Dir: t.TempDir(), Module: "experience"}
	sec, _ := json.Marshal(map[string]interface{}{"enabled": true, "collect_network": false,
		"targets": []map[string]string{{"id": "a", "url": srv.URL}, {"id": "b", "url": srv.URL + "/b"}}})
	if err := m2.ApplyPolicy(sec); err != nil {
		t.Fatal(err)
	}
	m2.mu.Lock()
	m2.cfg.sample, m2.cfg.report, m2.cfg.probe = 10*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond
	m2.mu.Unlock()
	if err := m2.Start(ctx, rt2); err != nil {
		t.Fatal(err)
	}
	defer m2.Stop(ctx)
	time.Sleep(time.Second)
	runtime.GC()
	runtime.ReadMemStats(&after)
	heapDelta := int64(after.HeapInuse) - int64(before.HeapInuse)

	perHour := 60*sample + 60*netCheck + 12*report + 12*probe*32
	pctCore := 100 * float64(perHour) / float64(time.Hour)
	pctMachine := pctCore / float64(runtime.NumCPU())
	summary := map[string]interface{}{
		"cpu_per_sample_us": sample.Microseconds(), "cpu_per_network_check_us": netCheck.Microseconds(),
		"cpu_per_report_us": report.Microseconds(), "cpu_per_probe_target_us": probe.Microseconds(),
		"cpu_per_hour_ms_with_32_targets": float64(perHour.Microseconds()) / 1000,
		"cpu_pct_of_one_core":             pctCore, "cpu_pct_of_machine": pctMachine, "cpus": runtime.NumCPU(),
		"heap_in_use_delta_kib": heapDelta / 1024, "events_emitted": len(rt2.Events()),
	}
	out, _ := json.MarshalIndent(summary, "", "  ")
	t.Logf("experience module overhead at default intervals:\n%s", out)
	if p := os.Getenv("SIQ_OVERHEAD_OUT"); p != "" {
		_ = os.WriteFile(p, out, 0o644)
	}
	if sample > 5*time.Millisecond || report > 50*time.Millisecond {
		t.Errorf("sampling too expensive: %s per sample, %s per report", sample, report)
	}
	if pctCore > 0.2 {
		t.Errorf("%.3f%% of one core at default intervals with 32 targets; budget is 2%% of the machine and this module must stay well inside", pctCore)
	}
	if heapDelta > 8<<20 {
		t.Errorf("heap grew %d KiB", heapDelta/1024)
	}
}
