package agentrt

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

func fileEv(i int) events.Event {
	e := ev(events.FileModify)
	e.File = &events.File{Path: `C:\Users\u\AppData\Local\Temp\noisy-` + strconv.Itoa(i) + ".tmp"}
	return e
}

func procEv(i int) events.Event {
	e := ev(events.ProcessStart)
	e.Process = &events.Process{PID: int64(1000 + i), Name: "app.exe"}
	return e
}

// TestOptionalTypesAreTheHighVolumeOnes pins the split the runtime sheds by.
func TestOptionalTypesAreTheHighVolumeOnes(t *testing.T) {
	for _, typ := range []events.Type{events.ImageLoad, events.FileCreate, events.FileModify, events.FileDelete,
		events.FileRename, events.NetConnect, events.NetListen, events.DNSQuery, events.RegistrySet, events.RegistryDelete} {
		if !Optional(typ) {
			t.Errorf("%s should be optional", typ)
		}
	}
	for _, typ := range []events.Type{events.ProcessStart, events.ProcessExit, events.FIMChange, events.Logon, events.Logoff,
		events.Detection, events.ResponseAction, events.ScanResult, events.PatchStatus, events.PolicyDrift,
		events.InventoryChange, events.AgentHealth, events.AgentTamper, events.DeviceConnect, events.DeviceBlocked, events.DeviceDisconnect} {
		if Optional(typ) {
			t.Errorf("%s must be essential", typ)
		}
	}
}

// TestOverBudgetShedsOptionalKeepsEssential: a noisy machine floods file
// events while the governor reports the agent over budget. Every optional
// event is shed before validation and before observers; every process
// start still reaches the queue; the shed events are reported as dropped.
func TestOverBudgetShedsOptionalKeepsEssential(t *testing.T) {
	h := host(t, 20000)
	over := false
	h.Governor = NewGovernor()
	h.Governor.force = &over
	var observed int
	h.Notify = func(e events.Event) {
		if Optional(e.Type) {
			observed++
		}
	}
	rt := h.ForModule(named("telemetry"))
	const files, procs = 50000, 200
	for i := 0; i < files; i++ {
		if err := rt.Emit(fileEv(i)); !errors.Is(err, ErrShed) {
			t.Fatalf("file event %d: err %v, want ErrShed", i, err)
		}
		if i%(files/procs) == 0 {
			if err := rt.Emit(procEv(i)); err != nil {
				t.Fatalf("process_start refused over budget: %v", err)
			}
		}
	}
	got := h.Pipeline.Drain(20000)
	if len(got) != procs {
		t.Fatalf("queued %d events, want the %d process starts only", len(got), procs)
	}
	for _, e := range got {
		if e.Type != events.ProcessStart {
			t.Fatalf("optional event queued over budget: %s", e.Type)
		}
	}
	if observed != 0 {
		t.Fatalf("observers saw %d optional events over budget", observed)
	}
	if h.Pipeline.Shed() != files || h.Pipeline.TakeDropped() != files {
		t.Fatalf("shed %d, want %d, reported as dropped", h.Pipeline.Shed(), files)
	}
}

// TestRealGovernorOverCPUShedsOptional uses the real governor (not forced):
// once it has measured the process over its CPU limit, optional events are
// shed and essential ones are not.
func TestRealGovernorOverCPUShedsOptional(t *testing.T) {
	h := host(t, 100)
	h.Governor = NewGovernor()
	h.Governor.CPULimit = 0.0000001
	start := time.Now()
	h.Governor.Sample(start)
	for time.Since(start) < 150*time.Millisecond { // burn CPU
	}
	h.Governor.Sample(time.Now())
	rt := h.ForModule(named("telemetry"))
	if err := rt.Emit(fileEv(1)); !errors.Is(err, ErrShed) {
		t.Fatalf("optional event over CPU budget: %v, want ErrShed", err)
	}
	if err := rt.Emit(procEv(1)); err != nil {
		t.Fatalf("essential event over CPU budget: %v", err)
	}
}

// TestHalfFullQueueReservedForEssential: within budget, optional events
// fill at most half of the queue; essential events still get the other
// half. Observers still see every optional event (prevent's on-access scan
// must not depend on upload capacity).
func TestHalfFullQueueReservedForEssential(t *testing.T) {
	h := host(t, 100)
	var observed int
	h.Notify = func(e events.Event) {
		if Optional(e.Type) {
			observed++
		}
	}
	rt := h.ForModule(named("telemetry"))
	shed := 0
	for i := 0; i < 1000; i++ {
		if err := rt.Emit(fileEv(i)); errors.Is(err, ErrShed) {
			shed++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if h.Pipeline.Len() != 50 || shed != 950 {
		t.Fatalf("queue %d, shed %d: want optional events capped at half the queue (50) and 950 shed", h.Pipeline.Len(), shed)
	}
	if observed != 1000 {
		t.Fatalf("observers saw %d of 1000 optional events", observed)
	}
	for i := 0; i < 50; i++ {
		if err := rt.Emit(procEv(i)); err != nil {
			t.Fatalf("essential event %d refused with the queue half full of optional ones: %v", i, err)
		}
	}
	if err := rt.Emit(procEv(99)); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("full queue: %v, want ErrQueueFull", err)
	}
	if d := h.Pipeline.TakeDropped(); d != 951 {
		t.Fatalf("dropped %d, want 950 shed + 1 queue-full", d)
	}
}

// BenchmarkEmitShedOverBudget is the per-event cost of the flood path: an
// optional event when the governor says the agent is over budget.
func BenchmarkEmitShedOverBudget(b *testing.B) {
	h := &Host{DeviceID: "D", Hostname: "h", StateDir: b.TempDir(), Pipeline: NewPipeline(10)}
	over := false
	h.Governor = NewGovernor()
	h.Governor.force = &over
	rt := h.ForModule(named("telemetry"))
	e := fileEv(1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = rt.Emit(e)
	}
}

// BenchmarkEmitAccepted is the per-event cost of a queued event (validate,
// redact, queue), drained as it goes.
func BenchmarkEmitAccepted(b *testing.B) {
	h := &Host{DeviceID: "D", Hostname: "h", StateDir: b.TempDir(), Pipeline: NewPipeline(1024)}
	rt := h.ForModule(named("telemetry"))
	e := fileEv(1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = rt.Emit(e)
		if i%512 == 511 {
			h.Pipeline.Drain(1024)
		}
	}
}
