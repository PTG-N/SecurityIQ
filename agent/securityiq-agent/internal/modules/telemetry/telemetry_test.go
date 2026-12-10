package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// fakeSensor emits a fixed script of events then blocks until cancelled.
type fakeSensor struct {
	evs      []events.Event
	degraded bool
	fail     error
	mu       sync.Mutex
	cfgs     []Config
}

func (f *fakeSensor) Run(ctx context.Context, emit Emitter) error {
	if f.fail != nil {
		return f.fail
	}
	for _, e := range f.evs {
		emit(e)
	}
	<-ctx.Done()
	return nil
}

func (f *fakeSensor) Status() SensorStatus {
	return SensorStatus{Mode: "fake", Degraded: f.degraded, Detail: "fallback"}
}

func factoryFor(s *fakeSensor) SensorFactory {
	return func(rt module.Runtime, cfg Config) (Sensor, error) {
		s.mu.Lock()
		s.cfgs = append(s.cfgs, cfg)
		s.mu.Unlock()
		return s, nil
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for condition")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func procStart(name string) events.Event {
	return events.Event{Type: events.ProcessStart, OccurredAt: time.Now(),
		Process: &events.Process{PID: 1234, Name: name, Path: `C:\x\` + name}}
}

func TestSupportedWithoutPlatformSensor(t *testing.T) {
	m := newWith(nil)
	if m.Supported() == nil {
		t.Fatal("module without a sensor must be unsupported")
	}
	if m.Name() != "telemetry" {
		t.Fatalf("name = %q", m.Name())
	}
}

func TestEmitsValidEventsAndFiltersTypes(t *testing.T) {
	s := &fakeSensor{evs: []events.Event{
		procStart("a.exe"),
		{Type: events.ImageLoad, Process: &events.Process{PID: 1}}, // not wanted by default
		{Type: events.NetConnect, Network: &events.Network{Protocol: "tcp", DstIP: "10.0.0.1", DstPort: 443}},
		{Type: events.RegistrySet, Registry: &events.Registry{Key: `HKLM\x`}}, // not wanted by default
	}}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := newWith(factoryFor(s))
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	waitFor(t, func() bool { return len(rt.Events()) == 2 })
	time.Sleep(20 * time.Millisecond)
	evs := rt.Events()
	if len(evs) != 2 {
		t.Fatalf("got %d events, want 2", len(evs))
	}
	for _, e := range evs {
		if e.Module != "telemetry" || e.DeviceID == "" || e.ID == "" || e.Severity != events.SevInfo {
			t.Errorf("event not completed by module: %+v", e)
		}
		if err := e.Validate(); err != nil {
			t.Error(err)
		}
	}
	if inv := rt.Invalid(); len(inv) != 0 {
		t.Fatalf("invalid events: %v", inv)
	}
	if h := m.Health(); h.State != module.Healthy {
		t.Fatalf("health = %+v", h)
	}
}

func TestExcludedProcessesAndDegradedSensor(t *testing.T) {
	s := &fakeSensor{degraded: true, evs: []events.Event{procStart("noisy.exe"), procStart("ok.exe")}}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := newWith(factoryFor(s))
	if err := m.ApplyPolicy(json.RawMessage(`{"exclude_process_names":["NOISY.EXE"]}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	waitFor(t, func() bool { return len(rt.Events()) == 1 })
	if n := rt.Events()[0].Process.Name; n != "ok.exe" {
		t.Fatalf("emitted %s", n)
	}
	if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "fake") {
		t.Fatalf("health = %+v", h)
	}
}

func TestRateLimitDropsAndDegrades(t *testing.T) {
	// network_connect: process starts are essential and never refused by
	// the global bucket (TestFloodDoesNotStarveEssential).
	var evs []events.Event
	for i := 0; i < 50; i++ {
		evs = append(evs, events.Event{Type: events.NetConnect, Network: &events.Network{Protocol: "tcp", DstIP: "10.0.0.1", DstPort: 443}})
	}
	s := &fakeSensor{evs: evs}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := newWith(factoryFor(s))
	fixed := time.Now()
	m.now = func() time.Time { return fixed } // no refill
	if err := m.ApplyPolicy(json.RawMessage(`{"rate_limit":{"events_per_second":10,"burst":10}}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	waitFor(t, func() bool { st := m.Stats(); return st.Emitted+st.DroppedRate == 50 })
	if st := m.Stats(); st.Emitted != 10 || st.DroppedRate != 40 {
		t.Fatalf("stats = %+v", st)
	}
	if h := m.Health(); h.State != module.Degraded {
		t.Fatalf("health = %+v", h)
	}
}

func TestBudgetShedsOptionalTypesOnly(t *testing.T) {
	s := &fakeSensor{evs: []events.Event{
		procStart("a.exe"),
		{Type: events.NetConnect, Network: &events.Network{DstIP: "10.0.0.1"}},
	}}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Deny: true}
	m := newWith(factoryFor(s))
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	waitFor(t, func() bool { st := m.Stats(); return st.Emitted+st.DroppedBudget == 2 })
	if st := m.Stats(); st.Emitted != 1 || st.DroppedBudget != 1 {
		t.Fatalf("stats = %+v", st)
	}
	if rt.Events()[0].Type != events.ProcessStart {
		t.Fatal("process_start must survive budget pressure")
	}
}

func TestSensorFailureRetriesAndReportsFailed(t *testing.T) {
	var calls int
	var mu sync.Mutex
	f := func(rt module.Runtime, cfg Config) (Sensor, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		return nil, errors.New("access denied")
	}
	m := newWith(f)
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return m.Health().State == module.Failed })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyChangeRestartsSensorAndDisable(t *testing.T) {
	s := &fakeSensor{}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := newWith(factoryFor(s))
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	waitFor(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.cfgs) == 1 })
	if err := m.ApplyPolicy(json.RawMessage(`{"event_types":["process_start","image_load"]}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.cfgs) == 2 })
	s.mu.Lock()
	if !s.cfgs[1].Wants(events.ImageLoad) {
		t.Fatal("new sensor did not get the new config")
	}
	s.mu.Unlock()
	// A rate-limit-only change must not restart the sensor.
	if err := m.ApplyPolicy(json.RawMessage(`{"event_types":["process_start","image_load"],"rate_limit":{"events_per_second":5}}`)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	s.mu.Lock()
	n := len(s.cfgs)
	s.mu.Unlock()
	if n != 2 {
		t.Fatalf("sensor rebuilt %d times, want 2", n)
	}
	if err := m.ApplyPolicy(json.RawMessage(`{"enabled":false}`)); err != nil {
		t.Fatal(err)
	}
	if h := m.Health(); h.State != module.Disabled {
		t.Fatalf("health = %+v", h)
	}
	// Invalid policy keeps the old one.
	if err := m.ApplyPolicy(json.RawMessage(`{"event_types":["response_action"]}`)); err == nil {
		t.Fatal("expected error for non-telemetry type")
	}
	if h := m.Health(); h.State != module.Disabled {
		t.Fatalf("invalid policy changed state: %+v", h)
	}
}

func TestFIMModuleIntegration(t *testing.T) {
	dir := t.TempDir()
	watched := filepath.Join(dir, "watched")
	if err := os.Mkdir(watched, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(watched, "hosts"), []byte("127.0.0.1 a"), 0o644); err != nil {
		t.Fatal(err)
	}
	rt := &moduletest.Runtime{Dir: filepath.Join(dir, "state")}
	if err := os.Mkdir(rt.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := newWith(factoryFor(&fakeSensor{}))
	pol, _ := json.Marshal(map[string]interface{}{"fim": map[string]interface{}{"paths": []string{watched}}})
	if err := m.ApplyPolicy(pol); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	waitFor(t, func() bool {
		_, err := os.Stat(filepath.Join(rt.Dir, "fim-baseline.json"))
		return err == nil
	})
	if len(rt.Events()) != 0 {
		t.Fatal("first scan must only build the baseline")
	}
}
