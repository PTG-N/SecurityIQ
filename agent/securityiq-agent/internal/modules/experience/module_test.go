package experience

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// fakeCollector returns fixed readings and counts its calls.
type fakeCollector struct {
	mu      sync.Mutex
	cpu     float64
	crashes []crashRecord
	boot    bootInfo
	hasBoot bool
	calls   map[string]int
	gateway net.IP
	dns     []string
}

func (f *fakeCollector) count(n string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[n]++
}

func (f *fakeCollector) called(n string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[n]
}

func (f *fakeCollector) CPUPercent() (float64, string, bool) {
	f.count("cpu")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cpu += 10
	return f.cpu, "fake", true
}
func (f *fakeCollector) Memory() (float64, uint64, bool) { return 61.25, 16384, true }
func (f *fakeCollector) Disk() (float64, uint64, bool)   { return 71.5, 120000, true }
func (f *fakeCollector) DiskQueue() (float64, bool)      { return 0.25, true }
func (f *fakeCollector) Battery() (batteryInfo, bool) {
	return batteryInfo{ChargePct: 80, HasCharge: true, HealthPct: 91.2, HasHealth: true, CycleCount: 120, HasCycles: true, OnAC: true, HasACState: true}, true
}
func (f *fakeCollector) Boot() (bootInfo, bool) {
	f.count("boot")
	return f.boot, f.hasBoot
}
func (f *fakeCollector) Crashes(since, until time.Time) ([]crashRecord, bool) {
	f.count("crashes")
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.crashes
	f.crashes = nil
	return out, true
}
func (f *fakeCollector) Network() netInfo {
	f.count("network")
	return netInfo{Kind: "wifi", Gateway: f.gateway, WifiSignal: 72, HasSignal: true, WifiRSSI: -58, HasRSSI: true, DNSServers: f.dns}
}
func (f *fakeCollector) Ping(context.Context, netInfo, int, time.Duration) (pingStats, bool) {
	f.count("ping")
	return pingStats{Sent: 3, Received: 2, SumMs: 9}, true
}
func (f *fakeCollector) OSBuild() string { return "testos 1.0" }

// start runs the module with a section and test-speed intervals.
func start(t *testing.T, rt *moduletest.Runtime, fc *fakeCollector, section string, fast func(*settings)) *Module {
	t.Helper()
	m := New()
	m.NewCollector = func() collector { return fc }
	if err := m.ApplyPolicy(json.RawMessage(section)); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	if fast != nil {
		fast(&m.cfg)
	}
	m.mu.Unlock()
	rt.Module = "experience"
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := m.Stop(ctx); err != nil {
			t.Errorf("stop: %v", err)
		}
	})
	return m
}

func fastIntervals(s *settings) {
	s.sample, s.report, s.probe = 20*time.Millisecond, 100*time.Millisecond, time.Hour
}

func waitEvents(t *testing.T, rt *moduletest.Runtime, typ events.Type, n int) []events.Event {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var out []events.Event
		for _, e := range rt.Events() {
			if e.Type == typ {
				out = append(out, e)
			}
		}
		if len(out) >= n {
			return out
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d %s events; have %d events, invalid %v", n, typ, len(rt.Events()), rt.Invalid())
	return nil
}

func TestDisabledByDefault(t *testing.T) {
	rt := &moduletest.Runtime{Dir: t.TempDir()}
	fc := &fakeCollector{}
	m := start(t, rt, fc, `null`, fastIntervals)
	time.Sleep(200 * time.Millisecond)
	if len(rt.Events()) != 0 || fc.called("cpu") != 0 {
		t.Fatalf("disabled module collected: %d events, %d cpu reads", len(rt.Events()), fc.called("cpu"))
	}
	if h := m.Health(); h.State != module.Disabled {
		t.Fatalf("health %+v", h)
	}
	if err := m.Supported(); err != nil {
		t.Fatal(err)
	}
	if (&Module{Platform: "plan9"}).Supported() == nil {
		t.Fatal("plan9 supported")
	}
}

func TestSamplesAggregatedAndValid(t *testing.T) {
	rt := &moduletest.Runtime{Dir: t.TempDir()}
	fc := &fakeCollector{
		crashes: []crashRecord{{App: `C:\Program Files\App\outlook.exe`}, {App: "outlook.exe", Hang: true}, {App: "teams"}},
		boot:    bootInfo{ID: "boot-1", At: time.Now().Add(-time.Hour), BootMs: 41000, LogonMs: 9000, HasLogon: true}, hasBoot: true,
		gateway: net.IPv4(10, 20, 30, 1), dns: []string{"127.0.0.1:1"},
	}
	m := start(t, rt, fc, `{"enabled":true,"targets":[{"id":"intranet","url":"https://intranet.quest.example/"}]}`, fastIntervals)
	evs := waitEvents(t, rt, events.ExperienceSample, 2)
	if len(rt.Invalid()) > 0 {
		t.Fatalf("invalid events: %v", rt.Invalid())
	}
	first := evs[0]
	if first.Module != "experience" || first.Severity != events.SevInfo || first.User != "" || first.Process != nil || first.Network != nil {
		t.Fatalf("event envelope %+v", first)
	}
	r := first.Raw
	for k, want := range map[string]interface{}{
		"mem_avg_pct": 61.3, "mem_total_mb": uint64(16384), "disk_used_pct": 71.5, "disk_queue_avg": 0.25,
		"battery_health_pct": 91.2, "battery_cycle_count": 120, "on_ac": true, "network_kind": "wifi",
		"gateway_subnet": "10.20.30.0/24", "wifi_signal_pct": 72.0, "wifi_rssi_dbm": -58.0, "gateway_rtt_ms": 4.5,
		"gateway_loss_pct": 33.3, "dns_ok": false, "os_build": "testos 1.0", "crashes": 2, "hangs": 1, "boot_ms": 41000.0, "logon_ms": 9000.0,
	} {
		if r[k] != want {
			t.Errorf("%s = %#v (%T), want %#v", k, r[k], r[k], want)
		}
	}
	apps, _ := r["crash_apps"].([]map[string]interface{})
	if len(apps) != 2 || apps[0]["app"] != "outlook.exe" || apps[0]["crashes"] != 1 || apps[0]["hangs"] != 1 {
		t.Fatalf("crash_apps %v", r["crash_apps"])
	}
	if r["cpu_avg_pct"] == nil || r["samples"].(int) < 2 {
		t.Fatalf("cpu/samples %v", r)
	}
	// The boot is reported once: not in the next sample, and not after a
	// restart (the state file remembers it).
	if _, again := evs[1].Raw["boot_ms"]; again {
		t.Fatal("boot reported twice")
	}
	raw, err := os.ReadFile(filepath.Join(rt.Dir, stateFile))
	if err != nil || !strings.Contains(string(raw), "boot-1") {
		t.Fatalf("state file: %s %v", raw, err)
	}
	if h := m.Health(); h.State != module.Healthy {
		t.Fatalf("health %+v", h)
	}
	rt2 := &moduletest.Runtime{Dir: rt.Dir}
	start(t, rt2, &fakeCollector{boot: fc.boot, hasBoot: true}, `{"enabled":true}`, fastIntervals)
	for _, e := range waitEvents(t, rt2, events.ExperienceSample, 1) {
		if _, again := e.Raw["boot_ms"]; again {
			t.Fatal("boot reported again after a restart")
		}
	}
}

func TestBudgetSkipsWork(t *testing.T) {
	rt := &moduletest.Runtime{Dir: t.TempDir(), Deny: true}
	fc := &fakeCollector{}
	srv, p := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) { t.Error("probe ran over budget") })
	m := New()
	m.testProber = p
	m.NewCollector = func() collector { return fc }
	if err := m.ApplyPolicy(json.RawMessage(`{"enabled":true,"targets":[{"id":"a","url":"` + srv.URL + `"}]}`)); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	fastIntervals(&m.cfg)
	m.mu.Unlock()
	rt.Module = "experience"
	_ = m.Start(context.Background(), rt)
	defer m.Stop(context.Background())
	ev := waitEvents(t, rt, events.ExperienceSample, 1)[0]
	if fc.called("cpu") != 0 || fc.called("network") != 0 || ev.Raw["samples"] != 0 || ev.Raw["skipped_budget"] == nil {
		t.Fatalf("over budget: cpu reads %d, network %d, raw %v", fc.called("cpu"), fc.called("network"), ev.Raw)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(waitEvents(t, rt, events.ExperienceSample, 1)); n == 0 {
		t.Fatal("no sample")
	}
	for _, e := range rt.Events() {
		if e.Type == events.ExperienceProbe {
			t.Fatal("probe round emitted over budget")
		}
	}
	if !strings.Contains(m.Health().Detail, "skipped for the resource budget") {
		t.Fatalf("health %+v", m.Health())
	}
}

func TestProbeRoundOnPolicyChange(t *testing.T) {
	var hits sync.Map
	srv, p := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Store(r.URL.Path, true)
		if r.URL.Path == "/down" {
			w.WriteHeader(503)
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	rt := &moduletest.Runtime{Dir: t.TempDir()}
	m := New()
	m.testProber = p
	m.NewCollector = func() collector { return &fakeCollector{} }
	rt.Module = "experience"
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	sec := `{"enabled":true,"report_interval":"60m","probe_interval":"60m","targets":[` +
		`{"id":"up","url":"` + srv.URL + `/up?k=v"},{"id":"down","url":"` + srv.URL + `/down"}]}`
	if err := m.ApplyPolicy(json.RawMessage(sec)); err != nil {
		t.Fatal(err)
	}
	ev := waitEvents(t, rt, events.ExperienceProbe, 1)[0]
	results, _ := ev.Raw["results"].([]map[string]interface{})
	if len(results) != 2 || ev.Raw["ok"] != 1 || ev.Raw["targets"] != 2 {
		t.Fatalf("round %v", ev.Raw)
	}
	byID := map[string]map[string]interface{}{}
	for _, r := range results {
		byID[r["target_id"].(string)] = r
	}
	if byID["up"]["ok"] != true || byID["up"]["status"] != 200 || byID["down"]["error"] != errStatus || byID["down"]["status"] != 503 {
		t.Fatalf("results %v", results)
	}
	// The same section again: no new round. Different targets: a round at once.
	_ = m.ApplyPolicy(json.RawMessage(sec))
	time.Sleep(150 * time.Millisecond)
	if n := len(waitEvents(t, rt, events.ExperienceProbe, 1)); n != 1 {
		t.Fatalf("an unchanged section ran %d rounds", n)
	}
	sec2 := strings.Replace(sec, `/down"}`, `/down2"}`, 1)
	_ = m.ApplyPolicy(json.RawMessage(sec2))
	waitEvents(t, rt, events.ExperienceProbe, 2)
	if _, ok := hits.Load("/down2"); !ok {
		t.Fatal("changed target not probed")
	}
	if len(rt.Invalid()) > 0 {
		t.Fatalf("invalid: %v", rt.Invalid())
	}
	// An invalid section is refused and the previous one stays.
	if err := m.ApplyPolicy(json.RawMessage(`{"enabled":true,"targets":[{"id":"x","url":"http://plain.example/"}]}`)); err == nil {
		t.Fatal("http target accepted")
	}
	if got := m.settings().targets; len(got) != 2 {
		t.Fatalf("previous settings lost: %d targets", len(got))
	}
}

// Privacy (EXPERIENCE.md section 1): every key an experience event can
// carry is on this list, which mirrors the document. A new key needs the
// document (and the works-council review) first.
var documentedSampleKeys = []string{
	"battery_charge_pct", "battery_cycle_count", "battery_health_pct", "battery_present", "boot_at", "boot_ms",
	"cpu_avg_pct", "cpu_max_pct", "cpu_source", "crash_apps", "crashes", "disk_free_mb", "disk_queue_avg", "disk_queue_max",
	"disk_used_pct", "dns_ms", "dns_ok", "gateway_loss_pct", "gateway_rtt_ms", "gateway_subnet", "hangs", "link_mbps",
	"logon_ms", "mem_avg_pct", "mem_max_pct", "mem_total_mb", "network_kind", "on_ac", "os_build", "platform",
	"post_boot_ms", "samples", "skipped_budget", "unavailable", "wifi_rssi_dbm", "wifi_signal_pct", "window_end", "window_start",
}
var documentedProbeKeys = []string{"duration_ms", "ok", "results", "round_id", "skipped_budget", "started_at", "targets"}
var documentedResultKeys = []string{"bytes", "connect_ms", "dns_ms", "error", "host", "ok", "slow", "status", "target_id", "tls_ms", "total_ms", "ttfb_ms", "via"}

func keysOf(m map[string]interface{}) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func subset(t *testing.T, what string, got []string, allowed []string) {
	t.Helper()
	ok := map[string]bool{}
	for _, k := range allowed {
		ok[k] = true
	}
	for _, k := range got {
		if !ok[k] {
			t.Errorf("%s carries undocumented key %q", what, k)
		}
	}
}

func TestOnlyDocumentedKeysLeaveTheDevice(t *testing.T) {
	w := newWindow(time.Now())
	w.end = time.Now()
	w.samples = 1
	w.addCPU(10, "x")
	w.addMem(50, 100)
	w.diskUsed, w.diskFree, w.hasDisk = 1, 2, true
	w.addQueue(1)
	w.battery = batteryInfo{ChargePct: 1, HasCharge: true, HealthPct: 1, HasHealth: true, CycleCount: 1, HasCycles: true, HasACState: true}
	w.hasBattery = true
	w.boot = &bootInfo{BootMs: 1, HasLogon: true, HasPost: true}
	w.crashes.add(crashRecord{App: "/home/alice/secret-project/tool"})
	w.addNet(netInfo{Kind: "wifi", Gateway: net.IPv4(192, 168, 1, 1), HasSignal: true, HasRSSI: true, HasLink: true, Unavailable: []string{"link_mbps"}})
	w.gwN, w.lossN, w.dnsN, w.budgetSkips = 1, 1, 1, 1
	raw := w.raw("linux", "x")
	subset(t, "experience_sample", keysOf(raw), documentedSampleKeys)
	if apps := raw["crash_apps"].([]map[string]interface{}); apps[0]["app"] != "tool" {
		t.Fatalf("crash app kept a path: %v", apps)
	}
	b, _ := json.Marshal(raw)
	if strings.Contains(string(b), "alice") || strings.Contains(string(b), "secret-project") {
		t.Fatalf("path leaked: %s", b)
	}
	res := probeResult{TargetID: "a", Host: "h", Via: viaDirect, DNSMs: 1, ConnectMs: 1, TLSMs: 1, TTFBMs: 1, Error: errOther}.raw()
	subset(t, "probe result", keysOf(res), documentedResultKeys)
	subset(t, "experience_probe", []string{"round_id", "started_at", "duration_ms", "targets", "ok", "results", "skipped_budget"}, documentedProbeKeys)
	doc, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "docs", "agent", "EXPERIENCE.md"))
	if err != nil {
		t.Skip("EXPERIENCE.md not found")
	}
	for _, k := range append(append(append([]string{}, documentedSampleKeys...), documentedProbeKeys...), documentedResultKeys...) {
		if k == "skipped_budget" || k == "round_id" || k == "started_at" || k == "duration_ms" || k == "targets" || k == "results" {
			continue // envelope keys, listed in CONTRACTS.md
		}
		if !strings.Contains(string(doc), "`"+k+"`") {
			t.Errorf("EXPERIENCE.md does not document %s", k)
		}
	}
}
