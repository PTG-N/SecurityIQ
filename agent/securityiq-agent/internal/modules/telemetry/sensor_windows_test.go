//go:build windows

package telemetry

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/sensors/etw"
)

func validate(t *testing.T, e events.Event) {
	t.Helper()
	e.ID, e.DeviceID, e.Module, e.Severity = "x", "d", "telemetry", events.SevInfo
	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now()
	}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestMapNetwork(t *testing.T) {
	r := &etw.Record{Provider: etw.KernelNetworkGUID, EventID: etw.EvTCPConnectV4, Time: time.Now(),
		Props: map[string]interface{}{"PID": uint64(42), "saddr": netip.MustParseAddr("10.0.0.5"),
			"daddr": netip.MustParseAddr("93.184.216.34"), "sport": 50000, "dport": 443}}
	e, ok := mapNetwork(r)
	if !ok || e.Network.DstIP != "93.184.216.34" || e.Network.DstPort != 443 || e.Network.Direction != "outbound" || e.Process.PID != 42 {
		t.Fatalf("%+v %+v", e, e.Network)
	}
	validate(t, e)
	r.EventID = etw.EvTCPAcceptV4
	e, _ = mapNetwork(r)
	if e.Network.SrcIP != "93.184.216.34" || e.Network.DstPort != 50000 || e.Network.Direction != "inbound" {
		t.Fatalf("%+v", e.Network)
	}
}

func TestMapFileRegistryDNS(t *testing.T) {
	dev := func(p string) string { return mapDevicePathForTest(p) }
	e, ok := mapFile(&etw.Record{EventID: etw.EvFileCreateNewFile, Props: map[string]interface{}{"FileName": `\Device\HarddiskVolume3\x.txt`}}, dev)
	if !ok || e.Type != events.FileCreate || e.File.Path != `C:\x.txt` {
		t.Fatalf("%+v", e.File)
	}
	validate(t, e)
	if _, ok := mapFile(&etw.Record{EventID: etw.EvFileDeletePath, Props: map[string]interface{}{}}, dev); ok {
		t.Fatal("empty path mapped")
	}
	e, ok = mapRegistry(&etw.Record{EventID: etw.EvRegSetValueKey, Props: map[string]interface{}{
		"KeyName": `\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, "ValueName": "evil"}})
	if !ok || e.Type != events.RegistrySet || e.Registry.Key != `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` || e.Registry.Value != "evil" {
		t.Fatalf("%+v", e.Registry)
	}
	validate(t, e)
	e, ok = mapDNS(&etw.Record{EventID: etw.EvDNSQueryCompleted, Props: map[string]interface{}{"QueryName": "example.com"}})
	if !ok || e.Network.Domain != "example.com" {
		t.Fatalf("%+v", e)
	}
	validate(t, e)
}

func mapDevicePathForTest(p string) string {
	const dev = `\Device\HarddiskVolume3`
	if len(p) > len(dev) && p[:len(dev)] == dev {
		return "C:" + p[len(dev):]
	}
	return p
}

func TestProvidersFollowPolicy(t *testing.T) {
	cfg := DefaultConfig()
	ps := providers(cfg)
	if ps[0].GUID != etw.KernelProcessGUID || !ps[0].Required {
		t.Fatal("Kernel-Process must be first and required")
	}
	for _, p := range ps {
		if p.GUID == etw.KernelRegistryGUID {
			t.Fatal("registry enabled by default")
		}
	}
	cfg.EventTypes = []events.Type{events.ProcessStart}
	if len(providers(cfg)) != 1 {
		t.Fatal("unwanted providers enabled")
	}
}

// TestSensorLive runs the real sensor (ETW when elevated, polling
// otherwise) and checks that a child process start is observed.
func TestSensorLive(t *testing.T) {
	if testing.Short() {
		t.Skip("live sensor test")
	}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := New()
	if err := m.ApplyPolicy([]byte(`{"poll_interval_seconds":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	time.Sleep(3 * time.Second)
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "PING.EXE"), "-n", "3", "127.0.0.1")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range rt.Events() {
			if e.Type == events.ProcessStart && e.Process != nil && strings.EqualFold(e.Process.Name, "ping.exe") {
				if len(rt.Invalid()) != 0 {
					t.Fatalf("invalid events: %v", rt.Invalid())
				}
				t.Logf("observed %+v via %s; health %+v", e.Process, e.Raw["sensor"], m.Health())
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("ping.exe start not observed; health %+v", m.Health())
}

var _ module.Module = (*Module)(nil)
