//go:build windows

package telemetry

import (
	"context"
	"fmt"
	"io"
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

// TestHelperSleep is not a real test: it is the body of the child process
// TestSensorLive starts (a copy of this test binary under a unique name).
func TestHelperSleep(t *testing.T) {
	if os.Getenv("SECURITYIQ_TEST_HELPER") != "sleep" {
		t.Skip("helper process body; runs only as a child of another test")
	}
	time.Sleep(60 * time.Second)
	os.Exit(0)
}

// startHelper copies this test binary to a unique name and starts it; it
// is killed when the test ends. Using our own uniquely named child (not
// ping.exe) means no other test or tool on the machine can interfere.
func startHelper(t *testing.T) (*exec.Cmd, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("siqtel-%d-%d.exe", os.Getpid(), time.Now().UnixNano()%1_000_000_000)
	dst := filepath.Join(t.TempDir(), name)
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	_, cpErr := io.Copy(out, in)
	if err := out.Close(); err != nil || cpErr != nil {
		t.Fatal(err, cpErr)
	}
	cmd := exec.Command(dst, "-test.run=^TestHelperSleep$")
	cmd.Env = append(os.Environ(), "SECURITYIQ_TEST_HELPER=sleep")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	})
	return cmd, name
}

// useTestSession gives the test its own ETW session name, so an agent
// running on the same machine keeps its session.
func useTestSession(t *testing.T) {
	old := etwSessionName
	etwSessionName = "SecurityIQ-Telemetry-Test"
	t.Cleanup(func() { etwSessionName = old })
}

// TestSensorLive runs the real sensor (ETW when elevated, polling
// otherwise) and checks that a child process start is observed.
func TestSensorLive(t *testing.T) {
	if testing.Short() {
		t.Skip("live sensor test")
	}
	useTestSession(t)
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
	cmd, name := startHelper(t)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range rt.Events() {
			if e.Type == events.ProcessStart && e.Process != nil && strings.EqualFold(e.Process.Name, name) {
				if e.Process.PID != int64(cmd.Process.Pid) {
					t.Fatalf("pid %d, want %d", e.Process.PID, cmd.Process.Pid)
				}
				if len(rt.Invalid()) != 0 {
					t.Fatalf("invalid events: %v", rt.Invalid())
				}
				t.Logf("observed %+v via %s; health %+v", e.Process, e.Raw["sensor"], m.Health())
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("%s start not observed; health %+v", name, m.Health())
}

var _ module.Module = (*Module)(nil)
