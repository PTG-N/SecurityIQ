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
		"KeyName": `\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, "ValueName": "evil"}}, nil)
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

// TestSensorFileAndRegistryTracking feeds synthetic ETW records through
// the sensor: rename gets its old path, writes become one file_modify, and
// registry values resolve to the full key path through KeyObject tracking.
func TestSensorFileAndRegistryTracking(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EventTypes = append(cfg.EventTypes, events.FileModify, events.RegistrySet)
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	sn, _ := newWindowsSensor(rt, cfg)
	s := sn.(*winSensor)
	var got []events.Event
	emit := func(e events.Event) { got = append(got, e) }
	now := time.Now()
	rec := func(p etw.GUID, id uint16, props map[string]interface{}) *etw.Record {
		return &etw.Record{Provider: p, EventID: id, PID: 4242, Time: now, Props: props}
	}
	s.handle(rec(etw.KernelFileGUID, etw.EvFileNameCreate, map[string]interface{}{"FileKey": uint64(0xF1), "FileName": `C:\data\a.txt`}), emit)
	s.handle(rec(etw.KernelFileGUID, etw.EvFileRenamePath, map[string]interface{}{"FileKey": uint64(0xF1), "FilePath": `C:\data\a.txt.enc`}), emit)
	s.handle(rec(etw.KernelFileGUID, etw.EvFileWrite, map[string]interface{}{"FileKey": uint64(0xF1)}), emit)
	s.handle(rec(etw.KernelFileGUID, etw.EvFileWrite, map[string]interface{}{"FileKey": uint64(0xF1)}), emit)
	s.handle(rec(etw.KernelFileGUID, etw.EvFileWrite, map[string]interface{}{"FileKey": uint64(0xF2)}), emit)
	s.handle(rec(etw.KernelRegistryGUID, etw.EvRegOpenKey, map[string]interface{}{"KeyObject": uint64(0xA), "Status": uint64(0),
		"RelativeName": `\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`}), emit)
	s.handle(rec(etw.KernelRegistryGUID, etw.EvRegSetValueKey, map[string]interface{}{"KeyObject": uint64(0xA), "KeyName": "Run", "ValueName": "evil"}), emit)
	if len(got) != 3 {
		t.Fatalf("%d events: %+v", len(got), got)
	}
	if got[0].Type != events.FileRename || got[0].File.Path != `C:\data\a.txt.enc` || got[0].File.OldPath != `C:\data\a.txt` {
		t.Fatalf("rename %+v", got[0].File)
	}
	if got[1].Type != events.FileModify || got[1].File.Path != `C:\data\a.txt.enc` {
		t.Fatalf("modify %+v", got[1].File)
	}
	if got[2].Type != events.RegistrySet || got[2].Registry.Key != `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` || got[2].Raw["key_resolved"] != true {
		t.Fatalf("registry %+v %v", got[2].Registry, got[2].Raw)
	}
	for _, e := range got {
		validate(t, e)
	}
	l := sessionEvent(events.Logon, etw.WTSSession{ID: 2, Station: "RDP-Tcp#1", User: "bob", Domain: "CORP", Client: "10.0.0.9"}, now)
	if l.User != `CORP\bob` || l.Raw["logon_type"] != "remote" || l.Network.SrcIP != "10.0.0.9" {
		t.Fatalf("%+v", l)
	}
	validate(t, l)
}

// TestAuxSourcesLive reads the real listener table and session list: both
// are read-only and work unelevated.
func TestAuxSourcesLive(t *testing.T) {
	ls, err := etw.Listeners()
	if err != nil {
		t.Fatal(err)
	}
	ss, err := etw.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	users := 0
	for _, s := range ss {
		if s.User != "" {
			users++
		}
	}
	t.Logf("%d listening/bound sockets, %d sessions (%d with a user)", len(ls), len(ss), users)
	if users == 0 && os.Getenv("CI") == "" {
		t.Error("no session with a user found on an interactive PC")
	}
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
	ps := providers(cfg, nil, nil)
	if ps[0].GUID != etw.KernelProcessGUID || !ps[0].Required {
		t.Fatal("Kernel-Process must be first and required")
	}
	for _, p := range ps {
		if p.GUID == etw.KernelRegistryGUID {
			t.Fatal("registry enabled by default")
		}
	}
	cfg.EventTypes = []events.Type{events.ProcessStart}
	if len(providers(cfg, nil, nil)) != 1 {
		t.Fatal("unwanted providers enabled")
	}
}

// TestProviderGatesShedUnderBudget: every Kernel-File event ID is gated
// before TDH, the gates allow at most a tenth of their cap while the
// runtime's budget is denied, process start/stop are never gated, and
// what is gated is counted as shed before decode.
func TestProviderGatesShedUnderBudget(t *testing.T) {
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name, Deny: true}
	cfg := DefaultConfig()
	cfg.EventTypes = append(cfg.EventTypes, events.ImageLoad, events.FileModify, events.RegistrySet)
	shed := newShedCounter()
	ps := providers(cfg, func() bool { return rt.Budget().Allow() }, shed)
	byGUID := map[etw.GUID]etw.Provider{}
	for _, p := range ps {
		byGUID[p.GUID] = p
	}
	file := byGUID[etw.KernelFileGUID]
	if file.Gate == nil {
		t.Fatal("Kernel-File has no decode gate")
	}
	// Create, delete and rename share one gate. The second may roll over
	// during the loop, so allow two windows.
	ids := []uint16{etw.EvFileCreateNewFile, etw.EvFileDeletePath, etw.EvFileRenamePath}
	allowed := 0
	for i := 0; i < 30000; i++ {
		if file.Gate(ids[i%3]) {
			allowed++
		}
	}
	if max := 2 * maxFilePathDecodes / pressureDivisor; allowed == 0 || allowed > max {
		t.Fatalf("file path gate allowed %d under budget pressure, want 1..%d", allowed, max)
	}
	snap := shed.snapshot()
	got := snap[events.FileCreate].Decode + snap[events.FileDelete].Decode + snap[events.FileRename].Decode
	if got != uint64(30000-allowed) || snap[events.FileDelete].Decode == 0 {
		t.Fatalf("shed before decode = %v, want %d in all", snap, 30000-allowed)
	}
	proc := byGUID[etw.KernelProcessGUID]
	for i := 0; i < 10000; i++ {
		if !proc.Gate(etw.EvProcessStart) || !proc.Gate(etw.EvProcessStop) {
			t.Fatal("process start/stop must never be gated")
		}
	}
	reg := byGUID[etw.KernelRegistryGUID]
	allowed = 0
	for i := 0; i < 10000; i++ {
		if reg.Gate(etw.EvRegSetValueKey) {
			allowed++
		}
	}
	if max := 2 * maxRegChangeDecodes / pressureDivisor; allowed == 0 || allowed > max {
		t.Fatalf("registry gate allowed %d under budget pressure, want 1..%d", allowed, max)
	}
}

// TestHelperSleep is not a real test: it is the body of the child process
// TestSensorLive starts (a copy of this test binary under a unique name).
func TestHelperSleep(t *testing.T) {
	switch os.Getenv("SECURITYIQ_TEST_HELPER") {
	case "sleep":
		time.Sleep(60 * time.Second)
		os.Exit(0)
	case "fileops":
		// Create, write (twice), rename and delete files in the given
		// directory, from a process other than the sensor's own.
		dir := os.Getenv("SECURITYIQ_TEST_DIR")
		a, b := filepath.Join(dir, "probe.txt"), filepath.Join(dir, "probe-renamed.txt")
		_ = os.WriteFile(a, []byte("one"), 0o644)
		time.Sleep(300 * time.Millisecond)
		if f, err := os.OpenFile(a, os.O_WRONLY|os.O_APPEND, 0); err == nil {
			_, _ = f.WriteString("two")
			_ = f.Sync()
			_ = f.Close()
		}
		time.Sleep(300 * time.Millisecond)
		_ = os.Rename(a, b)
		time.Sleep(300 * time.Millisecond)
		_ = os.Remove(b)
		os.Exit(0)
	}
	t.Skip("helper process body; runs only as a child of another test")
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

// TestETWFileRegistryLive confirms, on a real machine, the Kernel-File and
// Kernel-Registry field names the sensor relies on. Opt-in: needs an
// ELEVATED PowerShell and SECURITYIQ_ETW_LIVE=1. It only touches a temp
// directory and the key HKCU\Software\SecurityIQ-Test (created and
// deleted with reg.exe), and uses its own ETW session name.
func TestETWFileRegistryLive(t *testing.T) {
	if os.Getenv("SECURITYIQ_ETW_LIVE") != "1" {
		t.Skip("set SECURITYIQ_ETW_LIVE=1 in an elevated PowerShell")
	}
	useTestSession(t)
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := New()
	if err := m.ApplyPolicy([]byte(`{"event_types":["process_start","file_create","file_modify","file_rename","file_delete","registry_set","registry_delete","network_listen","logon","logoff"],"rate_limit":{"events_per_second":5000,"burst":50000,"per_type_per_second":{"file_create":5000}}}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	time.Sleep(3 * time.Second)
	if h := m.Health(); strings.Contains(h.Detail, "ETW unavailable") {
		t.Skipf("ETW session not available (not elevated?): %s", h.Detail)
	}
	dir := t.TempDir()
	self, _ := os.Executable()
	helper := exec.Command(self, "-test.run=^TestHelperSleep$")
	helper.Env = append(os.Environ(), "SECURITYIQ_TEST_HELPER=fileops", "SECURITYIQ_TEST_DIR="+dir)
	if out, err := helper.CombinedOutput(); err != nil {
		t.Fatalf("file helper: %v %s", err, out)
	}
	reg := filepath.Join(os.Getenv("SystemRoot"), "System32", "reg.exe")
	const key = `HKCU\Software\SecurityIQ-Test`
	if out, err := exec.Command(reg, "add", key, "/v", "probe", "/d", "1", "/f").CombinedOutput(); err != nil {
		t.Fatalf("reg add: %v %s", err, out)
	}
	defer exec.Command(reg, "delete", key, "/f").Run()
	time.Sleep(5 * time.Second)

	var create, modify, rename, regset bool
	for _, e := range rt.Events() {
		switch {
		case e.File != nil && strings.Contains(strings.ToLower(e.File.Path), "probe"):
			t.Logf("%s path=%s old=%s by %s", e.Type, e.File.Path, e.File.OldPath, e.Process.Name)
			switch e.Type {
			case events.FileCreate:
				create = true
			case events.FileModify:
				modify = true
			case events.FileRename:
				rename = rename || strings.HasSuffix(strings.ToLower(e.File.OldPath), `\probe.txt`) &&
					strings.HasSuffix(strings.ToLower(e.File.Path), `\probe-renamed.txt`)
			}
		case e.Registry != nil && strings.Contains(e.Registry.Key, "SecurityIQ-Test"):
			t.Logf("%s key=%s value=%s resolved=%v", e.Type, e.Registry.Key, e.Registry.Value, e.Raw["key_resolved"])
			if e.Type == events.RegistrySet && strings.HasPrefix(e.Registry.Key, `HKU\`) && e.Registry.Value == "probe" {
				regset = true
			}
		}
	}
	t.Logf("health: %+v", m.Health())
	if len(rt.Invalid()) != 0 {
		t.Fatalf("invalid events: %v", rt.Invalid())
	}
	if !create || !modify || !rename || !regset {
		t.Fatalf("observed create=%v modify=%v rename-with-old-path=%v registry-full-path=%v; paste this output into the PR",
			create, modify, rename, regset)
	}
}

// TestSensorRegistryReorderedRecords feeds the recorded "reg add
// HKCU\Software\SecurityIQ-Test /v probe" sequence through handleRegistry
// with the set value delivered BEFORE the create and the base open (as a
// real-time session can deliver another CPU's buffer first): the event is
// held, then released with the full HKU path.
func TestSensorRegistryReorderedRecords(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EventTypes = append(cfg.EventTypes, events.RegistrySet)
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	sn, _ := newWindowsSensor(rt, cfg)
	s := sn.(*winSensor)
	now := time.Unix(5000, 0)
	s.keys.now = func() time.Time { return now } // the registry tick's clock
	var got []events.Event
	emit := func(e events.Event) { got = append(got, e) }
	rec := func(id uint16, props map[string]interface{}) *etw.Record {
		props["Status"] = uint64(0)
		return &etw.Record{Provider: etw.KernelRegistryGUID, EventID: id, PID: 4242, Time: now, Props: props}
	}
	s.handle(rec(etw.EvRegSetValueKey, map[string]interface{}{"KeyObject": uint64(testObj), "KeyName": "", "ValueName": "probe"}), emit)
	if len(got) != 0 {
		t.Fatalf("unresolved set value emitted at once: %+v", got)
	}
	s.handle(rec(etw.EvRegCreateKey, map[string]interface{}{"KeyObject": uint64(testObj), "BaseObject": uint64(hkcuObj),
		"BaseName": "", "RelativeName": `Software\SecurityIQ-Test`}), emit)
	s.handle(rec(etw.EvRegCloseKey, map[string]interface{}{"KeyObject": uint64(testObj), "KeyName": ""}), emit)
	s.handle(rec(etw.EvRegOpenKey, map[string]interface{}{"KeyObject": uint64(hkcuObj), "RelativeName": `\REGISTRY\USER\` + hkcuSID}), emit)
	for _, e := range s.keys.release(false) {
		emit(e)
	}
	want := `HKU\` + hkcuSID + `\Software\SecurityIQ-Test`
	if len(got) != 1 || got[0].Type != events.RegistrySet || got[0].Registry.Key != want ||
		got[0].Registry.Value != "probe" || got[0].Raw["key_resolved"] != true {
		t.Fatalf("got %+v", got)
	}
	validate(t, got[0])

	// The name never arrives: the event is held through keyHold (the
	// sensor's 500 ms registry tick) and then emitted once, named by its
	// KeyObject, unresolved.
	got = nil
	const lost = 0xffffa00000099999
	s.handle(rec(etw.EvRegSetValueKey, map[string]interface{}{"KeyObject": uint64(lost), "KeyName": "", "ValueName": "probe"}), emit)
	for i := 0; i < 5; i++ {
		now = now.Add(500 * time.Millisecond)
		for _, e := range s.keys.release(false) {
			emit(e)
		}
	}
	if len(got) != 0 {
		t.Fatalf("emitted before keyHold: %+v", got)
	}
	now = now.Add(500 * time.Millisecond)
	for _, e := range s.keys.release(false) {
		emit(e)
	}
	if len(got) != 1 || got[0].Registry.Key != unresolvedKey(lost) || got[0].Raw["key_resolved"] != false {
		t.Fatalf("never named: %+v", got)
	}
	validate(t, got[0])
}

var _ module.Module = (*Module)(nil)
