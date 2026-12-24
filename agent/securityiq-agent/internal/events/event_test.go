package events

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func valid() Event {
	now := time.Now().UTC()
	return Event{
		ID: NewID(now), Type: ProcessStart, Severity: SevInfo, OccurredAt: now,
		DeviceID: "DEV-AAAA", Module: "telemetry",
		Process: &Process{PID: 100, Name: "cmd.exe"},
	}
}

func TestValidEventPasses(t *testing.T) {
	e := valid()
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := map[string]func(*Event){
		"unknown type":              func(e *Event) { e.Type = "proc_start" },
		"bad severity":              func(e *Event) { e.Severity = "urgent" },
		"no device":                 func(e *Event) { e.DeviceID = "" },
		"no module":                 func(e *Event) { e.Module = "" },
		"no time":                   func(e *Event) { e.OccurredAt = time.Time{} },
		"process missing":           func(e *Event) { e.Process = nil },
		"upper-case hash":           func(e *Event) { e.Process.SHA256 = strings.Repeat("A", 64) },
		"bad technique":             func(e *Event) { e.Rule = &Rule{MitreTechnique: "1059"} },
		"response, no cmd":          func(e *Event) { e.Type = ResponseAction },
		"file without path":         func(e *Event) { e.Type = FileCreate; e.File = &File{} },
		"automatic, not a response": func(e *Event) { e.Automatic = true; e.CommandID = "auto-q1" },
		"automatic, no auto id": func(e *Event) {
			e.Type, e.Automatic, e.CommandID = ResponseAction, true, "cmd-1"
		},
		"automatic, bare prefix": func(e *Event) {
			e.Type, e.Automatic, e.CommandID = ResponseAction, true, AutoCommandPrefix
		},
		"auto id without automatic":     func(e *Event) { e.Type, e.CommandID = ResponseAction, "auto-q1" },
		"access_connection, no network": func(e *Event) { e.Type = AccessConnection },
		"web_block, no network":         func(e *Event) { e.Type = WebBlock },
		"config_change, no rule":        func(e *Event) { e.Type, e.Rule = ConfigChange, nil },
		"config_drift, empty rule id":   func(e *Event) { e.Type, e.Rule = ConfigDrift, &Rule{} },
		"device_blocked, no device":     func(e *Event) { e.Type = DeviceBlocked },
		"device_disconnect, no device":  func(e *Event) { e.Type = DeviceDisconnect },
		"device, bad vendor":            func(e *Event) { e.Type, e.Device = DeviceConnect, &Device{VendorID: "0781X", Class: "hid", Bus: "usb"} },
		"device, upper-case product":    func(e *Event) { e.Type, e.Device = DeviceConnect, &Device{ProductID: "55AB", Class: "hid", Bus: "usb"} },
		"device, unknown class":         func(e *Event) { e.Type, e.Device = DeviceBlocked, &Device{Class: "usb_stick", Bus: "usb"} },
		"device, unknown bus":           func(e *Event) { e.Type, e.Device = DeviceBlocked, &Device{Class: "mass_storage", Bus: "firewire"} },
		"firewall_block, no network":    func(e *Event) { e.Type = FirewallBlock },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			e := valid()
			mutate(&e)
			if err := e.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

// The server's security_event columns that agent telemetry must be able to
// fill. If one of these JSON keys disappears, the server mapping breaks.
func TestJSONKeysMatchServerColumns(t *testing.T) {
	e := valid()
	e.Hostname, e.User = "h", "u"
	e.Process.Path, e.Process.CmdLine = "/bin/x", "x -y"
	e.Network = &Network{SrcIP: "10.0.0.1", SrcPort: 1, DstIP: "10.0.0.2", DstPort: 2}
	e.File = &File{Path: "/tmp/x", SHA256: strings.Repeat("a", 64)}
	e.Registry = &Registry{Key: "HKLM\\x", Value: "v"}
	e.Rule = &Rule{ID: "r", Description: "d", MitreTechnique: "T1059", MitreTactic: "execution"}
	e.ResponseStatus = RespBlocked
	raw, _ := json.Marshal(e)
	s := string(raw)
	for _, col := range []string{
		"event_key", "event_type", "severity", "occurred_at", "device_id", "hostname", "user_name",
		"source_ip", "destination_ip", "source_port", "destination_port",
		"process_name", "process_path", "command_line", "file_path", "file_hash",
		"rule_id", "rule_description", "mitre_technique", "mitre_tactic",
		"registry_key", "registry_value", "response_status",
	} {
		if !strings.Contains(s, `"`+col+`"`) {
			t.Errorf("JSON is missing server column %q", col)
		}
	}
}

// An automatic response_action (decision 10) validates and carries the
// top-level automatic key.
func TestAutomaticResponseAction(t *testing.T) {
	e := valid()
	e.Type, e.Severity, e.Process = ResponseAction, SevHigh, nil
	e.Automatic, e.CommandID, e.ResponseStatus = true, AutoCommandPrefix+"q0123", RespQuarantined
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(e)
	if !strings.Contains(string(raw), `"automatic":true`) {
		t.Fatalf("json = %s", raw)
	}
	e.Automatic = false
	e.CommandID = "cmd-1"
	raw, _ = json.Marshal(e)
	if strings.Contains(string(raw), `"automatic"`) {
		t.Fatalf("automatic must be omitted when false: %s", raw)
	}
}

func TestIDsAreSortableAndUnique(t *testing.T) {
	a := NewID(time.Unix(1, 0))
	b := NewID(time.Unix(2, 0))
	if !(a < b) {
		t.Fatalf("ids not time-sortable: %s >= %s", a, b)
	}
	if NewID(time.Unix(1, 0)) == a {
		t.Fatal("ids collide for the same instant")
	}
}

// Decision 14: the private-access and web-filter types need a network payload.
func TestAccessAndWebBlockTypes(t *testing.T) {
	for _, typ := range []Type{AccessConnection, WebBlock} {
		e := valid()
		e.Type, e.Process = typ, nil
		e.Network = &Network{Protocol: "tcp", Domain: "wiki.corp.test", DstPort: 443}
		if err := e.Validate(); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
}

// Batch F2: firewall_block needs a network payload; firewall_status does not.
func TestFirewallTypes(t *testing.T) {
	e := valid()
	e.Type, e.Process = FirewallBlock, nil
	e.Network = &Network{Protocol: "tcp", Direction: "inbound", SrcIP: "10.0.0.9", DstPort: 445}
	if err := e.Validate(); err != nil {
		t.Errorf("firewall_block: %v", err)
	}
	s := valid()
	s.Type, s.Process = FirewallStatus, nil
	s.Raw = map[string]interface{}{"state": "applied"}
	if err := s.Validate(); err != nil {
		t.Errorf("firewall_status: %v", err)
	}
}

// Decision 14 batch F1: device control events carry a validated device.
func TestDeviceTypes(t *testing.T) {
	d := &Device{VendorID: "0781", ProductID: "5581", Serial: "4C530001", Class: "mass_storage", Bus: "usb", Name: "Ultra"}
	for _, typ := range []Type{DeviceConnect, DeviceBlocked, DeviceDisconnect} {
		e := valid()
		e.Type, e.Process, e.Device = typ, nil, d
		if err := e.Validate(); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
	// A macOS mount event from telemetry has no device payload: still valid.
	e := valid()
	e.Type, e.Device = DeviceConnect, nil
	if err := e.Validate(); err != nil {
		t.Errorf("device_connect without device: %v", err)
	}
}

// Batch D2: remote-assistance events must name their START command.
func TestAssistSessionTypes(t *testing.T) {
	for _, typ := range []Type{AssistSessionConsent, AssistSessionStart, AssistSessionEnd} {
		e := valid()
		e.Type, e.Process, e.CommandID = typ, nil, "5f0c8e7a-1b2c-4d3e-8f90-123456789abc"
		e.Raw = map[string]interface{}{"session_id": "s1", "outcome": "accepted"}
		if err := e.Validate(); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
		e.CommandID = ""
		if e.Validate() == nil {
			t.Errorf("%s without command_id accepted", typ)
		}
		e.CommandID = AutoCommandPrefix + "x"
		if e.Validate() == nil {
			t.Errorf("%s with an automatic command id accepted", typ)
		}
	}
}

// The schema version is the one CONTRACTS.md states (2.12.0: bitlocker_status
// and bitlocker_escrow, after 2.11.0's app_control_* and 2.10.0's dlp_match).
func TestSchemaVersionDocumented(t *testing.T) {
	if SchemaVersion != "2.12.0" {
		t.Fatalf("SchemaVersion %s: update this test, CONTRACTS.md and the server's EVENT_SCHEMA_VERSION together", SchemaVersion)
	}
	for _, typ := range []Type{InventorySnapshot, AccessConnection, WebBlock, DeviceDisconnect, ConfigChange, ConfigDrift, FirewallBlock, FirewallStatus,
		ExperienceSample, ExperienceProbe, AssistSessionConsent, AssistSessionStart, AssistSessionEnd, ContainerInventory, DLPMatch, AppControlEvent, AppControlStatus, BitLockerStatus, BitLockerEscrow} {
		if !Known(typ) {
			t.Errorf("%s is not a known type", typ)
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "agent", "CONTRACTS.md"))
	if err != nil {
		t.Skip("CONTRACTS.md not found")
	}
	if !strings.Contains(string(raw), "Version: event schema "+SchemaVersion) {
		t.Errorf("CONTRACTS.md does not state event schema %s", SchemaVersion)
	}
}

// Batch F3: configuration enforcement events name the posture check.
func TestConfigEventTypes(t *testing.T) {
	for _, typ := range []Type{ConfigChange, ConfigDrift} {
		e := valid()
		e.Type, e.Process = typ, nil
		e.Rule = &Rule{ID: "EP-CFG-L-SYSCTL-SR"}
		e.Raw = map[string]interface{}{"remediation_id": "linux.sysctl.send_redirects", "outcome": "applied", "post_check": "pass"}
		if err := e.Validate(); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
}

// Batch D1: experience events carry their aggregates in raw_event only.
func TestExperienceTypes(t *testing.T) {
	for _, typ := range []Type{ExperienceSample, ExperienceProbe} {
		e := valid()
		e.Type, e.Process, e.Severity = typ, nil, SevInfo
		e.Raw = map[string]interface{}{"window_start": "2026-12-15T10:00:00Z", "samples": 5}
		if err := e.Validate(); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
}

// Decision 15: dlp_match names the inspected file; raw_event has counts only.
func TestDLPMatchType(t *testing.T) {
	e := valid()
	e.Type, e.Process = DLPMatch, nil
	if err := e.Validate(); err == nil {
		t.Fatal("dlp_match without file accepted")
	}
	e.File = &File{Path: "/media/usb/report.csv", Size: 1200}
	e.Raw = map[string]interface{}{"channel": "removable", "detectors": map[string]int{"card_number": 3}, "action": "audit"}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Decision 17 (SME EPP-01): app_control_event names the program App Control
// blocked or would have blocked; app_control_status needs no payload.
func TestAppControlTypes(t *testing.T) {
	e := valid()
	e.Type, e.Process = AppControlEvent, nil
	if err := e.Validate(); err == nil {
		t.Fatal("app_control_event without file accepted")
	}
	e.File = &File{Path: `C:\Users\a\Downloads\tool.exe`}
	e.ResponseStatus = RespBlocked
	e.Raw = map[string]interface{}{"event_id": 3077, "mode": "enforce", "sha256_authenticode": strings.Repeat("ab", 32)}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	s := valid()
	s.Type, s.Process = AppControlStatus, nil
	s.Raw = map[string]interface{}{"state": "applied", "mode": "audit"}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Decision 17 (SME MGT-02.1): bitlocker_status names its volume;
// bitlocker_escrow its command and protector; neither may carry anything
// shaped like a recovery password, anywhere in raw_event.
func TestBitLockerTypes(t *testing.T) {
	s := valid()
	s.Type, s.Process, s.Module = BitLockerStatus, nil, "bitlocker"
	if s.Validate() == nil {
		t.Fatal("bitlocker_status without volume accepted")
	}
	s.Raw = map[string]interface{}{"volume": "C:", "protection": "on",
		"protectors": []interface{}{map[string]interface{}{"id": "{6F1D2C3B-0000-4000-8000-00000000000A}", "type": "recovery_password"}}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	pw := "123456-234567-345678-456789-567890-678901-789012-890123"
	for _, raw := range []map[string]interface{}{
		{"volume": "C:", "note": pw},
		{"volume": "C:", "protectors": []interface{}{map[string]interface{}{"password": strings.ReplaceAll(pw, "-", "")}}},
		{"volume": "C:", pw: true},
		{"volume": "c:"},
	} {
		s.Raw = raw
		if s.Validate() == nil {
			t.Errorf("bitlocker_status accepted %v", raw)
		}
	}
	e := valid()
	e.Type, e.Process, e.Module = BitLockerEscrow, nil, "bitlocker"
	e.Raw = map[string]interface{}{"volume": "C:", "protector_id": "{6F1D2C3B-0000-4000-8000-00000000000A}", "outcome": "escrowed"}
	if e.Validate() == nil {
		t.Fatal("bitlocker_escrow without command_id accepted")
	}
	e.CommandID = "cmd-1"
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	e.Raw["protector_id"] = "not-a-guid"
	if e.Validate() == nil {
		t.Fatal("bad protector id accepted")
	}
}
