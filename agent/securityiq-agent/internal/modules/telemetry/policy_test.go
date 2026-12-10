package telemetry

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

func TestParseConfigDefaults(t *testing.T) {
	for _, in := range []string{"", "null", "  ", "{}"} {
		c, err := ParseConfig(json.RawMessage(in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if !c.Enabled || !c.Wants(events.ProcessStart) || c.Wants(events.ImageLoad) {
			t.Fatalf("%q: unexpected defaults %+v", in, c)
		}
	}
}

func TestParseConfigValues(t *testing.T) {
	c, err := ParseConfig(json.RawMessage(`{
		"enabled": true,
		"event_types": ["image_load","process_start","process_start","registry_set"],
		"exclude_process_names": ["backup.exe"],
		"hash_processes": false,
		"poll_interval_seconds": 5,
		"fim": {"paths": ["C:\\Windows\\System32\\drivers\\etc", "/etc"], "interval_seconds": 60, "max_files": 100, "hash_max_bytes": 1024},
		"rate_limit": {"events_per_second": 100, "burst": 50, "per_type_per_second": {"image_load": 10}},
		"future_field": 1
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.EventTypes) != 3 || !c.Wants(events.RegistrySet) || c.Wants(events.NetConnect) {
		t.Fatalf("types = %v", c.EventTypes)
	}
	if c.HashProcesses || c.PollIntervalSeconds != 5 || !c.Excluded("BACKUP.EXE") || c.Excluded("") {
		t.Fatalf("cfg = %+v", c)
	}
	if c.FIM.IntervalSeconds != 60 || c.FIM.MaxFiles != 100 || len(c.FIM.Paths) != 2 {
		t.Fatalf("fim = %+v", c.FIM)
	}
	if c.RateLimit.Burst != 100 { // raised to at least one second of rate
		t.Fatalf("burst = %d", c.RateLimit.Burst)
	}
	if c.RateLimit.PerTypePerSec[events.ImageLoad] != 10 {
		t.Fatalf("per type = %v", c.RateLimit.PerTypePerSec)
	}
}

func TestParseConfigRejects(t *testing.T) {
	bad := []string{
		`{"event_types":["response_action"]}`,
		`{"event_types":["bogus"]}`,
		`{"exclude_process_names":["C:\\x\\a.exe"]}`,
		`{"poll_interval_seconds":0}`,
		`{"fim":{"paths":["relative/path"]}}`,
		`{"fim":{"paths":["/etc/../root"]}}`,
		`{"fim":{"paths":["\\\\attacker\\share"]}}`,
		`{"fim":{"paths":["//attacker/share"]}}`,
		`{"fim":{"paths":["\\\\?\\UNC\\attacker\\share"]}}`,
		`{"fim":{"paths":["\\\\.\\pipe\\x"]}}`,
		`{"fim":{"paths":["C:relative"]}}`,
		`{"fim":{"paths":["C:\\x\\NUL"]}}`,
		`{"fim":{"interval_seconds":1}}`,
		`{"fim":{"max_files":0}}`,
		`{"rate_limit":{"events_per_second":0}}`,
		`{"rate_limit":{"events_per_second":999999}}`,
		`{"rate_limit":{"per_type_per_second":{"agent_health":1}}}`,
		`{"enabled":"yes"}`,
		`[1,2]`,
	}
	for _, in := range bad {
		if _, err := ParseConfig(json.RawMessage(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
}

func TestDisabledWantsNothing(t *testing.T) {
	c, err := ParseConfig(json.RawMessage(`{"enabled":false}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Wants(events.ProcessStart) {
		t.Fatal("disabled config must want nothing")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(RateLimitConfig{EventsPerSecond: 2, Burst: 2,
		PerTypePerSec: map[events.Type]int{events.ImageLoad: 1}}, func() time.Time { return now })
	if !l.allow(events.ImageLoad) || l.allow(events.ImageLoad) {
		t.Fatal("per-type cap not enforced")
	}
	// network_connect, not process_start: essential types are never
	// refused by the global bucket (shed order).
	if !l.allow(events.NetConnect) || l.allow(events.NetConnect) {
		t.Fatal("global cap not enforced")
	}
	now = now.Add(time.Second)
	if !l.allow(events.NetConnect) || !l.allow(events.ImageLoad) {
		t.Fatal("bucket did not refill")
	}
}
