package telemetry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/securityiq/agent/internal/events"
)

// Config is the module's policy section ("telemetry"). The JSON schema is
// proposed in docs/agent/proposals/windows-telemetry-policy.md.
//
// A missing or null section means DefaultConfig(). A present section is
// parsed strictly for values (unknown event types, relative FIM paths and
// out-of-range numbers are rejected, keeping the previous policy) but
// tolerates unknown keys so that older agents accept newer documents.
type Config struct {
	// Enabled turns the whole module off when false.
	Enabled bool `json:"enabled"`
	// EventTypes is the set of event types to emit. Anything else a sensor
	// produces is discarded before it costs rate-limit tokens.
	EventTypes []events.Type `json:"event_types"`
	// ExcludeProcessNames drops events whose acting process has one of these
	// executable names (case-insensitive), e.g. a noisy backup tool.
	ExcludeProcessNames []string `json:"exclude_process_names"`
	// HashProcesses computes process_sha256 for process_start events.
	HashProcesses bool `json:"hash_processes"`
	// PollIntervalSeconds is the period of polling fallbacks (process list
	// diffing when the kernel event source is unavailable).
	PollIntervalSeconds int `json:"poll_interval_seconds"`

	FIM       FIMConfig       `json:"fim"`
	RateLimit RateLimitConfig `json:"rate_limit"`
}

// FIMConfig drives the portable file-integrity monitor, which emits
// fim_change when a watched file is created, modified or deleted.
type FIMConfig struct {
	// Paths are absolute files or directories (walked recursively).
	Paths           []string `json:"paths"`
	IntervalSeconds int      `json:"interval_seconds"`
	// MaxFiles caps the files tracked across all paths (memory budget).
	MaxFiles int `json:"max_files"`
	// HashMaxBytes: files larger than this are compared by size and mtime
	// only, not by content hash.
	HashMaxBytes int64 `json:"hash_max_bytes"`
}

// RateLimitConfig is a token bucket over all emitted events, plus optional
// per-type caps. Events over the limit are dropped and counted.
type RateLimitConfig struct {
	EventsPerSecond int                 `json:"events_per_second"`
	Burst           int                 `json:"burst"`
	PerTypePerSec   map[events.Type]int `json:"per_type_per_second"`
}

// Telemetry event types a policy may select. Verdict, response and agent
// self-reporting types belong to other modules.
var selectable = map[events.Type]bool{
	events.ProcessStart: true, events.ProcessExit: true, events.ImageLoad: true,
	events.FileCreate: true, events.FileModify: true, events.FileDelete: true,
	events.FileRename: true, events.FIMChange: true,
	events.NetConnect: true, events.NetListen: true, events.DNSQuery: true,
	events.RegistrySet: true, events.RegistryDelete: true,
	events.Logon: true, events.Logoff: true,
}

// Limits on policy values.
const (
	maxEventsPerSecond = 5000
	maxFIMFiles        = 200000
	minFIMInterval     = 10
	maxPollInterval    = 300
)

// DefaultConfig is used when the policy has no telemetry section. It favours
// low volume: image loads and registry are opt-in.
func DefaultConfig() Config {
	return Config{
		Enabled: true,
		EventTypes: []events.Type{
			events.ProcessStart, events.ProcessExit,
			events.NetConnect, events.NetListen, events.DNSQuery,
			events.FileCreate, events.FileDelete, events.FileRename,
			events.FIMChange,
			// Low volume, high value: on by default.
			events.Logon, events.Logoff,
		},
		HashProcesses:       true,
		PollIntervalSeconds: 2,
		FIM: FIMConfig{
			IntervalSeconds: 300,
			MaxFiles:        20000,
			HashMaxBytes:    32 << 20,
		},
		RateLimit: RateLimitConfig{
			EventsPerSecond: 200,
			Burst:           1000,
			PerTypePerSec:   map[events.Type]int{events.ImageLoad: 50, events.FileCreate: 50},
		},
	}
}

// Wants reports whether the policy asks for events of type t.
func (c Config) Wants(t events.Type) bool {
	if !c.Enabled {
		return false
	}
	for _, x := range c.EventTypes {
		if x == t {
			return true
		}
	}
	return false
}

// Excluded reports whether events from a process named name are dropped.
func (c Config) Excluded(name string) bool {
	if name == "" {
		return false
	}
	for _, x := range c.ExcludeProcessNames {
		if strings.EqualFold(x, name) {
			return true
		}
	}
	return false
}

// rawConfig mirrors Config with pointers so "absent" and "zero" differ.
type rawConfig struct {
	Enabled             *bool         `json:"enabled"`
	EventTypes          []events.Type `json:"event_types"`
	ExcludeProcessNames []string      `json:"exclude_process_names"`
	HashProcesses       *bool         `json:"hash_processes"`
	PollIntervalSeconds *int          `json:"poll_interval_seconds"`
	FIM                 *struct {
		Paths           []string `json:"paths"`
		IntervalSeconds *int     `json:"interval_seconds"`
		MaxFiles        *int     `json:"max_files"`
		HashMaxBytes    *int64   `json:"hash_max_bytes"`
	} `json:"fim"`
	RateLimit *struct {
		EventsPerSecond *int                `json:"events_per_second"`
		Burst           *int                `json:"burst"`
		PerTypePerSec   map[events.Type]int `json:"per_type_per_second"`
	} `json:"rate_limit"`
}

// ParseConfig parses the telemetry policy section. Absent fields take their
// DefaultConfig value; invalid values are an error.
func ParseConfig(section json.RawMessage) (Config, error) {
	cfg := DefaultConfig()
	trimmed := bytes.TrimSpace(section)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return cfg, nil
	}
	var raw rawConfig
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return Config{}, fmt.Errorf("telemetry policy: %w", err)
	}
	if raw.Enabled != nil {
		cfg.Enabled = *raw.Enabled
	}
	if raw.EventTypes != nil {
		seen := map[events.Type]bool{}
		cfg.EventTypes = nil
		for _, t := range raw.EventTypes {
			if !selectable[t] {
				return Config{}, fmt.Errorf("telemetry policy: event type %q is not a telemetry type", t)
			}
			if !seen[t] {
				seen[t] = true
				cfg.EventTypes = append(cfg.EventTypes, t)
			}
		}
		sort.Slice(cfg.EventTypes, func(i, j int) bool { return cfg.EventTypes[i] < cfg.EventTypes[j] })
	}
	if raw.ExcludeProcessNames != nil {
		for _, n := range raw.ExcludeProcessNames {
			if n == "" || strings.ContainsAny(n, `/\`) || len(n) > 255 {
				return Config{}, fmt.Errorf("telemetry policy: exclude_process_names entry %q must be a bare executable name", n)
			}
		}
		cfg.ExcludeProcessNames = append([]string(nil), raw.ExcludeProcessNames...)
	}
	if raw.HashProcesses != nil {
		cfg.HashProcesses = *raw.HashProcesses
	}
	if raw.PollIntervalSeconds != nil {
		v := *raw.PollIntervalSeconds
		if v < 1 || v > maxPollInterval {
			return Config{}, fmt.Errorf("telemetry policy: poll_interval_seconds must be 1..%d", maxPollInterval)
		}
		cfg.PollIntervalSeconds = v
	}
	if f := raw.FIM; f != nil {
		for _, p := range f.Paths {
			if !isAbsAnyOS(p) || strings.Contains(p, "\x00") {
				return Config{}, fmt.Errorf("telemetry policy: fim path %q must be absolute", p)
			}
			if containsDotDot(p) {
				return Config{}, fmt.Errorf("telemetry policy: fim path %q must not contain '..'", p)
			}
		}
		cfg.FIM.Paths = append([]string(nil), f.Paths...)
		if f.IntervalSeconds != nil {
			if *f.IntervalSeconds < minFIMInterval || *f.IntervalSeconds > 86400 {
				return Config{}, fmt.Errorf("telemetry policy: fim.interval_seconds must be %d..86400", minFIMInterval)
			}
			cfg.FIM.IntervalSeconds = *f.IntervalSeconds
		}
		if f.MaxFiles != nil {
			if *f.MaxFiles < 1 || *f.MaxFiles > maxFIMFiles {
				return Config{}, fmt.Errorf("telemetry policy: fim.max_files must be 1..%d", maxFIMFiles)
			}
			cfg.FIM.MaxFiles = *f.MaxFiles
		}
		if f.HashMaxBytes != nil {
			if *f.HashMaxBytes < 0 || *f.HashMaxBytes > 1<<30 {
				return Config{}, fmt.Errorf("telemetry policy: fim.hash_max_bytes must be 0..1073741824")
			}
			cfg.FIM.HashMaxBytes = *f.HashMaxBytes
		}
	}
	if r := raw.RateLimit; r != nil {
		if r.EventsPerSecond != nil {
			if *r.EventsPerSecond < 1 || *r.EventsPerSecond > maxEventsPerSecond {
				return Config{}, fmt.Errorf("telemetry policy: rate_limit.events_per_second must be 1..%d", maxEventsPerSecond)
			}
			cfg.RateLimit.EventsPerSecond = *r.EventsPerSecond
		}
		if r.Burst != nil {
			if *r.Burst < 1 || *r.Burst > 10*maxEventsPerSecond {
				return Config{}, fmt.Errorf("telemetry policy: rate_limit.burst must be 1..%d", 10*maxEventsPerSecond)
			}
			cfg.RateLimit.Burst = *r.Burst
		}
		if r.PerTypePerSec != nil {
			cfg.RateLimit.PerTypePerSec = map[events.Type]int{}
			for t, v := range r.PerTypePerSec {
				if !selectable[t] {
					return Config{}, fmt.Errorf("telemetry policy: rate_limit.per_type_per_second has unknown type %q", t)
				}
				if v < 1 || v > maxEventsPerSecond {
					return Config{}, fmt.Errorf("telemetry policy: rate_limit.per_type_per_second[%s] must be 1..%d", t, maxEventsPerSecond)
				}
				cfg.RateLimit.PerTypePerSec[t] = v
			}
		}
	}
	if cfg.RateLimit.Burst < cfg.RateLimit.EventsPerSecond {
		cfg.RateLimit.Burst = cfg.RateLimit.EventsPerSecond
	}
	return cfg, nil
}

// isAbsAnyOS accepts POSIX absolute paths and Windows drive/UNC paths on
// every build OS, so one fleet-wide policy (e.g. fim.paths with both
// "C:\Windows\..." and "/etc/ssh") validates the same everywhere. Each OS
// then uses only the entries that are absolute for it (see fim.scan).
func isAbsAnyOS(p string) bool {
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") {
		return true
	}
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		c := p[0] | 0x20
		return c >= 'a' && c <= 'z'
	}
	return strings.HasPrefix(p, `\\`)
}

func containsDotDot(p string) bool {
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

// sensorKey summarises the fields that require rebuilding the sensor.
func (c Config) sensorKey() string {
	b, _ := json.Marshal(struct {
		E bool
		T []events.Type
		H bool
		P int
	}{c.Enabled, c.EventTypes, c.HashProcesses, c.PollIntervalSeconds})
	return string(b)
}

func (c Config) fimKey() string {
	b, _ := json.Marshal(struct {
		E bool
		W bool
		F FIMConfig
	}{c.Enabled, c.Wants(events.FIMChange), c.FIM})
	return string(b)
}
