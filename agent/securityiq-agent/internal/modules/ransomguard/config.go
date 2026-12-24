package ransomguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/securityiq/agent/internal/command/pathsafe"
)

// Policy is the `ransomguard` section (CONTRACTS.md; BITLOCKER-RANSOMWARE.md 3.5).
type Policy struct {
	Enabled           bool     `json:"enabled"`
	Mode              string   `json:"mode,omitempty"`
	Window            string   `json:"window,omitempty"`
	MinFiles          int      `json:"min_files,omitempty"`
	EntropyThreshold  float64  `json:"entropy_threshold,omitempty"`
	MaxSamplesPerTree *int     `json:"max_samples_per_tree,omitempty"`
	ShadowCopy        *bool    `json:"shadow_copy,omitempty"`
	QuarantineBinary  *bool    `json:"quarantine_binary,omitempty"`
	Isolate           string   `json:"isolate,omitempty"`
	AllowProcesses    []string `json:"allow_processes,omitempty"`
	AllowShadowDelete []string `json:"allow_shadow_delete,omitempty"`
	LinuxWatchRoots   []string `json:"linux_watch_roots,omitempty"`
}

// Modes and isolation settings.
const (
	ModeDetect  = "detect"
	ModeProtect = "protect"

	IsolateOff       = "off"
	IsolateRecommend = "recommend"
	IsolateAuto      = "auto"
)

// settings is a validated policy with defaults applied.
type settings struct {
	enabled          bool
	mode             string
	window           time.Duration
	minFiles         int
	entropy          float64
	maxSamples       int
	shadowCopy       bool
	quarantineBinary bool
	isolate          string
	allowProcesses   []string
	allowShadow      []string
	watchRoots       []string
}

func defaults() settings {
	return settings{mode: ModeDetect, window: 10 * time.Second, minFiles: 10, entropy: 7.2, maxSamples: 32,
		shadowCopy: true, quarantineBinary: true, isolate: IsolateRecommend, watchRoots: []string{"/home"}}
}

// parsePolicy parses and checks the section strictly; out of range is refused.
func parsePolicy(raw json.RawMessage) (settings, error) {
	s := defaults()
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return s, nil
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return s, fmt.Errorf("ransomguard policy: %v", err)
	}
	s.enabled = p.Enabled
	switch p.Mode {
	case "":
	case ModeDetect, ModeProtect:
		s.mode = p.Mode
	default:
		return s, fmt.Errorf("ransomguard policy: mode must be detect or protect")
	}
	if p.Window != "" {
		d, err := time.ParseDuration(p.Window)
		if err != nil || d < 2*time.Second || d > 120*time.Second {
			return s, fmt.Errorf("ransomguard policy: window must be 2s-120s")
		}
		s.window = d
	}
	if p.MinFiles != 0 {
		if p.MinFiles < 3 || p.MinFiles > 500 {
			return s, fmt.Errorf("ransomguard policy: min_files must be 3-500")
		}
		s.minFiles = p.MinFiles
	}
	if p.EntropyThreshold != 0 {
		if p.EntropyThreshold < 6.0 || p.EntropyThreshold > 7.99 {
			return s, fmt.Errorf("ransomguard policy: entropy_threshold must be 6.0-7.99")
		}
		s.entropy = p.EntropyThreshold
	}
	if p.MaxSamplesPerTree != nil {
		if *p.MaxSamplesPerTree < 0 || *p.MaxSamplesPerTree > 256 {
			return s, fmt.Errorf("ransomguard policy: max_samples_per_tree must be 0-256")
		}
		s.maxSamples = *p.MaxSamplesPerTree
	}
	if p.ShadowCopy != nil {
		s.shadowCopy = *p.ShadowCopy
	}
	if p.QuarantineBinary != nil {
		s.quarantineBinary = *p.QuarantineBinary
	}
	switch p.Isolate {
	case "":
	case IsolateOff, IsolateRecommend, IsolateAuto:
		s.isolate = p.Isolate
	default:
		return s, fmt.Errorf("ransomguard policy: isolate must be off, recommend or auto")
	}
	lists := []struct {
		name string
		in   []string
		max  int
		out  *[]string
	}{{"allow_processes", p.AllowProcesses, 256, &s.allowProcesses}, {"allow_shadow_delete", p.AllowShadowDelete, 64, &s.allowShadow},
		{"linux_watch_roots", p.LinuxWatchRoots, 32, &s.watchRoots}}
	for _, l := range lists {
		if l.in == nil {
			continue
		}
		if len(l.in) > l.max {
			return s, fmt.Errorf("ransomguard policy: at most %d %s", l.max, l.name)
		}
		for _, x := range l.in {
			if err := pathsafe.LocalAbs(x); err != nil {
				return s, fmt.Errorf("ransomguard policy: %s %q: %v", l.name, x, err)
			}
		}
		*l.out = append([]string(nil), l.in...)
	}
	return s, nil
}
