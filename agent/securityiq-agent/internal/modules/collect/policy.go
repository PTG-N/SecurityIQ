package collect

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Policy is the "collect" section of the signed policy document.
//
//	{
//	  "enabled": true,              // default true
//	  "scheduled": true,            // run catalogue schedules; default true
//	  "bundle_keep": 5,             // artefact bundles kept on disk, 1..50
//	  "bundle_max_mb": 50,          // one bundle, 1..200
//	  "bundle_total_mb": 200,       // all bundles together, 1..2048
//	  "max_events_per_run": 500     // scheduled diff events per run, 1..5000
//	}
type Policy struct {
	Enabled         *bool `json:"enabled,omitempty"`
	Scheduled       *bool `json:"scheduled,omitempty"`
	BundleKeep      int   `json:"bundle_keep,omitempty"`
	BundleMaxMB     int   `json:"bundle_max_mb,omitempty"`
	BundleTotalMB   int   `json:"bundle_total_mb,omitempty"`
	MaxEventsPerRun int   `json:"max_events_per_run,omitempty"`
}

const (
	defaultBundleKeep      = 5
	defaultBundleMaxMB     = 50
	defaultBundleTotalMB   = 200
	defaultMaxEventsPerRun = 500
)

// ParsePolicy validates a policy section; empty or null means defaults.
func ParsePolicy(section json.RawMessage) (*Policy, error) {
	p := &Policy{}
	trim := bytes.TrimSpace(section)
	if len(trim) > 0 && string(trim) != "null" {
		dec := json.NewDecoder(bytes.NewReader(trim))
		dec.DisallowUnknownFields()
		if err := dec.Decode(p); err != nil {
			return nil, fmt.Errorf("collect policy: %v", err)
		}
	}
	set := func(v *int, def, lo, hi int, name string) error {
		if *v == 0 {
			*v = def
		}
		if *v < lo || *v > hi {
			return fmt.Errorf("collect policy: %s must be %d..%d", name, lo, hi)
		}
		return nil
	}
	if err := set(&p.BundleKeep, defaultBundleKeep, 1, 50, "bundle_keep"); err != nil {
		return nil, err
	}
	if err := set(&p.BundleMaxMB, defaultBundleMaxMB, 1, 200, "bundle_max_mb"); err != nil {
		return nil, err
	}
	if err := set(&p.BundleTotalMB, defaultBundleTotalMB, 1, 2048, "bundle_total_mb"); err != nil {
		return nil, err
	}
	if p.BundleTotalMB < p.BundleMaxMB {
		return nil, fmt.Errorf("collect policy: bundle_total_mb must be at least bundle_max_mb")
	}
	if err := set(&p.MaxEventsPerRun, defaultMaxEventsPerRun, 1, 5000, "max_events_per_run"); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Policy) enabled() bool   { return p.Enabled == nil || *p.Enabled }
func (p *Policy) scheduled() bool { return p.Scheduled == nil || *p.Scheduled }
