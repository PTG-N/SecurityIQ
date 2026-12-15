// Package examples_test checks the shipped devcp example policies that
// carry pilot defaults. Test-only package (windows lane, round 5).
package examples_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/events"
	cfgmod "github.com/securityiq/agent/internal/modules/config"
	"github.com/securityiq/agent/internal/modules/inventory"
	"github.com/securityiq/agent/internal/modules/patch"
	"github.com/securityiq/agent/internal/modules/posture"
	"github.com/securityiq/agent/internal/modules/prevent"
	"github.com/securityiq/agent/internal/modules/respond"
	"github.com/securityiq/agent/internal/modules/software"
	"github.com/securityiq/agent/internal/modules/telemetry"
)

// strict decodes section into v and fails on any key v does not define,
// at any depth: the modules' parsers tolerate unknown keys (newer
// documents on older agents), so a misspelt key would silently mean
// "default".
func strict(section json.RawMessage, v interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(section))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// TestPilotPolicy: every key of pilot-policy.json is known to its module
// and accepted by the module's own parser, and the safety-relevant values
// are the pilot defaults.
func TestPilotPolicy(t *testing.T) {
	raw, err := os.ReadFile("pilot-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	type check struct {
		typ   interface{}
		parse func(json.RawMessage) error
	}
	checks := map[string]check{
		"posture":   {&posture.Config{}, func(s json.RawMessage) error { return (&posture.Module{}).ApplyPolicy(s) }},
		"telemetry": {&telemetry.Config{}, func(s json.RawMessage) error { _, err := telemetry.ParseConfig(s); return err }},
		"respond":   {&respond.Config{}, func(s json.RawMessage) error { _, err := respond.ParseConfig(s); return err }},
		"prevent":   {&prevent.Policy{}, func(s json.RawMessage) error { _, err := prevent.ParsePolicy(s); return err }},
		"inventory": {&inventory.Policy{}, func(s json.RawMessage) error { _, err := inventory.ParsePolicy(s); return err }},
		"patch":     {&patch.Config{}, func(s json.RawMessage) error { return patch.New().ApplyPolicy(s) }},
		"software":  {&software.Config{}, func(s json.RawMessage) error { return software.New().ApplyPolicy(s) }},
		"config":    {&cfgmod.Config{}, func(s json.RawMessage) error { return cfgmod.New().ApplyPolicy(s) }},
	}
	for name, sec := range doc {
		if strings.HasPrefix(name, "_") {
			continue
		}
		c, ok := checks[name]
		if !ok {
			t.Fatalf("section %q is not a module", name)
		}
		if err := strict(sec, c.typ); err != nil {
			t.Errorf("%s: unknown or mistyped key: %v", name, err)
		}
		if err := c.parse(sec); err != nil {
			t.Errorf("%s: rejected by the module: %v", name, err)
		}
	}
	for name := range checks {
		if _, ok := doc[name]; !ok {
			t.Errorf("section %q missing", name)
		}
	}

	r, err := respond.ParseConfig(doc["respond"])
	if err != nil {
		t.Fatal(err)
	}
	iso := r.Isolation
	if r.EnforceBlocklist || iso.AllowAgent || iso.AllowHostsAnyProcess || iso.DNSDHCPAnyProcess || !iso.AllowDHCP {
		t.Errorf("respond is not at the pilot defaults: %+v", r)
	}
	if len(r.AllowHosts) == 0 || !strings.HasPrefix(r.AllowHosts[0], "change-me") || !strings.HasSuffix(r.AllowHosts[0], ".invalid") {
		t.Errorf("allow_hosts placeholder changed in the template: %v", r.AllowHosts)
	}
	var sw software.Config
	_ = json.Unmarshal(doc["software"], &sw)
	if len(sw.AllowedPublishers) == 0 || !strings.HasPrefix(sw.AllowedPublishers[0], "CHANGE-ME") {
		t.Errorf("software.allowed_publishers must be a CHANGE-ME placeholder in the template: %v", sw.AllowedPublishers)
	}
	p, err := prevent.ParsePolicy(doc["prevent"])
	if err != nil || (p.Canaries.Enabled != nil && !*p.Canaries.Enabled) {
		t.Errorf("canaries must be on: %v", err)
	}
	if err == nil {
		aq := p.AutoQuarantine
		if !aq.Enabled || aq.MinSeverity != "high" || aq.MaxPerHour != 20 || aq.IncludeArchives {
			t.Errorf("prevent.auto_quarantine must be on at high, 20 per hour, archives off (decision 10): %+v", aq)
		}
	}
	tc, err := telemetry.ParseConfig(doc["telemetry"])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"process_start", "network_connect", "dns_query", "logon", "logoff"} {
		if !tc.Wants(eventType(want)) {
			t.Errorf("pilot telemetry lacks %s", want)
		}
	}
	for _, off := range []string{"image_load", "registry_set", "file_create"} {
		if tc.Wants(eventType(off)) {
			t.Errorf("pilot telemetry has high-volume type %s", off)
		}
	}
	var pc patch.Config
	if err := json.Unmarshal(doc["patch"], &pc); err != nil || !pc.DryRun {
		t.Errorf("patch must be a dry run in the pilot: %v", err)
	}
}

func eventType(s string) events.Type { return events.Type(s) }
