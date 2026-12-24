// Package detrules is the device-side evaluator of SecurityIQ's Sigma-style
// behaviour rules (securityiq.detection-rule/v1, docs/agent/DETECTION-CONTENT.md).
//
// Rules are DATA: typed selections over a closed field catalogue, a small
// boolean condition over selection names and optional per-device
// correlation windows. Nothing in a rule can run code, a script, SQL or a
// query string (CLAUDE.md rule 1). The server evaluates the same rules with
// a TypeScript implementation of the same specification; every rule's test
// case runs through both in CI, so the two cannot drift silently.
//
// Standard library only. Every structure is bounded.
package detrules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
)

// Limits (DETECTION-CONTENT.md 2). The TypeScript validator uses the same.
const (
	MaxTitle          = 120
	MaxDescription    = 1000
	MaxSelections     = 16
	MaxValuesPerKey   = 64
	MaxKeysPerObject  = 16
	MaxObjectsPerSel  = 16
	MaxValueLen       = 256
	MaxCondition      = 512
	MaxConditionDepth = 8
	MaxEventTypes     = 4
	MaxFalsePositives = 5
	MaxTimespan       = 600
	MaxGte            = 1000
	MaxGroupBy        = 3
	MaxSequence       = 4
	MaxGroups         = 1024
	MaxGroupEntries   = 256
	MaxInput          = 8192
)

var (
	idRe        = regexp.MustCompile(`^SIQ-(WIN|LNX|ANY)-[A-Z][A-Z0-9]{1,5}-[0-9]{3}$`)
	techniqueRe = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	selNameRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
)

// Tactics are the 14 ATT&CK enterprise tactics.
var Tactics = []string{
	"reconnaissance", "resource_development", "initial_access", "execution", "persistence",
	"privilege_escalation", "defense_evasion", "credential_access", "discovery", "lateral_movement",
	"collection", "command_and_control", "exfiltration", "impact",
}

// EventTypes are the event types a rule may name in logsource.
var EventTypes = []string{
	"process_start", "image_load", "file_create", "file_modify", "file_delete", "file_rename",
	"registry_set", "registry_delete", "network_connect", "dns_query", "logon",
}

var severities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true}
var platforms = map[string]bool{"windows": true, "linux": true, "darwin": true}

// Rule is one securityiq.detection-rule/v1 rule.
type Rule struct {
	ID             string          `json:"id"`
	Title          string          `json:"title"`
	Description    string          `json:"description"`
	Version        int             `json:"version"`
	Platforms      []string        `json:"platforms"`
	Attack         Attack          `json:"attack"`
	Severity       string          `json:"severity"`
	Confidence     float64         `json:"confidence"`
	Logsource      Logsource       `json:"logsource"`
	Detection      json.RawMessage `json:"detection"`
	Correlation    *Correlation    `json:"correlation,omitempty"`
	FalsePositives []string        `json:"falsepositives"`
	Supersedes     []string        `json:"supersedes,omitempty"`
	Test           string          `json:"test"`
	// Lifecycle is set only inside a rule set (shadow | active).
	Lifecycle string `json:"lifecycle,omitempty"`
}

type Attack struct {
	Tactic        string `json:"tactic"`
	Technique     string `json:"technique"`
	TechniqueName string `json:"technique_name"`
}

type Logsource struct {
	EventTypes []string `json:"event_types"`
}

// Correlation turns a rule into a short window rule on one device.
type Correlation struct {
	Type        string   `json:"type"` // event_count | value_count | temporal_ordered
	GroupBy     []string `json:"group_by,omitempty"`
	TimespanS   int      `json:"timespan_s"`
	Gte         int      `json:"gte,omitempty"`
	Field       string   `json:"field,omitempty"`
	WeightField string   `json:"weight_field,omitempty"`
	Sequence    []string `json:"sequence,omitempty"`
}

// decodeStrict decodes JSON refusing unknown keys and trailing data.
func decodeStrict(data []byte, v interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// ParseRule decodes and validates one rule (without a lifecycle).
func ParseRule(data []byte) (*Rule, error) {
	var r Rule
	if err := decodeStrict(data, &r); err != nil {
		return nil, fmt.Errorf("rule: %w", err)
	}
	if _, err := Compile(&r); err != nil {
		return nil, err
	}
	if r.Lifecycle != "" {
		return nil, fmt.Errorf("rule %s: lifecycle is only allowed inside a rule set", r.ID)
	}
	return &r, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func validText(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, c := range s {
		if c < 0x20 && c != '\n' && c != '\t' {
			return false
		}
	}
	return true
}

// validateHeader checks everything but the detection and correlation logic.
func (r *Rule) validateHeader() error {
	bad := func(f string, a ...interface{}) error {
		return fmt.Errorf("rule %s: %s", r.ID, fmt.Sprintf(f, a...))
	}
	if !idRe.MatchString(r.ID) {
		return fmt.Errorf("rule id %q must match %s", r.ID, idRe)
	}
	if !validText(r.Title, MaxTitle) {
		return bad("title must be 1-%d printable characters", MaxTitle)
	}
	if !validText(r.Description, MaxDescription) {
		return bad("description must be 1-%d printable characters", MaxDescription)
	}
	if r.Version < 1 || r.Version > 100000 {
		return bad("version must be an integer from 1")
	}
	if len(r.Platforms) == 0 || len(r.Platforms) > 3 {
		return bad("platforms must list 1-3 of windows, linux, darwin")
	}
	seen := map[string]bool{}
	for _, p := range r.Platforms {
		if !platforms[p] || seen[p] {
			return bad("invalid or repeated platform %q", p)
		}
		seen[p] = true
	}
	if !contains(Tactics, r.Attack.Tactic) {
		return bad("attack.tactic %q is not an ATT&CK enterprise tactic", r.Attack.Tactic)
	}
	if !techniqueRe.MatchString(r.Attack.Technique) {
		return bad("attack.technique %q must look like T1059 or T1059.001", r.Attack.Technique)
	}
	if !validText(r.Attack.TechniqueName, MaxTitle) {
		return bad("attack.technique_name is required")
	}
	if !severities[r.Severity] {
		return bad("severity must be critical, high, medium or low")
	}
	if math.IsNaN(r.Confidence) || r.Confidence < 0.05 || r.Confidence > 1 || math.Abs(math.Round(r.Confidence*100)-r.Confidence*100) > 1e-9 {
		return bad("confidence must be 0.05-1.00 with two decimals at most")
	}
	if n := len(r.Logsource.EventTypes); n == 0 || n > MaxEventTypes {
		return bad("logsource.event_types must list 1-%d event types", MaxEventTypes)
	}
	seen = map[string]bool{}
	for _, t := range r.Logsource.EventTypes {
		if !contains(EventTypes, t) || seen[t] {
			return bad("invalid or repeated logsource event type %q", t)
		}
		seen[t] = true
	}
	if n := len(r.FalsePositives); n == 0 || n > MaxFalsePositives {
		return bad("falsepositives must hold 1-%d notes", MaxFalsePositives)
	}
	for _, f := range r.FalsePositives {
		if !validText(f, MaxDescription) {
			return bad("falsepositives notes must be 1-%d printable characters", MaxDescription)
		}
	}
	for _, s := range r.Supersedes {
		if !regexp.MustCompile(`^R-EDR-[0-9]{3}$`).MatchString(s) {
			return bad("supersedes entries must be R-EDR-nnn")
		}
	}
	if r.Test != r.ID {
		return bad("test must name the rule's own test case (%s)", r.ID)
	}
	if r.Lifecycle != "" && r.Lifecycle != "shadow" && r.Lifecycle != "active" {
		return bad("lifecycle must be shadow or active")
	}
	return nil
}

// sortedKeys returns map keys in a stable order.
func sortedKeys(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// asciiLower folds A-Z only, identically to the TypeScript engine.
func asciiLower(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func trimInput(s string) string {
	if len(s) > MaxInput {
		return s[:MaxInput]
	}
	return s
}
