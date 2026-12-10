// Package rules implements the declarative posture rule model.
//
// Rules are DATA, not code: they are authored centrally, signed, distributed as
// a bundle, and evaluated locally against collected facts. That is what makes
// the shadow/canary lifecycle possible — you can change detection behaviour
// without shipping a new agent binary to 50,000 devices.
package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// State is the outcome of evaluating one rule against one device.
//
// The four states are deliberately distinct. An agent that CANNOT READ
// BitLocker state has not proven non-compliance — collapsing Error into Fail
// is the single most common way a compliance product loses its credibility.
type State string

const (
	StatePass          State = "pass"
	StateFail          State = "fail"
	StateError         State = "error"
	StateNotApplicable State = "not_applicable"
)

// Lifecycle mirrors the server-side rule lifecycle. A rule in Shadow is
// evaluated and reported for measurement but its verdict is NOT actioned.
type Lifecycle string

const (
	Draft      Lifecycle = "draft"
	Simulate   Lifecycle = "simulate"
	Shadow     Lifecycle = "shadow"
	Active     Lifecycle = "active"
	Deprecated Lifecycle = "deprecated"
)

type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
)

// Rule is one posture assertion.
type Rule struct {
	RuleID      string    `json:"rule_id"`
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Status      Lifecycle `json:"status"`
	Severity    Severity  `json:"severity"`
	Domain      string    `json:"domain"`    // D1..D5 — which dimension this feeds
	Platforms   []string  `json:"platforms"` // darwin | linux | windows
	Explanation string    `json:"explanation"`

	AppliesTo   Scope        `json:"applies_to"`
	Assertions  []Assertion  `json:"assert"`
	References  Refs         `json:"references"`
	Remediation *Remediation `json:"remediation,omitempty"`
}

// Scope keeps a rule from firing where it was never meant to apply.
// Defaulting to "all devices" is how compliance programmes generate noise.
type Scope struct {
	DeviceClass []string `json:"device_class,omitempty"`
	ExcludeTags []string `json:"exclude_tags,omitempty"`
}

type Refs struct {
	CIS        string   `json:"cis,omitempty"`
	Frameworks []string `json:"frameworks,omitempty"`
}

// Remediation describes how to fix a failure. Note the default mode:
// the agent asks the MDM to make the change rather than mutating the OS
// itself. Direct mutation is a fleet-wide RCE capability and is gated.
type Remediation struct {
	Mode             string `json:"mode"` // mdm_delegate | recommend | script
	PolicyRef        string `json:"policy_ref,omitempty"`
	Reversible       bool   `json:"reversible"`
	RequiresApproval bool   `json:"requires_approval"`
	BlastRadius      string `json:"blast_radius,omitempty"`
}

// Assertion tests one fact table.
type Assertion struct {
	Table string `json:"table"`
	// Where narrows the rows under test (exact match on each key).
	Where map[string]interface{} `json:"where,omitempty"`
	// Require controls quantification over the selected rows.
	Require string `json:"require"` // all | any | none
	// WhenEmpty decides the verdict if no row matches Where.
	WhenEmpty  State       `json:"when_empty,omitempty"`
	Conditions []Condition `json:"conditions"`
}

type Condition struct {
	Field string      `json:"field"`
	Op    string      `json:"op"`
	Value interface{} `json:"value,omitempty"`
}

// Bundle is a signed, versioned set of rules.
type Bundle struct {
	BundleID  string    `json:"bundle_id"`
	Version   string    `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Rules     []Rule    `json:"rules"`
	// Signature is verified before a bundle replaces the cached copy.
	// Unsigned bundles and version downgrades are refused, because the rule
	// channel is otherwise a direct path to fleet-wide control.
	Signature string `json:"signature,omitempty"`
}

func LoadBundle(path string) (*Bundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rule bundle: %w", err)
	}
	b, err := ParseBundle(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

// ParseBundle decodes a rule bundle from bytes the caller already trusts
// (the installed file, or a pushed bundle the agent re-verified).
func ParseBundle(raw []byte) (*Bundle, error) {
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("parse rule bundle: %w", err)
	}
	if len(b.Rules) == 0 {
		return nil, fmt.Errorf("rule bundle contains no rules")
	}
	return &b, nil
}

// Result is what the agent reports upstream for one rule.
type Result struct {
	RuleID      string     `json:"rule_id"`
	RuleVersion string     `json:"rule_version"`
	Name        string     `json:"name"`
	Severity    Severity   `json:"severity"`
	Domain      string     `json:"domain"`
	Status      Lifecycle  `json:"rule_status"`
	State       State      `json:"state"`
	Reason      string     `json:"reason"`
	Evidence    []Evidence `json:"evidence"`
	EvaluatedAt time.Time  `json:"evaluated_at"`
	DurationMs  int64      `json:"duration_ms"`
	// Shadow results are reported for measurement but must not drive action.
	Actionable bool `json:"actionable"`
}

// Evidence is the observed value behind a verdict. Every result carries it;
// a verdict without evidence is an opinion.
type Evidence struct {
	Table    string      `json:"table"`
	Field    string      `json:"field"`
	Expected string      `json:"expected"`
	Observed interface{} `json:"observed"`
}
