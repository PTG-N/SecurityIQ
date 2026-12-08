package rules

import (
	"testing"
	"time"

	"github.com/securityiq/agent/internal/collect"
)

func snapshot(platform string, tables map[string]*collect.Table) *collect.Snapshot {
	return &collect.Snapshot{
		DeviceID: "TEST-1", Hostname: "test", Platform: platform,
		CollectedAt: time.Now().UTC(), Tables: tables,
	}
}

func table(name string, supported bool, errMsg string, rows ...collect.Row) *collect.Table {
	if rows == nil {
		rows = []collect.Row{}
	}
	return &collect.Table{Name: name, Rows: rows, Supported: supported, Err: errMsg}
}

func ruleFor(assertions ...Assertion) Rule {
	return Rule{
		RuleID: "T-001", Name: "test rule", Version: "1.0",
		Status: Active, Severity: SevHigh, Domain: "D1",
		Platforms:  []string{"darwin", "linux", "windows"},
		Assertions: assertions,
	}
}

func evaluate(t *testing.T, rule Rule, snap *collect.Snapshot) Result {
	t.Helper()
	e := NewEngine(&Bundle{BundleID: "test", Version: "1", Rules: []Rule{rule}})
	res := e.Evaluate(snap)
	if len(res) != 1 {
		t.Fatalf("expected 1 result, got %d", len(res))
	}
	return res[0]
}

func TestPassWhenConditionHolds(t *testing.T) {
	rule := ruleFor(Assertion{
		Table: "disk_encryption", Where: map[string]interface{}{"mount": "/"},
		Require:    "all",
		Conditions: []Condition{{Field: "protected", Op: "eq", Value: true}},
	})
	snap := snapshot("darwin", map[string]*collect.Table{
		"disk_encryption": table("disk_encryption", true, "",
			collect.Row{"mount": "/", "protected": true, "status": "on"}),
	})
	if got := evaluate(t, rule, snap); got.State != StatePass {
		t.Fatalf("expected pass, got %s (%s)", got.State, got.Reason)
	}
}

func TestFailWhenConditionViolated(t *testing.T) {
	rule := ruleFor(Assertion{
		Table: "disk_encryption", Require: "all",
		Conditions: []Condition{{Field: "protected", Op: "eq", Value: true}},
	})
	snap := snapshot("darwin", map[string]*collect.Table{
		"disk_encryption": table("disk_encryption", true, "",
			collect.Row{"mount": "/", "protected": false, "status": "off"}),
	})
	got := evaluate(t, rule, snap)
	if got.State != StateFail {
		t.Fatalf("expected fail, got %s", got.State)
	}
	if len(got.Evidence) == 0 {
		t.Fatal("a failing verdict must carry evidence")
	}
}

// The distinction that matters most: a collector that could not read the
// control has NOT proven non-compliance.
func TestCollectorErrorIsErrorNotFail(t *testing.T) {
	rule := ruleFor(Assertion{
		Table: "disk_encryption", Require: "all",
		Conditions: []Condition{{Field: "protected", Op: "eq", Value: true}},
	})
	snap := snapshot("windows", map[string]*collect.Table{
		"disk_encryption": table("disk_encryption", true, "access denied reading BitLocker WMI"),
	})
	got := evaluate(t, rule, snap)
	if got.State != StateError {
		t.Fatalf("collector failure must yield %s, got %s", StateError, got.State)
	}
}

func TestUnsupportedPlatformIsNotApplicable(t *testing.T) {
	rule := ruleFor(Assertion{
		Table: "disk_encryption", Require: "all",
		Conditions: []Condition{{Field: "protected", Op: "eq", Value: true}},
	})
	snap := snapshot("linux", map[string]*collect.Table{
		"disk_encryption": table("disk_encryption", false, "unsupported: lsblk unavailable"),
	})
	if got := evaluate(t, rule, snap); got.State != StateNotApplicable {
		t.Fatalf("expected %s, got %s", StateNotApplicable, got.State)
	}
}

func TestPlatformScopingSkipsRule(t *testing.T) {
	rule := ruleFor(Assertion{Table: "x", Conditions: []Condition{{Field: "a", Op: "exists"}}})
	rule.Platforms = []string{"windows"}
	snap := snapshot("darwin", map[string]*collect.Table{})
	if got := evaluate(t, rule, snap); got.State != StateNotApplicable {
		t.Fatalf("a Windows rule on macOS must be %s, got %s", StateNotApplicable, got.State)
	}
}

func TestRequireNoneCatchesProhibitedRows(t *testing.T) {
	rule := ruleFor(Assertion{
		Table: "listening_ports", Require: "none",
		WhenEmpty:  StatePass,
		Conditions: []Condition{{Field: "port", Op: "in", Value: []interface{}{float64(23), float64(21)}}},
	})
	snap := snapshot("linux", map[string]*collect.Table{
		"listening_ports": table("listening_ports", true, "",
			collect.Row{"port": float64(22), "protocol": "tcp"},
			collect.Row{"port": float64(23), "protocol": "tcp"}),
	})
	if got := evaluate(t, rule, snap); got.State != StateFail {
		t.Fatalf("telnet listening must fail a require:none rule, got %s", got.State)
	}
}

func TestRequireAnyFindsAtLeastOneHealthyEDR(t *testing.T) {
	rule := ruleFor(Assertion{
		Table: "security_products", Require: "any", WhenEmpty: StateFail,
		Conditions: []Condition{
			{Field: "type", Op: "eq", Value: "edr"},
			{Field: "healthy", Op: "eq", Value: true},
		},
	})
	snap := snapshot("darwin", map[string]*collect.Table{
		"security_products": table("security_products", true, "",
			collect.Row{"vendor": "Apple XProtect", "type": "builtin_av", "healthy": true},
			collect.Row{"vendor": "CrowdStrike", "type": "edr", "healthy": true}),
	})
	if got := evaluate(t, rule, snap); got.State != StatePass {
		t.Fatalf("expected pass, got %s (%s)", got.State, got.Reason)
	}
}

func TestEmptyResultUsesWhenEmpty(t *testing.T) {
	rule := ruleFor(Assertion{
		Table: "security_products", Require: "any", WhenEmpty: StateFail,
		Conditions: []Condition{{Field: "type", Op: "eq", Value: "edr"}},
	})
	snap := snapshot("darwin", map[string]*collect.Table{
		"security_products": table("security_products", true, ""),
	})
	if got := evaluate(t, rule, snap); got.State != StateFail {
		t.Fatalf("no EDR present must fail, got %s", got.State)
	}
}

func TestNumericComparison(t *testing.T) {
	rule := ruleFor(Assertion{
		Table: "screen_lock", Require: "all",
		Conditions: []Condition{{Field: "grace_period_secs", Op: "lte", Value: float64(300)}},
	})
	snap := snapshot("darwin", map[string]*collect.Table{
		"screen_lock": table("screen_lock", true, "",
			collect.Row{"grace_period_secs": float64(900)}),
	})
	if got := evaluate(t, rule, snap); got.State != StateFail {
		t.Fatalf("900s grace period must fail a <=300s rule, got %s", got.State)
	}
}

// Shadow rules are evaluated and reported for false-positive measurement,
// but must never be marked actionable.
func TestShadowRuleIsNotActionable(t *testing.T) {
	rule := ruleFor(Assertion{
		Table: "disk_encryption", Require: "all",
		Conditions: []Condition{{Field: "protected", Op: "eq", Value: true}},
	})
	rule.Status = Shadow
	snap := snapshot("darwin", map[string]*collect.Table{
		"disk_encryption": table("disk_encryption", true, "",
			collect.Row{"mount": "/", "protected": false}),
	})
	got := evaluate(t, rule, snap)
	if got.State != StateFail {
		t.Fatalf("shadow rules are still evaluated; expected fail, got %s", got.State)
	}
	if got.Actionable {
		t.Fatal("a shadow rule must never be actionable")
	}
}

func TestDraftAndDeprecatedRulesNeverEvaluate(t *testing.T) {
	for _, status := range []Lifecycle{Draft, Deprecated} {
		rule := ruleFor(Assertion{Table: "x", Conditions: []Condition{{Field: "a", Op: "exists"}}})
		rule.Status = status
		e := NewEngine(&Bundle{Rules: []Rule{rule}})
		if got := e.Evaluate(snapshot("darwin", map[string]*collect.Table{})); len(got) != 0 {
			t.Fatalf("%s rules must not be evaluated on a device", status)
		}
	}
}

func TestSummariseCountsActionableFailuresSeparately(t *testing.T) {
	results := []Result{
		{State: StatePass},
		{State: StateFail, Actionable: true},
		{State: StateFail, Actionable: false}, // shadow
		{State: StateError},
		{State: StateNotApplicable},
	}
	s := Summarise(results)
	if s.Total != 5 || s.Pass != 1 || s.Fail != 2 || s.Error != 1 || s.NotApplicable != 1 {
		t.Fatalf("unexpected summary: %+v", s)
	}
	if s.FailingActive != 1 {
		t.Fatalf("expected 1 actionable failure, got %d", s.FailingActive)
	}
}

func TestBaselineBundleLoadsAndIsWellFormed(t *testing.T) {
	b, err := LoadBundle("../../rules/baseline.json")
	if err != nil {
		t.Fatalf("baseline bundle must load: %v", err)
	}
	seen := map[string]bool{}
	for _, r := range b.Rules {
		if r.RuleID == "" || r.Name == "" || r.Version == "" {
			t.Fatalf("rule missing identity fields: %+v", r)
		}
		if seen[r.RuleID] {
			t.Fatalf("duplicate rule_id %s", r.RuleID)
		}
		seen[r.RuleID] = true
		if len(r.Assertions) == 0 {
			t.Fatalf("rule %s has no assertions", r.RuleID)
		}
		if r.Explanation == "" {
			t.Fatalf("rule %s has no explanation — every verdict must be explainable", r.RuleID)
		}
		if r.Remediation != nil && r.Remediation.Mode == "script" && !r.Remediation.RequiresApproval {
			t.Fatalf("rule %s: direct-mutation remediation must require approval", r.RuleID)
		}
	}
}
