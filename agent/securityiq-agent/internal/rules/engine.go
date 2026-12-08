package rules

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/collect"
)

// Engine evaluates a bundle against a snapshot.
type Engine struct {
	bundle *Bundle
}

func NewEngine(b *Bundle) *Engine { return &Engine{bundle: b} }

// Evaluate runs every applicable rule and returns one Result each.
func (e *Engine) Evaluate(snap *collect.Snapshot) []Result {
	results := make([]Result, 0, len(e.bundle.Rules))
	for _, rule := range e.bundle.Rules {
		if rule.Status == Draft || rule.Status == Deprecated {
			continue // never evaluated on a device
		}
		results = append(results, e.evaluateRule(rule, snap))
	}
	return results
}

func (e *Engine) evaluateRule(rule Rule, snap *collect.Snapshot) Result {
	start := time.Now()
	res := Result{
		RuleID:      rule.RuleID,
		RuleVersion: rule.Version,
		Name:        rule.Name,
		Severity:    rule.Severity,
		Domain:      rule.Domain,
		Status:      rule.Status,
		EvaluatedAt: start.UTC(),
		Actionable:  rule.Status == Active,
		Evidence:    []Evidence{},
	}

	if !platformApplies(rule.Platforms, snap.Platform) {
		res.State = StateNotApplicable
		res.Reason = fmt.Sprintf("rule targets %s; device is %s",
			strings.Join(rule.Platforms, "/"), snap.Platform)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	for _, assertion := range rule.Assertions {
		state, reason, evidence := e.evaluateAssertion(assertion, snap)
		res.Evidence = append(res.Evidence, evidence...)
		if state != StatePass {
			res.State = state
			res.Reason = reason
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
	}

	res.State = StatePass
	res.Reason = "all assertions satisfied"
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func (e *Engine) evaluateAssertion(a Assertion, snap *collect.Snapshot) (State, string, []Evidence) {
	tbl := snap.Table(a.Table)

	// The collector never ran on this platform → not applicable, not a failure.
	if tbl == nil {
		return StateNotApplicable, fmt.Sprintf("fact table %q not collected on this platform", a.Table), nil
	}
	if !tbl.Supported {
		return StateNotApplicable, fmt.Sprintf("fact table %q unsupported: %s", a.Table, tbl.Err), nil
	}
	// The collector ran and failed → error, NOT a compliance failure.
	if tbl.Err != "" {
		return StateError, fmt.Sprintf("fact table %q could not be collected: %s", a.Table, tbl.Err), nil
	}

	rows := selectRows(tbl.Rows, a.Where)
	if len(rows) == 0 {
		whenEmpty := a.WhenEmpty
		if whenEmpty == "" {
			whenEmpty = StateNotApplicable
		}
		return whenEmpty, fmt.Sprintf("no rows in %q matched %v", a.Table, a.Where), nil
	}

	require := a.Require
	if require == "" {
		require = "all"
	}

	evidence := []Evidence{}
	matched := 0
	var lastFailure string

	for _, row := range rows {
		ok := true
		for _, cond := range a.Conditions {
			observed, present := row[cond.Field]
			pass, err := evaluateCondition(cond, observed, present)
			if err != nil {
				return StateError, err.Error(), evidence
			}
			evidence = append(evidence, Evidence{
				Table:    a.Table,
				Field:    cond.Field,
				Expected: fmt.Sprintf("%s %v", cond.Op, cond.Value),
				Observed: observed,
			})
			if !pass {
				ok = false
				lastFailure = fmt.Sprintf("%s.%s = %v, expected %s %v",
					a.Table, cond.Field, observed, cond.Op, cond.Value)
			}
		}
		if ok {
			matched++
		}
	}

	switch require {
	case "all":
		if matched == len(rows) {
			return StatePass, "", evidence
		}
		return StateFail, lastFailure, evidence
	case "any":
		if matched > 0 {
			return StatePass, "", evidence
		}
		return StateFail, fmt.Sprintf("no row in %q satisfied the conditions", a.Table), evidence
	case "none":
		if matched == 0 {
			return StatePass, "", evidence
		}
		return StateFail, fmt.Sprintf("%d row(s) in %q matched a prohibited condition", matched, a.Table), evidence
	default:
		return StateError, fmt.Sprintf("unknown require mode %q", require), evidence
	}
}

func evaluateCondition(c Condition, observed interface{}, present bool) (bool, error) {
	switch c.Op {
	case "exists":
		return present, nil
	case "not_exists":
		return !present, nil
	}
	if !present {
		return false, nil
	}

	switch c.Op {
	case "eq":
		return equal(observed, c.Value), nil
	case "ne":
		return !equal(observed, c.Value), nil
	case "gt", "gte", "lt", "lte":
		o, ok1 := toFloat(observed)
		v, ok2 := toFloat(c.Value)
		if !ok1 || !ok2 {
			return false, fmt.Errorf("condition %s.%s: %v and %v are not both numeric", c.Op, c.Field, observed, c.Value)
		}
		switch c.Op {
		case "gt":
			return o > v, nil
		case "gte":
			return o >= v, nil
		case "lt":
			return o < v, nil
		default:
			return o <= v, nil
		}
	case "in":
		list, ok := c.Value.([]interface{})
		if !ok {
			return false, fmt.Errorf("condition in: value must be a list")
		}
		for _, item := range list {
			if equal(observed, item) {
				return true, nil
			}
		}
		return false, nil
	case "not_in":
		list, ok := c.Value.([]interface{})
		if !ok {
			return false, fmt.Errorf("condition not_in: value must be a list")
		}
		for _, item := range list {
			if equal(observed, item) {
				return false, nil
			}
		}
		return true, nil
	case "contains":
		return strings.Contains(
			strings.ToLower(fmt.Sprint(observed)),
			strings.ToLower(fmt.Sprint(c.Value)),
		), nil
	case "matches":
		re, err := regexp.Compile(fmt.Sprint(c.Value))
		if err != nil {
			return false, fmt.Errorf("condition matches: bad pattern %v: %w", c.Value, err)
		}
		return re.MatchString(fmt.Sprint(observed)), nil
	default:
		return false, fmt.Errorf("unknown operator %q", c.Op)
	}
}

func selectRows(rows []collect.Row, where map[string]interface{}) []collect.Row {
	if len(where) == 0 {
		return rows
	}
	out := []collect.Row{}
	for _, row := range rows {
		match := true
		for k, want := range where {
			if !equal(row[k], want) {
				match = false
				break
			}
		}
		if match {
			out = append(out, row)
		}
	}
	return out
}

func equal(a, b interface{}) bool {
	if a == nil || b == nil {
		return a == b
	}
	if af, ok := toFloat(a); ok {
		if bf, ok2 := toFloat(b); ok2 {
			return af == bf
		}
	}
	if ab, ok := a.(bool); ok {
		if bb, ok2 := b.(bool); ok2 {
			return ab == bb
		}
	}
	return strings.EqualFold(fmt.Sprint(a), fmt.Sprint(b))
}

func toFloat(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

func platformApplies(platforms []string, current string) bool {
	if len(platforms) == 0 {
		return true
	}
	for _, p := range platforms {
		if strings.EqualFold(p, current) || p == "*" {
			return true
		}
	}
	return false
}

// Summary aggregates results for the heartbeat and the compliance dashboard.
type Summary struct {
	Total         int `json:"total"`
	Pass          int `json:"pass"`
	Fail          int `json:"fail"`
	Error         int `json:"error"`
	NotApplicable int `json:"not_applicable"`
	// FailingActive counts only Active-lifecycle failures, i.e. what may
	// legitimately drive a finding. Shadow failures are measured, not actioned.
	FailingActive int `json:"failing_active"`
}

func Summarise(results []Result) Summary {
	s := Summary{Total: len(results)}
	for _, r := range results {
		switch r.State {
		case StatePass:
			s.Pass++
		case StateFail:
			s.Fail++
			if r.Actionable {
				s.FailingActive++
			}
		case StateError:
			s.Error++
		case StateNotApplicable:
			s.NotApplicable++
		}
	}
	return s
}
