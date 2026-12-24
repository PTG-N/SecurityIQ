package detrules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
)

// matcher is one compiled `field|modifiers: values` entry.
type matcher struct {
	field  string
	op     string // equals | contains | startswith | endswith | re | gt | gte | lt | lte | exists
	all    bool
	cased  bool
	texts  []string // lower-cased unless cased
	nums   []float64
	res    []*regexp.Regexp
	exists bool
}

// selection is a list of objects (OR) of matchers (AND).
type selection struct {
	name    string
	objects [][]matcher
}

// Compiled is a validated, ready-to-evaluate rule.
type Compiled struct {
	Rule       *Rule
	types      map[string]bool
	selections []selection
	cond       *node
	seqIdx     []int // temporal_ordered: selection indexes
}

var modifiers = map[string]bool{
	"contains": true, "startswith": true, "endswith": true, "re": true,
	"gt": true, "gte": true, "lt": true, "lte": true, "exists": true, "all": true, "cased": true,
}

// Compile validates a rule completely and compiles it.
func Compile(r *Rule) (*Compiled, error) {
	if err := r.validateHeader(); err != nil {
		return nil, err
	}
	bad := func(f string, a ...interface{}) error {
		return fmt.Errorf("rule %s: %s", r.ID, fmt.Sprintf(f, a...))
	}
	var det map[string]json.RawMessage
	if err := decodeStrict(r.Detection, &det); err != nil || det == nil {
		return nil, bad("detection must be an object of selections and a condition")
	}
	condRaw, ok := det["condition"]
	if !ok {
		return nil, bad("detection.condition is required")
	}
	var cond string
	if err := json.Unmarshal(condRaw, &cond); err != nil {
		return nil, bad("detection.condition must be a string")
	}
	delete(det, "condition")
	if len(det) == 0 || len(det) > MaxSelections {
		return nil, bad("detection needs 1-%d selections", MaxSelections)
	}
	c := &Compiled{Rule: r, types: map[string]bool{}}
	for _, t := range r.Logsource.EventTypes {
		c.types[t] = true
	}
	names := sortedKeys(det)
	for _, name := range names {
		if !selNameRe.MatchString(name) || name == "them" || name == "and" || name == "or" || name == "not" || name == "of" || name == "all" || name == "any" {
			return nil, bad("invalid selection name %q", name)
		}
		s, err := compileSelection(name, det[name])
		if err != nil {
			return nil, bad("selection %s: %v", name, err)
		}
		c.selections = append(c.selections, s)
	}
	n, used, err := parseCondition(cond, names)
	if err != nil {
		return nil, bad("%v", err)
	}
	c.cond = n
	if cr := r.Correlation; cr != nil {
		if err := c.compileCorrelation(cr, names, used); err != nil {
			return nil, bad("correlation: %v", err)
		}
	}
	for i, name := range names {
		if !used[i] {
			return nil, bad("selection %s is not used by the condition or the sequence", name)
		}
	}
	return c, nil
}

func (c *Compiled) compileCorrelation(cr *Correlation, names []string, used map[int]bool) error {
	if cr.TimespanS < 1 || cr.TimespanS > MaxTimespan {
		return fmt.Errorf("timespan_s must be 1-%d", MaxTimespan)
	}
	if len(cr.GroupBy) > MaxGroupBy {
		return fmt.Errorf("group_by holds at most %d fields", MaxGroupBy)
	}
	for _, f := range cr.GroupBy {
		if _, ok := Fields[f]; !ok {
			return fmt.Errorf("group_by field %q is not in the catalogue", f)
		}
	}
	switch cr.Type {
	case "event_count":
		if cr.Gte < 2 || cr.Gte > MaxGte {
			return fmt.Errorf("gte must be 2-%d", MaxGte)
		}
		if cr.Field != "" || len(cr.Sequence) > 0 {
			return fmt.Errorf("event_count takes no field or sequence")
		}
		if cr.WeightField != "" {
			if k, ok := Fields[cr.WeightField]; !ok || k != kindNumber {
				return fmt.Errorf("weight_field must be a numeric catalogue field")
			}
		}
	case "value_count":
		if cr.Gte < 2 || cr.Gte > MaxGte {
			return fmt.Errorf("gte must be 2-%d", MaxGte)
		}
		if _, ok := Fields[cr.Field]; !ok {
			return fmt.Errorf("field %q is not in the catalogue", cr.Field)
		}
		if len(cr.Sequence) > 0 || cr.WeightField != "" {
			return fmt.Errorf("value_count takes no sequence or weight_field")
		}
	case "temporal_ordered":
		if len(cr.Sequence) < 2 || len(cr.Sequence) > MaxSequence {
			return fmt.Errorf("sequence must name 2-%d selections", MaxSequence)
		}
		if cr.Gte != 0 || cr.Field != "" || cr.WeightField != "" {
			return fmt.Errorf("temporal_ordered takes no gte, field or weight_field")
		}
		for _, s := range cr.Sequence {
			idx := -1
			for i, n := range names {
				if n == s {
					idx = i
				}
			}
			if idx < 0 {
				return fmt.Errorf("sequence names unknown selection %q", s)
			}
			used[idx] = true
			c.seqIdx = append(c.seqIdx, idx)
		}
	default:
		return fmt.Errorf("type must be event_count, value_count or temporal_ordered")
	}
	return nil
}

func compileSelection(name string, raw json.RawMessage) (selection, error) {
	s := selection{name: name}
	raw = bytes.TrimSpace(raw)
	var objs []json.RawMessage
	if len(raw) > 0 && raw[0] == '[' {
		if err := json.Unmarshal(raw, &objs); err != nil {
			return s, fmt.Errorf("must be an object or a list of objects")
		}
		if len(objs) == 0 || len(objs) > MaxObjectsPerSel {
			return s, fmt.Errorf("a list needs 1-%d objects", MaxObjectsPerSel)
		}
	} else {
		objs = []json.RawMessage{raw}
	}
	for _, o := range objs {
		var m map[string]json.RawMessage
		if err := decodeStrict(o, &m); err != nil || m == nil {
			return s, fmt.Errorf("must be an object or a list of objects")
		}
		if len(m) == 0 || len(m) > MaxKeysPerObject {
			return s, fmt.Errorf("an object needs 1-%d keys", MaxKeysPerObject)
		}
		var ms []matcher
		for _, k := range sortedKeys(m) {
			mt, err := compileMatcher(k, m[k])
			if err != nil {
				return s, err
			}
			ms = append(ms, mt)
		}
		s.objects = append(s.objects, ms)
	}
	return s, nil
}

func compileMatcher(key string, raw json.RawMessage) (matcher, error) {
	parts := strings.Split(key, "|")
	field := parts[0]
	kind, ok := Fields[field]
	if !ok {
		return matcher{}, fmt.Errorf("field %q is not in the catalogue", field)
	}
	m := matcher{field: field, op: "equals"}
	opSet := false
	seen := map[string]bool{}
	for _, mod := range parts[1:] {
		if !modifiers[mod] || seen[mod] {
			return m, fmt.Errorf("%s: invalid or repeated modifier %q", key, mod)
		}
		seen[mod] = true
		switch mod {
		case "all":
			m.all = true
		case "cased":
			m.cased = true
		default:
			if opSet {
				return m, fmt.Errorf("%s: only one comparison modifier", key)
			}
			m.op, opSet = mod, true
		}
	}
	// Values: a scalar or a list of scalars.
	var vals []interface{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &vals); err != nil {
			return m, fmt.Errorf("%s: values must be scalars", key)
		}
	} else {
		var v interface{}
		if err := json.Unmarshal(trimmed, &v); err != nil {
			return m, fmt.Errorf("%s: invalid value", key)
		}
		vals = []interface{}{v}
	}
	if len(vals) == 0 || len(vals) > MaxValuesPerKey {
		return m, fmt.Errorf("%s: 1-%d values", key, MaxValuesPerKey)
	}
	if m.all && len(vals) < 2 {
		return m, fmt.Errorf("%s: |all needs at least two values", key)
	}
	switch m.op {
	case "exists":
		b, ok := vals[0].(bool)
		if len(vals) != 1 || !ok || m.all || m.cased {
			return m, fmt.Errorf("%s: exists takes one boolean", key)
		}
		m.exists = b
		return m, nil
	case "gt", "gte", "lt", "lte":
		if kind != kindNumber {
			return m, fmt.Errorf("%s: numeric comparison on a non-numeric field", key)
		}
		if m.cased {
			return m, fmt.Errorf("%s: cased applies to text only", key)
		}
		for _, v := range vals {
			f, ok := v.(float64)
			if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
				return m, fmt.Errorf("%s: numeric comparison needs numbers", key)
			}
			m.nums = append(m.nums, f)
		}
		return m, nil
	}
	for _, v := range vals {
		var t string
		switch x := v.(type) {
		case string:
			t = x
		case float64:
			if m.op != "equals" {
				return m, fmt.Errorf("%s: text modifiers need text values", key)
			}
			t = formatNumber(x)
		case bool:
			if m.op != "equals" {
				return m, fmt.Errorf("%s: text modifiers need text values", key)
			}
			t = "false"
			if x {
				t = "true"
			}
		default:
			return m, fmt.Errorf("%s: values must be strings, numbers or booleans", key)
		}
		if t == "" || len(t) > MaxValueLen {
			return m, fmt.Errorf("%s: values must be 1-%d characters", key, MaxValueLen)
		}
		if m.op == "re" {
			if err := checkPortableRegex(t); err != nil {
				return m, fmt.Errorf("%s: %v", key, err)
			}
			pat := t
			if !m.cased {
				pat = "(?i)" + pat
			}
			m.res = append(m.res, regexp.MustCompile(pat))
			continue
		}
		if !m.cased {
			t = asciiLower(t)
		}
		m.texts = append(m.texts, t)
	}
	return m, nil
}

// match tests one matcher against a record.
func (m *matcher) match(r *record) bool {
	v := r.get(m.field)
	if m.op == "exists" {
		return v.ok == m.exists
	}
	if !v.ok {
		return false
	}
	switch m.op {
	case "gt", "gte", "lt", "lte":
		if !v.isNum {
			return false
		}
		return m.combine(len(m.nums), func(i int) bool {
			switch m.op {
			case "gt":
				return v.num > m.nums[i]
			case "gte":
				return v.num >= m.nums[i]
			case "lt":
				return v.num < m.nums[i]
			}
			return v.num <= m.nums[i]
		})
	case "re":
		return m.combine(len(m.res), func(i int) bool { return m.res[i].MatchString(v.text) })
	}
	t := v.text
	if !m.cased {
		t = asciiLower(t)
	}
	return m.combine(len(m.texts), func(i int) bool {
		switch m.op {
		case "contains":
			return strings.Contains(t, m.texts[i])
		case "startswith":
			return strings.HasPrefix(t, m.texts[i])
		case "endswith":
			return strings.HasSuffix(t, m.texts[i])
		}
		return t == m.texts[i]
	})
}

func (m *matcher) combine(n int, f func(int) bool) bool {
	if m.all {
		for i := 0; i < n; i++ {
			if !f(i) {
				return false
			}
		}
		return true
	}
	for i := 0; i < n; i++ {
		if f(i) {
			return true
		}
	}
	return false
}

func (s *selection) match(r *record) bool {
	for _, obj := range s.objects {
		ok := true
		for i := range obj {
			if !obj[i].match(r) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
