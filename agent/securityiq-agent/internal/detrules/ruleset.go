package detrules

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// RuleSetFormat is the format line of a pushed rule set.
const RuleSetFormat = "securityiq.detection-rules/v1"

// Caps of a rule set (DETECTION-CONTENT.md 3).
const (
	MaxRules      = 2000
	MaxExceptions = 5000
	MaxSetBytes   = 4 << 20
)

// Exception suppresses one rule's hits whose anchor matches a typed test.
type Exception struct {
	ID        string    `json:"id"`
	Rule      string    `json:"rule"`
	Field     string    `json:"field"`
	Op        string    `json:"op"`
	Value     string    `json:"value"`
	ExpiresAt time.Time `json:"expires_at"`
}

// RuleSet is a verified, compiled rule set.
type RuleSet struct {
	Format         string            `json:"format"`
	Version        string            `json:"version"`
	IssuedAt       time.Time         `json:"issued_at"`
	LibraryVersion string            `json:"library_version"`
	Rules          []json.RawMessage `json:"rules"`
	Exceptions     []Exception       `json:"exceptions"`

	Compiled []*Compiled `json:"-"`
	byRule   map[string][]Exception
}

var (
	versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)
	excIDRe   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z_-]{0,63}$`)
)

// ParseRuleSet decodes and validates a whole rule set. Any error refuses
// the set (fail closed).
func ParseRuleSet(data []byte) (*RuleSet, error) {
	if len(data) == 0 || len(data) > MaxSetBytes {
		return nil, fmt.Errorf("rule set must be 1 byte to %d bytes", MaxSetBytes)
	}
	var s RuleSet
	if err := decodeStrict(data, &s); err != nil {
		return nil, fmt.Errorf("rule set: %w", err)
	}
	if s.Format != RuleSetFormat {
		return nil, fmt.Errorf("rule set format %q, want %s", s.Format, RuleSetFormat)
	}
	if !versionRe.MatchString(s.Version) || !versionRe.MatchString(s.LibraryVersion) {
		return nil, fmt.Errorf("rule set version and library_version are required")
	}
	if s.IssuedAt.IsZero() {
		return nil, fmt.Errorf("rule set issued_at is required")
	}
	if len(s.Rules) > MaxRules || len(s.Exceptions) > MaxExceptions {
		return nil, fmt.Errorf("rule set holds more than %d rules or %d exceptions", MaxRules, MaxExceptions)
	}
	ids := map[string]bool{}
	for i, raw := range s.Rules {
		var r Rule
		if err := decodeStrict(raw, &r); err != nil {
			return nil, fmt.Errorf("rule set rule %d: %w", i, err)
		}
		if r.Lifecycle != "shadow" && r.Lifecycle != "active" {
			return nil, fmt.Errorf("rule set rule %s: lifecycle must be shadow or active", r.ID)
		}
		c, err := Compile(&r)
		if err != nil {
			return nil, err
		}
		if ids[r.ID] {
			return nil, fmt.Errorf("rule set repeats rule %s", r.ID)
		}
		ids[r.ID] = true
		s.Compiled = append(s.Compiled, c)
	}
	s.byRule = map[string][]Exception{}
	excIDs := map[string]bool{}
	for _, x := range s.Exceptions {
		if err := x.validate(ids); err != nil {
			return nil, err
		}
		if excIDs[x.ID] {
			return nil, fmt.Errorf("rule set repeats exception %s", x.ID)
		}
		excIDs[x.ID] = true
		s.byRule[x.Rule] = append(s.byRule[x.Rule], x)
	}
	return &s, nil
}

var exceptionOps = map[string]bool{"equals": true, "contains": true, "startswith": true, "endswith": true}

func (x *Exception) validate(rules map[string]bool) error {
	if !excIDRe.MatchString(x.ID) {
		return fmt.Errorf("exception id %q is invalid", x.ID)
	}
	if !rules[x.Rule] {
		return fmt.Errorf("exception %s names rule %q, which is not in the set", x.ID, x.Rule)
	}
	if k, ok := Fields[x.Field]; !ok || k != kindText {
		return fmt.Errorf("exception %s: field %q must be a text field of the catalogue", x.ID, x.Field)
	}
	if !exceptionOps[x.Op] {
		return fmt.Errorf("exception %s: op must be equals, contains, startswith or endswith", x.ID)
	}
	if x.Value == "" || len(x.Value) > MaxValueLen {
		return fmt.Errorf("exception %s: value must be 1-%d characters", x.ID, MaxValueLen)
	}
	if x.ExpiresAt.IsZero() {
		return fmt.Errorf("exception %s: expires_at is required", x.ID)
	}
	return nil
}

// Suppressed returns the id of the first unexpired exception of the hit's
// rule that matches the anchor event, or "".
func (s *RuleSet) Suppressed(h Hit, now time.Time) string {
	return MatchException(s.byRule[h.Rule.Rule.ID], h.Anchor, now)
}

// MatchException returns the id of the first unexpired exception in list
// that matches ev, or "".
func MatchException(list []Exception, e *events.Event, now time.Time) string {
	ev := &record{e: e}
	for _, x := range list {
		if !now.Before(x.ExpiresAt) {
			continue
		}
		v := ev.get(x.Field)
		if !v.ok {
			continue
		}
		t, want := asciiLower(v.text), asciiLower(x.Value)
		ok := false
		switch x.Op {
		case "equals":
			ok = t == want
		case "contains":
			ok = strings.Contains(t, want)
		case "startswith":
			ok = strings.HasPrefix(t, want)
		case "endswith":
			ok = strings.HasSuffix(t, want)
		}
		if ok {
			return x.ID
		}
	}
	return ""
}
