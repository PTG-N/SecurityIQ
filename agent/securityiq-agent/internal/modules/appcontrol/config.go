package appcontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// Config is the `appcontrol` policy section (APP-CONTROL.md 5.1). The
// server writes it; unknown keys are refused.
type Config struct {
	Enabled            bool   `json:"enabled"`
	Mode               string `json:"mode"`
	PolicyKey          string `json:"policy_key"`
	PolicyVersion      string `json:"policy_version"`
	BaseXML            string `json:"base_xml"`
	SupplementalXML    string `json:"supplemental_xml"`
	EventRatePerMinute int    `json:"event_rate_per_minute"`
}

const (
	maxSectionBytes      = 4 << 20
	defaultEventRate     = 120
	minEventRate         = 10
	maxEventRate         = 1000
	ModeAudit            = "audit"
	ModeEnforce          = "enforce"
	policyKeyPatternText = `^[a-z0-9][a-z0-9._-]{0,63}$`
)

var policyKeyRe = regexp.MustCompile(policyKeyPatternText)

// policy is a parsed, validated section.
type policy struct {
	Raw       []byte
	Hash      string
	Enabled   bool
	Mode      string
	Key       string
	Version   string
	EventRate int
	Base      *SiPolicy
	Supp      *SiPolicy // nil: no supplemental
}

func sectionHash(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

// parsePolicy validates the section and both policy documents. A nil or
// null section is the default (disabled).
func parsePolicy(raw json.RawMessage) (*policy, error) {
	p := &policy{Raw: append([]byte(nil), raw...), Hash: sectionHash(raw), Mode: ModeAudit, EventRate: defaultEventRate}
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return p, nil
	}
	if len(raw) > maxSectionBytes {
		return nil, fmt.Errorf("appcontrol policy: larger than %d bytes", maxSectionBytes)
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("appcontrol policy: %w", err)
	}
	if dec.More() {
		return nil, errors.New("appcontrol policy: trailing data")
	}
	bad := func(format string, a ...interface{}) (*policy, error) {
		return nil, fmt.Errorf("appcontrol policy: "+format, a...)
	}
	switch cfg.Mode {
	case "", ModeAudit:
		p.Mode = ModeAudit
	case ModeEnforce:
		p.Mode = ModeEnforce
	default:
		return bad("mode %q: audit or enforce", cfg.Mode)
	}
	if cfg.PolicyKey != "" && !policyKeyRe.MatchString(cfg.PolicyKey) {
		return bad("policy_key %q refused", cfg.PolicyKey)
	}
	p.Key = cfg.PolicyKey
	switch {
	case cfg.EventRatePerMinute == 0:
	case cfg.EventRatePerMinute < minEventRate || cfg.EventRatePerMinute > maxEventRate:
		return bad("event_rate_per_minute %d: %d-%d", cfg.EventRatePerMinute, minEventRate, maxEventRate)
	default:
		p.EventRate = cfg.EventRatePerMinute
	}
	p.Enabled = cfg.Enabled
	if !cfg.Enabled {
		if cfg.BaseXML != "" || cfg.SupplementalXML != "" {
			return bad("enabled is false but policy XML is present")
		}
		return p, nil
	}
	if !versionRe.MatchString(cfg.PolicyVersion) || !versionInRange(cfg.PolicyVersion) {
		return bad("policy_version %q: a.b.c.d, each 0-65535", cfg.PolicyVersion)
	}
	p.Version = cfg.PolicyVersion
	if cfg.BaseXML == "" {
		return bad("base_xml is required when enabled")
	}
	base, err := ParseSiPolicy([]byte(cfg.BaseXML), maxBaseXML)
	if err != nil {
		return bad("base_xml: %v", err)
	}
	if err := base.CheckBase(p.Mode == ModeAudit); err != nil {
		return bad("base_xml: %v", err)
	}
	if base.Version != p.Version {
		return bad("base_xml: VersionEx %s differs from policy_version %s", base.Version, p.Version)
	}
	p.Base = base
	if cfg.SupplementalXML != "" {
		supp, err := ParseSiPolicy([]byte(cfg.SupplementalXML), maxSuppXML)
		if err != nil {
			return bad("supplemental_xml: %v", err)
		}
		if err := supp.CheckSupplemental(); err != nil {
			return bad("supplemental_xml: %v", err)
		}
		if supp.Version != p.Version {
			return bad("supplemental_xml: VersionEx %s differs from policy_version %s", supp.Version, p.Version)
		}
		p.Supp = supp
	}
	return p, nil
}

// files returns the policy files to deploy, base first, with the base in
// the asked mode (audit=true builds the guardrail audit variant).
func (p *policy) files(audit bool) []PolicyFile {
	out := []PolicyFile{{ID: BasePolicyID, XML: p.Base.WithMode(audit).Marshal()}}
	if p.Supp != nil {
		out = append(out, PolicyFile{ID: SupplementalPolicyID, XML: p.Supp.Marshal()})
	}
	return out
}
