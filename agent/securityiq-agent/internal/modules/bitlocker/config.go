package bitlocker

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/securityiq/agent/internal/escrow"
)

// Policy is the `bitlocker` section (CONTRACTS.md; BITLOCKER-RANSOMWARE.md 2).
type Policy struct {
	Enabled           bool   `json:"enabled"`
	EscrowPublicKey   string `json:"escrow_public_key,omitempty"`
	EscrowKeyID       string `json:"escrow_key_id,omitempty"`
	AllowAddProtector bool   `json:"allow_add_protector,omitempty"`
	ReportInterval    string `json:"report_interval,omitempty"`

	key      *ecdh.PublicKey
	interval time.Duration
}

const (
	defaultReportInterval = 6 * time.Hour
	minReportInterval     = 15 * time.Minute
	maxReportInterval     = 24 * time.Hour
)

var keyIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// ParsePolicy parses and checks the section strictly. An empty section is
// the default: disabled.
func ParsePolicy(raw json.RawMessage) (*Policy, error) {
	p := &Policy{interval: defaultReportInterval}
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return p, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(p); err != nil {
		return nil, fmt.Errorf("bitlocker policy: %v", err)
	}
	if p.ReportInterval != "" {
		d, err := time.ParseDuration(p.ReportInterval)
		if err != nil || d < minReportInterval || d > maxReportInterval {
			return nil, fmt.Errorf("bitlocker policy: report_interval must be a duration of %s-%s", minReportInterval, maxReportInterval)
		}
		p.interval = d
	}
	if !p.Enabled {
		return p, nil
	}
	if !keyIDRe.MatchString(p.EscrowKeyID) {
		return nil, errors.New("bitlocker policy: escrow_key_id is required when enabled")
	}
	der, err := base64.StdEncoding.DecodeString(p.EscrowPublicKey)
	if err != nil || len(der) == 0 {
		return nil, errors.New("bitlocker policy: escrow_public_key must be base64 DER (SubjectPublicKeyInfo, P-256)")
	}
	if p.key, err = escrow.ParsePublicKey(der); err != nil {
		return nil, fmt.Errorf("bitlocker policy: %v", err)
	}
	return p, nil
}
