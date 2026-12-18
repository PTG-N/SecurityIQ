package prevent

import (
	"fmt"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/tiset"
)

// Threat-intelligence hash layer (docs/agent/THREAT-INTEL.md 3.2): the
// pushed indicator set (ARTIFACT_KIND_INDICATOR_SET, parsed once per
// version by tiset.Shared) is consulted after the policy and hash-set allow
// lists and the hash-set block lists.
//
//   - block: a hit at or above the layer's min_confidence is a critical
//     finding (verdict malicious), quarantined through the decision-10 path
//     with every safeguard, also when auto_quarantine.enabled is false;
//   - audit: a medium finding (verdict suspicious), never quarantined;
//   - off, or no set: nothing.

// RuleThreatIntelHash is the rule name of indicator-set hash findings.
const RuleThreatIntelHash = "SIQ.ThreatIntel.Hash"

// tiFinding describes an indicator-set hash hit (raw_event findings[].threat_intel).
type tiFinding struct {
	SetVersion string `json:"set_version"`
	Type       string `json:"type"`
	Score      int    `json:"score"`
	Mode       string `json:"mode"`
}

func (t *tiFinding) raw() map[string]interface{} {
	return map[string]interface{}{"set_version": t.SetVersion, "type": t.Type, "score": t.Score, "mode": t.Mode}
}

// setIndicators attaches the indicator set to a hash set; the hash layer
// switch comes from the set's own signed header.
func (hs *HashSet) setIndicators(s *tiset.Set) {
	if s == nil || !s.Layers.Hash.Active() {
		return
	}
	hs.ti = s
	if s.HasSHA1() {
		hs.needSHA1 = true
	}
	if s.HasMD5() {
		hs.needMD5 = true
	}
}

// lookupIndicators is the indicator-set part of LookupDigests.
func (hs *HashSet) lookupIndicators(d digests) (allowed bool, b *blockInfo) {
	if hs.ti == nil {
		return false, nil
	}
	allowed, hit := hs.ti.LookupHash(tiset.HashDigests{SHA256: d.sha256, SHA1: d.sha1, MD5: d.md5, HasSHA1: d.hasSHA1, HasMD5: d.hasMD5})
	if allowed || hit == nil {
		return allowed, nil
	}
	l := hs.ti.Layers.Hash
	if hit.Score < l.MinConfidence {
		return false, nil
	}
	sev := events.SevMedium
	if l.Block() {
		sev = events.SevCritical
	}
	return false, &blockInfo{
		name:     fmt.Sprintf("threat-intelligence indicator (%s, score %d, set %s)", hit.Type, hit.Score, hs.ti.Version()),
		severity: sev, source: RuleThreatIntelHash, algo: hit.Type,
		ti: &tiFinding{SetVersion: hs.ti.Version(), Type: hit.Type, Score: hit.Score, Mode: l.Mode},
	}
}

// indicatorsBlock reports whether f is an indicator-set finding in block mode.
func indicatorsBlock(f Finding) bool {
	return f.ThreatIntel != nil && f.ThreatIntel.Mode == tiset.ModeBlock
}

// loadIndicators reads the shared indicator set. On an error the last good
// set is returned with the reason (the module reports it as degraded).
func loadIndicators(rt module.Runtime, c *tiset.Cache) (*tiset.Set, string) {
	if c == nil {
		c = tiset.Shared
	}
	s, err := c.Load(rt)
	if err != nil {
		return s, err.Error()
	}
	return s, ""
}

// ArtefactInstalled implements module.ArtefactWatcher: a new hash set, YARA
// set or indicator set is read at once instead of at the next 5-minute poll.
func (m *Module) ArtefactInstalled(kind, _ string) {
	switch kind {
	case module.ArtefactHashSet, module.ArtefactYaraSet, module.ArtefactIndicatorSet:
		select {
		case m.pushedNow <- struct{}{}:
		default:
		}
	}
}

var _ module.ArtefactWatcher = (*Module)(nil)
