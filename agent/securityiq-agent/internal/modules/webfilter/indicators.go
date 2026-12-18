package webfilter

import (
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/tiset"
)

// Threat-intelligence domain layer (docs/agent/THREAT-INTEL.md 3.2). The
// pushed indicator set (ARTIFACT_KIND_INDICATOR_SET, shared parsed copy in
// tiset.Shared) is consulted after the policy's allow list, block list and
// categories, so those win. An allow entry of the set stops an indicator.
// block: the name gets the block answer; audit: it resolves normally and a
// web_block with response_status detected is reported.

type tiInfo struct {
	version string
	score   int
	mode    string
}

func (e *engine) decideIndicators(name string) verdict {
	if e.ti == nil {
		return verdict{}
	}
	l := e.ti.Layers.Domain
	allowed, hit := e.ti.LookupDomain(name)
	if allowed || hit == nil || hit.Score < l.MinConfidence {
		return verdict{}
	}
	v := verdict{reason: ReasonThreatIntel, match: hit.Value, ti: &tiInfo{version: e.ti.Version(), score: hit.Score, mode: l.Mode}}
	if l.Block() {
		v.block = true
	} else {
		v.audit = true
	}
	return v
}

// loadIndicatorsLocked reads the shared indicator set (re-verified on every
// read). A set that is refused keeps the last good one; the reason shows in
// health.
func (m *Module) loadIndicatorsLocked() {
	if m.rt == nil {
		return
	}
	c := m.tiCache
	if c == nil {
		c = tiset.Shared
	}
	s, err := c.Load(m.rt)
	prevV, prevErr := m.tiSet.Version(), m.tiErr
	m.tiSet, m.tiErr = s, ""
	if err != nil {
		m.tiErr = err.Error()
	}
	if s.Version() != prevV || m.tiErr != prevErr {
		if m.tiErr != "" {
			m.rt.Logger().Printf("indicator set refused (keeping %q): %s", s.Version(), m.tiErr)
		} else if s != nil {
			m.rt.Logger().Printf("%s loaded", s.Summary())
		}
	}
}

func (m *Module) indicatorsForEngineLocked() *tiset.Set {
	if m.tiSet == nil || !m.tiSet.Layers.Domain.Active() {
		return nil
	}
	return m.tiSet
}

func tiRaw(v verdict, raw map[string]interface{}) (events.Severity, events.ResponseStatus) {
	if v.ti == nil {
		return "", ""
	}
	raw["threat_intel"] = map[string]interface{}{"set_version": v.ti.version, "score": v.ti.score, "mode": v.ti.mode}
	if v.audit {
		return events.SevMedium, events.RespDetected
	}
	return events.SevMedium, events.RespBlocked
}

// ArtefactInstalled implements module.ArtefactWatcher: new category lists and
// indicator sets apply at once instead of at the next 5-minute poll.
func (m *Module) ArtefactInstalled(kind, _ string) {
	if kind != module.ArtefactWebCategories && kind != module.ArtefactIndicatorSet {
		return
	}
	go m.ReloadCategories()
}

var _ module.ArtefactWatcher = (*Module)(nil)

// tiDetailLocked is the indicator part of the health detail.
func (m *Module) tiDetailLocked() string {
	if s := m.tiSet; s != nil {
		return "; " + s.Summary() + " domain layer " + s.Layers.Domain.Mode
	}
	return ""
}
