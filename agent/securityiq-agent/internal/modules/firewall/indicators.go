package firewall

import (
	"fmt"
	"github.com/securityiq/agent/internal/module"
	"net/netip"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/tiset"
)

// Threat-intelligence IP layer (docs/agent/THREAT-INTEL.md 3.2).
//
// audit (default): every telemetry network_connect to or from an indicator
// address is reported as firewall_block (rule ti-indicator, response_status
// detected). Nothing on the device changes.
//
// block: the indicator addresses become the rule group ti-indicators, in
// front of the policy's rules, but ONLY when APPLY_FIREWALL_POLICY applies
// the section (rule 7). The addresses are kept in the applied record, so the
// start-up re-apply and a rollback install exactly what the command
// applied; a newer set waits for the next apply. Addresses covering a
// control-plane endpoint are dropped, and the module's control-plane check
// runs on the whole rule set as always. In an audit-mode firewall policy the
// group is audit too.

const (
	// TIRuleID is the rule id of indicator events and the prefix of the
	// indicator rule ids (ti-indicator.o1, ti-indicator.i1, ...).
	TIRuleID    = "ti-indicator"
	tiGroup     = "ti-indicators"
	tiMaxAddrs  = 8192
	tiChunk     = 256
	tiPoll      = 5 * time.Minute
	tiEventRate = 5
)

// loadIndicatorsLocked refreshes the shared indicator set.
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

// tiHealthLocked is the indicator part of the health detail.
func (m *Module) tiHealthLocked() string {
	s := m.tiSet
	if s == nil && m.tiErr == "" {
		return ""
	}
	var b strings.Builder
	if s != nil {
		fmt.Fprintf(&b, "; %s ip layer %s", s.Summary(), s.Layers.IP.Mode)
		if s.Layers.IP.Block() {
			switch {
			case m.applied == nil:
				b.WriteString(" (needs APPLY_FIREWALL_POLICY)")
			case m.applied.TIVersion != s.Version():
				fmt.Fprintf(&b, " (set %s pending apply; applied %q)", s.Version(), m.applied.TIVersion)
			default:
				fmt.Fprintf(&b, " (%d addresses applied)", len(m.applied.TIPrefixes))
			}
		}
	}
	if m.tiErr != "" {
		b.WriteString("; indicator set refused: " + m.tiErr)
	}
	return b.String()
}

// indicatorPrefixes picks the addresses of a block-mode set for an apply:
// score at or above the layer minimum, not allow-listed, not covering a
// control-plane endpoint, at most tiMaxAddrs.
func indicatorPrefixes(s *tiset.Set, eps []netip.AddrPort) (out []string, dropped int) {
	if s == nil || !s.Layers.IP.Block() {
		return nil, 0
	}
	pfs, dropped := s.IPPrefixes(s.Layers.IP.MinConfidence, tiMaxAddrs+len(eps))
	for _, p := range pfs {
		cp := false
		for _, ep := range eps {
			if p.Contains(ep.Addr().Unmap()) {
				cp = true
				break
			}
		}
		if cp || len(out) >= tiMaxAddrs {
			dropped++
			continue
		}
		out = append(out, p.String())
	}
	return out, dropped
}

// indicatorRules turns recorded prefixes into block rules (outbound and
// inbound, 256 addresses each) placed in front of the policy's rules.
func indicatorRules(prefixes []string) []cRule {
	var addrs []netip.Prefix
	for _, s := range prefixes {
		if p, err := tiset.ParsePrefix(s); err == nil {
			addrs = append(addrs, p)
		}
	}
	var out []cRule
	for i, n := 0, 1; i < len(addrs); i, n = i+tiChunk, n+1 {
		j := i + tiChunk
		if j > len(addrs) {
			j = len(addrs)
		}
		chunk := addrs[i:j]
		out = append(out,
			cRule{ID: fmt.Sprintf("%s.o%d", TIRuleID, n), Name: "threat-intelligence indicators (outbound)", Group: tiGroup,
				Proto: protoAny, Addrs: chunk, Profiles: profAll},
			cRule{ID: fmt.Sprintf("%s.i%d", TIRuleID, n), Name: "threat-intelligence indicators (inbound)", Group: tiGroup,
				Inbound: true, Proto: protoAny, Addrs: chunk, Profiles: profAll})
	}
	return out
}

// withIndicators puts a record's indicator rules in front of the effective rules.
func withIndicators(rec *record, eff []cRule) []cRule {
	if rec == nil || len(rec.TIPrefixes) == 0 {
		return eff
	}
	return append(indicatorRules(rec.TIPrefixes), eff...)
}

// observeIndicators reports a connection to or from an indicator address
// (audit, or block while the set is not applied). It never changes the device.
func (m *Module) observeIndicators(e events.Event) {
	n := e.Network
	if n == nil {
		return
	}
	inbound := n.Direction == "inbound"
	remoteS, rport, localS, lport := n.DstIP, n.DstPort, n.SrcIP, n.SrcPort
	if inbound {
		remoteS, rport, localS, lport = n.SrcIP, n.SrcPort, n.DstIP, n.DstPort
	}
	remote, err := netip.ParseAddr(remoteS)
	if err != nil {
		return
	}
	m.mu.Lock()
	s := m.tiSet
	if s == nil || !s.Layers.IP.Active() || m.rt == nil {
		m.mu.Unlock()
		return
	}
	enforced := s.Layers.IP.Block() && m.applied != nil && m.applied.TIVersion == s.Version()
	if enforced {
		m.mu.Unlock()
		return // the kernel rules report their own blocks
	}
	allowed, hit := s.LookupIP(remote)
	if allowed || hit == nil || hit.Score < s.Layers.IP.MinConfidence {
		m.mu.Unlock()
		return
	}
	dir := "outbound"
	if inbound {
		dir = "inbound"
	}
	if !m.allowEventLocked("ti|"+dir+"|"+remote.String(), tiEventRate) {
		m.mu.Unlock()
		return
	}
	rt := m.rt
	m.mu.Unlock()
	local, _ := netip.ParseAddr(localS)
	net := &events.Network{Protocol: strings.ToLower(n.Protocol), Direction: dir}
	if inbound {
		net.SrcIP, net.SrcPort, net.DstIP, net.DstPort = remote.String(), rport, addrString(local), lport
	} else {
		net.SrcIP, net.SrcPort, net.DstIP, net.DstPort = addrString(local), lport, remote.String(), rport
	}
	raw := map[string]interface{}{"mode": "audit", "source": "indicator_set",
		"threat_intel": map[string]interface{}{"set_version": s.Version(), "score": hit.Score, "match": hit.Value, "mode": s.Layers.IP.Mode}}
	if s.Layers.IP.Block() {
		raw["pending_apply"] = true
	}
	var proc *events.Process
	if e.Process != nil {
		p := *e.Process
		proc = &p
	}
	_ = rt.Emit(events.Event{Type: events.FirewallBlock, Severity: events.SevMedium, OccurredAt: m.now().UTC(), Network: net, Process: proc,
		ResponseStatus: events.RespDetected, Rule: &events.Rule{ID: TIRuleID, Description: "threat-intelligence indicator address"}, Raw: raw})
}

// ArtefactInstalled implements module.ArtefactWatcher: a new indicator set
// is read at once (for audit reports and health). It never changes the
// device: block-mode addresses still wait for APPLY_FIREWALL_POLICY.
func (m *Module) ArtefactInstalled(kind, _ string) {
	if kind != module.ArtefactIndicatorSet {
		return
	}
	go func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.loadIndicatorsLocked()
		m.setHealthLocked()
	}()
}

var _ module.ArtefactWatcher = (*Module)(nil)
