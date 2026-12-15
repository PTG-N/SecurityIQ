package accesspolicy

import (
	"strings"
	"time"
)

// Deny reasons. A closed set: events, the console and the tunnel's
// x-siq-deny header use exactly these strings.
const (
	ReasonAllowed        = "allowed"
	ReasonPolicyStale    = "policy_stale"
	ReasonUnknownDevice  = "unknown_device"
	ReasonNotAnApp       = "not_an_app"
	ReasonWrongGateway   = "wrong_gateway"
	ReasonIsolated       = "device_isolated"
	ReasonRuleDeny       = "rule_deny"
	ReasonPostureStale   = "posture_stale"
	ReasonAgentUnhealthy = "agent_unhealthy"
	ReasonPostureFailed  = "posture_failed"
	ReasonNoRule         = "no_matching_rule"
	// Raised outside Decide, by the gateway or the agent:
	ReasonBlockedTarget = "blocked_target" // a name resolved to a forbidden address
	ReasonDialFailed    = "dial_failed"
	ReasonGatewayDown   = "gateway_unreachable"
	ReasonRevoked       = "revoked_by_policy" // an open connection closed by a refresh
)

// Request is one connection to decide.
type Request struct {
	DeviceID   string
	CertSHA256 string // lowercase hex SHA-256 of the presented leaf certificate
	AppID      string // as the device asked; "" means find the app by target
	Host       string // name or IP literal, as the device asked
	Port       uint16
	GatewayID  string
}

// Decision is the outcome.
type Decision struct {
	Allow  bool
	Reason string
	AppID  string
	RuleID string
}

// Decide evaluates a request at now (docs/agent/ZTNA-SWG-DESIGN.md 3.3).
// The first failing check wins; no matching rule is a deny.
func (p *Policy) Decide(r Request, now time.Time) Decision {
	if p == nil || p.Stale(now) {
		return Decision{Reason: ReasonPolicyStale, AppID: r.AppID}
	}
	dev := p.devices[r.DeviceID]
	if dev == nil || !hasFold(dev.CertSHA256, r.CertSHA256) {
		return Decision{Reason: ReasonUnknownDevice, AppID: r.AppID}
	}
	var app *Matcher
	if r.AppID != "" {
		if m := p.apps[r.AppID]; m != nil && m.Matches(r.Host, r.Port) {
			app = m
		}
	} else {
		for _, m := range p.order {
			if m.Matches(r.Host, r.Port) {
				app = m
				break
			}
		}
	}
	if app == nil {
		return Decision{Reason: ReasonNotAnApp, AppID: r.AppID}
	}
	d := Decision{AppID: app.App.ID}
	if !app.OnGateway(r.GatewayID) {
		d.Reason = ReasonWrongGateway
		return d
	}
	if dev.Isolated {
		d.Reason = ReasonIsolated
		return d
	}
	for _, rule := range p.rules[app.App.ID] {
		if !subjectMatches(rule, dev) {
			continue
		}
		d.RuleID = rule.ID
		if rule.Action == "deny" {
			d.Reason = ReasonRuleDeny
			return d
		}
		maxAge := DefaultMaxStateAge
		if rule.Require.MaxStateAgeSeconds > 0 {
			maxAge = time.Duration(rule.Require.MaxStateAgeSeconds) * time.Second
		}
		if dev.StateAt <= 0 || now.Sub(time.Unix(dev.StateAt, 0)) > maxAge {
			d.Reason = ReasonPostureStale
			return d
		}
		if rule.Require.HealthyAgent && !dev.AgentHealthy {
			d.Reason = ReasonAgentUnhealthy
			return d
		}
		if rule.Require.PosturePass {
			if dev.PostureAt <= 0 || now.Sub(time.Unix(dev.PostureAt, 0)) > 7*24*time.Hour {
				d.Reason = ReasonPostureStale
				return d
			}
			if dev.PostureCriticalFailures > 0 {
				d.Reason = ReasonPostureFailed
				return d
			}
		}
		d.Allow, d.Reason = true, ReasonAllowed
		return d
	}
	d.Reason = ReasonNoRule
	return d
}

func subjectMatches(r Rule, dev *DeviceState) bool {
	if len(r.DeviceGroups) > 0 && !hasFold(r.DeviceGroups, dev.Group) {
		return false
	}
	if len(r.Users) > 0 {
		for _, u := range dev.Users {
			if hasFold(r.Users, u) || hasFold(r.Users, shortUser(u)) {
				return true
			}
		}
		return false
	}
	return true
}

// shortUser drops a DOMAIN\ prefix or an @realm suffix.
func shortUser(u string) string {
	if i := strings.LastIndex(u, `\`); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.Index(u, "@"); i >= 0 {
		u = u[:i]
	}
	return u
}

func hasFold(list []string, v string) bool {
	if v == "" {
		return false
	}
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}
