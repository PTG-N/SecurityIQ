package accesspolicy

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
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
	// IdP rules (lane idp, docs/agent/IDENTITY.md 8.4):
	ReasonSignInRequired = "user_signin_required" // an IdP rule needed a live access ticket
	ReasonUserNotAllowed = "user_not_permitted"   // the ticket's user matched no IdP rule
	ReasonMFARequired    = "mfa_required"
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
	// Ticket is the access ticket the device sent (X-Siq-Access-Ticket);
	// "" when none. Only its SHA-256 is compared.
	Ticket string
}

// Decision is the outcome.
type Decision struct {
	Allow  bool
	Reason string
	AppID  string
	RuleID string
	// User and MFA describe the live ticket presented, if any; TicketRef
	// is the first 12 hex characters of its SHA-256 (for logs).
	User      string
	MFA       bool
	TicketRef string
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
	ticket := liveTicket(dev, r, now)
	if ticket != nil {
		d.User, d.MFA, d.TicketRef = ticket.User, ticket.MFA, ticket.SHA256[:12]
	}
	needSignIn, notPermitted := false, false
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
		if rule.IsIdPRule() {
			switch {
			case ticket == nil && rule.Action == "deny":
				// A deny for named users must not be escaped by not signing in.
			case ticket == nil:
				needSignIn = true
				continue
			case !idpMatches(rule, ticket):
				notPermitted = true
				continue
			}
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
		postureAge := 7 * 24 * time.Hour
		if rule.Require.MaxPostureAgeSeconds > 0 {
			postureAge = time.Duration(rule.Require.MaxPostureAgeSeconds) * time.Second
			if dev.PostureAt <= 0 || now.Sub(time.Unix(dev.PostureAt, 0)) > postureAge {
				d.Reason = ReasonPostureStale
				return d
			}
		}
		if rule.Require.PosturePass {
			if dev.PostureAt <= 0 || now.Sub(time.Unix(dev.PostureAt, 0)) > postureAge {
				d.Reason = ReasonPostureStale
				return d
			}
			if dev.PostureCriticalFailures > 0 {
				d.Reason = ReasonPostureFailed
				return d
			}
		}
		if rule.Require.MFA && (ticket == nil || !ticket.MFA) {
			d.Reason = ReasonMFARequired
			return d
		}
		d.Allow, d.Reason = true, ReasonAllowed
		return d
	}
	d.RuleID = ""
	switch {
	case notPermitted:
		d.Reason = ReasonUserNotAllowed
	case needSignIn:
		d.Reason = ReasonSignInRequired
	default:
		d.Reason = ReasonNoRule
	}
	return d
}

// liveTicket returns the device's ticket matching r.Ticket: listed under
// this device, issued for the presented certificate, not expired.
func liveTicket(dev *DeviceState, r Request, now time.Time) *UserTicket {
	if r.Ticket == "" || len(r.Ticket) > 512 {
		return nil
	}
	sum := sha256.Sum256([]byte(r.Ticket))
	h := hex.EncodeToString(sum[:])
	for i := range dev.UserTickets {
		t := &dev.UserTickets[i]
		if subtle.ConstantTimeCompare([]byte(t.SHA256), []byte(h)) == 1 &&
			strings.EqualFold(t.CertSHA256, r.CertSHA256) && now.Unix() < t.ExpiresAt {
			return t
		}
	}
	return nil
}

func idpMatches(r Rule, t *UserTicket) bool {
	if len(r.IdPUsers) > 0 && !hasFold(r.IdPUsers, t.User) && !hasFold(r.IdPUsers, t.Subject) {
		return false
	}
	if len(r.IdPGroups) > 0 {
		for _, g := range t.Groups {
			if hasFold(r.IdPGroups, g) {
				return true
			}
		}
		return false
	}
	return true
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
