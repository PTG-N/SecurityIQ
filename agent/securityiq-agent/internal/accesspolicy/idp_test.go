package accesspolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func ticketHash(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

// IdP rules and access tickets (lane idp, docs/agent/IDENTITY.md 8.4).
func TestDecideIdPRules(t *testing.T) {
	now := time.Unix(1765195500, 0)
	cert := "ab" + ticketHash("cert")[2:]
	dev := DeviceState{DeviceID: "dev-1", Group: "laptops", CertSHA256: []string{cert}, StateAt: now.Unix() - 10,
		AgentHealthy: true, PostureAt: now.Unix() - 60,
		UserTickets: []UserTicket{
			{SHA256: ticketHash("tk-alice"), User: "alice@corp.test", Subject: "oid-a", Groups: []string{"SecurityIQ.PrivateApps"}, MFA: true, CertSHA256: cert, ExpiresAt: now.Unix() + 600},
			{SHA256: ticketHash("tk-bob"), User: "bob@corp.test", Groups: []string{"other"}, MFA: true, CertSHA256: cert, ExpiresAt: now.Unix() + 600},
			{SHA256: ticketHash("tk-old"), User: "alice@corp.test", Groups: []string{"SecurityIQ.PrivateApps"}, MFA: true, CertSHA256: cert, ExpiresAt: now.Unix() - 1},
			{SHA256: ticketHash("tk-othercert"), User: "alice@corp.test", Groups: []string{"SecurityIQ.PrivateApps"}, MFA: true, CertSHA256: ticketHash("x"), ExpiresAt: now.Unix() + 600},
			{SHA256: ticketHash("tk-nomfa"), User: "carol@corp.test", Groups: []string{"SecurityIQ.PrivateApps"}, MFA: false, CertSHA256: cert, ExpiresAt: now.Unix() + 600},
		}}
	doc := Document{Format: FormatV2, GatewayID: "gw-1", Version: "1", IssuedAt: now.Unix() - 5, ExpiresAt: now.Unix() + 900,
		Apps: []App{{ID: "wiki", Hosts: []string{"wiki.corp.test"}, Ports: []PortSpec{"443"}}},
		Rules: []Rule{
			{ID: "deny-mallory", AppID: "wiki", Priority: 1, Action: "deny", IdPUsers: []string{"mallory@corp.test"}},
			{ID: "allow-group", AppID: "wiki", Priority: 10, Action: "allow", IdPGroups: []string{"securityiq.privateapps"},
				Require: Require{MFA: true, HealthyAgent: true, MaxPostureAgeSeconds: 900}},
		},
		Devices: []DeviceState{dev}}
	p, err := Compile(doc)
	if err != nil {
		t.Fatal(err)
	}
	req := func(ticket string) Request {
		return Request{DeviceID: "dev-1", CertSHA256: cert, Host: "wiki.corp.test", Port: 443, GatewayID: "gw-1", Ticket: ticket}
	}
	cases := []struct {
		ticket, reason string
		allow          bool
	}{
		{"tk-alice", ReasonAllowed, true},
		// No ticket: the deny rule for named users applies (not escaped by not signing in).
		{"", ReasonRuleDeny, false},
		{"tk-bob", ReasonUserNotAllowed, false},
		{"tk-old", ReasonRuleDeny, false},       // expired = no ticket
		{"tk-othercert", ReasonRuleDeny, false}, // other certificate = no ticket
		{"tk-unknown", ReasonRuleDeny, false},
		{"tk-nomfa", ReasonMFARequired, false},
	}
	for _, c := range cases {
		d := p.Decide(req(c.ticket), now)
		if d.Allow != c.allow || d.Reason != c.reason {
			t.Errorf("ticket %q: %+v, want %s", c.ticket, d, c.reason)
		}
	}
	if d := p.Decide(req("tk-alice"), now); d.User != "alice@corp.test" || !d.MFA || len(d.TicketRef) != 12 {
		t.Errorf("decision does not name the user: %+v", d)
	}

	// Without the deny rule, no ticket means user_signin_required.
	doc.Rules = doc.Rules[1:]
	p, _ = Compile(doc)
	if d := p.Decide(req(""), now); d.Reason != ReasonSignInRequired {
		t.Errorf("no ticket: %+v", d)
	}
	// Posture older than max_posture_age_seconds withdraws access.
	doc.Devices[0].PostureAt = now.Unix() - 901
	p, _ = Compile(doc)
	if d := p.Decide(req("tk-alice"), now); d.Reason != ReasonPostureStale {
		t.Errorf("stale posture: %+v", d)
	}
	doc.Devices[0].PostureAt = now.Unix() - 60
	doc.Devices[0].PostureCriticalFailures = 1
	doc.Rules[0].Require.PosturePass = true
	p, _ = Compile(doc)
	if d := p.Decide(req("tk-alice"), now); d.Reason != ReasonPostureFailed {
		t.Errorf("failed posture: %+v", d)
	}
	// A v1 document may not carry v2 rules (a v1 gateway would ignore them).
	doc.Format = Format
	if _, err := Compile(doc); err == nil {
		t.Error("v1 document with an IdP rule compiled")
	}
	doc.Format = FormatV2
	doc.Devices[0].UserTickets[0].SHA256 = "nothex"
	if _, err := Compile(doc); err == nil {
		t.Error("bad ticket hash compiled")
	}
}
