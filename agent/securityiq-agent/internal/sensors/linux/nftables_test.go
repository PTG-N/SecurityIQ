package linux

import (
	"net/netip"
	"strings"
	"testing"
)

func TestIsolationRulesetContents(t *testing.T) {
	allow := []netip.Prefix{
		netip.MustParsePrefix("10.20.0.0/16"),
		netip.MustParsePrefix("10.20.1.5/32"), // inside the /16: dropped
		netip.MustParsePrefix("203.0.113.7/32"),
		netip.MustParsePrefix("203.0.113.7/32"), // duplicate
		netip.MustParsePrefix("::ffff:198.51.100.1/128"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	rs, err := IsolationRuleset(allow)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table inet securityiq_isolation\ndelete table inet securityiq_isolation\ntable inet securityiq_isolation {",
		"elements = { 10.20.0.0/16, 198.51.100.1, 203.0.113.7 }",
		"elements = { 2001:db8::/32 }",
		`iif "lo" accept`, `oif "lo" accept`,
		"ip daddr @allow_v4 accept", "ip6 saddr @allow_v6 accept",
		"udp dport 53 accept", "udp sport 53 ct state established accept",
		"udp sport 68 udp dport 67 accept", "udp sport 546 udp dport 547 accept",
		"hook input priority -10; policy drop;", "hook output priority -10; policy drop;",
		"hook forward priority -10; policy drop;",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, rs)
		}
	}
	// No blanket established/related accept: it would keep C2 sessions open.
	for _, line := range strings.Split(rs, "\n") {
		if strings.TrimSpace(line) == "ct state established,related accept" || strings.TrimSpace(line) == "ct state established accept" {
			t.Errorf("blanket established rule present: %q", line)
		}
	}
	if strings.Count(rs, "10.20.1.5") != 0 {
		t.Error("covered prefix not merged")
	}
}

func TestIsolationRulesetEmptyV6SetHasNoElements(t *testing.T) {
	rs, err := IsolationRuleset([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rs, "elements = {  }") || strings.Count(rs, "elements") != 1 {
		t.Fatalf("bad empty set:\n%s", rs)
	}
}

func TestIsolationRulesetFailsClosed(t *testing.T) {
	cases := map[string][]netip.Prefix{
		"empty":     nil,
		"v4 any":    {netip.MustParsePrefix("0.0.0.0/0")},
		"v6 any":    {netip.MustParsePrefix("::/0")},
		"mapped /0": {netip.MustParsePrefix("::ffff:0.0.0.0/96")},
		"invalid":   {{}},
	}
	for name, allow := range cases {
		if rs, err := IsolationRuleset(allow); err == nil {
			t.Errorf("%s: accepted:\n%s", name, rs)
		}
	}
}

func TestReleaseRulesetTouchesOnlyOurTable(t *testing.T) {
	rs := ReleaseRuleset()
	if rs != "table inet securityiq_isolation\ndelete table inet securityiq_isolation\n" {
		t.Fatalf("release ruleset %q", rs)
	}
	if strings.Contains(rs, "flush ruleset") {
		t.Fatal("release must never flush the whole ruleset")
	}
}
