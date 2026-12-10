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
	rs, err := IsolationRuleset(allow, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table inet securityiq_isolation\ndelete table inet securityiq_isolation\ntable inet securityiq_isolation {",
		"elements = { 10.20.0.0/16, 198.51.100.1, 203.0.113.7 }",
		"elements = { 2001:db8::/32 }",
		`iif "lo" accept`, `oif "lo" accept`,
		"ip daddr @allow_v4 accept", "ip6 saddr @allow_v6 accept",
		"ip daddr @dns_v4 udp dport 53 accept", "ip saddr @dns_v4 udp sport 53 ct state established accept",
		"ip6 daddr @dns_v6 tcp dport 53 accept",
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
	rs, err := IsolationRuleset([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rs, "elements = {  }") || strings.Count(rs, "elements") != 1 { // only allow_v4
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
		if rs, err := IsolationRuleset(allow, nil); err == nil {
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

// goldenIsolation is the exact script for one v4 host, one v6 prefix and
// the resolvers 10.0.0.2 and 2001:db8::53. Any change to it must be
// deliberate: update the golden text and say why in the commit.
const goldenIsolation = `table inet securityiq_isolation
delete table inet securityiq_isolation
table inet securityiq_isolation {
	set allow_v4 {
		type ipv4_addr
		flags interval
		elements = { 192.0.2.10 }
	}
	set allow_v6 {
		type ipv6_addr
		flags interval
		elements = { 2001:db8:1::/48 }
	}
	set dns_v4 {
		type ipv4_addr
		elements = { 10.0.0.2 }
	}
	set dns_v6 {
		type ipv6_addr
		elements = { 2001:db8::53 }
	}
	chain input {
		type filter hook input priority -10; policy drop;
		iif "lo" accept
		ip saddr @allow_v4 accept
		ip6 saddr @allow_v6 accept
		ip saddr @dns_v4 udp sport 53 ct state established accept
		ip saddr @dns_v4 tcp sport 53 ct state established accept
		ip6 saddr @dns_v6 udp sport 53 ct state established accept
		ip6 saddr @dns_v6 tcp sport 53 ct state established accept
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-redirect } accept
	}
	chain output {
		type filter hook output priority -10; policy drop;
		oif "lo" accept
		ip daddr @allow_v4 accept
		ip6 daddr @allow_v6 accept
		ip daddr @dns_v4 udp dport 53 accept
		ip daddr @dns_v4 tcp dport 53 accept
		ip6 daddr @dns_v6 udp dport 53 accept
		ip6 daddr @dns_v6 tcp dport 53 accept
		udp sport 68 udp dport 67 accept
		udp sport 546 udp dport 547 accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept
	}
	chain forward {
		type filter hook forward priority -10; policy drop;
	}
}
`

func TestIsolationRulesetGolden(t *testing.T) {
	rs, err := IsolationRuleset(
		[]netip.Prefix{netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("2001:db8:1::/48")},
		[]netip.Addr{
			netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("127.0.0.53"), // stub: loopback, dropped
			netip.MustParseAddr("2001:db8::53"), netip.MustParseAddr("10.0.0.2"), // duplicate
		})
	if err != nil {
		t.Fatal(err)
	}
	if rs != goldenIsolation {
		t.Fatalf("ruleset differs from golden:\n%s", rs)
	}
}

// With no usable resolvers, DNS sets are empty: port 53 reaches only the
// allow list (and loopback), never any address.
func TestIsolationRulesetNoResolversNoOpenDNS(t *testing.T) {
	rs, err := IsolationRuleset([]netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")},
		[]netip.Addr{netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("::1")})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(rs, "\n") {
		l := strings.TrimSpace(line)
		if strings.Contains(l, "dport 53") && !strings.Contains(l, "@dns_v") {
			t.Errorf("port 53 open beyond the resolver sets: %q", l)
		}
	}
	if strings.Count(rs, "elements") != 1 {
		t.Errorf("resolver sets not empty:\n%s", rs)
	}
}

func TestParseResolvConf(t *testing.T) {
	got := ParseResolvConf("# generated\nnameserver 127.0.0.53\nnameserver 10.0.0.2 # main\nnameserver   2001:db8::53\nnameserver bogus\nsearch corp.example\noptions edns0\n")
	want := []string{"127.0.0.53", "10.0.0.2", "2001:db8::53"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("%d: %v", i, got[i])
		}
	}
}

// TestIsolationRulesetScopedGolden pins the scoped ruleset the respond
// module loads by default (SR2-04): allow hosts for the agent's uid only
// (outbound, replies in), DNS for root and systemd-resolved only.
func TestIsolationRulesetScopedGolden(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32"), netip.MustParsePrefix("2001:db8::/32")}
	res := []netip.Addr{netip.MustParseAddr("10.0.0.53"), netip.MustParseAddr("fd00::53")}
	rs, err := IsolationRulesetScoped(allow, res, IsolationScope{HostUIDs: []uint32{0}, DNSUIDs: []uint32{101, 0, 101}})
	if err != nil {
		t.Fatal(err)
	}
	if rs != goldenScoped {
		t.Fatalf("scoped ruleset differs from golden:\n%s", rs)
	}
	// allow_dns / allow_dhcp off: no port 53 or 67/68 rule at all.
	rs, err = IsolationRulesetScoped(allow, res, IsolationScope{NoDNS: true, NoDHCP: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"dport 53", "sport 53", "dport 67", "dport 547"} {
		if strings.Contains(rs, bad) {
			t.Errorf("%q present with NoDNS/NoDHCP:\n%s", bad, rs)
		}
	}
}

const goldenScoped = `table inet securityiq_isolation
delete table inet securityiq_isolation
table inet securityiq_isolation {
	set allow_v4 {
		type ipv4_addr
		flags interval
		elements = { 203.0.113.7 }
	}
	set allow_v6 {
		type ipv6_addr
		flags interval
		elements = { 2001:db8::/32 }
	}
	set dns_v4 {
		type ipv4_addr
		elements = { 10.0.0.53 }
	}
	set dns_v6 {
		type ipv6_addr
		elements = { fd00::53 }
	}
	chain input {
		type filter hook input priority -10; policy drop;
		iif "lo" accept
		ip saddr @allow_v4 ct state established accept
		ip6 saddr @allow_v6 ct state established accept
		ip saddr @dns_v4 udp sport 53 ct state established accept
		ip saddr @dns_v4 tcp sport 53 ct state established accept
		ip6 saddr @dns_v6 udp sport 53 ct state established accept
		ip6 saddr @dns_v6 tcp sport 53 ct state established accept
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-redirect } accept
	}
	chain output {
		type filter hook output priority -10; policy drop;
		oif "lo" accept
		ip daddr @allow_v4 meta skuid 0 accept
		ip6 daddr @allow_v6 meta skuid 0 accept
		ip daddr @dns_v4 udp dport 53 meta skuid { 0, 101 } accept
		ip daddr @dns_v4 tcp dport 53 meta skuid { 0, 101 } accept
		ip6 daddr @dns_v6 udp dport 53 meta skuid { 0, 101 } accept
		ip6 daddr @dns_v6 tcp dport 53 meta skuid { 0, 101 } accept
		udp sport 68 udp dport 67 accept
		udp sport 546 udp dport 547 accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept
	}
	chain forward {
		type filter hook forward priority -10; policy drop;
	}
}
`
