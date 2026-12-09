//go:build linux

package linux

import (
	"net/netip"
	"testing"
)

func TestKeepFlowMatchesRuleset(t *testing.T) {
	keep := KeepFlow(
		[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("::ffff:198.51.100.7/128")},
		[]netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("2001:db8::53")})
	local4, local6 := netip.MustParseAddrPort("10.0.0.9:40000"), netip.MustParseAddrPort("[2001:db8::9]:40000")
	for _, c := range []struct {
		local, remote string
		want          bool
	}{
		{"", "192.0.2.44:443", true},
		{"", "198.51.100.7:8443", true}, // v4-mapped allow entry
		{"", "203.0.113.5:443", false},
		{"", "10.0.0.2:53", true},   // resolver, DNS over TCP
		{"", "10.0.0.2:443", false}, // resolver, not DNS
		{"", "203.0.113.5:53", false},
		{"v6", "[2001:db8:1::5]:443", true},
		{"v6", "[2001:db8::53]:53", true},
		{"v6", "[2001:db8:2::5]:443", false},
		{"v6", "[::ffff:203.0.113.5]:443", false},
		{"lo", "127.0.0.1:5432", true},
	} {
		l := local4
		switch c.local {
		case "v6":
			l = local6
		case "lo":
			l = netip.MustParseAddrPort("127.0.0.1:40000")
		}
		if got := keep(l, netip.MustParseAddrPort(c.remote)); got != c.want {
			t.Errorf("%s: keep=%v, want %v", c.remote, got, c.want)
		}
	}
}
