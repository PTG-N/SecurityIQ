package linux

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// IsolationTable is the only nftables table the agent creates or deletes.
const IsolationTable = "securityiq_isolation"

// maxIsolationAllow bounds the ruleset size.
const maxIsolationAllow = 1024

// IsolationRuleset returns an nft(8) script that atomically (re)creates the
// isolation table. Loaded with `nft -f`, the whole file is one transaction:
// either every rule is in place or none is.
//
// What stays reachable, IPv4 and IPv6 alike (the table is "inet"):
//   - loopback;
//   - every address in allow, both directions (control plane, IR hosts);
//   - DNS (udp/tcp 53) to the host's configured resolvers only, and their
//     replies; with no resolvers, DNS reaches the allow list only. Never
//     "port 53 to anywhere", which would leave a DNS or TCP/53 tunnel open;
//   - DHCPv4 and DHCPv6, so the lease is not lost while isolated;
//   - ICMPv6 neighbour discovery, without which IPv6 to allowed hosts fails.
//
// Connections that were open before isolation: there is deliberately no
// blanket "ct state established accept", which would keep an attacker's C2
// session alive. Every packet of every other flow, old or new, is dropped,
// whatever its conntrack state, because every accept rule names an allowed
// address. Firewall.Isolate then closes the local end of those TCP
// connections (SOCK_DESTROY) so programs fail at once. The conntrack entries
// are left to time out: nft cannot flush them, and they no longer let
// anything through. (A "reject with tcp reset" in the output chain does not
// help: the generated reset is not delivered to the local socket.)
//
// The table's chains run at priority -10, ahead of the usual filter tables,
// with policy drop. Other tables can still drop more; nothing can widen what
// this table drops, because a packet dropped in any base chain is gone.
func IsolationRuleset(allow []netip.Prefix, resolvers []netip.Addr) (string, error) {
	return IsolationRulesetScoped(allow, resolvers, IsolationScope{})
}

// IsolationScope narrows who may use the isolation's permits (security
// review 2, SR2-04). The zero value is the unscoped ruleset of
// IsolationRuleset; the respond module always passes a scope built from
// respond.isolation.
type IsolationScope struct {
	// HostUIDs, when non-empty, limits the allow list to sockets owned by
	// these uids (the agent's): outbound "meta skuid" match, inbound only
	// replies ("ct state established"), so nothing can connect in and no
	// other local process can reach an allowed address. Connections that
	// another uid had open to an allowed host before isolation are not
	// closed by Firewall.Isolate (KeepFlow keeps allow-list flows), but
	// their packets are dropped from then on.
	HostUIDs []uint32
	// DNSUIDs, when non-empty, limits DNS to the resolvers to sockets owned
	// by these uids (root and systemd-resolved). Programs that query the
	// resolvers directly then fail; lookups through the systemd-resolved
	// stub on 127.0.0.53 (loopback) still work, and are the residual
	// channel (a name the stub forwards).
	DNSUIDs []uint32
	// NoDNS drops the DNS permits (respond.isolation.allow_dns false).
	NoDNS bool
	// NoDHCP drops the DHCP permits (respond.isolation.allow_dhcp false).
	// DHCP is not scoped by uid: binding ports 67/68 needs root (or
	// CAP_NET_BIND_SERVICE) on Linux, so it is no user-level channel.
	NoDHCP bool
}

// uidMatch renders " meta skuid 0" or " meta skuid { 0, 101 }".
func uidMatch(uids []uint32) string {
	seen := map[uint32]bool{}
	var u []uint32
	for _, x := range uids {
		if !seen[x] {
			seen[x] = true
			u = append(u, x)
		}
	}
	sort.Slice(u, func(i, j int) bool { return u[i] < u[j] })
	switch len(u) {
	case 0:
		return ""
	case 1:
		return fmt.Sprintf(" meta skuid %d", u[0])
	}
	parts := make([]string, len(u))
	for i, x := range u {
		parts[i] = fmt.Sprint(x)
	}
	return " meta skuid { " + strings.Join(parts, ", ") + " }"
}

// IsolationRulesetScoped is IsolationRuleset with the permits narrowed by
// scope.
func IsolationRulesetScoped(allow []netip.Prefix, resolvers []netip.Addr, scope IsolationScope) (string, error) {
	v4, v6, err := splitAllow(allow)
	if err != nil {
		return "", err
	}
	d4, d6 := splitResolvers(resolvers)
	var b strings.Builder
	// Declaring then deleting makes the script idempotent: it works whether
	// or not the table exists, and replaces any previous version wholesale.
	fmt.Fprintf(&b, "table inet %s\n", IsolationTable)
	fmt.Fprintf(&b, "delete table inet %s\n", IsolationTable)
	fmt.Fprintf(&b, "table inet %s {\n", IsolationTable)
	writeSet(&b, "allow_v4", "ipv4_addr", true, v4)
	writeSet(&b, "allow_v6", "ipv6_addr", true, v6)
	writeSet(&b, "dns_v4", "ipv4_addr", false, d4)
	writeSet(&b, "dns_v6", "ipv6_addr", false, d6)
	hostIn, hostOut := " accept", " accept"
	if len(scope.HostUIDs) > 0 {
		hostIn, hostOut = " ct state established accept", uidMatch(scope.HostUIDs)+" accept"
	}
	dnsOut := uidMatch(scope.DNSUIDs) + " accept"
	var in, out []string
	in = append(in, `iif "lo" accept`,
		"ip saddr @allow_v4"+hostIn, "ip6 saddr @allow_v6"+hostIn)
	out = append(out, `oif "lo" accept`,
		"ip daddr @allow_v4"+hostOut, "ip6 daddr @allow_v6"+hostOut)
	if !scope.NoDNS {
		in = append(in,
			"ip saddr @dns_v4 udp sport 53 ct state established accept",
			"ip saddr @dns_v4 tcp sport 53 ct state established accept",
			"ip6 saddr @dns_v6 udp sport 53 ct state established accept",
			"ip6 saddr @dns_v6 tcp sport 53 ct state established accept")
		out = append(out,
			"ip daddr @dns_v4 udp dport 53"+dnsOut,
			"ip daddr @dns_v4 tcp dport 53"+dnsOut,
			"ip6 daddr @dns_v6 udp dport 53"+dnsOut,
			"ip6 daddr @dns_v6 tcp dport 53"+dnsOut)
	}
	if !scope.NoDHCP {
		in = append(in, "udp sport 67 udp dport 68 accept", "udp sport 547 udp dport 546 accept")
		out = append(out, "udp sport 68 udp dport 67 accept", "udp sport 546 udp dport 547 accept")
	}
	in = append(in, "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-redirect } accept")
	out = append(out, "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept")
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority -10; policy drop;\n")
	for _, r := range in {
		b.WriteString("\t\t" + r + "\n")
	}
	b.WriteString("\t}\n\tchain output {\n\t\ttype filter hook output priority -10; policy drop;\n")
	for _, r := range out {
		b.WriteString("\t\t" + r + "\n")
	}
	b.WriteString("\t}\n\tchain forward {\n\t\ttype filter hook forward priority -10; policy drop;\n\t}\n}\n")
	return b.String(), nil
}

// splitResolvers keeps unicast, non-loopback resolver addresses (loopback
// is allowed anyway), de-duplicated and sorted, at most 16 per family.
func splitResolvers(rs []netip.Addr) (v4, v6 []string) {
	seen := map[netip.Addr]bool{}
	var a4, a6 []netip.Addr
	for _, a := range rs {
		a = a.Unmap().WithZone("")
		if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || seen[a] {
			continue
		}
		seen[a] = true
		if a.Is4() && len(a4) < 16 {
			a4 = append(a4, a)
		} else if a.Is6() && len(a6) < 16 {
			a6 = append(a6, a)
		}
	}
	sort.Slice(a4, func(i, j int) bool { return a4[i].Less(a4[j]) })
	sort.Slice(a6, func(i, j int) bool { return a6[i].Less(a6[j]) })
	for _, a := range a4 {
		v4 = append(v4, a.String())
	}
	for _, a := range a6 {
		v6 = append(v6, a.String())
	}
	return v4, v6
}

// ParseResolvConf returns the nameserver addresses in a resolv.conf.
func ParseResolvConf(content string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}

// ReleaseRuleset removes the isolation table and nothing else. It succeeds
// whether or not the table exists.
func ReleaseRuleset() string {
	return fmt.Sprintf("table inet %s\ndelete table inet %s\n", IsolationTable, IsolationTable)
}

func writeSet(b *strings.Builder, name, typ string, interval bool, elems []string) {
	fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n", name, typ)
	if interval {
		b.WriteString("\t\tflags interval\n")
	}
	if len(elems) > 0 {
		fmt.Fprintf(b, "\t\telements = { %s }\n", strings.Join(elems, ", "))
	}
	b.WriteString("\t}\n")
}

// splitAllow validates, normalises and de-duplicates the allow list. It
// fails closed: an empty list, a /0 or an unparsable entry refuses the
// whole isolation rather than producing a ruleset nobody asked for.
func splitAllow(allow []netip.Prefix) (v4, v6 []string, err error) {
	if len(allow) == 0 {
		return nil, nil, errors.New("isolation needs at least one allowed address (the control plane)")
	}
	if len(allow) > maxIsolationAllow {
		return nil, nil, fmt.Errorf("at most %d allowed prefixes", maxIsolationAllow)
	}
	var p4, p6 []netip.Prefix
	for _, p := range allow {
		if !p.IsValid() {
			return nil, nil, fmt.Errorf("invalid prefix %v", p)
		}
		a := p.Addr()
		if a.Zone() != "" {
			return nil, nil, fmt.Errorf("prefix %v has a zone", p)
		}
		bits := p.Bits()
		if a.Is4In6() && bits >= 96 {
			a, bits = a.Unmap(), bits-96
		}
		p = netip.PrefixFrom(a, bits).Masked()
		if p.Bits() == 0 {
			return nil, nil, fmt.Errorf("prefix %v would allow every address", p)
		}
		if a.Is4() {
			p4 = append(p4, p)
		} else {
			p6 = append(p6, p)
		}
	}
	return mergePrefixes(p4), mergePrefixes(p6), nil
}

// mergePrefixes sorts and drops prefixes contained in another one: nft
// rejects overlapping elements in an interval set.
func mergePrefixes(ps []netip.Prefix) []string {
	sort.Slice(ps, func(i, j int) bool {
		if c := ps[i].Addr().Compare(ps[j].Addr()); c != 0 {
			return c < 0
		}
		return ps[i].Bits() < ps[j].Bits()
	})
	var kept []netip.Prefix
	for _, p := range ps {
		covered := false
		for _, k := range kept {
			if k.Bits() <= p.Bits() && k.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			kept = append(kept, p)
		}
	}
	out := make([]string, len(kept))
	for i, p := range kept {
		if p.IsSingleIP() {
			out[i] = p.Addr().String()
		} else {
			out[i] = p.String()
		}
	}
	return out
}
