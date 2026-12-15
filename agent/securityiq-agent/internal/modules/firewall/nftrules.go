package firewall

// nftables rendering of the managed rule set (Linux; HOST-FIREWALL.md 4.5).
// No build tag: the generated text is unit-tested on every runner. Every
// value in it comes from validated, typed policy data (numbers, parsed
// prefixes, ids matching idRe), never from a policy string copied as is.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// NftTable is the only nftables table this module creates or deletes.
const NftTable = "securityiq_firewall"

// nflogGroup is the NFLOG group the log rules send to.
const nflogGroup = 7713

// nftPriority runs the firewall chains after isolation's (-10).
const nftPriority = -5

// maxNftRules bounds the rendered rule count.
const maxNftRules = 4096

// Log prefixes: "siqfw:e:<rule id>" (enforced block) or "siqfw:a:<rule id>"
// (audit, would-be block).
const (
	logPrefixEnforce = "siqfw:e:"
	logPrefixAudit   = "siqfw:a:"
)

func joinPorts(rs []portRange) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.String()
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

func joinPrefixes(ps []netip.Prefix) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		if p.IsSingleIP() {
			parts[i] = p.Addr().String()
		} else {
			parts[i] = p.String()
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// nonOverlapping drops prefixes covered by another (nft refuses overlapping
// interval set elements) and sorts the rest.
func nonOverlapping(ps []netip.Prefix) []netip.Prefix {
	s := append([]netip.Prefix(nil), ps...)
	sort.Slice(s, func(i, j int) bool {
		if c := s[i].Addr().Compare(s[j].Addr()); c != 0 {
			return c < 0
		}
		return s[i].Bits() < s[j].Bits()
	})
	var out []netip.Prefix
	for _, p := range s {
		covered := false
		for _, k := range out {
			if k.Bits() <= p.Bits() && k.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p)
		}
	}
	return out
}

// nftMatches renders the match part of one rule, one string per address
// family it needs (none when the rule cannot apply).
func nftMatches(r cRule) []string {
	var v4, v6 []netip.Prefix
	for _, a := range r.Addrs {
		if a.Addr().Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	addrDir, portRemote, portLocal := "daddr", "dport", "sport"
	if r.Inbound {
		addrDir, portRemote, portLocal = "saddr", "sport", "dport"
	}
	proto := ""
	switch r.Proto {
	case protoTCP, protoUDP:
		proto = "meta l4proto " + r.Proto
		if len(r.Remote) > 0 {
			proto += " " + r.Proto + " " + portRemote + " " + joinPorts(r.Remote)
		}
		if len(r.Local) > 0 {
			proto += " " + r.Proto + " " + portLocal + " " + joinPorts(r.Local)
		}
	case protoICMP:
		proto = "meta l4proto icmp"
	case protoICMPv6:
		proto = "meta l4proto ipv6-icmp"
	}
	if len(r.Addrs) == 0 {
		return []string{proto}
	}
	var out []string
	if len(v4) > 0 && r.Proto != protoICMPv6 {
		out = append(out, strings.TrimSpace("ip "+addrDir+" "+joinPrefixes(nonOverlapping(v4))+" "+proto))
	}
	if len(v6) > 0 && r.Proto != protoICMP {
		out = append(out, strings.TrimSpace("ip6 "+addrDir+" "+joinPrefixes(nonOverlapping(v6))+" "+proto))
	}
	return out
}

// nftRuleset renders the whole table as one nft -f transaction: declare,
// delete, recreate, so the previous rule set is replaced atomically.
func nftRuleset(p *policy, rules []cRule, cp []netip.AddrPort) (string, error) {
	if len(cp) == 0 {
		return "", errors.New("refused: no control-plane endpoint to protect")
	}
	var in, out []string
	in = append(in, `iif "lo" accept`, "ct state established,related accept",
		"udp sport 67 udp dport 68 accept", "udp sport 547 udp dport 546 accept",
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-redirect } accept")
	out = append(out, `oif "lo" accept`, "ct state established,related accept")
	for _, ep := range cp {
		a := ep.Addr().Unmap()
		fam := "ip"
		if a.Is6() {
			fam = "ip6"
		}
		out = append(out, fmt.Sprintf("%s daddr %s tcp dport %d accept comment \"securityiq control plane\"", fam, a, ep.Port()))
	}
	out = append(out, "udp sport 68 udp dport 67 accept", "udp sport 546 udp dport 547 accept",
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept")
	logRule := func(match, id string) string {
		prefix := logPrefixEnforce
		if p.Audit {
			prefix = logPrefixAudit
		}
		return strings.TrimSpace(fmt.Sprintf("%s limit rate %d/second burst %d packets log group %d prefix \"%s%s\"",
			match, p.LogRate, 2*p.LogRate, nflogGroup, prefix, id))
	}
	emit := func(dst *[]string, match, id string, allow bool) {
		switch {
		case allow:
			*dst = append(*dst, strings.TrimSpace(match+" accept"))
		default:
			if p.LogBlocked {
				*dst = append(*dst, logRule(match, id))
			}
			if p.Audit {
				// A would-be block ends this table's evaluation like a
				// block would, without dropping anything.
				*dst = append(*dst, strings.TrimSpace(match+" accept"))
			} else {
				*dst = append(*dst, strings.TrimSpace(match+" drop"))
			}
		}
	}
	for _, r := range rules {
		dst := &out
		if r.Inbound {
			dst = &in
		}
		for _, m := range nftMatches(r) {
			emit(dst, m, r.ID, r.Allow)
		}
	}
	if p.DefaultBlock {
		emit(&in, "", defaultInboundID, false)
	}
	if n := len(in) + len(out); n > maxNftRules {
		return "", fmt.Errorf("refused: the rule set needs %d nftables rules (limit %d)", n, maxNftRules)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# SecurityIQ host firewall. Generated by the agent; do not edit.\n")
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\ntable inet %s {\n", NftTable, NftTable, NftTable)
	fmt.Fprintf(&b, "\tchain input {\n\t\ttype filter hook input priority %d; policy accept;\n", nftPriority)
	for _, r := range in {
		b.WriteString("\t\t" + r + "\n")
	}
	fmt.Fprintf(&b, "\t}\n\tchain output {\n\t\ttype filter hook output priority %d; policy accept;\n", nftPriority)
	for _, r := range out {
		b.WriteString("\t\t" + r + "\n")
	}
	b.WriteString("\t}\n}\n")
	return b.String(), nil
}

// nftRemoveScript deletes the firewall table and nothing else; it succeeds
// whether or not the table exists.
func nftRemoveScript() string {
	return fmt.Sprintf("table inet %s\ndelete table inet %s\n", NftTable, NftTable)
}

// nftFingerprint hashes `nft -j list table` output without the parts the
// kernel changes by itself (handles, counters, metainfo), so a fingerprint
// taken after apply changes only when someone edits the table.
func nftFingerprint(listJSON []byte) (string, error) {
	var v interface{}
	if err := json.Unmarshal(listJSON, &v); err != nil {
		return "", fmt.Errorf("nft -j output: %w", err)
	}
	var strip func(x interface{}) interface{}
	strip = func(x interface{}) interface{} {
		switch t := x.(type) {
		case map[string]interface{}:
			out := map[string]interface{}{}
			for k, val := range t {
				if k == "handle" || k == "metainfo" || k == "counter" || k == "packets" || k == "bytes" {
					continue
				}
				out[k] = strip(val)
			}
			if len(out) == 0 {
				return nil
			}
			return out
		case []interface{}:
			out := make([]interface{}, 0, len(t))
			for _, e := range t {
				if s := strip(e); s != nil {
					out = append(out, s)
				}
			}
			return out
		}
		return x
	}
	b, err := json.Marshal(strip(v))
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}
