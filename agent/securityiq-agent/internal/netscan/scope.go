package netscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// Target is one entry of a job's target list: an address range or a host
// name. Names are resolved at scan time and every address they resolve to
// must still be inside the scope.
type Target struct {
	Raw    string
	Prefix netip.Prefix
	Name   string
}

// IsPrefix reports whether the target is an address or range.
func (t Target) IsPrefix() bool { return t.Prefix.IsValid() }

// HostCount is the number of addresses a range covers (capped).
func (t Target) HostCount() int {
	if !t.IsPrefix() {
		return 1
	}
	free := t.Prefix.Addr().BitLen() - t.Prefix.Bits()
	if free >= 31 {
		return MaxHostsPerJob + 1
	}
	return 1 << free
}

var hostnameRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// minIPv6Bits keeps an IPv6 range enumerable (at most 65,536 addresses).
const minIPv6Bits = 112

// ParsePrefix accepts an address ("10.0.0.5") or a CIDR ("10.0.0.0/24") and
// returns the masked prefix. Zero-length prefixes, unspecified, multicast
// and broadcast-only ranges are refused.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "%") {
		return netip.Prefix{}, fmt.Errorf("%q: zoned addresses are not allowed", s)
	}
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not a CIDR range", s)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not an address", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q: zoned addresses are not allowed", s)
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapBits(p.Addr()))
	p = p.Masked()
	a := p.Addr()
	switch {
	case p.Bits() == 0:
		return netip.Prefix{}, fmt.Errorf("%q covers every address", s)
	case a.Is4() && p.Bits() < 8:
		return netip.Prefix{}, fmt.Errorf("%q is wider than a /8", s)
	case a.Is6() && p.Bits() < minIPv6Bits:
		return netip.Prefix{}, fmt.Errorf("%q: IPv6 ranges must be /%d or narrower", s, minIPv6Bits)
	case a.IsUnspecified() || a.IsMulticast() || (a.Is4() && a == netip.AddrFrom4([4]byte{255, 255, 255, 255})):
		return netip.Prefix{}, fmt.Errorf("%q is not a unicast range", s)
	}
	return p, nil
}

func unmapBits(a netip.Addr) int {
	if a.Is4In6() {
		return 96
	}
	return 0
}

// ParseTarget accepts a CIDR, an address or a DNS host name.
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 253 {
		return Target{}, errors.New("empty or overlong target")
	}
	if p, err := ParsePrefix(s); err == nil {
		return Target{Raw: s, Prefix: p}, nil
	} else if strings.ContainsAny(s, "/:") || isAllDigitsAndDots(s) {
		return Target{}, err
	}
	if !hostnameRe.MatchString(s) {
		return Target{}, fmt.Errorf("%q is neither an address, a range nor a host name", s)
	}
	return Target{Raw: s, Name: strings.ToLower(s)}, nil
}

func isAllDigitsAndDots(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

// Scope is the set of addresses a job may touch: the server's approved
// ranges, each of which must lie inside the scanner's local allow list.
type Scope struct {
	ranges []netip.Prefix
}

// NewScope checks every approved range against the local allow list.
func NewScope(approved []string, localAllow []netip.Prefix) (*Scope, error) {
	if len(localAllow) == 0 {
		return nil, errors.New("no local allow list")
	}
	s := &Scope{}
	for _, r := range approved {
		p, err := ParsePrefix(r)
		if err != nil {
			return nil, fmt.Errorf("approved range: %v", err)
		}
		if !prefixInAny(p, localAllow) {
			return nil, fmt.Errorf("approved range %s is outside this scanner's --allow list", p)
		}
		s.ranges = append(s.ranges, p)
	}
	if len(s.ranges) == 0 {
		return nil, errors.New("no approved ranges")
	}
	return s, nil
}

// Contains reports whether one address may be probed.
func (s *Scope) Contains(a netip.Addr) bool {
	if s == nil || !a.IsValid() {
		return false
	}
	a = a.Unmap()
	if a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	for _, r := range s.ranges {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

// ContainsPrefix reports whether a whole range lies inside one approved range.
func (s *Scope) ContainsPrefix(p netip.Prefix) bool {
	return s != nil && prefixInAny(p, s.ranges)
}

// Ranges returns the approved ranges (for the result).
func (s *Scope) Ranges() []netip.Prefix { return append([]netip.Prefix(nil), s.ranges...) }

func prefixInAny(p netip.Prefix, outer []netip.Prefix) bool {
	for _, o := range outer {
		if o.Addr().Is4() == p.Addr().Is4() && o.Bits() <= p.Bits() && o.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// ParseAllowList parses the scanner's --allow flag (comma-separated CIDRs).
func ParseAllowList(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("--allow: %v", err)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("--allow is required: the CIDR ranges this scanner may ever probe")
	}
	return out, nil
}

// Resolver looks up host names. net.DefaultResolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// HostAddr is one address to scan, with the name it came from (if any).
type HostAddr struct {
	Addr netip.Addr
	Name string
}

// Expand lists every address of the plan's targets that is inside the
// scope, in target order without duplicates. Addresses a name resolves to
// outside the scope are returned in refused, never probed.
func (p *Plan) Expand(ctx context.Context, r Resolver) (hosts []HostAddr, refused []string) {
	if r == nil {
		r = net.DefaultResolver
	}
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr, name string) {
		a = a.Unmap()
		if seen[a] {
			return
		}
		seen[a] = true
		if !p.Scope.Contains(a) {
			refused = append(refused, fmt.Sprintf("%s (%s): outside the approved scope", a, name))
			return
		}
		hosts = append(hosts, HostAddr{Addr: a, Name: name})
	}
	for _, t := range p.Targets {
		if t.IsPrefix() {
			pfx := t.Prefix
			a := pfx.Addr()
			n := t.HostCount()
			skipEdges := a.Is4() && pfx.Bits() <= 30
			for i := 0; i < n && len(hosts) < MaxHostsPerJob; i++ {
				if !(skipEdges && (i == 0 || i == n-1)) { // network and broadcast addresses
					add(a, "")
				}
				a = a.Next()
			}
			continue
		}
		addrs, err := r.LookupNetIP(ctx, "ip", t.Name)
		if err != nil {
			refused = append(refused, fmt.Sprintf("%s: does not resolve", t.Name))
			continue
		}
		for _, a := range addrs {
			add(a, t.Name)
		}
	}
	return hosts, refused
}
