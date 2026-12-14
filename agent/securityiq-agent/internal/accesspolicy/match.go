// Package accesspolicy is the private-access policy shared by the agent's
// access module and the access gateway (decision 14,
// docs/agent/ZTNA-SWG-DESIGN.md): app definitions and how a target matches
// them, the command-key-signed access policy document a gateway receives,
// and the per-connection decision.
package accesspolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Limits on app definitions; a larger definition is refused, not truncated.
const (
	MaxHostsPerApp = 64
	MaxPortsPerApp = 64
	MaxApps        = 512
)

// PortRange is an inclusive port range; a single port has Lo == Hi.
type PortRange struct{ Lo, Hi uint16 }

// PortSpec is one entry of an app's ports: a number (443) or a string
// ("443" or "8000-8100").
type PortSpec string

// UnmarshalJSON accepts a JSON number or string.
func (p *PortSpec) UnmarshalJSON(b []byte) error {
	var n json.Number
	if err := json.Unmarshal(b, &n); err == nil {
		*p = PortSpec(n.String())
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("port must be a number or a string")
	}
	*p = PortSpec(s)
	return nil
}

// Parse returns the range p names.
func (p PortSpec) Parse() (PortRange, error) {
	s := strings.TrimSpace(string(p))
	lo, hi, isRange := strings.Cut(s, "-")
	a, err := strconv.ParseUint(lo, 10, 16)
	if err != nil || a == 0 {
		return PortRange{}, fmt.Errorf("port %q: must be 1-65535 or a range a-b", s)
	}
	b := a
	if isRange {
		if b, err = strconv.ParseUint(hi, 10, 16); err != nil || b < a {
			return PortRange{}, fmt.Errorf("port range %q: must be a-b with a <= b <= 65535", s)
		}
	}
	return PortRange{uint16(a), uint16(b)}, nil
}

var labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$`)

// NormaliseHost lowercases a host name and drops one trailing dot. IP
// literals come back in canonical form (IPv6 without brackets).
func NormaliseHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return h
}

// ValidHostName reports whether h is a DNS name (labels of letters, digits,
// '-' and '_').
func ValidHostName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}

// hostPattern is one entry of an app's hosts.
type hostPattern struct {
	exact  string       // a name
	suffix string       // "*.corp.example" → ".corp.example"
	prefix netip.Prefix // an IP (as /32 or /128) or a CIDR block
	isIP   bool
}

func parseHostPattern(s string) (hostPattern, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() == 0 {
			return hostPattern{}, fmt.Errorf("host %q: not a CIDR block (and /0 is refused)", s)
		}
		return hostPattern{prefix: p.Masked(), isIP: true}, nil
	}
	n := NormaliseHost(s)
	if a, err := netip.ParseAddr(n); err == nil {
		return hostPattern{prefix: netip.PrefixFrom(a, a.BitLen()), isIP: true}, nil
	}
	if strings.HasPrefix(n, "*.") {
		rest := n[2:]
		if !ValidHostName(rest) || !strings.Contains(rest, ".") {
			return hostPattern{}, fmt.Errorf("host %q: a wildcard needs at least two labels after *.", s)
		}
		return hostPattern{suffix: "." + rest}, nil
	}
	if !ValidHostName(n) {
		return hostPattern{}, fmt.Errorf("host %q: not a host name, IP address, CIDR block or *.suffix", s)
	}
	return hostPattern{exact: n}, nil
}

func (p hostPattern) match(host string, ip netip.Addr, isIP bool) bool {
	if isIP {
		return p.isIP && p.prefix.Contains(ip)
	}
	if p.isIP {
		return false
	}
	if p.exact != "" {
		return host == p.exact
	}
	return strings.HasSuffix(host, p.suffix) && len(host) > len(p.suffix)
}

func (p hostPattern) String() string {
	switch {
	case p.isIP:
		return p.prefix.String()
	case p.exact != "":
		return p.exact
	default:
		return "*" + p.suffix
	}
}

// App is one private application.
type App struct {
	ID       string     `json:"id"`
	Name     string     `json:"name,omitempty"`
	Hosts    []string   `json:"hosts"`
	Ports    []PortSpec `json:"ports"`
	Gateways []string   `json:"gateways,omitempty"` // empty: any gateway
}

// IDRe is the shape of app, gateway and rule ids.
var IDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Matcher is a compiled App.
type Matcher struct {
	App   App
	hosts []hostPattern
	ports []PortRange
}

// Compile checks and compiles an app definition.
func (a App) Compile() (*Matcher, error) {
	if !IDRe.MatchString(a.ID) {
		return nil, fmt.Errorf("app id %q: must match %s", a.ID, IDRe)
	}
	if len(a.Hosts) == 0 || len(a.Hosts) > MaxHostsPerApp {
		return nil, fmt.Errorf("app %s: 1-%d hosts", a.ID, MaxHostsPerApp)
	}
	if len(a.Ports) == 0 || len(a.Ports) > MaxPortsPerApp {
		return nil, fmt.Errorf("app %s: 1-%d ports", a.ID, MaxPortsPerApp)
	}
	m := &Matcher{App: a}
	for _, h := range a.Hosts {
		p, err := parseHostPattern(h)
		if err != nil {
			return nil, fmt.Errorf("app %s: %w", a.ID, err)
		}
		m.hosts = append(m.hosts, p)
	}
	for _, s := range a.Ports {
		r, err := s.Parse()
		if err != nil {
			return nil, fmt.Errorf("app %s: %w", a.ID, err)
		}
		m.ports = append(m.ports, r)
	}
	for _, g := range a.Gateways {
		if !IDRe.MatchString(g) {
			return nil, fmt.Errorf("app %s: gateway id %q is invalid", a.ID, g)
		}
	}
	return m, nil
}

// Matches reports whether host:port is inside the app. host is a name or
// an IP literal; names match name patterns only and IPs match IP and CIDR
// patterns only (a name is never resolved here).
func (m *Matcher) Matches(host string, port uint16) bool {
	if !m.portOK(port) {
		return false
	}
	h := NormaliseHost(host)
	ip, err := netip.ParseAddr(h)
	isIP := err == nil
	if isIP {
		ip = ip.Unmap()
	}
	for _, p := range m.hosts {
		if p.match(h, ip, isIP) {
			return true
		}
	}
	return false
}

func (m *Matcher) portOK(port uint16) bool {
	for _, r := range m.ports {
		if port >= r.Lo && port <= r.Hi {
			return true
		}
	}
	return false
}

// HostPatterns returns the canonical host patterns (for PAC generation).
func (m *Matcher) HostPatterns() []string {
	out := make([]string, len(m.hosts))
	for i, p := range m.hosts {
		out[i] = p.String()
	}
	return out
}

// OnGateway reports whether the app may be served by gateway id.
func (m *Matcher) OnGateway(id string) bool {
	if len(m.App.Gateways) == 0 {
		return true
	}
	for _, g := range m.App.Gateways {
		if g == id {
			return true
		}
	}
	return false
}

// SplitTarget parses "host:port" (IPv6 in brackets).
func SplitTarget(target string) (string, uint16, error) {
	h, p, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, fmt.Errorf("target %q: %w", target, err)
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("target %q: bad port", target)
	}
	h = NormaliseHost(h)
	if _, err := netip.ParseAddr(h); err != nil && !ValidHostName(h) {
		return "", 0, fmt.Errorf("target %q: bad host", target)
	}
	return h, uint16(n), nil
}

// ForbiddenDial reports addresses a gateway never dials, whatever a name
// resolves to: loopback, unspecified, link-local and multicast (the
// gateway's own services and cloud metadata endpoints).
func ForbiddenDial(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsInterfaceLocalMulticast()
}
